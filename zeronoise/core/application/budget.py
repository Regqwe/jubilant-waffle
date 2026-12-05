"""Hard daily Budget Guard enforcing USD cost caps, Vision crop limits, and automatic local_only fallback."""

from __future__ import annotations

from datetime import datetime, timezone
import threading
from typing import Callable

from zeronoise.core.domain.models import BudgetSnapshot, HubEvent
from zeronoise.core.ports import BudgetLedgerPort, ConfigControlPort, DataHubPort


class BudgetGuardService:
    """Enforces daily USD spend & Vision crop quotas in CoreDataHub + SQLite."""

    def __init__(
        self,
        *,
        config_control: ConfigControlPort,
        ledger: BudgetLedgerPort,
        data_hub: DataHubPort | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.config_control = config_control
        self.ledger = ledger
        self.data_hub = data_hub
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._lock = threading.RLock()
        self._exhausted_announced_day: str = ""

    def current_day_utc(self) -> str:
        return self._now_fn().astimezone(timezone.utc).strftime("%Y-%m-%d")

    def _compute_cost_usd(
        self,
        *,
        model: str,
        input_tokens: int,
        output_tokens: int,
        thinking_tokens: int,
    ) -> float:
        budget_cfg = self.config_control.get_budget()
        pricing = budget_cfg.model_pricing_usd_per_1m.get(model)
        if pricing is None:
            # Conservative fallback pricing if a custom model name isn't mapped
            pricing = budget_cfg.model_pricing_usd_per_1m.get("gemini-3.5-flash-lite")
        if pricing is None:
            in_rate, out_rate, think_rate = 0.30, 2.50, 2.50
        else:
            in_rate = float(pricing.input)
            out_rate = float(pricing.output)
            think_rate = float(pricing.thinking)

        return (
            (max(0, int(input_tokens)) * in_rate)
            + (max(0, int(output_tokens)) * out_rate)
            + (max(0, int(thinking_tokens)) * think_rate)
        ) / 1_000_000.0

    def _announce_exhausted_once(self, snap: BudgetSnapshot, reason: str) -> None:
        if self.data_hub is None:
            return
        if self._exhausted_announced_day == snap.day_utc:
            return
        self._exhausted_announced_day = snap.day_utc
        payload = snap.to_dict()
        payload["reason"] = reason
        self.data_hub.publish(
            HubEvent(
                type="budget.exhausted",
                topic="budget",
                source="budget_guard",
                payload=payload,
            )
        )

    def can_spend(self, provider: str, model: str, *, vision_crops: int = 0) -> tuple[bool, str]:
        with self._lock:
            snap = self.snapshot()
            if snap.daily_budget_usd <= 0.0 or snap.spent_usd >= snap.daily_budget_usd - 1e-9:
                self.ledger.record_blocked_call(day_utc=snap.day_utc, provider=provider, model=model)
                updated = self.snapshot()
                self._announce_exhausted_once(updated, "daily_usd_limit_reached")
                return False, "daily_usd_limit_reached"
            if vision_crops > 0 and (snap.vision_crops_used + int(vision_crops)) > snap.max_vision_crops_per_day:
                self.ledger.record_blocked_call(day_utc=snap.day_utc, provider=provider, model=model)
                updated = self.snapshot()
                self._announce_exhausted_once(updated, "daily_vision_cap_reached")
                return False, "daily_vision_cap_reached"
            return True, "ok"

    def record_usage(
        self,
        *,
        provider: str,
        model: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        thinking_tokens: int = 0,
        vision_crops: int = 0,
    ) -> BudgetSnapshot:
        with self._lock:
            day = self.current_day_utc()
            cost = self._compute_cost_usd(
                model=model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
            )
            self.ledger.record_usage(
                day_utc=day,
                provider=provider,
                model=model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                vision_crops=vision_crops,
                estimated_usd=cost,
            )
            snap = self.snapshot()
            if self.data_hub is not None:
                self.data_hub.publish(
                    HubEvent(
                        type="budget.updated",
                        topic="budget",
                        source="budget_guard",
                        payload=snap.to_dict(),
                    )
                )
            if snap.local_only_active:
                self._announce_exhausted_once(snap, "daily_usd_limit_reached")
            return snap

    def is_local_only(self) -> bool:
        return self.snapshot().local_only_active

    def snapshot(self) -> BudgetSnapshot:
        with self._lock:
            day = self.current_day_utc()
            cfg = self.config_control.get_budget()
            rows = self.ledger.get_day_usage(day)
            spent = sum(r.estimated_usd for r in rows)
            vision_used = sum(r.vision_crops for r in rows)
            in_tok = sum(r.input_tokens for r in rows)
            out_tok = sum(r.output_tokens for r in rows)
            think_tok = sum(r.thinking_tokens for r in rows)
            blocked = sum(r.blocked_calls for r in rows)
            daily_cap = float(cfg.daily_budget_usd)
            remaining = max(0.0, daily_cap - spent)
            util = min(100.0, (spent / daily_cap) * 100.0) if daily_cap > 0 else 100.0
            local_only = daily_cap <= 0.0 or spent >= daily_cap - 1e-9
            return BudgetSnapshot(
                day_utc=day,
                spent_usd=spent,
                daily_budget_usd=daily_cap,
                remaining_usd=remaining,
                utilization_pct=util,
                vision_crops_used=vision_used,
                max_vision_crops_per_day=int(cfg.max_vision_crops_per_day),
                local_only_active=local_only,
                total_input_tokens=in_tok,
                total_output_tokens=out_tok,
                total_thinking_tokens=think_tok,
                blocked_calls=blocked,
                by_model=rows,
            )
