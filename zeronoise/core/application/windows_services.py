"""Application services for revision-cached effective dynamic policy, HKCU hygiene, and Windows notifications."""

from __future__ import annotations

import asyncio
from collections import deque
import threading
from typing import TYPE_CHECKING, Any

from zeronoise.core.application.orchestrator import PipelineOrchestrator
from zeronoise.core.domain.models import (
    HubEvent,
    Observation,
    RegistrySnapshot,
    RegistryTweakSpec,
    ToastNotification,
    merge_unique,
)
from zeronoise.core.domain.windows import (
    compute_hygiene_audit,
    is_critical_notification,
    validate_hkcu_subkey,
)
from zeronoise.core.ports import (
    ConfigControlPort,
    DataHubPort,
    HkcuRegistryPort,
    HygieneBackupPort,
    NotificationDigestPort,
    NotificationListenerPort,
    RuleStorePort,
)

if TYPE_CHECKING:
    from zeronoise.config import PolicyConfig


class EffectivePolicyStore:
    """Implements PolicyStorePort with revision-keyed in-memory cache avoiding per-call SQLite & deep copies."""

    def __init__(
        self,
        *,
        config_control: ConfigControlPort,
        rule_store: RuleStorePort,
        data_hub: DataHubPort | None = None,
    ) -> None:
        self.config_control = config_control
        self.rule_store = rule_store
        self.data_hub = data_hub
        self._lock = threading.RLock()
        self._cached_policy: PolicyConfig | None = None
        self._cached_key: tuple[int, int] | None = None

    def _current_revs(self) -> tuple[int, int] | None:
        cfg_rev = getattr(self.config_control, "policy_revision", None)
        rule_rev = getattr(self.rule_store, "revision", None)
        if isinstance(cfg_rev, int) and isinstance(rule_rev, int):
            return (cfg_rev, rule_rev)
        return None

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cached_policy = None
            self._cached_key = None

    def get_policy(self) -> PolicyConfig:
        revs = self._current_revs()
        if revs is not None:
            with self._lock:
                if self._cached_policy is not None and self._cached_key == revs:
                    return self._cached_policy

        policy = self.config_control.get_policy()
        dynamic = self.rule_store.list_rules(enabled_only=True)
        if dynamic:
            by_kind: dict[str, list[str]] = {
                "hard_block_domain": [],
                "blocked_domain": [],
                "allowed_domain": [],
                "allowed_url_pattern": [],
                "allowed_app": [],
                "blocked_url_pattern": [],
                "blocked_keyword": [],
                "blocked_app": [],
                "blocked_title_regex": [],
                "blocked_channel": [],
            }
            for rule in dynamic:
                if rule.kind in by_kind:
                    by_kind[rule.kind].append(rule.value)

            policy.domains.hard_block_domains = merge_unique(
                policy.domains.hard_block_domains, by_kind["hard_block_domain"]
            )
            policy.domains.blocked_domains = merge_unique(
                policy.domains.blocked_domains, by_kind["blocked_domain"]
            )
            policy.domains.allowed_domains = merge_unique(
                policy.domains.allowed_domains, by_kind["allowed_domain"]
            )
            policy.domains.allowed_url_patterns = merge_unique(
                policy.domains.allowed_url_patterns, by_kind["allowed_url_pattern"]
            )
            policy.domains.allowed_apps = merge_unique(
                policy.domains.allowed_apps, by_kind["allowed_app"]
            )
            policy.domains.blocked_url_patterns = merge_unique(
                policy.domains.blocked_url_patterns, by_kind["blocked_url_pattern"]
            )
            policy.domains.blocked_keywords = merge_unique(
                policy.domains.blocked_keywords, by_kind["blocked_keyword"]
            )
            policy.domains.blocked_apps = merge_unique(
                policy.domains.blocked_apps, by_kind["blocked_app"]
            )
            policy.domains.blocked_title_regexes = merge_unique(
                policy.domains.blocked_title_regexes, by_kind["blocked_title_regex"]
            )
            policy.domains.blocked_channels = merge_unique(
                policy.domains.blocked_channels, by_kind["blocked_channel"]
            )

        if revs is not None:
            with self._lock:
                self._cached_policy = policy
                self._cached_key = revs
        return policy

    def update_policy(self, patch: dict[str, Any]) -> PolicyConfig:
        self.config_control.update_policy(patch)
        self.invalidate_cache()
        effective = self.get_policy()
        if self.data_hub is not None:
            self.data_hub.publish(
                HubEvent(
                    type="policy.updated",
                    topic="policy",
                    source="policy_store",
                    payload=effective.to_dict(),
                )
            )
        return effective


class HygieneService:
    """Strictly-HKCU reversible Windows 11 hygiene manager with atomic SQLite original-value backups."""

    def __init__(
        self,
        *,
        config_control: ConfigControlPort,
        registry: HkcuRegistryPort,
        backup_store: HygieneBackupPort,
        data_hub: DataHubPort | None = None,
    ) -> None:
        self.config_control = config_control
        self.registry = registry
        self.backup_store = backup_store
        self.data_hub = data_hub

    def specs(self) -> list[RegistryTweakSpec]:
        win_cfg = self.config_control.get_windows()
        return [
            RegistryTweakSpec(
                id=t.id,
                category=t.category,
                risk_level=t.risk_level,
                subkey=validate_hkcu_subkey(t.subkey),
                value_name=t.value_name,
                value_type=t.value_type,
                desired_value=t.desired_value,
                description=t.description,
            )
            for t in win_cfg.hygiene_tweaks
        ]

    def audit(self) -> list[dict[str, Any]]:
        specs = self.specs()
        backups = self.backup_store.load_all()
        current: dict[str, RegistrySnapshot] = {}
        for spec in specs:
            current[spec.id] = self.registry.read_value(spec.subkey, spec.value_name)
        items = compute_hygiene_audit(specs, current, backups)
        return [item.to_dict() for item in items]

    def apply(self, tweak_ids: list[str] | None = None, *, risk_level: str | None = None) -> dict[str, Any]:
        specs = self.specs()
        selected_set = set(tweak_ids) if tweak_ids else None
        applied_ids: list[str] = []
        skipped_ids: list[str] = []

        for spec in specs:
            if selected_set is not None and spec.id not in selected_set:
                continue
            if selected_set is None and risk_level and spec.risk_level != risk_level:
                skipped_ids.append(spec.id)
                continue
            subkey = validate_hkcu_subkey(spec.subkey)
            current = self.registry.read_value(subkey, spec.value_name)
            self.backup_store.save_original_if_absent(spec.id, current)
            self.registry.write_value(subkey, spec.value_name, spec.value_type, spec.desired_value)
            applied_ids.append(spec.id)

        audit_rows = self.audit()
        result = {"applied": applied_ids, "skipped": skipped_ids, "items": audit_rows}
        if self.data_hub is not None:
            self.data_hub.publish(
                HubEvent(type="hygiene.updated", topic="hygiene", source="hygiene", payload=result)
            )
        return result

    def rollback(self, tweak_ids: list[str] | None = None) -> dict[str, Any]:
        specs_by_id = {s.id: s for s in self.specs()}
        backups = self.backup_store.load_all()
        targets = list(tweak_ids) if tweak_ids else list(backups.keys())
        restored: list[str] = []
        deleted: list[str] = []
        missing_backup: list[str] = []

        for tid in targets:
            spec = specs_by_id.get(tid)
            snap = backups.get(tid)
            if spec is None or snap is None:
                missing_backup.append(tid)
                continue
            subkey = validate_hkcu_subkey(spec.subkey)
            if snap.existed and snap.value is not None:
                val_type = snap.value_type or spec.value_type
                self.registry.write_value(subkey, spec.value_name, val_type, snap.value)
                restored.append(tid)
            else:
                self.registry.delete_value(subkey, spec.value_name)
                deleted.append(tid)
            self.backup_store.remove(tid)

        audit_rows = self.audit()
        result = {
            "restored": restored,
            "deleted": deleted,
            "missing_backup": missing_backup,
            "items": audit_rows,
        }
        if self.data_hub is not None:
            self.data_hub.publish(
                HubEvent(type="hygiene.updated", topic="hygiene", source="hygiene", payload=result)
            )
        return result


class NotificationService:
    """Filters incoming Windows toast notifications through critical allowlist and PipelineOrchestrator."""

    def __init__(
        self,
        *,
        config_control: ConfigControlPort,
        orchestrator: PipelineOrchestrator,
        digest_store: NotificationDigestPort,
        listener: NotificationListenerPort | None = None,
        data_hub: DataHubPort | None = None,
    ) -> None:
        self.config_control = config_control
        self.orchestrator = orchestrator
        self.digest_store = digest_store
        self.listener = listener
        self.data_hub = data_hub
        self._seen_keys: deque[str] = deque(maxlen=256)

    async def ingest(self, toast: ToastNotification) -> dict[str, Any]:
        dedup_key = f"{toast.native_id}|{toast.app_id}|{toast.title.strip().lower()}"
        if dedup_key in self._seen_keys:
            return {"duplicate": True, "native_id": toast.native_id}
        self._seen_keys.append(dedup_key)

        win_cfg = self.config_control.get_windows()
        mode = win_cfg.notifications_mode

        if mode == "off":
            entry = await asyncio.to_thread(
                self.digest_store.add_entry,
                native_id=toast.native_id,
                app_id=toast.app_id,
                app_name=toast.app_name,
                title=toast.title,
                body=toast.body,
                verdict="ALLOW",
                action="ALLOW",
                reason="Фильтрация уведомлений выключена",
                dismissed=False,
            )
            return entry.to_dict()

        if is_critical_notification(toast, win_cfg.notifications_critical_apps):
            entry = await asyncio.to_thread(
                self.digest_store.add_entry,
                native_id=toast.native_id,
                app_id=toast.app_id,
                app_name=toast.app_name,
                title=toast.title,
                body=toast.body,
                verdict="ALLOW",
                action="ALLOW",
                reason="Критичное уведомление (звонок/2FA/безопасность)",
                dismissed=False,
            )
            return entry.to_dict()

        obs = Observation(
            id=f"toast_{toast.native_id}",
            source="notification",
            app_or_domain=toast.app_name or toast.app_id,
            title=toast.title,
            snippet=toast.body,
        )
        decisions = await self.orchestrator.classify_batch([obs], fast_only=True)
        dec = decisions[0]

        dismissed = False
        if dec.verdict == "BLOCK" and self.listener is not None and toast.native_id > 0:
            dismissed = await asyncio.to_thread(self.listener.remove_notification, toast.native_id)

        entry = await asyncio.to_thread(
            self.digest_store.add_entry,
            native_id=toast.native_id,
            app_id=toast.app_id,
            app_name=toast.app_name,
            title=toast.title,
            body=toast.body,
            verdict=dec.verdict,
            action="TOAST_DISMISS" if dec.verdict == "BLOCK" else "ALLOW",
            reason=dec.reason,
            dismissed=dismissed,
        )
        payload = entry.to_dict()
        if self.data_hub is not None:
            self.data_hub.publish(
                HubEvent(
                    type="notification.filtered",
                    topic="notifications",
                    source="notifications",
                    payload=payload,
                )
            )
        return payload
