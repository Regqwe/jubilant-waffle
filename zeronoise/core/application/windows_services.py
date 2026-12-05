"""Application services for effective dynamic policy, HKCU hygiene, and Windows notification filtering."""

from __future__ import annotations

import asyncio
from collections import deque
from typing import TYPE_CHECKING, Any

from zeronoise.core.application.pipeline import DecisionPipeline
from zeronoise.core.domain.models import (
    HubEvent,
    Observation,
    RegistrySnapshot,
    RegistryTweakSpec,
    ToastNotification,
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


def _merge_unique(base: list[str], extra: list[str]) -> list[str]:
    out = list(base)
    seen = {x.strip().lower() for x in base if x and x.strip()}
    for item in extra:
        clean = (item or "").strip()
        if clean and clean.lower() not in seen:
            seen.add(clean.lower())
            out.append(clean)
    return out


class EffectivePolicyStore:
    """Implements PolicyStorePort by merging ConfigManager policy with dynamic SQLite rules."""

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

    def get_policy(self) -> PolicyConfig:
        policy = self.config_control.get_policy()
        dynamic = self.rule_store.list_rules(enabled_only=True)
        if not dynamic:
            return policy

        by_kind: dict[str, list[str]] = {
            "hard_block_domain": [],
            "blocked_domain": [],
            "allowed_domain": [],
            "blocked_url_pattern": [],
            "blocked_keyword": [],
        }
        for rule in dynamic:
            if rule.kind in by_kind:
                by_kind[rule.kind].append(rule.value)

        policy.domains.hard_block_domains = _merge_unique(
            policy.domains.hard_block_domains, by_kind["hard_block_domain"]
        )
        policy.domains.blocked_domains = _merge_unique(
            policy.domains.blocked_domains, by_kind["blocked_domain"]
        )
        policy.domains.allowed_domains = _merge_unique(
            policy.domains.allowed_domains, by_kind["allowed_domain"]
        )
        policy.domains.blocked_url_patterns = _merge_unique(
            policy.domains.blocked_url_patterns, by_kind["blocked_url_pattern"]
        )
        policy.domains.blocked_keywords = _merge_unique(
            policy.domains.blocked_keywords, by_kind["blocked_keyword"]
        )
        return policy

    def update_policy(self, patch: dict[str, Any]) -> PolicyConfig:
        updated = self.config_control.update_policy(patch)
        if self.data_hub is not None:
            self.data_hub.publish(
                HubEvent(
                    type="policy.updated",
                    topic="policy",
                    source="core",
                    payload=self.get_policy().to_dict(),
                )
            )
        return self.get_policy() if updated is not None else updated


class HygieneService:
    """Reversible strictly-HKCU Windows 11 hygiene manager with transactional backups."""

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
        current_map: dict[str, RegistrySnapshot] = {}
        for spec in specs:
            subkey = validate_hkcu_subkey(spec.subkey)
            current_map[spec.id] = self.registry.read_value(subkey, spec.value_name)
        return [item.to_dict() for item in compute_hygiene_audit(specs, current_map, backups)]

    def apply(self, tweak_ids: list[str] | None = None, *, risk_level: str | None = None) -> dict[str, Any]:
        specs = self.specs()
        wanted = set(tweak_ids) if tweak_ids else None
        applied_ids: list[str] = []
        skipped_ids: list[str] = []

        for spec in specs:
            if wanted is not None and spec.id not in wanted:
                continue
            if risk_level is not None and spec.risk_level != risk_level:
                continue
            subkey = validate_hkcu_subkey(spec.subkey)
            current = self.registry.read_value(subkey, spec.value_name)
            self.backup_store.save_original_if_absent(spec.id, current)
            if current.existed and current.value == spec.desired_value:
                skipped_ids.append(spec.id)
                continue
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
    """Filters incoming Windows toast notifications through critical allowlist and DecisionPipeline."""

    def __init__(
        self,
        *,
        config_control: ConfigControlPort,
        pipeline: DecisionPipeline,
        digest_store: NotificationDigestPort,
        listener: NotificationListenerPort | None = None,
        data_hub: DataHubPort | None = None,
    ) -> None:
        self.config_control = config_control
        self.pipeline = pipeline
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
            if self.data_hub is not None:
                self.data_hub.publish(
                    HubEvent(
                        type="notifications.updated",
                        topic="notifications",
                        source="notifications",
                        payload=entry.to_dict(),
                    )
                )
            return entry.to_dict()

        obs = Observation(
            id=f"toast_{toast.native_id}",
            source="notification",
            app_or_domain=toast.app_name or toast.app_id,
            title=toast.title,
            snippet=toast.body[:240],
        )
        decisions = await self.pipeline.classify_batch([obs], fast_only=True)
        dec = decisions[0]
        dismissed = False
        if dec.verdict == "BLOCK" and mode in {"reactive", "quiet_gateway"} and self.listener is not None:
            dismissed = bool(await asyncio.to_thread(self.listener.remove_notification, toast.native_id))

        entry = await asyncio.to_thread(
            self.digest_store.add_entry,
            native_id=toast.native_id,
            app_id=toast.app_id,
            app_name=toast.app_name,
            title=toast.title,
            body=toast.body,
            verdict=dec.verdict,
            action=dec.action,
            reason=dec.reason,
            dismissed=dismissed,
        )
        if self.data_hub is not None:
            self.data_hub.publish(
                HubEvent(
                    type="notifications.updated",
                    topic="notifications",
                    source="notifications",
                    payload=entry.to_dict(),
                )
            )
        return entry.to_dict()
