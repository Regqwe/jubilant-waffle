# Архитектура ZeroNoise v4 (Windows 11 Native · Decisions API · BudgetGuard · Liquid Glass)

ZeroNoise работает **нативно на Windows 11** без Docker/WSL2, разделяя 3-уровневую воронку фильтрации (`L0 <5 мс -> L1 gemini-decision-1 -> L2 gemini-3.5-flash-lite`) и защищая расходы четырьмя жёсткими инвариантами экономии.

## Трёхуровневая воронка и 4 ловушки экономики

1. **Батчинг (`min_live_dom_batch_size=15`, `min_heartbeat_batch_size=20`)**: одиночные карточки и события не отправляются в облако поштучно — они агрегируются в `pending_review` (с дедупликацией по `content_hash` и счётчиком `hit_count`) и разбираются пачкой в `POST /v1beta/decisions` (`gemini-decision-1`, `$0.10/1M` input, **0 выходных токенов**).
2. **Событийные сенсоры Windows + dHash + квота Vision (`max_vision_crops_per_day=60`)**: `WindowsSensorWorker` просыпается по событиям `WinEventHook` (вместо таймерного скриншотинга), отбрасывает неизменные кадры через 64-битный `dHash` (`hamming <= 6`), использует локальный UIA/WinRT OCR перед облаком.
3. **Stateless Heartbeat (`<= 2000` токенов)**: фоновый цикл OpenClaw берёт только квотированный `SOUL.md + USER.md + MEMORY.md` без истории чата `agent_messages`.
4. **Hard Budget Guard (`daily_budget_usd` + `thinkingLevel="MINIMAL"`)**: таблица `daily_budget_usage` считает расход в реальном времени; при исчерпании лимита система автоматически переключается в `local_only` до смены суток UTC.

## Аудит ложных блокировок

`FalsePositiveAuditService` (`core/application/audit.py`) анализирует недавние `BLOCK`-события локально за 0 токенов (пограничный `confidence`, срабатывания на смешанных доменах, совпадения с `allowed_topics`, авто-правила `agent_auto`) и при необходимости дооценивает пачку через `gemini-decision-1`. Исправление (`whitelist_domain` / `disable_rule` / `confirm_block`) в 1 клик чистит кэш, пишет негативный вектор фидбэка и закрывает событие.

## Внешнее хранилище и структура

Рабочая БД (`zeronoise.db`), оверрайды (`config.json`), DPAPI-секреты (`*.dpapi`), бэкапы HKCU и OpenClaw-память (`agent_memory/`) по умолчанию живут отдельно от кода в `%LOCALAPPDATA%\ZeroNoise` (`ZN_DATA_DIR`).

```text
config/defaults.json              # Единый источник дефолтов (включая budget и pricing)
zeronoise/
├── config.py                     # Единый ConfigManager (без захардкоженных дефолтов в схемах)
├── bootstrap.py                  # Composition Root
├── core/                         # Фреймворк-независимое ядро (0 импортов fastapi/httpx/sqlite3/ctypes/winreg)
│   ├── ports.py                  # Protocol-контракты
│   ├── domain/                   # models.py, scoring.py, network.py, windows.py (+dHash), audit.py
│   └── application/              # pipeline.py, stages.py, budget.py, audit.py, memory.py, network_filter.py, windows_services.py, mcp_and_agent.py
└── adapters/
    ├── sqlite_store.py           # SQLite WAL (+ daily_budget_usage, audit_status, hit_count)
    ├── agent_memory.py           # OpenClaw markdown-память с жёстким лимитом токенов
    ├── scene_hub.py              # InMemorySceneHub + CoreDataHub (/ws/hub)
    ├── engines/google.py         # Decisions API (gemini-decision-1) + Gemini 3.5 Flash-Lite (thinkingLevel) + BudgetGuard
    ├── windows/                  # win32_common.py, glass_renderer.py, desktop_shell.py, censor_overlay.py, system_workers.py
    └── http/                     # FastAPI (routes.py, schemas.py), dashboard/, shell/ (Liquid Glass Command Deck)
```
