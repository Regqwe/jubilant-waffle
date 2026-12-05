# ZeroNoise v4 (Windows 11 Native)

Локальный фильтр информационного шума и AI-оболочка для Windows 11 с архитектурой `L0 Local (<5 мс) -> L1 gemini-decision-1 -> L2 gemini-3.5-flash-lite`:

- **4 инварианта экономии (`BudgetGuard`)**: гибридный батчинг (минимум 15 DOM / 20 Heartbeat), событийный Windows-сенсор с 64-битным `dHash` и дневной квотой Vision-кропов, stateless Heartbeat `<= 2000` токенов без истории чата, строгий `thinkingLevel="MINIMAL"` и авто-стоп в `local_only` при достижении дневного лимита USD.
- **Аудит ложных блокировок**: локальный скоринг подозрительных `BLOCK` (0 токенов) + опциональный пакетный аудит на `gemini-decision-1` + исправление в 1 клик (`Разрешить сайт`, `Откл. правило`, `Блок верен`) в UI, REST и MCP.
- **ZeroNoise MCP Server (`POST /mcp` и `python -m zeronoise.mcp_stdio`)**: 23 инструмента и 6 ресурсов (`zeronoise://budget/today`).
- **Liquid Glass оболочка и правый питомец (`win_cli shell`)**: скрываемая полупрозрачная рамка по периметру экрана (темы `newyear_glass`, `minimal_glass`, `off`, `WDA_EXCLUDEFROMCAPTURE`), перетаскиваемый анимированный питомец справа и широкий двухколоночный Command Deck (`/shell`) с воронкой решений, индикатором Budget Guard, аудитом, настройками и чатом.
- **Лёгкий цензор и гигиена (`win_cli censor / sensors / hygiene-* / notif-*`)**: пообъектные Win32-маски (`WDA_EXCLUDEFROMCAPTURE`), событийный UIA/dHash-сенсор и обратимые HKCU-твики.

## Запуск и проверка

```powershell
uv sync --python "C:\Users\cvind\AppData\Local\Python\pythoncore-3.14-64\python.exe"
.\start.ps1 -WithShell -WithCensor -WithSensors
.\.venv\Scripts\python.exe -m pytest -v
```
