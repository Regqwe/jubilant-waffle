(() => {
  "use strict";

  const meta = document.querySelector('meta[name="zn-token"]');
  const TOKEN = meta ? meta.getAttribute("content") || "" : "";
  let ws = null;
  let wsHbTimer = null;
  let wsConnectedOnce = false;

  let activeTab = "blocking";
  let refreshInFlight = false;
  let currentMode = "focus";
  let currentCensorMode = "strict_hide";
  let currentWidgetMode = "pet";
  let exploreActive = false;
  let netOnline = false;
  let activeLogCategory = "";

  const EXCLUSION_KINDS = new Set(["allowed_domain", "allowed_url_pattern", "allowed_app"]);

  let cachedLogEntries = [];
  let cachedRules = [];
  let cachedSamples = [];
  let cachedBlockedItems = [];
  let sampleScopes = {};
  const sampleCropCache = new Map();
  let exploreSession = null;
  let loadedMaskPhotoSig = null;

  let lastStatusSnapshot = null;
  let lastPolicySnapshot = null;
  let lastBudgetSnapshot = null;
  let lastTimerSnapshot = null;
  let recentLocalActionUntil = 0;
  const scopedTimers = {};
  let abstractTestSeq = 0;
  let abstractTestController = null;
  let coreStateEpoch = 0;
  let coreRefreshSeq = 0;
  let coreRefreshController = null;
  let coreMutationSeq = 0;
  let coreMutationInFlight = 0;

  function invalidateCoreRefresh() {
    coreStateEpoch += 1;
    coreRefreshSeq += 1;
    if (coreRefreshController) {
      try {
        coreRefreshController.abort();
      } catch (_) {}
      coreRefreshController = null;
    }
    for (const key of ["core", "reconcile"]) {
      if (scopedTimers[key]) {
        clearTimeout(scopedTimers[key]);
        delete scopedTimers[key];
      }
    }
  }

  function markLocalAction(ms = 420) {
    recentLocalActionUntil = Math.max(recentLocalActionUntil, Date.now() + ms);
  }

  function scheduleScoped(name, fn, delayMs = 160) {
    if (scopedTimers[name]) clearTimeout(scopedTimers[name]);
    scopedTimers[name] = setTimeout(() => {
      delete scopedTimers[name];
      Promise.resolve(fn()).catch(() => {});
    }, delayMs);
  }

  async function api(url, opts = {}) {
    const headers = {
      "Content-Type": "application/json",
      "X-ZeroNoise-Token": TOKEN,
      ...(opts.headers || {}),
    };
    const resp = await fetch(url, { ...opts, headers });
    if (!resp.ok) {
      let msg = `HTTP ${resp.status}`;
      try {
        const err = await resp.json();
        if (err && err.detail) msg = String(err.detail);
      } catch (_) {}
      throw new Error(msg);
    }
    return resp.json();
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function withBusy(btn, fn) {
    return async (...args) => {
      if (btn && btn.classList) btn.classList.add("is-busy");
      showError("");
      try {
        await fn(...args);
      } catch (err) {
        showError(err && err.message ? err.message : String(err));
      } finally {
        if (btn && btn.classList) btn.classList.remove("is-busy");
      }
    };
  }

  function showError(msg) {
    const box = document.getElementById("shellError");
    if (!box) return;
    if (!msg) {
      box.classList.add("hidden");
      box.textContent = "";
      return;
    }
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function showBanner(boxId, text, ok = true) {
    const box = document.getElementById(boxId);
    if (!box) return;
    box.replaceChildren();
    box.classList.remove("hidden", "ok-banner", "err-banner");
    box.classList.add(ok ? "ok-banner" : "err-banner");
    box.appendChild(el("div", "", text));
  }

  function setFieldIfIdle(id, value) {
    const node = document.getElementById(id);
    if (!node || document.activeElement === node) return;
    node.value = value !== undefined && value !== null ? String(value) : "";
  }

  function normalizeSimText(txt) {
    return String(txt || "")
      .replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "")
      .replace(/\s*[\(\[]\d{1,7}[\)\]]\s*$/g, "")
      .replace(/\bin\s+reply\s+to\b[^:]{0,60}:?/gi, " ")
      .toLowerCase()
      .replace(/\s+/g, " ")
      .trim();
  }

  function isHighSim(normA, normB) {
    if (!normA && !normB) return true;
    if (!normA || !normB) return false;
    if (normA === normB) return true;
    const shortS = normA.length <= normB.length ? normA : normB;
    const longS = normA.length <= normB.length ? normB : normA;
    if (shortS.length >= 16 && longS.includes(shortS)) return true;
    const tokA = new Set((normA.match(/[a-zа-яё0-9]{2,}/gi) || []));
    const tokB = new Set((normB.match(/[a-zа-яё0-9]{2,}/gi) || []));
    if (!tokA.size || !tokB.size) return false;
    let inter = 0;
    for (const t of tokA) {
      if (tokB.has(t)) inter += 1;
    }
    const union = tokA.size + tokB.size - inter;
    return union > 0 && inter / union >= 0.78;
  }

  function formatTs(tsVal) {
    const d = new Date(Number(tsVal || 0) * 1000);
    if (Number.isNaN(d.getTime())) return "--:--:--";
    return d.toTimeString().slice(0, 8);
  }

  function renderHeaderState() {
    const isPaused = currentMode === "paused";
    const status = lastStatusSnapshot || {};
    const u = (lastBudgetSnapshot && lastBudgetSnapshot.usage) || {};
    const keyState = status.engine_configured === false ? "нужен API-ключ" : "ИИ готов";
    const budgetPart = u.daily_budget_usd !== undefined
      ? ` · $${Number(u.spent_usd || 0).toFixed(3)}/$${Number(u.daily_budget_usd || 0).toFixed(2)}`
      : "";
    const statusLine = document.getElementById("hubStatusLine");
    if (statusLine) {
      statusLine.textContent = `${isPaused ? "Пауза" : `Активен (${currentMode})`} · ${keyState}${budgetPart}`;
    }

    const btnPause = document.getElementById("btnTogglePause");
    if (btnPause) {
      btnPause.textContent = isPaused ? "Продолжить" : "Пауза";
      btnPause.classList.toggle("primary", !isPaused);
      btnPause.classList.toggle("warn-active", isPaused);
    }
    if (!isPaused) {
      setFieldIfIdle("modeSelect", currentMode === "balanced" ? "balanced" : "focus");
    }

    const cenMap = {
      cenOff: "off",
      cenBlur: "soft_blur",
      cenHide: "strict_hide",
      cenFull: "focus_full",
    };
    for (const [id, m] of Object.entries(cenMap)) {
      const node = document.getElementById(id);
      if (node) node.classList.toggle("active", currentCensorMode === m);
    }
  }

  function applyWindowsConfigUI(winCfg) {
    if (!winCfg) return;
    const maskPct = Math.round(Number(winCfg.mask_opacity !== undefined ? winCfg.mask_opacity : 0.42) * 100);
    setFieldIfIdle("maskOpacitySlider", maskPct);
    const maskVal = document.getElementById("maskOpacityVal");
    if (maskVal) maskVal.textContent = `${maskPct}%`;

    const darkPct = Math.round(Number(winCfg.mask_darkness !== undefined ? winCfg.mask_darkness : 0.75) * 100);
    setFieldIfIdle("maskDarknessSlider", darkPct);
    const darkVal = document.getElementById("maskDarknessVal");
    if (darkVal) darkVal.textContent = `${darkPct}%`;

    const photoName = String(winCfg.mask_image_name || "");
    const photoEnabled = Boolean(winCfg.mask_image_enabled);
    const chkPhoto = document.getElementById("chkMaskPhotoEnabled");
    if (chkPhoto && document.activeElement !== chkPhoto) {
      chkPhoto.checked = photoEnabled;
    }
    const lblPhoto = document.getElementById("maskPhotoLabel");
    const thumbPhoto = document.getElementById("maskPhotoThumb");
    const btnClearPhoto = document.getElementById("btnClearMaskPhoto");
    if (lblPhoto) {
      lblPhoto.textContent = photoName ? `${photoName}${photoEnabled ? " (активно)" : " (выкл)"}` : "Фото не выбрано";
    }
    if (btnClearPhoto) {
      btnClearPhoto.classList.toggle("hidden", !photoName);
    }
    const sig = winCfg.mask_image_rev ? `${photoName}:${winCfg.mask_image_rev}` : photoName;
    if (!photoName) {
      loadedMaskPhotoSig = "";
      if (thumbPhoto) {
        thumbPhoto.classList.add("hidden");
        thumbPhoto.removeAttribute("src");
      }
    } else if (loadedMaskPhotoSig !== sig) {
      loadedMaskPhotoSig = sig;
      api("/api/windows/mask-image")
        .then((imgData) => {
          if (!thumbPhoto) return;
          if (imgData && imgData.exists && imgData.preview_b64) {
            thumbPhoto.src = `data:image/png;base64,${imgData.preview_b64}`;
            thumbPhoto.classList.remove("hidden");
          } else {
            thumbPhoto.classList.add("hidden");
          }
        })
        .catch(() => {});
    }
  }

  function applyAgentConfigUI(agent) {
    if (!agent) return;
    const fBtn = document.getElementById("btnToggleFrame");
    const pBtn = document.getElementById("btnTogglePet");
    if (fBtn) fBtn.classList.toggle("active", Boolean(agent.frame_visible));
    if (pBtn) pBtn.classList.toggle("active", agent.pet_visible !== false);

    if (agent.pet_widget_mode) {
      currentWidgetMode = agent.pet_widget_mode === "timer" ? "timer" : "pet";
    }
    const isTimerWidget = currentWidgetMode === "timer";
    const labelTxt = isTimerWidget ? "Виджет: Таймер" : "Виджет: Питомец";
    for (const id of ["btnSwitchWidgetMode", "btnTimerToggleWidget", "btnToggleWidgetModeSettings"]) {
      const btn = document.getElementById(id);
      if (btn) {
        btn.textContent = labelTxt;
        btn.classList.toggle("active", isTimerWidget);
      }
    }
  }

  function renderTimerUI(snap) {
    if (!snap || typeof snap !== "object") return;
    lastTimerSnapshot = snap;
    const phase = String(snap.phase || "idle");
    const running = Boolean(snap.running);
    const paused = Boolean(snap.paused);
    const formatted = String(snap.formatted || "25:00");
    const progress = Math.max(0, Math.min(100, Number(snap.progress || 0) * 100));

    const clockNode = document.getElementById("timerClock");
    if (clockNode) clockNode.textContent = formatted;

    const phaseBadge = document.getElementById("timerPhaseBadge");
    if (phaseBadge) {
      phaseBadge.classList.remove("focus", "break", "paused");
      if (paused) {
        phaseBadge.textContent = phase === "break" ? "Перерыв · пауза таймера" : "Фокус · пауза таймера";
        phaseBadge.classList.add("paused");
      } else if (phase === "break") {
        phaseBadge.textContent = "Перерыв · фильтр на паузе";
        phaseBadge.classList.add("break");
      } else if (phase === "focus") {
        phaseBadge.textContent = "Фокус активен";
        phaseBadge.classList.add("focus");
      } else {
        phaseBadge.textContent = "Ожидание";
      }
    }

    const sessBadge = document.getElementById("timerSessionsBadge");
    if (sessBadge) {
      sessBadge.textContent = `Сессий: ${Number(snap.completed_focus_sessions || 0)}`;
    }

    const fill = document.getElementById("timerProgressFill");
    if (fill) {
      fill.style.width = `${progress.toFixed(1)}%`;
      fill.classList.toggle("warn", phase === "break");
    }

    const hdrBadge = document.getElementById("headerTimerBadge");
    if (hdrBadge) {
      if (phase === "idle") {
        hdrBadge.classList.add("hidden");
      } else {
        hdrBadge.classList.remove("hidden");
        const prefix = phase === "break" ? "Перерыв" : "Фокус";
        hdrBadge.textContent = `${prefix} ${formatted}`;
      }
    }

    const btnPauseResume = document.getElementById("btnTimerPauseResume");
    if (btnPauseResume) {
      btnPauseResume.disabled = phase === "idle";
      btnPauseResume.textContent = paused ? "Продолжить" : "Пауза";
    }
    const btnStop = document.getElementById("btnTimerStop");
    if (btnStop) {
      btnStop.disabled = phase === "idle";
    }

    if (snap.focus_minutes !== undefined) setFieldIfIdle("cfgTimerFocusMin", snap.focus_minutes);
    if (snap.break_minutes !== undefined) setFieldIfIdle("cfgTimerBreakMin", snap.break_minutes);

    const chkAutoBreak = document.getElementById("chkTimerAutoBreak");
    if (chkAutoBreak && document.activeElement !== chkAutoBreak && snap.auto_start_break !== undefined) {
      chkAutoBreak.checked = Boolean(snap.auto_start_break);
    }
    const chkAutoFocus = document.getElementById("chkTimerAutoFocus");
    if (chkAutoFocus && document.activeElement !== chkAutoFocus && snap.auto_start_focus !== undefined) {
      chkAutoFocus.checked = Boolean(snap.auto_start_focus);
    }
    const chkPauseOnBreak = document.getElementById("chkTimerPauseOnBreak");
    if (chkPauseOnBreak && document.activeElement !== chkPauseOnBreak && snap.pause_filtering_on_break !== undefined) {
      chkPauseOnBreak.checked = Boolean(snap.pause_filtering_on_break);
    }
  }

  function applyNetworkUI(netStatus) {
    netOnline = Boolean(netStatus && netStatus.network_worker_online);
    const ctrl = (netStatus && netStatus.controller) || {};
    const activeMode = String((netStatus && netStatus.active_mode) || ctrl.active_mode || "");
    const isLocal = netOnline && activeMode === "local";
    const quickNetBtn = document.getElementById("btnQuickNet");
    if (quickNetBtn) {
      quickNetBtn.textContent = isLocal ? "Сеть: WinDivert" : netOnline ? "Сеть: Вкл" : "Сеть: Выкл";
      quickNetBtn.classList.toggle("ok-active", netOnline);
    }
    const netBtn = document.getElementById("btnNetToggle");
    if (netBtn) {
      netBtn.textContent = netOnline ? "Выключить перехват" : "Включить перехват";
      netBtn.classList.toggle("danger", netOnline);
      netBtn.classList.toggle("primary", !netOnline);
    }
    const vpns = Array.isArray(netStatus && netStatus.vpn_adapters) ? netStatus.vpn_adapters : [];
    const hasVpn = vpns.length > 0;
    const wdBtn = document.getElementById("btnNetWinDivert");
    if (wdBtn) {
      wdBtn.textContent = isLocal
        ? "WinDivert: Вкл"
        : hasVpn
          ? "WinDivert (конфликт с TUN-VPN)"
          : "WinDivert (в обход расширений)";
      wdBtn.classList.toggle("ok-active", isLocal);
      wdBtn.disabled = isLocal || hasVpn || (netStatus && netStatus.windivert_available === false);
    }
    const spBtn = document.getElementById("btnNetSysProxy");
    const isSysProxy = netOnline && !isLocal;
    if (spBtn) {
      spBtn.textContent = isSysProxy ? "Системный прокси: Вкл" : "Системный прокси";
      spBtn.classList.toggle("ok-active", isSysProxy);
      spBtn.disabled = isSysProxy;
    }
    const vpnTxt = vpns.length
      ? vpns.map((v) => `${v.name} (${v.description})`).join(", ")
      : "активный TUN/VPN не обнаружен";
    const bypassed = Array.isArray(netStatus && netStatus.bypassed_proxy_hosts) ? netStatus.bypassed_proxy_hosts : [];
    const bypassTxt = bypassed.length ? ` · прокси без MITM: ${bypassed.slice(0, 4).join(", ")}` : "";
    const upTxt = ctrl.upstream_proxy ? ` · upstream: ${ctrl.upstream_proxy}` : "";
    const statusNode = document.getElementById("netStatusLine");
    if (statusNode) {
      if (isLocal) {
        statusNode.textContent = `Перехват АКТИВЕН (WinDivert · только 80/443, прокси/VPN в обход${bypassTxt}) · VPN: ${vpnTxt}`;
      } else if (netOnline) {
        statusNode.textContent = `Перехват АКТИВЕН (${ctrl.listen_host || "127.0.0.1"}:${ctrl.listen_port || 8080}${upTxt}) · VPN: ${vpnTxt}`;
      } else {
        statusNode.textContent = `Сетевой прокси выключен · Встроенный фильтр браузера работает напрямую поверх VPN (${vpnTxt})`;
      }
    }
    const ca = (netStatus && netStatus.ca) || {};
    const proxyExts = Array.isArray(netStatus && netStatus.proxy_extensions) ? netStatus.proxy_extensions : [];
    const caNode = document.getElementById("netCaLine");
    if (caNode) {
      const caTxt = ca.windows_current_user_root_trusted
        ? "HTTPS CA: доверен в Windows CurrentUser\\Root"
        : "HTTPS CA: не установлен (установится автоматически при включении)";
      if (isLocal) {
        caNode.textContent = `${caTxt} · HTTP/HTTPS/SOCKS-прокси, DNS и VPN-порты пропускаются напрямую без MITM`;
      } else if (hasVpn && proxyExts.length) {
        caNode.textContent = `${caTxt} · Браузер фильтруется напрямую (экранный слой ZeroNoise поверх VPN и прокси-расширений, без WinDivert)`;
      } else if (proxyExts.length) {
        const names = proxyExts.map((x) => `${x.name} (${x.browser})`).slice(0, 3).join(", ");
        caNode.textContent = `${caTxt} · Прокси-расширение (${names}) обходит 127.0.0.1:8080 — встроенный фильтр браузера работает поверх него`;
      } else {
        caNode.textContent = caTxt;
      }
    }
  }

  function renderBudgetAndFunnel(funnel, budgetData) {
    if (budgetData) lastBudgetSnapshot = budgetData;
    const f = funnel || (lastStatusSnapshot && lastStatusSnapshot.funnel) || {};
    const l0 = (f.l0_local && f.l0_local.total) || 0;
    const l1 = (f.l1_decision && f.l1_decision.total) || 0;
    const l2 = (f.l2_generative && f.l2_generative.total) || 0;
    const fLine = document.getElementById("funnelSummaryLine");
    if (fLine) fLine.textContent = `L0: ${l0} · L1: ${l1} · L2: ${l2}`;

    const u = (budgetData && budgetData.usage) || budgetData || {};
    const cfg = (budgetData && budgetData.config) || {};
    const spent = Number(u.spent_usd || 0);
    const cap = Number(u.daily_budget_usd || 0);
    const pct = Math.max(0, Math.min(100, Number(u.utilization_pct || 0)));
    const localOnly = Boolean(u.local_only_active);

    const bLine = document.getElementById("budgetUsdLine");
    if (bLine) bLine.textContent = `$${spent.toFixed(4)} / $${cap.toFixed(2)}`;
    const fill = document.getElementById("budgetBarFill");
    if (fill) {
      fill.style.width = `${pct}%`;
      fill.classList.toggle("warn", localOnly || pct >= 85);
    }
    const tLine = document.getElementById("budgetTokensLine");
    if (tLine) {
      tLine.textContent = `${u.total_input_tokens || 0} in / ${(u.total_output_tokens || 0) + (u.total_thinking_tokens || 0)} out`;
    }
    const tag = document.getElementById("localOnlyTag");
    if (tag) {
      tag.textContent = localOnly ? "LOCAL ONLY" : "L0+L1";
      tag.classList.toggle("local-only", localOnly);
    }
    if (cfg.daily_budget_usd !== undefined) setFieldIfIdle("cfgDailyUsd", cfg.daily_budget_usd);
    if (cfg.max_vision_crops_per_day !== undefined) setFieldIfIdle("cfgMaxVision", cfg.max_vision_crops_per_day);
  }

  function renderModelsRouter(modelsData) {
    const stagesLine = document.getElementById("pipelineStagesLine");
    const list = document.getElementById("modelsRouterList");
    if (!list) return;
    const stages = Array.isArray(modelsData && modelsData.stages) ? modelsData.stages : [];
    if (stagesLine) {
      stagesLine.textContent = stages.length ? stages.join(" → ") : "—";
    }
    const localEmb = (modelsData && modelsData.local_embedder) || {};
    const embLine = document.getElementById("localEmbedStatusLine");
    const embBtn = document.getElementById("btnDownloadLocalEmbed");
    if (embLine) {
      if (localEmb.ready) {
        embLine.textContent = `Локальный ONNX-эмбеддер: АКТИВЕН (${localEmb.preset || "rubert-tiny2"}, dim=${localEmb.dim || 312}, ${localEmb.onnx_mb || 0} МБ, $0)`;
      } else if (localEmb.runtime_available) {
        embLine.textContent = `Локальный ONNX-эмбеддер: не скачан (${localEmb.preset || "rubert-tiny2"}, ~30 МБ)`;
      } else {
        embLine.textContent = "Локальный ONNX-эмбеддер: нужен onnxruntime + tokenizers";
      }
    }
    if (embBtn) {
      embBtn.classList.toggle("hidden", Boolean(localEmb.ready));
      embBtn.disabled = localEmb.runtime_available === false;
    }

    list.replaceChildren();
    const models = Array.isArray(modelsData && modelsData.models) ? modelsData.models : [];
    if (!models.length) {
      list.appendChild(el("div", "muted", "Модели не зарегистрированы."));
      return;
    }
    for (const m of models) {
      const row = el("div", "list-item");
      const col = el("div", "rule-text-col");
      const head = el("div", "preview-title");
      const kindCls = m.kind === "llm" || m.kind === "decision" ? "messages" : m.kind === "ocr" ? "region" : "";
      head.appendChild(el("span", `scope-pill ${kindCls}`, String(m.kind || "").toUpperCase()));
      const extraTag = m.kind === "ocr" || m.kind === "embedding" ? (m.is_local ? " [local]" : " [cloud]") : "";
      head.appendChild(document.createTextNode(`${m.provider}${extraTag}${m.active ? " (активен)" : ""}`));
      head.appendChild(
        el("span", m.configured ? "scope-pill messages" : "risk-pill", m.configured ? "готов" : m.is_local ? "не скачан" : "нет ключа")
      );
      col.appendChild(head);

      const tel = m.telemetry || {};
      const calls = Number(tel.calls || 0);
      const errs = Number(tel.errors || 0);
      const avgMs = Number(tel.avg_latency_ms || 0);
      const tokIn = Number(tel.total_input_tokens || 0);
      const tokOut = Number(tel.total_output_tokens || 0);
      const parts = [`вызовов: ${calls}`, `ошибок: ${errs}`];
      if (calls > 0) parts.push(`средн.: ${avgMs.toFixed(1)} мс`);
      if (tokIn || tokOut) parts.push(`токены: ${tokIn}/${tokOut}`);
      if (tel.last_error) parts.push(`посл. ошибка: ${String(tel.last_error).slice(0, 80)}`);
      col.appendChild(el("div", "muted", parts.join(" · ")));

      row.appendChild(col);
      list.appendChild(row);
    }
  }

  function defaultScopeForSample(s) {
    const proc = String(s.process_name || "").toLowerCase();
    const titleLow = String(s.window_title || "").toLowerCase();
    const ct = String(s.uia_control_type || "").toLowerCase();
    const area = Number(s.rw || 0) * Number(s.rh || 0);
    if (["telegram.exe", "discord.exe", "whatsapp.exe", "slack.exe", "teams.exe"].includes(proc)) {
      return "messages";
    }
    if (
      ["telegram", "discord", "whatsapp", "slack", "vk", "вконтакте", "youtube", "reddit", "дзен", "лента", "чат", "мессенджер"].some((tok) =>
        titleLow.includes(tok)
      )
    ) {
      return "messages";
    }
    if (["listitem", "list", "dataitem", "document", "scrollview"].includes(ct) || area >= 0.22) {
      return "messages";
    }
    if (["group", "pane"].includes(ct) && Number(s.pixel_w || 0) >= 240 && Number(s.pixel_h || 0) >= 160) {
      return "messages";
    }
    return "region";
  }

  function updateExploreButton() {
    const btn = document.getElementById("btnToggleExplore");
    const quickBtn = document.getElementById("btnQuickExplore");
    const hint = document.getElementById("exploreHintText");
    if (quickBtn) {
      quickBtn.classList.toggle("warn-active", exploreActive);
      quickBtn.textContent = exploreActive ? "Исследование: Вкл" : "Исследование";
    }
    if (!btn) return;
    btn.classList.toggle("warn-active", exploreActive);
    btn.textContent = exploreActive ? "Остановить Alt (Esc)" : "Включить Alt-выбор";
    if (hint) {
      hint.textContent = exploreActive
        ? "Alt активен: зажмите Alt на любом окне, Alt+Колесо — размер, Alt+Клик — добавить в контекст чата"
        : "Зажмите Alt и кликните/обведите блок · Alt+Колесо: размер · затем напишите ИИ ниже";
    }
  }

  function renderExploreSession(snap) {
    exploreSession = snap || null;
    const log = document.getElementById("exploreChatLog");
    const meta = document.getElementById("exploreSessionMeta");
    const btnRollback = document.getElementById("btnExploreRollback");
    if (!log) return;

    const appliedCount = Number((snap && snap.applied_count) || 0);
    if (meta) {
      const sid = (snap && snap.session_id) || "новая";
      meta.textContent = `Сессия ${sid} · применено: ${appliedCount} · контекст правил и Alt-блоков`;
    }
    if (btnRollback) {
      btnRollback.classList.toggle("hidden", appliedCount <= 0);
      btnRollback.textContent = `Откатить (${appliedCount})`;
    }

    log.replaceChildren();
    const msgs = Array.isArray(snap && snap.messages) ? snap.messages : [];
    if (!msgs.length) {
      log.appendChild(
        el(
          "div",
          "muted",
          "Нажмите «Включить Alt-выбор», зажмите Alt и кликните любой блок/сообщение — затем опишите здесь, что нужно убрать или оставить."
        )
      );
      return;
    }

    const stagedById = {};
    for (const stAct of Array.isArray(snap && snap.staged_actions) ? snap.staged_actions : []) {
      if (stAct && stAct.action_id) stagedById[stAct.action_id] = stAct;
    }

    for (const m of msgs) {
      const role = m.role === "user" ? "user" : "assistant";
      const bubble = el("div", `chat-msg ${role}`);
      bubble.appendChild(el("div", "", m.text || ""));

      if (role === "assistant") {
        const metaParts = [];
        if (m.provider) metaParts.push(m.provider);
        if (m.model) metaParts.push(m.model);
        if (m.latency_ms) metaParts.push(`${m.latency_ms} мс`);
        if (metaParts.length) {
          bubble.appendChild(el("div", "chat-meta", metaParts.join(" · ")));
        }

        const actions = Array.isArray(m.proposed_actions) ? m.proposed_actions : [];
        if (actions.length) {
          const actBox = el("div", "chat-actions-list");
          const unappliedIds = [];
          for (const rawAct of actions) {
            const liveAct = stagedById[rawAct.action_id] || rawAct;
            const isApplied = Boolean(liveAct.applied);
            if (!isApplied) unappliedIds.push(liveAct.action_id);
            const aRow = el("div", `chat-action-row${isApplied ? " applied" : ""}`);
            const infoSpan = el("span", "", `[${liveAct.action}] ${liveAct.label}`);
            const applyOne = el("button", isApplied ? "btn-sm ok-active" : "btn-sm primary", isApplied ? "Применено" : "Применить");
            applyOne.type = "button";
            applyOne.disabled = isApplied;
            applyOne.addEventListener("click", withBusy(applyOne, async () => {
              await applyExploreActions([liveAct.action_id]);
            }));
            aRow.append(infoSpan, applyOne);
            actBox.appendChild(aRow);
          }
          if (unappliedIds.length > 1) {
            const btnAll = el("button", "btn-sm primary", `Применить все (${unappliedIds.length})`);
            btnAll.type = "button";
            btnAll.addEventListener("click", withBusy(btnAll, async () => {
              await applyExploreActions(unappliedIds);
            }));
            actBox.appendChild(btnAll);
          }
          bubble.appendChild(actBox);
        }
      }
      log.appendChild(bubble);
    }
    log.scrollTop = log.scrollHeight;
  }

  async function applyExploreActions(actionIds) {
    markLocalAction();
    const res = await api("/api/explore/apply", {
      method: "POST",
      body: JSON.stringify({ action_ids: actionIds }),
    });
    const okCnt = (res.applied || []).length;
    const errCnt = (res.errors || []).length;
    const bannerTxt = errCnt
      ? `Применено: ${okCnt}, ошибок: ${errCnt} (${res.errors[0].error || ""})`
      : `Применено действий: ${okCnt}`;
    showBanner("exploreActionBanner", bannerTxt, errCnt === 0);
    await Promise.all([refreshExploreSession(), refreshRules(), refreshCore()]);
  }

  async function refreshExploreSession() {
    try {
      const snap = await api("/api/explore/session");
      renderExploreSession(snap);
    } catch (_) {}
  }

  function collapseLogEntries(entries) {
    const collapsed = [];
    for (const raw of entries) {
      if (!raw || typeof raw !== "object") continue;
      const lvl = String(raw.level || "INFO").toUpperCase();
      const cat = String(raw.category || "system");
      const msg = String(raw.message || "");
      const norm = normalizeSimText(msg);
      let merged = false;
      const startIdx = Math.max(0, collapsed.length - 8);
      for (let i = collapsed.length - 1; i >= startIdx; i -= 1) {
        const prev = collapsed[i];
        if (prev.level === lvl && prev.category === cat && isHighSim(norm, prev._norm)) {
          prev._count += 1;
          prev.ts = raw.ts || prev.ts;
          merged = true;
          break;
        }
      }
      if (!merged) {
        collapsed.push({
          ...raw,
          level: lvl,
          category: cat,
          message: msg,
          _norm: norm,
          _count: 1,
        });
      }
    }
    return collapsed;
  }

  function createLogRow(entry) {
    const row = el("div", "log-row");
    row.appendChild(el("span", "log-ts", formatTs(entry.ts)));
    const lvl = String(entry.level || "INFO").toUpperCase();
    row.appendChild(el("span", `log-lvl ${lvl}`, lvl));
    row.appendChild(el("span", "log-cat", `[${entry.category || "system"}]`));
    const msgSpan = el("span", "log-msg", entry.message || "");
    if (entry._count && entry._count > 1) {
      msgSpan.appendChild(el("span", "dup-pill", `×${entry._count}`));
    }
    row.appendChild(msgSpan);
    return row;
  }

  function renderLogsList() {
    const box = document.getElementById("liveLogsList");
    if (!box) return;
    box.replaceChildren();
    const filtered = activeLogCategory
      ? cachedLogEntries.filter((e) => e.category === activeLogCategory)
      : cachedLogEntries;
    const deduped = collapseLogEntries(filtered.slice(-250));
    if (!deduped.length) {
      box.appendChild(el("div", "muted", "Логов пока нет."));
      return;
    }
    for (const entry of deduped) {
      box.appendChild(createLogRow(entry));
    }
    box.scrollTop = box.scrollHeight;
  }

  function appendLiveLogEntry(entry) {
    if (!entry || typeof entry !== "object") return;
    cachedLogEntries.push(entry);
    if (cachedLogEntries.length > 400) {
      cachedLogEntries = cachedLogEntries.slice(-250);
    }
    if (activeTab !== "logs") return;
    if (activeLogCategory && entry.category !== activeLogCategory) return;
    const box = document.getElementById("liveLogsList");
    if (!box) return;
    if (box.firstChild && box.firstChild.classList && box.firstChild.classList.contains("muted")) {
      box.replaceChildren();
    }
    const lvl = String(entry.level || "INFO").toUpperCase();
    const cat = String(entry.category || "system");
    const norm = normalizeSimText(entry.message || "");
    const tail = box.lastElementChild;
    if (tail) {
      const tLvl = tail.querySelector(".log-lvl");
      const tCat = tail.querySelector(".log-cat");
      const tMsg = tail.querySelector(".log-msg");
      if (tLvl && tCat && tMsg && tLvl.textContent === lvl && tCat.textContent === `[${cat}]`) {
        const baseText = tMsg.firstChild ? tMsg.firstChild.textContent : tMsg.textContent;
        if (isHighSim(norm, normalizeSimText(baseText))) {
          const prevCount = Number(tail.dataset.dupCount || "1") + 1;
          tail.dataset.dupCount = String(prevCount);
          const tsNode = tail.querySelector(".log-ts");
          if (tsNode) tsNode.textContent = formatTs(entry.ts);
          let pill = tMsg.querySelector(".dup-pill");
          if (!pill) {
            pill = el("span", "dup-pill", `×${prevCount}`);
            tMsg.appendChild(pill);
          } else {
            pill.textContent = `×${prevCount}`;
          }
          box.scrollTop = box.scrollHeight;
          return;
        }
      }
    }
    const row = createLogRow({ ...entry, level: lvl, category: cat, _count: 1 });
    row.dataset.dupCount = "1";
    box.appendChild(row);
    while (box.childNodes.length > 220) {
      box.removeChild(box.firstChild);
    }
    box.scrollTop = box.scrollHeight;
  }

  function renderSamples(samples) {
    cachedSamples = Array.isArray(samples) ? samples : [];
    const list = document.getElementById("samplesList");
    if (!list) return;
    list.replaceChildren();
    document.getElementById("samplesCountBadge").textContent = String(cachedSamples.length);
    if (!cachedSamples.length) {
      list.appendChild(el("div", "muted", "Блоки ещё не выбраны."));
      return;
    }
    for (const s of cachedSamples.slice(0, 24)) {
      if (!sampleScopes[s.id]) {
        sampleScopes[s.id] = defaultScopeForSample(s);
      }
      const curScope = sampleScopes[s.id];
      const card = el("div", "sample-card");
      if (s.crop_b64) {
        const img = document.createElement("img");
        img.className = "sample-thumb";
        img.alt = `${s.process_name}`;
        img.src = `data:image/png;base64,${s.crop_b64}`;
        card.appendChild(img);
      }
      const metaCol = el("div", "sample-meta");
      metaCol.appendChild(el("div", "", `${s.process_name} · ${(s.window_title || "окно").slice(0, 28)}`));
      const label = s.uia_name || s.uia_control_type || "блок";
      metaCol.appendChild(el("div", "muted", `${label} (${s.pixel_w}×${s.pixel_h})`));

      const btnRow = el("div", "btn-row");
      btnRow.append(
        el(
          "span",
          `scope-pill ${curScope === "messages" ? "messages" : "region"}`,
          `#${s.id} · ${curScope === "messages" ? "Сообщения" : "Область"}`
        )
      );
      metaCol.appendChild(btnRow);

      const btnDel = el("button", "btn-sm danger", "×");
      btnDel.type = "button";
      btnDel.addEventListener("click", async () => {
        markLocalAction();
        delete sampleScopes[s.id];
        cachedSamples = cachedSamples.filter((x) => x.id !== s.id);
        renderSamples(cachedSamples);
        try {
          await api(`/api/inspector/samples/${s.id}`, { method: "DELETE" });
        } catch (err) {
          showError(err.message);
          await refreshSamples();
        }
      });
      card.append(metaCol, btnDel);
      list.appendChild(card);
    }
  }

  function buildRuleRow(r) {
    const human = r.human || {};
    const row = el("div", "list-item");
    const textCol = el("div", "rule-text-col");
    const titleRow = el("div", "preview-title");
    const scopeCls = human.scope === "messages"
      ? "messages"
      : human.scope === "region"
        ? "region"
        : human.scope === "allow"
          ? "allow"
          : "";
    titleRow.appendChild(el("span", `scope-pill ${scopeCls}`, human.badge || r.kind));
    const stateTag = r.enabled ? "" : "[на паузе] ";
    titleRow.appendChild(document.createTextNode(`${stateTag}${human.title || `${r.kind} → ${r.value}`}`));
    textCol.appendChild(titleRow);
    if (human.detail) textCol.appendChild(el("div", "muted", human.detail));
    const det = el("details", "rule-raw");
    det.appendChild(el("summary", "", "Техническое правило"));
    det.appendChild(el("code", "", `${r.kind}: ${r.value}`));
    textCol.appendChild(det);

    const acts = el("div", "list-actions");
    const btnToggle = el("button", "btn-sm", r.enabled ? "Пауза" : "Вкл");
    btnToggle.type = "button";
    btnToggle.addEventListener("click", async () => {
      markLocalAction();
      const nextEnabled = !r.enabled;
      cachedRules = cachedRules.map((x) => (x.id === r.id ? { ...x, enabled: nextEnabled } : x));
      renderRules(cachedRules);
      try {
        await api(`/api/rules/${r.id}`, {
          method: "PATCH",
          body: JSON.stringify({ enabled: nextEnabled }),
        });
      } catch (err) {
        showError(err.message);
        await refreshRules();
      }
    });
    const btnDel = el("button", "btn-sm danger", "Удалить");
    btnDel.type = "button";
    btnDel.addEventListener("click", async () => {
      markLocalAction();
      cachedRules = cachedRules.filter((x) => x.id !== r.id);
      renderRules(cachedRules);
      try {
        await api(`/api/rules/${r.id}`, { method: "DELETE" });
      } catch (err) {
        showError(err.message);
        await refreshRules();
      }
    });
    acts.append(btnToggle, btnDel);
    row.append(textCol, acts);
    return row;
  }

  function renderRules(rules) {
    cachedRules = Array.isArray(rules) ? rules : [];
    const exclusionsList = document.getElementById("exclusionsList");
    const exclusionsBadge = document.getElementById("exclusionsCountBadge");
    const list = document.getElementById("rulesList");
    const rulesBadge = document.getElementById("rulesCountBadge");

    const exclusionRules = cachedRules.filter((r) => EXCLUSION_KINDS.has(r.kind));
    const blockingRules = cachedRules.filter((r) => !EXCLUSION_KINDS.has(r.kind));

    if (exclusionsBadge) exclusionsBadge.textContent = String(exclusionRules.length);
    if (exclusionsList) {
      exclusionsList.replaceChildren();
      if (!exclusionRules.length) {
        exclusionsList.appendChild(
          el("div", "muted", "Исключений пока нет. Добавьте ссылку на сайт, домен или приложение (.exe).")
        );
      } else {
        for (const r of exclusionRules) exclusionsList.appendChild(buildRuleRow(r));
      }
    }

    if (!list) return;
    list.replaceChildren();
    if (rulesBadge) rulesBadge.textContent = String(blockingRules.length);

    if (!blockingRules.length) {
      list.appendChild(
        el("div", "muted", "Правил блокировки пока нет. Откройте «Исследование (ИИ)» и опишите или выделите через Alt, что нужно скрыть.")
      );
      return;
    }

    for (const r of blockingRules) {
      list.appendChild(buildRuleRow(r));
    }
  }

  function renderBlockedRecent(data) {
    cachedBlockedItems = Array.isArray(data && data.items) ? data.items : [];
    const list = document.getElementById("fpAuditList");
    if (!list) return;
    list.replaceChildren();
    document.getElementById("fpCountBadge").textContent = String(cachedBlockedItems.length);

    if (!cachedBlockedItems.length) {
      list.appendChild(el("div", "muted", "Пока ничего не заблокировано."));
      return;
    }

    for (const c of cachedBlockedItems.slice(0, 30)) {
      const row = el("div", "list-item");
      const main = el("div", "list-main");
      const head = el("div", "preview-title");
      head.appendChild(el("span", "scope-pill", c.category || c.action || "BLOCK"));
      const appDom = c.app_or_domain || c.source || "ZeroNoise";
      const titleTxt = c.title && c.title !== appDom ? `${appDom}: ${c.title}` : appDom;
      head.appendChild(document.createTextNode(titleTxt));
      if (Number(c.occurrences || 1) > 1) {
        head.appendChild(el("span", "dup-pill", `×${c.occurrences}`));
      }
      main.appendChild(head);

      const metaParts = [formatTs(c.ts)];
      if (c.engine_layer) metaParts.push(c.engine_layer);
      if (c.reason) metaParts.push(c.reason);
      main.appendChild(el("div", "blocked-meta", metaParts.join(" · ")));

      const recheckBox = el("div", "recheck-result hidden");
      main.appendChild(recheckBox);

      const acts = el("div", "list-actions");
      const isDomain = Boolean(appDom && appDom.includes(".") && !appDom.toLowerCase().endsWith(".exe"));
      const bAllow = el("button", "btn-sm primary", "Разрешить");
      bAllow.type = "button";
      bAllow.addEventListener("click", async () => {
        markLocalAction();
        cachedBlockedItems = cachedBlockedItems.filter((x) => x.event_id !== c.event_id);
        renderBlockedRecent({ items: cachedBlockedItems });
        try {
          if (isDomain) {
            await api("/api/rules", {
              method: "POST",
              body: JSON.stringify({
                kind: "allowed_domain",
                value: appDom,
                origin: "user",
                confidence: 1.0,
                reason: "Разрешено из списка блокировок",
              }),
            });
            refreshRules().catch(() => {});
          } else {
            await api("/api/feedback", {
              method: "POST",
              body: JSON.stringify({
                text: c.title || c.reason || appDom,
                app: appDom,
                desired_action: "ALLOW",
              }),
            });
          }
        } catch (err) {
          showError(err.message);
          await refreshBlockedRecent();
        }
      });
      acts.appendChild(bAllow);

      const bRecheck = el("button", "btn-sm", "Перепроверить");
      bRecheck.type = "button";
      bRecheck.addEventListener("click", withBusy(bRecheck, async () => {
        recheckBox.classList.remove("hidden", "block");
        recheckBox.textContent = "Проверка...";
        const res = await api("/api/blocking/test-abstract", {
          method: "POST",
          body: JSON.stringify({
            text: c.title || c.reason || appDom,
            app_or_domain: appDom,
            description: "",
          }),
        });
        recheckBox.classList.remove("hidden", "block");
        if (res.verdict === "BLOCK") recheckBox.classList.add("block");
        const verdictRu = res.verdict === "BLOCK" ? "БЛОК" : "ПРОПУСК";
        const msTxt = res.latency_ms ? ` · ${res.latency_ms} мс` : "";
        recheckBox.textContent = `${verdictRu} [${res.layer}] (${Math.round((res.confidence || 0) * 100)}%)${msTxt}: ${res.reason || res.category}`;
      }));
      acts.appendChild(bRecheck);

      row.append(main, acts);
      list.appendChild(row);
    }
  }

  function renderPolicySummary(status, policy) {
    const box = document.getElementById("policySummaryBox");
    if (!box) return;
    const promptTxt = String((policy && policy.custom_prompt) || "").trim();
    const cats = Array.isArray(policy && policy.blocked_categories) ? policy.blocked_categories : [];
    const allowed = Array.isArray(policy && policy.allowed_topics) ? policy.allowed_topics : [];
    const sem = (status && status.semantic_memory) || {};
    const vecTotal = Number(sem.total_vectors || 0);
    if (!promptTxt && !cats.length && !allowed.length && vecTotal <= 0) {
      box.replaceChildren();
      box.classList.add("hidden");
      return;
    }
    box.replaceChildren();
    box.classList.remove("hidden", "err-banner");
    box.classList.add("ok-banner");
    if (promptTxt) {
      box.appendChild(el("div", "", `Инструкция ИИ: ${promptTxt}`));
    }
    const meta = [];
    if (cats.length) meta.push(`Категории блока: ${cats.slice(0, 8).join(", ")}${cats.length > 8 ? "…" : ""}`);
    if (allowed.length) meta.push(`Разрешено: ${allowed.slice(0, 6).join(", ")}${allowed.length > 6 ? "…" : ""}`);
    meta.push(`Эмбеддингов в памяти: ${vecTotal} (dim=${sem.dim || 0})`);
    box.appendChild(el("div", "muted", meta.join(" · ")));
  }

  function renderKeyTestResult(data) {
    const box = document.getElementById("engineKeyTestBox");
    if (!box) return;
    box.replaceChildren();
    box.classList.remove("hidden", "ok-banner", "err-banner");
    if (data && data.valid) {
      box.classList.add("ok-banner");
      box.appendChild(
        el("div", "", `Ключ ${data.provider} (${data.key_masked}) РАБОТАЕТ · ${data.latency_ms} мс · моделей: ${data.models_count || 0}`)
      );
      if (data.had_extra_quotes) {
        box.appendChild(el("div", "muted", "Лишние кавычки вокруг ключа очищены."));
      }
    } else {
      box.classList.add("err-banner");
      box.appendChild(
        el("div", "", `Проверка ${data.provider || ""} провалилась (HTTP ${data.status_code || 0}): ${data.error || "Ключ невалиден"}`)
      );
    }
  }

  async function runKeyTest(overrideKey = "") {
    const provider = document.getElementById("cfgKeyProvider").value;
    const data = await api("/api/secrets/test-engine-key", {
      method: "POST",
      body: JSON.stringify({ provider, api_key: (overrideKey || "").trim() }),
    });
    renderKeyTestResult(data);
  }

  async function refreshCore(opts = {}) {
    if (coreRefreshController) {
      try {
        coreRefreshController.abort();
      } catch (_) {}
    }
    const reqSeq = ++coreRefreshSeq;
    const reqEpoch = coreStateEpoch;
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    coreRefreshController = controller;
    const reqOpts = controller ? { signal: controller.signal } : {};

    try {
      const [status, policy, winCfg] = await Promise.all([
        api("/api/status", reqOpts),
        api("/api/policy", reqOpts),
        api("/api/windows/config", reqOpts),
      ]);
      if (reqSeq !== coreRefreshSeq || reqEpoch !== coreStateEpoch || coreMutationInFlight > 0) {
        return;
      }
      if (!opts || opts.clearError !== false) {
        showError("");
      }
      document.getElementById("hubDot").classList.add("online");
      lastStatusSnapshot = status;
      lastPolicySnapshot = policy;
      currentMode = status.mode || policy.mode || "focus";
      currentCensorMode = status.censorship_mode || policy.censorship_mode || "strict_hide";
      renderHeaderState();
      applyWindowsConfigUI(winCfg);
      applyAgentConfigUI(status.agent || {});
      if (status.timer) renderTimerUI(status.timer);

      const enginesList = status.engines || [];
      const googleInfo = enginesList.find((e) => e.provider === "google");
      const oaiInfo = enginesList.find((e) => e.provider === "openai_compat");
      const gTxt = googleInfo && googleInfo.configured ? `google: ${googleInfo.key_masked}` : "google: нет ключа";
      const oTxt = oaiInfo && oaiInfo.configured ? `openai: ${oaiInfo.key_masked || "ok"}` : "openai: нет";
      document.getElementById("engineKeysStatus").textContent = `${gTxt} · ${oTxt}`;

      const activeEngine = policy.active_engine || "google";
      setFieldIfIdle("cfgActiveEngine", activeEngine);
      const prof = (policy.engines || {})[activeEngine] || {};
      setFieldIfIdle("cfgDecisionModel", prof.decision_model || "");
      setFieldIfIdle("cfgTextModel", prof.text_model || "");
      setFieldIfIdle("cfgVisionModel", prof.vision_model || "");
      setFieldIfIdle("cfgEmbedModel", prof.embed_model || "");
      setFieldIfIdle("cfgThinkingLevel", prof.thinking_level || "MINIMAL");
      renderPolicySummary(status, policy);
      renderBudgetAndFunnel(status.funnel, lastBudgetSnapshot);
    } catch (err) {
      if ((err && err.name === "AbortError") || reqSeq !== coreRefreshSeq || reqEpoch !== coreStateEpoch) {
        return;
      }
      throw err;
    } finally {
      if (coreRefreshController === controller) {
        coreRefreshController = null;
      }
    }
  }

  async function mutatePolicyState(patch, optimisticFn, rollbackFn) {
    markLocalAction();
    const mutSeq = ++coreMutationSeq;
    coreMutationInFlight += 1;
    invalidateCoreRefresh();
    if (typeof optimisticFn === "function") optimisticFn();
    renderHeaderState();

    let failedLatest = false;
    try {
      const updated = await api("/api/policy", {
        method: "PUT",
        body: JSON.stringify(patch),
      });
      if (mutSeq === coreMutationSeq && updated && typeof updated === "object") {
        lastPolicySnapshot = updated;
        if (updated.mode) currentMode = String(updated.mode);
        if (updated.censorship_mode) currentCensorMode = String(updated.censorship_mode);
        if (lastStatusSnapshot && typeof lastStatusSnapshot === "object") {
          lastStatusSnapshot = {
            ...lastStatusSnapshot,
            mode: currentMode,
            censorship_mode: currentCensorMode,
          };
        }
        renderHeaderState();
      }
    } catch (err) {
      failedLatest = mutSeq === coreMutationSeq;
      if (failedLatest) {
        if (typeof rollbackFn === "function") rollbackFn();
        renderHeaderState();
        showError(err && err.message ? err.message : String(err));
      }
    } finally {
      coreMutationInFlight = Math.max(0, coreMutationInFlight - 1);
    }
    if (failedLatest) {
      refreshCore({ clearError: false }).catch(() => {});
    }
  }

  async function refreshRules() {
    const rules = await api("/api/rules");
    renderRules(rules.rules || []);
  }

  async function refreshTimer() {
    try {
      const snap = await api("/api/timer");
      renderTimerUI(snap);
    } catch (_) {}
  }

  async function refreshSamples() {
    const metaData = await api("/api/inspector/samples?limit=30&include_crop=false");
    const rows = Array.isArray(metaData && metaData.samples) ? metaData.samples : [];
    const hasUncached = rows.some((s) => !sampleCropCache.has(s.id));
    if (hasUncached && rows.length) {
      const fullData = await api("/api/inspector/samples?limit=30&include_crop=true");
      const fullRows = Array.isArray(fullData && fullData.samples) ? fullData.samples : [];
      for (const s of fullRows) {
        if (s.crop_b64) sampleCropCache.set(s.id, s.crop_b64);
      }
      renderSamples(fullRows);
      return;
    }
    const merged = rows.map((s) => ({ ...s, crop_b64: sampleCropCache.get(s.id) || "" }));
    renderSamples(merged);
  }

  async function refreshBlockedRecent() {
    const data = await api("/api/blocked/recent?limit=40&dedup=true");
    renderBlockedRecent(data);
  }

  async function refreshNetwork() {
    const netStatus = await api("/api/network/status");
    applyNetworkUI(netStatus);
  }

  async function refreshLogs() {
    const logsData = await api("/api/logs?limit=220");
    cachedLogEntries = Array.isArray(logsData.entries) ? logsData.entries : [];
    renderLogsList();
  }

  async function refreshBudgetAndRuntime() {
    const [budget, runtimeData, modelsData] = await Promise.all([
      api("/api/budget"),
      api("/api/runtime"),
      api("/api/models"),
    ]);
    renderBudgetAndFunnel(lastStatusSnapshot && lastStatusSnapshot.funnel, budget);
    renderModelsRouter(modelsData);
    renderHeaderState();
    const rt = (runtimeData && runtimeData.runtime) || {};
    setFieldIfIdle("cfgOpenaiBaseUrl", rt.openai_base_url || "");
  }

  async function refreshAll() {
    if (refreshInFlight) return;
    refreshInFlight = true;
    try {
      await Promise.all([
        refreshCore(),
        refreshRules(),
        refreshSamples(),
        refreshExploreSession(),
        refreshBlockedRecent(),
        refreshNetwork(),
        refreshBudgetAndRuntime(),
        refreshTimer(),
      ]);
      if (activeTab === "logs") {
        await refreshLogs();
      }
    } catch (err) {
      document.getElementById("hubDot").classList.remove("online");
      showError(err.message);
    } finally {
      refreshInFlight = false;
    }
  }

  function switchTab(tab) {
    activeTab = tab;
    const map = {
      blocking: ["tabBtnBlocking", "tabBlocking"],
      explore: ["tabBtnExplore", "tabExplore"],
      logs: ["tabBtnLogs", "tabLogs"],
      settings: ["tabBtnSettings", "tabSettings"],
    };
    for (const [k, [btnId, paneId]] of Object.entries(map)) {
      const btn = document.getElementById(btnId);
      const pane = document.getElementById(paneId);
      if (btn) btn.classList.toggle("active", k === tab);
      if (pane) pane.classList.toggle("active", k === tab);
    }
    if (tab === "blocking") {
      Promise.all([refreshCore(), refreshRules()]).catch((e) => showError(e.message));
    } else if (tab === "explore") {
      Promise.all([refreshSamples(), refreshExploreSession()]).catch((e) => showError(e.message));
    } else if (tab === "logs") {
      Promise.all([refreshLogs(), refreshBlockedRecent(), refreshNetwork()]).catch((e) => showError(e.message));
    } else if (tab === "settings") {
      refreshBudgetAndRuntime().catch((e) => showError(e.message));
    }
  }

  function scheduleStateReconcile() {
    scheduleScoped("reconcile", () => Promise.all([refreshCore(), refreshNetwork()]), 250);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      scheduleStateReconcile();
    }
  });
  window.addEventListener("focus", scheduleStateReconcile);

  function connectHubWs() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const url = `${proto}://${location.host}/ws/hub?worker=shell_ui&role=shell&topics=*&token=${encodeURIComponent(TOKEN)}`;
    ws = new WebSocket(url);
    ws.onopen = () => {
      const dot = document.getElementById("hubDot");
      if (dot) dot.classList.add("online");
      if (wsHbTimer) clearInterval(wsHbTimer);
      wsHbTimer = setInterval(() => {
        if (ws && ws.readyState === WebSocket.OPEN) {
          try {
            ws.send(JSON.stringify({ type: "heartbeat", payload: {} }));
          } catch (_) {}
        }
      }, 20000);
      if (wsConnectedOnce) {
        refreshAll();
      }
      wsConnectedOnce = true;
    };
    ws.onmessage = (ev) => {
      let msg = null;
      try {
        msg = JSON.parse(ev.data);
      } catch (_) {}
      if (!msg || !msg.type) return;
      const etype = String(msg.type);
      const payload = msg.payload && typeof msg.payload === "object" ? msg.payload : {};

      if (etype === "hub.snapshot" || etype === "worker.heartbeat" || etype === "window.changed") return;
      if (etype === "log.entry") {
        appendLiveLogEntry(payload);
        return;
      }
      if (etype === "inspector.start") {
        exploreActive = true;
        updateExploreButton();
        if (activeTab !== "explore") switchTab("explore");
        return;
      }
      if (etype === "inspector.stopped") {
        exploreActive = false;
        updateExploreButton();
        scheduleScoped("samples", refreshSamples, 120);
        return;
      }
      if (etype === "inspector.sample_added") {
        scheduleScoped("samples", refreshSamples, 120);
        return;
      }
      if (etype === "worker.registered" || etype === "worker.offline") {
        if (String(payload.worker_id || "") === "network_mitm") {
          scheduleScoped("network", refreshNetwork, 80);
        }
        return;
      }
      if (etype === "semantic.updated") {
        if (lastStatusSnapshot && typeof lastStatusSnapshot === "object") {
          lastStatusSnapshot = { ...lastStatusSnapshot, semantic_memory: payload };
          renderPolicySummary(lastStatusSnapshot, lastPolicySnapshot);
        }
        scheduleScoped("core", refreshCore, 180);
        return;
      }
      if (etype === "policy.updated") {
        const isRemote = Date.now() >= recentLocalActionUntil;
        if (coreMutationInFlight === 0) {
          invalidateCoreRefresh();
          if (payload.mode || payload.censorship_mode) {
            if (payload.mode) currentMode = String(payload.mode);
            if (payload.censorship_mode) currentCensorMode = String(payload.censorship_mode);
            if (lastStatusSnapshot && typeof lastStatusSnapshot === "object") {
              lastStatusSnapshot = {
                ...lastStatusSnapshot,
                mode: currentMode,
                censorship_mode: currentCensorMode,
              };
            }
            if (lastPolicySnapshot && typeof lastPolicySnapshot === "object") {
              lastPolicySnapshot = {
                ...lastPolicySnapshot,
                mode: currentMode,
                censorship_mode: currentCensorMode,
              };
            }
            renderHeaderState();
          }
          scheduleScoped("core", refreshCore, isRemote ? 150 : 450);
        }
        return;
      }
      if (etype === "config.updated") {
        if (Date.now() >= recentLocalActionUntil && payload.section === "windows" && payload.config) {
          applyWindowsConfigUI(payload.config);
        } else if (payload.section === "runtime") {
          scheduleScoped("budget_rt", refreshBudgetAndRuntime, 200);
        }
        return;
      }
      if (etype === "agent.config_updated") {
        if (Date.now() >= recentLocalActionUntil) {
          applyAgentConfigUI(payload);
        }
        return;
      }
      if (etype === "timer.updated" || etype === "timer.phase_changed") {
        renderTimerUI(payload);
        return;
      }
      if (etype === "budget.updated") {
        renderBudgetAndFunnel(null, { usage: payload });
        renderHeaderState();
        return;
      }
      if (etype === "rules.updated") {
        const isRemote = Date.now() >= recentLocalActionUntil;
        if (isRemote) {
          scheduleScoped("rules", refreshRules, 150);
        }
        scheduleScoped("core", refreshCore, isRemote ? 180 : 450);
        return;
      }
      if (etype === "decision.blocked" || etype === "event.blocked") {
        if (activeTab === "logs") {
          scheduleScoped("blocked_recent", refreshBlockedRecent, 320);
        }
        scheduleScoped("core", refreshCore, 450);
        return;
      }
      if (etype.startsWith("network.")) {
        scheduleScoped("network", refreshNetwork, 80);
      }
    };
    ws.onclose = () => {
      if (wsHbTimer) {
        clearInterval(wsHbTimer);
        wsHbTimer = null;
      }
      const dot = document.getElementById("hubDot");
      if (dot) dot.classList.remove("online");
      setTimeout(connectHubWs, 2500);
    };
  }

  async function toggleExploreMode({ openTab = false } = {}) {
    markLocalAction();
    const next = !exploreActive;
    exploreActive = next;
    updateExploreButton();
    if (next && openTab) {
      switchTab("explore");
    }
    try {
      await api(next ? "/api/inspector/session/start" : "/api/inspector/session/stop", { method: "POST" });
    } catch (err) {
      exploreActive = !next;
      updateExploreButton();
      showError(err.message);
    }
  }

  async function toggleNetwork() {
    markLocalAction();
    showError("");
    const wasOnline = netOnline;
    const statusNode = document.getElementById("netStatusLine");
    if (!wasOnline && statusNode) {
      statusNode.textContent = "Запуск перехвата (если откроется окно UAC — подтвердите WinDivert)...";
    }
    try {
      if (wasOnline) {
        await api("/api/network/stop", { method: "POST" });
      } else {
        const res = await api("/api/network/start", { method: "POST" });
        if (!res.started && res.error) {
          showError(res.error);
        } else if (res.fallback_from === "local" && res.fallback_reason) {
          showError(`WinDivert не запущен (${res.fallback_reason}) — включён системный прокси 127.0.0.1:8080`);
        }
      }
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    } finally {
      await refreshNetwork();
    }
  }

  async function startWinDivert() {
    markLocalAction();
    showError("");
    const statusNode = document.getElementById("netStatusLine");
    if (statusNode) {
      statusNode.textContent = "Подтвердите окно UAC для перехвата браузеров на уровне ядра (WinDivert)...";
    }
    try {
      const res = await api("/api/network/start-uac", { method: "POST" });
      if (!res.started && res.error) {
        showError(res.error);
      }
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    } finally {
      await refreshNetwork();
    }
  }

  async function startSysProxy() {
    markLocalAction();
    showError("");
    const statusNode = document.getElementById("netStatusLine");
    if (statusNode) {
      statusNode.textContent = "Запуск системного прокси 127.0.0.1:8080 (без драйвера WinDivert)...";
    }
    try {
      const res = await api("/api/network/start", {
        method: "POST",
        body: JSON.stringify({ mode: "system_proxy" }),
      });
      if (!res.started && res.error) {
        showError(res.error);
      }
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    } finally {
      await refreshNetwork();
    }
  }

  document.getElementById("tabBtnBlocking").addEventListener("click", () => switchTab("blocking"));
  document.getElementById("tabBtnExplore").addEventListener("click", () => switchTab("explore"));
  document.getElementById("tabBtnLogs").addEventListener("click", () => switchTab("logs"));
  document.getElementById("tabBtnSettings").addEventListener("click", () => switchTab("settings"));
  document.getElementById("btnQuickExplore").addEventListener("click", () => toggleExploreMode({ openTab: true }));

  document.getElementById("btnTogglePause").addEventListener("click", async () => {
    const prevMode = currentMode;
    const nextMode = currentMode === "paused" ? "focus" : "paused";
    await mutatePolicyState(
      { mode: nextMode },
      () => { currentMode = nextMode; },
      () => { currentMode = prevMode; }
    );
  });

  document.getElementById("modeSelect").addEventListener("change", async (e) => {
    const prevMode = currentMode;
    const nextMode = e.target.value;
    await mutatePolicyState(
      { mode: nextMode },
      () => { currentMode = nextMode; },
      () => { currentMode = prevMode; }
    );
  });

  document.getElementById("btnQuickNet").addEventListener("click", toggleNetwork);
  document.getElementById("btnNetToggle").addEventListener("click", toggleNetwork);
  const btnNetWinDivert = document.getElementById("btnNetWinDivert");
  if (btnNetWinDivert) {
    btnNetWinDivert.addEventListener("click", withBusy(btnNetWinDivert, startWinDivert));
  }
  const btnNetSysProxy = document.getElementById("btnNetSysProxy");
  if (btnNetSysProxy) {
    btnNetSysProxy.addEventListener("click", withBusy(btnNetSysProxy, startSysProxy));
  }

  document.getElementById("btnCollapseDrawer").addEventListener("click", async () => {
    markLocalAction();
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "drawer.toggle", payload: { open: false } }));
    }
    await api("/api/agent/config", { method: "PUT", body: JSON.stringify({ drawer_open: false }) });
  });

  for (const [btnId, cenMode] of [
    ["cenOff", "off"],
    ["cenBlur", "soft_blur"],
    ["cenHide", "strict_hide"],
    ["cenFull", "focus_full"],
  ]) {
    document.getElementById(btnId).addEventListener("click", async () => {
      const prev = currentCensorMode;
      await mutatePolicyState(
        { censorship_mode: cenMode },
        () => { currentCensorMode = cenMode; },
        () => { currentCensorMode = prev; }
      );
    });
  }

  let opacityPushTimer = null;
  const slider = document.getElementById("maskOpacitySlider");
  const pushOpacity = () => {
    markLocalAction();
    invalidateCoreRefresh();
    return api("/api/windows/config", {
      method: "PUT",
      body: JSON.stringify({ mask_opacity: Number(slider.value) / 100.0 }),
    }).catch((e) => showError(e.message));
  };
  slider.addEventListener("input", () => {
    document.getElementById("maskOpacityVal").textContent = `${slider.value}%`;
    if (opacityPushTimer) clearTimeout(opacityPushTimer);
    opacityPushTimer = setTimeout(() => {
      opacityPushTimer = null;
      pushOpacity();
    }, 110);
  });
  slider.addEventListener("change", () => {
    if (opacityPushTimer) {
      clearTimeout(opacityPushTimer);
      opacityPushTimer = null;
    }
    pushOpacity();
  });

  let darkPushTimer = null;
  const darkSlider = document.getElementById("maskDarknessSlider");
  const pushDarkness = () => {
    markLocalAction();
    invalidateCoreRefresh();
    return api("/api/windows/config", {
      method: "PUT",
      body: JSON.stringify({ mask_darkness: Number(darkSlider.value) / 100.0 }),
    }).catch((e) => showError(e.message));
  };
  darkSlider.addEventListener("input", () => {
    document.getElementById("maskDarknessVal").textContent = `${darkSlider.value}%`;
    if (darkPushTimer) clearTimeout(darkPushTimer);
    darkPushTimer = setTimeout(() => {
      darkPushTimer = null;
      pushDarkness();
    }, 110);
  });
  darkSlider.addEventListener("change", () => {
    if (darkPushTimer) {
      clearTimeout(darkPushTimer);
      darkPushTimer = null;
    }
    pushDarkness();
  });

  const maskPhotoInput = document.getElementById("maskPhotoInput");
  document.getElementById("btnPickMaskPhoto").addEventListener("click", () => {
    maskPhotoInput.click();
  });

  function convertImageFileToPngBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("Не удалось прочитать файл"));
      reader.onload = () => {
        const img = new Image();
        img.onerror = () => reject(new Error("Неподдерживаемый формат изображения"));
        img.onload = () => {
          const maxEdge = 720;
          const scale = Math.min(1, maxEdge / Math.max(img.width || 1, img.height || 1));
          const cw = Math.max(16, Math.round((img.width || 16) * scale));
          const ch = Math.max(16, Math.round((img.height || 16) * scale));
          const canvas = document.createElement("canvas");
          canvas.width = cw;
          canvas.height = ch;
          const ctx = canvas.getContext("2d");
          if (!ctx) {
            reject(new Error("Canvas недоступен"));
            return;
          }
          ctx.drawImage(img, 0, 0, cw, ch);
          const dataUrl = canvas.toDataURL("image/png");
          const b64 = dataUrl.includes(",") ? dataUrl.split(",")[1] : dataUrl;
          resolve(b64);
        };
        img.src = String(reader.result || "");
      };
      reader.readAsDataURL(file);
    });
  }

  maskPhotoInput.addEventListener("change", async () => {
    const file = maskPhotoInput.files && maskPhotoInput.files[0];
    if (!file) return;
    markLocalAction(800);
    invalidateCoreRefresh();
    showError("");
    try {
      const b64 = await convertImageFileToPngBase64(file);
      loadedMaskPhotoSig = null;
      const res = await api("/api/windows/mask-image", {
        method: "POST",
        body: JSON.stringify({ image_b64: b64, filename: file.name || "frame.png" }),
      });
      maskPhotoInput.value = "";
      applyWindowsConfigUI({
        mask_opacity: Number(slider.value) / 100.0,
        mask_darkness: Number(darkSlider.value) / 100.0,
        mask_image_enabled: Boolean(res.enabled),
        mask_image_name: res.filename || file.name,
        mask_image_rev: Date.now(),
      });
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("chkMaskPhotoEnabled").addEventListener("change", async (e) => {
    markLocalAction();
    invalidateCoreRefresh();
    const enabled = Boolean(e.target.checked);
    try {
      const updated = await api("/api/windows/config", {
        method: "PUT",
        body: JSON.stringify({ mask_image_enabled: enabled }),
      });
      applyWindowsConfigUI(updated);
    } catch (err) {
      e.target.checked = !enabled;
      showError(err.message);
    }
  });

  document.getElementById("btnClearMaskPhoto").addEventListener("click", async () => {
    markLocalAction();
    invalidateCoreRefresh();
    loadedMaskPhotoSig = "";
    applyWindowsConfigUI({
      mask_opacity: Number(slider.value) / 100.0,
      mask_darkness: Number(darkSlider.value) / 100.0,
      mask_image_enabled: false,
      mask_image_name: "",
    });
    await api("/api/windows/mask-image", { method: "DELETE" });
  });

  const btnOpenExploreFromBlocking = document.getElementById("btnOpenExploreFromBlocking");
  if (btnOpenExploreFromBlocking) {
    btnOpenExploreFromBlocking.addEventListener("click", () => {
      switchTab("explore");
      const inp = document.getElementById("exploreChatInput");
      if (inp) inp.focus();
    });
  }

  document.getElementById("btnToggleExplore").addEventListener("click", () => toggleExploreMode({ openTab: false }));

  document.getElementById("btnClearSamples").addEventListener("click", async () => {
    markLocalAction();
    sampleScopes = {};
    sampleCropCache.clear();
    renderSamples([]);
    await api("/api/inspector/samples", { method: "DELETE" });
  });

  const btnExploreSend = document.getElementById("btnExploreSend");
  const exploreChatInput = document.getElementById("exploreChatInput");
  const sendExploreMessage = withBusy(btnExploreSend, async () => {
    const msg = (exploreChatInput && exploreChatInput.value || "").trim();
    if (!msg) return;
    exploreChatInput.value = "";
    await api("/api/explore/chat", {
      method: "POST",
      body: JSON.stringify({ message: msg, include_images: true }),
    });
    await refreshExploreSession();
  });
  if (btnExploreSend) {
    btnExploreSend.addEventListener("click", sendExploreMessage);
  }
  if (exploreChatInput) {
    exploreChatInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        sendExploreMessage();
      }
    });
  }

  const btnExploreReset = document.getElementById("btnExploreReset");
  if (btnExploreReset) {
    btnExploreReset.addEventListener("click", withBusy(btnExploreReset, async () => {
      const snap = await api("/api/explore/session/reset", {
        method: "POST",
        body: JSON.stringify({ clear_samples: false }),
      });
      const ban = document.getElementById("exploreActionBanner");
      if (ban) ban.classList.add("hidden");
      renderExploreSession(snap);
    }));
  }

  const btnExploreRollback = document.getElementById("btnExploreRollback");
  if (btnExploreRollback) {
    btnExploreRollback.addEventListener("click", withBusy(btnExploreRollback, async () => {
      markLocalAction();
      invalidateCoreRefresh();
      const res = await api("/api/explore/rollback", { method: "POST" });
      showBanner("exploreActionBanner", `Откачено изменений сессии: ${res.rolled_back || 0}`, true);
      await Promise.all([refreshExploreSession(), refreshRules(), refreshCore()]);
    }));
  }

  const btnDownloadLocalEmbed = document.getElementById("btnDownloadLocalEmbed");
  if (btnDownloadLocalEmbed) {
    btnDownloadLocalEmbed.addEventListener("click", withBusy(btnDownloadLocalEmbed, async () => {
      const line = document.getElementById("localEmbedStatusLine");
      if (line) line.textContent = "Скачивание локальной ONNX-модели (rubert-tiny2)...";
      const res = await api("/api/models/local-embed/download", { method: "POST" });
      if (!res.ok) {
        showError(res.error || "Не удалось скачать локальный эмбеддер");
      }
      await Promise.all([refreshBudgetAndRuntime(), refreshCore()]);
    }));
  }

  function formatPhrasePreview(text, maxLen = 120) {
    const clean = String(text || "").replace(/\s+/g, " ").trim();
    return clean.length > maxLen ? `${clean.slice(0, maxLen - 1)}…` : clean;
  }

  const btnTestAbstract = document.getElementById("btnTestAbstract");
  const abstractTestInput = document.getElementById("abstractTestInput");

  async function runAbstractTest() {
    const txt = (abstractTestInput && abstractTestInput.value || "").trim();
    if (!txt) return;
    const resBox = document.getElementById("abstractTestResult");
    const reqSeq = ++abstractTestSeq;
    if (abstractTestController) {
      try {
        abstractTestController.abort();
      } catch (_) {}
    }
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    abstractTestController = controller;

    showError("");
    if (btnTestAbstract) {
      btnTestAbstract.textContent = "Проверка...";
      btnTestAbstract.setAttribute("aria-busy", "true");
    }
    if (resBox) {
      resBox.replaceChildren();
      resBox.classList.remove("hidden", "ok-banner", "err-banner");
      resBox.classList.add("pending-banner");
      resBox.dataset.state = "pending";
      resBox.dataset.reqSeq = String(reqSeq);
      resBox.setAttribute("aria-busy", "true");
      resBox.appendChild(el("div", "", `Проверка: «${formatPhrasePreview(txt)}»...`));
      resBox.appendChild(el("div", "muted", "Ожидание ответа классификатора (L0 → L1 → L2)..."));
    }

    try {
      const res = await api("/api/blocking/test-abstract", {
        method: "POST",
        body: JSON.stringify({
          text: txt,
          description: "",
        }),
        signal: controller ? controller.signal : undefined,
      });
      if (reqSeq !== abstractTestSeq) return;
      if (resBox) {
        resBox.replaceChildren();
        resBox.classList.remove("hidden", "pending-banner", "ok-banner", "err-banner");
        resBox.classList.add(res.verdict === "BLOCK" ? "err-banner" : "ok-banner");
        resBox.dataset.state = "done";
        resBox.dataset.reqSeq = String(reqSeq);
        resBox.removeAttribute("aria-busy");
        const label = res.verdict === "BLOCK" ? "БУДЕТ ЗАБЛОКИРОВАНО" : "ПРОПУЩЕНО";
        const msTxt = res.latency_ms ? ` · ${res.latency_ms} мс` : "";
        resBox.appendChild(
          el("div", "", `${label} [${res.layer}] · категория: ${res.category} (${Math.round((res.confidence || 0) * 100)}%)${msTxt}`)
        );
        resBox.appendChild(el("div", "muted", `Фраза: «${formatPhrasePreview(res.text || txt)}»`));
        if (res.reason) {
          resBox.appendChild(el("div", "muted", res.reason));
        }
      }
    } catch (err) {
      if (reqSeq !== abstractTestSeq || (err && err.name === "AbortError")) return;
      const msg = err && err.message ? err.message : String(err);
      if (resBox) {
        resBox.replaceChildren();
        resBox.classList.remove("hidden", "pending-banner", "ok-banner");
        resBox.classList.add("err-banner");
        resBox.dataset.state = "error";
        resBox.dataset.reqSeq = String(reqSeq);
        resBox.removeAttribute("aria-busy");
        resBox.appendChild(el("div", "", `Ошибка проверки: ${msg}`));
      }
      showError(msg);
    } finally {
      if (reqSeq === abstractTestSeq) {
        if (abstractTestController === controller) {
          abstractTestController = null;
        }
        if (btnTestAbstract) {
          btnTestAbstract.textContent = "Проверить";
          btnTestAbstract.removeAttribute("aria-busy");
        }
      }
    }
  }

  if (btnTestAbstract) {
    btnTestAbstract.addEventListener("click", () => {
      runAbstractTest();
    });
  }
  if (abstractTestInput) {
    abstractTestInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        runAbstractTest();
      }
    });
  }

  async function runFullReset() {
    const ok = window.confirm(
      "Выполнить полный сброс? Будут удалены ВСЕ правила, эмбеддинги, промпт ИИ, выделенные блоки, кэш и история блокировок. API-ключи и сертификат сохранятся."
    );
    if (!ok) return;
    markLocalAction(1200);
    const res = await api("/api/system/full-reset", { method: "POST" });
    sampleScopes = {};
    sampleCropCache.clear();
    cachedRules = [];
    cachedSamples = [];
    cachedBlockedItems = [];
    cachedLogEntries = [];
    renderRules([]);
    renderSamples([]);
    renderBlockedRecent({ items: [] });
    renderLogsList();
    abstractTestSeq += 1;
    if (abstractTestController) {
      try {
        abstractTestController.abort();
      } catch (_) {}
      abstractTestController = null;
    }
    if (btnTestAbstract) {
      btnTestAbstract.textContent = "Проверить";
      btnTestAbstract.removeAttribute("aria-busy");
    }
    const absRes = document.getElementById("abstractTestResult");
    if (absRes) {
      absRes.replaceChildren();
      absRes.classList.remove("pending-banner", "ok-banner", "err-banner");
      absRes.classList.add("hidden");
      absRes.removeAttribute("aria-busy");
      delete absRes.dataset.state;
    }
    const expBan = document.getElementById("exploreActionBanner");
    if (expBan) expBan.classList.add("hidden");
    await refreshAll();
    showBanner(
      "policySummaryBox",
      `Полный сброс выполнен: удалено правил ${res.rules_cleared || 0}, векторов ${res.vectors_cleared || 0}, событий ${res.events_cleared || 0}.`,
      true
    );
  }

  const btnFullReset = document.getElementById("btnFullReset");
  if (btnFullReset) {
    btnFullReset.addEventListener("click", withBusy(btnFullReset, runFullReset));
  }
  const btnFullResetSettings = document.getElementById("btnFullResetSettings");
  if (btnFullResetSettings) {
    btnFullResetSettings.addEventListener("click", withBusy(btnFullResetSettings, runFullReset));
  }

  document.getElementById("btnClearAllRules").addEventListener("click", async () => {
    markLocalAction();
    renderRules([]);
    await api("/api/rules", { method: "DELETE" });
  });

  document.getElementById("btnRefreshBlocked").addEventListener("click", () => {
    refreshBlockedRecent().catch((e) => showError(e.message));
  });

  document.getElementById("btnNetCaInstall").addEventListener("click", async () => {
    const res = await api("/api/network/ca/install", { method: "POST" });
    if (!res.installed) showError(res.error || res.stderr || "Не удалось установить HTTPS CA.");
    await refreshNetwork();
  });

  document.getElementById("btnNetCaRemove").addEventListener("click", async () => {
    await api("/api/network/ca/remove", { method: "POST" });
    await refreshNetwork();
  });

  for (const [btnId, cat] of [
    ["logCatAll", ""],
    ["logCatFilter", "filter"],
    ["logCatNetwork", "network"],
    ["logCatInspector", "inspector"],
    ["logCatAi", "ai"],
  ]) {
    document.getElementById(btnId).addEventListener("click", () => {
      activeLogCategory = cat;
      for (const otherId of ["logCatAll", "logCatFilter", "logCatNetwork", "logCatInspector", "logCatAi"]) {
        document.getElementById(otherId).classList.toggle("active", otherId === btnId);
      }
      renderLogsList();
    });
  }

  document.getElementById("btnClearLogs").addEventListener("click", async () => {
    cachedLogEntries = [];
    renderLogsList();
    await api("/api/logs", { method: "DELETE" });
  });

  document.getElementById("btnSaveEngineKey").addEventListener("click", async () => {
    const provider = document.getElementById("cfgKeyProvider").value;
    const key = document.getElementById("engineKeyInput").value.trim();
    await api("/api/secrets/engine-key", {
      method: "PUT",
      body: JSON.stringify({ provider, api_key: key }),
    });
    document.getElementById("engineKeyInput").value = "";
    await Promise.all([refreshCore(), refreshBudgetAndRuntime()]);
    if (key) await runKeyTest("");
  });

  const btnTestEngineKey = document.getElementById("btnTestEngineKey");
  btnTestEngineKey.addEventListener("click", withBusy(btnTestEngineKey, async () => {
    await runKeyTest(document.getElementById("engineKeyInput").value);
  }));

  document.getElementById("btnClearEngineKey").addEventListener("click", async () => {
    const provider = document.getElementById("cfgKeyProvider").value;
    await api("/api/secrets/engine-key", {
      method: "PUT",
      body: JSON.stringify({ provider, api_key: "" }),
    });
    document.getElementById("engineKeyTestBox").classList.add("hidden");
    await Promise.all([refreshCore(), refreshBudgetAndRuntime()]);
  });

  document.getElementById("btnSaveEngineCfg").addEventListener("click", async () => {
    markLocalAction();
    const activeEngine = document.getElementById("cfgActiveEngine").value;
    const baseUrl = document.getElementById("cfgOpenaiBaseUrl").value.trim();
    if (baseUrl) {
      await api("/api/runtime", { method: "PUT", body: JSON.stringify({ openai_base_url: baseUrl }) });
    }
    const profilePatch = {
      decision_model: document.getElementById("cfgDecisionModel").value.trim() || undefined,
      text_model: document.getElementById("cfgTextModel").value.trim() || undefined,
      vision_model: document.getElementById("cfgVisionModel").value.trim() || undefined,
      embed_model: document.getElementById("cfgEmbedModel").value.trim() || undefined,
      thinking_level: document.getElementById("cfgThinkingLevel").value,
    };
    await api("/api/policy", {
      method: "PUT",
      body: JSON.stringify({ active_engine: activeEngine, engines: { [activeEngine]: profilePatch } }),
    });
    await Promise.all([refreshCore(), refreshBudgetAndRuntime()]);
  });

  document.getElementById("btnSaveBudgetCfg").addEventListener("click", async () => {
    await api("/api/budget/config", {
      method: "PUT",
      body: JSON.stringify({
        daily_budget_usd: Number(document.getElementById("cfgDailyUsd").value),
        max_vision_crops_per_day: Number(document.getElementById("cfgMaxVision").value),
      }),
    });
    await refreshBudgetAndRuntime();
  });

  document.getElementById("btnToggleFrame").addEventListener("click", async () => {
    markLocalAction();
    const btn = document.getElementById("btnToggleFrame");
    const next = !btn.classList.contains("active");
    btn.classList.toggle("active", next);
    try {
      await api("/api/agent/config", { method: "PUT", body: JSON.stringify({ frame_visible: next }) });
    } catch (err) {
      btn.classList.toggle("active", !next);
      showError(err.message);
    }
  });

  document.getElementById("btnTogglePet").addEventListener("click", async () => {
    markLocalAction();
    const btn = document.getElementById("btnTogglePet");
    const next = !btn.classList.contains("active");
    btn.classList.toggle("active", next);
    try {
      await api("/api/agent/config", { method: "PUT", body: JSON.stringify({ pet_visible: next }) });
    } catch (err) {
      btn.classList.toggle("active", !next);
      showError(err.message);
    }
  });

  async function toggleWidgetMode() {
    markLocalAction();
    const prev = currentWidgetMode;
    const next = currentWidgetMode === "timer" ? "pet" : "timer";
    applyAgentConfigUI({ pet_widget_mode: next });
    try {
      const updated = await api("/api/agent/config", {
        method: "PUT",
        body: JSON.stringify({ pet_widget_mode: next }),
      });
      applyAgentConfigUI(updated);
    } catch (err) {
      applyAgentConfigUI({ pet_widget_mode: prev });
      showError(err.message);
    }
  }

  for (const wBtnId of ["btnSwitchWidgetMode", "btnTimerToggleWidget", "btnToggleWidgetModeSettings"]) {
    const wBtn = document.getElementById(wBtnId);
    if (wBtn) wBtn.addEventListener("click", toggleWidgetMode);
  }

  async function runTimerAction(action) {
    markLocalAction();
    showError("");
    const snap = await api("/api/timer/action", {
      method: "POST",
      body: JSON.stringify({ action }),
    });
    renderTimerUI(snap);
    await refreshCore();
  }

  for (const [btnId, act] of [
    ["btnTimerStartFocus", "start_focus"],
    ["btnTimerStartBreak", "start_break"],
    ["btnTimerPauseResume", "toggle_pause"],
    ["btnTimerSkip", "skip"],
    ["btnTimerStop", "stop"],
  ]) {
    const btn = document.getElementById(btnId);
    if (btn) btn.addEventListener("click", withBusy(btn, () => runTimerAction(act)));
  }

  const btnSaveTimerCfg = document.getElementById("btnSaveTimerCfg");
  if (btnSaveTimerCfg) {
    btnSaveTimerCfg.addEventListener("click", withBusy(btnSaveTimerCfg, async () => {
      markLocalAction();
      const focusMin = Math.max(1, Math.min(240, Number(document.getElementById("cfgTimerFocusMin").value || 25)));
      const breakMin = Math.max(1, Math.min(120, Number(document.getElementById("cfgTimerBreakMin").value || 5)));
      const autoBreak = Boolean(document.getElementById("chkTimerAutoBreak").checked);
      const autoFocus = Boolean(document.getElementById("chkTimerAutoFocus").checked);
      const pauseOnBreak = Boolean(document.getElementById("chkTimerPauseOnBreak").checked);
      const snap = await api("/api/timer/config", {
        method: "PUT",
        body: JSON.stringify({
          focus_minutes: focusMin,
          break_minutes: breakMin,
          auto_start_break: autoBreak,
          auto_start_focus: autoFocus,
          pause_filtering_on_break: pauseOnBreak,
        }),
      });
      renderTimerUI(snap);
    }));
  }

  const btnAddExclusion = document.getElementById("btnAddExclusion");
  const exclusionValueInput = document.getElementById("exclusionValueInput");
  const exclusionKindSelect = document.getElementById("exclusionKindSelect");

  async function addExclusionRule() {
    if (!exclusionValueInput || !exclusionKindSelect) return;
    const rawVal = exclusionValueInput.value.trim();
    if (!rawVal) return;
    let kind = exclusionKindSelect.value || "allowed_url_pattern";
    if (kind === "allowed_domain" && /^https?:\/\/[^/]+\/.+/i.test(rawVal)) {
      kind = "allowed_url_pattern";
      exclusionKindSelect.value = kind;
    } else if (kind === "allowed_url_pattern" && rawVal.toLowerCase().endsWith(".exe") && !rawVal.includes("/")) {
      kind = "allowed_app";
      exclusionKindSelect.value = kind;
    }
    markLocalAction();
    await api("/api/rules", {
      method: "POST",
      body: JSON.stringify({
        kind,
        value: rawVal,
        origin: "user",
        confidence: 1.0,
        reason: "Исключение пользователя (полный пропуск)",
      }),
    });
    exclusionValueInput.value = "";
    await Promise.all([refreshRules(), refreshCore()]);
  }

  if (btnAddExclusion) {
    btnAddExclusion.addEventListener("click", withBusy(btnAddExclusion, addExclusionRule));
  }
  if (exclusionValueInput) {
    exclusionValueInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        addExclusionRule().catch((e) => showError(e.message));
      }
    });
  }

  document.getElementById("btnClearCache").addEventListener("click", async () => {
    await api("/api/cache/clear", { method: "POST" });
  });

  async function quitApplication() {
    markLocalAction(2000);
    try {
      await api("/api/app/shutdown", { method: "POST" });
    } catch (_) {}
    try {
      window.close();
    } catch (_) {}
  }

  const btnHeaderQuit = document.getElementById("btnHeaderQuit");
  if (btnHeaderQuit) {
    btnHeaderQuit.addEventListener("click", withBusy(btnHeaderQuit, quitApplication));
  }
  const btnQuitApp = document.getElementById("btnQuitApp");
  if (btnQuitApp) {
    btnQuitApp.addEventListener("click", withBusy(btnQuitApp, quitApplication));
  }

  updateExploreButton();
  refreshAll();
  connectHubWs();
})();
