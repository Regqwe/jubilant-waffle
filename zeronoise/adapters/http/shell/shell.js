(() => {
  "use strict";

  const meta = document.querySelector('meta[name="zn-token"]');
  const TOKEN = meta ? meta.getAttribute("content") || "" : "";
  let ws = null;

  let activeTab = "blocking";
  let blockedListOpen = false;
  let refreshInFlight = false;
  let currentMode = "focus";
  let currentCensorMode = "strict_hide";
  let exploreActive = false;
  let netOnline = false;
  let activeLogCategory = "";

  let cachedLogEntries = [];
  let cachedRules = [];
  let cachedProposals = [];
  let cachedSamples = [];
  let cachedFpCandidates = [];
  let cachedBlockedItems = [];
  let sampleScopes = {};
  let lastPreviewPlan = null;
  let loadedMaskPhotoSig = null;

  let lastStatusSnapshot = null;
  let lastBudgetSnapshot = null;
  let recentLocalActionUntil = 0;
  const scopedTimers = {};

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
  }

  function applyNetworkUI(netStatus) {
    netOnline = Boolean(netStatus && netStatus.network_worker_online);
    const quickNetBtn = document.getElementById("btnQuickNet");
    if (quickNetBtn) {
      quickNetBtn.textContent = netOnline ? "Сеть: Вкл" : "Сеть: Выкл";
      quickNetBtn.classList.toggle("ok-active", netOnline);
    }
    const netBtn = document.getElementById("btnNetToggle");
    if (netBtn) {
      netBtn.textContent = netOnline ? "Выключить перехват" : "Включить перехват";
      netBtn.classList.toggle("danger", netOnline);
      netBtn.classList.toggle("primary", !netOnline);
    }
    const ctrl = (netStatus && netStatus.controller) || {};
    const vpns = Array.isArray(netStatus && netStatus.vpn_adapters) ? netStatus.vpn_adapters : [];
    const vpnTxt = vpns.length
      ? vpns.map((v) => `${v.name} (${v.description})`).join(", ")
      : "активный TUN/VPN не обнаружен";
    const upTxt = ctrl.upstream_proxy ? ` · upstream: ${ctrl.upstream_proxy}` : "";
    const statusNode = document.getElementById("netStatusLine");
    if (statusNode) {
      statusNode.textContent = netOnline
        ? `Перехват АКТИВЕН (${ctrl.listen_host || "127.0.0.1"}:${ctrl.listen_port || 8080}${upTxt}) · VPN: ${vpnTxt}`
        : `Перехват выключен · VPN: ${vpnTxt}`;
    }
    const ca = (netStatus && netStatus.ca) || {};
    const caNode = document.getElementById("netCaLine");
    if (caNode) {
      caNode.textContent = ca.windows_current_user_root_trusted
        ? "HTTPS CA: доверен в Windows CurrentUser\\Root"
        : "HTTPS CA: не установлен (установится автоматически при включении)";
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
    const hint = document.getElementById("exploreHintText");
    if (!btn) return;
    btn.classList.toggle("warn-active", exploreActive);
    btn.textContent = exploreActive ? "Остановить (Esc)" : "Исследование";
    if (hint) {
      hint.textContent = exploreActive
        ? "Идёт исследование: зажмите Alt на любом окне, Alt+Колесо меняет уровень блока, Alt+Клик выбирает"
        : "Зажмите Alt и наведите на блок · Alt+Колесо: глубина (сообщение/лента/панель) · Alt+Клик: выбрать";
    }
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
    entry._rowEl = row;
    entry._msgEl = msgSpan;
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

      const scopeBtn = el(
        "button",
        `btn-sm sample-scope-btn ${curScope === "messages" ? "ok-active" : "warn-active"}`,
        curScope === "messages" ? "Режим: Сообщения внутри" : "Режим: Весь блок"
      );
      scopeBtn.type = "button";
      scopeBtn.addEventListener("click", () => {
        sampleScopes[s.id] = sampleScopes[s.id] === "messages" ? "region" : "messages";
        renderSamples(cachedSamples);
      });
      metaCol.appendChild(scopeBtn);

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

  function renderPlanPreview(plan) {
    lastPreviewPlan = plan;
    const box = document.getElementById("planPreviewBox");
    if (!box) return;
    box.replaceChildren();
    box.classList.remove("hidden");

    const hdr = el("div", "row-between");
    hdr.appendChild(el("strong", "", plan.summary || "План блокировки (предпросмотр)"));
    const closeBtn = el("button", "btn-sm", "Скрыть");
    closeBtn.type = "button";
    closeBtn.addEventListener("click", () => box.classList.add("hidden"));
    hdr.appendChild(closeBtn);
    box.appendChild(hdr);

    const abs = plan.abstract_filter || {};
    if (abs.enabled) {
      const cats = (abs.blocked_categories || []).join(", ");
      const absTxt = abs.prompt
        ? `Абстрактный фильтр ИИ: «${abs.prompt}»` + (cats ? ` · категории: ${cats}` : "")
        : `Абстрактные категории: ${cats}`;
      box.appendChild(el("div", "muted", absTxt));
    }

    const planned = Array.isArray(plan.planned_rules) ? plan.planned_rules : [];
    const checkboxes = [];
    if (!planned.length) {
      box.appendChild(el("div", "muted", "Новых правил к добавлению не требуется (достаточно абстрактного фильтра или правила уже активны)."));
    } else {
      for (let i = 0; i < planned.length; i += 1) {
        const item = planned[i];
        const human = item.human || {};
        const dry = item.dry_run || {};
        const row = el("div", "preview-item");
        const chk = document.createElement("input");
        chk.type = "checkbox";
        chk.checked = true;
        checkboxes.push({ chk, item });

        const body = el("div", "preview-body");
        const titleRow = el("div", "preview-title");
        const scopeCls = human.scope === "messages" ? "messages" : human.scope === "region" ? "region" : "";
        titleRow.appendChild(el("span", `scope-pill ${scopeCls}`, human.badge || item.kind));
        titleRow.appendChild(document.createTextNode(human.title || `${item.kind}: ${item.value}`));
        if (dry.fp_warning) {
          titleRow.appendChild(el("span", "risk-pill high", "Риск ложного срабатывания"));
        }
        body.appendChild(titleRow);
        if (human.detail) body.appendChild(el("div", "muted", human.detail));
        const examples = Array.isArray(item.matched_sample_texts) ? item.matched_sample_texts : [];
        if (examples.length) {
          body.appendChild(el("div", "muted", `Примеры совпадений: ${examples.slice(0, 2).join(" | ")}`));
        }
        row.append(chk, body);
        box.appendChild(row);
      }
    }

    const foot = el("div", "row-end");
    const applyBtn = el("button", "btn-sm primary", "Применить выбранные");
    applyBtn.type = "button";
    applyBtn.addEventListener("click", withBusy(applyBtn, async () => {
      markLocalAction();
      const selected = checkboxes.filter((x) => x.chk.checked).map((x) => x.item);
      const res = await api("/api/blocking/apply-plan", {
        method: "POST",
        body: JSON.stringify({
          rules: selected.map((s) => ({ kind: s.kind, value: s.value, confidence: s.confidence, reason: s.reason })),
          description: plan.description || "",
          abstract_enabled: document.getElementById("chkAbstractEnabled").checked,
          blocked_categories: plan.blocked_categories_add || [],
          allowed_topics: plan.allowed_topics_add || [],
          mark_sample_ids: plan.sample_ids || [],
        }),
      });
      box.classList.add("hidden");
      renderGenerateResult(res);
      await Promise.all([refreshRules(), refreshSamples()]);
    }));
    foot.appendChild(applyBtn);
    box.appendChild(foot);
  }

  function renderBlockedRecent(data) {
    const items = Array.isArray(data && data.items) ? data.items : [];
    cachedBlockedItems = items;
    const badge = document.getElementById("blockedRecentBadge");
    if (badge) {
      badge.textContent = String(items.length);
    }
    if (!blockedListOpen) return;

    const list = document.getElementById("blockedRecentList");
    if (!list) return;
    list.replaceChildren();
    if (!items.length) {
      list.appendChild(el("div", "muted", "Пока ничего не заблокировано."));
      return;
    }

    for (const item of items) {
      const row = el("div", "list-item");
      const main = el("div", "list-main");
      const titleLine = el("div", "preview-title");
      titleLine.appendChild(el("span", "scope-pill", item.category || item.action || "BLOCK"));
      const appDom = item.app_or_domain || item.source || "ZeroNoise";
      const labelTxt = item.title && item.title !== appDom ? `${appDom}: ${item.title}` : appDom;
      titleLine.appendChild(document.createTextNode(labelTxt));
      if (Number(item.occurrences || 1) > 1) {
        titleLine.appendChild(el("span", "dup-pill", `×${item.occurrences}`));
      }
      main.appendChild(titleLine);

      const metaParts = [formatTs(item.ts)];
      if (item.engine_layer) metaParts.push(item.engine_layer);
      if (item.reason) metaParts.push(item.reason);
      main.appendChild(el("div", "blocked-meta", metaParts.join(" · ")));

      const acts = el("div", "list-actions");
      const btnAllow = el("button", "btn-sm primary", "Разрешить");
      btnAllow.type = "button";
      btnAllow.addEventListener("click", async () => {
        markLocalAction();
        cachedBlockedItems = cachedBlockedItems.filter((x) => x.event_id !== item.event_id);
        renderBlockedRecent({ items: cachedBlockedItems });
        try {
          const resType = item.app_or_domain && item.app_or_domain.includes(".") && !item.app_or_domain.toLowerCase().endsWith(".exe")
            ? "whitelist_domain"
            : "confirm_block";
          await api("/api/audit/false-positives/resolve", {
            method: "POST",
            body: JSON.stringify({
              event_id: item.event_id,
              extra_event_ids: item.similar_event_ids || [],
              resolution: resType,
            }),
          });
          if (resType === "whitelist_domain") {
            refreshRules().catch(() => {});
          }
        } catch (err) {
          showError(err.message);
          await refreshBlockedRecent();
        }
      });
      acts.appendChild(btnAllow);
      row.append(main, acts);
      list.appendChild(row);
    }
  }

  function renderRulesAndProposals(rules, proposals) {
    cachedRules = Array.isArray(rules) ? rules : [];
    cachedProposals = Array.isArray(proposals) ? proposals : [];
    const list = document.getElementById("rulesList");
    if (!list) return;
    list.replaceChildren();
    const pending = cachedProposals.filter((p) => p.status === "pending");
    document.getElementById("rulesCountBadge").textContent = String(cachedRules.length + pending.length);

    if (!cachedRules.length && !pending.length) {
      list.appendChild(el("div", "muted", "Правил пока нет. Опишите, что скрыть, или выберите блоки и нажмите «Прочитать» / «Сгенерировать»."));
      return;
    }

    for (const p of pending.slice(0, 15)) {
      const row = el("div", "list-item");
      row.appendChild(el("div", "list-main", `[черновик] ${p.rule_kind}: ${p.rule_value} — ${p.reason}`));
      const acts = el("div", "list-actions");
      const bOk = el("button", "btn-sm primary", "Применить");
      bOk.type = "button";
      bOk.addEventListener("click", async () => {
        markLocalAction();
        cachedProposals = cachedProposals.filter((x) => x.id !== p.id);
        renderRulesAndProposals(cachedRules, cachedProposals);
        try {
          await api(`/api/proposals/${p.id}/apply`, { method: "POST" });
          await refreshRules();
        } catch (err) {
          showError(err.message);
          await refreshRules();
        }
      });
      const bNo = el("button", "btn-sm danger", "Откл.");
      bNo.type = "button";
      bNo.addEventListener("click", async () => {
        markLocalAction();
        cachedProposals = cachedProposals.filter((x) => x.id !== p.id);
        renderRulesAndProposals(cachedRules, cachedProposals);
        try {
          await api(`/api/proposals/${p.id}/reject`, { method: "POST" });
        } catch (err) {
          showError(err.message);
          await refreshRules();
        }
      });
      acts.append(bOk, bNo);
      row.appendChild(acts);
      list.appendChild(row);
    }

    for (const r of cachedRules) {
      const human = r.human || {};
      const row = el("div", "list-item");
      const textCol = el("div", "rule-text-col");
      const titleRow = el("div", "preview-title");
      const scopeCls = human.scope === "messages" ? "messages" : human.scope === "region" ? "region" : "";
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
        renderRulesAndProposals(cachedRules, cachedProposals);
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
        renderRulesAndProposals(cachedRules, cachedProposals);
        try {
          await api(`/api/rules/${r.id}`, { method: "DELETE" });
        } catch (err) {
          showError(err.message);
          await refreshRules();
        }
      });
      acts.append(btnToggle, btnDel);
      row.append(textCol, acts);
      list.appendChild(row);
    }
  }

  function renderGenerateResult(data) {
    const box = document.getElementById("generateResultBox");
    if (!box) return;
    box.replaceChildren();
    const props = Array.isArray(data.proposals) ? data.proposals : [];
    const dryRuns = Array.isArray(data.dry_run) ? data.dry_run : [];
    const applied = props.filter((p) => p.status === "applied").length;
    const pending = props.filter((p) => p.status === "pending").length;
    const policyUpdated = Boolean(data.policy_updated);

    box.classList.remove("hidden", "err-banner", "ok-banner");
    box.classList.add(applied > 0 || pending > 0 || policyUpdated ? "ok-banner" : "err-banner");
    box.appendChild(el("div", "", data.summary || "Правила готовы."));

    if (applied > 0) {
      box.appendChild(el("div", "", `Применено правил: ${applied} — уже активно.`));
    } else if (pending > 0) {
      box.appendChild(el("div", "", `Создано черновиков: ${pending} — нажмите «Применить» ниже в списке правил.`));
    } else if (policyUpdated) {
      box.appendChild(el("div", "", "Абстрактная политика ИИ обновлена и активна."));
    } else {
      box.appendChild(el("div", "", "Новых правил не добавлено (правила уже есть или области не распознаны)."));
    }

    for (let i = 0; i < Math.min(props.length, 8); i += 1) {
      const p = props[i];
      const d = dryRuns[i] || {};
      const titleTxt = (p.human && p.human.title) || `${p.rule_kind}: ${p.rule_value}`;
      const warn = d.fp_warning ? " [ВНИМАНИЕ: возможно ложное срабатывание]" : "";
      box.appendChild(el("div", "muted", `• [${p.status}] ${titleTxt}${warn}`));
    }
  }

  function renderFalsePositives(auditData) {
    const list = document.getElementById("fpAuditList");
    if (!list) return;
    list.replaceChildren();
    const candidates = Array.isArray(auditData && auditData.candidates) ? auditData.candidates : [];
    cachedFpCandidates = candidates;
    document.getElementById("fpCountBadge").textContent = String(candidates.length);
    if (!candidates.length) {
      list.appendChild(el("div", "muted", "Ошибочных блокировок не найдено."));
      return;
    }
    for (const c of candidates.slice(0, 20)) {
      const row = el("div", "list-item");
      const main = el("div", "list-main");
      main.appendChild(el("span", c.fp_risk_score >= 0.65 ? "risk-pill high" : "risk-pill", `${Math.round(c.fp_risk_score * 100)}%`));
      main.appendChild(document.createTextNode(`${c.app_or_domain || c.source}: ${c.title || c.reason}`));
      if (Number(c.occurrences || 1) > 1) {
        main.appendChild(el("span", "dup-pill", `×${c.occurrences}`));
      }
      const acts = el("div", "list-actions");
      if (c.app_or_domain) {
        const bAllow = el("button", "btn-sm primary", "Разрешить");
        bAllow.type = "button";
        bAllow.addEventListener("click", async () => {
          markLocalAction();
          cachedFpCandidates = cachedFpCandidates.filter((x) => x.event_id !== c.event_id);
          renderFalsePositives({ candidates: cachedFpCandidates });
          try {
            await api("/api/audit/false-positives/resolve", {
              method: "POST",
              body: JSON.stringify({
                event_id: c.event_id,
                extra_event_ids: c.similar_event_ids || [],
                resolution: "whitelist_domain",
              }),
            });
            refreshRules().catch(() => {});
          } catch (err) {
            showError(err.message);
            await refreshAudit();
          }
        });
        acts.appendChild(bAllow);
      }
      const bOk = el("button", "btn-sm", "Ок");
      bOk.type = "button";
      bOk.addEventListener("click", async () => {
        markLocalAction();
        cachedFpCandidates = cachedFpCandidates.filter((x) => x.event_id !== c.event_id);
        renderFalsePositives({ candidates: cachedFpCandidates });
        try {
          await api("/api/audit/false-positives/resolve", {
            method: "POST",
            body: JSON.stringify({
              event_id: c.event_id,
              extra_event_ids: c.similar_event_ids || [],
              resolution: "confirm_block",
            }),
          });
        } catch (err) {
          showError(err.message);
          await refreshAudit();
        }
      });
      acts.appendChild(bOk);
      row.append(main, acts);
      list.appendChild(row);
    }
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

  async function refreshCore() {
    const [status, policy, winCfg] = await Promise.all([
      api("/api/status"),
      api("/api/policy"),
      api("/api/windows/config"),
    ]);
    showError("");
    document.getElementById("hubDot").classList.add("online");
    lastStatusSnapshot = status;
    currentMode = status.mode || policy.mode || "focus";
    currentCensorMode = status.censorship_mode || policy.censorship_mode || "strict_hide";
    renderHeaderState();
    applyWindowsConfigUI(winCfg);
    applyAgentConfigUI(status.agent || {});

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
    setFieldIfIdle("blockDescriptionInput", policy.custom_prompt || "");
    renderBudgetAndFunnel(status.funnel, lastBudgetSnapshot);
  }

  async function refreshRules() {
    const [rules, proposals] = await Promise.all([api("/api/rules"), api("/api/proposals")]);
    renderRulesAndProposals(rules.rules || [], proposals.proposals || []);
  }

  async function refreshSamples() {
    const samplesData = await api("/api/inspector/samples?limit=30");
    renderSamples(samplesData.samples || []);
  }

  async function refreshBlockedRecent() {
    const data = await api("/api/blocked/recent?limit=40&dedup=true");
    renderBlockedRecent(data);
  }

  async function refreshAudit() {
    const fpAudit = await api("/api/audit/false-positives");
    renderFalsePositives(fpAudit);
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
    const [budget, runtimeData] = await Promise.all([api("/api/budget"), api("/api/runtime")]);
    renderBudgetAndFunnel(lastStatusSnapshot && lastStatusSnapshot.funnel, budget);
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
        refreshBlockedRecent(),
        refreshNetwork(),
        refreshBudgetAndRuntime(),
      ]);
      if (activeTab === "logs") {
        await Promise.all([refreshLogs(), refreshAudit()]);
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
      logs: ["tabBtnLogs", "tabLogs"],
      settings: ["tabBtnSettings", "tabSettings"],
    };
    for (const [k, [btnId, paneId]] of Object.entries(map)) {
      document.getElementById(btnId).classList.toggle("active", k === tab);
      document.getElementById(paneId).classList.toggle("active", k === tab);
    }
    if (tab === "logs") {
      Promise.all([refreshLogs(), refreshAudit(), refreshNetwork()]).catch((e) => showError(e.message));
    } else if (tab === "settings") {
      refreshBudgetAndRuntime().catch((e) => showError(e.message));
    } else if (tab === "blocking" && blockedListOpen) {
      refreshBlockedRecent().catch((e) => showError(e.message));
    }
  }

  function connectHubWs() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const url = `${proto}://${location.host}/ws/hub?worker=shell_ui&role=shell&topics=*&token=${encodeURIComponent(TOKEN)}`;
    ws = new WebSocket(url);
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
      if (etype === "policy.updated") {
        if (Date.now() >= recentLocalActionUntil && payload.mode) {
          currentMode = String(payload.mode || currentMode);
          currentCensorMode = String(payload.censorship_mode || currentCensorMode);
          renderHeaderState();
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
      if (etype === "budget.updated") {
        renderBudgetAndFunnel(null, { usage: payload });
        renderHeaderState();
        return;
      }
      if (etype === "rules.updated") {
        if (Date.now() >= recentLocalActionUntil) {
          scheduleScoped("rules", refreshRules, 150);
        }
        return;
      }
      if (etype === "decision.blocked" || etype === "event.blocked") {
        const badge = document.getElementById("blockedRecentBadge");
        if (badge && !blockedListOpen) {
          badge.textContent = String((Number(badge.textContent || "0") || 0) + 1);
        }
        if (blockedListOpen) {
          scheduleScoped("blocked_recent", refreshBlockedRecent, 320);
        }
        return;
      }
      if (etype === "audit.fp_updated" || etype === "audit.fp_resolved") {
        if (activeTab === "logs" && Date.now() >= recentLocalActionUntil) {
          scheduleScoped("audit", refreshAudit, 250);
        }
        return;
      }
      if (etype.startsWith("network.")) {
        scheduleScoped("network", refreshNetwork, 200);
      }
    };
    ws.onclose = () => {
      setTimeout(connectHubWs, 2500);
    };
  }

  async function toggleNetwork() {
    markLocalAction();
    showError("");
    const wasOnline = netOnline;
    netOnline = !wasOnline;
    applyNetworkUI({ network_worker_online: netOnline, controller: {}, vpn_adapters: [], ca: {} });
    try {
      if (wasOnline) {
        await api("/api/network/stop", { method: "POST" });
      } else {
        const res = await api("/api/network/start", { method: "POST" });
        if (!res.started && res.error) {
          showError(res.error);
        }
      }
    } finally {
      await refreshNetwork();
    }
  }

  document.getElementById("tabBtnBlocking").addEventListener("click", () => switchTab("blocking"));
  document.getElementById("tabBtnLogs").addEventListener("click", () => switchTab("logs"));
  document.getElementById("tabBtnSettings").addEventListener("click", () => switchTab("settings"));

  document.getElementById("btnTogglePause").addEventListener("click", async () => {
    markLocalAction();
    const prevMode = currentMode;
    const nextMode = currentMode === "paused" ? "focus" : "paused";
    currentMode = nextMode;
    renderHeaderState();
    try {
      await api("/api/policy", { method: "PUT", body: JSON.stringify({ mode: nextMode }) });
    } catch (err) {
      currentMode = prevMode;
      renderHeaderState();
      showError(err.message);
    }
  });

  document.getElementById("modeSelect").addEventListener("change", async (e) => {
    markLocalAction();
    const nextMode = e.target.value;
    currentMode = nextMode;
    renderHeaderState();
    try {
      await api("/api/policy", { method: "PUT", body: JSON.stringify({ mode: nextMode }) });
    } catch (err) {
      showError(err.message);
      await refreshCore();
    }
  });

  document.getElementById("btnQuickNet").addEventListener("click", toggleNetwork);
  document.getElementById("btnNetToggle").addEventListener("click", toggleNetwork);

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
      markLocalAction();
      const prev = currentCensorMode;
      currentCensorMode = cenMode;
      renderHeaderState();
      try {
        await api("/api/policy", { method: "PUT", body: JSON.stringify({ censorship_mode: cenMode }) });
      } catch (err) {
        currentCensorMode = prev;
        renderHeaderState();
        showError(err.message);
      }
    });
  }

  let opacityPushTimer = null;
  const slider = document.getElementById("maskOpacitySlider");
  const pushOpacity = () => {
    markLocalAction();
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
    loadedMaskPhotoSig = "";
    applyWindowsConfigUI({
      mask_opacity: Number(slider.value) / 100.0,
      mask_darkness: Number(darkSlider.value) / 100.0,
      mask_image_enabled: false,
      mask_image_name: "",
    });
    await api("/api/windows/mask-image", { method: "DELETE" });
  });

  document.getElementById("btnToggleExplore").addEventListener("click", async () => {
    markLocalAction();
    const next = !exploreActive;
    exploreActive = next;
    updateExploreButton();
    try {
      await api(next ? "/api/inspector/session/start" : "/api/inspector/session/stop", { method: "POST" });
    } catch (err) {
      exploreActive = !next;
      updateExploreButton();
      showError(err.message);
    }
  });

  document.getElementById("btnClearSamples").addEventListener("click", async () => {
    markLocalAction();
    sampleScopes = {};
    renderSamples([]);
    document.getElementById("generateResultBox").classList.add("hidden");
    document.getElementById("planPreviewBox").classList.add("hidden");
    await api("/api/inspector/samples", { method: "DELETE" });
  });

  const btnPreviewPlan = document.getElementById("btnPreviewPlan");
  btnPreviewPlan.addEventListener("click", withBusy(btnPreviewPlan, async () => {
    const data = await api("/api/blocking/preview", {
      method: "POST",
      body: JSON.stringify({
        description: document.getElementById("blockDescriptionInput").value.trim(),
        use_picked_samples: true,
        abstract_enabled: document.getElementById("chkAbstractEnabled").checked,
        sample_scopes: sampleScopes,
      }),
    });
    renderPlanPreview(data);
  }));

  const btnGenerate = document.getElementById("btnGenerate");
  btnGenerate.addEventListener("click", withBusy(btnGenerate, async () => {
    markLocalAction(700);
    const description = document.getElementById("blockDescriptionInput").value.trim();
    const autoApply = document.getElementById("chkAutoApply").checked;
    const abstractEnabled = document.getElementById("chkAbstractEnabled").checked;
    const data = await api("/api/blocking/generate", {
      method: "POST",
      body: JSON.stringify({
        description,
        auto_apply: autoApply,
        use_picked_samples: true,
        abstract_enabled: abstractEnabled,
        sample_scopes: sampleScopes,
      }),
    });
    document.getElementById("planPreviewBox").classList.add("hidden");
    renderGenerateResult(data);
    await Promise.all([refreshRules(), refreshSamples()]);
  }));

  const btnTestAbstract = document.getElementById("btnTestAbstract");
  btnTestAbstract.addEventListener("click", withBusy(btnTestAbstract, async () => {
    const txt = document.getElementById("abstractTestInput").value.trim();
    if (!txt) return;
    const resBox = document.getElementById("abstractTestResult");
    const res = await api("/api/blocking/test-abstract", {
      method: "POST",
      body: JSON.stringify({
        text: txt,
        description: document.getElementById("blockDescriptionInput").value.trim(),
      }),
    });
    resBox.replaceChildren();
    resBox.classList.remove("hidden", "ok-banner", "err-banner");
    resBox.classList.add(res.verdict === "BLOCK" ? "err-banner" : "ok-banner");
    const label = res.verdict === "BLOCK" ? "БУДЕТ ЗАБЛОКИРОВАНО" : "ПРОПУЩЕНО";
    const msTxt = res.latency_ms ? ` · ${res.latency_ms} мс` : "";
    resBox.appendChild(
      el("div", "", `${label} [${res.layer}] · категория: ${res.category} (${Math.round((res.confidence || 0) * 100)}%)${msTxt}`)
    );
    if (res.reason) {
      resBox.appendChild(el("div", "muted", res.reason));
    }
  }));

  const btnToggleBlockedList = document.getElementById("btnToggleBlockedList");
  const btnRefreshBlockedList = document.getElementById("btnRefreshBlockedList");
  btnToggleBlockedList.addEventListener("click", () => {
    blockedListOpen = !blockedListOpen;
    document.getElementById("blockedRecentPanel").classList.toggle("hidden", !blockedListOpen);
    btnRefreshBlockedList.classList.toggle("hidden", !blockedListOpen);
    btnToggleBlockedList.textContent = blockedListOpen ? "Скрыть список" : "Показать список";
    if (blockedListOpen) {
      renderBlockedRecent({ items: cachedBlockedItems });
      refreshBlockedRecent().catch((e) => showError(e.message));
    }
  });

  btnRefreshBlockedList.addEventListener("click", withBusy(btnRefreshBlockedList, refreshBlockedRecent));

  document.getElementById("btnClearAllRules").addEventListener("click", async () => {
    markLocalAction();
    renderRulesAndProposals([], []);
    await api("/api/rules", { method: "DELETE" });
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

  const btnAuditLocal = document.getElementById("btnAuditLocal");
  btnAuditLocal.addEventListener("click", withBusy(btnAuditLocal, async () => {
    const data = await api("/api/audit/false-positives/run", {
      method: "POST",
      body: JSON.stringify({ use_ai: false }),
    });
    renderFalsePositives(data);
  }));

  document.getElementById("btnSaveEngineKey").addEventListener("click", async () => {
    const provider = document.getElementById("cfgKeyProvider").value;
    const key = document.getElementById("engineKeyInput").value.trim();
    await api("/api/secrets/engine-key", {
      method: "PUT",
      body: JSON.stringify({ provider, api_key: key }),
    });
    document.getElementById("engineKeyInput").value = "";
    await refreshCore();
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
    await refreshCore();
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
    await refreshCore();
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

  document.getElementById("btnClearCache").addEventListener("click", async () => {
    await api("/api/cache/clear", { method: "POST" });
  });

  document.getElementById("btnQuitApp").addEventListener("click", async () => {
    await api("/api/app/shutdown", { method: "POST" });
  });

  updateExploreButton();
  refreshAll();
  connectHubWs();
})();
