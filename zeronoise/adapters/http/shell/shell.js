(() => {
  "use strict";

  const meta = document.querySelector('meta[name="zn-token"]');
  const TOKEN = meta ? meta.getAttribute("content") || "" : "";
  let ws = null;
  let refreshInFlight = false;
  let refreshQueued = false;
  let refreshTimer = null;
  let lastRefreshEnd = 0;

  let currentMode = "focus";
  let exploreActive = false;
  let netOnline = false;
  let activeLogCategory = "";
  let cachedLogEntries = [];
  let sampleScopes = {};
  let lastPreviewPlan = null;
  let loadedMaskPhotoSig = null;

  function scheduleRefresh(delayMs = 350) {
    if (refreshTimer !== null) return;
    const waitMs = Math.max(delayMs, 350 - Math.max(0, Date.now() - lastRefreshEnd));
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      refreshAll();
    }, waitMs);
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

  function showError(msg) {
    const box = document.getElementById("shellError");
    if (!msg) {
      box.classList.add("hidden");
      box.textContent = "";
      return;
    }
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function switchTab(tab) {
    const map = {
      blocking: ["tabBtnBlocking", "tabBlocking"],
      logs: ["tabBtnLogs", "tabLogs"],
      settings: ["tabBtnSettings", "tabSettings"],
    };
    for (const [k, [btnId, paneId]] of Object.entries(map)) {
      document.getElementById(btnId).classList.toggle("active", k === tab);
      document.getElementById(paneId).classList.toggle("active", k === tab);
    }
  }

  function setFieldIfIdle(id, value) {
    const node = document.getElementById(id);
    if (!node || document.activeElement === node) return;
    node.value = value !== undefined && value !== null ? String(value) : "";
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

  function formatTs(tsVal) {
    const d = new Date(Number(tsVal || 0) * 1000);
    if (Number.isNaN(d.getTime())) return "--:--:--";
    return d.toTimeString().slice(0, 8);
  }

  function createLogRow(entry) {
    const row = el("div", "log-row");
    row.appendChild(el("span", "log-ts", formatTs(entry.ts)));
    const lvl = String(entry.level || "INFO").toUpperCase();
    row.appendChild(el("span", `log-lvl ${lvl}`, lvl));
    row.appendChild(el("span", "log-cat", `[${entry.category || "system"}]`));
    row.appendChild(el("span", "log-msg", entry.message || ""));
    return row;
  }

  function renderLogsList() {
    const box = document.getElementById("liveLogsList");
    if (!box) return;
    box.replaceChildren();
    const filtered = activeLogCategory
      ? cachedLogEntries.filter((e) => e.category === activeLogCategory)
      : cachedLogEntries;
    if (!filtered.length) {
      box.appendChild(el("div", "muted", "Логов пока нет."));
      return;
    }
    for (const entry of filtered.slice(-250)) {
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
    if (activeLogCategory && entry.category !== activeLogCategory) return;
    const box = document.getElementById("liveLogsList");
    if (!box) return;
    if (box.firstChild && box.firstChild.classList && box.firstChild.classList.contains("muted")) {
      box.replaceChildren();
    }
    box.appendChild(createLogRow(entry));
    while (box.childNodes.length > 250) {
      box.removeChild(box.firstChild);
    }
    box.scrollTop = box.scrollHeight;
  }

  function renderSamples(samples) {
    const list = document.getElementById("samplesList");
    list.replaceChildren();
    document.getElementById("samplesCountBadge").textContent = String(samples.length);
    if (!samples.length) {
      list.appendChild(el("div", "muted", "Блоки ещё не выбраны."));
      return;
    }
    for (const s of samples.slice(0, 24)) {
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
        renderSamples(samples);
      });
      metaCol.appendChild(scopeBtn);

      const btnDel = el("button", "btn-sm danger", "×");
      btnDel.type = "button";
      btnDel.addEventListener("click", async () => {
        delete sampleScopes[s.id];
        await api(`/api/inspector/samples/${s.id}`, { method: "DELETE" });
        await refreshAll();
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
        if (human.detail) {
          body.appendChild(el("div", "muted", human.detail));
        }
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
    applyBtn.addEventListener("click", async () => {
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
      await refreshAll();
    });
    foot.appendChild(applyBtn);
    box.appendChild(foot);
  }

  function renderRulesAndProposals(rules, proposals) {
    const list = document.getElementById("rulesList");
    list.replaceChildren();
    const pending = (proposals || []).filter((p) => p.status === "pending");
    document.getElementById("rulesCountBadge").textContent = String((rules || []).length + pending.length);

    if (!rules.length && !pending.length) {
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
        await api(`/api/proposals/${p.id}/apply`, { method: "POST" });
        await refreshAll();
      });
      const bNo = el("button", "btn-sm danger", "Откл.");
      bNo.type = "button";
      bNo.addEventListener("click", async () => {
        await api(`/api/proposals/${p.id}/reject`, { method: "POST" });
        await refreshAll();
      });
      acts.append(bOk, bNo);
      row.appendChild(acts);
      list.appendChild(row);
    }

    for (const r of rules) {
      const human = r.human || {};
      const row = el("div", "list-item");
      const textCol = el("div", "rule-text-col");
      const titleRow = el("div", "preview-title");
      const scopeCls = human.scope === "messages" ? "messages" : human.scope === "region" ? "region" : "";
      titleRow.appendChild(el("span", `scope-pill ${scopeCls}`, human.badge || r.kind));
      const stateTag = r.enabled ? "" : "[на паузе] ";
      titleRow.appendChild(document.createTextNode(`${stateTag}${human.title || `${r.kind} → ${r.value}`}`));
      textCol.appendChild(titleRow);
      if (human.detail) {
        textCol.appendChild(el("div", "muted", human.detail));
      }
      const det = el("details", "rule-raw");
      det.appendChild(el("summary", "", "Техническое правило"));
      det.appendChild(el("code", "", `${r.kind}: ${r.value}`));
      textCol.appendChild(det);

      const acts = el("div", "list-actions");
      const btnToggle = el("button", "btn-sm", r.enabled ? "Пауза" : "Вкл");
      btnToggle.type = "button";
      btnToggle.addEventListener("click", async () => {
        await api(`/api/rules/${r.id}`, {
          method: "PATCH",
          body: JSON.stringify({ enabled: !r.enabled }),
        });
        await refreshAll();
      });
      const btnDel = el("button", "btn-sm danger", "Удалить");
      btnDel.type = "button";
      btnDel.addEventListener("click", async () => {
        await api(`/api/rules/${r.id}`, { method: "DELETE" });
        await refreshAll();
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
    if (applied > 0 || pending > 0 || policyUpdated) {
      box.classList.add("ok-banner");
    } else {
      box.classList.add("err-banner");
    }
    box.appendChild(el("div", "", data.summary || "Правила готовы."));

    if (applied > 0) {
      box.appendChild(
        el("div", "", `Применено правил: ${applied} — уже активно (переключитесь на целевое окно, чтобы увидеть фильтрацию).`)
      );
    } else if (pending > 0) {
      box.appendChild(el("div", "", `Создано черновиков: ${pending} — нажмите «Применить» ниже в списке правил.`));
    } else if (policyUpdated) {
      box.appendChild(el("div", "", "Абстрактная политика ИИ обновлена и активна."));
    } else {
      box.appendChild(
        el(
          "div",
          "",
          "Новых правил не добавлено (правила уже есть в списке или области не распознаны). Нажмите «Прочитать, что заблокируется», чтобы проверить план."
        )
      );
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
    list.replaceChildren();
    const candidates = (auditData && auditData.candidates) || [];
    document.getElementById("fpCountBadge").textContent = String(candidates.length);
    if (!candidates.length) {
      list.appendChild(el("div", "muted", "Ошибочных блокировок не найдено."));
      return;
    }
    for (const c of candidates.slice(0, 15)) {
      const row = el("div", "list-item");
      const main = el("div", "list-main");
      main.appendChild(el("span", c.fp_risk_score >= 0.65 ? "risk-pill high" : "risk-pill", `${Math.round(c.fp_risk_score * 100)}%`));
      main.appendChild(document.createTextNode(`${c.app_or_domain || c.source}: ${c.title || c.reason}`));
      const acts = el("div", "list-actions");
      if (c.app_or_domain) {
        const bAllow = el("button", "btn-sm primary", "Разрешить");
        bAllow.type = "button";
        bAllow.addEventListener("click", async () => {
          await api("/api/audit/false-positives/resolve", {
            method: "POST",
            body: JSON.stringify({ event_id: c.event_id, resolution: "whitelist_domain" }),
          });
          await refreshAll();
        });
        acts.appendChild(bAllow);
      }
      const bOk = el("button", "btn-sm", "Ок");
      bOk.type = "button";
      bOk.addEventListener("click", async () => {
        await api("/api/audit/false-positives/resolve", {
          method: "POST",
          body: JSON.stringify({ event_id: c.event_id, resolution: "confirm_block" }),
        });
        await refreshAll();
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

  function renderBudgetAndFunnel(funnel, budgetData) {
    const f = funnel || {};
    const l0 = (f.l0_local && f.l0_local.total) || 0;
    const l1 = (f.l1_decision && f.l1_decision.total) || 0;
    const l2 = (f.l2_generative && f.l2_generative.total) || 0;
    document.getElementById("funnelSummaryLine").textContent = `L0: ${l0} · L1: ${l1} · L2: ${l2}`;

    const u = (budgetData && budgetData.usage) || budgetData || {};
    const cfg = (budgetData && budgetData.config) || {};
    const spent = Number(u.spent_usd || 0);
    const cap = Number(u.daily_budget_usd || 0);
    const pct = Math.max(0, Math.min(100, Number(u.utilization_pct || 0)));
    const localOnly = Boolean(u.local_only_active);

    document.getElementById("budgetUsdLine").textContent = `$${spent.toFixed(4)} / $${cap.toFixed(2)}`;
    const fill = document.getElementById("budgetBarFill");
    fill.style.width = `${pct}%`;
    fill.classList.toggle("warn", localOnly || pct >= 85);
    document.getElementById("budgetTokensLine").textContent =
      `${u.total_input_tokens || 0} in / ${(u.total_output_tokens || 0) + (u.total_thinking_tokens || 0)} out`;

    const tag = document.getElementById("localOnlyTag");
    tag.textContent = localOnly ? "LOCAL ONLY" : "L0+L1";
    tag.classList.toggle("local-only", localOnly);

    setFieldIfIdle("cfgDailyUsd", cfg.daily_budget_usd);
    setFieldIfIdle("cfgMaxVision", cfg.max_vision_crops_per_day);
  }

  async function refreshAll() {
    if (refreshInFlight) {
      refreshQueued = true;
      return;
    }
    refreshInFlight = true;
    try {
      const [status, policy, runtimeData, winCfg, budget, fpAudit, rules, proposals, samplesData, netStatus, logsData] =
        await Promise.all([
          api("/api/status"),
          api("/api/policy"),
          api("/api/runtime"),
          api("/api/windows/config"),
          api("/api/budget"),
          api("/api/audit/false-positives"),
          api("/api/rules"),
          api("/api/proposals"),
          api("/api/inspector/samples?limit=30"),
          api("/api/network/status"),
          api("/api/logs?limit=250"),
        ]);

      showError("");
      currentMode = status.mode || "focus";
      const isPaused = currentMode === "paused";

      document.getElementById("hubDot").classList.add("online");
      const u = (budget && budget.usage) || {};
      const keyState = status.engine_configured ? "ИИ готов" : "нужен API-ключ";
      document.getElementById("hubStatusLine").textContent =
        `${isPaused ? "Пауза" : `Активен (${currentMode})`} · ${keyState} · $${Number(u.spent_usd || 0).toFixed(3)}/$${Number(u.daily_budget_usd || 0).toFixed(2)}`;

      const btnPause = document.getElementById("btnTogglePause");
      btnPause.textContent = isPaused ? "Продолжить" : "Пауза";
      btnPause.classList.toggle("primary", !isPaused);
      btnPause.classList.toggle("warn-active", isPaused);

      if (!isPaused) {
        setFieldIfIdle("modeSelect", currentMode === "balanced" ? "balanced" : "focus");
      }

      document.getElementById("cenOff").classList.toggle("active", status.censorship_mode === "off");
      document.getElementById("cenBlur").classList.toggle("active", status.censorship_mode === "soft_blur");
      document.getElementById("cenHide").classList.toggle("active", status.censorship_mode === "strict_hide");
      document.getElementById("cenFull").classList.toggle("active", status.censorship_mode === "focus_full");

      const maskPct = Math.round(Number(winCfg && winCfg.mask_opacity !== undefined ? winCfg.mask_opacity : 0.42) * 100);
      setFieldIfIdle("maskOpacitySlider", maskPct);
      document.getElementById("maskOpacityVal").textContent = `${maskPct}%`;

      const darkPct = Math.round(Number(winCfg && winCfg.mask_darkness !== undefined ? winCfg.mask_darkness : 0.75) * 100);
      setFieldIfIdle("maskDarknessSlider", darkPct);
      document.getElementById("maskDarknessVal").textContent = `${darkPct}%`;

      const photoName = String((winCfg && winCfg.mask_image_name) || "");
      const photoEnabled = Boolean(winCfg && winCfg.mask_image_enabled);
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
      if (!photoName) {
        loadedMaskPhotoSig = "";
        if (thumbPhoto) {
          thumbPhoto.classList.add("hidden");
          thumbPhoto.removeAttribute("src");
        }
      } else if (loadedMaskPhotoSig !== photoName) {
        loadedMaskPhotoSig = photoName;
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

      const agent = status.agent || {};
      document.getElementById("btnToggleFrame").classList.toggle("active", Boolean(agent.frame_visible));
      document.getElementById("btnTogglePet").classList.toggle("active", agent.pet_visible !== false);

      const enginesList = status.engines || [];
      const googleInfo = enginesList.find((e) => e.provider === "google");
      const oaiInfo = enginesList.find((e) => e.provider === "openai_compat");
      const gTxt = googleInfo && googleInfo.configured ? `google: ${googleInfo.key_masked}` : "google: нет ключа";
      const oTxt = oaiInfo && oaiInfo.configured ? `openai: ${oaiInfo.key_masked || "ok"}` : "openai: нет";
      document.getElementById("engineKeysStatus").textContent = `${gTxt} · ${oTxt}`;

      const activeEngine = policy.active_engine || "google";
      setFieldIfIdle("cfgActiveEngine", activeEngine);
      const prof = (policy.engines || {})[activeEngine] || {};
      const rt = (runtimeData && runtimeData.runtime) || {};
      setFieldIfIdle("cfgOpenaiBaseUrl", rt.openai_base_url || "");
      setFieldIfIdle("cfgDecisionModel", prof.decision_model || "");
      setFieldIfIdle("cfgTextModel", prof.text_model || "");
      setFieldIfIdle("cfgVisionModel", prof.vision_model || "");
      setFieldIfIdle("cfgEmbedModel", prof.embed_model || "");
      setFieldIfIdle("cfgThinkingLevel", prof.thinking_level || "MINIMAL");
      setFieldIfIdle("blockDescriptionInput", policy.custom_prompt || "");

      renderSamples(samplesData.samples || []);
      renderRulesAndProposals(rules.rules || [], proposals.proposals || []);
      renderFalsePositives(fpAudit);
      renderBudgetAndFunnel(status.funnel, budget);

      cachedLogEntries = Array.isArray(logsData.entries) ? logsData.entries : [];
      renderLogsList();

      netOnline = Boolean(netStatus && netStatus.network_worker_online);
      const quickNetBtn = document.getElementById("btnQuickNet");
      quickNetBtn.textContent = netOnline ? "Сеть: Вкл" : "Сеть: Выкл";
      quickNetBtn.classList.toggle("ok-active", netOnline);

      const netBtn = document.getElementById("btnNetToggle");
      netBtn.textContent = netOnline ? "Выключить перехват" : "Включить перехват";
      netBtn.classList.toggle("danger", netOnline);
      netBtn.classList.toggle("primary", !netOnline);

      const ctrl = (netStatus && netStatus.controller) || {};
      const vpns = Array.isArray(netStatus.vpn_adapters) ? netStatus.vpn_adapters : [];
      const vpnTxt = vpns.length
        ? vpns.map((v) => `${v.name} (${v.description})`).join(", ")
        : "активный TUN/VPN не обнаружен";
      const upTxt = ctrl.upstream_proxy ? ` · upstream: ${ctrl.upstream_proxy}` : "";
      document.getElementById("netStatusLine").textContent = netOnline
        ? `Перехват АКТИВЕН (${ctrl.listen_host || "127.0.0.1"}:${ctrl.listen_port || 8080}${upTxt}) · VPN: ${vpnTxt}`
        : `Перехват выключен · VPN: ${vpnTxt}`;

      const ca = (netStatus && netStatus.ca) || {};
      document.getElementById("netCaLine").textContent = ca.windows_current_user_root_trusted
        ? "HTTPS CA: доверен в Windows CurrentUser\\Root"
        : "HTTPS CA: не установлен (установится автоматически при включении)";
    } catch (err) {
      document.getElementById("hubDot").classList.remove("online");
      showError(err.message);
    } finally {
      refreshInFlight = false;
      lastRefreshEnd = Date.now();
      if (refreshQueued) {
        refreshQueued = false;
        scheduleRefresh(350);
      }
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
      const etype = msg && msg.type ? String(msg.type) : "";
      if (etype === "hub.snapshot" || etype === "worker.heartbeat" || etype === "window.changed") return;
      if (etype === "log.entry") {
        appendLiveLogEntry(msg.payload);
        return;
      }
      if (etype === "inspector.stopped") {
        exploreActive = false;
        updateExploreButton();
        scheduleRefresh(150);
        return;
      }
      if (etype === "inspector.sample_added") {
        scheduleRefresh(150);
        return;
      }
      scheduleRefresh(350);
    };
    ws.onclose = () => {
      setTimeout(connectHubWs, 2500);
    };
  }

  async function toggleNetwork() {
    showError("");
    if (netOnline) {
      await api("/api/network/stop", { method: "POST" });
    } else {
      const res = await api("/api/network/start", { method: "POST" });
      if (!res.started && res.error) {
        showError(res.error);
      }
    }
    await refreshAll();
  }

  document.getElementById("tabBtnBlocking").addEventListener("click", () => switchTab("blocking"));
  document.getElementById("tabBtnLogs").addEventListener("click", () => switchTab("logs"));
  document.getElementById("tabBtnSettings").addEventListener("click", () => switchTab("settings"));

  document.getElementById("btnTogglePause").addEventListener("click", async () => {
    const nextMode = currentMode === "paused" ? "focus" : "paused";
    await api("/api/policy", { method: "PUT", body: JSON.stringify({ mode: nextMode }) });
    await refreshAll();
  });

  document.getElementById("modeSelect").addEventListener("change", async (e) => {
    await api("/api/policy", { method: "PUT", body: JSON.stringify({ mode: e.target.value }) });
    await refreshAll();
  });

  document.getElementById("btnQuickNet").addEventListener("click", toggleNetwork);
  document.getElementById("btnNetToggle").addEventListener("click", toggleNetwork);

  document.getElementById("btnCollapseDrawer").addEventListener("click", async () => {
    await api("/api/agent/config", { method: "PUT", body: JSON.stringify({ drawer_open: false }) });
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "drawer.toggle", payload: { open: false } }));
    }
  });

  for (const [btnId, cenMode] of [
    ["cenOff", "off"],
    ["cenBlur", "soft_blur"],
    ["cenHide", "strict_hide"],
    ["cenFull", "focus_full"],
  ]) {
    document.getElementById(btnId).addEventListener("click", async () => {
      await api("/api/policy", { method: "PUT", body: JSON.stringify({ censorship_mode: cenMode }) });
      await refreshAll();
    });
  }

  const slider = document.getElementById("maskOpacitySlider");
  slider.addEventListener("input", () => {
    document.getElementById("maskOpacityVal").textContent = `${slider.value}%`;
  });
  slider.addEventListener("change", async () => {
    await api("/api/windows/config", {
      method: "PUT",
      body: JSON.stringify({ mask_opacity: Number(slider.value) / 100.0 }),
    });
    await refreshAll();
  });

  const darkSlider = document.getElementById("maskDarknessSlider");
  darkSlider.addEventListener("input", () => {
    document.getElementById("maskDarknessVal").textContent = `${darkSlider.value}%`;
  });
  darkSlider.addEventListener("change", async () => {
    await api("/api/windows/config", {
      method: "PUT",
      body: JSON.stringify({ mask_darkness: Number(darkSlider.value) / 100.0 }),
    });
    await refreshAll();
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
    showError("");
    try {
      const b64 = await convertImageFileToPngBase64(file);
      loadedMaskPhotoSig = null;
      await api("/api/windows/mask-image", {
        method: "POST",
        body: JSON.stringify({ image_b64: b64, filename: file.name || "frame.png" }),
      });
      maskPhotoInput.value = "";
      await refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("chkMaskPhotoEnabled").addEventListener("change", async (e) => {
    await api("/api/windows/config", {
      method: "PUT",
      body: JSON.stringify({ mask_image_enabled: Boolean(e.target.checked) }),
    });
    await refreshAll();
  });

  document.getElementById("btnClearMaskPhoto").addEventListener("click", async () => {
    loadedMaskPhotoSig = null;
    await api("/api/windows/mask-image", { method: "DELETE" });
    await refreshAll();
  });

  document.getElementById("btnToggleExplore").addEventListener("click", async () => {
    if (!exploreActive) {
      await api("/api/inspector/session/start", { method: "POST" });
      exploreActive = true;
    } else {
      await api("/api/inspector/session/stop", { method: "POST" });
      exploreActive = false;
    }
    updateExploreButton();
  });

  document.getElementById("btnClearSamples").addEventListener("click", async () => {
    sampleScopes = {};
    await api("/api/inspector/samples", { method: "DELETE" });
    document.getElementById("generateResultBox").classList.add("hidden");
    document.getElementById("planPreviewBox").classList.add("hidden");
    await refreshAll();
  });

  document.getElementById("btnPreviewPlan").addEventListener("click", async () => {
    showError("");
    try {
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
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("btnGenerate").addEventListener("click", async () => {
    showError("");
    const description = document.getElementById("blockDescriptionInput").value.trim();
    const autoApply = document.getElementById("chkAutoApply").checked;
    const abstractEnabled = document.getElementById("chkAbstractEnabled").checked;
    try {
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
      await refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("btnTestAbstract").addEventListener("click", async () => {
    showError("");
    const txt = document.getElementById("abstractTestInput").value.trim();
    if (!txt) return;
    const resBox = document.getElementById("abstractTestResult");
    try {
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
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("btnClearAllRules").addEventListener("click", async () => {
    await api("/api/rules", { method: "DELETE" });
    await refreshAll();
  });

  document.getElementById("btnNetCaInstall").addEventListener("click", async () => {
    const res = await api("/api/network/ca/install", { method: "POST" });
    if (!res.installed) showError(res.error || res.stderr || "Не удалось установить HTTPS CA.");
    await refreshAll();
  });

  document.getElementById("btnNetCaRemove").addEventListener("click", async () => {
    await api("/api/network/ca/remove", { method: "POST" });
    await refreshAll();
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
    await api("/api/logs", { method: "DELETE" });
    cachedLogEntries = [];
    renderLogsList();
  });

  document.getElementById("btnAuditLocal").addEventListener("click", async () => {
    const data = await api("/api/audit/false-positives/run", {
      method: "POST",
      body: JSON.stringify({ use_ai: false }),
    });
    renderFalsePositives(data);
  });

  document.getElementById("btnSaveEngineKey").addEventListener("click", async () => {
    const provider = document.getElementById("cfgKeyProvider").value;
    const key = document.getElementById("engineKeyInput").value.trim();
    await api("/api/secrets/engine-key", {
      method: "PUT",
      body: JSON.stringify({ provider, api_key: key }),
    });
    document.getElementById("engineKeyInput").value = "";
    await refreshAll();
    if (key) await runKeyTest("");
  });

  document.getElementById("btnTestEngineKey").addEventListener("click", async () => {
    await runKeyTest(document.getElementById("engineKeyInput").value);
  });

  document.getElementById("btnClearEngineKey").addEventListener("click", async () => {
    const provider = document.getElementById("cfgKeyProvider").value;
    await api("/api/secrets/engine-key", {
      method: "PUT",
      body: JSON.stringify({ provider, api_key: "" }),
    });
    document.getElementById("engineKeyTestBox").classList.add("hidden");
    await refreshAll();
  });

  document.getElementById("btnSaveEngineCfg").addEventListener("click", async () => {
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
    await refreshAll();
  });

  document.getElementById("btnSaveBudgetCfg").addEventListener("click", async () => {
    await api("/api/budget/config", {
      method: "PUT",
      body: JSON.stringify({
        daily_budget_usd: Number(document.getElementById("cfgDailyUsd").value),
        max_vision_crops_per_day: Number(document.getElementById("cfgMaxVision").value),
      }),
    });
    await refreshAll();
  });

  document.getElementById("btnToggleFrame").addEventListener("click", async () => {
    const next = !document.getElementById("btnToggleFrame").classList.contains("active");
    await api("/api/agent/config", { method: "PUT", body: JSON.stringify({ frame_visible: next }) });
    await refreshAll();
  });

  document.getElementById("btnTogglePet").addEventListener("click", async () => {
    const next = !document.getElementById("btnTogglePet").classList.contains("active");
    await api("/api/agent/config", { method: "PUT", body: JSON.stringify({ pet_visible: next }) });
    await refreshAll();
  });

  document.getElementById("btnClearCache").addEventListener("click", async () => {
    await api("/api/cache/clear", { method: "POST" });
    await refreshAll();
  });

  document.getElementById("btnQuitApp").addEventListener("click", async () => {
    await api("/api/app/shutdown", { method: "POST" });
  });

  updateExploreButton();
  refreshAll();
  connectHubWs();
})();
