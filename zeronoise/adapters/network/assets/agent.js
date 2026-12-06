/* ZeroNoise universal site-agnostic Level-3 browser agent (Trusted-Types safe, same-origin bridge) */
(() => {
  "use strict";
  if (window.__ZERONOISE_AGENT_ACTIVE__) return;
  window.__ZERONOISE_AGENT_ACTIVE__ = true;

  const scriptEl = document.querySelector('script[data-zn-agent="1"]');
  if (!scriptEl) return;

  const BRIDGE_PREFIX = scriptEl.getAttribute("data-zn-prefix") || "/.__zeronoise__";
  const BRIDGE_TOKEN = scriptEl.getAttribute("data-zn-token") || "";
  if (!BRIDGE_TOKEN) return;

  const preblockedUrls = new Set();
  const rawPreblocked = scriptEl.getAttribute("data-zn-preblocked");
  if (rawPreblocked) {
    try {
      const parsed = JSON.parse(rawPreblocked);
      if (Array.isArray(parsed)) {
        for (const u of parsed) {
          if (typeof u === "string" && u) preblockedUrls.add(u);
        }
      }
    } catch {}
  }

  const hostDomain = (location.hostname || "").replace(/^www\./i, "").toLowerCase();
  const IS_YOUTUBE = hostDomain === "youtube.com" || hostDomain.endsWith(".youtube.com");
  const IS_SOCIAL_FEED = ["x.com", "twitter.com", "reddit.com", "threads.net", "vk.com", "bsky.app"].some(
    (h) => hostDomain === h || hostDomain.endsWith(`.${h}`)
  );

  const SEMANTIC_CARD_SELECTOR = 'article,[role="article"],[data-testid="tweet"],aside,.card,.post,.feed-item';
  const TAB_CHIP_SELECTOR = '[role="tab"],[role="tablist"] button,[role="tablist"] a,yt-chip-cloud-chip-renderer,iron-selector button,chip-shape button';
  const DURATION_ONLY_RE = /^\d{1,2}:\d{2}(:\d{2})?$/;
  const UNIVERSAL_TAB_RE = /^(все|all|главная|home)$/i;
  const MAX_BATCH = 24;
  const MIN_IMMEDIATE_FLUSH = 2;
  const DEBOUNCE_MS = 75;

  const pendingQueue = [];
  const inFlightKeys = new Set();
  const cardRegistry = new WeakMap();
  let batchTimer = null;
  let hiddenCount = 0;
  let revealAll = false;
  let lastFeedbackVectorId = null;

  function ensurePill() {
    let pill = document.getElementById("zn-status-pill");
    if (pill || !document.body) return pill;
    pill = document.createElement("div");
    pill.id = "zn-status-pill";
    pill.className = "zn-pill";

    const label = document.createElement("span");
    label.id = "zn-pill-count";
    pill.appendChild(label);

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "zn-btn";
    toggleBtn.textContent = "Показать";
    toggleBtn.addEventListener("click", () => {
      revealAll = !revealAll;
      document.body.classList.toggle("zn-reveal-hidden", revealAll);
      toggleBtn.textContent = revealAll ? "Скрыть" : "Показать";
    });
    pill.appendChild(toggleBtn);

    const undoBtn = document.createElement("button");
    undoBtn.type = "button";
    undoBtn.id = "zn-pill-undo";
    undoBtn.className = "zn-btn";
    undoBtn.textContent = "Отменить";
    undoBtn.style.display = "none";
    undoBtn.addEventListener("click", async () => {
      if (lastFeedbackVectorId === null) return;
      const vid = lastFeedbackVectorId;
      lastFeedbackVectorId = null;
      undoBtn.style.display = "none";
      try {
        await bridgePost("/undo", { vector_id: vid });
      } catch {}
    });
    pill.appendChild(undoBtn);

    document.body.appendChild(pill);
    return pill;
  }

  function updatePill() {
    const pill = ensurePill();
    if (!pill) return;
    const countEl = document.getElementById("zn-pill-count");
    const undoBtn = document.getElementById("zn-pill-undo");
    if (countEl) {
      countEl.textContent = `ZeroNoise: скрыто ${hiddenCount}`;
    }
    if (undoBtn) {
      undoBtn.style.display = lastFeedbackVectorId !== null ? "inline-block" : "none";
    }
    pill.classList.toggle("zn-visible", hiddenCount > 0 || lastFeedbackVectorId !== null);
  }

  async function bridgePost(subPath, bodyObj) {
    const resp = await fetch(`${BRIDGE_PREFIX}${subPath}`, {
      method: "POST",
      credentials: "omit",
      headers: {
        "Content-Type": "application/json",
        "X-ZN-Bridge-Token": BRIDGE_TOKEN,
      },
      body: JSON.stringify(bodyObj),
    });
    if (!resp.ok) throw new Error(`Bridge HTTP ${resp.status}`);
    return await resp.json();
  }

  function isMainReadingBlock(el) {
    if (IS_SOCIAL_FEED) return false;
    if (el.closest('[data-testid="cellInnerDiv"],[aria-label*="Timeline"],[aria-label*="Лента"]')) {
      return false;
    }
    if (el.tagName !== "ARTICLE" && el.getAttribute("role") !== "article") return false;
    const allArticles = document.querySelectorAll('article,[role="article"]');
    const txtLen = (el.innerText || el.textContent || "").trim().length;
    if (allArticles.length <= 1 && txtLen > 1400) return true;
    const rect = el.getBoundingClientRect();
    if (rect.height > window.innerHeight * 0.85 && txtLen > 1800) {
      return true;
    }
    return false;
  }

  function looksLikeRepeatingCard(el) {
    if (!(el instanceof HTMLElement)) return false;
    if (el.matches("nav,header,footer,form,script,style,aside")) return false;
    if (el.closest("nav,header,footer,[role='navigation'],[role='banner']")) return false;
    if (el.querySelector('article,[role="article"],[data-testid="tweet"]')) return false;
    if (el.querySelectorAll("a[href]").length > 12) return false;
    const txt = (el.textContent || "").trim().replace(/\s+/g, " ");
    if (txt.length < 8 || txt.length > 800) return false;
    return Boolean(el.querySelector("a[href]"));
  }

  function collectRepeatingSiblings(root) {
    const found = [];
    const containers = root.querySelectorAll("main, [role='main'], section, ul, ol, div");
    for (const box of containers) {
      const children = Array.from(box.children);
      if (children.length < 3 || children.length > 80) continue;
      const byTag = new Map();
      for (const ch of children) {
        if (!(ch instanceof HTMLElement)) continue;
        byTag.set(ch.tagName, (byTag.get(ch.tagName) || 0) + 1);
      }
      for (const [tagName, count] of byTag.entries()) {
        if (count < 3) continue;
        const matched = children.filter((c) => c.tagName === tagName && looksLikeRepeatingCard(c));
        if (matched.length >= 3) {
          for (const item of matched) found.push(item);
        }
      }
    }
    return found;
  }

  function collectTabChips(root) {
    const found = [];
    if (!root || typeof root.querySelectorAll !== "function") return found;
    if (root instanceof HTMLElement && root.matches(TAB_CHIP_SELECTOR)) {
      const txt = (root.textContent || root.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ");
      if (txt.length >= 2 && txt.length <= 60 && !UNIVERSAL_TAB_RE.test(txt)) {
        found.push(root);
      }
    }
    for (const node of root.querySelectorAll(TAB_CHIP_SELECTOR)) {
      if (!(node instanceof HTMLElement)) continue;
      const txt = (node.textContent || node.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ");
      if (txt.length >= 2 && txt.length <= 60 && !UNIVERSAL_TAB_RE.test(txt)) {
        found.push(node);
      }
    }
    return found;
  }

  function extractCardInfo(el) {
    if (!(el instanceof HTMLElement)) return null;
    if (el.id === "zn-status-pill" || el.closest("#zn-status-pill")) return null;
    if (isMainReadingBlock(el)) return null;

    if (el.matches(TAB_CHIP_SELECTOR)) {
      const tabTitle = (el.textContent || el.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ");
      if (tabTitle.length < 2 || tabTitle.length > 60 || UNIVERSAL_TAB_RE.test(tabTitle)) return null;
      const tabUrl = `${location.origin}${location.pathname}#tab:${tabTitle.toLowerCase()}`;
      return {
        key: `tab|${tabTitle.toLowerCase()}`,
        title: `Вкладка: ${tabTitle}`.slice(0, 300),
        url: tabUrl,
        snippet: tabTitle,
        isTab: true,
      };
    }

    let rawTitle = "";
    const tweetTextNode = el.querySelector('[data-testid="tweetText"]');
    if (tweetTextNode) {
      const bodyTxt = (tweetTextNode.textContent || "").trim().replace(/\s+/g, " ");
      const userNode = el.querySelector('[data-testid="User-Name"]');
      const userTxt = userNode ? (userNode.textContent || "").trim().replace(/\s+/g, " ") : "";
      if (bodyTxt) {
        rawTitle = userTxt && userTxt.length <= 80 ? `${userTxt}: ${bodyTxt}` : bodyTxt;
      }
    }

    if (!rawTitle) {
      const headingNode = el.querySelector("h1, h2, h3, h4, [role='heading']");
      if (headingNode) {
        const hTxt = (headingNode.textContent || headingNode.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ");
        if (hTxt && !DURATION_ONLY_RE.test(hTxt)) {
          rawTitle = hTxt;
        }
      }
    }

    const fullText = (el.innerText || el.textContent || "").trim().replace(/\s+/g, " ");
    if (rawTitle.length < 4 && el.matches('article,[role="article"],[data-testid="tweet"]') && fullText.length >= 12) {
      rawTitle = fullText;
    }

    if (rawTitle.length < 4) {
      let best = rawTitle;
      for (const link of el.querySelectorAll("a[title], a[aria-label], a[href]")) {
        const candidates = [
          link.getAttribute("title") || "",
          link.getAttribute("aria-label") || "",
          link.textContent || "",
        ];
        for (const cand of candidates) {
          const clean = cand.trim().replace(/\s+/g, " ");
          if (!clean || DURATION_ONLY_RE.test(clean)) continue;
          if (clean.length > best.length) best = clean;
        }
      }
      rawTitle = best;
    }
    if (!rawTitle) {
      rawTitle = fullText;
    }
    if (!rawTitle || rawTitle.length < 4 || DURATION_ONLY_RE.test(rawTitle)) return null;

    const linkNode = el.querySelector('a[href*="/status/"], a[href]');
    const rawUrl = linkNode ? linkNode.href || "" : location.href;

    const snippet = fullText === rawTitle ? "" : fullText.slice(0, 400);
    const key = `${rawUrl}|${rawTitle.slice(0, 120)}`;
    return {
      key,
      title: rawTitle.slice(0, 300),
      url: rawUrl,
      snippet,
      isTab: false,
    };
  }

  function attachHoverControls(el, info) {
    const existing = el.querySelector(":scope > .zn-hover-bar");
    if (existing) {
      existing.dataset.znTitle = info.title;
      existing.dataset.znUrl = info.url;
      return;
    }
    el.classList.add("zn-card-host");
    const bar = document.createElement("div");
    bar.className = "zn-hover-bar";
    bar.dataset.znTitle = info.title;
    bar.dataset.znUrl = info.url;

    const btnNoise = document.createElement("button");
    btnNoise.type = "button";
    btnNoise.className = "zn-btn zn-btn-noise";
    btnNoise.textContent = "Шум";
    btnNoise.addEventListener("click", async (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (!el.classList.contains("zn-hidden")) {
        el.classList.add("zn-hidden");
        hiddenCount += 1;
      }
      try {
        const res = await bridgePost("/feedback", {
          text: bar.dataset.znTitle || info.title,
          domain: hostDomain,
          desired_action: "BLOCK",
        });
        if (typeof res.vector_id === "number") {
          lastFeedbackVectorId = res.vector_id;
        }
      } catch {}
      updatePill();
    });

    const btnUseful = document.createElement("button");
    btnUseful.type = "button";
    btnUseful.className = "zn-btn zn-btn-useful";
    btnUseful.textContent = "Полезно";
    btnUseful.addEventListener("click", async (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (el.classList.contains("zn-hidden")) {
        el.classList.remove("zn-hidden");
        hiddenCount = Math.max(0, hiddenCount - 1);
      }
      try {
        const res = await bridgePost("/feedback", {
          text: bar.dataset.znTitle || info.title,
          domain: hostDomain,
          desired_action: "ALLOW",
        });
        if (typeof res.vector_id === "number") {
          lastFeedbackVectorId = res.vector_id;
        }
      } catch {}
      updatePill();
    });

    bar.appendChild(btnNoise);
    bar.appendChild(btnUseful);
    el.appendChild(bar);
  }

  function applyVerdict(el, verdict) {
    el.classList.remove("zn-pending");
    const wasHidden = el.classList.contains("zn-hidden");
    if (verdict === "BLOCK") {
      if (!wasHidden) {
        el.classList.add("zn-hidden");
        hiddenCount += 1;
        updatePill();
      }
    } else if (wasHidden) {
      el.classList.remove("zn-hidden");
      hiddenCount = Math.max(0, hiddenCount - 1);
      updatePill();
    }
  }

  async function flushBatch() {
    batchTimer = null;
    if (!pendingQueue.length) return;
    const chunk = pendingQueue.splice(0, MAX_BATCH);
    if (pendingQueue.length) {
      batchTimer = setTimeout(flushBatch, 15);
    }

    const itemsPayload = [];
    const byId = new Map();
    chunk.forEach((entry, idx) => {
      const reqId = `dom_${Date.now()}_${idx}`;
      byId.set(reqId, entry);
      itemsPayload.push({
        id: reqId,
        source: "dom",
        app_or_domain: hostDomain,
        url: entry.info.url,
        title: entry.info.title,
        snippet: entry.info.snippet,
      });
    });

    try {
      const data = await bridgePost("/classify", { items: itemsPayload });
      const results = Array.isArray(data.results) ? data.results : [];
      for (const dec of results) {
        const entry = byId.get(dec.id);
        if (!entry) continue;
        inFlightKeys.delete(entry.info.key);
        if (dec.deferred) {
          entry.el.classList.remove("zn-pending");
          delete entry.el.dataset.znKey;
          cardRegistry.delete(entry.el);
          continue;
        }
        if (entry.el.dataset.znKey === entry.info.key) {
          applyVerdict(entry.el, dec.verdict);
        }
      }
    } catch {
      for (const entry of chunk) {
        inFlightKeys.delete(entry.info.key);
        entry.el.classList.remove("zn-pending");
      }
    }
  }

  function scheduleCard(el) {
    const info = extractCardInfo(el);
    if (!info) return;
    if (el.dataset.znKey === info.key && cardRegistry.has(el)) return;

    if (el.dataset.znKey && el.dataset.znKey !== info.key && el.classList.contains("zn-hidden")) {
      el.classList.remove("zn-hidden");
      hiddenCount = Math.max(0, hiddenCount - 1);
      updatePill();
    }

    el.dataset.znKey = info.key;
    cardRegistry.set(el, info);
    if (!info.isTab) {
      attachHoverControls(el, info);
    }

    if (info.url && preblockedUrls.has(info.url)) {
      applyVerdict(el, "BLOCK");
      return;
    }

    if (inFlightKeys.has(info.key)) return;
    inFlightKeys.add(info.key);
    if (!info.isTab && !IS_YOUTUBE) {
      el.classList.add("zn-pending");
    }
    pendingQueue.push({ el, info });
    if (pendingQueue.length >= MIN_IMMEDIATE_FLUSH) {
      if (batchTimer) clearTimeout(batchTimer);
      flushBatch();
    } else if (!batchTimer) {
      batchTimer = setTimeout(flushBatch, DEBOUNCE_MS);
    }
  }

  function scanRoot(root) {
    if (!root || typeof root.querySelectorAll !== "function") return;
    if (IS_YOUTUBE) {
      for (const chip of collectTabChips(root)) {
        scheduleCard(chip);
      }
      return;
    }
    if (root instanceof HTMLElement && root.matches(SEMANTIC_CARD_SELECTOR)) {
      scheduleCard(root);
    }
    for (const node of root.querySelectorAll(SEMANTIC_CARD_SELECTOR)) {
      scheduleCard(node);
    }
    for (const node of collectRepeatingSiblings(root)) {
      scheduleCard(node);
    }
    for (const chip of collectTabChips(root)) {
      scheduleCard(chip);
    }
  }

  function scheduleSpaRescans() {
    const rescan = () => scanRoot(document.body || document.documentElement);
    setTimeout(rescan, 100);
    setTimeout(rescan, 450);
  }

  function start() {
    ensurePill();
    scanRoot(document.body || document.documentElement);

    const observer = new MutationObserver((mutations) => {
      for (const mut of mutations) {
        for (const added of mut.addedNodes) {
          if (added instanceof HTMLElement) {
            scanRoot(added);
          }
        }
      }
    });

    if (document.documentElement) {
      observer.observe(document.documentElement, { childList: true, subtree: true });
    }
    const origPush = history.pushState;
    if (typeof origPush === "function") {
      history.pushState = function (...args) {
        const out = origPush.apply(this, args);
        scheduleSpaRescans();
        return out;
      };
    }
    const origReplace = history.replaceState;
    if (typeof origReplace === "function") {
      history.replaceState = function (...args) {
        const out = origReplace.apply(this, args);
        scheduleSpaRescans();
        return out;
      };
    }
    let scrollTimer = null;
    window.addEventListener(
      "scroll",
      () => {
        if (scrollTimer !== null) return;
        scrollTimer = setTimeout(() => {
          scrollTimer = null;
          scanRoot(document.body || document.documentElement);
        }, 110);
      },
      { passive: true }
    );
    setInterval(() => {
      scanRoot(document.body || document.documentElement);
    }, 600);
    window.addEventListener("popstate", scheduleSpaRescans);
    window.addEventListener("hashchange", scheduleSpaRescans);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start, { once: true });
  } else {
    start();
  }
})();
