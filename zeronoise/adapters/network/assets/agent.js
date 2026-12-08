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

  function normalizeUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return "";
    try {
      const u = new URL(rawUrl, location.href);
      let pathname = u.pathname || "/";
      if (pathname.length > 1 && pathname.endsWith("/")) {
        pathname = pathname.slice(0, -1);
      }
      return `${u.origin}${pathname}${u.search}`;
    } catch {
      return rawUrl.split("#", 1)[0].trim();
    }
  }

  const preblockedUrls = new Set();
  const rawPreblocked = scriptEl.getAttribute("data-zn-preblocked");
  if (rawPreblocked) {
    try {
      const parsed = JSON.parse(rawPreblocked);
      if (Array.isArray(parsed)) {
        for (const u of parsed) {
          if (typeof u === "string" && u) {
            preblockedUrls.add(u);
            const norm = normalizeUrl(u);
            if (norm) preblockedUrls.add(norm);
          }
        }
      }
    } catch {}
  }

  const hostDomain = (location.hostname || "").replace(/^www\./i, "").toLowerCase();
  const IS_YOUTUBE = hostDomain === "youtube.com" || hostDomain.endsWith(".youtube.com");
  const IS_SOCIAL_FEED = ["x.com", "twitter.com", "reddit.com", "threads.net", "vk.com", "bsky.app"].some(
    (h) => hostDomain === h || hostDomain.endsWith(`.${h}`)
  );

  const PRIMARY_CARD_SELECTOR = 'article,[role="article"],[data-testid="tweet"]';
  const SECONDARY_CARD_SELECTOR = "aside,.card,.post,.feed-item";
  const SEMANTIC_CARD_SELECTOR = `${PRIMARY_CARD_SELECTOR},${SECONDARY_CARD_SELECTOR}`;
  const TAB_CHIP_SELECTOR = '[role="tab"],[role="tablist"] button,[role="tablist"] a,yt-chip-cloud-chip-renderer,iron-selector button,chip-shape button';
  const NON_NESTABLE_INTERACTIVE_TAGS = new Set(["BUTTON", "A", "INPUT", "SELECT", "TEXTAREA", "LABEL"]);
  const SKIP_TEXT_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"]);
  const DURATION_ONLY_RE = /^\d{1,2}:\d{2}(:\d{2})?$/;
  const UNIVERSAL_TAB_RE = /^(все|all|главная|home)$/i;
  const MAX_BATCH = 24;
  const MIN_IMMEDIATE_FLUSH = 2;
  const DEBOUNCE_MS = 75;
  const MAX_CACHE_ENTRIES = 2000;

  const pendingQueue = [];
  const inFlightByKey = new Map();
  const verdictCache = new Map();
  const deferredBackoffUntil = new Map();
  const coverSizeCache = new WeakMap();
  const cardRegistry = new WeakMap();
  const trackedElements = new Set();
  const blockedElements = new Set();
  const clickGuardAttached = new WeakSet();

  const dirtyScanRoots = new Set();
  const dirtyElements = new Set();
  let mutationFlushTimer = null;
  let needsPrune = false;
  let domMutationEpoch = 0;
  let lastFullScanEpoch = -1;
  let lastFullScanHref = "";

  let batchTimer = null;
  let revealAll = false;
  let lastFeedbackAction = null;

  function setDeferredBackoff(key, ttlMs) {
    if (!key) return;
    if (deferredBackoffUntil.has(key)) {
      deferredBackoffUntil.delete(key);
    } else if (deferredBackoffUntil.size >= MAX_CACHE_ENTRIES) {
      const oldest = deferredBackoffUntil.keys().next().value;
      if (oldest !== undefined) deferredBackoffUntil.delete(oldest);
    }
    deferredBackoffUntil.set(key, Date.now() + ttlMs);
  }

  function stripVolatileTitleSuffix(title) {
    return String(title || "")
      .replace(/\s*[•·|]\s*(?:\d+[.,]?\d*\s*(?:[kKmMкКмМ]|тыс\.?|млн\.?)?\s*(?:просмотр\w*|views?|watching|зрител\w*|лайк\w*|likes?|коммент\w*|comments?)?|\d+\s+(?:секунд\w*|минут\w*|час\w*|дн\w*|недел\w*|месяц\w*|год\w*|лет|seconds?|mins?|minutes?|hours?|days?|weeks?|months?|years?)\s+(?:назад|ago))/gi, "")
      .replace(/\s+\d+(?:[.,]\d+)?\s*(?:[kKmMкКмМ]|тыс\.?|млн\.?)\s*(?:просмотр\w*|views?)\b/gi, "")
      .replace(/\s+\d+\s+(?:мин\.?|час\.?|дн\.?|sec|min|hr)\s+(?:назад|ago)\b/gi, "")
      .replace(/\s+/g, " ")
      .trim();
  }

  function cacheVerdict(key, decision) {
    if (!key || !decision) return;
    if (verdictCache.has(key)) {
      verdictCache.delete(key);
    } else if (verdictCache.size >= MAX_CACHE_ENTRIES) {
      const oldest = verdictCache.keys().next().value;
      if (oldest !== undefined) verdictCache.delete(oldest);
    }
    verdictCache.set(key, {
      verdict: decision.verdict === "BLOCK" ? "BLOCK" : "ALLOW",
      category: String(decision.category || "").slice(0, 48),
      reason: String(decision.reason || "").slice(0, 140),
    });
  }

  function isOwnUi(node) {
    if (!(node instanceof Element)) return false;
    if (
      node.id === "zn-status-pill" ||
      node.id === "zn-page-block-cover" ||
      node.getAttribute("data-zn-ui") === "1" ||
      node.getAttribute("data-zn-ssr-blackout") === "1"
    ) {
      return true;
    }
    return Boolean(node.closest('#zn-status-pill,#zn-page-block-cover,[data-zn-ui="1"],[data-zn-ssr-blackout="1"]'));
  }

  function getCleanText(el) {
    if (!(el instanceof Element)) return "";
    const parts = [];
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT, {
      acceptNode(textNode) {
        let p = textNode.parentElement;
        while (p && p !== el) {
          if (p.getAttribute("data-zn-ui") === "1" || SKIP_TEXT_TAGS.has(p.tagName)) {
            return NodeFilter.FILTER_REJECT;
          }
          p = p.parentElement;
        }
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    let current = walker.nextNode();
    while (current) {
      const val = current.nodeValue;
      if (val && val.trim()) parts.push(val);
      current = walker.nextNode();
    }
    return parts.join(" ").replace(/\s+/g, " ").trim();
  }

  function queryClean(el, selector) {
    const nodes = el.querySelectorAll(selector);
    for (const node of nodes) {
      if (!node.closest('[data-zn-ui="1"]')) return node;
    }
    return null;
  }

  function queryCleanAll(el, selector) {
    const out = [];
    for (const node of el.querySelectorAll(selector)) {
      if (!node.closest('[data-zn-ui="1"]')) out.push(node);
    }
    return out;
  }

  function liveBlockedCount() {
    for (const el of Array.from(blockedElements)) {
      if (!el.isConnected || !el.classList.contains("zn-hidden")) {
        blockedElements.delete(el);
      }
    }
    const ssrCount = document.querySelectorAll('[data-zn-ssr-blackout="1"]').length;
    return blockedElements.size + ssrCount;
  }

  function ensurePill() {
    let pill = document.getElementById("zn-status-pill");
    if (pill || !document.body) return pill;
    pill = document.createElement("div");
    pill.id = "zn-status-pill";
    pill.className = "zn-pill";
    pill.setAttribute("data-zn-ui", "1");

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
      if (!lastFeedbackAction) return;
      const action = lastFeedbackAction;
      lastFeedbackAction = null;
      undoBtn.style.display = "none";
      if (action.prevDecision) {
        cacheVerdict(action.key, action.prevDecision);
      } else {
        verdictCache.delete(action.key);
      }
      applyKeyDecisionAcrossDom(action.key, action.prevDecision || { verdict: "ALLOW", category: "", reason: "" });
      try {
        await bridgePost("/undo", { vector_id: action.vectorId });
      } catch {}
      updatePill();
    });
    pill.appendChild(undoBtn);

    document.body.appendChild(pill);
    return pill;
  }

  function updatePill() {
    const pill = ensurePill();
    if (!pill) return;
    const count = liveBlockedCount();
    const countEl = document.getElementById("zn-pill-count");
    const undoBtn = document.getElementById("zn-pill-undo");
    if (countEl) {
      countEl.textContent = `ZeroNoise: скрыто ${count}`;
    }
    if (undoBtn) {
      undoBtn.style.display = lastFeedbackAction !== null ? "inline-block" : "none";
    }
    pill.classList.toggle("zn-visible", count > 0 || lastFeedbackAction !== null);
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
    const txtLen = getCleanText(el).length;
    if (allArticles.length <= 1 && txtLen > 1400) return true;
    const rect = el.getBoundingClientRect();
    if (window.innerHeight > 0 && rect.height > window.innerHeight * 0.85 && txtLen > 1800) {
      return true;
    }
    return false;
  }

  function hasValidCardGeometry(el, isTab) {
    if (!el.isConnected) return false;
    const rect = el.getBoundingClientRect();
    if (isTab) {
      return rect.width >= 16 && rect.height >= 14;
    }
    if (rect.width < 48 || rect.height < 20) return false;
    if (
      window.innerWidth > 0 &&
      window.innerHeight > 0 &&
      rect.width >= window.innerWidth * 0.92 &&
      rect.height >= window.innerHeight * 0.85
    ) {
      return false;
    }
    return true;
  }

  function isSidebarOrContainerAside(el) {
    if (el.tagName !== "ASIDE") return false;
    if (queryClean(el, "nav,[role='navigation']")) return true;
    if (queryCleanAll(el, "a[href]").length > 18) return true;
    if (getCleanText(el).length > 2500) return true;
    return false;
  }

  function hasBoundAncestor(el) {
    return Boolean(el.parentElement && el.parentElement.closest('[data-zn-bound="1"]'));
  }

  function hasBoundDescendant(el) {
    return Boolean(el.querySelector('[data-zn-bound="1"]'));
  }

  function isInteractiveTagOrTab(el, info) {
    return Boolean((info && info.isTab) || NON_NESTABLE_INTERACTIVE_TAGS.has(el.tagName));
  }

  function resolveCardEligibility(el, kind) {
    if (!(el instanceof HTMLElement)) return false;
    if (isOwnUi(el)) return false;
    if (hasBoundAncestor(el)) return false;

    if (kind === "tab") {
      if (el.parentElement && el.parentElement.closest(TAB_CHIP_SELECTOR)) return false;
      return hasValidCardGeometry(el, true);
    }

    if (kind === "primary") {
      const outerPrimary = el.parentElement ? el.parentElement.closest(PRIMARY_CARD_SELECTOR) : null;
      if (outerPrimary && !isMainReadingBlock(outerPrimary)) return false;
      if (isMainReadingBlock(el)) return false;
      return hasValidCardGeometry(el, false);
    }

    if (kind === "secondary") {
      if (el.closest("nav,header,footer,[role='navigation'],[role='banner']")) return false;
      if (isSidebarOrContainerAside(el)) return false;
      const outerPrimary = el.parentElement ? el.parentElement.closest(PRIMARY_CARD_SELECTOR) : null;
      if (outerPrimary && !isMainReadingBlock(outerPrimary)) return false;
      if (queryClean(el, PRIMARY_CARD_SELECTOR)) return false;
      if (queryClean(el, SECONDARY_CARD_SELECTOR)) return false;
      return hasValidCardGeometry(el, false);
    }

    if (kind === "repeating") {
      if (hasBoundDescendant(el)) return false;
      if (queryClean(el, SEMANTIC_CARD_SELECTOR) || queryClean(el, TAB_CHIP_SELECTOR)) return false;
      return hasValidCardGeometry(el, false);
    }

    return false;
  }

  function looksLikeRepeatingCard(el) {
    if (!(el instanceof HTMLElement)) return false;
    if (isOwnUi(el) || hasBoundAncestor(el) || hasBoundDescendant(el)) return false;
    if (el.matches("nav,header,footer,form,script,style,aside,menu")) return false;
    if (
      el.closest(
        "nav,header,footer,[role='navigation'],[role='banner'],[role='tablist'],[role='menu'],[role='menubar'],[role='breadcrumb']"
      )
    ) {
      return false;
    }
    if (queryClean(el, SEMANTIC_CARD_SELECTOR) || queryClean(el, TAB_CHIP_SELECTOR)) return false;
    const links = queryCleanAll(el, "a[href]");
    if (links.length === 0 || links.length > 14) return false;
    const isShortFeedLink = Boolean(queryClean(el, 'a[href*="/shorts/"], a[href*="/reels/"]'));
    const txt = getCleanText(el);
    if (!isShortFeedLink && (txt.length < 4 || txt.length > 800)) return false;
    if (txt.length > 800) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width < 80 || rect.height < 22) return false;
    if (
      window.innerWidth > 0 &&
      window.innerHeight > 0 &&
      rect.width >= window.innerWidth * 0.92 &&
      rect.height >= window.innerHeight * 0.85
    ) {
      return false;
    }
    return true;
  }

  function collectRepeatingSiblings(root) {
    const rawCandidates = [];
    const containers = [];
    if (root instanceof HTMLElement && root.children && root.children.length >= 2) {
      containers.push(root);
    }
    if (root && typeof root.querySelectorAll === "function") {
      for (const el of root.querySelectorAll("main, [role='main'], [role='list'], [role='grid'], [role='feed'], section, ul, ol, div")) {
        containers.push(el);
      }
      // Also discover custom-element shelves/lists wrapping short-form video links (/shorts/, /reels/)
      for (const link of root.querySelectorAll('a[href*="/shorts/"], a[href*="/reels/"]')) {
        let p = link.parentElement;
        for (let depth = 0; depth < 5 && p && p !== document.body; depth += 1) {
          if (p.children && p.children.length >= 2) {
            containers.push(p);
          }
          p = p.parentElement;
        }
      }
    }
    const seenBoxes = new Set();
    for (const box of containers) {
      if (seenBoxes.has(box)) continue;
      seenBoxes.add(box);
      if (isOwnUi(box) || box.closest('[data-zn-bound="1"],nav,header,footer,[role="navigation"],[role="banner"],[role="tablist"]')) {
        continue;
      }
      const children = Array.from(box.children);
      if (children.length < 2 || children.length > 160) continue;
      const byTag = new Map();
      for (const ch of children) {
        if (!(ch instanceof HTMLElement)) continue;
        byTag.set(ch.tagName, (byTag.get(ch.tagName) || 0) + 1);
      }
      for (const [tagName, count] of byTag.entries()) {
        if (count < 2) continue;
        const matched = children.filter((c) => c.tagName === tagName && looksLikeRepeatingCard(c));
        const minRequired = count >= 3 ? 3 : matched.every((c) => Boolean(queryClean(c, "img,picture,video"))) ? 2 : 3;
        if (matched.length >= minRequired) {
          for (const item of matched) rawCandidates.push(item);
        }
      }
    }
    if (!rawCandidates.length) return [];

    // Leaf-first filter: if a candidate wraps finer repeating card candidates (e.g. grid > row > card), drop the row wrapper.
    const candidateSet = new Set(rawCandidates);
    const wrappers = new Set();
    for (const item of candidateSet) {
      let parent = item.parentElement;
      while (parent && parent !== root) {
        if (candidateSet.has(parent)) {
          wrappers.add(parent);
        }
        parent = parent.parentElement;
      }
    }
    const leaves = [];
    for (const item of candidateSet) {
      if (!wrappers.has(item)) leaves.push(item);
    }
    return leaves;
  }

  function collectTabChips(root) {
    const found = [];
    if (!root || typeof root.querySelectorAll !== "function") return found;
    const consider = (node) => {
      if (!(node instanceof HTMLElement) || isOwnUi(node)) return;
      if (node.parentElement && node.parentElement.closest(TAB_CHIP_SELECTOR)) return;
      const txt = (getCleanText(node) || node.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ");
      if (txt.length >= 2 && txt.length <= 60 && !UNIVERSAL_TAB_RE.test(txt)) {
        found.push(node);
      }
    };
    if (root instanceof HTMLElement && root.matches(TAB_CHIP_SELECTOR)) {
      consider(root);
    }
    for (const node of root.querySelectorAll(TAB_CHIP_SELECTOR)) {
      consider(node);
    }
    return found;
  }

  function extractCardInfo(el) {
    if (!(el instanceof HTMLElement)) return null;
    if (isOwnUi(el)) return null;
    if (isMainReadingBlock(el)) return null;

    if (el.matches(TAB_CHIP_SELECTOR)) {
      const tabTitle = (getCleanText(el) || el.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ");
      if (tabTitle.length < 2 || tabTitle.length > 60 || UNIVERSAL_TAB_RE.test(tabTitle)) return null;
      const tabUrl = `${location.origin}${location.pathname}#tab:${tabTitle.toLowerCase()}`;
      return {
        key: `tab|${tabTitle.toLowerCase()}`,
        title: `Вкладка: ${tabTitle}`.slice(0, 300),
        url: tabUrl,
        normUrl: normalizeUrl(tabUrl),
        snippet: tabTitle,
        isTab: true,
      };
    }

    let rawTitle = "";
    const tweetTextNode = queryClean(el, '[data-testid="tweetText"]');
    if (tweetTextNode) {
      const bodyTxt = getCleanText(tweetTextNode);
      const userNode = queryClean(el, '[data-testid="User-Name"]');
      const userTxt = userNode ? getCleanText(userNode) : "";
      if (bodyTxt) {
        rawTitle = userTxt && userTxt.length <= 80 ? `${userTxt}: ${bodyTxt}` : bodyTxt;
      }
    }

    if (!rawTitle) {
      const headingNode = queryClean(el, "h1, h2, h3, h4, [role='heading']");
      if (headingNode) {
        const hTxt = (getCleanText(headingNode) || headingNode.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ");
        if (hTxt && !DURATION_ONLY_RE.test(hTxt)) {
          rawTitle = hTxt;
        }
      }
    }

    const fullText = getCleanText(el);
    if (rawTitle.length < 4 && el.matches(PRIMARY_CARD_SELECTOR) && fullText.length >= 12) {
      rawTitle = fullText;
    }

    if (rawTitle.length < 4) {
      let best = rawTitle;
      for (const link of queryCleanAll(el, "a[title], a[aria-label], a[href]")) {
        const candidates = [
          link.getAttribute("title") || "",
          link.getAttribute("aria-label") || "",
          getCleanText(link),
        ];
        for (const cand of candidates) {
          const clean = cand.trim().replace(/\s+/g, " ");
          if (!clean || DURATION_ONLY_RE.test(clean)) continue;
          if (clean.length > best.length) best = clean;
        }
      }
      rawTitle = best;
    }
    const linkNode = queryClean(
      el,
      'a[href*="/shorts/"], a[href*="/reels/"], a[href*="/watch"], a[href*="/status/"], a[href]'
    );
    const rawUrl = linkNode ? linkNode.href || "" : location.href;
    const normUrl = normalizeUrl(rawUrl);

    if (!rawTitle) {
      rawTitle = fullText;
    }
    if ((!rawTitle || rawTitle.length < 4 || DURATION_ONLY_RE.test(rawTitle)) && /\/(shorts|reels)\//i.test(rawUrl)) {
      rawTitle = /\/reels\//i.test(rawUrl) ? "Reels" : "Shorts";
    }
    if (!rawTitle || rawTitle.length < 4 || DURATION_ONLY_RE.test(rawTitle)) return null;

    const snippet = fullText === rawTitle ? "" : fullText.slice(0, 400);
    const stableTitle = stripVolatileTitleSuffix(rawTitle) || rawTitle;
    const key = `${normUrl || rawUrl}|${stableTitle.slice(0, 120)}`;
    return {
      key,
      title: rawTitle.slice(0, 300),
      url: rawUrl,
      normUrl,
      snippet,
      isTab: false,
    };
  }

  function ensurePositionAnchor(el) {
    try {
      const cs = window.getComputedStyle(el);
      if (cs.position === "static") {
        el.classList.add("zn-pos-rel");
      }
      if (cs.display === "inline") {
        el.classList.add("zn-inline-host");
      } else if (cs.display === "contents") {
        el.classList.add("zn-block-host");
      }
    } catch {
      el.classList.add("zn-pos-rel");
    }
  }

  function clearPositionAnchor(el) {
    el.classList.remove("zn-pos-rel", "zn-inline-host", "zn-block-host");
  }

  function attachClickGuard(el) {
    if (clickGuardAttached.has(el)) return;
    clickGuardAttached.add(el);
    el.addEventListener(
      "click",
      (ev) => {
        if (!el.classList.contains("zn-hidden") || el.classList.contains("zn-peek") || revealAll) return;
        const target = ev.target instanceof Element ? ev.target : null;
        if (target && target.closest(".zn-blackout-actions")) return;
        ev.preventDefault();
        ev.stopPropagation();
      },
      true
    );
  }

  function updateCoverSizing(el, cover, isInteractive) {
    const rect = el.getBoundingClientRect();
    const prev = coverSizeCache.get(el);
    if (prev && Math.abs(prev.w - rect.width) < 4 && Math.abs(prev.h - rect.height) < 4 && prev.i === isInteractive) {
      return;
    }
    coverSizeCache.set(el, { w: rect.width, h: rect.height, i: isInteractive });
    const isMicro = rect.height < 28 || rect.width < 72;
    const isCompact = isInteractive || rect.height < 56 || rect.width < 160;
    cover.classList.toggle("zn-blackout-compact", isCompact);
    cover.classList.toggle("zn-blackout-micro", isMicro);
  }

  function ensureBlackoutCover(el, info, decision) {
    const interactive = isInteractiveTagOrTab(el, info);
    const cat = decision && decision.category ? String(decision.category).trim() : "";
    const reason = decision && decision.reason ? String(decision.reason).trim() : "";
    const labelText = cat ? `ZeroNoise · ${cat}` : "ZeroNoise · скрыто";
    const tooltip = reason ? `${labelText} (${reason})` : labelText;

    let cover = el.querySelector(":scope > .zn-blackout-cover");
    if (!cover) {
      cover = document.createElement(interactive ? "span" : "div");
      cover.className = "zn-blackout-cover";
      cover.setAttribute("data-zn-ui", "1");

      const badge = document.createElement("span");
      badge.className = "zn-blackout-badge";
      cover.appendChild(badge);

      if (!interactive) {
        const actions = document.createElement("div");
        actions.className = "zn-blackout-actions";

        const peekBtn = document.createElement("button");
        peekBtn.type = "button";
        peekBtn.className = "zn-btn";
        peekBtn.textContent = "Показать";
        peekBtn.addEventListener("click", (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          el.classList.add("zn-peek");
        });

        const usefulBtn = document.createElement("button");
        usefulBtn.type = "button";
        usefulBtn.className = "zn-btn zn-btn-useful";
        usefulBtn.textContent = "Полезно";
        usefulBtn.addEventListener("click", (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          const currentInfo = cardRegistry.get(el) || info;
          submitFeedback(el, currentInfo, "ALLOW");
        });

        actions.appendChild(peekBtn);
        actions.appendChild(usefulBtn);
        cover.appendChild(actions);
      }
      el.appendChild(cover);
    }

    const badgeEl = cover.querySelector(".zn-blackout-badge");
    if (badgeEl) badgeEl.textContent = labelText;
    cover.setAttribute("title", tooltip);
    cover.setAttribute("aria-label", labelText);
    updateCoverSizing(el, cover, interactive);
  }

  function maskCard(el, info, decision) {
    ensurePositionAnchor(el);
    attachClickGuard(el);
    el.classList.remove("zn-pending", "zn-peek");
    el.classList.add("zn-hidden");
    for (const media of queryCleanAll(el, "video,audio")) {
      try {
        if (typeof media.pause === "function") media.pause();
      } catch {}
    }
    ensureBlackoutCover(el, info, decision);
    blockedElements.add(el);
    updatePill();
  }

  function unmaskCard(el) {
    const wasHidden = el.classList.contains("zn-hidden") || blockedElements.has(el);
    el.classList.remove("zn-hidden", "zn-peek", "zn-pending");
    const cover = el.querySelector(":scope > .zn-blackout-cover");
    if (cover) cover.remove();
    blockedElements.delete(el);
    if (wasHidden || cover) {
      updatePill();
    }
  }

  function unbindCard(el) {
    unmaskCard(el);
    const bar = el.querySelector(":scope > .zn-hover-bar");
    if (bar) bar.remove();
    clearPositionAnchor(el);
    el.classList.remove("zn-card-host");
    delete el.dataset.znKey;
    delete el.dataset.znBound;
    delete el.dataset.znKind;
    delete el.dataset.znNormUrl;
    coverSizeCache.delete(el);
    cardRegistry.delete(el);
    trackedElements.delete(el);
  }

  function applyDecision(el, info, decision) {
    if (!el || !el.isConnected) return;
    el.classList.remove("zn-pending");
    if (decision && decision.verdict === "BLOCK") {
      maskCard(el, info, decision);
    } else {
      unmaskCard(el);
    }
  }

  function applyKeyDecisionAcrossDom(key, decision) {
    for (const el of Array.from(trackedElements)) {
      if (!el.isConnected) {
        trackedElements.delete(el);
        blockedElements.delete(el);
        continue;
      }
      if (el.dataset.znKey === key) {
        const info = cardRegistry.get(el);
        if (info) applyDecision(el, info, decision);
      }
    }
  }

  async function submitFeedback(el, info, desiredAction) {
    const prevDecision = verdictCache.get(info.key) || null;
    const nextDecision =
      desiredAction === "BLOCK"
        ? { verdict: "BLOCK", category: "шум", reason: "скрыто вручную" }
        : { verdict: "ALLOW", category: "полезно", reason: "разрешено вручную" };

    cacheVerdict(info.key, nextDecision);
    applyKeyDecisionAcrossDom(info.key, nextDecision);

    try {
      const res = await bridgePost("/feedback", {
        text: info.title,
        domain: hostDomain,
        desired_action: desiredAction,
      });
      if (typeof res.vector_id === "number") {
        lastFeedbackAction = {
          vectorId: res.vector_id,
          key: info.key,
          prevDecision,
        };
      }
    } catch {}
    updatePill();
  }

  function attachHoverControls(el, info) {
    const existing = el.querySelector(":scope > .zn-hover-bar");
    if (existing) {
      existing.dataset.znTitle = info.title;
      existing.dataset.znUrl = info.url;
      return;
    }
    ensurePositionAnchor(el);
    el.classList.add("zn-card-host");
    const bar = document.createElement("div");
    bar.className = "zn-hover-bar";
    bar.setAttribute("data-zn-ui", "1");
    bar.dataset.znTitle = info.title;
    bar.dataset.znUrl = info.url;

    const btnNoise = document.createElement("button");
    btnNoise.type = "button";
    btnNoise.className = "zn-btn zn-btn-noise";
    btnNoise.textContent = "Шум";
    btnNoise.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      const currentInfo = cardRegistry.get(el) || info;
      if (el.classList.contains("zn-hidden") && el.classList.contains("zn-peek")) {
        el.classList.remove("zn-peek");
        return;
      }
      submitFeedback(el, currentInfo, "BLOCK");
    });

    const btnUseful = document.createElement("button");
    btnUseful.type = "button";
    btnUseful.className = "zn-btn zn-btn-useful";
    btnUseful.textContent = "Полезно";
    btnUseful.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      const currentInfo = cardRegistry.get(el) || info;
      submitFeedback(el, currentInfo, "ALLOW");
    });

    bar.appendChild(btnNoise);
    bar.appendChild(btnUseful);
    el.appendChild(bar);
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
    const resolvedKeys = new Set();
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
        resolvedKeys.add(entry.key);
        const targets = inFlightByKey.get(entry.key) || new Set();
        inFlightByKey.delete(entry.key);

        if (dec.deferred) {
          setDeferredBackoff(entry.key, 60000);
          for (const target of targets) {
            if (!target.isConnected) continue;
            target.classList.remove("zn-pending");
            target.dataset.znKey = entry.key;
            target.dataset.znBound = "1";
          }
          continue;
        }

        deferredBackoffUntil.delete(entry.key);
        const decision = {
          verdict: dec.verdict === "BLOCK" ? "BLOCK" : "ALLOW",
          category: String(dec.category || ""),
          reason: String(dec.reason || ""),
        };
        cacheVerdict(entry.key, decision);
        for (const target of targets) {
          if (!target.isConnected) continue;
          if (target.dataset.znKey === entry.key) {
            const latestInfo = cardRegistry.get(target) || entry.info;
            applyDecision(target, latestInfo, decision);
          }
        }
      }
    } catch {
      // Fall through to unresolved cleanup
    } finally {
      for (const entry of chunk) {
        if (resolvedKeys.has(entry.key)) continue;
        setDeferredBackoff(entry.key, 20000);
        const targets = inFlightByKey.get(entry.key) || new Set();
        inFlightByKey.delete(entry.key);
        for (const target of targets) {
          if (!target.isConnected) continue;
          target.classList.remove("zn-pending");
          target.dataset.znKey = entry.key;
          target.dataset.znBound = "1";
        }
      }
    }
  }

  function scheduleCard(el, kind) {
    const resolvedKind = kind || (el.matches && el.matches(TAB_CHIP_SELECTOR) ? "tab" : "primary");
    if (!resolveCardEligibility(el, resolvedKind)) {
      if (el instanceof HTMLElement && el.dataset.znBound === "1") {
        unbindCard(el);
      }
      return;
    }

    const info = extractCardInfo(el);
    if (!info) {
      if (el.dataset.znBound === "1") unbindCard(el);
      return;
    }

    if (el.dataset.znKey === info.key && cardRegistry.has(el)) {
      const cached = verdictCache.get(info.key);
      if (cached) {
        if (cached.verdict === "BLOCK" && !el.classList.contains("zn-hidden")) {
          maskCard(el, info, cached);
        } else if (cached.verdict === "ALLOW" && el.classList.contains("zn-hidden")) {
          unmaskCard(el);
        }
      }
      return;
    }

    const nextNormUrl = info.normUrl || "";
    if (el.dataset.znKey && el.dataset.znKey !== info.key) {
      // Unmask immediately ONLY when the DOM node was genuinely recycled to a different URL
      if (el.dataset.znNormUrl !== nextNormUrl || !el.classList.contains("zn-hidden")) {
        unmaskCard(el);
      }
    }

    el.dataset.znKey = info.key;
    el.dataset.znBound = "1";
    el.dataset.znKind = resolvedKind;
    el.dataset.znNormUrl = nextNormUrl;
    cardRegistry.set(el, info);
    trackedElements.add(el);

    if (!isInteractiveTagOrTab(el, info)) {
      attachHoverControls(el, info);
    }

    if ((info.url && preblockedUrls.has(info.url)) || (info.normUrl && preblockedUrls.has(info.normUrl))) {
      const preDec = { verdict: "BLOCK", category: "правило", reason: "preblocked" };
      cacheVerdict(info.key, preDec);
      applyDecision(el, info, preDec);
      return;
    }

    if (verdictCache.has(info.key)) {
      applyDecision(el, info, verdictCache.get(info.key));
      return;
    }

    const backoffUntil = deferredBackoffUntil.get(info.key);
    if (backoffUntil && Date.now() < backoffUntil) {
      return;
    }

    const existingInFlight = inFlightByKey.get(info.key);
    if (existingInFlight) {
      existingInFlight.add(el);
      return;
    }

    inFlightByKey.set(info.key, new Set([el]));
    pendingQueue.push({ key: info.key, info });
    if (pendingQueue.length >= MIN_IMMEDIATE_FLUSH) {
      if (batchTimer) clearTimeout(batchTimer);
      flushBatch();
    } else if (!batchTimer) {
      batchTimer = setTimeout(flushBatch, DEBOUNCE_MS);
    }
  }

  function reconcileElement(el) {
    if (!(el instanceof HTMLElement)) return;
    if (!el.isConnected) {
      unbindCard(el);
      return;
    }
    if (isOwnUi(el)) return;
    const isTab = el.matches(TAB_CHIP_SELECTOR);
    const kind =
      el.dataset.znKind ||
      (isTab ? "tab" : el.matches(PRIMARY_CARD_SELECTOR) ? "primary" : el.matches(SECONDARY_CARD_SELECTOR) ? "secondary" : "repeating");

    const info = extractCardInfo(el);
    if (!info || !hasValidCardGeometry(el, info.isTab)) {
      return;
    }
    if (el.dataset.znKey !== info.key) {
      scheduleCard(el, kind);
      return;
    }
    if (el.classList.contains("zn-hidden")) {
      const cover = el.querySelector(":scope > .zn-blackout-cover");
      if (cover) updateCoverSizing(el, cover, isInteractiveTagOrTab(el, info));
    }
  }

  function reconcileTrackedElements() {
    for (const el of Array.from(trackedElements)) {
      reconcileElement(el);
    }
    updatePill();
  }

  function scanRoot(root) {
    if (!root || typeof root.querySelectorAll !== "function") return;
    if (root instanceof Element && isOwnUi(root)) return;

    // Pass 1: authoritative primary cards (article / tweet)
    if (root instanceof HTMLElement && root.matches(PRIMARY_CARD_SELECTOR)) {
      scheduleCard(root, "primary");
    }
    for (const node of root.querySelectorAll(PRIMARY_CARD_SELECTOR)) {
      scheduleCard(node, "primary");
    }

    // Pass 2: secondary semantic cards (leaf-first, excluding wrappers/sidebars & descendants of bound cards)
    if (root instanceof HTMLElement && root.matches(SECONDARY_CARD_SELECTOR)) {
      scheduleCard(root, "secondary");
    }
    for (const node of root.querySelectorAll(SECONDARY_CARD_SELECTOR)) {
      scheduleCard(node, "secondary");
    }

    // Pass 3: leaf repeating sibling cards (universal: covers YouTube/Shorts grids, sidebars, feeds, search)
    for (const node of collectRepeatingSiblings(root)) {
      scheduleCard(node, "repeating");
    }

    // Pass 4: top-level tab chips
    for (const chip of collectTabChips(root)) {
      scheduleCard(chip, "tab");
    }
  }

  function flushDirtyMutations() {
    mutationFlushTimer = null;
    if (needsPrune) {
      needsPrune = false;
      reconcileTrackedElements();
    }
    if (dirtyElements.size) {
      const els = Array.from(dirtyElements);
      dirtyElements.clear();
      for (const el of els) {
        reconcileElement(el);
      }
    }
    if (dirtyScanRoots.size) {
      const roots = Array.from(dirtyScanRoots);
      dirtyScanRoots.clear();
      for (const r of roots) {
        if (r.isConnected && !isOwnUi(r) && !hasBoundAncestor(r)) {
          scanRoot(r);
        }
      }
    }
    updatePill();
  }

  function scheduleMutationFlush() {
    if (mutationFlushTimer !== null) return;
    mutationFlushTimer = setTimeout(flushDirtyMutations, 25);
  }

  let lastCheckedPageUrl = "";
  let pageCheckSeq = 0;

  function removePageBlockCover() {
    const existing = document.getElementById("zn-page-block-cover");
    if (existing) existing.remove();
  }

  function showPageBlockCover(reason) {
    if (!document.body) return;
    for (const media of document.querySelectorAll("video,audio")) {
      try {
        if (typeof media.pause === "function") media.pause();
      } catch {}
    }
    let cover = document.getElementById("zn-page-block-cover");
    if (!cover) {
      cover = document.createElement("div");
      cover.id = "zn-page-block-cover";
      cover.setAttribute("data-zn-ui", "1");

      const title = document.createElement("div");
      title.className = "zn-page-block-title";
      title.textContent = "ZeroNoise · страница заблокирована";
      cover.appendChild(title);

      const desc = document.createElement("div");
      desc.className = "zn-page-block-reason";
      desc.id = "zn-page-block-reason";
      cover.appendChild(desc);

      const backBtn = document.createElement("button");
      backBtn.type = "button";
      backBtn.className = "zn-btn";
      backBtn.textContent = "Назад";
      backBtn.addEventListener("click", () => {
        if (history.length > 1) {
          history.back();
        } else {
          location.href = `${location.origin}/`;
        }
      });
      cover.appendChild(backBtn);
      document.body.appendChild(cover);
    }
    const reasonEl = document.getElementById("zn-page-block-reason");
    if (reasonEl) {
      reasonEl.textContent = reason || "Скрыто по активному правилу URL/домена";
    }
  }

  async function checkCurrentPageUrl(force) {
    const href = String(location.href || "");
    if (!href || (!force && href === lastCheckedPageUrl)) return;
    lastCheckedPageUrl = href;
    const seq = ++pageCheckSeq;
    try {
      const data = await bridgePost("/classify", {
        fast_only: true,
        items: [
          {
            id: "page_url_guard",
            source: "dom",
            app_or_domain: hostDomain,
            url: href,
            title: String(document.title || location.pathname || "").slice(0, 240),
            snippet: "",
          },
        ],
      });
      if (seq !== pageCheckSeq) return;
      const results = Array.isArray(data && data.results) ? data.results : [];
      const dec = results[0];
      if (dec && dec.verdict === "BLOCK" && !dec.deferred) {
        showPageBlockCover(String(dec.reason || dec.category || ""));
      } else {
        removePageBlockCover();
      }
    } catch {
      // Fail-open on transient bridge error
    }
  }

  function scheduleSpaRescans() {
    domMutationEpoch += 1;
    checkCurrentPageUrl(false);
    const rescan = () => {
      checkCurrentPageUrl(false);
      reconcileTrackedElements();
      scanRoot(document.body || document.documentElement);
    };
    setTimeout(rescan, 100);
    setTimeout(rescan, 450);
  }

  function start() {
    ensurePill();
    checkCurrentPageUrl(true);
    scanRoot(document.body || document.documentElement);
    lastFullScanEpoch = domMutationEpoch;
    lastFullScanHref = String(location.href || "");
    updatePill();

    const hostSelector = `${SEMANTIC_CARD_SELECTOR},${TAB_CHIP_SELECTOR},[data-zn-bound="1"]`;
    const observer = new MutationObserver((mutations) => {
      let dirty = false;
      for (const mut of mutations) {
        const targetEl = mut.target instanceof Element ? mut.target : mut.target.parentElement;
        if (targetEl && isOwnUi(targetEl)) continue;

        if (mut.type === "childList") {
          for (const removed of mut.removedNodes) {
            if (removed instanceof Element && !isOwnUi(removed)) {
              needsPrune = true;
              dirty = true;
              break;
            }
          }
          for (const added of mut.addedNodes) {
            if (!(added instanceof HTMLElement) || isOwnUi(added)) continue;
            const enclosing = added.closest(hostSelector);
            if (enclosing && !isOwnUi(enclosing)) {
              dirtyElements.add(enclosing);
              dirty = true;
            }
            if (!added.closest('[data-zn-bound="1"]')) {
              dirtyScanRoots.add(added);
              if (added.parentElement && !isOwnUi(added.parentElement) && !added.parentElement.closest('[data-zn-bound="1"]')) {
                dirtyScanRoots.add(added.parentElement);
              }
              dirty = true;
            }
          }
        } else if (targetEl) {
          const enclosing = targetEl.closest(hostSelector);
          if (enclosing && !isOwnUi(enclosing)) {
            dirtyElements.add(enclosing);
            dirty = true;
          }
        }
      }
      if (dirty) {
        domMutationEpoch += 1;
        scheduleMutationFlush();
      }
    });

    if (document.documentElement) {
      observer.observe(document.documentElement, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
        attributeFilter: ["href", "title", "aria-label"],
      });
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
          reconcileTrackedElements();
          scanRoot(document.body || document.documentElement);
        }, 110);
      },
      { passive: true }
    );
    window.addEventListener(
      "resize",
      () => {
        if (!document.hidden) reconcileTrackedElements();
      },
      { passive: true }
    );
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) {
        reconcileTrackedElements();
        scanRoot(document.body || document.documentElement);
      }
    });
    setInterval(() => {
      if (document.hidden) return;
      checkCurrentPageUrl(false);
      const curHref = String(location.href || "");
      if (domMutationEpoch === lastFullScanEpoch && curHref === lastFullScanHref) {
        return;
      }
      lastFullScanEpoch = domMutationEpoch;
      lastFullScanHref = curHref;
      reconcileTrackedElements();
      scanRoot(document.body || document.documentElement);
    }, 1500);
    window.addEventListener("popstate", scheduleSpaRescans);
    window.addEventListener("hashchange", scheduleSpaRescans);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start, { once: true });
  } else {
    start();
  }
})();
