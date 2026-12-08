"""Pure domain helpers for Level 3 bridge tokens, CSP rewriting, HTML injection, and universal on-the-fly HTML filtering."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import html
import json
import re
import secrets
import time
from typing import Iterable
from urllib.parse import urljoin

from zeronoise.core.domain.models import normalize_domain


class PageBridgeTokenSigner:
    """Issues and verifies host-bound, expiring HMAC-SHA256 tokens for the same-origin JS bridge."""

    def __init__(self, secret: bytes | None = None) -> None:
        self._secret = secret if secret is not None else secrets.token_bytes(32)

    def _sign_parts(self, host: str, exp: int, nonce: str) -> str:
        norm_host = normalize_domain(host) or (host or "").strip().lower()
        payload = f"{norm_host}|{exp}|{nonce}".encode("utf-8")
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def issue(
        self,
        host: str,
        *,
        ttl_sec: int = 7200,
        now: float | None = None,
    ) -> tuple[str, str]:
        ts = int(now if now is not None else time.time())
        exp = ts + max(60, int(ttl_sec))
        nonce = secrets.token_urlsafe(16)
        sig = self._sign_parts(host, exp, nonce)
        return f"{exp}.{nonce}.{sig}", nonce

    def verify(self, token: str, host: str, *, now: float | None = None) -> bool:
        if not token or not host:
            return False
        parts = token.strip().split(".")
        if len(parts) != 3:
            return False
        exp_raw, nonce, got_sig = parts
        if not nonce or not got_sig:
            return False
        try:
            exp = int(exp_raw)
        except ValueError:
            return False
        current = int(now if now is not None else time.time())
        if current > exp:
            return False
        expected_sig = self._sign_parts(host, exp, nonce)
        return hmac.compare_digest(expected_sig, got_sig)


def _strip_none_source(tokens: list[str]) -> list[str]:
    return [t for t in tokens if t.lower() != "'none'"]


def _has_token_ci(tokens: list[str], target: str) -> bool:
    t_lower = target.lower()
    return any(tok.lower() == t_lower for tok in tokens)


def _uses_nonce_or_strict(tokens: list[str]) -> bool:
    for tok in tokens:
        low = tok.lower()
        if low == "'strict-dynamic'" or low.startswith("'nonce-"):
            return True
    return False


class CspRewriter:
    """Safely updates enforcing CSP headers (including multi-policy comma-separated CSPs) for the ZeroNoise bridge."""

    @staticmethod
    def _rewrite_single_policy(policy_value: str, *, nonce: str) -> tuple[str, bool]:
        directives: list[tuple[str, list[str]]] = []
        index_by_name: dict[str, int] = {}

        for raw_part in policy_value.split(";"):
            part = raw_part.strip()
            if not part:
                continue
            pieces = part.split()
            name = pieces[0].lower()
            values = pieces[1:]
            if name in index_by_name:
                continue
            index_by_name[name] = len(directives)
            directives.append((name, values))

        if not directives:
            return policy_value, False

        default_tokens = (
            list(directives[index_by_name["default-src"]][1])
            if "default-src" in index_by_name
            else []
        )

        def _ensure_directive(name: str) -> tuple[int, list[str]]:
            if name in index_by_name:
                idx = index_by_name[name]
                return idx, list(directives[idx][1])
            cloned = list(default_tokens)
            idx = len(directives)
            index_by_name[name] = idx
            directives.append((name, cloned))
            return idx, cloned

        script_target = "script-src-elem" if "script-src-elem" in index_by_name else "script-src"
        has_explicit_script = script_target in index_by_name
        use_nonce = False

        if has_explicit_script or "default-src" in index_by_name:
            inspect_tokens = (
                directives[index_by_name[script_target]][1]
                if has_explicit_script
                else default_tokens
            )
            if _uses_nonce_or_strict(inspect_tokens):
                use_nonce = True
                idx, tokens = _ensure_directive(script_target)
                tokens = _strip_none_source(tokens)
                nonce_tok = f"'nonce-{nonce}'"
                if not _has_token_ci(tokens, nonce_tok):
                    tokens.append(nonce_tok)
                directives[idx] = (script_target, tokens)
            elif not _has_token_ci(inspect_tokens, "'self'") or _has_token_ci(inspect_tokens, "'none'"):
                idx, tokens = _ensure_directive(script_target)
                tokens = _strip_none_source(tokens)
                if not _has_token_ci(tokens, "'self'"):
                    tokens.append("'self'")
                directives[idx] = (script_target, tokens)

        style_target = "style-src-elem" if "style-src-elem" in index_by_name else "style-src"
        if style_target in index_by_name or "default-src" in index_by_name:
            inspect_style = (
                directives[index_by_name[style_target]][1]
                if style_target in index_by_name
                else default_tokens
            )
            if _uses_nonce_or_strict(inspect_style):
                use_nonce = True
                idx, tokens = _ensure_directive(style_target)
                tokens = _strip_none_source(tokens)
                nonce_tok = f"'nonce-{nonce}'"
                if not _has_token_ci(tokens, nonce_tok):
                    tokens.append(nonce_tok)
                if not _has_token_ci(tokens, "'self'"):
                    tokens.append("'self'")
                directives[idx] = (style_target, tokens)
            elif not _has_token_ci(inspect_style, "'self'") or _has_token_ci(inspect_style, "'none'"):
                idx, tokens = _ensure_directive(style_target)
                tokens = _strip_none_source(tokens)
                if not _has_token_ci(tokens, "'self'"):
                    tokens.append("'self'")
                directives[idx] = (style_target, tokens)

        if "connect-src" in index_by_name or "default-src" in index_by_name:
            inspect_conn = (
                directives[index_by_name["connect-src"]][1]
                if "connect-src" in index_by_name
                else default_tokens
            )
            if not _has_token_ci(inspect_conn, "'self'") or _has_token_ci(inspect_conn, "'none'"):
                idx, tokens = _ensure_directive("connect-src")
                tokens = _strip_none_source(tokens)
                if not _has_token_ci(tokens, "'self'"):
                    tokens.append("'self'")
                directives[idx] = ("connect-src", tokens)

        rebuilt = "; ".join(
            f"{name} {' '.join(vals)}".rstrip() if vals else name
            for name, vals in directives
        )
        return rebuilt, use_nonce

    @classmethod
    def rewrite(cls, header_value: str | None, *, nonce: str) -> tuple[str | None, bool]:
        if header_value is None or not header_value.strip():
            return header_value, False

        policies = [p.strip() for p in header_value.split(",") if p.strip()]
        if not policies:
            return header_value, False

        rewritten_policies: list[str] = []
        any_use_nonce = False
        for pol in policies:
            rw, used_nonce = cls._rewrite_single_policy(pol, nonce=nonce)
            rewritten_policies.append(rw)
            if used_nonce:
                any_use_nonce = True
        return ", ".join(rewritten_policies), any_use_nonce


_OPEN_HEAD_RE = re.compile(r"<head(?:\s[^>]*)?>", re.IGNORECASE)
_CLOSE_HEAD_RE = re.compile(r"</head>", re.IGNORECASE)
_OPEN_BODY_RE = re.compile(r"<body(?:\s[^>]*)?>", re.IGNORECASE)
_HTML_SHELL_RE = re.compile(r"<(?:!doctype\s+html|html|head|body)\b", re.IGNORECASE)


class HtmlInjector:
    """Safely injects same-origin stylesheet and deferred JS agent tags into HTML documents."""

    @staticmethod
    def can_inject(content_type: str, body_text: str) -> bool:
        ct = (content_type or "").split(";", 1)[0].strip().lower()
        if ct not in {"text/html", "application/xhtml+xml"}:
            return False
        if not body_text or len(body_text) < 20:
            return False
        stripped = body_text.lstrip()
        if stripped.startswith(("{", "[", "<svg")):
            return False
        if 'data-zn-agent="1"' in body_text:
            return False
        return bool(_HTML_SHELL_RE.search(body_text[:8192]))

    @staticmethod
    def inject(
        body_text: str,
        *,
        bridge_prefix: str,
        bridge_token: str,
        nonce: str | None = None,
        preblocked_urls: list[str] | None = None,
    ) -> tuple[str, bool]:
        if 'data-zn-agent="1"' in body_text:
            return body_text, False

        esc_prefix = html.escape(bridge_prefix, quote=True)
        esc_token = html.escape(bridge_token, quote=True)
        nonce_attr = f' nonce="{html.escape(nonce, quote=True)}"' if nonce else ""
        preblocked_attr = ""
        if preblocked_urls:
            encoded_urls = html.escape(
                json.dumps(preblocked_urls[:40], ensure_ascii=False),
                quote=True,
            )
            preblocked_attr = f' data-zn-preblocked="{encoded_urls}"'

        snippet = (
            f'<link rel="stylesheet" href="{esc_prefix}/agent.css" data-zn-agent="1"{nonce_attr}>'
            f'<script src="{esc_prefix}/agent.js" defer data-zn-agent="1" '
            f'data-zn-prefix="{esc_prefix}" data-zn-token="{esc_token}"{nonce_attr}{preblocked_attr}></script>'
        )

        head_match = _OPEN_HEAD_RE.search(body_text)
        if head_match:
            pos = head_match.end()
            return body_text[:pos] + snippet + body_text[pos:], True

        close_head = _CLOSE_HEAD_RE.search(body_text)
        if close_head:
            pos = close_head.start()
            return body_text[:pos] + snippet + body_text[pos:], True

        body_match = _OPEN_BODY_RE.search(body_text)
        if body_match:
            pos = body_match.end()
            return body_text[:pos] + snippet + body_text[pos:], True

        return body_text, False


# ---------------------------------------------------------------------------
# Universal On-The-Fly HTML Editing (site-agnostic SSR + embed pruning)
# ---------------------------------------------------------------------------

_IGNORE_SPAN_RE = re.compile(
    r"<!--[\s\S]*?-->|<script\b[^>]*>[\s\S]*?</script\s*>|<style\b[^>]*>[\s\S]*?</style\s*>",
    re.IGNORECASE,
)
_EMBED_RE = re.compile(
    r"<(?P<tag>script|iframe)\b(?P<attrs>[^>]*?)\bsrc\s*=\s*"
    r"(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))(?P<rest>[^>]*)>(?P<inner>[\s\S]*?)</(?P=tag)\s*>",
    re.IGNORECASE,
)
_BLOCK_TAG_RE = re.compile(r"<(/?)(article|aside)\b[^>]*>", re.IGNORECASE)
_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_HREF_RE = re.compile(r"<a\b[^>]*\bhref\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)</a\s*>", re.IGNORECASE)
_HEADING_RE = re.compile(r"<h[1-4]\b[^>]*>([\s\S]*?)</h[1-4]\s*>", re.IGNORECASE)
_SPA_MARKERS = (
    'id="__next"',
    "__next_data__",
    "__nuxt",
    "data-reactroot",
    "data-server-rendered",
    "ng-version=",
    'id="root"',
)


@dataclass(frozen=True)
class HtmlBlockCandidate:
    id: str
    tag: str
    start: int
    end: int
    url: str
    title: str
    snippet: str


def _inside_ignored_spans(pos: int, ignored: list[tuple[int, int]]) -> bool:
    for s, e in ignored:
        if s <= pos < e:
            return True
        if s > pos:
            break
    return False


def _clean_html_text(fragment: str) -> str:
    no_scripts = _IGNORE_SPAN_RE.sub(" ", fragment)
    plain = _TAG_STRIP_RE.sub(" ", no_scripts)
    return " ".join(html.unescape(plain).split())


def is_spa_hydrated_html(html_text: str) -> bool:
    """Detects client-hydrated SPA shells where deleting server nodes can break framework hydration."""
    low = html_text.lower()
    return any(marker in low for marker in _SPA_MARKERS)


def strip_blocked_embeds(
    html_text: str,
    *,
    blocked_domains: Iterable[str],
    base_url: str = "",
) -> tuple[str, int]:
    """Removes external <script src> and <iframe src> embeds pointing to blocked tracker/ad domains."""
    normalized_rules = [normalize_domain(d) for d in blocked_domains if normalize_domain(d)]
    if not normalized_rules or not html_text:
        return html_text, 0

    removed = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal removed
        raw_src = match.group(3) or match.group(4) or match.group(5) or ""
        if not raw_src.strip():
            return match.group(0)
        resolved_src = urljoin(base_url, raw_src.strip()) if base_url else raw_src.strip()
        src_host = normalize_domain(resolved_src)
        if not src_host:
            return match.group(0)
        if any(src_host == pat or src_host.endswith("." + pat) for pat in normalized_rules):
            removed += 1
            return ""
        return match.group(0)

    cleaned = _EMBED_RE.sub(_replace, html_text)
    return cleaned, removed


def extract_ssr_blocks(html_text: str, *, base_url: str = "") -> list[HtmlBlockCandidate]:
    """Extracts top-level <article>/<aside> feed blocks while sparing full-page single articles."""
    if not html_text:
        return []

    ignored = [(m.start(), m.end()) for m in _IGNORE_SPAN_RE.finditer(html_text)]
    stacks: dict[str, list[int]] = {"article": [], "aside": []}
    raw_spans: list[tuple[str, int, int]] = []

    for m in _BLOCK_TAG_RE.finditer(html_text):
        if _inside_ignored_spans(m.start(), ignored):
            continue
        is_close = bool(m.group(1))
        tag = m.group(2).lower()
        if not is_close:
            stacks[tag].append(m.start())
        elif stacks[tag]:
            start_pos = stacks[tag].pop()
            if not stacks[tag]:  # top-level balanced block
                raw_spans.append((tag, start_pos, m.end()))

    article_count = sum(1 for tag, _, _ in raw_spans if tag == "article")
    # Disjointness pass: drop <aside> wrappers that enclose <article> blocks,
    # and drop nested <aside> inside an already-captured <article> card.
    article_spans = [(s, e) for tag, s, e in raw_spans if tag == "article"]
    filtered_spans: list[tuple[str, int, int]] = []
    for tag, start, end in raw_spans:
        if tag == "aside":
            encloses_article = any(a_s >= start and a_e <= end for a_s, a_e in article_spans)
            inside_article = any(a_s <= start and end <= a_e for a_s, a_e in article_spans)
            if encloses_article or inside_article:
                continue
        filtered_spans.append((tag, start, end))

    candidates: list[HtmlBlockCandidate] = []

    for idx, (tag, start, end) in enumerate(filtered_spans):
        block_html = html_text[start:end]
        plain = _clean_html_text(block_html)
        if len(plain) < 8:
            continue
        if tag == "article" and (article_count <= 1 or len(plain) > 2500):
            continue
        if tag == "aside":
            low_block = block_html.lower()
            if len(plain) > 2500 or "<nav" in low_block or 'role="navigation"' in low_block or "role='navigation'" in low_block:
                continue

        href_m = _HREF_RE.search(block_html)
        raw_href = (href_m.group(1) or href_m.group(2) or href_m.group(3) or "").strip() if href_m else ""
        resolved_url = urljoin(base_url, raw_href) if raw_href and base_url else raw_href

        heading_m = _HEADING_RE.search(block_html)
        title = _clean_html_text(heading_m.group(1)) if heading_m else ""
        if not title and href_m:
            title = _clean_html_text(href_m.group(4))
        if not title:
            title = plain[:140]

        candidates.append(
            HtmlBlockCandidate(
                id=f"ssr_{idx}",
                tag=tag,
                start=start,
                end=end,
                url=resolved_url,
                title=title[:300],
                snippet=plain[:240],
            )
        )

    return candidates


def remove_html_spans(html_text: str, spans: list[tuple[int, int]]) -> str:
    """Splices out non-overlapping (start, end) character spans safely."""
    if not spans:
        return html_text
    ordered = sorted(spans)
    merged: list[tuple[int, int]] = []
    for s, e in ordered:
        if s < 0 or e <= s or e > len(html_text):
            continue
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))

    out = html_text
    for s, e in reversed(merged):
        out = out[:s] + out[e:]
    return out


def replace_html_spans_with_blackout(
    html_text: str,
    replacements: list[tuple[int, int, str, str]],
) -> str:
    """Replaces blocked SSR (start, end, tag, category) spans in-place with solid black placeholders."""
    if not replacements:
        return html_text
    ordered = sorted(replacements, key=lambda item: (item[0], item[1]))
    disjoint: list[tuple[int, int, str, str]] = []
    for s, e, tag, category in ordered:
        if s < 0 or e <= s or e > len(html_text):
            continue
        if disjoint and s < disjoint[-1][1]:
            prev_s, prev_e, prev_tag, prev_cat = disjoint[-1]
            disjoint[-1] = (prev_s, max(prev_e, e), prev_tag, prev_cat or category)
        else:
            disjoint.append((s, e, tag, category))

    out = html_text
    for s, e, tag, category in reversed(disjoint):
        safe_tag = tag.lower() if tag.lower() in {"article", "aside", "div", "li", "section"} else "div"
        cat_clean = " ".join(str(category or "").split())[:48]
        label = f"ZeroNoise · {cat_clean}" if cat_clean else "ZeroNoise · скрыто"
        esc_cat = html.escape(cat_clean, quote=True)
        esc_label = html.escape(label, quote=True)
        esc_text = html.escape(label, quote=False)
        placeholder = (
            f'<{safe_tag} class="zn-ssr-blackout" data-zn-ssr-blackout="1" data-zn-ui="1"'
            f' data-zn-category="{esc_cat}" aria-label="{esc_label}">'
            f'<span class="zn-blackout-badge">{esc_text}</span></{safe_tag}>'
        )
        out = out[:s] + placeholder + out[e:]
    return out
