"""Web dashboard i18n helpers: cached translators, locale negotiation, and HTTP headers (F6.2, F6.7).

Owner: SV-UI + SV-Server · Task: T-072
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit

from fastapi import Request, Response
from ogk_core.i18n.translator import DEFAULT, SUPPORTED, Translator, negotiate

LANG_COOKIE = "ogk_lang"
LANG_COOKIE_MAX_AGE = 365 * 24 * 60 * 60
_MAX_NEXT_LEN = 512

_TRANSLATORS: dict[str, Translator] = {loc: Translator(locale=loc) for loc in SUPPORTED}


def tr_for(locale: str | None) -> Translator:
    """Return a cached Translator for ``locale`` (falls back to default ``vi``)."""
    code = locale if locale in _TRANSLATORS else DEFAULT
    return _TRANSLATORS[code]


def request_locale(
    request: Request,
    *,
    parent_locale: str | None = None,
    query_lang: str | None = None,
) -> str:
    """Resolve display locale: explicit query override > parent.locale > ogk_lang cookie > Accept-Language > vi."""
    if query_lang in SUPPORTED:
        return str(query_lang)
    cookie_lang = request.cookies.get(LANG_COOKIE)
    pref = parent_locale if parent_locale in SUPPORTED else (cookie_lang if cookie_lang in SUPPORTED else None)
    return str(negotiate(request.headers.get("accept-language"), user_pref=pref))


def apply_i18n_headers[R: Response](response: R, locale: str) -> R:
    """Attach Content-Language and merge Accept-Language, Cookie into Vary."""
    response.headers["Content-Language"] = locale if locale in SUPPORTED else DEFAULT
    existing = [tok.strip() for tok in response.headers.get("Vary", "").split(",") if tok.strip()]
    seen = {tok.lower() for tok in existing}
    for token in ("Accept-Language", "Cookie"):
        if token.lower() not in seen:
            existing.append(token)
            seen.add(token.lower())
    response.headers["Vary"] = ", ".join(existing)
    return response


def safe_next_url(raw: str | None, fallback: str = "/login") -> str:
    """Validate a same-origin relative redirect target and strip any legacy ``lang`` query parameter."""
    if not raw or len(raw) > _MAX_NEXT_LEN:
        return fallback
    if not raw.startswith("/") or raw.startswith("//") or "\\" in raw:
        return fallback
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return fallback
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc or not parts.path.startswith("/"):
        return fallback
    filtered_qs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != "lang"]
    query = urlencode(filtered_qs)
    return f"{parts.path}?{query}" if query else parts.path


def current_next_url(request: Request) -> str:
    """Build a safe relative path+query for the current request (stripping any legacy ``lang`` param)."""
    raw = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    return safe_next_url(raw, fallback="/login")
