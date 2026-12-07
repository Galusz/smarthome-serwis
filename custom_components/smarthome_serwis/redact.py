"""Redaction of log templates and titles (SPEC 3.7).

Only *templates* (``record.msg``) ever reach this module, never ``args`` or
tracebacks; regexes are the second line of defence. Applied on the Full level
to log templates, config entry titles, update titles and certificate hosts.
"""

from __future__ import annotations

import re

from .const import LOG_TEMPLATE_MAX

_HEX = r"[0-9A-Fa-f]"
_IPV4 = r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?(?![\d.]*\d)"
_H4 = _HEX + "{1,4}"
_IPV6 = (
    r"\[?(?<![\w:])(?:"
    rf"(?:{_H4}:){{7}}{_H4}"  # full form
    rf"|(?:{_H4}:){{1,7}}:(?:{_H4}(?::{_H4}){{0,6}})?"  # compressed with ::
    rf"|::(?:{_H4}(?::{_H4}){{0,6}})?"
    r")(?:%[\w.]+)?(?![\w:])\]?(?::\d{1,5})?"
)

# (pattern, replacement). Order matters; see module docstring of tests/test_redact.py.
_RULES: list[tuple[re.Pattern[str], str]] = [
    # 11 (applied first so that no later rule can split "key=value"): keywords + value
    (
        re.compile(
            r"(?i)\b((?:access_|refresh_|auth_|api_|bearer_|session_|webhook_)?token|api[_-]?key|apikey|"
            r"pass(?:word|wd)?|pwd|secret|client_secret|private_key|webhook_id)"
            r"(\"?\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&)}\]]+)"
        ),
        r"\1\2<secret>",
    ),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 <secret>"),
    # 1: URL with a scheme (covers rtsp://user:pass@host, https://x/?token=...)
    (re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://\S+"), "<url>"),
    # 2: credentials without a scheme
    (re.compile(r"[^\s:/@'\"<>]+:[^\s:/@'\"<>]+@"), "<cred>@"),
    # 3: e-mail
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<email>"),
    # 5: MAC (before IPv6 so it gets the right label; both are redacted anyway)
    (re.compile(rf"(?<![\w:-]){_HEX}{{2}}(?:[:-]{_HEX}{{2}}){{5}}(?![\w:-])"), "<mac>"),
    # 4: IPv4 / IPv6 (optionally with port)
    (re.compile(_IPV4), "<ip>"),
    (re.compile(_IPV6), "<ip>"),
    # 6: JWT, hex >= 16, base64-like >= 16 containing both a digit and a letter
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]*"), "<secret>"),
    (re.compile(rf"(?<![\w]){_HEX}{{16,}}(?![\w])"), "<secret>"),
    (re.compile(r"\b(?=[A-Za-z0-9+/_-]*\d)(?=[A-Za-z0-9+/_-]*[A-Za-z])[A-Za-z0-9+/_-]{16,}={0,2}"), "<secret>"),
    # 5b: 12 hex MAC without separators (hex >= 16 caught above)
    (re.compile(rf"(?<![\w]){_HEX}{{12}}(?![\w])"), "<mac>"),
    # 8: coordinates (before plain numbers so that 52.229712 becomes <geo>, not 52.<num>)
    (re.compile(r"(?<![\w.])-?\d{1,3}\.\d{4,}"), "<geo>"),
    # 7: phone numbers and numbers with >= 6 digits
    (re.compile(r"\+?\d(?:[\d \-]{6,}\d)"), "<num>"),
    (re.compile(r"\d{6,}"), "<num>"),
    # 9: home directories
    (re.compile(r"/home/[^/\s'\"]+"), "<path>"),
    (re.compile(r"(?<![\w])/root\b"), "<path>"),
    (re.compile(r"(?i)[a-z]:[\\/]+users[\\/]+[^\\/\s'\"]+"), "<path>"),
    # 10: private entity ids
    (re.compile(r"\b(?:person|device_tracker|zone)\.[A-Za-z0-9_]+"), "<private>"),
]


def redact(text: str, limit: int = LOG_TEMPLATE_MAX) -> str:
    """Apply all rules, then truncate (rule 12)."""
    if not isinstance(text, str):
        text = type(text).__name__
    out = text
    for pattern, repl in _RULES:
        out = pattern.sub(repl, out)
    out = " ".join(out.split())  # collapse newlines / tabs
    if len(out) > limit:
        out = out[: limit - 1] + "…"
    return out


def trim_name(text: str | None, limit: int) -> str | None:
    """Device/area names (Full level only): user-chosen labels, trimmed, not redacted."""
    if not text:
        return None
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
