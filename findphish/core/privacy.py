"""Keeping scanned links out of the output unless they are needed.

A link often carries something that should not end up in a terminal
history, a log file or a report: a session token in the query string, a
password in the path, the name of a bank account. The default is to show
only enough of a link to recognise it.
"""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

# Query parameters whose name gives away that the value is sensitive.
SENSITIVE_KEYS = (
    "password", "passwd", "pwd", "secret", "token", "access_token",
    "auth", "authorization", "session", "sessionid", "sid", "jwt",
    "otp", "code", "pin", "card", "cardnumber", "cvv", "cvc", "ssn",
    "account", "iban", "email", "phone", "user", "username", "login",
)

# The same words hiding in the path of a link.
SENSITIVE_PATH_WORDS = (
    "password", "passwd", "secret", "token", "session", "otp", "2fa",
    "recovery", "recover", "reset-password", "verify-email",
)

PLACEHOLDER = "redacted"


def _sensitive_key(name: str) -> bool:
    lowered = name.lower()
    return any(word in lowered for word in SENSITIVE_KEYS)


def redact_url(url: str, keep_query_names: bool = True) -> str:
    """Hide the sensitive parts of a link.

    The scheme, the host and the shape of the path stay visible, so the
    link can still be recognised. The values of sensitive query parameters
    are replaced, and so are any path segments that look like a secret.
    """
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url

    query = parts.query
    if query:
        rebuilt = []
        for chunk in query.split("&"):
            if not chunk:
                continue
            name, _, value = chunk.partition("=")
            if _sensitive_key(name):
                rebuilt.append(f"{name}={PLACEHOLDER}" if value else name)
            elif keep_query_names:
                rebuilt.append(chunk)
            else:
                rebuilt.append(f"{name}={PLACEHOLDER}")
        query = "&".join(rebuilt)

    path = parts.path
    if path:
        segments = []
        hide_next = False
        for segment in path.split("/"):
            lowered = segment.lower()
            if any(word in lowered for word in SENSITIVE_PATH_WORDS):
                segments.append(PLACEHOLDER)
                # whatever comes next is usually the secret itself
                hide_next = True
                continue
            if hide_next and segment:
                segments.append(PLACEHOLDER)
                hide_next = False
                continue
            segments.append(segment)
        path = "/".join(segments)

    return urlunsplit((parts.scheme, parts.netloc, path, query, ""))
