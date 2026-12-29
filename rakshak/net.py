"""The only place that talks to the internet, and only when the user asks."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

MAX_RESPONSE = 30 * 1024 * 1024
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class NetworkError(RuntimeError):
    """An online lookup failed."""


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects that downgrade HTTPS to HTTP or another scheme."""

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> urllib.request.Request | None:
        if not newurl.startswith("https://"):
            raise NetworkError("Blocked redirect to a non-HTTPS address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_HTTPS_OPENER = urllib.request.build_opener(_HttpsOnlyRedirect)


def _is_loopback_http(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "http" and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS


def fetch(url: str, payload: Any = None, headers: dict[str, str] | None = None,
          *, timeout: float = 30, allow_local_http: bool = False) -> bytes:
    local_ok = allow_local_http and _is_loopback_http(url)
    if not url.startswith("https://") and not local_ok:
        raise NetworkError("Only https addresses are allowed")
    body = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        url, body, {"User-Agent": "RAKSHAK", **(headers or {}),
                    **({"Content-Type": "application/json"} if body else {})})
    opener = urllib.request.urlopen if local_ok else _HTTPS_OPENER.open  # noqa: S310  # nosec B310
    try:
        with opener(request, timeout=timeout) as response:
            data = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as error:
        raise NetworkError(f"The server answered {error.code}") from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise NetworkError("Could not reach the server. Check the internet connection.") from error
    if len(data) > MAX_RESPONSE:
        raise NetworkError("The response was too large")
    return data
