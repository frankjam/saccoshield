"""Minimal HTTP client on the standard library, so SaccoShield installs with no dependencies."""

from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from . import __version__

USER_AGENT = f"SaccoShield/{__version__} (+https://github.com/frankjam/saccoshield)"
MAX_BODY = 64 * 1024  # never download more than 64 KB from any endpoint


@dataclass
class Response:
    url: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D102
        return None


def fetch(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 10.0,
    follow_redirects: bool = False,
    verify: bool = True,
) -> Response:
    hdrs = {"User-Agent": USER_AGENT}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)

    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    handlers: list = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow_redirects:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=timeout) as r:
            body = b"" if method == "HEAD" else r.read(MAX_BODY)
            return _wrap(url, r.status, r.headers, body)
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(MAX_BODY)
        except Exception:  # pragma: no cover - body is best effort
            pass
        finally:
            e.close()
        return _wrap(url, e.code, e.headers, body)
    except (urllib.error.URLError, socket.timeout, ConnectionError, ssl.SSLError) as e:
        reason = getattr(e, "reason", e)
        return Response(url=url, error=f"{type(reason).__name__}: {reason}")


def _wrap(url: str, status: int, headers, body: bytes) -> Response:
    return Response(url=url, status=status, headers={k.lower(): v for k, v in headers.items()}, body=body)
