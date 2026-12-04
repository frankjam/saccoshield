"""The checks. Every check is read-only or sends clearly-marked test data that cannot move money."""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

from .http import Response, fetch

PROBE_ORIGIN = "https://saccoshield-cors-probe.invalid"
RATE_LIMIT_HEADERS = (
    "retry-after",
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-policy",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
)


@dataclass
class Finding:
    check: str  # id, see i18n.TEXT
    severity: str  # high | medium | low | info
    status: str  # fail | warn | pass
    evidence: str
    location: str = ""


class Target:
    """The system being scanned, with a cached copy of its main response."""

    def __init__(self, url: str, timeout: float = 10.0):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("Target must be a full http:// or https:// URL")
        self.url = url
        self.parts = parts
        self.origin = f"{parts.scheme}://{parts.netloc}"
        self.timeout = timeout
        self._home: Response | None = None

    def resolve(self, path_or_url: str) -> str:
        return urljoin(self.origin + "/", path_or_url)

    def get(self, url: str, **kw) -> Response:
        kw.setdefault("timeout", self.timeout)
        return fetch(url, **kw)

    @property
    def home(self) -> Response:
        if self._home is None:
            r = self.get(self.url)
            if r.error and "SSL" in r.error.upper():
                r = self.get(self.url, verify=False)  # still inspect headers; TLS is reported separately
            self._home = r
        return self._home


# --- transport -------------------------------------------------------------


def check_transport(t: Target) -> list[Finding]:
    if t.parts.scheme == "http":
        return [Finding("https", "high", "fail", "The service is reached over plain http://, so traffic can be read or changed in transit.", t.url)]

    out: list[Finding] = []
    r = t.get(t.url)
    if r.error and ("SSL" in r.error.upper() or "CERTIFICATE" in r.error.upper()):
        out.append(Finding("tls_cert", "high", "fail", r.error, t.url))
    else:
        out.append(Finding("tls_cert", "high", "pass", "Certificate is valid and trusted.", t.url))

    if t.parts.port is None:  # only meaningful on the default ports
        http_url = urlunsplit(("http", t.parts.netloc, t.parts.path or "/", "", ""))
        rh = t.get(http_url)
        loc = rh.header("location") or ""
        if rh.error:
            out.append(Finding("http_redirect", "medium", "pass", "Plain HTTP is not served.", http_url))
        elif 300 <= rh.status < 400 and loc.startswith("https://"):
            out.append(Finding("http_redirect", "medium", "pass", f"http:// redirects to {loc}", http_url))
        else:
            out.append(Finding("http_redirect", "medium", "fail", f"http:// answered HTTP {rh.status} without redirecting to https://", http_url))
    return out


# --- headers ---------------------------------------------------------------


def check_headers(t: Target) -> list[Finding]:
    r = t.home
    if r.error:
        return [Finding("unreachable", "info", "warn", r.error, t.url)]
    out: list[Finding] = []

    if t.parts.scheme == "https":
        hsts = r.header("strict-transport-security")
        out.append(
            Finding("hsts", "medium", "pass", f"Strict-Transport-Security: {hsts}", t.url)
            if hsts
            else Finding("hsts", "medium", "fail", "No Strict-Transport-Security header.", t.url)
        )

    nosniff = (r.header("x-content-type-options") or "").lower()
    out.append(
        Finding("nosniff", "low", "pass", "X-Content-Type-Options: nosniff", t.url)
        if nosniff == "nosniff"
        else Finding("nosniff", "low", "fail", "No X-Content-Type-Options: nosniff header.", t.url)
    )

    leaks = []
    server = r.header("server")
    if server and re.search(r"\d", server):
        leaks.append(f"Server: {server}")
    powered = r.header("x-powered-by")
    if powered:
        leaks.append(f"X-Powered-By: {powered}")
    out.append(
        Finding("server_disclosure", "low", "fail", "; ".join(leaks), t.url)
        if leaks
        else Finding("server_disclosure", "low", "pass", "No software versions in response headers.", t.url)
    )
    return out


# --- CORS ------------------------------------------------------------------


def check_cors(t: Target) -> list[Finding]:
    r = t.get(t.url, headers={"Origin": PROBE_ORIGIN}, verify=False)
    if r.error:
        return []
    acao = r.header("access-control-allow-origin")
    creds = (r.header("access-control-allow-credentials") or "").lower() == "true"
    if acao == PROBE_ORIGIN:
        sev = "high" if creds else "medium"
        extra = " together with Access-Control-Allow-Credentials: true, so any website can make logged-in requests as your users" if creds else ""
        return [Finding("cors", sev, "fail", f"An unknown website's Origin was copied into Access-Control-Allow-Origin{extra}.", t.url)]
    if acao == "*":
        return [Finding("cors", "low", "warn", "Access-Control-Allow-Origin: * (acceptable only for fully public, unauthenticated data).", t.url)]
    return [Finding("cors", "high", "pass", "Unknown origins are not allowed.", t.url)]


# --- exposed files and admin endpoints ------------------------------------

_ENV_RE = re.compile(r"^\s*[A-Z][A-Z0-9_]{2,}\s*=", re.M)
_SQL_RE = re.compile(r"CREATE TABLE|INSERT INTO", re.I)

# (path, HTTP method, test that the body really is the sensitive thing, severity)
SENSITIVE_PATHS: list[tuple[str, str, Callable[[Response], bool], str]] = [
    ("/.env", "GET", lambda r: bool(_ENV_RE.search(r.text())), "high"),
    ("/.git/config", "GET", lambda r: "[core]" in r.text(), "high"),
    ("/actuator/env", "GET", lambda r: "propertySources" in r.text() or "activeProfiles" in r.text(), "high"),
    ("/actuator/heapdump", "HEAD", lambda r: "octet-stream" in (r.header("content-type") or ""), "high"),
    ("/actuator", "GET", lambda r: "_links" in r.text(), "medium"),
    ("/backup.sql", "GET", lambda r: bool(_SQL_RE.search(r.text())), "high"),
    ("/dump.sql", "GET", lambda r: bool(_SQL_RE.search(r.text())), "high"),
    ("/phpinfo.php", "GET", lambda r: "PHP Version" in r.text(), "medium"),
    ("/server-status", "GET", lambda r: "Server Status" in r.text(), "medium"),
]

API_DOC_PATHS: list[tuple[str, Callable[[Response], bool]]] = [
    ("/v3/api-docs", lambda r: '"openapi"' in r.text()),
    ("/v2/api-docs", lambda r: '"swagger"' in r.text()),
    ("/openapi.json", lambda r: '"openapi"' in r.text()),
    ("/swagger-ui.html", lambda r: "swagger-ui" in r.text().lower()),
    ("/swagger-ui/index.html", lambda r: "swagger-ui" in r.text().lower()),
]


def check_exposed_paths(t: Target) -> list[Finding]:
    out: list[Finding] = []
    for path, method, looks_real, severity in SENSITIVE_PATHS:
        url = t.resolve(path)
        r = t.get(url, method=method, verify=False)
        if r.status == 200 and looks_real(r):
            out.append(Finding("exposed_path", severity, "fail", f"{method} {path} returned HTTP 200 with real content.", path))
    if not out:
        out.append(Finding("exposed_path", "high", "pass", f"None of {len(SENSITIVE_PATHS)} common sensitive paths are exposed.", ""))

    docs = [p for p, looks_real in API_DOC_PATHS if (r := t.get(t.resolve(p), verify=False)).status == 200 and looks_real(r)]
    out.append(
        Finding("api_docs", "low", "warn", "Public API documentation at: " + ", ".join(docs), ", ".join(docs))
        if docs
        else Finding("api_docs", "low", "pass", "No public API documentation found at common paths.", "")
    )
    return out


# --- rate limiting (opt-in) ------------------------------------------------


def check_rate_limit(t: Target, path: str, method: str = "POST", burst: int = 15) -> list[Finding]:
    burst = max(3, min(burst, 30))  # keep it gentle
    url = t.resolve(path)
    body = b"{}" if method in ("POST", "PUT", "PATCH") else None
    statuses: list[int] = []
    signal = ""
    for _ in range(burst):
        r = t.get(url, method=method, data=body, headers={"Content-Type": "application/json"}, verify=False)
        statuses.append(r.status)
        hit = next((h for h in RATE_LIMIT_HEADERS if h in r.headers), None)
        if r.status == 429 or hit:
            signal = "HTTP 429" if r.status == 429 else f"{hit} header"
            break
    if signal:
        return [Finding("rate_limit", "medium", "pass", f"Rate limiting detected after {len(statuses)} requests ({signal}).", path)]
    if all(s == 0 for s in statuses):
        return [Finding("unreachable", "info", "warn", f"Could not reach {path}.", path)]
    counts = ", ".join(f"HTTP {s} x{statuses.count(s)}" for s in sorted(set(statuses)))
    return [Finding("rate_limit", "medium", "fail", f"{len(statuses)} {method} requests in a row were all answered ({counts}); no 429 and no rate-limit headers.", path)]


# --- mobile-money callback (opt-in) ---------------------------------------


def daraja_test_callback() -> dict:
    """An M-Pesa STK callback that says the customer CANCELLED, with obviously fake IDs.

    ResultCode 1032 means no money moved, so even a system that trusts it blindly
    should only record a cancelled request, never credit an account.
    """
    tag = uuid.uuid4().hex[:12].upper()
    return {
        "Body": {
            "stkCallback": {
                "MerchantRequestID": f"SACCOSHIELD-TEST-{tag}",
                "CheckoutRequestID": f"ws_CO_SACCOSHIELD_TEST_{tag}",
                "ResultCode": 1032,
                "ResultDesc": "Request cancelled by user (SaccoShield security test, not a real transaction)",
            }
        }
    }


def check_callback(t: Target, path: str) -> list[Finding]:
    url = t.resolve(path)
    data = json.dumps(daraja_test_callback()).encode()
    hdrs = {"Content-Type": "application/json"}
    r1 = t.get(url, method="POST", data=data, headers=hdrs, verify=False)
    if r1.status in (401, 403):
        return [Finding("callback", "high", "pass", f"Unauthenticated test callback was rejected (HTTP {r1.status}).", path)]
    if not r1.ok:
        return [Finding("callback", "info", "warn", f"Callback endpoint answered {r1.error or 'HTTP ' + str(r1.status)}; check the path.", path)]
    r2 = t.get(url, method="POST", data=data, headers=hdrs, verify=False)
    return [
        Finding(
            "callback",
            "medium",
            "warn",
            f"An unsigned test callback from an unknown source was accepted (HTTP {r1.status}), and an identical replay was "
            f"accepted too (HTTP {r2.status}). A 200 alone is not proof of a flaw, because providers expect an "
            "acknowledgement, but you must confirm that your system verifies every transaction with the provider and "
            "ignores callbacks from other sources.",
            path,
        )
    ]
