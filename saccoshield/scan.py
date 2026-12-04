"""Runs the checks and builds a scored report (the "security passport")."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import __version__
from .checks import (
    Finding,
    Target,
    check_callback,
    check_cors,
    check_exposed_paths,
    check_headers,
    check_rate_limit,
    check_transport,
)

WEIGHT = {"high": 25, "medium": 10, "low": 3, "info": 0}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Report:
    target: str
    date: str
    tool: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def problems(self) -> list[Finding]:
        return sorted((f for f in self.findings if f.status != "pass"), key=lambda f: SEVERITY_ORDER[f.severity])

    @property
    def passed(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "pass"]

    @property
    def score(self) -> int:
        # a "warn" needs a human to confirm, so it costs half
        lost = sum(WEIGHT[f.severity] * (1 if f.status == "fail" else 0.5) for f in self.problems)
        return max(0, round(100 - lost))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 50 else "D"

    def to_dict(self) -> dict:
        return {"target": self.target, "date": self.date, "tool": self.tool,
                "findings": [asdict(f) for f in self.findings]}

    @property
    def fingerprint(self) -> str:
        """Lets anyone holding the JSON check it matches a shared passport. Not a signature."""
        return hashlib.sha256(json.dumps(self.to_dict(), sort_keys=True).encode()).hexdigest()

    def to_json(self) -> str:
        d = self.to_dict()
        d.update(score=self.score, grade=self.grade, fingerprint=self.fingerprint)
        return json.dumps(d, indent=2, ensure_ascii=False)


def run_scan(
    url: str,
    *,
    rate_limit_path: str | None = None,
    rate_limit_method: str = "POST",
    burst: int = 15,
    callback_path: str | None = None,
    timeout: float = 10.0,
) -> Report:
    t = Target(url, timeout=timeout)
    report = Report(target=url, date=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), tool=f"SaccoShield {__version__}")
    report.findings += check_transport(t)
    report.findings += check_headers(t)
    if t.home.error:  # nothing else will answer either
        return report
    report.findings += check_cors(t)
    report.findings += check_exposed_paths(t)
    if rate_limit_path:
        report.findings += check_rate_limit(t, rate_limit_path, rate_limit_method.upper(), burst)
    if callback_path:
        report.findings += check_callback(t, callback_path)
    return report
