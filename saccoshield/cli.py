"""Command line: saccoshield scan URL --i-am-authorized"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .report import render_markdown, render_summary
from .scan import run_scan

AUTH_NOTICE = """\
SaccoShield only scans systems you own or have written permission to test.
Re-run with --i-am-authorized to confirm that you do.
SaccoShield inaruhusiwa kukagua mifumo unayomiliki au uliyopewa ruhusa ya maandishi kuikagua pekee.
"""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="saccoshield", description="Non-destructive security checks for SACCO and fintech APIs.")
    p.add_argument("--version", action="version", version=f"SaccoShield {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a URL you are authorised to test")
    s.add_argument("url", help="the API or app URL, e.g. https://api.example-sacco.co.ke/health")
    s.add_argument("--i-am-authorized", action="store_true", help="confirm you own the target or have written permission")
    s.add_argument("--lang", choices=["en", "sw", "both"], default="both", help="report language (default: both)")
    s.add_argument("--out", metavar="NAME", help="write NAME.md (passport) and NAME.json")
    s.add_argument("--rate-limit-path", metavar="PATH", help="opt-in: endpoint to test for rate limiting, e.g. /api/login")
    s.add_argument("--rate-limit-method", default="POST")
    s.add_argument("--burst", type=int, default=15, help="requests to send for the rate-limit test (3-30)")
    s.add_argument("--callback-path", metavar="PATH",
                   help="opt-in: mobile-money callback endpoint; sends a CANCELLED test callback twice (use staging if you can)")
    s.add_argument("--timeout", type=float, default=10.0)

    a = p.parse_args(argv)
    if not a.i_am_authorized:
        print(AUTH_NOTICE, file=sys.stderr)
        return 2
    try:
        report = run_scan(a.url, rate_limit_path=a.rate_limit_path, rate_limit_method=a.rate_limit_method,
                          burst=a.burst, callback_path=a.callback_path, timeout=a.timeout)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    langs = ("en", "sw") if a.lang == "both" else (a.lang,)
    print(render_summary(report, langs[0]))
    if a.out:
        Path(f"{a.out}.md").write_text(render_markdown(report, langs), encoding="utf-8")
        Path(f"{a.out}.json").write_text(report.to_json(), encoding="utf-8")
        print(f"\nWrote {a.out}.md and {a.out}.json")
    return 1 if any(f.status == "fail" and f.severity == "high" for f in report.findings) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
