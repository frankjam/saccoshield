"""Renders a Report as a bilingual Markdown passport or a short terminal summary."""

from __future__ import annotations

from .i18n import LABELS, TEXT
from .scan import Report


def render_markdown(report: Report, langs: tuple[str, ...] = ("en", "sw")) -> str:
    parts = [_render_one(report, lang) for lang in langs]
    return "\n\n---\n\n".join(parts) + "\n"


def _render_one(r: Report, lang: str) -> str:
    L = LABELS[lang]
    out = [
        f"# {L['passport']}: {r.target}",
        "",
        f"| {L['grade']} | {L['score']} | {L['date']} | {L['tool']} |",
        "|---|---|---|---|",
        f"| **{r.grade}** | {r.score}/100 | {r.date} | {r.tool} |",
        "",
        f"{L['fingerprint']}: `{r.fingerprint}`",
        "",
        f"## {L['findings']} ({len(r.problems)})",
        "",
    ]
    if not r.problems:
        out += [L["none"], ""]
    for i, f in enumerate(r.problems, 1):
        t = TEXT[f.check][lang]
        out += [
            f"### {i}. [{L[f.severity]}] {t['title']}",
            "",
            f"- **{L['evidence']}:** {f.evidence}",
        ]
        if f.location:
            out.append(f"- **{L['where']}:** `{f.location}`")
        out += [f"- **{L['fix']}:** {t['fix']}", ""]
    out += [f"## {L['passed']} ({len(r.passed)})", ""]
    out += [f"- {TEXT[f.check][lang]['title']}: {f.evidence}" for f in r.passed]
    out += ["", f"_{L['disclaimer']}_"]
    return "\n".join(out)


def render_summary(report: Report, lang: str = "en") -> str:
    L = LABELS[lang]
    lines = [f"{L['passport']}: {report.target}", f"{L['grade']} {report.grade}  ({report.score}/100)", ""]
    for f in report.problems:
        lines.append(f"  [{L[f.severity]:<7}] {TEXT[f.check][lang]['title']}" + (f"  ({f.location})" if f.location else ""))
    if not report.problems:
        lines.append("  " + L["none"])
    lines.append(f"\n  {len(report.passed)} {L['passed'].lower()}")
    return "\n".join(lines)
