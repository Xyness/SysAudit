"""Builds the standalone HTML report, CSS inlined."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from ..i18n import language, plural, t, translate_finding
from ..models import AuditReport, Severity

ASSETS_DIR = Path(__file__).parent / "assets"
TEMPLATES_DIR = Path(__file__).parent / "templates"

# What each severity is actually asking of whoever reads the report, in the
# terms they'll decide in: now, this week, eventually, never.
SEVERITY_GUIDE = (
    (Severity.CRITICAL, "Critical", "Fix now. As described, this hands the machine to whoever finds it."),
    (Severity.HIGH, "High", "Fix this week. It exposes the machine or removes a barrier that should be there."),
    (Severity.MEDIUM, "Medium", "Worth fixing. It makes an attack easier rather than possible on its own."),
    (Severity.LOW, "Low", "Tidy up when convenient."),
    (Severity.INFO, "Informational", "Nothing to fix. Inventories, context, and the checks that could not run."),
)


def _score_color(score: int) -> str:
    if score >= 80:
        return "#2f6f4f"
    elif score >= 60:
        return "#8a6d1f"
    elif score >= 40:
        return "#c05621"
    else:
        return "#b3261e"


def _risk_label(score: int) -> str:
    if score >= 80:
        return t("LOW RISK")
    elif score >= 60:
        return t("MEDIUM RISK")
    elif score >= 40:
        return t("HIGH RISK")
    else:
        return t("CRITICAL RISK")


def _bar_color(score: int) -> str:
    return _score_color(score)


def _summary_line(counts: dict[str, int]) -> str:
    """One sentence saying what the reader is looking at."""
    named = [
        f"{counts[severity.value]} {plural(severity.value, counts[severity.value])}"
        for severity, label, _ in SEVERITY_GUIDE
        if severity is not Severity.INFO and counts.get(severity.value, 0)
    ]
    total = sum(counts.get(severity.value, 0) for severity, _, _ in SEVERITY_GUIDE if severity is not Severity.INFO)

    if not total:
        return t(
            "Nothing found on this machine needs attention. What follows is context: "
            "inventories, and the checks that could not run."
        )

    listed = named[0] if len(named) == 1 else ", ".join(named[:-1]) + f" {t('and')} " + named[-1]
    verb = t("finding needs") if total == 1 else t("findings need")
    return (
        t("{count} {verb} attention: {listed}. They are listed worst first, and each one "
          "carries the steps that fix it.")
        .replace("{count}", str(total))
        .replace("{verb}", verb)
        .replace("{listed}", listed)
    )


def generate_html_report(report: AuditReport) -> str:
    css = (ASSETS_DIR / "style.css").read_text(encoding="utf-8")

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
    )
    env.globals["bar_color"] = _bar_color

    template = env.get_template("report.html.j2")

    env.globals["t"] = t

    counts = report.count_by_severity()
    # Accepted findings get a section of their own rather than a line in the
    # severity groups: they are not what the reader is being asked to do next,
    # and they are not gone either.
    #
    # Translated here, on the way into the page. The report object itself stays
    # English, because it is what the JSON is written from.
    findings = [translate_finding(f) for f in report.open_findings()]
    accepted = [translate_finding(f) for f in report.accepted_findings()]

    groups = []
    guide = []
    for severity, label, meaning in SEVERITY_GUIDE:
        matching = [f for f in findings if f.severity is severity]
        row = {"id": severity.value, "label": t(label), "meaning": t(meaning), "count": len(matching)}
        guide.append(row)
        if matching:
            groups.append({**row, "findings": matching})

    return template.render(
        report=report,
        css=css,
        score_color=_score_color(report.score),
        risk_label=_risk_label(report.score),
        counts=counts,
        groups=groups,
        guide=guide,
        accepted=accepted,
        language=language(),
        summary_line=_summary_line(counts),
    )
