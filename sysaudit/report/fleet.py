"""The fleet view as one standalone HTML page.

Same stylesheet as the single-machine report, and the same promise: no
JavaScript, nothing to fetch, opens offline, survives being emailed. What it
adds is the column you cannot see from inside one report.
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from ..i18n import language, t
from .generator import _risk_label, _score_color

ASSETS_DIR = Path(__file__).parent / "assets"
TEMPLATES_DIR = Path(__file__).parent / "templates"

LEVELS = ("critical", "high", "medium", "low")


def generate_fleet_report(fleet) -> str:
    css = (ASSETS_DIR / "style.css").read_text(encoding="utf-8")

    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)
    env.globals["t"] = t
    env.globals["score_color"] = _score_color
    env.globals["risk_label"] = _risk_label

    return env.get_template("fleet.html.j2").render(
        fleet=fleet,
        css=css,
        levels=LEVELS,
        totals=fleet.totals(),
        shared=fleet.shared_findings(),
        stale={m.hostname for m in fleet.stale},
        language=language(),
    )
