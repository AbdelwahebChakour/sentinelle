"""Rapport HTML des alertes."""

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

TEMPLATES = Path(__file__).parent / "templates"

env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=True)


def render_report(capture, alerts):
    return env.get_template("rapport.html").render(capture=capture, alerts=alerts)


def write_report(capture, alerts, output):
    Path(output).write_text(render_report(capture, alerts), encoding="utf-8")
