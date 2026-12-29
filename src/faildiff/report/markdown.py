"""Report for an issue, a pull request or a chat that understands Markdown.

Everything that comes from a log is inside code. There Markdown finds no link, no HTML and nobody to notify.
"""

from __future__ import annotations

import re

from ..model import counted
from .content import Report
from .terminal import render_listing, render_terminal, safe

_HOME = "https://github.com/goldzik1/faildiff"


def render_markdown(report: Report) -> str:
    """The headline and the steps around it. The whole text report follows, folded up."""
    parts = [f"**{_span(safe(report.headline))}**"]
    if listing := render_listing(report):
        parts.append(_block("diff", listing))
    parts += ["<details>\n<summary>The whole report</summary>", _block("text", render_terminal(report)), "</details>"]
    runs = f"{counted(len(report.good), 'good run')} with {counted(len(report.bad), 'bad run')}"
    parts.append(
        f"[faildiff]({_HOME}) {report.faildiff} compared {runs} of {_span(safe(report.program))}. "
        "It shows a correlation, not a proven reason."
    )
    return "\n\n".join(parts) + "\n"


def _span(text: str) -> str:
    """Code in a line. Backticks in the text need a longer delimiter and must not touch it."""
    ticks = "`" * (_longest_run(text) + 1)
    space = " " if "`" in text else ""
    return f"{ticks}{space}{text}{space}{ticks}"


def _block(language: str, text: str) -> str:
    fence = "`" * max(3, _longest_run(text) + 1)
    return f"{fence}{language}\n{text}{fence}"


def _longest_run(text: str) -> int:
    return max(map(len, re.findall("`+", text)), default=0)
