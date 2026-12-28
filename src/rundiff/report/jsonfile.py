"""Machine-readable report with raw, unescaped values."""

from __future__ import annotations

import json
from dataclasses import asdict

from .content import Report

FORMAT_VERSION = 1


def render_json(report: Report) -> str:
    # ASCII output keeps odd characters from file names, such as lone surrogates, writable.
    return json.dumps({"format": FORMAT_VERSION, **asdict(report)}, indent=2) + "\n"
