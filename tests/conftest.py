"""Shared fixtures. All logs in these tests are SYNTHETIC, see synth.py."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from rundiff.compare import Comparison, compare
from rundiff.loading import load_run
from rundiff.redact import Redactor
from rundiff.report.content import Report, build_report
from rundiff.scope import Selection
from synth import Capture


class Lab:
    """Writes captures to disk, loads them like the command line does, and compares them."""

    def __init__(self, folder: Path):
        self._folder = folder
        self.comparison: Comparison | None = None  # of the last call

    def save(self, captures: Sequence[Capture], *, csv: bool = False, without: Sequence[str] = ()) -> list[Path]:
        return [log.save_csv(self._folder, without=without) if csv else log.save(self._folder) for log in captures]

    def compare(
        self,
        good: Sequence[Capture | Path],
        bad: Capture | Path | Sequence[Capture | Path],
        *,
        process: str = "app.exe",
        include: Sequence[str] = (),
        top: int = 20,
        redact: bool = False,
    ) -> Report:
        selection = Selection((process,), tuple(include))
        groups = [good, bad if isinstance(bad, Sequence) else [bad]]
        runs = [
            [load_run(log if isinstance(log, Path) else log.save(self._folder), selection) for log in group]
            for group in groups
        ]
        self.comparison = compare(*runs)
        redactor = Redactor([*runs[0], *runs[1]]) if redact else None
        return build_report(self.comparison, top=top, redactor=redactor)


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path)
