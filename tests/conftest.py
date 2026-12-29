"""Shared fixtures. All logs in these tests are SYNTHETIC, see synth.py."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from time import process_time

import pytest

from faildiff.compare import Comparison, compare
from faildiff.loading import load_runs
from faildiff.redact import Redactor
from faildiff.report.content import Report, build_report
from faildiff.scope import Selection
from faildiff.symbols import Symbols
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
        process: str | tuple[str, ...] = "app.exe",
        include: Sequence[str] = (),
        top: int = 20,
        redact: bool = False,
        symbols: Symbols | None = None,
        find: Sequence[str] = (),
    ) -> Report:
        logs = [*good, *(bad if isinstance(bad, Sequence) else [bad])]
        paths = [log if isinstance(log, Path) else log.save(self._folder) for log in logs]
        targets = (process,) if isinstance(process, str) else process
        runs = load_runs(paths, Selection(targets, tuple(include)))
        self.comparison = compare(runs[: len(good)], runs[len(good) :])
        redactor = Redactor(runs, find) if redact else None
        return build_report(self.comparison, top=top, redactor=redactor, symbols=symbols, find=find)


@contextmanager
def quickly(seconds: float) -> Iterator[None]:
    """For work that would take minutes if it were done in the obvious way.

    It counts the time of the processor, because a busy computer lets every program wait. The limits are several
    times what a PC of today needs.
    """
    start = process_time()
    yield
    assert process_time() - start < seconds


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path)
