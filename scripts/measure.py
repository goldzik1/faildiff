"""Measure how long faildiff works on given logs and how much memory it needs.

    python scripts/measure.py compare --good good*.pml --bad bad*.pml --process app.exe

The arguments are those of faildiff, and the faildiff that is installed in this Python does the work. Its report
goes to the standard output as always, and the measurement to the standard error output.

"reading" is the time until all logs are read, "comparing" the time until the differences are rated, and "reporting"
the rest. The start of Python is not included. The first number is the time on the clock, the second one is the work
of the processor. The peak is the most physical memory that the process had at one time. A log is mapped into the
memory while it is read, so a part of it is included.

Run it twice and take the second result. The first time, the logs may have to come from the disk.
"""

from __future__ import annotations

import csv
import ctypes
import struct
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from time import perf_counter, process_time
from unittest.mock import patch

from faildiff import cli
from faildiff.compare import Comparison, compare
from faildiff.loading import load_runs
from faildiff.model import Run
from faildiff.report.terminal import safe
from faildiff.scope import Selection

_NUMBER_OF_EVENTS_AT = 0x234  # in the header of a PML file


class Clock:
    """Splits the time of a run into parts."""

    def __init__(self) -> None:
        self.parts: dict[str, tuple[float, float]] = {}  # time on the clock and work of the processor, in seconds
        self._last = perf_counter(), process_time()

    def end(self, part: str) -> None:
        now = perf_counter(), process_time()
        self.parts[part] = now[0] - self._last[0], now[1] - self._last[1]
        self._last = now


class _Counters(ctypes.Structure):
    """PROCESS_MEMORY_COUNTERS of the Windows API."""

    _fields_ = (
        ("size", ctypes.c_uint32),
        ("page_faults", ctypes.c_uint32),
        ("peak", ctypes.c_size_t),
        ("others", ctypes.c_size_t * 7),
    )


def peak_memory() -> int:
    """The most bytes of physical memory that this process had at one time."""
    if sys.platform != "win32":
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak if sys.platform == "darwin" else peak * 1024
    counters = _Counters(size=ctypes.sizeof(_Counters))
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.K32GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    if not kernel.K32GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.size):
        raise ctypes.WinError(ctypes.get_last_error())
    return int(counters.peak)


def number_of_events(log: Path) -> int:
    with log.open("rb") as stream:
        if stream.read(4) == b"PML_":
            stream.seek(_NUMBER_OF_EVENTS_AT)
            return int(struct.unpack("<I", stream.read(4))[0])
    with log.open(encoding="utf-8-sig", errors="replace", newline="") as text:
        return sum(1 for row in csv.reader(text) if row) - 1  # without the names of the columns


def main(arguments: Sequence[str]) -> int:
    clock = Clock()
    in_scope: list[tuple[Path, int]] = []

    def timed_load(paths: Sequence[Path], selection: Selection, tell: Callable[[Path], None]) -> list[Run]:
        runs = load_runs(paths, selection, tell)
        clock.end("reading")
        in_scope.extend((run.source, len(run.events)) for run in runs)
        return runs

    def timed_compare(good: Sequence[Run], bad: Sequence[Run]) -> Comparison:
        comparison = compare(good, bad)
        clock.end("comparing")
        return comparison

    with patch.object(cli, "load_runs", timed_load), patch.object(cli, "compare", timed_compare):
        status = cli.main(arguments)
    clock.end("reporting")
    peak = peak_memory()
    if "comparing" not in clock.parts:
        return status  # and faildiff has said why
    lines = [
        f"{log.stat().st_size / 1e6:8.1f} MB {number_of_events(log):11,} events {count:11,} in scope  {safe(str(log))}"
        for log, count in in_scope
    ]
    lines += [f"{part:10}{elapsed:8.2f} s{work:8.2f} s" for part, (elapsed, work) in clock.parts.items()]
    print("", *lines, f"{'peak':10}{peak / 1e6:8.0f} MB", sep="\n", file=sys.stderr)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
