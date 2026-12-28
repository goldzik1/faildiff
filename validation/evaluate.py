"""Judge recordings of failures with a known cause. README.md in this folder has the criteria.

    python validation/evaluate.py [folder]

The folder has one sub-folder for each case in cases.toml, with good*.pml, bad*.pml and control.pml.
"""

from __future__ import annotations

import sys
import tomllib
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from faildiff.compare import compare
from faildiff.loading import load_runs
from faildiff.model import InputError, Run
from faildiff.report.content import Item, Report, build_report
from faildiff.report.terminal import render_terminal, safe
from faildiff.scope import Selection

HERE = Path(__file__).parent
PLACES = 5  # the known cause has to be among so many differences
SHORTER = 10  # and a line diff has to be so many times longer than the report


@dataclass(frozen=True)
class Case:
    """A failure and what Process Monitor should show of its cause, written down before the first recording."""

    name: str
    process: str
    operations: list[str]
    path: str  # its end, "*" stands for anything
    result: str  # in the bad run

    def is_shown_by(self, item: Item) -> bool:
        event = item.bad
        return (
            event is not None
            and event.operation in self.operations
            and fnmatchcase(event.path.lower(), f"*{self.path.lower()}")
            and event.result == self.result
        )


@dataclass(frozen=True)
class Verdict:
    is_met: bool
    text: str


def read_cases(file: Path) -> list[Case]:
    return [Case(name, **fields) for name, fields in tomllib.loads(file.read_text("utf-8")).items()]


def judge(case: Case, folder: Path) -> list[Verdict]:
    good, bad = (sorted(folder.glob(f"{kind}*.pml")) for kind in ("good", "bad"))
    if len(good) < 3 or not bad:
        raise InputError(f"{folder}: needs three good runs and a bad one, but has {len(good)} and {len(bad)}")
    runs = load_runs([*good, *bad, folder / "control.pml"], Selection((case.process,), ()))
    good_runs, bad_runs, control = runs[: len(good)], runs[len(good) : -1], runs[-1:]
    report = build_report(compare(good_runs, bad_runs), top=20)
    return [
        _cause(case, report),
        _control(build_report(compare(good_runs, control), top=20)),
        _length(report, good_runs[0], bad_runs[0]),
    ]


def _cause(case: Case, report: Report) -> Verdict:
    for item in report.items:
        if case.is_shown_by(item):
            text = f"in place {item.number} of {len(report.items)}, score {item.score}, confidence {item.confidence}"
            return Verdict(item.number <= PLACES and report.is_significant, f"known cause {text}")
    return Verdict(False, f"known cause not listed. {safe(report.headline)}")


def _control(report: Report) -> Verdict:
    if not report.items:
        return Verdict(True, "control run without a difference")
    strongest = max(report.items, key=lambda item: item.score)
    is_high = any(item.confidence == "high" for item in report.items)
    text = f"{report.differences} differences, the strongest with score {strongest.score}, confidence"
    return Verdict(not is_high, f"control run with {text} {strongest.confidence}: {safe(strongest.summary)}")


def _length(report: Report, good: Run, bad: Run) -> Verdict:
    lines, others = len(render_terminal(report).splitlines()), line_diff(good, bad)
    text = f"{lines} lines to read, a line diff has at least {others:,}"
    return Verdict(others >= lines * SHORTER, f"{text} ({others / lines:.0f} times as many)")


def line_diff(good: Run, bad: Run) -> int:
    """Lines that a diff of two CSV exports must have, even without the columns for the time, PID and TID.

    It counts the rows that only one of the logs has. A real diff is longer, because it also shows rows
    that have moved.
    """
    ours, theirs = (
        Counter((run.processes[e.process].name, e.operation, e.path, e.result, str(e.detail)) for e in run.events)
        for run in (good, bad)
    )
    return (ours - theirs).total() + (theirs - ours).total()


def main(arguments: Sequence[str], cases: Path = HERE / "cases.toml") -> int:
    folder = Path(arguments[0]) if arguments else HERE / "logs"
    all_met = True
    try:
        for case in read_cases(cases):
            print(f"{case.name}: {'/'.join(case.operations)} ...{case.path} with {case.result}")
            for verdict in judge(case, folder / case.name):
                print(f"  {'met    ' if verdict.is_met else 'NOT MET'}  {verdict.text}")
                all_met &= verdict.is_met
    except InputError as error:
        print(f"evaluate: {safe(str(error))}", file=sys.stderr)
        return 2
    print("All criteria are met." if all_met else "The validation has failed.")
    return 0 if all_met else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
