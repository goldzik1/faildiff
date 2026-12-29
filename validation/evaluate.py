"""Judge recordings of failures with a known cause. README.md in this folder has the criteria.

    python validation/evaluate.py [folder [cases.toml]]

The folder has one sub-folder for each case in cases.toml, with good*.pml, bad*.pml and control.pml. The second
round of the validation has a file of its own with its cases, more/cases.toml.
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
from faildiff.model import Event, InputError, Run
from faildiff.report.content import Item, Report, Side, build_report
from faildiff.report.context import Line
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

    def __str__(self) -> str:
        return f"{'/'.join(self.operations)} ...{self.path} with {self.result}"

    def asks_for(self, event: Event | Side | Line) -> bool:
        return event.operation in self.operations and fnmatchcase(event.path.lower(), f"*{self.path.lower()}")

    def is_shown_by(self, item: Item) -> bool:
        return item.bad is not None and self.asks_for(item.bad) and item.bad.result == self.result


@dataclass(frozen=True)
class Verdict:
    is_met: bool
    text: str


def read_cases(file: Path) -> list[Case]:
    return [Case(name, **fields) for name, fields in tomllib.loads(file.read_text("utf-8")).items()]


def load(case: Case, folder: Path) -> list[Run]:
    """Three good runs, the bad one and the control run. A log without the beginning or the end of a run is no proof."""
    good, bad = (sorted(folder.glob(f"{kind}*.pml")) for kind in ("good", "bad"))
    if len(good) != 3 or len(bad) != 1:
        raise InputError(f"{folder}: needs three good runs and one bad run, but has {len(good)} and {len(bad)}")
    runs = load_runs([*good, *bad, folder / "control.pml"], Selection((case.process,), ()))
    for run in runs:
        for index in run.targets:
            seen = {event.operation for event in run.events if event.process == index}
            if not {"Process Start", "Process Exit"} <= seen:
                raise InputError(f"{run.source}: the start or the end of {case.process} is missing in this log")
    return runs


def judge(case: Case, runs: Sequence[Run]) -> tuple[list[Verdict], list[str]]:
    """The verdict on each criterion, and what faildiff itself warns of."""
    *good, bad, control = runs
    report = build_report(compare(good, [bad]), top=20)
    second = build_report(compare(good, [control]), top=1000)  # all of them, to count them
    verdicts = [_cause(case, report), _control(second), _length(report, good[0], bad)]
    # The control run comes last on purpose, so faildiff always warns of that.
    others = [text for text in second.warnings if "recorded before the bad ones" not in text]
    return verdicts, list(dict.fromkeys(report.warnings + others))


def _cause(case: Case, report: Report) -> Verdict:
    for item in report.items:
        if case.is_shown_by(item):
            text = f"in place {item.number} of {len(report.items)}, score {item.score}, confidence {item.confidence}"
            return Verdict(item.number <= PLACES, f"known cause {text}")
    for item in report.items:
        if any(case.asks_for(line) and line.bad_result == case.result for line in item.context):
            text = f"only among the steps around place {item.number}"
            return Verdict(False, f"known cause {text}. {safe(report.headline)}")
    return Verdict(False, f"known cause not listed. {safe(report.headline)}")


def _control(report: Report) -> Verdict:
    confidence = Counter(item.confidence for item in report.items)
    found = [f"{count} with {name} confidence" for name, count in confidence.items()]
    if report.conditions:
        found.append(f"other conditions: {', '.join(condition.name for condition in report.conditions)}")
    text = f" ({'; '.join(found)})" if found else ""
    return Verdict(not confidence["high"], safe(f"control run: {report.headline}{text}"))


def _length(report: Report, good: Run, bad: Run) -> Verdict:
    lines, others = len(render_terminal(report).splitlines()), line_diff(good, bad)
    text = f"{lines} lines to read, a line diff has at least {others:,}"
    return Verdict(others >= lines * SHORTER, f"{text} ({others / lines:.0f} times as many)")


def line_diff(good: Run, bad: Run) -> int:
    """Lines that a diff of two CSV exports must have, even without the columns for the time, PID and TID.

    It counts the rows that only one of the logs has. A real diff is longer, because it also shows rows
    that have moved.
    """

    def row(run: Run, event: Event) -> tuple[str, ...]:
        # A PML log says more about a registry key than an export does.
        detail = "" if event.operation.startswith("Reg") else str(event.detail)
        return run.processes[event.process].name, event.operation, event.path, event.result, detail

    ours, theirs = (Counter(row(run, event) for event in run.events) for run in (good, bad))
    return (ours - theirs).total() + (theirs - ours).total()


def places(arguments: Sequence[str]) -> tuple[Path, Path]:
    """The folder with the recordings and the file with the cases, by default those of the first round."""
    folder, cases, *_ = [*map(Path, arguments), *(HERE / "logs", HERE / "cases.toml")[len(arguments) :]]
    return folder, cases


def main(arguments: Sequence[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    folder, cases = places(arguments)
    all_met = True
    try:
        recordings = [(case, load(case, folder / case.name)) for case in read_cases(cases)]
        for case, runs in recordings:
            print(f"{case.name}: {case}")
            verdicts, warnings = judge(case, runs)
            for verdict in verdicts:
                print(f"  {'met    ' if verdict.is_met else 'NOT MET'}  {verdict.text}")
                all_met &= verdict.is_met
            for warning in warnings:
                print(f"  warning  {safe(warning)}")
    except InputError as error:
        print(f"evaluate: {safe(str(error))}", file=sys.stderr)
        return 2
    print("All criteria are met." if all_met else "The validation has failed.")
    return 0 if all_met else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
