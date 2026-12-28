"""How the runs end, and when that is a difference of its own. All logs are SYNTHETIC."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from conftest import Lab
from rundiff.differences import Kind
from rundiff.endings import endings_of
from rundiff.model import TICKS_PER_SECOND, Event, Process, Run
from rundiff.report.terminal import render_terminal
from synth import Capture, play, reads, runs, script

CRASH = 0xC0000005
STEPS = reads(20)


def test_crash_after_all_the_work_is_done(lab: Lab) -> None:
    report = lab.compare(runs(script(*STEPS)), play(script(*STEPS, status=CRASH), 9))
    assert report.differences == 0
    assert report.is_significant
    assert report.other_ending == "exit code 0xC0000005 (access violation) instead of exit code 0"
    assert (
        report.headline == f"No difference found before the end, but the runs end differently: {report.other_ending}."
    )


def test_difference_that_stands_out_is_named_first(lab: Lab) -> None:
    good = script(*STEPS, ("CreateFile", r"C:\Acme\a.db"), *reads(30, "end"))
    bad = script(*STEPS, ("CreateFile", r"C:\Acme\a.db", "ACCESS DENIED"), status=5)
    report = lab.compare(runs(good), play(bad, 9))
    assert report.headline.startswith(r"First significant difference: CreateFile C:\Acme\a.db returns ACCESS DENIED")
    assert report.other_ending == "exit code 5 instead of exit code 0"


def test_program_that_never_ends(lab: Lab) -> None:
    report = lab.compare(runs(script(*STEPS)), play(script(*STEPS, status=None), 9))
    assert report.other_ending == "no exit in the log instead of exit code 0"


@pytest.mark.parametrize(
    ("good", "bad"),
    [
        ([0, 0, 0], 0),
        ([0, 0, 5], 5),
        ([0, 1, 2], 3),  # good runs that disagree say nothing about the bad one
        ([None, None, None], None),
    ],
)
def test_ending_that_is_no_difference(lab: Lab, good: list[int | None], bad: int | None) -> None:
    logs = [play(script(*STEPS, status=status), seed) for seed, status in enumerate(good, 1)]
    report = lab.compare(logs, play(script(*STEPS, status=bad), 9))
    assert report.other_ending == ""
    assert not report.is_significant


def test_good_log_that_ends_before_the_program_does(lab: Lab) -> None:
    """It cannot tell how the program ends, but the other good runs can."""
    good = [play(script(*STEPS, status=status), seed) for seed, status in enumerate((0, 0, None), 1)]
    report = lab.compare(good, play(script(*STEPS, status=CRASH), 9))
    assert report.other_ending == "exit code 0xC0000005 (access violation) instead of exit code 0"
    assert report.is_significant
    assert lab.compare(good, play(script(*STEPS, status=None), 9)).other_ending == ""


def test_program_that_starts_itself_again(lab: Lab) -> None:
    """The first start only starts the second one, which does the work and crashes. That is a child like any other."""

    def app(log: Capture, *, status: int = 0) -> None:
        first = log.start()
        second = log.start(by=first)
        for operation, path in STEPS:
            second.main.do(operation, path)
        second.exit(status)
        first.exit()

    report = lab.compare(runs(app), play(app, 9, status=CRASH))
    assert report.other_ending == ""
    main = report.items[0]
    text = "app.exe > app.exe ends with exit code 0xC0000005 (access violation) instead of exit code 0."
    assert (main.kind, main.summary) == (Kind.DETAIL_CHANGED, text)


@pytest.mark.parametrize(
    ("status", "without", "expected"),
    [
        (CRASH, [], ""),
        (None, [], "no exit in the log instead of exit code 0"),
        (None, ["Detail"], "no exit in the log instead of an exit"),
    ],
)
def test_log_without_the_exit_code(lab: Lab, status: int | None, without: list[str], expected: str) -> None:
    """An export without details shows that the program ended, but not how."""
    good = lab.save(runs(script(*STEPS)), csv=True, without=without)
    bad = lab.save([play(script(*STEPS, status=status), 9)], csv=True, without=["Detail"])
    assert lab.compare(good, bad).other_ending == expected


def test_only_one_of_the_bad_runs_crashes(lab: Lab) -> None:
    report = lab.compare(runs(script(*STEPS)), [play(script(*STEPS, status=CRASH), 8), play(script(*STEPS), 9)])
    assert report.other_ending == ""
    assert report.is_significant
    assert report.headline.startswith("The bad runs share no significant difference.")
    text = render_terminal(report)
    assert "  run8.pml: no difference before the end, but exit code 0xC0000005 (access violation) instead of" in text
    assert "  run9.pml: no difference\n" in text


def test_bad_runs_that_crash_in_two_ways(lab: Lab) -> None:
    bad = [play(script(*STEPS, status=CRASH), 8), play(script(*STEPS, status=5), 9)]
    report = lab.compare(runs(script(*STEPS)), bad)
    assert report.other_ending == "exit code 0xC0000005 (access violation) or exit code 5 instead of exit code 0"


def test_every_start_has_its_own_ending_and_the_log_is_read_once() -> None:
    """A program can start thousands of times in a log with a million events."""

    class Events(list[Event]):
        readings = 0

        def __iter__(self) -> Iterator[Event]:
            self.readings += 1
            return super().__iter__()

    second = TICKS_PER_SECOND
    events = Events(
        [
            Event(1, 0, 1, "Process Exit", "", "SUCCESS", {"Exit Status": "0"}, time=1 * second),
            Event(2, 1, 1, "CreateFile", r"C:\Acme\a.txt", "SUCCESS", time=2 * second),
            Event(3, 2, 1, "CreateFile", r"C:\Acme\b.txt", "", time=99 * second),
        ]
    )
    processes = [Process(pid, "app.exe") for pid in (8, 12, 16)]
    run = Run("a", Path("a"), "PML", processes, events, targets=[0, 1, 2], end_time=100 * second)
    assert [(ending.text, ending.waiting) for ending in endings_of(run)] == [
        ("exit code 0", None),
        ("no exit in the log, silent for the last 98 s of the capture", None),
        ("no exit in the log, active until the capture ended", 2),
    ]
    assert events.readings == 1
