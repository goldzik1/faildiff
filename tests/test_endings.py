"""How the runs end, and when that is a difference of its own. All logs are SYNTHETIC."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from conftest import Lab
from faildiff.differences import Kind
from faildiff.endings import endings_of
from faildiff.model import TICKS_PER_SECOND, Event, InputError, Process, Run
from faildiff.report.terminal import render_terminal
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


@pytest.mark.parametrize("csv", [False, True], ids=["PML", "CSV"])
@pytest.mark.parametrize("is_busy", [False, True], ids=["idle", "busy"])
@pytest.mark.parametrize("where", ["run9", "run2", "run1 run2 run3", "run1 run2 run3 run8 run9"])
def test_copy_of_the_program_in_the_background(lab: Lab, where: str, is_busy: bool, csv: bool) -> None:
    """It was already running when the log began and goes on afterwards. That is not how the program ends."""

    def app(log: Capture, *, status: int = 0) -> None:
        if log.label[:4] in where:
            copy = log.running(arguments="--tray")
            log.running(r"C:\Acme\helper.exe", by=copy)
            for number in range(5 if is_busy else 0):
                copy.main.do("RegOpenKey", rf"HKCU\Software\Acme\Tray{number}")
        script(*STEPS, status=status)(log)

    logs = lab.save([*runs(app), play(app, 8), play(app, 9), play(app, 7, label="run9 crash.pml", status=3)], csv=csv)
    calm = lab.compare(logs[:3], logs[4 if "run9" in where else 3])
    assert (calm.other_ending, calm.is_significant) == ("", False)
    assert calm.differences == (is_busy and where in ("run9", "run1 run2 run3")), "what the copy does"
    crash = lab.compare(logs[:3], logs[5])
    assert crash.other_ending == "exit code 3 instead of exit code 0"
    notes = [warning for warning in crash.warnings if "already running" in warning or "no events of" in warning]
    assert len(notes) == is_busy, "nothing is said about a process that does nothing in the background"
    is_told = is_busy or not csv  # an export has only what does something
    changed = {"run9": ("0", "1"), "run1 run2 run3": ("1", "0")}.get(where) if is_told else None
    copies = [(c.good[0], c.bad[0]) for c in crash.conditions if c.name == "Copies already running"]
    assert copies == ([changed] if changed else [])


def test_copy_in_the_background_whose_child_does_the_work(lab: Lab) -> None:
    """A browser that is already open: its first process has nothing to do, but the others have."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        child = log.running(r"C:\Acme\tab.exe", by=log.running())
        script(*STEPS)(log)
        child.main.do("CreateFile", r"C:\Acme\page.db", result)
        for operation, path in reads(30, "page") if result == "SUCCESS" else ():
            child.main.do(operation, path)

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    assert (report.items[0].path, report.items[0].confidence) == (r"C:\Acme\page.db", "high")


def without_process_events(log: Capture) -> Capture:
    """Recorded with the button for process events switched off."""
    hidden = ("Process ", "Thread ", "Load Image")
    log.writer.events = [event for event in log.writer.events if not event.op.startswith(hidden)]
    return log


@pytest.mark.parametrize("csv", [False, True], ids=["PML", "CSV"])
def test_one_good_log_without_process_events(lab: Lab, csv: bool) -> None:
    """All the others still tell how the program ends, and nobody blames the one that cannot."""
    first, second, third = runs(script(*STEPS))
    logs = lab.save([first, without_process_events(second), third, play(script(*STEPS, status=3), 9)], csv=csv)
    report = lab.compare(logs[:3], logs[3])
    assert (report.differences, report.other_ending) == (0, "exit code 3 instead of exit code 0")
    assert report.is_significant
    assert not any("ends differently" in warning for warning in report.warnings)
    assert [end.text for end in report.endings] == [
        "exit code 0", "unknown, the log has no process events", "exit code 0", "exit code 3",
    ]  # fmt: skip


def test_bad_log_without_process_events(lab: Lab) -> None:
    """It cannot tell how the program ended, which is something else than a program that did not end."""
    good, bad = runs(script(*STEPS)), without_process_events(play(script(*STEPS, status=3), 9))
    report = lab.compare(good, bad)
    assert (report.other_ending, report.is_significant) == ("", False)
    assert [end.text for end in report.endings][-2:] == ["exit code 0", "unknown, the log has no process events"]
    assert not any("does not end in" in warning for warning in report.warnings)
    with pytest.raises(InputError, match=r"no kind of event in common with run1\.pml"):
        lab.compare([play(script(), 1)], without_process_events(play(script(*STEPS), 9)))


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


def test_start_that_lacks_its_usual_exit_code(lab: Lab) -> None:
    """The second start finds the first one running and gives up with code 5. In the bad run it does not notice it."""

    def app(log: Capture, *, second: int = 5) -> None:
        for status in (0, second):
            script(*STEPS, status=status)(log)

    report = lab.compare(runs(app), play(app, 9, second=0))
    assert report.other_ending == "exit code 0 instead of exit code 5"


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
    kinds = frozenset({"file", "process"})
    run = Run("a", Path("a"), "PML", processes, events, [0, 1, 2], end_time=100 * second, event_classes=kinds)
    assert [(ending.text, ending.waiting) for ending in endings_of(run)] == [
        ("exit code 0", None),
        ("no exit in the log, silent for the last 98 s of the capture", None),
        ("no exit in the log, active until the capture ended", 2),
    ]
    assert events.readings == 1
