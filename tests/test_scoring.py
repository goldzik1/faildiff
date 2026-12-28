"""The rules of docs/scoring.md about what follows, who asked and what belongs together. All logs are SYNTHETIC."""

from __future__ import annotations

from typing import Any

import pytest

from conftest import Lab
from faildiff.report.content import Report
from synth import Capture, play, reads, runs, script

FILE = r"C:\Acme\file.dat"
OTHER = r"C:\Acme\other.dat"
BEFORE, AFTER = reads(10, "before"), reads(10, "after")
REPAIR = [("RegOpenKey", rf"HKLM\Software\Repair\{number}") for number in range(15)]


def points(report: Report, path: str, name: str) -> int:
    """Points of one kind for the difference at this path."""
    return next(item.points.get(name, 0) for item in report.items if item.path == path)


@pytest.mark.parametrize(("lost", "expected"), [(15, 15), (40, 20)])
def test_points_for_what_gets_lost(lab: Lab, lost: int, expected: int) -> None:
    """25 * n / (n + 10) for n operations that are lost in one go."""
    good = script(*BEFORE, ("CreateFile", FILE), *reads(lost))
    report = lab.compare(runs(good), play(script(*BEFORE, ("CreateFile", FILE, "ACCESS DENIED")), 9))
    assert points(report, FILE, "divergence") == expected


def test_common_steps_between_lost_ones_count_against_them(lab: Lab) -> None:
    """10 - 5 + 10 = 15, and 25 * 15 / (15 + 10) = 15."""
    between = reads(5, "between")
    good = script(*BEFORE, ("CreateFile", FILE), *reads(10, "first"), *between, *reads(10, "second"))
    report = lab.compare(runs(good), play(script(*BEFORE, ("CreateFile", FILE, "ACCESS DENIED"), *between), 9))
    assert points(report, FILE, "divergence") == 15


def test_early_points_follow_the_time_and_not_the_threads(lab: Lab) -> None:
    """The worker meets its error between those of the main thread."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        process = log.start()
        for number, thread in enumerate((process.main, process.thread(), process.main)):
            for operation, path in reads(10, f"before{number}-"):
                thread.do(operation, path)
            thread.do("CreateFile", rf"C:\Acme\{number}.db", result)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    assert [points(report, rf"C:\Acme\{number}.db", "early") for number in range(3)] == [5, 3, 2]


def test_new_work_counts_like_lost_work(lab: Lab) -> None:
    """Nothing is lost here. The program tries to repair something and goes on."""
    good = script(*BEFORE, ("CreateFile", FILE), *AFTER)
    bad = script(*BEFORE, ("CreateFile", FILE, "ACCESS DENIED"), *REPAIR, *AFTER)
    report = lab.compare(runs(good), play(bad, 9))
    assert points(report, FILE, "divergence") == 15


@pytest.mark.parametrize(
    ("lost", "new", "text"),
    [
        (0, 2, "2 new operations happen"),
        (1, 0, "1 of 11 operations of the good runs never happens"),
        (3, 1, "3 of 13 operations of the good runs never happen and 1 new one happens"),
    ],
)
def test_reason_says_what_follows(lab: Lab, lost: int, new: int, text: str) -> None:
    good = script(*BEFORE, ("CreateFile", FILE), *reads(lost), *AFTER)
    bad = script(*BEFORE, ("CreateFile", FILE, "ACCESS DENIED"), *REPAIR[:new], *AFTER)
    reasons = lab.compare(runs(good), play(bad, 9)).items[0].reasons
    assert reasons["divergence"] == f"from here on, {text}"


def test_missing_step_counts_among_what_never_happens(lab: Lab) -> None:
    """A step that got another answer did happen. One that is missing is the first of those that never do."""
    report = lab.compare(runs(script(*BEFORE, *AFTER)), play(script(*BEFORE), 9))
    assert report.items[0].reasons["divergence"] == "from here on, 10 of 10 operations of the good runs never happen"


def test_new_steps_before_a_missing_one_do_not_follow_from_it(lab: Lab) -> None:
    good = script(*BEFORE, ("CreateFile", FILE), *AFTER)
    report = lab.compare(runs(good), play(script(*BEFORE[:5], *REPAIR[:2], *BEFORE[5:], *AFTER), 9))
    reason = next(item.reasons["divergence"] for item in report.items if item.path == FILE)
    assert "never happens" in reason and "new" not in reason


def test_one_thread_that_stops_is_enough(lab: Lab) -> None:
    """In the whole process every lost step stands next to a common one. Only the thread shows that its work ended."""

    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        worker = process.thread()
        for operation, path in BEFORE:
            worker.do(operation, path)
        worker.do("CreateFile", FILE, "ACCESS DENIED" if fails else "SUCCESS")
        for (operation, path), (_, other) in zip(reads(15, "worker"), reads(15, "main")):
            if not fails:
                worker.do(operation, path)
            process.main.do(operation, other)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, fails=True))
    assert points(report, FILE, "divergence") == 15
    assert report.split and report.split.only_in_good.path == r"C:\Acme\worker0.bin"


def test_small_loss_of_one_thread_is_not_where_the_runs_part(lab: Lab) -> None:
    """The worker leaves out three steps long before the main thread stops for good."""

    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        worker = process.thread()
        for operation, path in [*BEFORE, *(() if fails else reads(3, "worker")), *AFTER]:
            worker.do(operation, path)
        for operation, path in [*reads(20, "main"), *(() if fails else reads(40, "last"))]:
            process.main.do(operation, path)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, fails=True))
    assert report.split and report.split.only_in_good.path == r"C:\Acme\last0.bin"


def test_change_behind_the_lost_part_gets_nothing_for_it(lab: Lab) -> None:
    """The runs part and meet again. What changes after that cannot have led to it."""
    good = script(*BEFORE, ("CreateFile", FILE), *reads(15), *AFTER, ("CreateFile", OTHER), *reads(10, "end"))
    denied = [("CreateFile", path, "ACCESS DENIED") for path in (FILE, OTHER)]
    report = lab.compare(runs(good), play(script(*BEFORE, denied[0], *AFTER, denied[1], *reads(10, "end")), 9))
    assert points(report, FILE, "divergence") > 0
    assert points(report, OTHER, "divergence") == 0


@pytest.mark.parametrize("change", ["result", "data"])
@pytest.mark.parametrize(("skipped", "expected"), [(0, 10), (1, 10), (15, 0)])
def test_agreement_needs_the_same_steps_before(lab: Lab, change: str, skipped: int, expected: int) -> None:
    """One missing step in front of the changed answer is no reason to doubt the place. Fifteen of them are."""
    mode, on = r"HKCU\Acme\Mode", {"Type": "REG_SZ", "Data": "on"}
    other: Any = "ACCESS DENIED" if change == "result" else {"Type": "REG_SZ", "Data": "off"}
    good = script(*BEFORE, *REPAIR[:skipped], ("RegQueryValue", mode, on), *AFTER)
    report = lab.compare(runs(good), play(script(*BEFORE, ("RegQueryValue", mode, other), *AFTER), 9))
    assert points(report, mode, "agreement") == expected


@pytest.mark.parametrize(
    ("caller", "expected", "reason"),
    [
        ({"at": 0x1100}, 15, "code outside Windows asked for it directly"),
        ({"at": 0x1100, "via": ["advapi32.dll"]}, 15, "code outside Windows asked for it directly"),
        ({"at": 0x1100, "via": ["shell32.dll"]}, 5, "reached from code outside Windows"),
        ({"at": None}, 0, None),
    ],
    ids=["program", "thin wrapper", "component of Windows", "Windows alone"],
)
def test_points_for_who_asked(lab: Lab, caller: dict[str, Any], expected: int, reason: str | None) -> None:
    good = script(*BEFORE, ("CreateFile", FILE, caller), *AFTER)
    bad = script(*BEFORE, ("CreateFile", FILE, "ACCESS DENIED", caller), *AFTER)
    report = lab.compare(runs(good), play(bad, 9))
    assert points(report, FILE, "origin") == expected
    assert report.items[0].reasons.get("origin") == reason


@pytest.mark.parametrize("kind", ["MISSING", "NEW"])
def test_step_that_only_one_side_makes_is_always_the_work_of_the_program(lab: Lab, kind: str) -> None:
    """So a direct call says less than it does for a changed answer. Both comparisons see the step."""
    longer, shorter = script(*BEFORE, ("CreateFile", FILE, {"at": 0x1100}), *AFTER), script(*BEFORE, *AFTER)
    good, bad = (longer, shorter) if kind == "MISSING" else (shorter, longer)
    report = lab.compare(runs(good), play(bad, 9))
    assert [item.kind for item in report.items] == [kind]
    assert (points(report, FILE, "origin"), points(report, FILE, "agreement")) == (5, 10)


def test_new_file_among_names_that_come_and_go_loses_points(lab: Lab) -> None:
    """Every good run reads other files of the cache. In the folder next to it all names stay the same."""
    fruit = {"run1.pml": ("fig", "kiwi"), "run2.pml": ("plum", "pear"), "run3.pml": ("date", "lime")}

    def app(log: Capture, *, writes: str = "") -> None:
        steady = [rf"{folder}\index{number}" for folder in ("cache", "data") for number in range(4)]
        names = [*steady, *(rf"cache\{name}" for name in fruit.get(log.label, ()))]
        new = [("WriteFile", writes)] if writes else []
        script(*BEFORE, *(("ReadFile", rf"C:\Acme\{name}") for name in names), *new, *AFTER)(log)

    cache, data = (rf"C:\Acme\{folder}\melon" for folder in ("cache", "data"))
    report = lab.compare(runs(app), play(app, 9, writes=cache))
    assert -10 < points(report, cache, "unrest") < 0
    assert report.items[0].reasons["unrest"] == "names here vary between good runs"
    assert points(lab.compare(runs(app), play(app, 9, writes=data)), data, "unrest") == 0


@pytest.mark.parametrize(("between", "groups"), [(3, 1), (4, 2)])
def test_missing_steps_are_one_group_up_to_three_common_ones(lab: Lab, between: int, groups: int) -> None:
    """Like the hunks of a unified diff."""
    good = script(*BEFORE, ("CreateFile", FILE), *reads(between), ("CreateFile", OTHER), *AFTER)
    report = lab.compare(runs(good), play(script(*BEFORE, *reads(between), *AFTER), 9))
    assert (report.differences, len(report.items)) == (2, groups)


@pytest.mark.parametrize("repeats", [1, 20])
@pytest.mark.parametrize("between", [0, 1, 2, 3])
def test_new_step_joins_the_change_before_it_without_thread_ids(lab: Lab, between: int, repeats: int) -> None:
    """Its place among the steps of the good runs is only an estimate there, also when the program reads in a loop."""
    before, after = ([step for step in steps for _ in range(repeats)] for steps in (BEFORE, AFTER))
    here = between * repeats
    good = script(*before, ("CreateFile", FILE), *after)
    bad = script(*before, ("CreateFile", FILE, "ACCESS DENIED"), *after[:here], ("WriteFile", OTHER), *after[here:])
    *logs, last = lab.save([*runs(good), play(bad, 9)], csv=True, without=["TID"])
    assert [(item.path, item.nearby) for item in lab.compare(logs, last).items] == [(FILE, 1)]


@pytest.mark.parametrize("skipping", [0, 1])
def test_work_of_other_threads_does_not_separate_a_group(lab: Lab, skipping: int) -> None:
    """Between the two missing steps of one thread the other thread does ten other things."""

    def app(log: Capture, *, skips: bool = False) -> None:
        process = log.start()
        threads = [process.main, process.thread()]
        thread, other = threads[skipping], threads[1 - skipping]
        for operation, path in BEFORE:
            thread.do(operation, path)
        for number in range(2):
            if not skips:
                thread.do("CreateFile", rf"C:\Acme\{number}.db")
            thread.do("ReadFile", rf"C:\Acme\{number}.txt")
            for operation, path in reads(10, f"other{number}-"):
                other.do(operation, path)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, skips=True))
    assert (report.differences, len(report.items)) == (2, 1)


def test_steps_of_an_additional_thread_are_a_group_of_their_own(lab: Lab) -> None:
    """Only the bad run has a third thread. Its first step after a missing one is not the work of the main thread."""

    def app(log: Capture, *, watched: bool = False) -> None:
        process = log.start()
        worker = process.thread()
        for thread, name in ((worker, "worker"), (process.main, "main")):
            for operation, path in reads(10, name):
                thread.do(operation, path)
        if not watched:
            process.main.do("CreateFile", FILE)
        else:
            process.thread().do("CreateFile", OTHER)
        for operation, path in AFTER:
            process.main.do(operation, path)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, watched=True))
    assert {item.path: item.nearby for item in report.items if item.path in (FILE, OTHER)} == {FILE: 0, OTHER: 0}
