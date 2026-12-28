"""The method checked against its own good runs. All logs are SYNTHETIC."""

from __future__ import annotations

import random
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from conftest import Lab
from faildiff.compare import compare
from faildiff.loading import load_runs
from faildiff.ranking import HIGH
from faildiff.report.content import build_report
from faildiff.report.terminal import render_terminal
from faildiff.scope import Selection
from programs import acme
from synth import Capture, play, reads, runs, script


def moody(log: Capture, *, fails: bool = False) -> None:
    """In every run another one of its files happens to be locked. It copes with that."""
    number = int(log.label[3])
    files = [("CreateFile", rf"C:\Acme\{n}.db", "SHARING VIOLATION" if n == number else "SUCCESS") for n in range(12)]
    end = (
        [("CreateFile", r"C:\Acme\main.db", "ACCESS DENIED")]
        if fails
        else [("CreateFile", r"C:\Acme\main.db"), *reads(40)]
    )
    script(*reads(10, "before"), *files, *end)(log)


def test_good_runs_that_differ_raise_the_bar(lab: Lab) -> None:
    """The bad run differs in the same way as the good runs differ from each other, so that is no news."""
    report = lab.compare(runs(moody), play(moody, 9))
    assert [fold.kinds for fold in report.calibration] == [{"RESULT_CHANGED": 1}] * 3
    strongest = max(fold.strongest for fold in report.calibration)
    main = report.items[0]
    assert (main.score, main.points["unrest"], main.confidence) == (strongest - 10, -10, "low")
    assert main.reasons["unrest"] == "3 of 3 good runs differ from the others in the same way"
    assert not report.is_significant
    assert report.headline == (
        "No significant difference found. Good runs differ from each other in the same way as in the strongest "
        r"candidate: CreateFile C:\Acme\9.db returns SHARING VIOLATION instead of SUCCESS."
    )


def test_smaller_change_than_between_good_runs(lab: Lab) -> None:
    """The last twelve steps are missing. That is news, but it weighs less than what good runs do to each other."""

    def app(log: Capture, *, last: int = 40) -> None:
        number = int(log.label[3])
        files = [
            ("CreateFile", rf"C:\Acme\{n}.db", "SHARING VIOLATION" if n == number else "SUCCESS") for n in range(4)
        ]
        script(*files, *reads(last))(log)

    report = lab.compare(runs(app), play(app, 9, last=28))
    strongest = max(fold.strongest for fold in report.calibration)
    main = report.items[0]
    assert (main.kind, main.confidence) == ("MISSING", "low")
    assert report.headline == (
        f"No significant difference found. The strongest candidate scores {main.score}, "
        f"and good runs alone differ from each other with a score of {strongest}."
    )


@pytest.mark.parametrize(("missing", "confidence"), [(26, "low"), (27, "medium")])
def test_much_more_is_missing_than_good_runs_ever_leave_out(lab: Lab, missing: int, confidence: str) -> None:
    """Every good run leaves out another three files. Losing more than 2 * (3 + 10) in one go is not that habit."""

    def app(log: Capture, *, skipped: range = range(0)) -> None:
        first = 3 * int(log.label[3])
        skipped = skipped or range(first, first + 3)
        files = [step for number, step in enumerate(reads(60)) if number not in skipped]
        script(*reads(10, "before"), *files, *reads(10, "after"))(log)

    main = lab.compare(runs(app), play(app, 9, skipped=range(20, 20 + missing))).items[0]
    assert (main.kind, main.points["unrest"], main.confidence) == ("MISSING", -10, confidence)


@pytest.mark.parametrize(("missing", "confidence"), [(6, "low"), (7, "medium")])
def test_few_missing_steps_are_harmless_variation(lab: Lab, missing: int, confidence: str) -> None:
    """Also when they are the last ones and good runs do not differ at all."""
    report = lab.compare(runs(script(*reads(30))), play(script(*reads(30 - missing)), 9))
    assert [(item.kind, item.confidence) for item in report.items] == [("MISSING", confidence)]


def test_high_needs_more_points_than_every_false_difference(lab: Lab) -> None:
    """One good run fails early and leaves out eight steps, which gives 86 points. The bad run stands apart with 85."""

    def app(log: Capture, *, fails: bool = False, vendor: str = "ALASKA") -> None:
        cache = ("CreateFile", r"C:\Acme\cache.db", "SHARING VIOLATION" if fails else "SUCCESS")
        bios = ("RegQueryValue", r"HKLM\HARDWARE\BIOS", "SUCCESS", {"Data": vendor})
        rest = reads(40) if vendor == "ALASKA" else []
        script(cache, *([] if fails else reads(8, "cached")), *reads(20, "before"), bios, *rest)(log)

    report = lab.compare([play(app, 1), play(app, 2), play(app, 3, fails=True)], play(app, 9, vendor="VBOX"))
    main, strongest = report.items[0], max(fold.strongest for fold in report.calibration)
    assert HIGH <= main.score < strongest
    assert (main.path, main.confidence) == (r"HKLM\HARDWARE\BIOS", "medium")


def test_first_significant_difference_comes_first(lab: Lab) -> None:
    """Five reads less at the start have more points, but that little happens between good runs as well."""
    setting = ("RegQueryValue", r"HKLM\Software\Acme\Mode")
    good = script(*reads(5, "splash"), *reads(20), (*setting, {"Data": "on"}), *reads(20, "after"))
    bad = script(*reads(20), (*setting, {"Data": "off"}), *reads(20, "after"))
    *logs, last = lab.save([*runs(good), play(bad, 9)], csv=True, without=["TID"])
    report = lab.compare(logs, last)
    assert [(item.kind, item.confidence) for item in report.items] == [("DETAIL_CHANGED", "medium"), ("MISSING", "low")]
    assert report.items[0].score < report.items[1].score
    assert report.is_significant and "Data is off instead of on" in report.headline


def test_known_noise_never_comes_first(lab: Lab) -> None:
    """In every run another file is locked. In the bad run the program stops soon after that, for another reason."""

    def app(log: Capture, *, vendor: str = "ALASKA") -> None:
        number = int(log.label[3])
        files = [
            ("CreateFile", rf"C:\Acme\{n}.db", "SHARING VIOLATION" if n == number else "SUCCESS") for n in range(12)
        ]
        bios = ("RegQueryValue", r"HKLM\HARDWARE\BIOS", "SUCCESS", {"Data": vendor})
        script(*files, *reads(5), bios, *(reads(40) if vendor == "ALASKA" else ()))(log)

    report = lab.compare(runs(app), play(app, 9, vendor="VBOX"))
    first, second = report.items[:2]
    assert (first.path, first.confidence) == (r"HKLM\HARDWARE\BIOS", "high")
    assert (second.path, second.confidence, second.shown_by) == (r"C:\Acme\9.db", "low", 3)
    line = next(line for line in render_terminal(report).splitlines() if line.startswith("  #2 "))
    assert line.endswith("(3 good runs differ in the same way)")


def test_known_kind_of_change_can_be_the_one_that_matters(lab: Lab) -> None:
    """A good run has another window position. The wrong mode is a value of the same key, and it stops the program."""

    def app(log: Capture, *, mode: str = "full") -> None:
        position = "640" if log.label == "run2.pml" else "100"
        values = {"Left": position, "Theme": "dark", "Mode": mode}
        settings = [("RegQueryValue", rf"HKCU\Software\Acme\{name}", {"Data": data}) for name, data in values.items()]
        script(*reads(20), *settings, *(reads(40, "after") if mode == "full" else ()))(log)

    main = lab.compare(runs(app), play(app, 9, mode="demo")).items[0]
    assert (main.path, main.confidence) == (r"HKCU\Software\Acme\Mode", "medium")
    assert main.reasons["unrest"] == "1 of 3 good runs differs from the others in the same way"


@pytest.mark.parametrize(("good", "confidence"), [(4, "medium"), (3, "low")])
def test_change_that_half_of_the_good_runs_show(lab: Lab, good: int, confidence: str) -> None:
    """Two good runs meet a locked file. The bad run meets another one and stops. Two of four are no majority."""

    def app(log: Capture, *, locked: int = -1, last: int = 40) -> None:
        files = [("CreateFile", rf"C:\{n}.db", "SHARING VIOLATION" if n == locked else "SUCCESS") for n in range(8)]
        script(*files, *reads(last))(log)

    logs = [play(app, number, locked=number if number < 3 else -1) for number in range(1, good + 1)]
    item = next(item for item in lab.compare(logs, play(app, 9, locked=7, last=0)).items if item.path == r"C:\7.db")
    assert (item.shown_by, item.confidence) == (2, confidence)


def test_what_does_not_stand_out_comes_last(lab: Lab) -> None:
    """Another locked file has more points than the early end of the work, but good runs have such files as well."""

    def app(log: Capture, *, locked: int, last: int = 60) -> None:
        files = [("CreateFile", rf"C:\{n}.db", "SHARING VIOLATION" if n == locked else "SUCCESS") for n in range(8)]
        script(*files, *reads(last))(log)

    good = [play(app, number, locked=number) for number in (1, 2, 3)]
    first, second = lab.compare(good, play(app, 9, locked=5, last=20)).items[:2]
    assert (first.path, first.confidence) == (r"C:\Acme\part20.bin", "medium")
    assert (second.path, second.confidence) == (r"C:\5.db", "low")
    assert second.score > first.score


@pytest.mark.parametrize("steps", [[], [("CreateFile", r"C:\Acme\x.dll", "NAME NOT FOUND")]], ids=["silent", "failed"])
def test_known_noise_right_before_the_end_does_not_hide_it(lab: Lab, steps: list[tuple[str, ...]]) -> None:
    """Good runs meet a locked file, too, and go on. So it is no reason for the end of the bad run."""

    def app(log: Capture, *, locked: int = 7, end: Sequence[tuple[str, ...]] = reads(40)) -> None:
        files = [("CreateFile", rf"C:\{n}.db", "SHARING VIOLATION" if n == locked else "SUCCESS") for n in range(8)]
        script(*reads(20, "before"), *files, *end)(log)

    good = [play(app, number, locked=number) for number in (1, 2, 3)]
    first, second = lab.compare(good, play(app, 9, end=steps)).items
    assert (first.path, first.confidence) == (steps[0][1] if steps else r"C:\Acme\part0.bin", "medium")
    assert (second.path, second.confidence, second.nearby) == (r"C:\7.db", "low", 0)


def test_early_end_is_significant_next_to_that_noise(lab: Lab) -> None:
    """What is missing can never score as much as a changed result, however much it is."""

    def app(log: Capture, *, last: int = 60) -> None:
        number = int(log.label[3])
        files = [
            ("CreateFile", rf"C:\Acme\{n}.db", "SHARING VIOLATION" if n == number else "SUCCESS") for n in range(4)
        ]
        script(*files, *reads(last))(log)

    report = lab.compare(runs(app), play(app, 9, last=20))
    main = report.items[0]
    assert (main.kind, main.path, main.confidence) == ("MISSING", r"C:\Acme\part20.bin", "medium")
    assert main.score < max(fold.strongest for fold in report.calibration)
    assert report.is_significant


@pytest.mark.parametrize("same", ["folder", "code"])
def test_habit_is_known_by_its_folder_or_by_its_code(lab: Lab, same: str) -> None:
    """As above, but either every file has its own place in the code, or every file has its own folder."""

    def app(log: Capture) -> None:
        files = []
        for number in range(12):
            path = rf"C:\Acme\{number}.db" if same == "folder" else rf"C:\Acme\{number}\data.db"
            result = "SHARING VIOLATION" if number == int(log.label[3]) else "SUCCESS"
            files.append(("CreateFile", path, result, {"at": 0x2000 if same == "code" else 0x2000 + number}))
        script(*reads(10), *files, *reads(10, "after"))(log)

    assert lab.compare(runs(app), play(app, 9)).items[0].points["unrest"] == -10


@pytest.mark.parametrize(
    ("usual", "unrest"),
    [(("one", "two", "more"), 0), (("one", "one"), 0), (("one", "more"), -10)],
    ids=["one value more", "one value less", "another value"],
)
def test_only_the_same_kind_of_change_is_a_habit(lab: Lab, usual: tuple[str, ...], unrest: int) -> None:
    """One good run gets other data for the value A. The bad run gets another second answer for the value B."""

    def app(log: Capture, *, a: tuple[str, ...] = ("one", "two"), b: tuple[str, ...] = ("one", "two")) -> None:
        queries = [
            ("RegQueryValue", rf"HKCU\Software\Acme\{name}", {"Type": "REG_SZ", "Data": data})
            for name, answers in (("A", a), ("B", b))
            for data in answers
        ]
        script(*reads(10), *queries, *reads(10, "after"))(log)

    report = lab.compare([play(app, 1), play(app, 2, a=usual), play(app, 3)], play(app, 9, b=("one", "other")))
    assert [(item.path[-1], item.points.get("unrest", 0)) for item in report.items] == [("B", unrest)]


def test_score_that_noise_reaches_as_well_is_low(lab: Lab) -> None:
    """A good run could not open one file, the bad run could not open another one. Nothing says that this is more."""

    def app(log: Capture, *, locked: str = "") -> None:
        steps = []
        for name, at in (("one", 0x1100), ("two", 0x1200)):
            result = "SHARING VIOLATION" if name == locked else "SUCCESS"
            steps += [*reads(10, f"before {name}"), ("CreateFile", rf"C:\{name}\data.db", result, {"at": at})]
        script(*steps, *reads(10, "after"))(log)

    report = lab.compare([play(app, 1), play(app, 2), play(app, 3, locked="one")], play(app, 9, locked="two"))
    assert report.items[0].score == max(fold.strongest for fold in report.calibration)
    assert report.items[0].confidence == "low"
    assert "good runs alone differ from each other" in report.headline


def test_change_behind_a_large_loss_does_not_profit_from_it(lab: Lab) -> None:
    """The bad run leaves out so much that it stands out. The locked file after that is still no more than noise."""

    def app(log: Capture, *, locked: str = "", skips: bool = False) -> None:
        steps: list[tuple[Any, ...]] = [*reads(10, "before"), *([] if skips else reads(30)), *reads(50, "between")]
        for name, at in (("one", 0x1100), ("two", 0x1200)):
            result = "SHARING VIOLATION" if name == locked else "SUCCESS"
            steps += [("CreateFile", rf"C:\{name}\data.db", result, {"at": at}), *reads(10, f"after {name}")]
        script(*steps)(log)

    good = [play(app, 1), play(app, 2), play(app, 3, locked="one")]
    report = lab.compare(good, play(app, 9, locked="two", skips=True))
    assert {item.path: item.confidence for item in report.items} == {
        r"C:\Acme\part0.bin": "medium",
        r"C:\two\data.db": "low",
    }


def test_real_failure_stands_out_from_that_noise(lab: Lab) -> None:
    report = lab.compare(runs(moody), play(moody, 9, fails=True))
    assert report.items[0].path == r"C:\Acme\main.db"
    assert report.items[0].confidence == "high"
    usual = next(item for item in report.items if item.path == r"C:\Acme\9.db")
    assert (usual.points["unrest"], usual.confidence) == (-10, "low")


def test_false_differences_are_counted_not_turned_into_percent(lab: Lab) -> None:
    text = render_terminal(lab.compare(runs(moody), play(moody, 9)))
    assert "run2.pml: 1 difference (1 RESULT_CHANGED), strongest score" in text
    assert "%" not in text


def test_high_needs_more_than_a_changed_result() -> None:
    """45 for the outcome, 10 for agreement, 15 for a direct request and 5 for being early are not enough."""
    assert HIGH > 45 + 10 + 15 + 5


def test_one_changed_result_is_found_wherever_it_is(tmp_path: Path) -> None:
    """Take a good run, change the result of one random operation, and compare it with three others."""
    selection = Selection(("app.exe",))
    *good, other = load_runs([log.save(tmp_path) for log in (*runs(acme), play(acme, 9))], selection)
    common = {(event.operation, event.path) for event in good[0].events}
    candidates = [
        position
        for position, event in enumerate(other.events)
        if (event.operation, event.path) in common and event.operation in ("CreateFile", "RegQueryValue", "ReadFile")
    ]
    source = random.Random(1)
    for position in source.sample(candidates, 40):
        events = list(other.events)
        events[position] = replace(events[position], result="ACCESS DENIED")
        report = build_report(compare(good, [replace(other, events=events)]), top=5)
        assert report.differences == 1
        assert (report.items[0].path, report.items[0].confidence) == (events[position].path, "medium")
