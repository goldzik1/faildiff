"""The method checked against its own good runs. All logs are SYNTHETIC."""

from __future__ import annotations

import random
from dataclasses import replace
from pathlib import Path

from conftest import Lab
from programs import acme
from rundiff.compare import compare
from rundiff.loading import load_run
from rundiff.ranking import HIGH
from rundiff.report.content import build_report
from rundiff.report.terminal import render_terminal
from rundiff.scope import Selection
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
    assert main.reasons[-1] == "-10  good runs differ from each other in the same way"
    assert not report.is_significant
    assert report.headline == (
        f"No significant difference found. The strongest candidate scores {strongest - 10}, "
        f"and good runs alone differ from each other with a score of {strongest}."
    )


def test_real_failure_stands_out_from_that_noise(lab: Lab) -> None:
    report = lab.compare(runs(moody), play(moody, 9, fails=True))
    assert report.items[0].path == r"C:\Acme\main.db"
    assert report.items[0].confidence == "high"
    usual = next(item for item in report.items if item.path == r"C:\Acme\9.db")
    assert (usual.points["unrest"], usual.confidence) == (-10, "medium")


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
    good = [load_run(log.save(tmp_path), selection) for log in runs(acme)]
    other = load_run(play(acme, 9).save(tmp_path), selection)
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
