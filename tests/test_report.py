"""What people and programs get to read. All logs are SYNTHETIC."""

from __future__ import annotations

import json

from conftest import Lab
from programs import acme
from rundiff.report.content import Report
from rundiff.report.jsonfile import render_json
from rundiff.report.terminal import render_terminal, safe
from synth import PC, VM, play, reads, runs, script

TARGET = r"C:\Acme\db.sqlite"
GOOD = script(*reads(8, "before"), ("CreateFile", TARGET, {"at": 0x1C40}), *reads(8, "after"))
BAD = script(*reads(8, "before"), ("CreateFile", TARGET, "ACCESS DENIED", {"at": 0x1C40}), status=5)


def test_terminal_report_from_top_to_bottom(lab: Lab) -> None:
    text = render_terminal(lab.compare(runs(GOOD), play(BAD, 9)))
    lines = text.splitlines()
    assert lines[0] == rf"First significant difference: CreateFile {TARGET} returns ACCESS DENIED instead of SUCCESS."
    order = [
        "All good runs: exit code 0",
        "Bad run run9.pml: exit code 5",
        "RESULT_CHANGED  score ",
        "  Operation    CreateFile",
        rf"  Path         {TARGET}",
        "  Good         SUCCESS  [3 of 3 runs; run1.pml row ",
        "  Bad          ACCESS DENIED  [1 of 1 runs; run9.pml row ",
        "  Called from  app.exe+0x1c40",
        "--- run1.pml  PID ",
        "+++ run9.pml  PID ",
        r"  ReadFile    C:\Acme\before7.bin  SUCCESS",
        rf"! CreateFile  {TARGET}  SUCCESS -> ACCESS DENIED   <<<",
        r"- ReadFile    C:\Acme\after0.bin  SUCCESS",
        "Why it ranks first",
        "Noise check",
        "Warnings",
    ]
    positions = [next(i for i, line in enumerate(lines) if line.startswith(start)) for start in order]
    assert positions == sorted(positions)


def test_context_shows_five_steps_on_each_side(lab: Lab) -> None:
    context = lab.compare(runs(GOOD), play(BAD, 9)).items[0].context
    main = next(i for i, line in enumerate(context) if line.is_main)
    assert (main, len(context) - main - 1) == (5, 5)
    assert [line.mark for line in context] == [" "] * 5 + ["!"] + ["-"] * 5


def test_points_add_up_and_are_explained(lab: Lab) -> None:
    for item in lab.compare(runs(acme), play(acme, 9, failure="dll")).items:
        assert item.score == sum(item.points.values())
        assert [int(reason.split()[0]) for reason in item.reasons] == list(item.points.values())


def test_control_characters_never_reach_the_terminal(lab: Lab) -> None:
    """A file name chosen by malware could clear the screen or fake a result."""
    evil = "C:\\Acme\\\x1b[2K\x1b]0;owned\x07\r\u202egnp.exe\n"
    good = script(*reads(5), ("CreateFile", evil))
    bad = script(*reads(5), ("CreateFile", evil, "ACCESS DENIED"), arguments="\x1b[31m")
    text = render_terminal(lab.compare(runs(good), play(bad, 9)))
    assert not any(ord(c) < 32 and c != "\n" for c in text)
    assert "\u202e" not in text
    assert r"\x1b[2K\x1b]0;owned\x07\r\u202egnp.exe\n" in text


def test_colour_is_only_added_around_the_text(lab: Lab) -> None:
    import re

    report = lab.compare(runs(acme), play(acme, 9, failure="config"))
    coloured = render_terminal(report, colour=True)
    assert "\x1b[1;31m" in coloured
    assert re.sub(r"\x1b\[[0-9;]*m", "", coloured) == render_terminal(report)


def test_long_paths_are_shortened_in_the_middle(lab: Lab) -> None:
    long = "C:\\" + "deep\\" * 40 + "end.txt"
    good = script(*reads(5), ("CreateFile", long), *reads(5, "after"))
    bad = script(*reads(5), ("CreateFile", long, "ACCESS DENIED"), *reads(5, "after"))
    report = lab.compare(runs(good), play(bad, 9))
    listing = next(line for line in render_terminal(report, width=100).splitlines() if line.startswith("! "))
    assert len(listing) <= 100
    assert "..." in listing
    assert "end.txt  SUCCESS -> ACCESS DENIED" in listing
    assert long in render_terminal(report)


def test_json_has_everything_and_survives_odd_names(lab: Lab) -> None:
    odd = "C:\\Acme\\zażółć \U0001f600 \x1b.txt"
    good, bad = script(*reads(5), ("CreateFile", odd)), script(*reads(5), ("CreateFile", odd, "ACCESS DENIED"))
    report = lab.compare(runs(good), play(bad, 9))
    text = render_json(report)
    assert text.isascii()
    data = json.loads(text)
    assert data["format"] == 1
    assert data["items"][0]["path"] == odd
    assert data["items"][0]["bad"]["result"] == "ACCESS DENIED"
    assert set(data) >= {
        "headline",
        "is_significant",
        "items",
        "calibration",
        "conditions",
        "noise",
        "split",
        "warnings",
    }


def test_top_limits_the_list_and_says_so(lab: Lab) -> None:
    keys = [("RegOpenKey", rf"HKLM\Software\{number}") for number in range(30)]
    denied = [(*key, "ACCESS DENIED") for key in keys]
    good, bad = runs(script(*reads(5), *keys)), play(script(*reads(5), *denied), 9)
    report = lab.compare(good, bad, top=4)
    assert (len(report.items), report.not_shown) == (4, 26)
    assert "Not listed: 26 weaker differences. Raise --top to see more." in render_terminal(report)


def test_weak_difference_is_not_announced_as_significant(lab: Lab) -> None:
    """One more file is read and everything goes on as before. That happens between good runs, too."""
    good, bad = runs(script(*reads(40))), play(script(*reads(20), ("ReadFile", r"C:\x"), *reads(40)), 9)
    report = lab.compare(good, bad)
    assert report.differences == 1
    assert report.items[0].confidence == "low"
    assert not report.is_significant
    assert report.headline == (
        "No significant difference found. Little else changes after the strongest candidate, so it may be harmless: "
        r"ReadFile C:\x happens only in the bad run."
    )


def test_other_conditions_are_listed(lab: Lab) -> None:
    text = render_terminal(lab.compare(runs(GOOD), play(BAD, 9, on=VM)))
    assert "The runs were not made under the same conditions" in text
    assert "  Computer: SYNTH-PC  ->  SYNTH-VM" in text


def test_word_cause_is_never_used(lab: Lab) -> None:
    """It is a correlation. The report must not sound like more."""
    cases = [("", PC), ("registry", PC), ("config", PC), ("dll", PC), ("dll", VM)]
    reports: list[Report] = [lab.compare(runs(acme), play(acme, 9, failure=f, on=place)) for f, place in cases]
    for report in reports:
        text = render_terminal(report).lower()
        assert "cause" not in text.replace("because", "")


def test_printable_text_is_left_alone() -> None:
    assert safe("C:\\Zażółć gęślą jaźń\\日本語 😀.txt") == "C:\\Zażółć gęślą jaźń\\日本語 😀.txt"
    assert safe("a\tb\ud800") == "a\\tb\\ud800"
