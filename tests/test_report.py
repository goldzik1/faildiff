"""What people and programs get to read. All logs are SYNTHETIC."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from conftest import Lab
from faildiff.report.content import Report
from faildiff.report.jsonfile import render_json
from faildiff.report.terminal import render_terminal, safe
from programs import acme
from synth import PC, VM, Capture, Script, play, reads, runs, script

TARGET = r"C:\Acme\db.sqlite"
GOOD = script(*reads(8, "before"), ("CreateFile", TARGET, {"at": 0x1C40}), *reads(8, "after"))
BAD = script(*reads(8, "before"), ("CreateFile", TARGET, "ACCESS DENIED", {"at": 0x1C40}), status=5)


def section(report: Report, title: str) -> list[str]:
    """The printed lines below a title."""
    lines = render_terminal(report).splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(title))
    return lines[start + 1 : lines.index("", start)]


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
        "  Each good run compared with the other good runs, as if it were bad. What this finds is false:",
        "  For comparison, the bad run: ",
        "Warnings",
    ]
    positions = [next(i for i, line in enumerate(lines) if line.startswith(start)) for start in order]
    assert positions == sorted(positions)


def test_listing_names_the_run_that_its_lines_come_from(lab: Lab) -> None:
    """The first good run did more than the others, so the lines come from another one, also for a new step."""

    def app(log: Capture, *, extra: int = 0, crashes: bool = False) -> None:
        own = ("CreateFile", rf"C:\Acme\{log.random.getrandbits(16):04X}.tmp")
        end = [("CreateFile", r"C:\Acme\crash.dmp", "ACCESS DENIED")] if crashes else reads(3, "after")
        script(*reads(extra, "first"), *reads(20), own, *end)(log)

    good = [play(app, 1, extra=6), play(app, 2), play(app, 3)]
    report = lab.compare(good, play(app, 9, crashes=True))
    assert report.items[0].good is None
    header = next(line for line in render_terminal(report).splitlines() if line.startswith("--- "))
    assert header == f"--- {report.reference}" != "--- run1.pml"


def test_every_section_is_printed_once_and_none_is_empty(lab: Lab) -> None:
    """One difference has eight followers, one comes later and one earlier. There is nothing to warn of."""
    late = ("CreateFile", r"C:\Acme\late.db")
    good = script(*reads(10), ("CreateFile", TARGET), *reads(8, "next"), *reads(20, "after"), late, *reads(5, "end"))
    new = ("RegOpenKey", r"HKCU\Software\Acme\Trace")
    denied = [("CreateFile", path, "ACCESS DENIED") for path in (TARGET, late[1])]
    bad = script(*reads(5), new, *reads(10)[5:], denied[0], *reads(20, "after"), denied[1], *reads(5, "end"))
    report = lab.compare([play(good, 1), play(good, 2), play(good, 12)], play(bad, 9))
    lines = render_terminal(report).splitlines()
    start, (main, later, other) = lines.index("Why it ranks first"), report.items
    assert [item.path for item in report.items] == [TARGET, late[1], new[1]]
    assert lines[start : lines.index("Noise check")] == [
        "Why it ranks first",
        *(f"  {main.points[key]:+}  {reason}" for key, reason in main.reasons.items()),
        "",
        "Next to it (8 more differences)",
        *(rf"  ReadFile C:\Acme\next{number}.bin never happens in the bad run." for number in range(5)),
        "  ... and 3 more",
        "",
        "Later differences, possibly consequences",
        f"  #2   {later.score}  medium   RESULT_CHANGED  {later.summary}",
        "",
        "Other differences; some may come earlier",
        f"  #3   {other.score}  medium   NEW             {other.summary}",
        "",
    ]
    assert [line for line in lines[start:] if line.startswith(("Warnings", "The runs were", "Each bad"))] == []
    assert not re.search("^(Later|Other) differences", render_terminal(lab.compare(runs(GOOD), play(BAD, 9))), re.M)


def test_both_sides_are_printed_when_they_differ(lab: Lab) -> None:
    """The file has another name in every run, and another place in the code asks for it."""

    def app(log: Capture, *, result: str = "SUCCESS", at: int = 0x1100) -> None:
        path = rf"{log.machine.temp}\acm{log.random.getrandbits(16):04X}.tmp"
        script(*reads(8), ("CreateFile", path, result, {"at": at}), *reads(8, "after"))(log)

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED", at=0x1200))
    main, text = report.items[0], render_terminal(report)
    assert main.good and main.bad
    assert re.search(rf"Path, good +{re.escape(main.good.path)}\n +Path, bad +{re.escape(main.bad.path)}\n", text)
    assert re.search(r"Called, good +app\.exe\+0x1100.*\n +Called, bad +app\.exe\+0x1200", text)


def test_side_without_the_operation_is_printed_as_such(lab: Lab) -> None:
    without = script(*reads(8, "before"), *reads(8, "after"))
    missing = render_terminal(lab.compare(runs(GOOD), play(without, 9)))
    assert re.search(r"  Good +SUCCESS .*\n  Bad +does not happen\n", missing)
    new = render_terminal(lab.compare(runs(without), play(GOOD, 9)))
    assert re.search(r"  Good +does not happen\n  Bad +SUCCESS ", new)


def test_all_results_are_printed_for_both_sides(lab: Lab) -> None:
    """The program asks twice. Only the second answer is another one."""
    asks = [[("CreateFile", TARGET), ("CreateFile", TARGET, result)] for result in ("SUCCESS", "ACCESS DENIED")]
    good, bad = (script(*reads(8), *both, *reads(8, "after")) for both in asks)
    text = render_terminal(lab.compare(runs(good), play(bad, 9)))
    assert re.search(r"  Good +SUCCESS  \[.*\n  Bad +ACCESS DENIED or SUCCESS  \[", text)


def test_number_of_good_runs_that_do_the_same(lab: Lab) -> None:
    """The first one did other things, so it says nothing about the file."""
    other = script(*reads(8, "before"), *reads(8, "other"))
    report = lab.compare([play(other, 1), play(GOOD, 2), play(GOOD, 3)], play(BAD, 9))
    assert "SUCCESS  [2 of 3 runs; run2.pml row " in render_terminal(report)


def test_context_shows_five_steps_on_each_side(lab: Lab) -> None:
    context = lab.compare(runs(GOOD), play(BAD, 9)).items[0].context
    main = next(i for i, line in enumerate(context) if line.is_main)
    assert (main, len(context) - main - 1) == (5, 5)
    assert [line.mark for line in context] == [" "] * 5 + ["!"] + ["-"] * 5


@pytest.mark.parametrize("mark", ["-", "+"])
def test_context_of_an_operation_that_one_side_lacks(lab: Lab, mark: str) -> None:
    """Everything around it is the same, so nothing else gets a mark."""
    without = script(*reads(8, "before"), *reads(8, "after"))
    good, bad = (GOOD, without) if mark == "-" else (without, GOOD)
    context = lab.compare(runs(good), play(bad, 9)).items[0].context
    assert [line.mark for line in context] == [" "] * 5 + [mark] + [" "] * 5


def test_context_is_that_of_the_thread(lab: Lab) -> None:
    """Between its steps the main thread does other things, and they say nothing about the worker."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        process = log.start()
        worker = process.thread()
        for number, (operation, path) in enumerate(reads(20, "worker")):
            worker.do(operation, path)
            process.main.do(operation, rf"C:\Acme\main{number}.bin")
            if number == 10:
                worker.do("CreateFile", TARGET, result)
        process.exit()

    context = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED")).items[0].context
    names = [line.path.rpartition("\\")[2] for line in context]
    assert names == [*(f"worker{n}.bin" for n in range(6, 11)), "db.sqlite", *(f"worker{n}.bin" for n in range(11, 16))]


def test_context_shows_what_each_side_does_before_and_after(lab: Lab) -> None:
    """As in a diff, the steps of the good run do not push out those of the bad run."""
    good = script(*reads(8), *reads(7, "old"), ("CreateFile", TARGET), *reads(7, "lost"), *reads(9, "end"))
    bad = script(*reads(8), *reads(2, "new"), ("CreateFile", TARGET, "ACCESS DENIED"), *reads(3, "log"))
    context = lab.compare(runs(good), play(bad, 9)).items[0].context
    names = [f"{line.mark}{line.path.rpartition(chr(92))[2]}" for line in context]
    before = [*(f"-old{number}.bin" for number in range(2, 7)), "+new0.bin", "+new1.bin"]
    after = [*(f"-lost{number}.bin" for number in range(5)), *(f"+log{number}.bin" for number in range(3))]
    assert names == [*before, "!db.sqlite", *after]


def test_two_steps_in_another_order_are_common_steps(lab: Lab) -> None:
    first, second = ("ReadFile", r"C:\Acme\first.txt"), ("ReadFile", r"C:\Acme\second.txt")
    good = script(*reads(8), ("CreateFile", TARGET), first, second, *reads(8, "after"))
    bad = script(*reads(8), ("CreateFile", TARGET, "ACCESS DENIED"), second, first, *reads(8, "after"))
    report = lab.compare(runs(good), play(bad, 9))
    below = report.items[0].context[6:]
    assert sorted(line.path for line in below[:2]) == [first[1], second[1]]
    assert [(line.mark, line.good_result, line.bad_result) for line in below] == [(" ", "SUCCESS", "SUCCESS")] * 5
    assert "(here only in" not in render_terminal(report)


def test_step_that_the_other_run_makes_at_another_moment(lab: Lab) -> None:
    """The good run reads the list twice, the bad one only at the start. Without a mark it would look common here."""
    reading = ("ReadFile", r"C:\Acme\list.txt")
    good = script(reading, *reads(8), ("CreateFile", TARGET), reading, *reads(8, "after"))
    bad = script(reading, *reads(8), ("CreateFile", TARGET, "ACCESS DENIED"), *reads(8, "after"))
    text = render_terminal(lab.compare(runs(good), play(bad, 9)))
    assert "\n  ReadFile    C:\\Acme\\list.txt  SUCCESS  (here only in the good run)\n" in text
    assert text.count("(here only in") == 1


def test_step_that_only_the_bad_run_makes_at_this_moment(lab: Lab) -> None:
    reading = ("ReadFile", r"C:\Acme\list.txt")
    good = script(reading, *reads(8), ("CreateFile", TARGET), *reads(8, "after"))
    bad = script(reading, *reads(8), ("CreateFile", TARGET, "ACCESS DENIED"), reading, *reads(8, "after"))
    text = render_terminal(lab.compare(runs(good), play(bad, 9)))
    assert "\n  ReadFile    C:\\Acme\\list.txt  SUCCESS  (here only in the bad run)\n" in text


def test_context_tells_that_a_step_got_other_data(lab: Lab) -> None:
    """The result is the same, so the line has to say why it is marked."""
    size = "QueryStandardInformationFile"
    good = script(*reads(5), (size, TARGET, {"EndOfFile": 812}), ("ReadFile", TARGET), *reads(15, "after"))
    bad = script(*reads(5), (size, TARGET, {"EndOfFile": 0}), ("ReadFile", TARGET, "END OF FILE"))
    lines = render_terminal(lab.compare(runs(good), play(bad, 9))).splitlines()
    place = lines.index(f"! {size}  {TARGET}  SUCCESS  (other data)")
    assert lines[place + 1] == f"! {'ReadFile':<{len(size)}}  {TARGET}  SUCCESS -> END OF FILE   <<<"


@pytest.mark.parametrize("steps", [2, 6, 30])
@pytest.mark.parametrize("mark", ["-", "+"])
def test_context_marks_no_step_that_both_sides_make(lab: Lab, mark: str, steps: int) -> None:
    """One side does more after the error, then both go on alike. That does not depend on how much more it is."""
    more, less = (
        [*reads(8, "before"), ("CreateFile", TARGET, result), *extra, *reads(8, "after")]
        for result, extra in (("ACCESS DENIED", reads(steps, "extra")), ("SUCCESS", []))
    )
    good, bad = (more, less) if mark == "-" else (less, more)
    context = lab.compare(runs(script(*good)), play(script(*bad), 9)).items[0].context
    changed = min(steps, 5)
    assert [line.mark for line in context] == [" "] * 5 + ["!"] + [mark] * changed + [" "] * (5 - changed)


def test_context_leaves_out_what_says_nothing(lab: Lab) -> None:
    """The end of an earlier request, a record of Windows and a file that not every good run reads."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        closing = ("CloseFile", r"C:\Acme\before7.bin")
        prefetch = ("CreateFile", r"C:\Windows\Prefetch\APP.EXE-1A2B3C4D.pf", {"at": None})
        chance = reads(1, "chance") if log.label in ("run2.pml", "run9.pml") else []
        script(*reads(8), ("CreateFile", TARGET, result), closing, prefetch, *chance, *reads(8, "after"))(log)

    context = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED")).items[0].context
    assert [(line.operation, line.path) for line in context[6:]] == reads(5, "after")


@pytest.mark.parametrize(
    ("status", "shown"), [("SUCCESS", "SUCCESS"), ("BUFFER OVERFLOW", "SUCCESS -> BUFFER OVERFLOW")]
)
def test_where_the_runs_part_when_the_context_does_not_show_it(lab: Lab, status: str, shown: str) -> None:
    """The error comes early and the end late. What ran last is where to look in the code."""
    last = "RegOpenKey", r"HKCU\Software\Acme\Mode"
    good = script(("CreateFile", TARGET), *reads(30), (*last, {"at": 0x1A2B}), *reads(15, "after"))
    end = (*last, status, {"at": 0x1A2B}), ("CreateFile", r"C:\Acme\error.log")
    report = lab.compare(runs(good), play(script(("CreateFile", TARGET, "ACCESS DENIED"), *reads(30), *end), 9))
    assert report.items[0].path == TARGET
    lines = section(report, "Where the runs diverge")
    assert lines[0] == rf"  Last in common  RegOpenKey HKCU\Software\Acme\Mode  {shown}"
    assert re.match(r" +called from app\.exe\+0x1a2b", lines[1])
    text = "\n".join(lines)
    assert re.search(r"Good runs do +ReadFile C:\\Acme\\after0\.bin ", text)
    assert re.search(r"Bad run does +CreateFile C:\\Acme\\error\.log ", text)
    assert "15 of 15 operations of the good runs never happen" in text
    assert "No changed answer" not in text
    assert "Where the runs diverge" not in render_terminal(lab.compare(runs(GOOD), play(BAD, 9)))


def test_bad_run_that_does_nothing_more(lab: Lab) -> None:
    """The log ends without an exit, so there is nothing that it does instead."""
    report = lab.compare(runs(script(*reads(40))), play(script(*reads(10), status=None), 9))
    assert "  Bad run does    (nothing)" in section(report, "Where the runs diverge")


def test_report_without_thread_ids_and_without_calibration(lab: Lab) -> None:
    good, bad = lab.save([play(GOOD, 1), play(BAD, 9)], csv=True, without=["TID"])
    report = lab.compare([good], bad)
    text = render_terminal(report)
    assert re.search(r"^--- run1\.csv  PID \d+\n\+\+\+ run9\.csv  PID \d+$", text, re.MULTILINE)
    assert section(report, "Noise check") == ["  Not possible with one good run."]


def test_long_lists_are_cut(lab: Lab) -> None:
    """Thirteen variables differ, and six files are gone."""

    def app(count: int, value: str) -> Script:
        names = [f"{letter}.txt" for letter in "abcdefgh"[:count]]
        variables = {f"ACME_{letter}": value for letter in "ABCDEFGHIJKLM"}
        listing = ("QueryDirectory", r"C:\Acme\*", {"names": names})
        return script(*reads(8), listing, *reads(8, "after"), environment=variables)

    report = lab.compare(runs(app(8, "on")), play(app(2, "off"), 9))
    assert re.search(r"  Entries +c\.txt, d\.txt, e\.txt, f\.txt and 2 more  ->  \(none\)\n", render_terminal(report))
    assert section(report, "The runs were not made")[-2:] == [
        "  Environment variable ACME_L: on  ->  off",
        "  ... and 1 more",
    ]


def test_parting_in_a_thread_that_never_starts(lab: Lab) -> None:
    """What the bad run has in common with the good ones lies in the thread that would have started it."""

    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        for operation, path in reads(8):
            process.main.do(operation, path)
        if fails:
            process.main.do("CreateFile", r"C:\Acme\error.log")
        else:
            worker = process.thread()
            for operation, path in reads(15, "worker"):
                worker.do(operation, path)
        process.exit()

    split = lab.compare(runs(app), play(app, 9, fails=True)).split
    assert split and split.last_common and split.instead
    paths = [side.path for side in (split.last_common, split.only_in_good, split.instead)]
    assert paths == [r"C:\Acme\part7.bin", r"C:\Acme\worker0.bin", r"C:\Acme\error.log"]


@pytest.mark.parametrize("late", [0, 3, 12])
@pytest.mark.parametrize("csv", [False, True])
def test_what_the_bad_run_does_instead_while_another_thread_is_late(lab: Lab, csv: bool, late: int) -> None:
    """The loader finishes only after the program has given up. That it goes on is no reaction to anything."""

    def app(log: Capture, *, late: int = 0, fails: bool = False) -> None:
        process = log.start()
        loader, steps = process.thread(), reads(12, "loader")
        for operation, path in reads(30):
            process.main.do(operation, path)
        for operation, path in steps[: 12 - late]:
            loader.do(operation, path)
        if fails:
            process.main.do("CreateFile", r"C:\Acme\error.log")
        else:
            process.main.do("TCP Connect", "192.0.2.10:50123 -> 203.0.113.7:443")
        for operation, path in steps[12 - late :]:
            loader.do(operation, path)
        for operation, path in reads(15, "page") if not fails else ():
            process.main.do(operation, path)
        process.exit()

    logs = lab.save([*runs(app), play(app, 9, late=late, fails=True)], csv=csv, without=["TID"])
    split = lab.compare(logs[:3], logs[3]).split
    assert split and split.instead
    assert (split.only_in_good.operation, split.instead.path) == ("TCP Connect", r"C:\Acme\error.log")


@pytest.mark.parametrize("csv", [False, True])
def test_parting_in_a_child_that_windows_does_not_start(lab: Lab, csv: bool) -> None:
    """The child has nothing in common with the bad run. Its parent has: the request to start it."""
    helper = r"C:\Acme\helper.exe"

    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        for operation, path in reads(8):
            process.main.do(operation, path)
        if fails:
            process.main.do("Process Create", helper, "ACCESS DENIED", at=0x1900, PID=0, Command_line=f'"{helper}"')
            process.main.do("CreateFile", r"C:\Acme\error.log")
        else:
            child = log.start(helper, by=process)
            for operation, path in reads(15, "child"):
                child.main.do(operation, path)
            child.exit()
        process.exit()

    logs = lab.save([*runs(app), play(app, 9, fails=True)], csv=csv, without=["TID"])
    text = "\n".join(section(lab.compare(logs[:3], logs[3]), "Where the runs diverge (in app.exe > helper.exe)"))
    assert rf"Last in common  Process Create {helper}  SUCCESS -> ACCESS DENIED" in text
    assert rf"Good runs do    Load Image {helper}  SUCCESS" in text
    assert r"Bad run does    CreateFile C:\Acme\error.log  SUCCESS" in text


def test_parting_in_a_grandchild_that_never_starts(lab: Lab) -> None:
    """The bad run does not even start the script that starts the tool. The program goes on in the meantime."""

    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        for operation, path in reads(8):
            process.main.do(operation, path)
        tool = None if fails else log.start(r"C:\Acme\tool.exe", by=log.start(r"C:\Acme\script.exe", by=process))
        for operation, path in reads(20, "more"):
            process.main.do(operation, path)
        if tool:
            for operation, path in reads(15, "tool"):
                tool.main.do(operation, path)
        process.exit()

    split = lab.compare(runs(app), play(app, 9, fails=True)).split
    assert split and split.process == "app.exe > script.exe > tool.exe"
    assert split.last_common and split.last_common.path == r"C:\Acme\part7.bin"
    assert split.instead and split.instead.path == r"C:\Acme\more0.bin"


def test_parting_in_a_process_that_never_starts(lab: Lab) -> None:
    """No process of the bad run has anything to do with it. That it is missing says all there is to say."""

    def app(log: Capture, *, is_there: bool = True) -> None:
        helper = log.start(r"C:\Acme\helper.exe") if is_there else None
        process = log.start()
        if helper:
            for operation, path in reads(15):
                helper.main.do(operation, path)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, is_there=False), include=["helper.exe"])
    assert report.items[0].summary.startswith("Process Start of helper.exe never happens in the bad run.")
    assert report.split and report.split.last_common is None and report.split.instead is None
    assert "Where the runs diverge" not in render_terminal(report)


def test_last_common_step_of_a_loop_that_ends_early(lab: Lab) -> None:
    """The bad run makes two of five rounds. What the good runs do in the others is not common."""
    loop = [("ReadFile", r"C:\Acme\in.dat"), ("WriteFile", r"C:\Acme\out.dat")]
    good = script(*reads(5), *loop * 4, ("RegOpenKey", r"HKCU\Software\Acme"), loop[0], *reads(15, "after"))
    bad = script(*reads(5), *loop * 2, ("CreateFile", r"C:\Acme\error.log"))
    for csv in (False, True):
        logs = lab.save([*runs(good), play(bad, 9)], csv=csv, without=["TID"])
        split = lab.compare(logs[:3], logs[3]).split
        assert split and split.last_common and split.instead
        assert (split.last_common.path, split.instead.path) == (r"C:\Acme\out.dat", r"C:\Acme\error.log")


def test_parting_that_no_changed_answer_explains(lab: Lab) -> None:
    """One more request fails, but that was the choice of the program. Windows answers all others as before."""
    good = script(*reads(8), *reads(30, "between"), *reads(15, "after"))
    bad = script(*reads(8), ("CreateFile", r"C:\Acme\debug.flag", "ACCESS DENIED"), *reads(30, "between"))
    report = lab.compare(runs(good), play(bad, 9))
    assert "No changed answer from Windows explains this" in "\n".join(section(report, "Where the runs diverge"))


@pytest.mark.parametrize(
    "behind",
    [
        [],
        [("RegOpenKey", r"HKCU\Software\Acme\Crash", "NAME NOT FOUND")],
        [("CreateFile", r"C:\Acme\app.exe.local", "NAME NOT FOUND")],
        [*reads(5, "x"), ("CreateFile", TARGET, "ACCESS DENIED"), *reads(15, "y")],
    ],
    ids=["the log ends", "a key that is not there", "an optional file", "another answer after the runs have met again"],
)
def test_what_does_not_explain_why_the_runs_part(lab: Lab, behind: list[tuple[str, ...]]) -> None:
    update = ("RegOpenKey", r"HKCU\Software\Acme\Update", "NAME NOT FOUND")
    good = script(*reads(8), update, *reads(15, "after"), *reads(5, "x"), ("CreateFile", TARGET), *reads(15, "y"))
    bad = script(("ReadFile", r"C:\Acme\tip.txt"), *reads(8), *behind, status=None)
    split = lab.compare(runs(good), play(bad, 9)).split
    assert split and split.last_common and split.last_common.path == r"C:\Acme\part7.bin"
    assert (split.instead is None, split.is_explained) == (not behind, False)


def test_answer_that_good_runs_get_too_still_explains_the_parting(lab: Lab) -> None:
    """The error counts little, because a good run went on after the same one. The bad run stops a few steps later."""

    def app(log: Capture) -> None:
        locked = {"run2.pml": "a.db", "run9.pml": "b.db"}.get(log.label)
        files = [
            ("CreateFile", rf"C:\Acme\{name}", "SHARING VIOLATION" if name == locked else "SUCCESS")
            for name in ("a.db", "b.db")
        ]
        script(*reads(10), *files, *reads(4, "next"), *(reads(35, "after") if locked != "b.db" else []))(log)

    report = lab.compare(runs(app), play(app, 9))
    assert next(item for item in report.items if item.path == r"C:\Acme\b.db").shown_by == 1
    assert report.split and report.split.last_common and report.split.last_common.path == r"C:\Acme\next3.bin"
    assert report.split.is_explained


@pytest.mark.parametrize("case", ["another file is locked", "locked in a good run too", "a request of its own"])
def test_answer_that_the_section_shows_is_not_denied(lab: Lab, case: str) -> None:
    """The program gives up right after it. Whatever good runs make of such an error, the log does show one."""
    first, second = r"C:\Acme\a.db", r"C:\Acme\b.db"

    def app(log: Capture) -> None:
        is_bad = log.label == "run9.pml"
        locked = {"run2.pml": first if case == "another file is locked" else second, "run9.pml": second}
        if case == "a request of its own":
            locked = {}
        files = [
            ("CreateFile", path, "SHARING VIOLATION" if locked.get(log.label) == path else "SUCCESS")
            for path in (first, second)
        ]
        end = [("CreateFile", r"C:\Acme\machine.key", "ACCESS DENIED")] if is_bad and not locked else []
        script(*reads(10), *files, *end, *([] if is_bad else reads(35, "after")))(log)

    report = lab.compare(runs(app), play(app, 9))
    assert report.split and report.split.never_happen == 35
    assert "No changed answer" not in render_terminal(report)


def test_points_add_up_and_are_explained(lab: Lab) -> None:
    for item in lab.compare(runs(acme), play(acme, 9, failure="dll")).items:
        assert item.score == sum(item.points.values())
        assert item.reasons.keys() == item.points.keys()


def test_control_characters_never_reach_the_terminal(lab: Lab) -> None:
    """A file name chosen by malware could clear the screen or fake a result."""
    evil = "C:\\Acme\\\x1b[2K\x1b]0;owned\x07\r\u202egnp.exe\n"
    good = script(*reads(5), ("CreateFile", evil))
    bad = script(*reads(5), ("CreateFile", evil, "ACCESS DENIED"), arguments="\x1b[31m")
    text = render_terminal(lab.compare(runs(good), play(bad, 9)))
    assert not any(ord(c) < 32 and c != "\n" for c in text)
    assert "\u202e" not in text
    assert r"\x1b[2K\x1b]0;owned\x07\r\u202egnp.exe\n" in text


def test_name_of_a_network_field_is_escaped_too(lab: Lab) -> None:
    """Procmon writes these names into the log, so whoever made the file can put anything there."""
    evil = "\x1b[2J\r\nNo difference found.\n"

    def client(value: str) -> Script:
        connect = ("TCP Connect", "192.0.2.10:50001 -> 198.51.100.1:443", {evil: value})
        return script(*reads(8), connect, *reads(8, "after"))

    text = render_terminal(lab.compare(runs(client("1")), play(client("2"), 9)))
    assert r"\x1b[2J\r\nNo difference found.\n" in text
    assert "\x1b" not in text
    assert "No difference found." not in text.splitlines()


def test_what_cannot_be_seen_is_made_visible() -> None:
    """Otherwise two different paths look the same, or the end of a path stands in a line of its own."""
    assert safe("a\u3164\ufe0f\u2800\U000e0100.dll") == r"a\u3164\ufe0f\u2800\U000e0100.dll"
    assert safe(f"a{' ' * 200}No difference found.") == "a<200 blanks>No difference found."
    assert safe("two  blanks") == "two  blanks"


def test_colour_is_only_added_around_the_text(lab: Lab) -> None:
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


def test_command_line_tells_which_helper_it_is(lab: Lab) -> None:
    """Several processes can have one name. On a terminal a long command line loses its end, in a file nothing."""
    helper, more = r"C:\Acme\helper.exe", " ".join(f"--flag{number}" for number in range(40))

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        process = log.start()
        for kind in ("gpu", "storage"):
            child = log.start(helper, f"--type={kind} {more}", by=process)
            child.main.do("CreateFile", rf"C:\Acme\{kind}.db", result if kind == "storage" else "SUCCESS")
            child.exit()
        process.exit()

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    start = f'  Started as   "{helper}" --type=storage --flag0 '
    whole, short = (
        next(line for line in render_terminal(report, width=width).splitlines() if "Started as" in line)
        for width in (None, 100)
    )
    assert report.items[0].process == "app.exe > helper.exe #2"
    assert whole.startswith(start) and whole.endswith("--flag39")
    assert short.startswith(start) and short.endswith("...") and len(short) < 100
    assert "Started as" not in render_terminal(lab.compare(runs(GOOD), play(BAD, 9)))  # it has no arguments


@pytest.mark.parametrize(
    ("mode", "result", "kind", "shown"),
    [
        ("safe", "ACCESS DENIED", "RESULT_CHANGED", ["Start, good fast", "Start, bad safe"]),
        ("safe", "", "MISSING", ["Start, good fast", "Start, bad safe"]),
        ("fast", "ACCESS DENIED", "RESULT_CHANGED", ["Started as fast"]),
    ],
)
def test_process_that_is_started_in_another_way(lab: Lab, mode: str, result: str, kind: str, shown: list[str]) -> None:
    """The main difference lies in a helper that got other arguments. Its ID is another one in every run."""

    def app(log: Capture, *, mode: str = "fast", result: str = "SUCCESS") -> None:
        process = log.start()
        child = log.start(r"C:\Acme\helper.exe", f"--id {log.new_id()} --mode {mode}", by=process)
        for operation, path in reads(5):
            child.main.do(operation, path)
        if result:
            child.main.do("CreateFile", TARGET, result)
        for operation, path in reads(15, "after") if result == "SUCCESS" else ():
            child.main.do(operation, path)
        child.exit()
        process.exit()

    report = lab.compare(runs(app), play(app, 9, mode=mode, result=result))
    assert (report.items[0].path, report.items[0].kind) == (TARGET, kind)
    starts = [line for line in render_terminal(report).splitlines() if line.startswith("  Start")]
    assert [re.sub(r' *".*--mode', "", line).strip() for line in starts] == shown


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


def test_changed_answer_behind_the_missing_part_does_not_explain_it(lab: Lab) -> None:
    path = r"C:\Acme\late.db"
    good = script(*reads(10), *reads(30, "skipped"), *reads(40, "between"), ("CreateFile", path), *reads(10, "after"))
    bad = script(*reads(10), *reads(40, "between"), ("CreateFile", path, "ACCESS DENIED"), *reads(10, "after"))
    report = lab.compare(runs(good), play(bad, 9))
    assert next(item.confidence for item in report.items if item.path == path) == "medium"
    assert report.split and report.split.only_in_good.path == r"C:\Acme\skipped0.bin"
    assert not report.split.is_explained


def test_time_of_an_event_is_the_time_of_the_day(lab: Lab) -> None:
    good, bad = script(*reads(3), ("CreateFile", r"C:\a")), script(*reads(3), ("CreateFile", r"C:\a", "ACCESS DENIED"))
    main = lab.compare(runs(good), play(bad, 9)).items[0]
    assert main.bad and re.fullmatch(r"14:22:20\.\d{7}", main.bad.time)  # nine minutes after MORNING


def test_good_side_comes_from_the_most_typical_run(lab: Lab) -> None:
    """The first good run does a lot that the others do not."""
    path = r"C:\Acme\main.db"
    usual, unusual = (script(*reads(10), *extra, ("CreateFile", path)) for extra in ([], reads(40, "extra")))
    bad = script(*reads(10), ("CreateFile", path, "ACCESS DENIED"))
    main = lab.compare([play(unusual, 1), play(usual, 2), play(usual, 3)], play(bad, 9)).items[0]
    assert main.good and main.good.run == "run2.pml"


def test_only_later_differences_are_called_possible_consequences(lab: Lab) -> None:
    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        early, late = (("RegQueryValue", rf"HKCU\Acme\{name}", result, {"at": None}) for name in ("early", "late"))
        end = reads(15, "after") if result == "SUCCESS" else []
        script(*reads(8), early, *reads(5, "x"), ("CreateFile", TARGET, result), *reads(5, "y"), late, *end)(log)

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    assert report.items[0].path == TARGET
    assert r"HKCU\Acme\late" in "".join(section(report, "Later differences, possibly consequences"))
    assert r"HKCU\Acme\early" in "".join(section(report, "Other differences;"))
    assert r"HKCU\Acme\late" not in "".join(section(report, "Other differences;"))


def test_nothing_is_a_consequence_when_the_program_goes_on_as_before(lab: Lab) -> None:
    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        second = ("CreateFile", r"C:\Acme\late.db", result)
        script(*reads(8), ("CreateFile", TARGET, result), *reads(15, "between"), second, *reads(15, "after"))(log)

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    assert [item.is_later for item in report.items] == [False, False]


def test_other_process_of_a_listed_difference_is_named(lab: Lab) -> None:
    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        child = log.start(r"C:\Acme\helper.exe", by=process)
        child.main.do("CreateFile", TARGET, "ACCESS DENIED" if fails else "SUCCESS")
        if not fails:
            for operation, path in reads(8, "child"):
                child.main.do(operation, path)
        child.exit(5 if fails else 0)
        if not fails:
            for operation, path in reads(8, "parent"):
                process.main.do(operation, path)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, fails=True))
    assert report.items[0].process == "app.exe > helper.exe"
    others = section(report, "Next to it (8 more differences)")
    assert (len(others), others[-1]) == (6, "  ... and 3 more")
    lines = section(report, "Later differences")
    assert lines[0].endswith(r"parent0.bin never happens in the bad run.  (in app.exe, +7 next to it)")
    assert lines[1].endswith("app.exe > helper.exe ends with exit code 5 instead of exit code 0.")


def test_neighbours_before_and_after_a_difference(lab: Lab) -> None:
    """The first lost step says less than the ones after it, because only Windows itself asked for it."""

    def app(log: Capture, *, stops: bool = False) -> None:
        first = [("RegOpenKey", r"HKLM\System\CurrentControlSet\Control\Nls\Sorting", {"at": None})]
        script(*reads(10), *([] if stops else [*first, *reads(30, "item")]))(log)

    report = lab.compare(runs(app), play(app, 9, stops=True))
    assert report.items[0].path == r"C:\Acme\item0.bin"
    before, after, *_ = section(report, "Next to it (30 more differences)")
    assert before.endswith(r"Nls\Sorting never happens in the bad run.")
    assert after.endswith(r"item1.bin never happens in the bad run.")


def test_name_of_a_process_in_a_path_is_not_taken_for_it(lab: Lab) -> None:
    def app(log: Capture, *, works: bool = True) -> None:
        process = log.start()
        child = log.start(r"C:\Acme\helper.exe", by=process)
        result = "SUCCESS" if works else "NAME NOT FOUND"
        child.main.do("CreateFile", TARGET, result)
        for operation, path in reads(20) if works else ():
            child.main.do(operation, path)
        child.exit()
        process.main.do("CreateFile", r"C:\Acme\Copy of app.exe", result)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, works=False))
    line = next(line for line in render_terminal(report).splitlines() if line.startswith("  #2 "))
    assert line.endswith(r"C:\Acme\Copy of app.exe returns NAME NOT FOUND instead of SUCCESS.  (in app.exe)")


def test_what_was_left_out_is_counted(lab: Lab) -> None:
    def app(log: Capture, *, name: str = "melon.x9", extra: tuple[Any, ...] = ()) -> None:
        temporary = rf"C:\Acme\is-{''.join(log.random.choices('BCDFG', k=5))}.tmp"
        cached = rf"C:\Acme\cache\{name}.tmp"
        script(*reads(8), ("CreateFile", temporary), ("CreateFile", cached, {"at": 0x5000}), *extra)(log)

    prefetch = ("CreateFile", r"C:\Windows\Prefetch\APP.EXE-1A2B3C4D.pf", {"at": None})
    names = ("fig", "banana-split", "pea_7")
    good = [play(app, seed, name=name, extra=(prefetch,)) for seed, name in enumerate(names, 1)]
    bad = [play(app, 8), play(app, 9, extra=(("RegOpenKey", r"HKCU\Chance"),))]
    report = lab.compare(good, bad)
    assert report.differences == 0
    lines = section(report, "Left out")
    for what, value in {
        "vary between good runs": "3",
        "code that invents another one in every good run": r"C:\Acme\cache\melon.x9.tmp",
        "only some bad runs show": "1",
        "Prefetch": "1",
        "learned as patterns": r"c:\acme\is-*.tmp",
    }.items():
        assert any(what in line and line.endswith(f": {value}") for line in lines), what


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
