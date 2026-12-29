"""--find: what became of a path, also if the report does not show it. All logs are SYNTHETIC."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from conftest import Lab, quickly
from faildiff.cli import main
from faildiff.report.content import Report
from faildiff.report.find import Finder, as_recorded
from faildiff.report.html import render_html
from faildiff.report.jsonfile import render_json
from faildiff.report.markdown import render_markdown
from faildiff.report.terminal import render_terminal, safe
from programs import SEARCH_ORDER, acme
from synth import PC, Capture, Machine, play, reads, runs, script

FILE = r"C:\Acme\cfg.ini"
KEY = r"HKCU\Software\Acme\Mode"
HELPER = r"C:\Acme\helper.exe"
WORK = reads(25, "work")
MONDAY, FRIDAY = 133_965_440_000_000_000, 133_999_136_000_000_000
OWNER = Machine("ANNAS-LAPTOP", "Anna Kowalska", "S-1-5-21-1111-2222-3333-1001")

PARTIAL = "Not all bad runs differ here in the same way{}, so it is not ranked."
CONDITION = "That is a condition of the runs, so it is not ranked."

Step = tuple[Any, ...]


def denied(path: str) -> Step:
    return ("CreateFile", path, "ACCESS DENIED")


def mode(data: str) -> Step:
    return ("RegQueryValue", KEY, {"Type": "REG_SZ", "Data": data})


def steps(number: int, script_of: Sequence[Step]) -> Capture:
    """One run that does this between ordinary work."""
    return play(script(*reads(10), *script_of, *WORK), number)


def became(report: Report, number: int = 0) -> list[tuple[str, str, str]]:
    """What the answer says about each operation."""
    return [(found.operation, found.verdict, found.summary) for found in report.find[number].operations]


def test_answer_in_the_terminal(lab: Lab) -> None:
    asks = [(operation, FILE) for operation in ("QueryOpen", "CreateFile", "ReadFile", "CloseFile")]
    bad = script(*reads(10), asks[0], denied(FILE), status=5)
    report = lab.compare([steps(number, asks) for number in (1, 2, 3)], play(bad, 9), find=["CFG"])
    assert rf"""
What became of "CFG"
  CreateFile  {FILE}
    good: SUCCESS (3 of 3 runs), bad: ACCESS DENIED (1 of 1 runs)
    Place 1 of the differences.
  ReadFile  {FILE}
    good: SUCCESS (3 of 3 runs), bad: not at all
    Next to place 1 of the differences, so it is counted there.
  QueryOpen  {FILE}
    good: SUCCESS (3 of 3 runs), bad: SUCCESS (1 of 1 runs)
    No difference found between the runs.
  CloseFile  {FILE}
    good: SUCCESS (3 of 3 runs), bad: not at all
    Not compared, because it says nothing by itself.

""" in render_terminal(report)


@pytest.mark.parametrize("failure", ["registry", "config", "dll"])
def test_answer_agrees_with_the_ranking(lab: Lab, failure: str) -> None:
    """Somebody copies the paths from the report. Each of them has the place that it has there."""
    good, bad = lab.save(runs(acme)), lab.save([play(acme, 9, failure=failure)])
    plain = lab.compare(good, bad)
    items = [item for item in plain.items if item.path]
    report = lab.compare(good, bad, find=[item.path for item in items])
    found = [found for search in report.find for found in search.operations if found.verdict == "ranked"]
    assert len(items) > 1
    assert {(one.place, one.operation, one.path) for one in found} == {
        (item.number, item.operation, item.path) for item in items
    }
    assert replace(report, find=[]) == plain  # and all the rest stays as it was


def test_place_that_the_report_does_not_list(lab: Lab) -> None:
    keys = [rf"HKLM\Software\Acme\{number:02}" for number in range(30)]
    good, bad = (script(*[("RegOpenKey", key, end) for key in keys]) for end in ("SUCCESS", "ACCESS DENIED"))
    report = lab.compare(runs(good), play(bad, 9), top=2, find=[r"Acme\01", r"Acme\29"])
    assert [item.path for item in report.items] == keys[:2]
    assert became(report) == [("RegOpenKey", "ranked", "Place 2 of the differences.")]
    assert became(report, 1) == [("RegOpenKey", "ranked", "Place 30 of the differences. Raise --top to see it.")]


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (r"C:\Acme\app.log", "Next to place 1 of the differences, so it is counted there."),
        (
            r"C:\Windows\apppatch\sysmain.sdb",
            "A difference in records that Windows keeps for itself, so it is not ranked.",
        ),
    ],
    ids=["nearby", "record of Windows"],
)
def test_difference_that_the_results_do_not_show(lab: Lab, path: str, text: str) -> None:
    """Both sides get SUCCESS, and the report only counts such a difference. So the answer has to say what it is."""
    good = [steps(number, [("CreateFile", FILE), ("WriteFile", path, {"Length": 10})]) for number in (1, 2, 3)]
    report = lab.compare(good, steps(9, [denied(FILE), ("WriteFile", path, {"Length": 99})]), find=[path])
    assert [summary for _, _, summary in became(report)] == [f"{text} WriteFile {path}: Length is 99 instead of 10."]


def test_neighbour_of_a_place_that_the_report_does_not_list(lab: Lab) -> None:
    """--top shows the place. It never shows an operation that is only counted there."""
    good = script(*reads(10), mode("fast"), *WORK, ("CreateFile", FILE), ("ReadFile", FILE), *reads(9, "end"))
    bad = script(*reads(10), ("RegQueryValue", KEY, "ACCESS DENIED"), *WORK, denied(FILE), *reads(9, "end"))
    report = lab.compare(runs(good), play(bad, 9), top=1, find=["cfg"])
    assert [summary for _, _, summary in became(report)] == [
        "Place 2 of the differences. Raise --top to see it.",
        "Next to place 2 of the differences, so it is counted there. Raise --top to see that place.",
    ]


def test_file_that_is_looked_for_in_several_folders(lab: Lab) -> None:
    """The report has one difference with a list of folders. Each request can be asked for."""
    good = script(*reads(8), ("CreateFile", rf"{SEARCH_ORDER[0]}\need.dll"), *WORK)
    search = [("CreateFile", rf"{folder}\need.dll", "NAME NOT FOUND") for folder in SEARCH_ORDER]
    report = lab.compare(runs(good), play(script(*reads(8), *search), 9), find=["need.dll"])
    part = "Part of place 1 of the differences: the same file is looked for in several folders."
    assert became(report) == [
        ("CreateFile", "ranked", "Place 1 of the differences."), *[("CreateFile", "covered", part)] * 4,
    ]  # fmt: skip
    assert [found.path for found in report.find[0].operations] == [path for _, path, _ in search]
    assert {found.place for found in report.find[0].operations} == {1}


@pytest.mark.parametrize("is_missing", [True, False], ids=["missing", "new"])
def test_work_of_a_process_that_only_one_side_starts(lab: Lab, is_missing: bool) -> None:
    def app(log: Capture, *, starts: bool) -> None:
        parent = log.start()
        if starts:
            child = log.start(HELPER, by=parent)
            child.main.do("ReadFile", FILE).do("CreateFile", FILE)
            child.exit()
        parent.exit()

    report = lab.compare(runs(app, starts=is_missing), play(app, 9, starts=not is_missing), find=["cfg", "helper"])
    part = f"Part of place 1 of the differences: the whole process is {'missing' if is_missing else 'new'}."
    assert became(report) == [("ReadFile", "covered", part), ("CreateFile", "covered", part)]
    assert {found.process for found in report.find[0].operations} == {"app.exe > helper.exe"}
    assert became(report, 1) == [
        ("Process Create", "ranked", "Place 1 of the differences."), ("Load Image", "covered", part)
    ]  # fmt: skip


def test_service_that_is_not_there(lab: Lab) -> None:
    """The program does not start it, so its own birth has the place. That event has no path, but all others do."""

    def app(log: Capture, *, is_there: bool = True) -> None:
        if is_there:
            service = log.start(HELPER)
            service.main.do("CreateFile", FILE).do("ReadFile", FILE)
            service.exit()
        script(*reads(10))(log)

    bad = play(app, 9, is_there=False)
    report = lab.compare(runs(app), bad, include=["helper.exe"], find=["acme*helper", "cfg"])
    part = "Part of place 1 of the differences: the whole process is missing."
    assert (report.items[0].operation, report.items[0].path) == ("Process Start", "")
    assert became(report) == [("Load Image", "covered", part)]
    assert became(report, 1) == [("CreateFile", "covered", part), ("ReadFile", "covered", part)]


def test_step_of_a_thread_that_stops_early(lab: Lab) -> None:
    """Both threads read the photos, so no operation is missing. Only one of the steps has the place."""

    def app(log: Capture, *, files: int = 40) -> None:
        process = log.start()
        for name, at, count in (("reader", 0x2000, 40), ("uploader", 0x3000, files)):
            thread = process.thread(at=0x1500)
            thread.do("CreateFile", rf"C:\Acme\{name}.cfg", at=at)
            for number in range(count):
                thread.do("ReadFile", rf"C:\Photos\{number}.jpg", at=at)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, files=1), find=[r"\0.jpg", r"\1.jpg", r"\39.jpg"])
    assert became(report) == [("ReadFile", "no_difference", "No difference found between the runs.")]
    assert became(report, 1) == [("ReadFile", "ranked", f"Place 1 of the differences. {report.items[0].summary}")]
    assert became(report, 2) == [
        ("ReadFile", "covered", "Part of place 1 of the differences: a thread repeats its work less often.")
    ]


@pytest.mark.parametrize(
    ("usual", "odd", "bad", "names"),
    [
        ([("CreateFile", FILE)], [denied(FILE)], {"ACCESS DENIED": 1, "SUCCESS": 1}, " (Result, OpenResult)"),
        ([("CreateFile", FILE)], [("CreateFile", FILE), denied(FILE)], {"SUCCESS": 2, "ACCESS DENIED": 1}, " (Result)"),
        ([("CreateFile", FILE)], [], {"SUCCESS": 1}, ""),
        ([], [("CreateFile", FILE)], {"SUCCESS": 1}, ""),
    ],
    ids=["other result", "one more result", "missing", "new"],
)
def test_difference_that_only_one_bad_run_shows(
    lab: Lab, usual: list[Step], odd: list[Step], bad: dict[str, int], names: str
) -> None:
    good = [steps(number, usual) for number in (1, 2, 3)]
    report = lab.compare(good, [steps(8, odd), steps(9, usual)], find=["cfg.ini"])
    assert (report.differences, report.noise.only_in_some_bad_runs) == (0, 1)
    assert became(report) == [("CreateFile", "partial", PARTIAL.format(names))]
    assert report.find[0].operations[0].bad == bad


@pytest.mark.parametrize(
    ("odd", "names"),
    [
        ([("RegQueryValue", KEY, "ACCESS DENIED")], " (Result, Type, Data)"),
        ([("RegQueryValue", KEY, {"Type": "REG_EXPAND_SZ", "Data": "1390"})], " (Type)"),
        ([], ""),
    ],
    ids=["other result", "other type", "missing"],
)
def test_difference_that_only_one_bad_run_shows_in_a_value_that_varies(lab: Lab, odd: list[Step], names: str) -> None:
    """Good runs read another number each time, but that is not what keeps this out of the ranking."""
    good = [steps(number, [mode(data)]) for number, data in enumerate(("1204", "1311", "1467"), 1)]
    report = lab.compare(good, [steps(8, odd), steps(9, [mode("1390")])], find=["acme*mode"])
    assert report.noise.only_in_some_bad_runs == 1
    assert became(report) == [("RegQueryValue", "partial", PARTIAL.format(names))]


def test_results_in_another_order(lab: Lab) -> None:
    """All runs get both of them, so nothing but the order tells that the runs are not alike."""
    both = [("CreateFile", FILE), denied(FILE)]
    good = [steps(number, both[::-1] if number == 2 else both) for number in (1, 2, 3)]
    report = lab.compare(good, steps(9, both), find=["cfg"])
    text = "The good runs differ from each other here (Results in order), so it counts as noise."
    assert became(report) == [("CreateFile", "varies", text)]
    report = lab.compare(good[::2], [steps(8, both[::-1]), steps(9, both)], find=["cfg"])
    assert became(report) == [("CreateFile", "partial", PARTIAL.format(" (Results in order)"))]


def test_field_that_only_the_bad_run_has(lab: Lab) -> None:
    """faildiff compares the fields that good runs have. This is no difference for it, but the runs are not alike."""
    logs = lab.save([steps(number, [("CreateFile", FILE)]) for number in (1, 2, 3, 9)], csv=True)
    more = "OpenResult: Opened, Impersonating: SYNTH-PC"
    logs[3].write_text(logs[3].read_text("utf-8-sig").replace("OpenResult: Opened", more), "utf-8-sig")
    report = lab.compare(logs[:3], logs[3], find=["cfg"])
    assert report.differences == 0
    text = "The runs are not alike here (Impersonating), but that does not count as a difference."
    assert became(report) == [("CreateFile", "no_difference", text)]


def test_name_that_was_taken_for_noise(lab: Lab) -> None:
    """The report only counts such names. It is the strongest reason not to trust a filter."""
    words = {"run1": "orange", "run2": "two words", "run3": "fig-tree", "run9": "melon_9"}

    def app(log: Capture) -> None:
        name = rf"C:\Acme\cache\{words[log.label[:4]]}.bin"
        script(*reads(10), ("CreateFile", name, {"at": 0x1700}), *WORK)(log)

    report = lab.compare(runs(app), play(app, 9), find=[r"\cache" + "\\"])
    assert (report.differences, report.noise.hidden_new_names) == (0, [r"C:\Acme\cache\melon_9.bin"])
    assert became(report)[0] == (
        "CreateFile", "invented",
        "A new name from code that invents another one in every good run, so it counts as noise.",
    )  # fmt: skip
    assert report.find[0].operations[0].path == r"C:\Acme\cache\melon_9.bin"
    assert became(report)[1:] == [("CreateFile", "varies", "Not in every good run, so its absence says nothing.")] * 3


@pytest.mark.parametrize(
    ("good", "bad", "text"),
    [
        (["on", "off", "auto"], "7", "The good runs differ from each other here (Data), so it counts as noise."),
        (
            ["", "on", "on"],
            "",
            "The good runs differ from each other here (Result, Type, Data), so it counts as noise.",
        ),
        (["on", "on", None], "on", "Not in every good run, so it counts as noise."),
        (["on", "on", None], None, "Not in every good run, so its absence says nothing."),
    ],
    ids=["answer", "result", "sometimes", "sometimes, and not in the bad run"],
)
def test_operation_that_differs_between_good_runs(lab: Lab, good: list[str | None], bad: str | None, text: str) -> None:
    """Without a value the key does not exist. None is for a run that does not ask."""
    logs = [
        steps(number, [] if data is None else [mode(data) if data else ("RegQueryValue", KEY, "NAME NOT FOUND")])
        for number, data in ((1, good[0]), (2, good[1]), (3, good[2]), (9, bad))
    ]
    report = lab.compare(logs[:3], logs[3], find=["mode"])
    assert report.differences == 0
    assert became(report) == [("RegQueryValue", "varies", text)]


def test_many_fields_that_vary(lab: Lab) -> None:
    """A program can open a file in many ways. The line has to stay readable."""
    logs = lab.save([steps(number, [("CreateFile", FILE)]) for number in (1, 2, 3, 9)], csv=True)
    for path in logs:
        names = ("Desired Access", "Disposition", "Options", "Attributes", "ShareMode", "OpenResult")
        fields = ", ".join(f"{name}: {path.stem}" for name in names)
        path.write_text(re.sub("Desired Access: .+?: Opened", fields, path.read_text("utf-8-sig")), "utf-8-sig")
    report = lab.compare(logs[:3], logs[3], find=["cfg"])
    shown = "Desired Access, Disposition, Options, Attributes, ..."
    text = f"The good runs differ from each other here ({shown}), so it counts as noise."
    assert became(report) == [("CreateFile", "varies", text)]


def test_process_that_one_good_run_does_not_start(lab: Lab) -> None:
    def app(log: Capture) -> None:
        parent = log.start()
        if log.label != "run2.pml":
            child = log.start(HELPER, by=parent)
            child.main.do("CreateFile", FILE)
            child.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9), find=["cfg"])
    assert became(report) == [("CreateFile", "varies", "This process is not in every good run, so it counts as noise.")]


def test_name_with_a_random_part(lab: Lab) -> None:
    """All four names are one operation. It has the name of the bad run, and the form that was compared."""

    def app(log: Capture) -> None:
        path = rf"{PC.temp}\acm{log.random.getrandbits(16):04X}.tmp"
        script(*reads(10), ("CreateFile", path), *WORK)(log)

    bad = play(app, 9)
    report = lab.compare(runs(app), bad, find=["temp*.tmp"])
    text = "No difference found between the runs, once names and numbers that change are left out."
    assert became(report) == [("CreateFile", "no_difference", text)]
    (found,) = report.find[0].operations
    assert found.path in {event.path for event in bad.writer.events}
    assert found.compared_as == r"<temp>\acm*.tmp"
    assert f"  CreateFile  {found.path}\n    compared as <temp>\\acm*.tmp\n    good: " in render_terminal(report)


def test_spelling_that_windows_ignores(lab: Lab) -> None:
    """No name was left out here, the path is only written in another way."""
    paths = (r"HKLM\Software\ACME", "HKLM\\Software\\Acme\\", r"HKLM\Software\Acme", r"hklm\software\acme")
    logs = [steps(number, [("RegOpenKey", path)]) for number, path in enumerate(paths, 1)]
    report = lab.compare(logs[:3], logs[3], find=["software"])
    assert became(report) == [("RegOpenKey", "no_difference", "No difference found between the runs.")]
    assert report.find[0].operations[0].compared_as == ""


def test_number_of_requests(lab: Lab) -> None:
    """It is no difference for faildiff, but somebody who suspects the file wants to know it."""
    good = [steps(number, [("ReadFile", FILE)] * number) for number in (1, 2, 3)]
    report = lab.compare(good, steps(9, [("ReadFile", FILE)] * 5), find=["cfg"])
    assert report.differences == 0
    text = "The number of requests differs (good 1 to 3, bad 5), but that alone is not rated."
    assert became(report) == [("ReadFile", "no_difference", f"No difference found between the runs. {text}")]


def test_log_without_the_details(lab: Lab) -> None:
    """Data was another one, but nobody can see that in this log. So the answer does not call the runs the same."""
    good = lab.save([steps(number, [mode("fast")]) for number in (1, 2, 3)], csv=True)
    bad = lab.save([steps(9, [mode("slow")])], csv=True, without=["Detail"])
    report = lab.compare(good, bad, find=["mode"])
    text = "The same results in all runs. Not all details could be compared."
    assert became(report) == [("RegQueryValue", "no_difference", text)]


def test_records_of_windows(lab: Lab) -> None:
    prefetch = ("CreateFile", r"C:\Windows\Prefetch\APP.EXE-1A2B3C4D.pf", {"at": None})
    good = [steps(number, [prefetch]) for number in (1, 2, 3)]
    report = lab.compare(good, steps(9, [(*prefetch, "NAME NOT FOUND")]), find=["prefetch"])
    assert (report.differences, len(report.noise.bookkeeping)) == (0, 1)
    text = "A difference in records that Windows keeps for itself, so it is not ranked."
    assert became(report) == [("CreateFile", "bookkeeping", text)]


def test_file_that_was_edited_before_the_bad_run(lab: Lab) -> None:
    """The conditions name only five such files, but each of them can be asked for."""

    def app(log: Capture, *, changed: int = MONDAY) -> None:
        names = [rf"C:\Acme\{name}.ini" for name in "abcdefg"]
        asks = [("QueryNetworkOpenInformationFile", name, {"LastWriteTime": changed}) for name in names]
        script(*reads(10), ("CreateFile", names[6]), *asks, *WORK)(log)

    report = lab.compare(runs(app), play(app, 9, changed=FRIDAY), find=[r"\g.ini", r"\part1.bin"])
    assert r"Last change of C:\Acme\g.ini" not in [condition.name for condition in report.conditions]
    text = f"Its last change differs between good and bad runs. {CONDITION}"
    assert became(report) == [
        ("CreateFile", "condition", text), ("QueryNetworkOpenInformationFile", "condition", text)
    ]  # fmt: skip
    assert became(report, 1) == [("ReadFile", "no_difference", "No difference found between the runs.")]


def dated(changed: int, path: str = FILE) -> Step:
    return ("QueryNetworkOpenInformationFile", path, {"LastWriteTime": changed})


def test_folder_that_was_changed_and_has_a_backslash_at_the_end(lab: Lab) -> None:
    folder = "C:\\Acme\\data\\"
    good = [steps(number, [dated(MONDAY, folder), ("CreateFile", folder)]) for number in (1, 2, 3)]
    report = lab.compare(good, steps(9, [dated(FRIDAY, folder), ("CreateFile", folder)]), find=["data"])
    text = f"Its last change differs between good and bad runs. {CONDITION}"
    assert became(report) == [
        ("QueryNetworkOpenInformationFile", "condition", text), ("CreateFile", "condition", text)
    ]  # fmt: skip


def test_file_that_was_changed_without_being_a_condition(lab: Lab) -> None:
    """There is only one good run, so nobody knows what is normal. Who suspects the file wants to know it anyway."""
    good, bad = (steps(number, [dated(day), ("CreateFile", FILE)]) for number, day in ((1, MONDAY), (9, FRIDAY)))
    report = lab.compare([good], bad, find=["cfg"])
    text = "Its last change is not the same in all runs, but that alone is not rated."
    assert {summary for _, _, summary in became(report)} == {f"No difference found between the runs. {text}"}


def test_dll_of_which_one_bad_run_has_another_build(lab: Lab) -> None:
    def app(log: Capture, *, version: str = "2.0") -> None:
        process = log.start()
        module = process.load(r"C:\Acme\engine.dll", version=version)
        process.main.do("Load Image", module.path, Image_Base=module.base, Image_Size=module.size)
        process.exit()

    report = lab.compare(runs(app), [play(app, 8, version="3.0"), play(app, 9)], find=["engine"])
    text = "Its build is not the same in all runs, but that alone is not rated."
    assert became(report) == [("Load Image", "no_difference", f"No difference found between the runs. {text}")]


def test_result_of_one_bad_run_with_a_file_that_was_changed(lab: Lab) -> None:
    """All bad runs have the new file. What kept the result out of the ranking is that only one of them gets it."""
    good = [steps(number, [dated(MONDAY), ("CreateFile", FILE)]) for number in (1, 2, 3)]
    bad = [steps(number, [dated(FRIDAY), step]) for number, step in ((8, ("CreateFile", FILE)), (9, denied(FILE)))]
    report = lab.compare(good, bad, find=["cfg"])
    assert became(report)[0] == ("CreateFile", "partial", PARTIAL.format(" (Result, OpenResult)"))


def test_dll_of_another_build(lab: Lab) -> None:
    """The conditions only count those of Windows, and have another name for the build of the program."""

    def app(log: Capture, *, version: str = "2.0") -> None:
        process = log.start(version=version)
        for path in (r"C:\Acme\engine.dll", r"C:\Windows\System32\gdi32.dll"):
            module = process.load(path, version=version)
            process.main.do("Load Image", path, Image_Base=module.base, Image_Size=module.size)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, version="3.0"), find=["engine", "gdi32", "app.exe"])
    text = f"Its build differs between good and bad runs. {CONDITION}"
    assert became(report) == became(report, 1) == became(report, 2) == [("Load Image", "condition", text)]


@pytest.mark.parametrize("tail", ["", "\\", "\\sub\\"], ids=["plain", "backslash", "backslash after a folder in it"])
def test_folder_with_another_version_in_its_name(lab: Lab, tail: str) -> None:
    """A program may write a backslash after the name of a folder. That changes nothing."""

    def app(log: Capture, *, version: str = "1.2.0") -> None:
        folder = rf"C:\Program Files\Acme\{version}"
        files = [("CreateFile", folder + tail), *(("CreateFile", rf"{folder}\{name}.dll") for name in "abcd")]
        script(*reads(10), *files, *WORK)(log)

    report = lab.compare(runs(app), play(app, 9, version="1.3.0"), find=["a.dll", r"1.2.0\a"])
    text = f"A name in its path differs between good and bad runs. {CONDITION}"
    assert became(report) == became(report, 1) == [("CreateFile", "condition", text)]
    paths = [search.operations[0].path for search in report.find]
    assert paths == [rf"C:\Program Files\Acme\{version}\a.dll" for version in ("1.3.0", "1.2.0")]


def test_process_whose_events_a_filter_hid(lab: Lab) -> None:
    """The bad log only says that there was a helper. That its file is missing there would be wrong."""

    def app(log: Capture) -> None:
        parent = log.start()
        child = log.start(HELPER, by=parent)
        child.main.do("CreateFile", FILE)
        child.exit()
        parent.exit()

    bad = play(app, 9)
    bad.writer.events = [event for event in bad.writer.events if bad.programs[event.process].image != HELPER]
    report = lab.compare(runs(app), bad, find=["cfg"])
    text = "Not compared, because one of the logs has no events of this process."
    assert became(report) == [("CreateFile", "not_compared", text)]


@pytest.mark.parametrize("text", ["nowhere.ini", "win.ini"], ids=["in no log", "only in another process"])
def test_nothing_found(lab: Lab, text: str) -> None:
    """The desktop reads win.ini in every synthetic log. The answer has to be true for it as well."""
    report = lab.compare(runs(acme), play(acme, 9), find=[text])
    assert (report.find[0].operations, report.find[0].not_shown) == ([], 0)
    assert f"""
What became of "{text}"
  No operation that faildiff compares has this text in its path. A log has full paths and no variables
  such as %TEMP%, so try the name of the file or key alone. Left out are the events of other processes,
  and kinds of events that one of the logs does not have. In that case there is a warning.

""" in render_terminal(report)


def test_only_a_closing_event(lab: Lab) -> None:
    """The program got the handle from somebody else. The event is there, so the answer is not that nothing is."""
    logs = [steps(number, [("CloseFile", FILE)]) for number in (1, 2, 3, 9)]
    report = lab.compare(logs[:3], logs[3], find=["cfg"])
    assert became(report) == [("CloseFile", "not_compared", "Not compared, because it says nothing by itself.")]
    assert f'What became of "cfg"\n  CloseFile  {FILE}\n' in render_terminal(report)


def test_twenty_operations_and_the_number_of_the_others(lab: Lab) -> None:
    """The strongest verdict comes first, whenever it happened, and the rest in the order of the good run."""
    files = [("CreateFile", rf"C:\Acme\{30 - number}.db") for number in range(30)]
    bad = script(*files[:28], denied(files[28][1]), files[29])
    report = lab.compare(runs(script(*files)), play(bad, 9), find=[".db"])
    paths = [found.path for found in report.find[0].operations]
    assert paths == [path for _, path in (files[28], *files[:19])]
    assert report.find[0].not_shown == 10
    more = "... and 10 more. Give a longer part of the path to see them."
    assert f"    No difference found between the runs.\n  {more}\n" in render_terminal(report)
    assert f"<p>{more}</p>" in render_html(report)


def test_order_of_steps_that_only_one_side_makes(lab: Lab) -> None:
    """The step that the bad run makes instead comes after what both have in common, not before everything else."""
    main, lost, common, late, own = [
        ("CreateFile", rf"C:\Acme\{name}") for name in ("0.db", "1.db", "x", "3.db", "2.db")
    ]
    good = script(*reads(10), main, lost, common, late, *WORK)
    report = lab.compare(runs(good), play(script(*reads(10), denied(main[1]), common, own), 9), find=[".db"])
    assert {found.place for found in report.find[0].operations} == {1}
    assert [found.path for found in report.find[0].operations] == [path for _, path in (main, lost, own, late)]


@pytest.mark.parametrize(
    ("text", "found"),
    [
        (r"ACME\*\license", [0]),
        (r"acme\?\LICENSE", [0]),
        ("license", [0, 1]),
        ("lic*", [0, 1]),
        (r"\?\license", [0]),
        ("[old].x", [2]),
        ("software/acme", [0, 1]),
        ("[a-z]", []),
        ("$|^", []),
    ],
)
def test_what_a_text_fits(lab: Lab, text: str, found: list[int]) -> None:
    paths = [r"HKLM\Software\Acme\7\License", r"HKLM\Software\Acme\License", r"HKLM\Software\[Old].x"]
    logs = [steps(number, [("RegOpenKey", path) for path in paths]) for number in (1, 2, 3, 9)]
    report = lab.compare(logs[:3], logs[3], find=[text])
    assert [one.path for one in report.find[0].operations] == [paths[number] for number in found]


@pytest.mark.parametrize(
    ("text", "recorded"),
    [
        (r"HKEY_LOCAL_MACHINE\SOFTWARE\Acme", r"HKLM\SOFTWARE\Acme"),
        (r"Komputer\HKEY_CURRENT_USER\Software", r"HKCU\Software"),
        (r"Registry::HKEY_CLASSES_ROOT\CLSID", r"HKCR\CLSID"),
        ("HKEY_USERS", "HKU"),
        ("HKCU:\\", "HKCU\\"),
        ('"C:\\Acme\\cfg.ini"', FILE),
        ('C:\\Acme"', r"C:\Acme"),
        (" cfg.ini ", "cfg.ini"),
        (r"HKLM\Software", r"HKLM\Software"),
        ("HKEY_USERS.txt", "HKEY_USERS.txt"),
    ],
)
def test_path_as_people_copy_it(text: str, recorded: str) -> None:
    """From regedit in any language, PowerShell or Explorer. One quotation mark is left of "C:\\Acme\\"."""
    assert as_recorded(text) == recorded


def test_one_good_run_is_enough_to_ask(lab: Lab) -> None:
    report = lab.compare([steps(1, [("CreateFile", FILE)])], steps(9, [denied(FILE)]), find=["cfg"])
    (found,) = report.find[0].operations
    assert (found.good, found.bad, found.verdict) == ({"SUCCESS": 1}, {"ACCESS DENIED": 1}, "ranked")


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("plan", "plan"),
        (r"C:\Users\anna kowalska\plan", r"C:\Users\<user>\plan"),
        (r"Users\*\plan", r"Users\*\plan"),
        ("Anna Kowalska", "<user>"),
        ("kowal", "<redacted>"),
        ("anna*plan", "<redacted>"),
    ],
)
@pytest.mark.parametrize("render", [render_terminal, render_json, render_html, render_markdown])
def test_redacted_answer(lab: Lab, text: str, shown: str, render: Callable[[Report], str]) -> None:
    """The search works on the names in the log, and no report repeats them. Also a part of a name is one."""
    app = script(*reads(8), ("CreateFile", rf"{OWNER.profile}\plan.txt"))
    report = lab.compare(runs(app, on=OWNER), play(app, 9, on=OWNER), find=[text], redact=True)
    (search,) = report.find
    assert (search.text, [found.path for found in search.operations]) == (shown, [r"C:\Users\<user>\plan.txt"])
    assert not re.search("anna|kowal", render(report), re.IGNORECASE)


def test_redacted_difference(lab: Lab) -> None:
    """What a program reads can have the name of the user in it."""
    logs = [steps(number, [mode(rf"{OWNER.profile}\{name}.db")]) for number, name in ((1, "old"), (9, "new"))]
    report = lab.compare(logs[:1], logs[1], find=["mode"], redact=True)
    data = r"Data is C:\Users\<user2>\new.db instead of C:\Users\<user2>\old.db."
    assert became(report)[0][2] == f"Place 1 of the differences. RegQueryValue {KEY}: {data}"


@pytest.mark.parametrize(
    ("folder", "part"),
    [
        (r"C:\Users\carol.1985", "carol"),
        (r"\\carolpc-1985\share", "carol"),
        (r"C:\cache\anna.k-1985@example.com", "anna"),
        (r"C:\Acme\ABCDE-1B3D5-FGHIJ-6K7L8-KLMNO", "abcde"),
    ],
    ids=["user", "server", "mail", "product key"],
)
def test_redacted_report_does_not_tell_how_a_path_was_compared(lab: Lab, folder: str, part: str) -> None:
    """Numbers and capitals are gone there. What is left of a name or a key does not look like one any more."""
    files = [("CreateFile", rf"{folder}\tmp-{number}", "ACCESS DENIED") for number in (12345, 23456)]
    good, bad = runs(script(*reads(8))), play(script(*reads(8), *files), 9)
    assert part in lab.compare(good, bad, find=["tmp-"]).find[0].operations[0].compared_as
    report = lab.compare(good, bad, find=["tmp-"], redact=True)
    assert [found.compared_as for found in report.find[0].operations] == [""]
    for render in render_terminal, render_json, render_html, render_markdown:
        assert part not in render(report).lower()


@pytest.mark.parametrize(
    "text",
    [r"C:\Users\carol.king\plan.txt", "annas-lap", "lap", "kowalska.txt", r"Users\Kowalska", "ANNAKO~1", "none.ini"],
)
def test_redacted_text_that_is_not_found(lab: Lab, text: str) -> None:
    """No path shows what is a name in it, and a part of one tells as much. So the report does not repeat it."""
    report = lab.compare(runs(acme, on=OWNER), play(acme, 9, on=OWNER), find=[text], redact=True)
    assert (report.find[0].text, report.find[0].operations) == ("<redacted>", [])


def test_answer_for_programs(lab: Lab) -> None:
    good = [steps(number, [("CreateFile", FILE)]) for number in (1, 2, 3)]
    report = lab.compare(good, steps(9, [denied(FILE)]), find=["cfg", "nowhere"])
    assert json.loads(render_json(report))["find"] == [
        {
            "text": "cfg",
            "operations": [
                {
                    "process": "app.exe",
                    "operation": "CreateFile",
                    "path": FILE,
                    "compared_as": "",
                    "good": {"SUCCESS": 3},
                    "bad": {"ACCESS DENIED": 1},
                    "verdict": "ranked",
                    "place": 1,
                    "summary": "Place 1 of the differences.",
                }
            ],
            "not_shown": 0,
        },
        {"text": "nowhere", "operations": [], "not_shown": 0},
    ]
    assert "find" not in json.loads(render_json(replace(report, find=[])))


def test_answer_in_the_reports_for_others(lab: Lab) -> None:
    good = [steps(number, [("CreateFile", FILE)]) for number in (1, 2, 3)]
    report = lab.compare(good, steps(9, [denied(FILE)]), find=["cfg"])
    html, text = render_html(report), render_terminal(report)
    assert re.search('<a href="#(.+)">What became of .+cfg.+</a>.*<section id="\\1">\n<h2>What bec', html, re.DOTALL)
    assert "<p>Place 1 of the differences.</p>" in html
    assert text[text.index("What became of") :] in render_markdown(report)


def test_nothing_in_a_log_controls_the_terminal(lab: Lab) -> None:
    """Neither a path nor the name of a result, which a CSV can have any text for. The user copies such a path."""
    evil, result = "HKCU\\Software\\</code><img src=x>\x1b[2J\u202e", "\x1b[31m<u>"
    good, bad = lab.save([steps(number, [("RegOpenKey", evil, "REPARSE")]) for number in (1, 9)], csv=True)
    bad.write_text(bad.read_text("utf-8-sig").replace("REPARSE", result), "utf-8-sig")
    report = lab.compare([good], bad, find=[evil])
    (found,) = report.find[0].operations
    assert (found.path, found.bad) == (evil, {result: 1})
    text, html = render_terminal(report), render_html(report)
    assert f'What became of "{safe(evil)}"\n  RegOpenKey  {safe(evil)}\n' in text
    assert f"bad: {safe(result)} (1 of 1 runs)\n" in text
    assert not re.search("[\x1b\u202e]", text + html + render_markdown(report))
    assert not re.search("<img|<u>", html)


@pytest.fixture
def command(tmp_path: Path) -> list[str]:
    good, bad = (list(map(str, Lab(tmp_path).save(logs))) for logs in (runs(acme), [play(acme, 9, failure="config")]))
    return ["compare", "--good", *good, "--bad", *bad, "--process", "app.exe"]


def test_option_can_be_repeated(command: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """The exit code stays the one of the comparison, and a text that was given twice gets one answer."""
    asked = [part for text in ("settings.json", "engine", "nowhere", "engine") for part in ("--find", text)]
    assert main([*command, *asked]) == 1
    text = capsys.readouterr().out
    assert re.findall('^What became of "(.+)"$', text, re.MULTILINE) == ["settings.json", "engine", "nowhere"]
    assert main(command) == 1
    assert "What became of" not in capsys.readouterr().out
    main([*command, "--find", r"HKEY_CURRENT_USER\Software\Acme"])
    assert 'What became of "HKCU\\Software\\Acme"\n  Reg' in capsys.readouterr().out


def test_redacted_command(command: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Neither a path to another person nor a part of the name in the log is repeated. A text that tells nothing is."""
    target = tmp_path / "report.json"
    main([*command, "--redact", "--find", r"C:\Users\carol.king\a.txt", "--find", "kim", "--json", str(target)])
    assert not re.search("carol|kim", capsys.readouterr().out + target.read_text("utf-8"))
    main([*command, "--redact", "--find", "C:/Acme"])
    assert 'What became of "C:/Acme"\n' in capsys.readouterr().out


def test_empty_text(capsys: pytest.CaptureFixture[str]) -> None:
    """Everything would fit. Reading can take minutes, so this comes before it: the logs do not even exist."""
    logs = ["--good", "none.pml", "--bad", "none.pml", "--process", "app.exe"]
    assert main(["compare", *logs, "--find", "cfg", "--find", '"']) == 2
    output = capsys.readouterr()
    assert (output.out, output.err) == ("", "faildiff: --find needs a text, for example a part of the name of a file\n")


def test_path_of_backslashes_beside_a_renamed_folder(lab: Lab) -> None:
    """It is longer than Windows allows, but a CSV file can have it. The answer looks at all the folders above."""

    def app(folder: str, seed: int) -> Path:
        steps = script(*reads(10), ("CreateFile", rf"C:\Acme\{folder}\a\b.txt"), ("CreateFile", r"C:\e\LONG"), *WORK)
        [path] = lab.save([play(steps, seed)], csv=True)
        path.write_text(path.read_text("utf-8-sig").replace("LONG", "\\" * 900_000 + "x"), "utf-8-sig")
        return path

    good, bad = [app("srv1111", seed) for seed in (1, 2, 3)], app("srv2222", 9)
    with quickly(15):
        report = lab.compare(good, bad, find=[r"C:\e", r"a\b.txt"])
    assert became(report) == [("CreateFile", "no_difference", "No difference found between the runs.")]
    text = f"A name in its path differs between good and bad runs. {CONDITION}"
    assert became(report, 1) == [("CreateFile", "condition", text)]


def test_thousands_of_operations_with_the_text(lab: Lab) -> None:
    """Many files, many differences, and a pattern that fits all of them."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        files = [("CreateFile", rf"C:\Acme\{number}\{number % 7}.db", result) for number in range(3000)]
        script(*files, *reads(3000))(log)

    lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    assert lab.comparison
    with quickly(2):
        finder = Finder(lab.comparison.analysis, 20)
        hits, more = finder.find("*c*acme*b*")
        for number in range(20):
            finder.find(f"{number}.db")
    assert (len(hits), more) == (20, 6000 - 20)
