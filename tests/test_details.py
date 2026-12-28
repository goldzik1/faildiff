"""Differences in the Detail column. All logs are SYNTHETIC."""

from __future__ import annotations

import string
from collections.abc import Sequence
from typing import Any
from uuid import UUID

import pytest

from conftest import Lab
from faildiff.report.content import Report
from faildiff.report.terminal import render_terminal
from synth import Capture, Script, play, reads, runs, script

BIOS = r"HKLM\HARDWARE\Description\System\SystemBiosVersion"
BLOB = r"HKCU\Software\Acme\Blob"
SETTINGS = r"C:\Acme\settings.json"
BEFORE, AFTER = reads(10, "before"), reads(30, "after")


def query(path: str, data: Any, kind: str = "REG_SZ") -> tuple[Any, ...]:
    return ("RegQueryValue", path, {"Type": kind, "Data": data})


def test_other_registry_data_before_the_runs_part(lab: Lab) -> None:
    """Both machines answer SUCCESS. The program reads the data and leaves."""
    good = script(*BEFORE, query(BIOS, "ALASKA - 1072009"), *AFTER)
    bad = script(*BEFORE, query(BIOS, "VBOX - 1"))
    report = lab.compare(runs(good), play(bad, 9))
    main = report.items[0]
    assert (main.kind, main.path, main.confidence) == ("DETAIL_CHANGED", BIOS, "high")
    assert (main.changes[0].good, main.changes[0].bad) == (["ALASKA - 1072009"], ["VBOX - 1"])
    assert main.summary == f"RegQueryValue {BIOS}: Data is VBOX - 1 instead of ALASKA - 1072009."
    assert report.split and report.split.is_explained
    text = render_terminal(report)
    assert "ALASKA - 1072009  ->  VBOX - 1" in text
    assert f"! RegQueryValue  {BIOS}  SUCCESS  (other data)   <<<" in text


def test_value_that_ends_with_a_full_stop(lab: Lab) -> None:
    good, bad = (script(*BEFORE, query(BIOS, maker), *AFTER) for maker in ("Dell Inc.", "VMware, Inc."))
    summary = lab.compare(runs(good), play(bad, 9)).items[0].summary
    assert summary == f"RegQueryValue {BIOS}: Data is VMware, Inc. instead of Dell Inc."


def test_value_that_changes_with_every_request(lab: Lab) -> None:
    """A counter that is read hundreds of times. Its values say nothing, not even with a single good run."""
    good, bad = (script(*BEFORE, *[query(BLOB, f"step {n}") for n in range(start, start + 300)]) for start in (0, 50))
    assert lab.compare(runs(good, 1), play(bad, 9)).differences == 0


def test_backslash_at_the_end_of_a_value_counts(lab: Lab) -> None:
    """It is the same folder, but the program may simply append the name of a file."""
    good, bad = (script(*BEFORE, query(BLOB, value), *AFTER) for value in ("C:\\Acme\\", "C:\\Acme"))
    summary = lab.compare(runs(good), play(bad, 9)).items[0].summary
    assert summary == rf"RegQueryValue {BLOB}: Data is C:\Acme instead of C:\Acme\."


def test_answer_from_windows_counts_more_than_a_choice_of_the_program(lab: Lab) -> None:
    def steps(value: str) -> list[tuple[Any, ...]]:
        return [*BEFORE, query(BIOS, value), ("RegSetValue", BLOB, {"Type": "REG_SZ", "Data": value}), *AFTER]

    report = lab.compare(runs(script(*steps("one"))), play(script(*steps("two")), 9))
    points = {item.path: item.points["difference"] for item in report.items}
    assert points == {BIOS: 35, BLOB: 15} or (points == {BIOS: 35} and report.items[0].nearby == 1)


@pytest.mark.parametrize("constant", [[], [query(BLOB, "header")]], ids=["one answer", "one answer of two"])
def test_data_that_changes_in_every_run_is_noise(lab: Lab, constant: list[tuple[Any, ...]]) -> None:
    def app(log: Capture) -> None:
        token = "".join(log.random.choices(string.ascii_lowercase, k=12))
        script(*BEFORE, *constant, query(BLOB, token), *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9)).differences == 0


def test_only_the_recorded_part_of_binary_data_is_compared(lab: Lab) -> None:
    """Procmon keeps 16 bytes. An export to CSV fills the rest with bytes of the next event."""

    def app(log: Capture, *, length: int = 38) -> None:
        start = bytes(range(16))
        rest = bytes(log.random.randrange(256) for _ in range(length - 16))
        script(*BEFORE, query(BLOB, start + rest, "REG_BINARY"), *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9)).differences == 0
    longer = lab.compare(runs(app), play(app, 9, length=40))
    assert longer.differences == 1
    assert "40 bytes, only the first 16 are recorded" in longer.items[0].changes[0].bad[0]


def test_one_more_name_in_a_listing_is_one_difference(lab: Lab) -> None:
    """Every later index moves by one. Comparing (index, name) would report the whole rest."""

    def app(log: Capture, *, names: str) -> None:
        listing = [("RegEnumKey", r"HKLM\SYSTEM\Setup", {"Index": i, "Name": name}) for i, name in enumerate(names)]
        script(*BEFORE, *listing, *AFTER)(log)

    report = lab.compare(runs(app, names="ABC"), play(app, 9, names="AXBC"))
    assert report.differences == 1
    assert (report.items[0].changes[0].good, report.items[0].changes[0].bad) == ([], ["X"])
    assert report.items[0].summary == r"RegEnumKey HKLM\SYSTEM\Setup: the listing has X in addition."
    assert report.items[0].points["difference"] == 35  # an answer, not a request of the program


def test_directory_listing_is_compared_by_names(lab: Lab) -> None:
    def app(log: Capture, *, names: tuple[str, ...]) -> None:
        script(*BEFORE, ("QueryDirectory", r"C:\Acme\plugins\*", {"names": names}), *AFTER)(log)

    report = lab.compare(runs(app, names=("a.dll", "b.dll")), play(app, 9, names=("a.dll",)))
    assert report.differences == 1
    assert (report.items[0].changes[0].good, report.items[0].changes[0].bad) == (["b.dll"], [])


@pytest.mark.parametrize("wanted", [{}, {"Filter": "*"}], ids=["everything", "with a wildcard"])
def test_invented_name_in_a_listing(lab: Lab, wanted: dict[str, str]) -> None:
    """Every run finds the file that it has just created, each time under another name."""

    def app(log: Capture) -> None:
        name = "".join(log.random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=5))
        create = ("CreateFile", rf"C:\Acme\Temp\is-{name}.tmp")
        listing = ("QueryDirectory", r"C:\Acme\Temp", {"names": [f"is-{name}.tmp", "a.txt"], **wanted})
        script(*BEFORE, create, listing, *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9)).items == []


def test_values_are_shown_as_recorded(lab: Lab) -> None:
    """They are compared in lower case, and a listing is split into its names."""

    def app(names: tuple[str, ...], data: str) -> Script:
        value = ("RegQueryValue", r"HKCU\Acme\Mode", {"Data": data})
        return script(*BEFORE, ("QueryDirectory", r"C:\Acme\*", {"names": names}), value, *AFTER)

    report = lab.compare(runs(app(("a.txt", "ReadMe.TXT"), "Fast|Safe")), play(app(("a.txt",), "Slow|Safe"), 9))
    assert {change.field: (change.good, change.bad) for item in report.items for change in item.changes} == {
        "Entries": (["ReadMe.TXT"], []),
        "Data": (["Fast|Safe"], ["Slow|Safe"]),
    }


def listing(names: str, pattern: str = "*.dll") -> list[tuple[Any, ...]]:
    """FindFirstFile gets one name, FindNextFile the others. Procmon shows the pattern only for the first request."""
    folder, files = r"C:\Acme\plugins", [f"{name}.dll" for name in names]
    if not files:
        return [("QueryDirectory", folder, "NO SUCH FILE", {"Filter": pattern}), ("CloseFile", folder)]
    first = ("QueryDirectory", folder, {"Filter": pattern, "names": files[:1]})
    rest = [("QueryDirectory", folder, {"names": files[1:]})] if files[1:] else []
    return [first, *rest, ("QueryDirectory", folder, "NO MORE FILES"), ("CloseFile", folder)]


@pytest.mark.parametrize(
    ("names", "summary"),
    [
        ("bc", ": the listing lacks a.dll."),
        ("ac", ": the listing lacks b.dll."),
        ("xabc", ": the listing has x.dll in addition."),
        ("b", ": the listing lacks a.dll, c.dll."),
        ("", " returns NO SUCH FILE instead of NO MORE FILES or SUCCESS."),
    ],
)
def test_requests_of_one_listing_are_compared_as_one(lab: Lab, names: str, summary: str) -> None:
    """With one file less, every request gets other names than in the good runs."""
    good, bad = (script(*BEFORE, *listing(files), *AFTER) for files in ("abc", names))
    report = lab.compare(runs(good), play(bad, 9))
    assert [item.summary.partition("plugins")[2].removeprefix(r"\*.dll") for item in report.items] == [summary]
    assert report.differences == 1


def test_long_lists_are_counted_and_not_cut(lab: Lab) -> None:
    """The terminal shows some of the new files, the JSON report all of them."""
    good, bad = (script(*BEFORE, *listing(names), *AFTER) for names in ("ab", string.ascii_lowercase[:22]))
    report = lab.compare(runs(good), play(bad, 9))
    assert report.items[0].changes[0].bad == [f"{name}.dll" for name in string.ascii_lowercase[2:22]]
    assert "c.dll, d.dll, e.dll, f.dll and 16 more" in render_terminal(report)


def test_one_program_file_more_than_usual(lab: Lab) -> None:
    def installer(log: Capture, *, count: int = 12) -> None:
        files = [rf"C:\Acme\unpacked\{log.random.getrandbits(40):010x}q.exe" for _ in range(count)]
        script(*BEFORE, *(("CreateFile", path) for path in files), *AFTER)(log)

    report = lab.compare(runs(installer), play(installer, 9, count=13))
    assert [(len(change.good), len(change.bad)) for change in report.items[0].changes] == [(12, 13)]


def test_listings_of_one_folder_stay_apart(lab: Lab) -> None:
    """The second one has no pattern. It must not count as the rest of the first."""

    def app(log: Capture, *, names: str = "xy") -> None:
        whole = ("QueryDirectory", r"C:\Acme\plugins", {"names": [f"{name}.txt" for name in names]})
        script(*BEFORE, *listing("ab"), whole, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, names="x"))
    assert [item.summary for item in report.items] == [r"QueryDirectory C:\Acme\plugins: the listing lacks y.txt."]


@pytest.mark.parametrize(
    ("operation", "good", "bad", "summary", "is_answer"),
    [
        ("QueryStandardInformationFile", {"EndOfFile": 812}, {"EndOfFile": 0}, "EndOfFile is 0 instead of 812.", True),
        ("ReadFile", {"Length": 812}, {"Length": 400}, "Length is 400 instead of 812.", True),
        ("WriteFile", {"Length": 812}, {"Length": 400}, "Length is 400 instead of 812.", False),
        (
            "RegCreateKey", {"disposition": 2}, {"disposition": 1},
            "Disposition is REG_CREATED_NEW_KEY instead of REG_OPENED_EXISTING_KEY.", True,
        ),
    ],
)  # fmt: skip
def test_what_windows_returned_and_what_the_program_chose(
    lab: Lab, operation: str, good: dict[str, int], bad: dict[str, int], summary: str, is_answer: bool
) -> None:
    """The program gives up afterwards. Only an answer from Windows can explain that."""
    path = r"HKCU\Software\Acme" if operation.startswith("Reg") else r"C:\Acme\model.bin"
    logs = runs(script(*BEFORE, (operation, path, good), *AFTER))
    report = lab.compare(logs, play(script(*BEFORE, (operation, path, bad), status=3), 9))
    main = report.items[0]
    assert f"{operation} {path}: {summary}" in (main.summary, *main.nearby_summaries)
    assert (main.kind, main.points["difference"]) == (("DETAIL_CHANGED", 35) if is_answer else ("MISSING", 25))
    assert report.split and report.split.is_explained is is_answer


def test_file_that_stops_growing(lab: Lab) -> None:
    """The program asks for the size of its own log before each line. All sizes up to the end are the same."""

    def app(log: Capture, *, lines: int) -> None:
        name = r"C:\Acme\app.log"
        size = [("QueryStandardInformationFile", name, {"EndOfFile": 80 * line}) for line in range(lines)]
        script(*BEFORE, *(step for ask in size for step in (ask, ("WriteFile", name))), *AFTER[:lines])(log)

    report = lab.compare(runs(app, lines=30), play(app, 9, lines=4))
    main = report.items[0]
    assert main.kind == "MISSING"
    assert main.summary == (
        r"QueryStandardInformationFile C:\Acme\app.log is not repeated in the bad run; good runs do it again later "
        "and get EndOfFile 320."
    )
    assert main.changes[0].good == [str(80 * line) for line in range(4, 30)]
    assert main.changes[0].same == ["0", "80", "160", "240"]


def test_value_that_never_comes(lab: Lab) -> None:
    """The program waits for a file to be complete. One good run also saw it half written."""

    def app(log: Capture, *, sizes: Sequence[int] = (0, 812)) -> None:
        asks = [("QueryStandardInformationFile", SETTINGS, {"EndOfFile": size}) for size in sizes]
        script(*BEFORE, *asks, *(AFTER if 812 in sizes else ()))(log)

    good = [play(app, 1), play(app, 2, sizes=(0, 400, 812)), play(app, 3)]
    report = lab.compare(good, play(app, 9, sizes=(0, 0, 0, 0)))
    assert report.items[0].summary == f"QueryStandardInformationFile {SETTINGS}: EndOfFile is never 812, only 0."
    assert report.items[0].confidence != "low"
    assert lab.compare(good, play(app, 9, sizes=(0, 37, 812))).differences == 0


@pytest.mark.parametrize("odd", [1, 2, 3])
def test_value_that_only_another_good_run_got(lab: Lab, odd: int) -> None:
    """One good run brought an old setting up to date. The report shows another run, and has to name the old one."""

    def app(log: Capture, *, values: Sequence[str], stops: bool = False) -> None:
        script(*BEFORE, *(query(BLOB, value) for value in values), *(() if stops else AFTER))(log)

    good = [play(app, number, values=["old", "new"] if number == odd else ["new"]) for number in (1, 2, 3)]
    main = lab.compare(good, play(app, 9, values=["old", "old"], stops=True)).items[0]
    assert main.summary == f"RegQueryValue {BLOB}: Data is never new, only old."
    assert main.changes[0].same == ["old"]


def test_detail_that_only_one_of_several_requests_lacks(lab: Lab) -> None:
    """Nobody knows what the second one returned, so nothing can be said about a value that did not come."""

    def app(log: Capture, *, is_readable: bool = True) -> None:
        last = query(BLOB, "slow") if is_readable else ("RegQueryValue", BLOB, {"information_class": 99})
        script(*BEFORE, query(BLOB, "fast"), last, *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9, is_readable=False)).differences == 0
    good = [play(app, 1), play(app, 2, is_readable=False), play(app, 3)]
    assert lab.compare(good, play(app, 9)).differences == 0


def test_value_that_only_later_answers_have(lab: Lab) -> None:
    """The first answer is the same everywhere, the second is not. Both values that differ are named."""

    def steps(second: str) -> list[tuple[Any, ...]]:
        return [*BEFORE, query(BIOS, "first"), *AFTER, query(BIOS, second)]

    main = lab.compare(runs(script(*steps("one"))), play(script(*steps("two")), 9)).items[0]
    assert main.summary == f"RegQueryValue {BIOS}: Data is two instead of one."
    assert (main.changes[0].good, main.changes[0].bad, main.changes[0].same) == (["one"], ["two"], ["first"])
    assert main.good and main.bad and (main.good.detail["Data"], main.bad.detail["Data"]) == ("one", "two")


def test_value_that_comes_or_goes(lab: Lab) -> None:
    both, one = script(*BEFORE, query(BIOS, "a"), query(BIOS, "b")), script(*BEFORE, query(BIOS, "b"), query(BIOS, "b"))
    assert lab.compare(runs(both), play(one, 9)).items[0].summary.endswith("Data is never a, only b.")
    assert lab.compare(runs(one), play(both, 9)).items[0].summary.endswith("Data is also a, unlike in any good run.")


def test_other_value_before_the_one_that_good_runs_wait_for(lab: Lab) -> None:
    """The bad run asks less often, but it did not just stop: it got a value that no good run gets."""
    good = script(*BEFORE, query(BLOB, "wait"), query(BLOB, "wait"), query(BLOB, "ready"), *AFTER)
    bad = script(*BEFORE, query(BLOB, "wait"), query(BLOB, "failed"), *AFTER)
    main = lab.compare(runs(good), play(bad, 9)).items[0]
    assert (main.kind, main.changes[0].good, main.changes[0].bad) == ("DETAIL_CHANGED", ["ready"], ["failed"])
    assert main.changes[0].same == ["wait"]


def test_value_that_one_good_run_does_not_ask_for(lab: Lab) -> None:
    """Whether it is read at all is up to chance, so another value says nothing."""

    def app(log: Capture, *, value: str = "one") -> None:
        script(*BEFORE, *([query(BLOB, value)] if log.label != "run2.pml" else []), *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9, value="two")).differences == 0


def test_new_name_in_a_listing_that_varies(lab: Lab) -> None:
    """One good run finds a file more. A name that no good run finds is still news."""

    def app(log: Capture, *, names: str = "") -> None:
        script(*BEFORE, *listing(names or ("abc" if log.label == "run2.pml" else "ab")), *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9, names="abc")).differences == 0
    report = lab.compare(runs(app), play(app, 9, names="abx"))
    assert [item.summary.partition(": ")[2] for item in report.items] == ["the listing has x.dll in addition."]


def test_answer_counts_when_the_request_differs_as_well(lab: Lab) -> None:
    good = {"Disposition": "OpenIf", "OpenResult": "Opened"}
    bad = {"Disposition": "OverwriteIf", "OpenResult": "Created"}
    app = [script(*BEFORE, ("CreateFile", r"C:\Acme\a.log", detail), *AFTER) for detail in (good, bad)]
    main = lab.compare(runs(app[0]), play(app[1], 9)).items[0]
    assert [change.field for change in main.changes] == ["OpenResult", "Disposition"]
    assert main.points["difference"] == 35


@pytest.mark.parametrize("csv", [False, True])
def test_every_request_that_gets_other_data_is_marked(lab: Lab, csv: bool) -> None:
    def app(log: Capture, *, maker: str = "ALASKA", fails: bool = False) -> None:
        number = f"{{{UUID(int=log.random.getrandbits(128))}}}"
        opened = ("CreateFile", SETTINGS, "ACCESS DENIED" if fails else "SUCCESS")
        read = query(BIOS, maker), query(BIOS, number), query(BIOS, maker)
        script(*BEFORE, *read, opened, *([] if fails else AFTER))(log)

    without = ["TID"] if csv else []
    logs = [lab.save(part, csv=csv, without=without) for part in (runs(app), [play(app, 9, maker="VBOX", fails=True)])]
    main = lab.compare(logs[0], logs[1][0]).items[0]
    assert main.path == SETTINGS
    assert [line.mark for line in main.context if line.path == BIOS] == ["!", " ", "!"]


def test_short_number_that_never_changes(lab: Lab) -> None:
    """Next to it stands a number that is another one in every run. So only the first one can tell something."""

    def app(log: Capture, *, limit: str = "812", number: int = 0) -> None:
        other = query(BLOB, number or log.random.randrange(10_000, 99_999))
        script(*BEFORE, query(BLOB, limit), other, *AFTER)(log)

    assert lab.compare(runs(app), play(app, 8, number=77)).differences == 0
    assert lab.compare(runs(app), play(app, 9, limit="640")).items[0].path == BLOB


def test_number_with_fewer_digits_is_no_other_data(lab: Lab) -> None:
    """Only the first of two answers is another one. The second is a number that is different in every run."""

    def app(log: Capture, *, maker: str = "ALASKA", number: int = 0) -> None:
        read = query(BIOS, maker), query(BIOS, number or log.random.randrange(10_000, 99_999))
        script(*BEFORE, *read, *AFTER)(log)

    main = lab.compare(runs(app), play(app, 9, maker="VBOX", number=812)).items[0]
    assert [line.mark for line in main.context if line.path == BIOS] == ["!", " "]


def test_long_data_behind_an_intermediate_status(lab: Lab) -> None:
    """More than 144 bytes need a second request. The status of the first one must not hide the other data."""
    good = script(*BEFORE, query(BIOS, r"C:\Acme\plugins"), *AFTER)
    longer = "D:\\backup\\" + 80 * "x"
    bad = script(*BEFORE, ("RegQueryValue", BIOS, "BUFFER OVERFLOW", {"Length": 144}), query(BIOS, longer))
    main = lab.compare(runs(good), play(bad, 9)).items[0]
    assert (main.kind, main.confidence) == ("DETAIL_CHANGED", "high")
    assert main.changes[0].bad == [longer]


def test_command_line_that_is_not_used_again(lab: Lab) -> None:
    """The program chose it, so the report does not say that Windows gave it."""

    def app(log: Capture, *, modes: tuple[str, ...] = ("--scan", "--send")) -> None:
        process = log.start()
        for mode in modes:
            log.start(r"C:\Acme\helper.exe", mode, by=process).exit()
        process.exit()

    main = lab.compare(runs(app), play(app, 9, modes=("--scan",))).items[0]
    assert main.summary.startswith(
        r"Process Create C:\Acme\helper.exe is not repeated in the bad run; good runs do it again later with "
        r'Command line "C:\Acme\helper.exe" --send. The whole process is missing'
    )


def test_operation_whose_detail_the_parser_does_not_know(lab: Lab) -> None:
    """procmon-parser returns no fields for LockFile. The event itself is compared all the same."""
    lock = ("LockFile", r"C:\Acme\db.sqlite")
    good = script(*BEFORE, lock, *AFTER)
    assert lab.compare(runs(good), play(good, 9)).differences == 0
    report = lab.compare(runs(good), play(script(*BEFORE, (*lock, "ACCESS DENIED"), *AFTER), 9))
    assert report.differences == 1
    assert report.items[0].good and report.items[0].good.detail == {}


def test_missing_detail_is_not_a_changed_detail(lab: Lab) -> None:
    """The bad log was exported without the Detail column, which also says what some of the operations ask for."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        unclear = [("RegQueryKey", r"HKCU\Software\Acme"), ("QueryDirectory", r"C:\Acme", {"names": ("a", "b")})]
        script(*BEFORE, query(BIOS, "same"), *unclear, *listing("ab"), ("CreateFile", SETTINGS, result), *AFTER)(log)

    good = lab.save(runs(app), csv=True)
    same, denied = lab.save([play(app, 8), play(app, 9, result="ACCESS DENIED")], csv=True, without=["Detail"])
    report = lab.compare(good, same)
    assert report.differences == 0
    assert "run8.csv: no Detail column, so details are not compared" in report.warnings
    assert [(item.path, item.kind) for item in lab.compare(good, denied).items] == [(SETTINGS, "RESULT_CHANGED")]


def conditions_of(report: Report) -> dict[str, tuple[list[str], list[str]]]:
    return {condition.name: (condition.good, condition.bad) for condition in report.conditions}


def test_environment_and_arguments_are_conditions_not_differences(lab: Lab) -> None:
    good = script(*BEFORE, arguments="--fast", environment={"ACME_HOME": r"C:\Acme"})
    bad = script(*BEFORE, arguments="--safe", environment={"ACME_DEBUG": "1"})
    report = lab.compare(runs(good), play(bad, 9))
    assert report.differences == 0
    assert conditions_of(report) == {
        "Arguments": (["--fast"], ["--safe"]),
        "Environment variable ACME_DEBUG": (["(not set)"], ["1"]),
        "Environment variable ACME_HOME": ([r"C:\Acme"], ["(not set)"]),
    }


@pytest.mark.parametrize("numbers", [(15000, 23000, 31000), (812, 23000, 31000), (15000, 23000, 950)])
def test_zero_where_every_run_has_another_number(lab: Lab, numbers: tuple[int, ...]) -> None:
    """The count of digits means nothing there, but 0 often says that there is nothing."""

    def app(log: Capture, *, number: int) -> None:
        script(*BEFORE, query(BLOB, number), *AFTER)(log)

    good = [play(app, seed, number=number) for seed, number in enumerate(numbers, 1)]
    assert lab.compare(good, play(app, 8, number=77)).differences == 0
    summary = lab.compare(good, play(app, 9, number=0)).items[0].summary
    assert summary == f"RegQueryValue {BLOB}: Data is 0 instead of {numbers[0]}."


def test_answer_that_is_left_stands_in_the_bad_log(lab: Lab) -> None:
    def app(log: Capture, *, first: str = "ready", number: int = 0) -> None:
        second = query(BLOB, number or log.random.randrange(10_000, 99_999))
        script(*BEFORE, query(BLOB, first) if first else second, second, *AFTER)(log)

    summary = lab.compare(runs(app), play(app, 9, first="", number=812)).items[0].summary
    assert summary == f"RegQueryValue {BLOB}: Data is never ready, only 812."
