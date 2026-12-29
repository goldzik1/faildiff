"""Runs from another machine, account, folder or build. All logs are SYNTHETIC."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from conftest import Lab, quickly
from faildiff.aliases import Renamer, find_aliases
from faildiff.report.content import Report
from synth import MORNING, PC, SECOND, VM, Capture, Machine, play, reads, runs, script

BEFORE, AFTER = reads(20, "before"), reads(20, "after")
LETTERS = str.maketrans("0123456789", "abcdefghij")


def conditions(report: Report) -> dict[str, tuple[list[str], list[str]]]:
    return {condition.name: (condition.good, condition.bad) for condition in report.conditions}


@pytest.mark.parametrize("csv", [False, True], ids=["PML", "CSV"])
@pytest.mark.parametrize("late", [1, 3], ids=["good", "bad"])
def test_log_that_begins_after_the_program_was_started(lab: Lab, late: int, csv: bool) -> None:
    """It does not show the environment. The other logs know what the profile and TEMP are called."""
    profile = r"C:\Users\kim.CORP"

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        names = [rf"{profile}\state.json", r"D:\Temp\acme.cache", rf"C:\ProgramData\Acme\{log.machine.computer}.lic"]
        steps = [("CreateFile", name) for name in names]
        last = ("CreateFile", rf"{profile}\data.db", result)
        script(*steps, *BEFORE, last, environment={"USERPROFILE": profile, "TEMP": r"D:\Temp"})(log)

    def compare(result: str) -> Report:
        logs = [*runs(app), play(app, 9, result=result)]
        first = next(i for i, event in enumerate(logs[late].writer.events) if event.path.endswith("state.json"))
        del logs[late].writer.events[4:first]
        paths = lab.save(logs, csv=csv, without=["User"])
        return lab.compare(paths[:3], paths[3])

    assert {item.operation for item in compare("SUCCESS").items} <= {"Load Image"}
    main = compare("ACCESS DENIED").items[0]
    assert (main.path, main.kind) == (rf"{profile}\data.db", "RESULT_CHANGED")


def test_same_work_on_another_computer(lab: Lab) -> None:
    """Profile, TEMP, account ID and computer name differ. The program does the same."""

    def app(log: Capture) -> None:
        on = log.machine
        steps = [
            ("CreateFile", rf"{on.temp}\acme.cache"),
            ("CreateFile", rf"{on.profile}\AppData\Roaming\Acme\state.json"),
            ("RegOpenKey", rf"HKU\{on.sid}\Software\Acme"),
            ("CreateFile", rf"C:\ProgramData\Acme\{on.computer}.lic"),
        ]
        script(*BEFORE, *steps, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, on=VM))
    assert report.differences == 0
    found = conditions(report)
    assert found["Computer"] == (["SYNTH-PC"], ["SYNTH-VM"])
    assert found["Windows"] == (["Windows 10.0.26100"], ["Windows 10.0.19045"])
    assert found["User"] == (["SYNTH-PC\\kim"], ["SYNTH-VM\\lee"])


def test_windows_sandbox(lab: Lab) -> None:
    """Procmon shows the DLLs of Windows under another name there. It is no difference, and they are not the caller."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        script(*BEFORE, ("RegQueryValue", r"HKLM\Software\Acme\Edition", result), *AFTER)(log)

    sandbox = Machine("SYNTH-SANDBOX", "WDAGUtilityAccount", "S-1-5-21-1212-3434-5656-504", is_sandbox=True)
    assert lab.compare(runs(app), play(app, 8, on=sandbox)).differences == 0
    report = lab.compare(runs(app), play(app, 9, on=sandbox, result="NAME NOT FOUND"))
    assert report.differences == 1
    assert report.items[0].bad
    assert report.items[0].bad.called_from[0] == "app.exe+0x1000"


def test_other_integrity_level_is_named(lab: Lab) -> None:
    """User against administrator. faildiff cannot tell which of the denials matters, but it says why they are there."""

    def app(log: Capture) -> None:
        denied = log.machine.integrity == "Low"
        keys = [("RegOpenKey", rf"HKLM\Software\{i}", "ACCESS DENIED" if denied else "SUCCESS") for i in range(10)]
        target = ("CreateFile", r"C:\Acme\db.sqlite", "ACCESS DENIED" if denied else "SUCCESS")
        script(*keys, *BEFORE, target, *([] if denied else AFTER), status=int(denied))(log)

    report = lab.compare(runs(app), play(app, 9, on=replace(PC, integrity="Low")))
    assert conditions(report)["Integrity"] == (["Medium"], ["Low"])
    assert report.items[0].path == r"C:\Acme\db.sqlite"


@pytest.mark.parametrize(
    ("good", "bad"),
    [(["--fast", "--fast", "--safe"], ["--debug"]), (["--fast"] * 3, ["--debug", "--fast"])],
    ids=["good runs do not agree", "a bad run has it too"],
)
def test_condition_that_does_not_separate_the_runs_is_not_listed(lab: Lab, good: list[str], bad: list[str]) -> None:
    def logs(arguments: list[str], first: int) -> list[Capture]:
        return [play(script(*BEFORE, arguments=text), seed) for seed, text in enumerate(arguments, first)]

    assert "Arguments" not in conditions(lab.compare(logs(good, 1), logs(bad, 8)))


def test_sentence_names_what_the_bad_run_asked_for(lab: Lab) -> None:
    """Good runs open the file of 2024, and nothing is wrong with that one."""

    def app(log: Capture, *, year: int = 2024, end: Sequence[tuple[str, str]] = AFTER) -> None:
        script(*BEFORE, ("CreateFile", rf"C:\Acme\{year}.db", "SUCCESS" if end else "NAME NOT FOUND"), *end)(log)

    main = lab.compare(runs(app), play(app, 9, year=2025, end=[])).items[0]
    assert main.summary == r"CreateFile C:\Acme\2025.db returns NAME NOT FOUND instead of SUCCESS."
    assert main.good and main.bad
    assert (main.path, main.good.path, main.bad.path) == (r"C:\Acme\2025.db", r"C:\Acme\2024.db", r"C:\Acme\2025.db")


def test_early_changes_lose_their_bonus_when_machines_differ(lab: Lab) -> None:
    """On one machine, a change long before the failure is a suspect. On another machine it is expected."""

    def app(log: Capture, *, other: bool = False) -> None:
        early = ("RegQueryValue", r"HKLM\System\Locale", "NAME NOT FOUND" if other else "SUCCESS")
        check = (
            "RegOpenKey",
            r"HKLM\Software\Oracle\VirtualBox Guest Additions",
            *([] if other else ["NAME NOT FOUND"]),
        )
        script(early, *reads(60), check, *([] if other else AFTER))(log)

    report = lab.compare(runs(app), play(app, 9, on=VM, other=True))
    assert report.items[0].path.endswith("VirtualBox Guest Additions")


@pytest.mark.parametrize("name", ["Computer", "User"])
def test_good_runs_from_two_computers_or_accounts(lab: Lab, name: str) -> None:
    """They do not teach what a third one changes, so it is a condition and early changes are expected."""
    names = "one", "two", "three"
    first, second, third = (replace(PC, computer=n) if name == "Computer" else replace(PC, user=n) for n in names)

    def app(log: Capture, *, theme: str = "light") -> None:
        early = ("RegQueryValue", r"HKLM\Software\Vendor\Theme", {"Type": "REG_SZ", "Data": theme})
        script(early, *reads(60), *(AFTER if theme == "light" else []))(log)

    good = [play(app, 1, on=first), play(app, 2, on=second), play(app, 3, on=first)]
    report = lab.compare(good, play(app, 9, on=third, theme="dark"))
    known, new = conditions(report)[name]
    assert (len(known), len(new)) == (2, 1)
    assert "divergence" not in report.items[0].points
    assert report.items[0].confidence == "medium"


@pytest.mark.parametrize("name", ["Windows", "Integrity", "Program build", "Architecture"])
def test_what_else_makes_early_changes_expected(lab: Lab, name: str) -> None:
    """The good runs differ in it as well, except for the architecture, of which there are only two."""
    machines = {
        "Windows": [replace(PC, build=build) for build in (19045, 22631, 26100)],
        "Integrity": [replace(PC, integrity=level) for level in ("Medium", "High", "Low")],
    }.get(name, [PC] * 3)
    versions = ("1.0", "1.1", "1.2") if name == "Program build" else ("1.0",) * 3

    def app(log: Capture, *, version: str, theme: str = "light", is_64bit: bool = True) -> None:
        early = ("RegQueryValue", r"HKLM\Software\Vendor\Theme", {"Type": "REG_SZ", "Data": theme})
        rest = AFTER if theme == "light" else []
        script(early, *reads(60), *rest, version=version, is_64bit=is_64bit)(log)

    good = [play(app, seed, on=machines[n], version=versions[n]) for seed, n in ((1, 0), (2, 1), (3, 0))]
    bad = play(app, 9, on=machines[2], version=versions[2], theme="dark", is_64bit=name != "Architecture")
    report = lab.compare(good, bad)
    known, new = conditions(report)[name]
    assert (len(known), len(new)) == (1 if name == "Architecture" else 2, 1)
    assert "divergence" not in report.items[0].points


@pytest.mark.parametrize(
    ("condition", "on", "options", "expected"),
    [
        ("nothing", PC, {}, 17),
        ("Windows", replace(PC, build=22631), {}, 0),
        ("User", replace(PC, user="lee"), {}, 0),
        ("Integrity", replace(PC, integrity="High"), {}, 0),
        ("Program build", PC, {"version": "2.0.0.0"}, 0),
        ("Architecture", PC, {"is_64bit": False}, 0),
    ],
)
def test_change_long_before_the_runs_part(
    lab: Lab, condition: str, on: Machine, options: dict[str, Any], expected: int
) -> None:
    """It is a suspect as long as the runs have all of this in common. Otherwise such a change is to be expected."""
    good = script(("CreateFile", r"C:\Acme\mode.cfg"), *reads(60), *AFTER)
    bad = script(("CreateFile", r"C:\Acme\mode.cfg", "ACCESS DENIED"), *reads(60), **options)
    report = lab.compare(runs(good), play(bad, 9, on=on))
    assert list(conditions(report)) == ([] if condition == "nothing" else [condition])
    early = next(item for item in report.items if item.path == r"C:\Acme\mode.cfg")
    assert early.points.get("divergence", 0) == expected


def test_program_in_another_folder_under_another_name(lab: Lab) -> None:
    def app(log: Capture, *, image: str) -> None:
        folder = image.rpartition("\\")[0]
        script(*BEFORE, ("CreateFile", image), ("CreateFile", rf"{folder}\payload.bin"), *AFTER, image=image)(log)

    good = runs(app, image=r"C:\Users\kim\Desktop\3f2a9c.exe")
    bad = play(app, 9, image=r"C:\mal\sample.exe")
    report = lab.compare(good, bad, process='*.exe"')
    assert report.differences == 0
    assert conditions(report)["Program path"] == ([r"C:\Users\kim\Desktop\3f2a9c.exe"], [r"C:\mal\sample.exe"])


@pytest.mark.parametrize("folder", ["C:", r"C:\Windows\System32"])
def test_program_that_shares_its_folder_with_others(lab: Lab, folder: str) -> None:
    """The root of a drive and Windows itself are no folder of its own, so nothing but the program itself has moved."""
    steps = [*BEFORE, ("CreateFile", r"C:\Windows\win.ini"), *AFTER]
    good, bad = (script(*steps, image=rf"{place}\app.exe") for place in (folder, r"D:\Tools"))
    report = lab.compare(runs(good), play(bad, 9))
    assert (report.differences, [item.operation for item in report.items]) == (2, ["Load Image"])  # app.exe itself
    assert conditions(report)["Program path"] == ([rf"{folder}\app.exe"], [r"D:\Tools\app.exe"])


def test_folder_named_after_a_version(lab: Lab) -> None:
    """Ten files in 1.2.0 against the same ten in 1.3.0, one of which is missing."""

    def app(log: Capture, *, version: str = "1.2.0", missing: int = -1) -> None:
        files = [
            ("CreateFile", rf"C:\Vendor\{version}\{n}.dll", "NAME NOT FOUND" if n == missing else "SUCCESS")
            for n in range(10)
        ]
        script(*BEFORE, *files, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, version="1.3.0", missing=9))
    assert report.differences == 1
    main = report.items[0]
    assert main.good and main.bad
    assert (main.good.path, main.bad.path) == (r"C:\Vendor\1.2.0\9.dll", r"C:\Vendor\1.3.0\9.dll")
    assert conditions(report)["Name in 10 paths"] == ([r"C:\Vendor\1.2.0"], [r"C:\Vendor\1.3.0"])


def test_folder_with_the_same_content_counts_more_than_a_similar_one() -> None:
    good = [r"C:\Acme\1.2\a.dll", r"C:\Acme\1.2\b.dll"]
    bad = [r"C:\Acme\1.3\a.dll", r"C:\Acme\1.4\a.dll", r"C:\Acme\1.4\b.dll"]
    assert [(alias.good, alias.bad) for alias in find_aliases(good, good, bad)] == [(r"C:\Acme\1.2", r"C:\Acme\1.4")]


@pytest.mark.parametrize("is_equal", [True, False])
def test_thousands_of_folders_with_other_numbers(is_equal: bool) -> None:
    """A program works through a batch of orders, and the next day through another one. Only equal ones are paired."""

    def orders(first: int) -> list[str]:
        words = [str(number if is_equal else first + number).translate(LETTERS) for number in range(3000)]
        names = [("header.xml", "lines.xml", f"{word}.pdf") for word in words]
        return [rf"C:\Orders\{first + number}\{name}" for number in range(3000) for name in names[number]]

    with quickly(10):
        aliases = find_aliases(orders(10_000), orders(10_000), orders(70_000))
        expected = [(rf"C:\Orders\{10_000 + number}", rf"C:\Orders\{70_000 + number}") for number in range(3000)]
        assert [(alias.good, alias.bad) for alias in aliases] == (expected if is_equal else [])


def test_text_that_wants_to_be_in_the_way_of_another_name() -> None:
    """One renamed folder is enough to look for its name everywhere, and a crafted log can offer thousands of places."""
    folder = r"c:\d" + "\\" + "k," * 4000
    renamer = Renamer({f"{folder}2222": f"{folder}1111"}, str)
    with quickly(15):
        assert renamer.in_text("c:\\" * 200_000) == "c:\\" * 200_000
        assert renamer("c:\\e" + "\\" * 900_000) == "c:\\e" + "\\" * 900_000
    assert renamer(rf"{folder}2222\x\y.txt") == rf"{folder}1111\x\y.txt"


def test_path_of_backslashes_beside_a_renamed_folder(lab: Lab) -> None:
    """It is longer than Windows allows, but a CSV file can have it."""

    def app(folder: str, seed: int) -> Path:
        steps = script(*BEFORE, ("CreateFile", rf"C:\Acme\{folder}\a\b.txt"), ("CreateFile", r"C:\e\LONG"))
        [path] = lab.save([play(steps, seed)], csv=True)
        path.write_text(path.read_text("utf-8-sig").replace("LONG", "\\" * 900_000), "utf-8-sig")
        return path

    good, bad = [app("srv1111", seed) for seed in (1, 2, 3)], app("srv2222", 9)
    with quickly(15):
        report = lab.compare(good, bad)
    assert list(conditions(report).values()) == [([r"C:\Acme\srv1111"], [r"C:\Acme\srv2222"])]


def test_other_name_of_the_same_form_is_shown_as_recorded(lab: Lab) -> None:
    """Both count as the same file, because the number may mean anything. The report has to say so."""

    def app(log: Capture, *, profile: int = 1001) -> None:
        script(*BEFORE, ("CreateFile", rf"C:\Acme\Profile_{profile}.json"), *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, profile=2002))
    assert report.differences == 0
    assert report.headline == "No difference found apart from the conditions listed below."
    assert conditions(report) == {"Name in 1 path": ([r"C:\Acme\Profile_1001.json"], [r"C:\Acme\Profile_2002.json"])}


def test_other_name_in_two_bad_runs_is_listed_once(lab: Lab) -> None:
    good, bad = (script(*BEFORE, ("CreateFile", rf"C:\Acme\report-{year}.xlsx"), *AFTER) for year in (2024, 2025))
    report = lab.compare(runs(good), [play(bad, 8), play(bad, 9)])
    assert (report.differences, len(report.conditions)) == (0, 1)


def test_name_that_only_some_good_runs_use_stands_for_itself(lab: Lab) -> None:
    """The new file is no other name for the one that two of the good runs read."""
    old, new = (script(*BEFORE, ("CreateFile", rf"C:\Acme\report-v{version}.xlsx"), *AFTER) for version in (2, 3))
    report = lab.compare([play(old, 1), play(old, 2), play(script(*BEFORE, *AFTER), 3)], play(new, 9))
    assert [(item.kind, item.path) for item in report.items] == [("NEW", r"C:\Acme\report-v3.xlsx")]
    assert report.conditions == []


def test_file_that_was_edited_before_the_bad_run(lab: Lab) -> None:
    """The size is the same. Only the time of the last change tells."""
    first, second = 133_965_440_000_000_000, 133_999_136_000_000_000

    def app(log: Capture, *, changed: int = first, **other: object) -> None:
        asks: list[tuple[Any, ...]] = []
        for path, time in (
            (r"C:\Acme\Settings.ini", changed),
            (r"C:\Acme\app.log", log.clock),
            (r"C:\Windows\win.ini", first),
        ):
            details = {"LastWriteTime": time, "EndOfFile": 120}
            asks += [("CreateFile", path), ("QueryNetworkOpenInformationFile", path, details)]
        script(*BEFORE, *asks, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, changed=second))
    assert report.differences == 0
    assert conditions(report) == {
        r"Last change of C:\Acme\Settings.ini": (["2025-07-09 14:13:20 UTC"], ["2025-08-17 14:13:20 UTC"])
    }
    # With one good run every log file would look like that, and on another computer every file.
    assert conditions(lab.compare(runs(app, 1), play(app, 9, changed=second))) == {}
    assert not any(name.startswith("Last") for name in conditions(lab.compare(runs(app), play(app, 9, on=VM))))


def test_last_change_of_one_of_many_numbered_files(lab: Lab) -> None:
    day = 864_000_000_000

    def app(log: Capture, *, count: int = 6, edited: int = 0) -> None:
        asks = []
        for number in range(1001, 1001 + count):
            time = 133_965_440_000_000_000 + (number + 30 * (number == edited)) * day
            asks.append(("QueryNetworkOpenInformationFile", rf"C:\Photos\{number}.jpg", {"LastWriteTime": time}))
        script(*BEFORE, *asks)(log)

    found = conditions(lab.compare(runs(app), play(app, 9, edited=1002)))
    assert list(found) == [r"Last change of C:\Photos\1002.jpg"]
    # A run that stops after three of them does not make the others younger.
    assert conditions(lab.compare(runs(app), play(app, 9, count=3))) == {}
    # CSV has the time as Windows shows it, PML as a number.
    assert conditions(lab.compare(runs(app), lab.save([play(app, 9)], csv=True)[0])) == {}


@pytest.mark.parametrize(("good", "bad"), [("500", "100"), ("5000", "1000"), ("2025-06-01", "2025-06-02")])
def test_number_that_all_good_runs_share(lab: Lab, good: str, bad: str) -> None:
    """A random number is no condition. If all good runs have the same one, it is not random."""

    def app(log: Capture, *, limit: str) -> None:
        settings = {"ACME_LIMIT": limit, "ACME_SESSION": str(log.random.randrange(10_000, 99_999))}
        script(*BEFORE, arguments=f"--limit {limit} --session {settings['ACME_SESSION']}", environment=settings)(log)

    found = conditions(lab.compare(runs(app, limit=good), play(app, 9, limit=bad)))
    assert list(found) == ["Arguments", "Environment variable ACME_LIMIT"]
    assert found["Environment variable ACME_LIMIT"] == ([good], [bad])
    assert conditions(lab.compare(runs(app, limit=good), play(app, 9, limit=good))) == {}


def test_argument_that_only_one_side_has(lab: Lab) -> None:
    report = lab.compare(runs(script(*BEFORE)), play(script(*BEFORE, arguments="--safe-mode"), 9))
    assert conditions(report) == {"Arguments": (["(none)"], ["--safe-mode"])}


def test_day_processors_and_current_directory(lab: Lab) -> None:
    good = script(*BEFORE)
    bad = play(script(*BEFORE, directory="C:\\Users\\kim\\"), 9, begin=MORNING + 86_400 * SECOND)
    bad.writer.cpus = 2
    assert conditions(lab.compare(runs(good), bad)) == {
        "Processors": (["8"], ["2"]),
        "Date": (["2025-08-18 UTC"], ["2025-08-19 UTC"]),
        "Current directory": ([r"C:\Acme"], [r"C:\Users\kim"]),
    }


def test_empty_variable_is_not_a_missing_one(lab: Lab) -> None:
    good, bad = script(*BEFORE, environment={"MODE": ""}), script(*BEFORE)
    report = lab.compare(runs(good), play(bad, 9))
    assert conditions(report) == {"Environment variable MODE": (["(empty)"], ["(not set)"])}


def test_column_that_one_log_lacks_is_no_condition(lab: Lab) -> None:
    app = script(*BEFORE, arguments="--fast", environment={"MODE": "fast"})
    good = lab.save(runs(app), csv=True)
    bad = lab.save([play(app, 9)], csv=True, without=["Architecture", "Command Line", "Detail"])
    assert conditions(lab.compare(good, bad)) == {}


def test_identifier_of_the_machine(lab: Lab) -> None:
    """A network card has a GUID that never changes on one machine, so it looks like a constant."""

    def app(log: Capture, *, card: str) -> None:
        script(*BEFORE, ("RegOpenKey", rf"HKLM\System\Tcpip\Interfaces\{{{card}}}"), *AFTER)(log)

    good = runs(app, card="11111111-2222-3333-4444-555555555555")
    bad = play(app, 9, on=VM, card="99999999-8888-7777-6666-555555555555")
    report = lab.compare(good, bad)
    assert report.differences == 0
    assert "Name in 1 path" in conditions(report)


def test_day_in_a_file_name(lab: Lab) -> None:
    """All good runs are from one day, so the date looks like a part of the name."""

    def app(log: Capture, *, day: str) -> None:
        script(*BEFORE, ("WriteFile", rf"C:\Acme\logs\app_{day}.log"), *AFTER)(log)

    assert lab.compare(runs(app, day="20261210"), play(app, 9, day="20261211")).differences == 0


@pytest.mark.parametrize("csv", [False, True], ids=["PML", "CSV"])
@pytest.mark.parametrize("form", ["202612{day}_{time}", "2026-12-{day}-{number}", "{day}.12.2026 {time}"])
def test_time_stamp_from_another_day(lab: Lab, form: str, csv: bool) -> None:
    """The good runs have the day in common, because one was made right after the other. That says nothing."""

    def app(log: Capture, *, day: int = 27, goes_on: bool = True) -> None:
        time = "".join(str(log.random.randrange(10, limit)) for limit in (24, 60, 60))
        file = rf"C:\Acme\logs\run {form.format(day=day, time=time, number=log.random.randrange(100, 30_000))}.log"
        program = log.start()
        for operation, path in (*BEFORE, ("CreateFile", file), ("WriteFile", file)):
            program.main.do(operation, path)
        program.main.do("QueryDirectory", r"C:\Acme\logs", names=["readme.txt", file.rpartition("\\")[2]])
        program.main.do("RegSetValue", r"HKCU\Software\Acme\Last log", Type="REG_SZ", Data=file)
        viewer = log.start(r"C:\Acme\viewer.exe", f'--open "{file}"', by=program)
        viewer.main.do("ReadFile", r"C:\Acme\viewer.ini")
        viewer.exit()
        for operation, path in AFTER if goes_on else ():
            program.main.do(operation, path)
        program.exit()

    *good, calm, stops = lab.save([*runs(app), play(app, 8, day=28), play(app, 9, day=28, goes_on=False)], csv=csv)
    assert lab.compare(good, calm).differences == 0
    assert lab.compare(good, stops).items[0].path == AFTER[0][1]


def test_number_behind_a_date_that_all_runs_have(lab: Lab) -> None:
    """These are the parts of one release. They do not get mixed up although each name has the form of a time stamp."""
    parts = [rf"C:\Acme\cache\release_20261201_{number:04}.bin" for number in range(1, 5)]

    def app(log: Capture, *, without: str = "") -> None:
        script(*BEFORE, *(("ReadFile", part) for part in parts if part != without), *AFTER)(log)

    assert lab.compare(runs(app), play(app, 8)).differences == 0
    report = lab.compare(runs(app), play(app, 9, without=parts[2]))
    assert [(item.kind, item.path) for item in report.items] == [("MISSING", parts[2])]


@pytest.mark.parametrize("folder", ["1.3.0", "2026-12-28"], ids=["version", "day"])
@pytest.mark.parametrize("length", [8, 14], ids=["usual", "unusual"])
def test_random_names_below_a_folder_with_another_name(lab: Lab, folder: str, length: int) -> None:
    """The names of the good runs have a pattern. It holds for the same folder of the other version as well."""

    def app(log: Capture, *, folder: str, length: int = 8) -> None:
        home = rf"C:\Program Files\Acme\{folder}"
        name = "".join(log.random.choices("ABCDEF0123456789", k=length)) + "X7.tmp"
        files = [("CreateFile", rf"{home}\{letter}.dll") for letter in "abcd"]
        cache = ("QueryDirectory", rf"{home}\cache", {"names": ["index.db", name]})
        script(*BEFORE, *files, ("CreateFile", rf"{home}\cache\{name}", {"at": 0x1700}), cache, *AFTER)(log)

    good = runs(app, folder={"1.3.0": "1.2.0"}.get(folder, "2026-12-27"))
    report = lab.compare(good, play(app, 9, folder=folder, length=length))
    assert (report.differences, list(conditions(report))) == (0, ["Name in 5 paths"])


def test_another_class_id_is_another_object(lab: Lab) -> None:
    """Under CLSID a GUID names a public class. Pairing two of them would hide the difference."""

    def app(log: Capture, *, clsid: str) -> None:
        script(*BEFORE, ("RegOpenKey", rf"HKCR\CLSID\{{{clsid}}}\LocalServer32"), *AFTER)(log)

    good = runs(app, clsid="11111111-2222-3333-4444-555555555555")
    bad = play(app, 9, clsid="99999999-8888-7777-6666-555555555555")
    assert lab.compare(good, bad).differences == 2


@pytest.mark.parametrize(
    ("good", "bad"),
    [
        (["build1001"], ["build1002", "build1003"]),
        ([r"disk1\red.txt", r"disk1\green.txt"], [r"disk2\salt.txt", r"disk2\sugar.txt"]),
        ([r"4711001\red.txt", r"4711001\green.txt"], [r"4711002\salt.txt", r"4711002\sugar.txt"]),
    ],
    ids=["two candidates", "other files, any number", "other files, a number like an ID"],
)
def test_names_of_one_form_can_be_different_things(lab: Lab, good: list[str], bad: list[str]) -> None:
    """Taking them for one place would hide what is missing and new there."""

    def app(log: Capture, *, names: list[str]) -> None:
        script(*BEFORE, *(("CreateFile", rf"C:\Data\{name}") for name in names), *AFTER)(log)

    report = lab.compare(runs(app, names=good), play(app, 9, names=bad))
    assert report.differences == len(good) + len(bad)
    assert conditions(report) == {}


@pytest.mark.parametrize(
    ("good", "bad", "files", "differences", "pairs"),
    [
        (["v1"], ["v2", "v3"], ("red", "green", "blue", "grey"), 4, 1),
        (["v1", "v2"], ["v3"], ("red", "green", "blue", "grey"), 4, 1),
        (["v1"], ["v2"], ("red", "green", "blue", "pink"), 2, 1),
        (["v1"], ["v2"], ("red", "salt", "sugar", "milk"), 8, 0),
    ],
    ids=["two new folders", "two old folders", "one other file", "three other files"],
)
def test_folders_with_a_number_need_the_same_content(
    lab: Lab, good: list[str], bad: list[str], files: tuple[str, ...], differences: int, pairs: int
) -> None:
    """The number may be a version, or the folders are different things. What is in them tells."""

    def app(log: Capture, *, folders: list[str], files: tuple[str, ...]) -> None:
        paths = [rf"C:\Data\{folder}\{name}.txt" for folder in folders for name in files]
        script(*BEFORE, *(("CreateFile", path) for path in paths), *AFTER)(log)

    logs = runs(app, folders=good, files=("red", "green", "blue", "grey"))
    report = lab.compare(logs, play(app, 9, folders=bad, files=files))
    assert (report.differences, len(report.conditions)) == (differences, pairs)


@pytest.mark.parametrize("other", [replace(PC, user="acme"), replace(PC, computer="ACME")], ids=["account", "computer"])
def test_name_that_is_also_the_folder_of_the_program(lab: Lab, other: Machine) -> None:
    """Only the bad run has an account or a computer called Acme. The folder C:\\Acme is the same in all runs."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        own = ("CreateFile", rf"{log.machine.profile}\Documents\letter.txt")
        last = ("CreateFile", r"C:\Acme\backup.log", result)
        script(*BEFORE, own, ("RegOpenKey", r"HKLM\Software\Acme"), last)(log)

    report = lab.compare(runs(app), play(app, 9, on=other, result="ACCESS DENIED"))
    assert [item.summary for item in report.items] == [
        r"CreateFile C:\Acme\backup.log returns ACCESS DENIED instead of SUCCESS."
    ]
    assert not {"Program path", "Current directory"} & conditions(report).keys()


def test_name_that_is_also_a_value_of_the_program(lab: Lab) -> None:
    """The report would say that the data is build instead of build."""

    def app(log: Capture) -> None:
        kind = (
            "RegQueryValue",
            r"HKLM\Software\Acme\Kind",
            "SUCCESS",
            {"Type": "REG_SZ", "Length": 12, "Data": "build"},
        )
        script(*BEFORE, kind, *AFTER, arguments="--kind build")(log)

    assert lab.compare(runs(app), play(app, 9, on=replace(PC, user="build"))).differences == 0


def test_account_that_is_part_of_the_name_of_a_server(lab: Lab) -> None:
    """All runs open a file on KIM-PC. One of them is from this computer, where Kim works."""

    def app(log: Capture) -> None:
        script(*BEFORE, ("CreateFile", r"\\KIM-PC\share\settings.ini"), *AFTER)(log)

    good = [play(app, seed, on=Machine("SRV-2", "bob")) for seed in (1, 2, 3)]
    assert lab.compare(good, play(app, 9, on=Machine("KIM-PC", "kim"))).differences == 0


def test_log_that_does_not_show_its_own_account(lab: Lab) -> None:
    """Its paths have the name all the same. That does not make a word of it."""

    def app(log: Capture) -> None:
        name = log.machine.user
        own = ("CreateFile", rf"C:\ProgramData\Acme\{name}.dat")
        script(*BEFORE, own, *AFTER, environment={"USERNAME": name})(log)

    logs = [*runs(app), play(app, 9, on=VM)]
    first = next(i for i, event in enumerate(logs[1].writer.events) if event.path == BEFORE[0][1])
    del logs[1].writer.events[4:first]
    paths = lab.save(logs, csv=True, without=["User"])
    assert {item.operation for item in lab.compare(paths[:3], paths[3]).items} <= {"Load Image"}


@pytest.mark.parametrize("process", [0, 1], ids=["another program", "the program"])
def test_account_whose_name_is_not_known(lab: Lab, process: int) -> None:
    """Procmon writes the ID of the account then, which also occurs in paths."""

    def app(log: Capture) -> None:
        script(*BEFORE, ("RegOpenKey", rf"HKLM\Software\Vendor\{PC.sid}\Settings"), *AFTER)(log)

    bad = play(app, 9)
    bad.writer.processes[process] = replace(bad.writer.processes[process], user=PC.sid)
    report = lab.compare(runs(app), bad)
    assert (report.differences, report.conditions) == (0, [])


def test_common_word_as_account_name(lab: Lab) -> None:
    """An account called "test" must not turn every other "test" into a placeholder."""

    def app(log: Capture) -> None:
        script(*BEFORE, ("CreateFile", r"C:\ProgramData\test\admin.dat"), *AFTER)(log)

    good = runs(app, on=Machine(user="test"))
    assert lab.compare(good, play(app, 9, on=Machine(user="admin"))).differences == 0


def test_other_build_is_named_and_call_sites_are_not_mixed_up(lab: Lab) -> None:
    """Same version and time stamp, other size: a reproducible build of changed code."""

    def app(log: Capture, *, shift: int = 0, size: int = 0xE5000) -> None:
        steps = [(operation, path, {"at": 0x2000 + shift}) for operation, path in BEFORE]
        script(*steps, version="", size=size)(log)

    report = lab.compare(runs(app), play(app, 9, shift=0x40, size=0xCC000))
    assert report.differences == 0
    assert "Program build" in conditions(report)


@pytest.mark.parametrize("change", [{"version": "2.0.0.0"}, {"size": 0x41000}, {"timestamp": 0x66000001}])
def test_what_tells_another_build(lab: Lab, change: dict[str, Any]) -> None:
    """The program is no DLL, so it is named once."""
    report = lab.compare(runs(script(*BEFORE)), play(script(*BEFORE, **change), 9))
    assert list(conditions(report)) == ["Program build"]


def test_32_bit_build_does_the_same_in_other_folders(lab: Lab) -> None:
    """Windows redirects it. The report names the architecture instead of three differences."""

    def app(log: Capture, *, is_64bit: bool = True) -> None:
        system, node, programs = (
            ("System32", "", "Program Files") if is_64bit else ("SysWOW64", r"\WOW6432Node", "Program Files (x86)")
        )
        steps = [
            ("CreateFile", rf"C:\Windows\{system}\acme.dll"),
            ("RegOpenKey", rf"HKLM\Software{node}\Acme"),
            ("CreateFile", rf"C:\{programs}\Acme\data.bin"),
        ]
        script(*BEFORE, *steps, *AFTER, is_64bit=is_64bit)(log)

    report = lab.compare(runs(app), play(app, 9, is_64bit=False))
    assert report.differences == 0
    assert conditions(report) == {"Architecture": (["64-bit"], ["32-bit"])}


@pytest.mark.parametrize(
    ("good", "bad"),
    [
        (r"C:\Windows\System32\acme.dll", r"C:\Windows\SysWOW64\acme.dll"),
        (r"C:\Program Files\Acme\acme.ini", r"C:\Program Files (x86)\Acme\acme.ini"),
    ],
)
def test_other_folder_counts_when_the_build_is_the_same(lab: Lab, good: str, bad: str) -> None:
    logs = runs(script(*BEFORE, ("CreateFile", good), *AFTER))
    report = lab.compare(logs, play(script(*BEFORE, ("CreateFile", bad), *AFTER), 9))
    assert (report.differences, report.items[0].path) == (2, good)
    assert report.conditions == []


def test_dll_of_another_build_is_named(lab: Lab) -> None:
    """An update between the runs. Its own DLLs are listed, those of Windows only counted."""

    def app(log: Capture, *, version: str = "2.0") -> None:
        process = log.start()
        for path in (r"C:\Acme\engine.dll", *(rf"C:\Windows\System32\{name}.dll" for name in ("gdi32", "user32"))):
            module = process.load(path, version=version)
            process.main.do("Load Image", path, Image_Base=module.base, Image_Size=module.size)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, version="3.0"))
    assert report.differences == 0
    good, bad = conditions(report)[r"Build of C:\Acme\engine.dll"]
    assert "version 2.0" in good[0]
    assert "version 3.0" in bad[0]
    assert conditions(report)["Windows DLLs"][0] == ["2 files"]


@pytest.mark.parametrize("place", ["listing", "registry", "command line", "command line without quotes"])
def test_other_version_folder_in_an_answer(lab: Lab, place: str) -> None:
    """The name of the folder is a condition. That the same name occurs in some data is no difference either."""

    def app(log: Capture, *, version: str = "1.2.0") -> None:
        parent = r"C:\Program Files\Acme"
        home = rf"{parent}\{version}"
        answers: dict[str, list[tuple[Any, ...]]] = {
            "listing": [("QueryDirectory", parent, {"names": [version, "readme.txt"]})],
            "registry": [("RegQueryValue", r"HKLM\Software\Acme\Home", {"Type": "REG_SZ", "Data": home})],
        }
        asks = answers.get(place, [])
        files = [("CreateFile", rf"{home}\{name}.dll") for name in "abcd"]
        script(*BEFORE, *asks, *files, *AFTER, status=None)(log)
        if not asks:
            line = f'--home "{home}" --log="{home}\\app.log"'
            line = line.replace('"', "") if place.endswith("without quotes") else line
            log.start(r"C:\Acme\helper.exe", line, by=log.programs[1]).exit()

    report = lab.compare(runs(app), play(app, 9, version="1.3.0"))
    assert (report.differences, list(conditions(report))) == (0, ["Name in 4 paths"])


def test_only_five_dlls_of_another_build_are_named(lab: Lab) -> None:
    def app(log: Capture, *, version: str = "2.0") -> None:
        process = log.start()
        for number in range(7):
            module = process.load(rf"C:\Acme\plugin{number}.dll", version=version)
            process.main.do("Load Image", module.path, Image_Base=module.base, Image_Size=module.size)
        process.exit()

    found = conditions(lab.compare(runs(app), play(app, 9, version="3.0")))
    assert list(found) == [*(rf"Build of C:\Acme\plugin{number}.dll" for number in range(5)), "Builds of other DLLs"]
    assert found["Builds of other DLLs"] == (["2 more files"], ["in another build"])
