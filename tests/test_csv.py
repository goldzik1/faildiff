"""Reading CSV exports: missing columns, other regional settings, sorted rows. All files are SYNTHETIC."""

from __future__ import annotations

import csv
import re
from collections.abc import Callable
from pathlib import Path
from time import perf_counter

import pytest

from conftest import Lab
from faildiff.details import compared_fields
from faildiff.endings import endings_of
from faildiff.loading import load_runs
from faildiff.loading.csvlog import parse_detail
from faildiff.model import InputError, Run
from faildiff.scope import Selection
from programs import SETTINGS, acme
from synth import VM, Capture, play, reads, runs, script

BASIC = ("Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail")
Row = dict[str, str]


def rewrite(path: Path, change: Callable[[list[Row]], list[Row]]) -> Path:
    """Edit an export the way another PC or a spreadsheet would."""
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = change(list(csv.DictReader(stream)))
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, list(rows[0]), quoting=csv.QUOTE_ALL)
        writer.writeheader()
        writer.writerows(rows)
    return path


def only(columns: tuple[str, ...]) -> Callable[[list[Row]], list[Row]]:
    return lambda rows: [{name: row[name] for name in columns} for row in rows]


def load(path: Path) -> Run:
    return load_runs([path], Selection(("app.exe",)))[0]


def test_csv_and_pml_of_one_log_agree(lab: Lab) -> None:
    log = play(acme, 1)
    pml, exported = load(lab.save([log])[0]), load(lab.save([log], csv=True)[0])
    assert len(pml.events) == len(exported.events)
    for a, b in zip(pml.events, exported.events):
        assert (a.row, a.tid, a.operation, a.path, a.result) == (b.row, b.tid, b.operation, b.path, b.result)
        assert compared_fields(a) == compared_fields(b)
    names = [[run.processes[i].name for i in run.targets] for run in (pml, exported)]
    assert names == [["app.exe"], ["app.exe"]]


def test_default_columns_are_enough(lab: Lab) -> None:
    """Without thread IDs only the comparison of sets remains. That is less evidence, and the report says so."""
    good = [rewrite(path, only(BASIC)) for path in lab.save(runs(acme), csv=True)]
    bad = rewrite(lab.save([play(acme, 9, failure="config")], csv=True)[0], only(BASIC))
    report = lab.compare(good, bad)
    assert report.items[0].path == SETTINGS
    assert report.items[0].confidence == "medium"
    skipped = "no thread IDs (column TID), so the comparison of threads was skipped"
    assert [warning for warning in report.warnings if "TID" in warning] == [f"all logs: {skipped}"]
    assert report.items[0].bad and report.items[0].bad.tid is None
    assert lab.comparison and lab.comparison.analysis.sequences is None


def test_start_of_the_program_tells_what_the_default_columns_lack(lab: Lab) -> None:
    """They have neither the command line nor the path of the program. Its first events have both."""
    good = script(*reads(8), arguments="--fast")
    bad = script(*reads(8), arguments="--safe", image=r"D:\Tools\app.exe")
    logs = [rewrite(path, only(BASIC)) for path in lab.save([*runs(good), play(bad, 9)], csv=True)]
    conditions = {found.name: (found.good, found.bad) for found in lab.compare(logs[:3], logs[3]).conditions}
    assert conditions["Arguments"] == (["--fast"], ["--safe"])
    assert conditions["Program path"] == ([r"C:\Acme\app.exe"], [r"D:\Tools\app.exe"])


def test_remark_names_the_logs_it_is_about(lab: Lab) -> None:
    """One exporter left out a column, another one left out two."""
    good = lab.save(runs(acme, 2), csv=True) + lab.save([play(acme, 3)], csv=True, without=["Parent PID"])
    report = lab.compare(good, lab.save([play(acme, 9)], csv=True, without=["Parent PID", "TID"])[0])
    remarks = [warning.partition(", so ")[0] for warning in report.warnings if ": no " in warning]
    assert remarks == ["run3.csv, run9.csv: no Parent PID column", "run9.csv: no thread IDs (column TID)"]


def test_what_the_bad_run_does_after_a_step_that_comes_twice(lab: Lab) -> None:
    """Without threads the same step is the one with the same number. Good runs go on after the first one too."""
    twice = ("RegOpenKey", r"HKCU\Software\Acme")
    good = script(twice, *reads(8), twice, *reads(15, "after"))
    bad = script(twice, *reads(8), twice, ("CreateFile", r"C:\Acme\error.log"))
    logs = lab.save([*runs(good), play(bad, 9)], csv=True, without=["TID"])
    split = lab.compare(logs[:3], logs[3]).split
    assert split and split.instead
    assert split.instead.path == r"C:\Acme\error.log"


@pytest.mark.parametrize("source", ["Process Create", "Process Start", "Parent PID"])
def test_children_are_found_by_any_trace_of_their_parent(lab: Lab, source: str) -> None:
    """Its request to start them, their own first event, or the column. A filter can hide the first two."""

    def keep(rows: list[Row]) -> list[Row]:
        hidden = {"Process Create", "Process Start"} - {source}
        columns = (*BASIC, source) if source == "Parent PID" else BASIC
        return only(columns)([row for row in rows if row["Operation"] not in hidden])

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        parent = log.start()
        child = log.start(r"C:\Acme\helper.exe", by=parent)
        child.main.do("CreateFile", r"C:\Acme\data.db", result)
        child.exit()
        parent.exit()

    good = [rewrite(path, keep) for path in lab.save(runs(app), csv=True)]
    bad = rewrite(lab.save([play(app, 9, result="ACCESS DENIED")], csv=True)[0], keep)
    report = lab.compare(good, bad)
    assert [(item.process, item.path) for item in report.items] == [("app.exe > helper.exe", r"C:\Acme\data.db")]


@pytest.mark.parametrize(
    ("rows", "parent"),
    [
        (["helper 8 4 ReadFile", "app 4 2 ReadFile"], "app"),
        (["helper 8 4 Process Start", "app 4 2 ReadFile"], "app"),
        (["helper 8 4 ReadFile", "app 4 2 Process Start"], None),
        (["app 4 2 ReadFile", "helper 8 4 Process Start", "other 4 2 Process Start"], "app"),
        (["app 4 2 ReadFile", "other 4 2 Process Start", "helper 8 4 ReadFile"], "app"),
        (["other 4 2 ReadFile", "app 4 2 Process Start", "helper 8 4 Process Start"], "app"),
        (["helper 8 8 ReadFile"], None),
    ],
)
def test_parent_is_the_owner_of_the_pid_at_that_time(tmp_path: Path, rows: list[str], parent: str | None) -> None:
    """A child can act before its parent does. A PID can have other owners before and after the parent."""
    lines = ["Process Name,PID,Parent PID,Operation,Path,Result"]
    for row in rows:
        name, pid, parent_pid, operation = row.split(" ", 3)
        lines.append(f"{name},{pid},{parent_pid},{operation},C:\\a,SUCCESS")
    path = tmp_path / "log.csv"
    path.write_text("\n".join(lines))
    processes = load_runs([path], Selection(("*",)))[0].processes
    helper = next(process for process in processes if process.name == "helper")
    assert (None if helper.parent is None else processes[helper.parent].name) == parent


def test_parent_is_named_in_the_start_of_the_child(tmp_path: Path) -> None:
    """Without the column, and when the row in which the parent creates the child is not in the export."""
    path = tmp_path / "log.csv"
    start = 'helper.exe,8,Process Start,,SUCCESS,"Parent PID: 4, Command line: helper.exe"'
    path.write_text(f"Process Name,PID,Operation,Path,Result,Detail\napp.exe,4,ReadFile,C:\\a,SUCCESS,\n{start}")
    assert [process.parent for process in load(path).processes] == [None, 0]


def test_child_with_the_pid_of_its_grandparent(lab: Lab, tmp_path: Path) -> None:
    """The parent of app.exe ended before the capture, so by their PIDs the two seem to have started each other."""
    paths = [tmp_path / name for name in ("good.csv", "bad.csv")]
    for path, result in zip(paths, ("SUCCESS", "ACCESS DENIED")):
        rows = ("app.exe,4,8,ReadFile,C:\\a,SUCCESS", f"helper.exe,8,4,ReadFile,C:\\b,{result}")
        path.write_text("\n".join(("Process Name,PID,Parent PID,Operation,Path,Result", *rows)))
    report = lab.compare(paths[:1], paths[1])
    assert [(item.process, item.path) for item in report.items] == [("app.exe > helper.exe", "C:\\b")]


def test_child_that_acts_before_its_parent(lab: Lab) -> None:
    """Both were running when the capture began."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        parent = log.start()
        child = log.start(r"C:\Acme\helper.exe", by=parent)
        log.writer.events.clear()
        child.main.do("CreateFile", r"C:\Acme\data.db", result)
        parent.main.do("ReadFile", r"C:\Acme\part1.bin")

    bad = lab.save([play(app, 9, result="ACCESS DENIED")], csv=True)[0]
    report = lab.compare(lab.save(runs(app), csv=True), bad)
    assert [(item.process, item.path) for item in report.items] == [("app.exe > helper.exe", r"C:\Acme\data.db")]


def test_other_computer(lab: Lab) -> None:
    """No column names it, but the environment of the program does."""

    def app(log: Capture) -> None:
        script(*reads(5), ("CreateFile", rf"\\{log.machine.computer}\share\data.db"))(log)

    report = lab.compare(lab.save(runs(app), csv=True), lab.save([play(app, 9, on=VM)], csv=True)[0])
    assert report.differences == 0
    assert [(condition.name, condition.good, condition.bad) for condition in report.conditions] == [
        ("Computer", ["SYNTH-PC"], ["SYNTH-VM"]),
        ("User", [r"SYNTH-PC\kim"], [r"SYNTH-VM\lee"]),
    ]


@pytest.mark.parametrize(("csv", "name"), [(False, "Program build"), (True, "Program version")])
def test_old_version_against_a_new_one(lab: Lab, csv: bool, name: str) -> None:
    """The new version may not read the theme, which is no news. A CSV log can tell the version, but not the build."""

    def app(log: Capture, *, version: str = "1.4.0.0", works: bool = True) -> None:
        theme = ("RegQueryValue", r"HKCU\Software\Acme\Theme", "SUCCESS" if works else "ACCESS DENIED")
        server = ("RegQueryValue", r"HKCU\Software\Acme\Server", "SUCCESS" if works else "NAME NOT FOUND")
        script(theme, *reads(60), server, *(reads(30, "after") if works else ()), version=version)(log)

    *good, bad = lab.save([*runs(app), play(app, 9, version="2.0.0.0", works=False)], csv=csv)
    report = lab.compare(good, bad)
    assert [condition.name for condition in report.conditions] == [name]
    assert report.items[0].path == r"HKCU\Software\Acme\Server"
    assert lab.compare(runs(app), good[-1]).conditions == []


def test_listing_that_procmon_cut_is_not_compared(lab: Lab) -> None:
    """An export has the first names of a request. A listing takes several, and the first one has the pattern."""

    names = tuple(f"{number}.dll" for number in range(12))

    def app(log: Capture, *, many: tuple[str, ...] = names[1:], few: tuple[str, ...] = ("a.txt", "b.txt")) -> None:
        process = log.start()
        process.main.do("QueryDirectory", r"C:\Acme\many", Filter="*.dll", names=many[:1])
        process.main.do("QueryDirectory", r"C:\Acme\many", names=many[1:9])
        process.main.do("QueryDirectory", r"C:\Acme\many", names=many[9:])
        process.main.do("QueryDirectory", r"C:\Acme\few", names=few)
        process.exit()

    def cut(rows: list[Row]) -> list[Row]:
        return [row | {"Detail": re.sub(r", 7: .*", "", row["Detail"])} for row in rows]

    good = [rewrite(path, cut) for path in lab.save(runs(app), csv=True)]
    bad = rewrite(lab.save([play(app, 9, many=names, few=("a.txt",))], csv=True)[0], cut)
    report = lab.compare(good, bad)
    assert [(item.path, item.changes[0].good, item.changes[0].bad) for item in report.items] == [
        (r"C:\Acme\few", ["b.txt"], [])
    ]
    assert any(text.startswith("all logs: Procmon exports only the first names") for text in report.warnings)


def test_missing_detail_column_is_noted(lab: Lab) -> None:
    log = rewrite(lab.save([play(acme, 1)], csv=True)[0], only(BASIC[:-1]))
    run = load(log)
    assert not run.has_details
    assert "no Detail column, so details are not compared" in run.warnings
    # Nor does it have the exit code. That is no sign of a run that was sorted into the wrong group.
    report = lab.compare([log, *lab.save([play(acme, 2), play(acme, 3)], csv=True)], play(acme, 9))
    assert not any("ends differently" in warning for warning in report.warnings)


@pytest.mark.parametrize(
    "between",
    [
        '"other.exe","4","ReadFile","C:\\x","SUCCESS",""',
        '"cmd.exe","8","Process Create","C:\\app.exe","SUCCESS","PID: 4, Command line: app.exe"',
        '"app.exe","4","Process Start","","SUCCESS","Parent PID: 8, Command line: app.exe"',
    ],
    ids=["another program had it", "a second start is requested", "a second start begins"],
)
def test_process_id_that_is_used_again(tmp_path: Path, between: str) -> None:
    """A CSV has no process table. Taken for one process, the second run of the program would continue the first."""
    header = '"Process Name","PID","Operation","Path","Result","Detail"'
    start = '"app.exe","4","Process Start","","SUCCESS","Parent PID: 8, Command line: app.exe"'
    before, after = (f'"app.exe","4","ReadFile","C:\\{name}","SUCCESS",""' for name in "ab")
    path = tmp_path / "log.csv"
    path.write_text("\n".join([header, start, before, between, after]))
    run = load(path)
    owners = {event.path: event.process for event in run.events}
    assert len(run.targets) == 2
    assert owners["C:\\a"] != owners["C:\\b"]


def test_numbers_and_times_of_another_country(lab: Lab) -> None:
    """The exporting PC decides how 4096 and the time of day are written."""

    def german(rows: list[Row]) -> list[Row]:
        for row in rows:
            row["Detail"] = re.sub(r"(?<=Length: )(\d)(\d{3})\b", r"\1.\2", row["Detail"].replace(",0", ".0"))
            row["Time of Day"] = "11:23:41,4841653"
        return rows

    app = script(*reads(5), ("ReadFile", r"C:\Acme\big.bin", {"Length": 4096}))
    good = lab.save(runs(app), csv=True)
    bad = rewrite(lab.save([play(app, 9)], csv=True)[0], german)
    assert "Length: 4.096" in bad.read_text("utf-8-sig")
    assert lab.compare(good, bad).differences == 0

    longer = script(*reads(5), ("ReadFile", r"C:\Acme\big.bin", {"Length": 8192}))
    other = rewrite(lab.save([play(longer, 9)], csv=True)[0], german)
    report = lab.compare(good, other)
    assert [(c.field, c.good, c.bad) for c in report.items[0].changes] == [("Length", ["4096"], ["8192"])]


@pytest.mark.parametrize(
    ("clock", "ticks"),
    [
        ("2:14:20.0147288 PM", ((14 * 60 + 14) * 60 + 20) * 10**7 + 147288),
        ("12:00:00.0000001 AM", 1),
        ("12:00:00 PM", 12 * 3600 * 10**7),
        ("14:14:20,0147288", ((14 * 60 + 14) * 60 + 20) * 10**7 + 147288),
        ("0:00:01.5", 15 * 10**6),
    ],
)
def test_time_of_day(tmp_path: Path, clock: str, ticks: int) -> None:
    path = tmp_path / "log.csv"
    path.write_text(
        f'"Time of Day","Process Name","PID","Operation","Path","Result"\n"{clock}","app.exe","4","A","","SUCCESS"\n'
    )
    assert load(path).events[0].time == ticks


def test_file_that_was_sorted_by_another_column_is_refused(lab: Lab) -> None:
    """Parents and threads could no longer be told, and that would look like differences of the program."""
    path = rewrite(lab.save([play(acme, 1)], csv=True)[0], lambda rows: sorted(rows, key=lambda row: row["Path"]))
    with pytest.raises(InputError, match="the rows are not in time order"):
        load(path)


def clocks(path: Path, times: list[str], *, last: str = "") -> Run:
    """A log of app.exe with one row for each time. `last` is a row of another process at the end."""
    lines = ['"Time of Day","Process Name","PID","Operation","Path","Result"']
    lines += [f'"{time}","app.exe","4","ReadFile","C:\\{number}","SUCCESS"' for number, time in enumerate(times)]
    lines += [f'"{last}","other.exe","8","Thread Create","","SUCCESS"'] if last else []
    path.write_text("\n".join(lines))
    return load(path)


def test_capture_that_runs_past_midnight(tmp_path: Path) -> None:
    run = clocks(tmp_path / "a.csv", ["11:59:58.0 PM", "11:59:59.0 PM", "12:00:01.0 AM", "12:00:02.0 AM"])
    assert [event.time - run.events[0].time for event in run.events] == [0, 10**7, 3 * 10**7, 4 * 10**7]
    assert run.end_time == run.events[-1].time


def test_silence_that_lasts_past_midnight(tmp_path: Path) -> None:
    run = clocks(tmp_path / "a.csv", ["11:59:52.0 PM"], last="12:00:02.0 AM")
    assert [end.text for end in endings_of(run)] == ["no exit in the log, silent for the last 10 s of the capture"]


def test_clock_that_is_set_back_keeps_the_order_of_the_rows(tmp_path: Path) -> None:
    """A virtual machine does that. It is not midnight either."""
    run = clocks(tmp_path / "a.csv", ["11:00:01.0 AM", "11:00:09.0 AM", "11:00:04.0 AM", "11:00:05.0 AM"])
    assert [event.row for event in run.events] == [1, 2, 3, 4]
    assert run.events[2].time < run.events[1].time


def test_advanced_output_is_refused_with_a_hint(tmp_path: Path) -> None:
    path = tmp_path / "log.csv"
    path.write_text(
        '"Process Name","PID","Operation","Path","Result"\n"app.exe","4","IRP_MJ_CREATE","C:\\a","SUCCESS"\n'
    )
    with pytest.raises(InputError, match="Enable Advanced Output"):
        load(path)


def test_columns_that_are_needed(tmp_path: Path) -> None:
    path = tmp_path / "log.csv"
    path.write_text('"Process Name","PID"\n"app.exe","4"\n')
    with pytest.raises(InputError, match="lacks the columns operation, path, result"):
        load(path)


def test_broken_rows_are_skipped_and_counted(tmp_path: Path) -> None:
    """They must not become a second start of the program either."""
    path = tmp_path / "log.csv"
    path.write_bytes(
        b'"Process Name","PID","Operation","Path","Result"\r\n'
        b'"app.exe","4","CreateFile","C:\\\xff\xfe","SUCCESS"\r\n'
        b"\r\n"
        b'"app.exe"\r\n'
        b'"app.exe","not a number","ReadFile","C:\\b","SUCCESS","one","too many"\r\n'
        b'"app.exe","4","ReadFile","C:\\c"\r\n'
    )
    run = load(path)
    assert [(event.row, event.operation) for event in run.events] == [(1, "CreateFile")]
    assert len(run.targets) == 1
    assert "skipped 3 incomplete rows" in run.warnings


@pytest.mark.parametrize(
    ("text", "fields"),
    [
        ("", {}),
        (
            "Desired Access: Generic Read, Disposition: Open, Options: , ShareMode: Read, Write",
            {"Desired Access": "Generic Read", "Disposition": "Open", "Options": "", "ShareMode": "Read, Write"},
        ),
        (
            "Type: REG_SZ, Length: 40, Data: a, Name: b, Type: c",
            {"Type": "REG_SZ", "Length": "40", "Data": "a, Name: b, Type: c"},
        ),
        (
            "Offset: 1,048,576, Length: 4,096, Priority: Normal",
            {"Offset": "1048576", "Length": "4096", "Priority": "Normal"},
        ),
        ("Offset: 1\u00a0048\u00a0576, Length: 512", {"Offset": "1048576", "Length": "512"}),
        ("AllocationSize: 1/1/1601 12:00:00 AM, EndOfFile: 01.01.1601 01:00:00, Attributes: A", {"Attributes": "A"}),
        (
            "PID: 12, Command line: app.exe -Name: x, Flags: y",
            {"PID": "12", "Command line": "app.exe -Name: x, Flags: y"},
        ),
        ("something Procmon has never written", {}),
    ],
)
def test_detail_is_split_at_known_field_names(text: str, fields: dict[str, str]) -> None:
    assert parse_detail(text) == fields


def test_environment_full_of_blanks_takes_no_time() -> None:
    """A program chooses the environment of its children."""
    start = perf_counter()
    parse_detail(f"PID: 12, Environment: A={' ' * 100_000}B")
    assert perf_counter() - start < 1


def test_detail_of_any_length_is_read(lab: Lab) -> None:
    """The csv module refuses fields of more than 131,072 characters unless it is told otherwise."""

    def grow(rows: list[Row]) -> list[Row]:
        start = next(row for row in rows if (row["Process Name"], row["Operation"]) == ("app.exe", "Process Start"))
        start["Detail"] += "".join(f"\n;\tNAME{number}={'x' * 1000}" for number in range(200))
        return rows

    run = load(rewrite(lab.save([play(acme, 1)], csv=True)[0], grow))
    assert run.processes[run.targets[0]].environment["NAME199"] == "x" * 1000


@pytest.mark.parametrize("attributes", ["A", "RA"])
def test_fields_that_differ_by_nature_are_not_compared(lab: Lab, attributes: str) -> None:
    """With one good run there is nothing to learn from. Only the attributes say something."""
    details = [
        ("QueryBasicInformationFile", "CreationTime: T, LastAccessTime: T, LastWriteTime: T, ChangeTime: T, "
                                      "FileAttributes: X"),
        ("QueryStandardInformationFile", "AllocationSize: N, EndOfFile: 812, NumberOfLinks: N, DeletePending: False"),
        ("QueryFileInternalInformationFile", "IndexNumber: N"),
        ("QueryFullSizeInformationVolume", "TotalAllocationUnits: N, CallerAvailableAllocationUnits: N, "
                                           "ActualAvailableAllocationUnits: N, SectorsPerAllocationUnit: 8"),
        ("QuerySizeInformationVolume", "TotalAllocationUnits: N, AvailableAllocationUnits: N, BytesPerSector: 512"),
        ("QueryInformationVolume", "VolumeCreationTime: T, VolumeSerialNumber: A85A-5794, VolumeLabel: "),
        ("QueryObjectIdInformationVolume", "ObjectId: N"),
        ("ReadFile", "Offset: N, Length: 812, I/O Flags: N, Priority: N"),
        ("LockFile", "Exclusive: True, Offset: N, Length: 20, Fail Immediately: True"),
        ("RegEnumKey", "Index: N, Name: Acme"),
        ("RegQueryKey", "Query: HandleTags, HandleTags: N"),
        ("RegQueryKey", "Query: Flags, UserFlags: N, Wow64Flags: N"),
        ("TCP Connect", "Length: 0, mss: N, sackopt: N, tsopt: N, wsopt: N, rcvwin: N, rcvwinscale: N, sndwinscale: N, "
                        "seqnum: N, connid: N"),
        ("TCP Send", "Length: N, startime: N, endtime: N, seqnum: N, connid: N"),
        ("Load Image", "Image Base: N, Image Size: N"),
    ]  # fmt: skip

    def fill(rows: list[Row], values: dict[str, str]) -> list[Row]:
        steps = [row for row in rows if row["Path"].startswith(r"C:\Acme\part")]
        for row, (operation, detail) in zip(steps, details, strict=True):
            row |= {"Operation": operation, "Detail": re.sub(r"\b[TNX]\b", lambda m: values[m.group()], detail)}
        return rows

    good, bad = lab.save([play(script(*reads(len(details))), seed) for seed in (1, 9)], csv=True)
    rewrite(good, lambda rows: fill(rows, {"T": "7/12/2020 1:55:05 AM", "N": "3", "X": "A"}))
    rewrite(bad, lambda rows: fill(rows, {"T": "7/14/2020 8:01:30 PM", "N": "17", "X": attributes}))
    summaries = [item.summary for item in lab.compare([good], bad).items]
    assert summaries == ([] if attributes == "A" else [
        r"QueryBasicInformationFile C:\Acme\part0.bin: FileAttributes is RA instead of A."
    ])  # fmt: skip


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("Exit Status: 0", "Exit Status: \u00b2"),
        ("Exit Status: 0", f"Exit Status: {'9' * 5000}"),
        ("Length: 700", f"Length: {'9' * 5000}"),
        ("Thread ID: ", "Thread ID: \u00b2"),
        ("Command line: ", f"Command line: S-1-5-21-1-2-3-{'9' * 5000} "),
    ],
)
def test_number_that_is_none(lab: Lab, old: str, new: str) -> None:
    """`int()` raises for more than 4300 digits and for characters that str.isdigit() accepts."""
    app = script(*reads(5), ("RegQueryValue", r"HKCU\Acme\Key", {"Type": "REG_BINARY", "Data": bytes(700)}))
    bad = lab.save([play(app, 9)], csv=True)[0]
    text = bad.read_text("utf-8-sig")
    assert old in text
    bad.write_text(text.replace(old, new), "utf-8-sig")
    assert lab.compare(lab.save(runs(app), csv=True), bad).good


def test_mixing_formats_works_without_details(lab: Lab) -> None:
    good = [*lab.save(runs(acme, 2)), *lab.save(runs(acme, 1, first=3), csv=True)]
    report = lab.compare(good, play(acme, 9, failure="config"))
    assert report.items[0].path == SETTINGS
    assert "PML and CSV logs are mixed, so details are not compared" in report.warnings


def test_mixing_formats_works_with_names_of_servers(lab: Lab) -> None:
    """A PML file knows the address behind the name, a CSV file does not."""

    def app(log: Capture) -> None:
        log.writer.hosts = {"203.0.113.7": "server.example"}
        log.start().main.do("TCP Connect", "192.0.2.10:50123 -> 203.0.113.7:443")

    assert lab.compare(runs(app), lab.save([play(app, 9)], csv=True)[0]).differences == 0


def test_details_are_not_compared_between_the_formats(lab: Lab) -> None:
    def app(log: Capture, *, mode: str = "fast") -> None:
        script(*reads(5), ("RegQueryValue", r"HKCU\Acme\Mode", {"Type": "REG_SZ", "Data": mode}))(log)

    good = [*lab.save(runs(app, 2)), *lab.save(runs(app, 1, first=3), csv=True)]
    assert lab.compare(good, play(app, 9, mode="slow")).differences == 0
