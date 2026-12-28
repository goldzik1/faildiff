"""Reading CSV exports: missing columns, other regional settings, sorted rows. All files are SYNTHETIC."""

from __future__ import annotations

import csv
import re
from collections.abc import Callable
from pathlib import Path

import pytest

from conftest import Lab
from programs import SETTINGS, acme
from rundiff.details import compared_fields
from rundiff.loading import load_run
from rundiff.loading.csvlog import parse_detail
from rundiff.model import InputError, Run
from rundiff.scope import Selection
from synth import Capture, play, reads, runs, script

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
    return load_run(path, Selection(("app.exe",)))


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
    assert "thread analysis was skipped because at least one log has no thread IDs" in report.warnings
    assert any("run9.csv: no TID column" in warning for warning in report.warnings)
    assert report.items[0].bad and report.items[0].bad.tid is None
    assert lab.comparison and lab.comparison.analysis.sequences is None


def test_children_are_found_without_the_parent_column(lab: Lab) -> None:
    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        parent = log.start()
        child = log.start(r"C:\Acme\helper.exe", by=parent)
        child.main.do("CreateFile", r"C:\Acme\data.db", result)
        child.exit()
        parent.exit()

    good = [rewrite(path, only(BASIC)) for path in lab.save(runs(app), csv=True)]
    bad = rewrite(lab.save([play(app, 9, result="ACCESS DENIED")], csv=True)[0], only(BASIC))
    report = lab.compare(good, bad)
    assert [(item.process, item.path) for item in report.items] == [("app.exe > helper.exe", r"C:\Acme\data.db")]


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


def test_rows_in_another_order_are_sorted_by_time(lab: Lab) -> None:
    path = lab.save([play(acme, 1)], csv=True)[0]
    expected = [event.path for event in load(path).events]
    shuffled = load(rewrite(path, lambda rows: sorted(rows, key=lambda row: row["Path"])))
    assert [event.path for event in shuffled.events] == expected
    assert "run1.csv: rows were not in time order and have been sorted by time" in shuffled.warnings


def test_capture_that_runs_past_midnight(tmp_path: Path) -> None:
    lines = ['"Time of Day","Process Name","PID","Operation","Path","Result"']
    for clock in ("11:59:58.0 PM", "11:59:59.0 PM", "12:00:01.0 AM", "12:00:02.0 AM"):
        lines.append(f'"{clock}","app.exe","4","ReadFile","C:\\{clock[:8]}","SUCCESS"')
    path = tmp_path / "night.csv"
    path.write_text("\n".join(lines))
    run = load(path)
    times = [event.time for event in run.events]
    assert times == sorted(times)
    assert times[-1] - times[0] == 4 * 10**7
    assert not any("time order" in warning for warning in run.warnings)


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
    assert "log.csv: skipped 3 incomplete rows" in run.warnings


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
        (
            "PID: 12, Command line: app.exe -Name: x, Flags: y",
            {"PID": "12", "Command line": "app.exe -Name: x, Flags: y"},
        ),
        ("something Procmon has never written", {}),
    ],
)
def test_detail_is_split_at_known_field_names(text: str, fields: dict[str, str]) -> None:
    assert parse_detail(text) == fields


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
