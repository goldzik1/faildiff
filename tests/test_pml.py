"""Reading PML: odd events, damaged files and crafted ones. All files are SYNTHETIC."""

from __future__ import annotations

import struct
import tracemalloc
from pathlib import Path
from time import perf_counter

import pytest

from conftest import Lab
from rundiff.loading import load_run
from rundiff.model import InputError, Run
from rundiff.scope import Selection
from synth import Capture, play, reads, runs, script

APP = script(*reads(20))
COUNT_AT, EVENTS_AT, OFFSETS_AT, PROCESSES_AT, STRINGS_AT = 0x234, 0x240, 0x248, 0x250, 0x258


def load(data: bytes, folder: Path) -> Run:
    path = folder / "log.pml"
    path.write_bytes(data)
    return load_run(path, Selection(("app.exe",)))


def patched(log: Capture, position: int, value: bytes) -> bytes:
    data = bytearray(log.to_bytes())
    data[position : position + len(value)] = value
    return bytes(data)


def event_offset(data: bytes | bytearray, row: int) -> int:
    """Position of an event in the file, by its 1-based row."""
    table = struct.unpack_from("<Q", data, OFFSETS_AT)[0]
    return int(struct.unpack_from("<I", data, table + 5 * (row - 1))[0])


def test_what_is_read_from_a_log(tmp_path: Path) -> None:
    log = play(script(("CreateFile", r"C:\Acme\a.txt", "NAME NOT FOUND", {"at": 0x1234}), arguments="--fast"), 1)
    run = load(log.to_bytes(), tmp_path)
    process = run.processes[run.targets[0]]
    assert (process.name, process.command_line) == ("app.exe", '"C:\\Acme\\app.exe" --fast')
    assert process.parent is not None
    assert run.processes[process.parent].name == "explorer.exe"
    assert process.build
    assert (process.build.size, process.build.version) == (0x40000, "1.0.0.0")
    assert (run.host.computer, run.host.system) == ("SYNTH-PC", "Windows 10.0.26100")
    event = next(event for event in run.events if event.operation == "CreateFile")
    assert (event.path, event.result, event.tid) == (r"C:\Acme\a.txt", "NAME NOT FOUND", log.programs[1].main.tid)
    assert event.detail and event.detail["Disposition"] == "Open"
    assert str(event.caller.frames[0]) == "app.exe+0x1234"
    assert run.total_events == len(log.writer.events)
    assert run.event_classes == {"file", "network", "pipe", "process", "registry"}


def test_row_is_the_position_in_the_whole_log(tmp_path: Path) -> None:
    log = play(APP, 1)
    run = load(log.to_bytes(), tmp_path)
    for event in run.events:
        assert log.writer.events[event.row - 1].op == event.operation


def test_unknown_information_class_costs_one_event(lab: Lab, tmp_path: Path) -> None:
    """Windows 11 uses directory classes that procmon-parser does not know. It raises, rundiff goes on."""
    app = script(*reads(10), ("QueryDirectory", r"C:\Acme\*", {"names": ("a", "b")}), *reads(10, "after"))
    log = play(app, 9)
    row = next(i for i, event in enumerate(log.writer.events, 1) if event.op == "QueryDirectory")
    data = bytearray(log.to_bytes())
    start = event_offset(data, row)
    depth = struct.unpack_from("<H", data, start + 40)[0]
    struct.pack_into("<I", data, start + 52 + depth * 8 + 0x20, 78)
    path = tmp_path / "odd.pml"
    path.write_bytes(data)
    report = lab.compare(runs(app), path)
    assert "odd.pml: skipped 1 event that could not be decoded" in report.warnings
    assert [item.operation for item in report.items] in ([], ["QueryDirectory"])


def test_log_that_was_never_closed(tmp_path: Path) -> None:
    data = bytearray(play(APP, 1).to_bytes())
    data[OFFSETS_AT : OFFSETS_AT + 40] = bytes(40)
    with pytest.raises(InputError, match="was not closed properly"):
        load(bytes(data), tmp_path)


@pytest.mark.parametrize("share", [0.0, 0.01, 0.3, 0.6, 0.9, 0.99, 0.9999])
def test_log_that_was_cut_off(tmp_path: Path, share: float) -> None:
    data = play(APP, 1).to_bytes()
    with pytest.raises(InputError, match=r"log\.pml"):
        load(data[: int(len(data) * share)], tmp_path)


@pytest.mark.parametrize("position", [COUNT_AT, PROCESSES_AT, STRINGS_AT, EVENTS_AT, OFFSETS_AT])
@pytest.mark.parametrize("value", [b"\xff" * 4, b"\0" * 4, b"\x01\0\0\0", b"\xf0\xff\xff\x7f"])
def test_header_that_lies_ends_in_a_message_or_in_a_result(tmp_path: Path, position: int, value: bytes) -> None:
    """Quickly, without much memory, and never with a traceback."""
    tracemalloc.start()
    start = perf_counter()
    try:
        load(patched(play(APP, 1), position, value), tmp_path)
    except InputError as error:
        assert "log.pml" in str(error)
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    assert perf_counter() - start < 3
    assert peak < 200 << 20


def test_random_damage_never_raises_anything_else(tmp_path: Path) -> None:
    import random

    source = random.Random(5)
    whole = play(APP, 1).to_bytes()
    for _ in range(150):
        data = bytearray(whole)
        for _ in range(source.randrange(1, 6)):
            data[source.randrange(len(data))] = source.randrange(256)
        try:
            load(bytes(data), tmp_path)
        except InputError as error:
            assert str(error)


def test_time_beyond_every_calendar(lab: Lab) -> None:
    bad = play(APP, 9)
    for event in bad.writer.events:
        event.time = 2**63 - 1
    assert lab.compare(runs(APP), bad).differences == 0


def test_events_behind_procmons_default_filter_are_dropped(lab: Lab) -> None:
    """One log was saved with "all events", the others through the filter."""
    extra = [
        ("QueryOpen", r"C:\Acme\part1.bin", "FAST IO DISALLOWED"),
        ("IRP_MJ_CLOSE", r"C:\Acme\part1.bin"),
        ("Process Profiling", ""),
        ("ReadFile", r"C:\Windows\core.dll", {"paging": True}),
        ("WriteFile", r"C:\$LogFile"),
    ]
    report = lab.compare(runs(APP), play(script(*reads(20), *extra), 9))
    assert report.differences == 0
    assert sum(report.noise.dropped_events.values()) == len(extra)


@pytest.mark.parametrize(("prefix", "name"), [("Reg", "registry"), ("ReadFile", "file")])
def test_capture_filter_that_hid_a_whole_class(lab: Lab, prefix: str, name: str) -> None:
    """No registry events of any process is a filter, not a program that stopped using the registry."""
    app = script(*reads(20), *[("RegOpenKey", rf"HKLM\{number}") for number in range(20)])
    bad = play(app, 9)
    hidden = ("ReadFile", "CreateFile") if name == "file" else (prefix,)
    bad.writer.events = [event for event in bad.writer.events if not event.op.startswith(hidden)]
    report = lab.compare(runs(app), bad)
    assert report.differences == 0
    text = f"no {name} events at all in run9.pml, so {name} events are not compared. Was a capture filter active?"
    assert text in report.warnings


def test_program_that_stops_using_the_registry_while_others_go_on(lab: Lab) -> None:
    good = script(*reads(20), *[("RegOpenKey", rf"HKLM\{number}") for number in range(20)])
    assert lab.compare(runs(good), play(script(*reads(20)), 9)).differences == 20


def test_file_that_is_no_log(tmp_path: Path) -> None:
    for content, text in ((b"", "lacks the columns"), (b"MZ\x90\0" * 100, "not a Procmon PML file")):
        with pytest.raises(InputError, match=text):
            load(content, tmp_path)
    with pytest.raises(InputError, match=r"missing\.pml"):
        load_run(tmp_path / "missing.pml", Selection(("app.exe",)))
    with pytest.raises(InputError):
        load_run(tmp_path, Selection(("app.exe",)))
