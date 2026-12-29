"""Reading PML: odd events, damaged files and crafted ones. All files are SYNTHETIC."""

from __future__ import annotations

import struct
import tracemalloc
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from procmon_parser import PMLStreamReader

from conftest import Lab, quickly
from faildiff.details import REMOTE_THREAD
from faildiff.loading import load_overview, load_runs
from faildiff.model import InputError, Overview, Run
from faildiff.scope import Selection
from synth import Capture, play, reads, runs, script

APP = script(*reads(20))
COUNT_AT, EVENTS_AT, OFFSETS_AT, PROCESSES_AT, STRINGS_AT = 0x234, 0x240, 0x248, 0x250, 0x258


def load(data: bytes, folder: Path) -> Run:
    path = folder / "log.pml"
    path.write_bytes(data)
    return load_runs([path], Selection(("app.exe",)))[0]


def overview(data: bytes, folder: Path) -> Overview:
    path = folder / "log.pml"
    path.write_bytes(data)
    return load_overview(path, Selection(()))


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
    assert run.event_classes == {"file", "network", "pipe", "process", "registry"}


def test_row_is_the_position_in_the_whole_log(tmp_path: Path) -> None:
    log = play(APP, 1)
    run = load(log.to_bytes(), tmp_path)
    for event in run.events:
        assert log.writer.events[event.row - 1].op == event.operation


def test_parent_number_that_contradicts_the_parent_id(tmp_path: Path) -> None:
    """A log names the parent by number and by process ID. When they disagree, nobody knows whose child it is."""
    log = play(APP, 1)
    log.start(r"C:\Acme\other.exe").main.do("ReadFile", r"C:\Acme\other.bin")
    log.writer.processes[2] = replace(log.writer.processes[2], parent=1, parent_pid=99996)
    assert {event.process for event in load(log.to_bytes(), tmp_path).events} == {1}


def test_unknown_class_of_a_registry_query_costs_only_its_detail(lab: Lab, tmp_path: Path) -> None:
    """procmon-parser cannot read what the query returned. The path and the result are still right."""
    query = ("RegQueryValue", r"HKCU\Acme\Mode", {"Type": "REG_SZ", "Data": "on"})
    app = script(*reads(10), query, *reads(10, "after"))
    log = play(app, 9)
    row = next(i for i, event in enumerate(log.writer.events, 1) if event.op == "RegQueryValue")
    start = event_offset(log.to_bytes(), row)
    depth = struct.unpack_from("<H", log.to_bytes(), start + 40)[0]
    path = tmp_path / "odd.pml"
    path.write_bytes(patched(log, start + 52 + depth * 8 + 8, b"\xff" * 4))
    report = lab.compare(runs(app), path)
    assert report.differences == 0
    assert any("Detail could not be decoded for 1 event" in warning for warning in report.warnings)


def test_unknown_information_class_costs_one_event(lab: Lab, tmp_path: Path) -> None:
    """Windows 11 uses directory classes that procmon-parser does not know. It raises, faildiff goes on."""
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
    assert report.differences == 0
    assert [warning for warning in report.warnings if "decoded" in warning] == [
        "some QueryDirectory events in odd.pml could not be decoded, so QueryDirectory is not compared",
        "odd.pml: skipped 1 event that could not be decoded",
    ]


def test_listings_that_only_the_bad_log_lacks(lab: Lab, tmp_path: Path) -> None:
    """One listing is unreadable in every log. That must not hide that the bad log has many more of them."""

    def save(log: Capture, *unreadable: str) -> Path:
        data = bytearray(log.to_bytes())
        for row, event in enumerate(log.writer.events, 1):
            if event.op == "QueryDirectory" and event.path.startswith(unreadable):
                start = event_offset(data, row)
                depth = struct.unpack_from("<H", data, start + 40)[0]
                struct.pack_into("<I", data, start + 52 + depth * 8 + 0x20, 78)
        path = tmp_path / log.label
        path.write_bytes(data)
        return path

    folders = [r"C:\Acme\cache\*", *(rf"C:\Acme\plugins\{number}\*" for number in range(12))]
    app = script(*(("QueryDirectory", folder, {"names": ("a", "b")}) for folder in folders), *reads(20))
    good = [save(log, r"C:\Acme\cache") for log in runs(app)]
    report = lab.compare(good, save(play(app, 9), r"C:\Acme"))
    assert report.differences == 0
    assert any("so QueryDirectory is not compared" in warning for warning in report.warnings)


def test_event_that_is_unclear_without_its_detail_is_left_out(tmp_path: Path) -> None:
    """RegQueryKey asks for one of many things. RegQueryValue is the same operation whatever Detail says."""
    unknown = {"information_class": 99}
    app = script(("RegQueryKey", r"HKCU\Acme", unknown), ("RegQueryValue", r"HKCU\Acme\Key", unknown))
    run = load(play(app, 1).to_bytes(), tmp_path)
    assert run.undecoded == {"RegQueryKey": 1}
    assert [(event.operation, event.detail) for event in run.events if event.operation.startswith("Reg")] == [
        ("RegQueryValue", None)
    ]
    assert "skipped 1 event that could not be decoded" in run.warnings
    assert "Detail could not be decoded for 1 event" in run.warnings


def test_lengths_that_procmon_parser_takes_from_the_wrong_place(tmp_path: Path) -> None:
    app = script(("FileSystemControl", r"\Device\NamedPipe\acme", {"ioctl": 0x11C017}))
    event = next(e for e in load(play(app, 1).to_bytes(), tmp_path).events if e.operation == "FileSystemControl")
    assert event.detail == {"Control": "FSCTL_PIPE_TRANSCEIVE"}


VALUE = {"Type": "REG_SZ", "Data": "on"}
COMMON = [
    ("RegOpenKey", r"HKCU\Acme"),
    ("RegCreateKey", r"HKCU\Acme"),
    ("RegCloseKey", r"HKCU\Acme"),
    ("RegQueryKey", r"HKCU\Acme"),
    ("RegQueryValue", r"HKCU\Acme\Mode", VALUE),
    ("RegQueryValue", r"HKCU\Acme\Mode", "NAME NOT FOUND"),
    ("RegEnumValue", r"HKCU\Acme", {"Name": "Mode", **VALUE}),
    ("RegEnumKey", r"HKCU\Acme", {"Name": "Mode"}),
    ("RegEnumKey", r"HKCU\Acme", "NO MORE ENTRIES"),
    ("QueryOpen", r"C:\Acme\a.bin"),
    ("CreateFileMapping", r"C:\Acme\a.bin"),
    ("CreateFile", r"C:\Acme\a.bin"),
    ("CreateFile", r"C:\Acme\a.bin", {"Disposition": "OpenIf"}),
    ("ReadFile", r"C:\Acme\a.bin"),
    ("ReadFile", r"C:\Acme\a.bin", "END OF FILE"),
    ("WriteFile", r"\Device\NamedPipe\acme"),
    ("QueryNameInformationFile", r"C:\Acme\a.bin"),
    ("QueryStandardInformationFile", r"C:\Acme\a.bin"),
    ("QueryNetworkOpenInformationFile", r"C:\Acme\a.bin"),
    ("CloseFile", r"C:\Acme\a.bin"),
]


@pytest.mark.parametrize("step", COMMON, ids=lambda step: step[0])
def test_events_that_differ_in_one_byte(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: tuple[Any, ...]) -> None:
    """Equal events are decoded only once, so everything that decides what an event says has to count."""
    log = play(script(*[step] * 400), 1)
    data = bytearray(log.to_bytes())
    rows = [row for row, event in enumerate(log.writer.events, 1) if (event.op, event.path) == step[:2]]
    starts = [event_offset(data, row) for row in rows]
    first = 52 + struct.unpack_from("<H", data, starts[0] + 40)[0] * 8  # behind the head and the stack
    size = starts[1] - starts[0] - first
    changes = [(first + place, bits) for place in range(size) for bits in (0x01, 0xFF)]
    assert len(changes) < len(starts)
    for start, (place, bits) in zip(starts[1:], changes):  # the first event stays as it is
        data[start + place] ^= bits
    run = load(bytes(data), tmp_path)
    monkeypatch.setattr("faildiff.loading.pml._PARAMETERS", {})  # let procmon-parser decode every event
    expected = load(bytes(data), tmp_path)
    assert run.events == expected.events
    assert (run.warnings, run.undecoded) == (expected.warnings, expected.undecoded)


def test_equal_events_are_decoded_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """procmon-parser is slow, and a program does the same to many files."""
    decode = PMLStreamReader.get_event_at_offset
    asked = []

    def count(reader: PMLStreamReader, offset: int) -> Any:
        asked.append(offset)
        return decode(reader, offset)

    monkeypatch.setattr(PMLStreamReader, "get_event_at_offset", count)
    run = load(play(script(*reads(500)), 1).to_bytes(), tmp_path)
    assert len(run.events) > 500
    assert len(asked) < 20


def last_read(log: Capture) -> int:
    """Position of the last ReadFile event in the file."""
    return event_offset(log.to_bytes(), max(row for row, e in enumerate(log.writer.events, 1) if e.op == "ReadFile"))


@pytest.mark.parametrize(
    ("length", "text", "path"),
    [
        (0x8000 | 8, b"C:\\b.bin", "C:\\b.bin"),  # the way Procmon writes nearly every path
        (0x8000 | 8, b"C:\\\xe4.bin", None),
        (0x8000 | 28, b"C:\\Acme\\" + b"b" * 18, "C:\\Acme\\" + "b" * 18),  # the event has room for 26 bytes
        (99, "C:\\Acme\\b.bin".encode("utf-16-le"), "C:\\Acme\\b.bin"),
        (8, "C:\\b\0bin".encode("utf-16-le"), "C:\\b"),
        (4, "C:\\\ud800".encode("utf-16-le", "surrogatepass"), "C:\\\ufffd"),
    ],
    ids=["ASCII", "not ASCII", "ASCII, too long", "UTF-16, too long", "NUL", "half a character"],
)
def test_path_of_an_event_like_others(tmp_path: Path, length: int, text: bytes, path: str | None) -> None:
    """procmon-parser is not asked for it, because all but the path is known from the others."""
    log = play(script(*[("ReadFile", r"C:\Acme\a.bin")] * 3), 1)
    start = last_read(log)
    depth = struct.unpack_from("<H", log.to_bytes(), start + 40)[0]
    run = load(patched(log, start + 52 + depth * 8 + 64, struct.pack("<HH", length, 0) + text), tmp_path)
    found = [event.path for event in run.events if event.operation == "ReadFile"]
    assert found == [r"C:\Acme\a.bin"] * 2 + [path] * (path is not None)
    assert ("skipped 1 event that could not be decoded" in run.warnings) == (path is None)


@pytest.mark.parametrize("place", [44, 48], ids=["size of Detail", "place of the data behind it"])
def test_event_like_others_with_a_wrong_size(tmp_path: Path, place: int) -> None:
    log = play(script(*[("ReadFile", r"C:\Acme\a.bin")] * 3), 1)
    run = load(patched(log, last_read(log) + place, struct.pack("<I", 60)), tmp_path)
    assert sum(event.operation == "ReadFile" for event in run.events) == 2
    assert "skipped 1 event that could not be decoded" in run.warnings


def test_value_without_any_data(tmp_path: Path) -> None:
    """The log says that there is an answer, but it is empty. That is not the same as a request without an answer."""
    log = play(script(("RegQueryValue", r"HKCU\Acme\Mode", "NAME NOT FOUND"), ("RegQueryValue", r"HKCU\Acme\Mode")), 1)
    row = max(row for row, event in enumerate(log.writer.events, 1) if event.op == "RegQueryValue")
    start = event_offset(log.to_bytes(), row)
    run = load(patched(log, start + struct.unpack_from("<I", log.to_bytes(), start + 48)[0], bytes(2)), tmp_path)
    assert [event.detail for event in run.events if event.operation == "RegQueryValue"] == [{"Length": "144"}, None]
    assert "Detail could not be decoded for 1 event" in run.warnings


def test_log_of_a_32_bit_windows(tmp_path: Path) -> None:
    """Its pointers are shorter, so the parameters and the path of an event are in other places."""
    path = r"C:\Acme\a long name.bin"
    log = play(script(*[("ReadFile", path)] * 3), 1)
    for event in log.writer.events:
        event.stack = ()
    data = bytearray(log.to_bytes())
    struct.pack_into("<I", data, 8, 0)
    text = struct.pack("<HH", len(path), 0) + path.encode("utf-16-le")
    for row, event in enumerate(log.writer.events, 1):
        if event.op == "ReadFile":
            start = event_offset(data, row) + 52 + 44
            data[start : start + len(text)] = text
    reads = [event for event in load(bytes(data), tmp_path).events if event.operation == "ReadFile"]
    assert [event.path for event in reads] == [path] * 3
    assert all(event.detail and event.detail["Length"] == "4096" for event in reads)


def test_same_addresses_in_two_processes(tmp_path: Path) -> None:
    """A stack holds only addresses. Which module is there depends on the process."""
    log = Capture(1)
    app = log.start()
    helper = log.start(r"C:\Acme\helper.exe", by=app)
    program = app.modules["app.exe"]
    helper.modules = app.modules | {"helper.exe": replace(program, path=helper.image)}
    del helper.modules["app.exe"]
    for each in (app, helper):
        each.main.do("ReadFile", r"C:\Acme\a.bin", at=0x1234)
    callers = [event.caller for event in load(log.to_bytes(), tmp_path).events if event.operation == "ReadFile"]
    assert [str(caller.frames[0]) for caller in callers] == ["app.exe+0x1234", "helper.exe+0x1234"]


def test_damaged_event_of_an_operation_that_is_left_out(tmp_path: Path) -> None:
    """It counts as damaged like any other. How much of a log is damaged is worth a warning."""
    log = play(script(("IRP_MJ_CLOSE", r"C:\Acme\part1.bin")), 1)
    row = next(row for row, event in enumerate(log.writer.events, 1) if event.op == "IRP_MJ_CLOSE")
    start = event_offset(log.to_bytes(), row)
    depth = struct.unpack_from("<H", log.to_bytes(), start + 40)[0]
    run = load(patched(log, start + 52 + depth * 8 + 64, b"\x04\x80\0\0\xff\xff\xff\xff"), tmp_path)
    assert not run.dropped
    assert "skipped 1 event that could not be decoded" in run.warnings


def test_service_that_starts_a_child_for_the_program(tmp_path: Path) -> None:
    """After a UAC prompt, Process Create stands under the program, with a thread of the service that did the work."""
    log = Capture(1)
    service = log.start(r"C:\Windows\System32\svchost.exe")
    service.main.do("RegOpenKey", r"HKLM\Software\Acme", at=None)
    app = log.start()
    log.start(r"C:\Acme\helper.exe", by=app)
    next(event for event in log.writer.events if event.op == "Process Create").tid = service.main.tid
    service.thread()
    run = load(log.to_bytes(), tmp_path)
    assert not [event for event in run.events if event.operation == REMOTE_THREAD]
    assert [event.caller.frames for event in run.events if event.operation == "Process Create"] == [()]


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


def test_log_that_is_too_large_for_the_parser(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """It would read the wrong events: positions behind 4 GB do not fit into its numbers."""
    data = play(APP, 1).to_bytes()
    monkeypatch.setattr("faildiff.loading.pml._MAX_SIZE", len(data))
    with pytest.raises(InputError, match="4 GB and more cannot be read yet"):
        load(data, tmp_path)


@pytest.mark.parametrize("position", [COUNT_AT, PROCESSES_AT, STRINGS_AT, EVENTS_AT, OFFSETS_AT])
@pytest.mark.parametrize("value", [b"\xff" * 4, b"\0" * 4, b"\x01\0\0\0", b"\xf0\xff\xff\x7f"])
def test_header_that_lies_ends_in_a_message_or_in_a_result(tmp_path: Path, position: int, value: bytes) -> None:
    """Quickly, without much memory, and never with a traceback."""
    tracemalloc.start()
    with quickly(15):
        try:
            load(patched(play(APP, 1), position, value), tmp_path)
        except InputError as error:
            assert "log.pml" in str(error)
        finally:
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
    assert peak < 200 << 20


@pytest.mark.parametrize("read", [load, overview])
def test_random_damage_never_raises_anything_else(tmp_path: Path, read: Callable[[bytes, Path], object]) -> None:
    import random

    source = random.Random(5)
    whole = play(APP, 1).to_bytes()
    for _ in range(150):
        data = bytearray(whole)
        for _ in range(source.randrange(1, 6)):
            data[source.randrange(len(data))] = source.randrange(256)
        try:
            read(bytes(data), tmp_path)
        except InputError as error:
            assert str(error)


def test_long_name_of_a_computer(tmp_path: Path) -> None:
    """procmon-parser would need minutes to read it."""
    log = play(APP, 1)
    log.writer.hosts = {"203.0.113.7": "a" * 1_000_000}
    with pytest.raises(InputError, match="impossible text length"):
        load(log.to_bytes(), tmp_path)


def test_long_environment_of_a_process(tmp_path: Path) -> None:
    """The same, but this costs only one event."""
    log = play(script(*reads(3), environment={"A": "a" * 150_000}), 1)
    assert "skipped 1 event that could not be decoded" in load(log.to_bytes(), tmp_path).warnings


def test_name_of_a_computer_with_half_a_character(tmp_path: Path) -> None:
    """procmon-parser reads whole characters, so it would not find the lengths that were checked."""
    log = play(APP, 1)
    log.writer.hosts = {"203.0.113.7": "server"}
    data = bytearray(log.to_bytes())
    data[data.index("server".encode("utf-16-le")) - 4] -= 1
    with pytest.raises(InputError, match="impossible text length"):
        load(bytes(data), tmp_path)


def test_entries_that_share_one_long_text(tmp_path: Path) -> None:
    """It is in the file only once, but procmon-parser reads it for every entry."""
    data = bytearray(play(script(arguments="a" * 30_000), 1).to_bytes())
    table = struct.unpack_from("<Q", data, STRINGS_AT)[0]
    count = struct.unpack_from("<I", data, table)[0]
    offsets = struct.unpack_from(f"<{count}I", data, table + 4)
    longest = max(offsets, key=lambda offset: int(struct.unpack_from("<I", data, table + offset)[0]))
    struct.pack_into(f"<{count}I", data, table + 4, *[longest] * count)
    with pytest.raises(InputError, match="impossible text length"):
        load(bytes(data), tmp_path)


@pytest.mark.parametrize("read", [load, overview])
def test_processes_that_share_one_long_text(tmp_path: Path, read: Callable[[bytes, Path], object]) -> None:
    """Each of them would show it. In a real log many processes share short ones."""
    log = Capture(1)
    for _ in range(160):
        log.start(r"C:\Acme\app.exe", "a" * 110_000)
    del log.writer.events[:]
    with pytest.raises(InputError, match="too many processes share a long text"):
        read(log.to_bytes(), tmp_path)


def test_processes_that_share_one_list_of_modules(tmp_path: Path) -> None:
    log = Capture(1)
    app = log.start()
    for number in range(100):
        app.load(rf"C:\Acme\{number}.dll")
        log.start(r"C:\Acme\helper.exe")
    data = bytearray(log.to_bytes())
    table = struct.unpack_from("<Q", data, PROCESSES_AT)[0]
    count = struct.unpack_from("<I", data, table)[0]
    offsets_at = table + 4 + 4 * count
    struct.pack_into(f"<{count}I", data, offsets_at, *[struct.unpack_from("<I", data, offsets_at + 4)[0]] * count)
    with pytest.raises(InputError, match="more modules than it can hold"):
        load(bytes(data), tmp_path)


def test_events_that_share_one_long_value(tmp_path: Path) -> None:
    """An event says where its value is. In a crafted file thousands of them could name the same place."""
    value = {"Type": "REG_BINARY", "Data": bytes(60_000)}
    log = play(script(*reads(20), ("RegQueryValue", r"HKCU\Acme\Key", value)), 1)
    data = bytearray(log.to_bytes())
    row = next(row for row, event in enumerate(log.writer.events, 1) if event.op == "RegQueryValue")
    place = event_offset(data, row) + struct.unpack_from("<I", data, event_offset(data, row) + 48)[0]
    for start in (event_offset(data, other) for other in range(row - 10, row)):
        struct.pack_into("<I", data, start + 48, place - start)
    assert "skipped 10 events that could not be decoded" in load(bytes(data), tmp_path).warnings


def test_event_that_was_written_late(tmp_path: Path) -> None:
    """Events of the network are at the end of a file, but they have their place in the order of time."""
    steps = [("ReadFile", r"C:\Acme\a.txt"), ("TCP Connect", "192.0.2.7:50000 -> 203.0.113.7:443")]
    log = play(script(*steps, *reads(20), ("UDP Send", "192.0.2.7:50001 -> 203.0.113.7:53"), *steps), 1)
    data = log.to_bytes()
    first, *others = (row for row, event in enumerate(log.writer.events, 1) if event.path.startswith("192.0.2.7:"))
    assert event_offset(data, first) > event_offset(data, first + 1)
    run = load(data, tmp_path)
    found = [(event.row, event.operation) for event in run.events if event.path.startswith("192.0.2.7:")]
    assert found == [(first, "TCP Connect"), (others[0], "UDP Send"), (others[1], "TCP Connect")]
    assert not run.warnings


def test_event_with_a_wrong_size(tmp_path: Path) -> None:
    """It costs only itself, wherever it seems to end. Without the last events the run would look like a failure."""
    data = bytearray(play(script(*reads(300)), 1).to_bytes())
    rows = [event.row for event in load(bytes(data), tmp_path).events]
    struct.pack_into("<I", data, event_offset(data, 10) + 44, len(data) // 2)
    assert [event.row for event in load(bytes(data), tmp_path).events] == [row for row in rows if row != 10]


@pytest.mark.parametrize("step", [1, 2])
def test_entries_that_name_the_same_event(tmp_path: Path, step: int) -> None:
    """In a crafted file thousands of entries could name the same long event, and each of them would be read."""
    value = ("RegSetValue", r"HKCU\Acme\Key", {"Type": "REG_BINARY", "Data": bytes(60_000)})
    log = play(script(value, *reads(100)), 1)
    data = bytearray(log.to_bytes())
    row = next(row for row, event in enumerate(log.writer.events, 1) if event.op == "RegSetValue")
    table = struct.unpack_from("<Q", data, OFFSETS_AT)[0]
    for other in range(row + step, row + 100, step):
        struct.pack_into("<I", data, table + 5 * (other - 1), event_offset(data, row))
    run = load(bytes(data), tmp_path)
    assert sum(event.operation == "RegSetValue" for event in run.events) <= 1
    assert run.events[-1].operation == "Process Exit"


def test_time_beyond_every_calendar(lab: Lab) -> None:
    bad = play(APP, 9)
    for event in bad.writer.events:
        event.time = 2**63 - 1
    assert lab.compare(runs(APP), bad).differences == 0


@pytest.mark.parametrize("csv", [False, True], ids=["PML", "CSV"])
def test_events_behind_procmons_default_filter_are_dropped(lab: Lab, csv: bool) -> None:
    """One log was saved with "all events", the others through the filter."""
    extra = [
        ("QueryOpen", r"C:\Acme\part1.bin", "FAST IO DISALLOWED"),
        ("IRP_MJ_CLOSE", r"C:\Acme\part1.bin"),
        ("Process Profiling", ""),
        ("ReadFile", r"C:\Windows\core.dll", {"paging": True}),
        ("WriteFile", r"C:\$LogFile"),
    ]
    good, bad = lab.save(runs(APP), csv=csv), lab.save([play(script(*reads(20), *extra), 9)], csv=csv)
    report = lab.compare(good, bad)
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


def test_network_events_of_other_programs_only(lab: Lab) -> None:
    """If some logs have none of them, that says nothing about a program that does not use the network."""
    good = runs(APP)
    good[1].writer.events = [event for event in good[1].writer.events if not event.op.startswith("TCP")]
    report = lab.compare(good, play(APP, 9))
    assert not any("network" in warning for warning in report.warnings)


def test_log_without_network_events_is_still_compared(lab: Lab) -> None:
    """Only this program uses the network. When it does not get that far, the log looks like one with a filter."""
    good = runs(script(*reads(20), ("TCP Connect", "192.0.2.7:50000 -> 203.0.113.7:443"), *reads(20, "after")))
    bad = play(script(*reads(20), status=1), 9)
    for log in (*good, bad):
        log.writer.events = [e for e in log.writer.events if e.process != log.desktop.index or e.op[:3] != "TCP"]
    report = lab.compare(good, bad)
    assert "TCP Connect" in [item.operation for item in report.items]
    text = "no network events at all in run9.pml. If a capture filter hid them, the network differences are not real."
    assert text in report.warnings


def test_program_that_stops_using_the_registry_while_others_go_on(lab: Lab) -> None:
    good = script(*reads(20), *[("RegOpenKey", rf"HKLM\{number}") for number in range(20)])
    assert lab.compare(runs(good), play(script(*reads(20)), 9)).differences == 20


def test_capture_that_was_started_after_the_program(lab: Lab) -> None:
    late = play(script(*reads(20)), 9)
    late.writer.events = [event for event in late.writer.events if event.op != "Process Start"]
    report = lab.compare(runs(script(*reads(20))), late)
    name = f"app.exe (PID {late.programs[1].pid})"
    assert f"run9.pml: the start of {name} is not in the log, so its first events may be missing" in report.warnings


def test_exit_without_a_readable_code(tmp_path: Path) -> None:
    """The program has ended all the same."""
    log = play(APP, 1)
    data = bytearray(log.to_bytes())
    struct.pack_into("<I", data, event_offset(data, len(log.writer.events)) + 44, 0)
    assert overview(bytes(data), tmp_path).exits == {1: ""}


def test_long_list_of_processes_is_cut(tmp_path: Path) -> None:
    log = Capture()
    for number in range(40):
        log.start(rf"C:\Acme\p{number:02}.exe")
    names = r"explorer\.exe, p00\.exe, .*p28\.exe and 11 more"
    with pytest.raises(InputError, match=rf"Processes in this log: {names}\. .*faildiff processes LOG$"):
        load_runs([log.save(tmp_path)], Selection(("app.exe",)))


def test_file_that_is_no_log(tmp_path: Path) -> None:
    for content, text in ((b"", "lacks the columns"), (b"MZ\x90\0" * 100, "not a Procmon PML file")):
        with pytest.raises(InputError, match=text):
            load(content, tmp_path)
    with pytest.raises(InputError, match=r"missing\.pml"):
        load_runs([tmp_path / "missing.pml"], Selection(("app.exe",)))
    with pytest.raises(InputError):
        load_runs([tmp_path], Selection(("app.exe",)))
