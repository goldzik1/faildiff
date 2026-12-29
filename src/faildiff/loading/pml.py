"""Read Procmon's native PML format through procmon-parser."""

from __future__ import annotations

import mmap
import struct
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from enum import Enum
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any, NamedTuple

from procmon_parser import PMLError, PMLStreamReader
from procmon_parser.consts import EventClassOperation, get_error_message
from procmon_parser.stream_logs_format import Header

from ..callsite import Module, ModuleMap
from ..details import EXIT_STATUS, REMOTE_THREAD, needs_detail
from ..model import NO_CALL_PATH, Event, Host, InputError, Overview, Process, Run, counted
from ..scope import Selection, select
from .common import background_reason, environment, finish, require_target, tidy_detail

# What the parser raises on bytes it does not expect. One odd event must not end the analysis.
_DECODE_ERRORS = (
    PMLError, NotImplementedError, struct.error, ValueError, LookupError, OverflowError, TypeError, AttributeError,
)  # fmt: skip

_MAX_SIZE = 1 << 32  # procmon-parser reads event offsets as 32-bit numbers
_MAX_TEXT = 1 << 18  # longer texts do not occur in real logs and would take the parser minutes to read
_BYTES_PER_OFFSET = 5
_BYTES_PER_MODULE = 56  # in the log of a 32-bit Windows, 64 otherwise

_SHORT, _NUMBER = struct.Struct("<H"), struct.Struct("<I")
_PROCESS_LINKS = struct.Struct("<IIII")  # index, PID, parent PID, index of the parent
_HEAD = struct.Struct("<IIIHHIQQIHHII")  # start of every event, "CommonEventStruct" in procmon-parser
_ENDS = struct.Struct("<H6x16s16sHH")  # network events: flags, addresses and ports of both ends
_CLASSES = {1: "process", 2: "registry", 3: "file", 5: "network", 6: "pipe"}
_PROCESS_CREATE, _THREAD_CREATE, _PROCESS_START = (1, 1), (1, 3), (1, 7)  # class and number of the operation
_PROCESS_EXIT = 1, 2
_OPERATIONS = {
    (group.value, kind.value): kind.csv_name for group, kinds in EventClassOperation.items() for kind in kinds
}
_NETWORK = 5
_LONGEST_COMPUTER_NAME = 15  # the header has no room for more

_MISREAD = ("WriteLength", "ReadLength")  # procmon-parser 0.4.0 takes them from the wrong place in 64-bit logs
_HEX_FIELDS = frozenset(
    {
        "Image Base", "Image Size", "HandleTags", "UserFlags", "Wow64Flags", "IRP Flags", "Flags", "Arg1", "Arg2",
        "Arg3", "Arg4",
    }
)  # fmt: skip


def load_pml(path: Path, selection: Selection) -> Run:
    with _mapped(path) as data:
        return _load(path, data, selection)


def load_overview(path: Path) -> Overview:
    with _mapped(path) as data:
        reader = _open(path, data)
        processes = [_process(p) for p in reader.processes()]
        numbers = _link_parents(path, data, reader.header.process_table_offset, processes)
        host = Host(computer=reader.header.computer_name)
        run = Run(path.name, path, "PML", processes, events=[], targets=[], host=host, has_date=True)
        return _Events(data, reader, numbers, frozenset()).overview(run)


@contextmanager
def _mapped(path: Path) -> Iterator[mmap.mmap]:
    try:
        if path.stat().st_size >= _MAX_SIZE:
            raise InputError(f"{path}: logs of 4 GB and more cannot be read yet. Record a shorter run or use a filter.")
        with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            yield data
    except (OSError, MemoryError, RecursionError) as error:
        raise InputError(f"{path}: cannot be read: {error}") from error


def _load(path: Path, data: mmap.mmap, selection: Selection) -> Run:
    reader = _open(path, data)
    header = reader.header
    listed = reader.processes()
    processes = [_process(p) for p in listed]
    numbers = _link_parents(path, data, header.process_table_offset, processes)
    scope = select(processes, selection)
    kept: list[Event] = []
    run = Run(
        label=path.name,
        source=path,
        format="PML",
        processes=processes,
        events=kept,
        targets=scope.targets,
        included=scope.included,
        host=Host(
            computer=header.computer_name,
            system=f"Windows {header.windows_major_number}.{header.windows_minor_number}.{header.windows_build_number}",
            system_root=header.system_root or "C:\\Windows",
            processors=header.number_of_logical_processors,
            memory=header.ram_memory_size,
        ),
        has_date=True,
    )
    require_target(run, selection)

    events = _Events(data, reader, numbers, scope.members)
    maps: dict[int, ModuleMap] = {}
    for row, position, raw, origin, address in events:
        operation = REMOTE_THREAD if origin is _Origin.REMOTE else _operation(raw)
        event_path = raw.process.image_path if origin is _Origin.REMOTE else raw.path
        result = get_error_message(raw.result)
        detail = {name: _text(name, value) for name, value in raw.details.items() if name not in _MISREAD}
        reason = background_reason(operation, event_path, result, detail)
        if reason:
            run.dropped[reason] += 1
            continue
        process = processes[position]
        if operation == "Process Start":
            process.current_directory = detail.get("Current directory", "")
            process.environment = environment(detail.get("Environment", ""))
        if position not in maps:
            maps[position] = ModuleMap(
                (Module(m.path, m.base_address, m.size, m.timestamp, m.version) for m in listed[position].modules),
                image_path=process.image_path,
                system_root=run.host.system_root,
                is_64bit_system=bool(header.is_64bit),
            )
            process.build = maps[position].image_build
            process.modules = maps[position].builds
        kept.append(
            Event(
                row=row,
                process=position,
                tid=raw.tid,
                operation=operation,
                path=event_path,
                result=result,
                detail=tidy_detail(detail),
                caller=NO_CALL_PATH if origin is _Origin.OTHER else maps[position].call_path(raw.stacktrace),
                time=raw.date_filetime,
                address=address,
            )
        )
    run.end_time = events.end_time
    run.event_classes = frozenset(events.classes)
    run.undecoded = events.undecoded
    if not any(event.caller.frames for event in run.events):
        run.warnings.append("no usable stack traces, so call sites are not shown")
    if events.unreadable:
        run.warnings.append(f"skipped {counted(events.unreadable, 'event')} that could not be decoded")
    if events.without_detail:
        run.warnings.append(f"Detail could not be decoded for {counted(events.without_detail, 'event')}")
    return finish(run, selection)


def _open(path: Path, data: mmap.mmap) -> PMLStreamReader:
    """Check the sizes a damaged or crafted file could lie about, then let procmon-parser read the tables."""
    try:
        _check_sizes(data, Header(data))
        data.seek(0)
        return PMLStreamReader(data)
    except (PMLError, NotImplementedError) as error:
        if "closed cleanly" in str(error):
            raise InputError(
                f"{path}: Procmon was not closed properly while it wrote this log. Stop it with "
                "File > Exit or Procmon.exe /Terminate before you copy the log or reset the machine."
            ) from error
        raise InputError(f"{path}: not a readable PML file: {error}") from error
    except _DECODE_ERRORS as error:
        raise InputError(f"{path}: damaged or incomplete PML file, maybe a copy that was cut off") from error


def _check_sizes(data: mmap.mmap, header: Header) -> None:
    """Refuse tables that promise more than the file can hold.

    In a crafted file many entries can point to the same text or to the same list of modules. procmon-parser
    reads it anew for each of them, so without this check it could be busy for minutes with 100 KB.
    """
    if header.number_of_events * _BYTES_PER_OFFSET > len(data):
        raise PMLError("it promises more events than it can hold")
    total = 0
    for length in _text_lengths(data, header):
        total += length
        if length > _MAX_TEXT or total > len(data) or length % 2:  # an odd one puts the parser out of step
            raise PMLError("impossible text length")
    count_at = 104 if header.is_64bit else 100  # where a process record has the number of its modules
    records = _process_records(data, header.process_table_offset)
    if sum(_NUMBER.unpack_from(data, at + count_at)[0] for at in records) * _BYTES_PER_MODULE > len(data):
        raise PMLError("it promises more modules than it can hold")


def _text_lengths(data: mmap.mmap, header: Header) -> Iterator[int]:
    """Bytes of every text in the tables of strings, of host names and of port names."""
    table = header.strings_table_offset
    count = _NUMBER.unpack_from(data, table)[0]
    for offset in struct.unpack_from(f"<{count}I", data, table + _NUMBER.size):
        yield _NUMBER.unpack_from(data, table + offset)[0]
    position = header.hosts_and_ports_tables_offset
    for key_size in (16, 4):  # an IP address, a port with its protocol
        count = _NUMBER.unpack_from(data, position)[0]
        position += _NUMBER.size
        for _ in range(count):
            length = _NUMBER.unpack_from(data, position + key_size)[0]
            yield length
            position += key_size + _NUMBER.size + length


def _process_records(data: mmap.mmap, table: int) -> list[int]:
    count = _NUMBER.unpack_from(data, table)[0]
    offsets = struct.unpack_from(f"<{count}I", data, table + _NUMBER.size * (1 + count))  # behind the process numbers
    return [table + offset for offset in offsets]


def _link_parents(path: Path, data: mmap.mmap, table: int, processes: list[Process]) -> dict[int, int]:
    """Fill in the parents and return the position of each process by its number inside the file.

    The number of the parent is in the process table, but procmon-parser does not expose it.
    Parent PIDs cannot replace it: PIDs are reused, and in a virtual machine that corrects
    its clock a parent can seem to start after its child.
    """
    links = [_PROCESS_LINKS.unpack_from(data, record) for record in _process_records(data, table)]
    numbers = {number: i for i, (number, _, _, _) in enumerate(links)}
    if len(numbers) != len(processes):
        raise InputError(f"{path}: damaged PML file: the process table contradicts itself")
    for i, (_, _, parent_pid, parent_number) in enumerate(links):
        parent = numbers.get(parent_number, i)
        if parent != i and processes[parent].pid == parent_pid:
            processes[i].parent = parent
    return numbers


class _Origin(Enum):
    """Whose thread made an event. Its thread ID and its stack belong to that process."""

    OWN = "own"
    OTHER = "other"  # the parent starts a process and its first thread, a service can start a child for a program
    REMOTE = "remote"  # a process in scope created a thread inside another process


class _Head(NamedTuple):
    """What an event says without its Detail."""

    row: int
    offset: int  # of the event in the file
    detail: int  # offset of its Detail
    process: int
    tid: int
    operation: tuple[int, int]  # class and number


class _Found(NamedTuple):
    row: int
    position: int  # process that the event is attributed to
    event: Any
    origin: _Origin
    address: str


class _Events:
    """Decodes the events of chosen processes and survives the ones that procmon-parser cannot read."""

    def __init__(self, data: mmap.mmap, reader: PMLStreamReader, numbers: dict[int, int], members: frozenset[int]):
        self._data = data
        self._reader = reader
        self._numbers = numbers
        self._members = members
        self._fallback: PMLStreamReader | None = None
        self._pointer = 8 if reader.header.is_64bit else 4
        self._computer: str = reader.header.computer_name.lower()
        self.unreadable = 0
        self.undecoded: Counter[str] = Counter()  # operations of unreadable events, as far as they are known
        self.without_detail = 0
        self.end_time = 0
        self.classes: set[str] = set()

    def __iter__(self) -> Iterator[_Found]:
        owner: dict[int, int] = {}  # TID -> process
        starting: set[int] = set()  # processes that still wait for their first thread
        for row, offset, detail, process, tid, operation in self._heads():
            origin, actor = _Origin.OWN, process
            is_foreign = owner.get(tid, process) != process
            if operation == _PROCESS_START:
                origin = _Origin.OTHER
                starting.add(process)
            elif operation == _PROCESS_CREATE:  # says nothing about the thread, which can be one of a service (UAC)
                origin = _Origin.OTHER if is_foreign else _Origin.OWN
            elif operation == _THREAD_CREATE:
                if process in starting:
                    origin = _Origin.OTHER
                    starting.remove(process)
                elif is_foreign:
                    origin, actor = _Origin.REMOTE, owner[tid]
                self._claim(owner, detail, process)
            elif tid:
                owner[tid] = process
            if origin is _Origin.REMOTE and actor not in self._members:
                origin, actor = _Origin.OTHER, process  # somebody else reached into the program
            if actor not in self._members:
                continue
            event = self._decode(offset)
            if event is None:
                self.unreadable += 1
                continue
            address = self._address(detail, event.path) if operation[0] == _NETWORK else ""
            yield _Found(row, actor, event, origin, address)

    def _heads(self) -> Iterator[_Head]:
        """The events of all processes in the order of time.

        The file has another order, because Procmon learns late of what happens in the network and writes such
        events behind the others. No two may share bytes: crafted ones could all refer to the same long data.
        """
        data = self._data
        left = len(data)  # bytes for extra data, which does not have to lie next to its event
        starts = [*self._reader.events_offsets, self._reader.header.events_offsets_array_offset, len(data)]
        starts.sort()
        place = 0
        for row, offset in enumerate(self._reader.events_offsets, 1):
            try:
                number, tid, group, kind, _, _, _, time, _, depth, _, size, extra = _HEAD.unpack_from(data, offset)
                extra_size = _SHORT.unpack_from(data, offset + extra)[0] if extra else 0
            except struct.error:
                self.unreadable += 1
                continue
            if starts[place] != offset:
                place = bisect_left(starts, offset)
            place += 1  # the next event in the file, or the same one if another entry names it, too
            process = self._numbers.get(number, -1)
            detail = offset + _HEAD.size + depth * self._pointer
            if detail + size > starts[place] or size > _MAX_TEXT or extra_size > left or process < 0:
                self.unreadable += 1
                continue
            left -= extra_size
            self.end_time = max(self.end_time, time)
            if group in _CLASSES:
                self.classes.add(_CLASSES[group])
            yield _Head(row, offset, detail, process, tid, (group, kind))

    def overview(self, run: Run) -> Overview:
        """Count the events of all processes. Only the end of a process is decoded, for its exit code."""
        overview = Overview(run)
        for head in self._heads():
            if not overview.begin_time:
                overview.begin_time = _HEAD.unpack_from(self._data, head.offset)[7]
            overview.operations[head.process, _OPERATIONS.get(head.operation, "")] += 1
            if head.operation == _PROCESS_EXIT:
                event = self._decode(head.offset)
                status = event.details.get(EXIT_STATUS, "") if event else ""
                overview.exits.setdefault(head.process, _text(EXIT_STATUS, status))
        run.end_time, run.event_classes = self.end_time, frozenset(self.classes)
        if self.unreadable:
            run.warnings.append(f"{counted(self.unreadable, 'damaged event')} not counted")
        return overview

    def _claim(self, owner: dict[int, int], detail: int, process: int) -> None:
        with suppress(struct.error):  # the event is counted as unreadable when it is decoded
            owner[_NUMBER.unpack_from(self._data, detail)[0]] = process

    def _decode(self, offset: int) -> Any:
        try:
            return self._reader.get_event_at_offset(offset)
        except _DECODE_ERRORS:
            pass
        if self._fallback is None:
            self._data.seek(0)
            self._fallback = PMLStreamReader(self._data, should_get_details=False)
        try:
            event = self._fallback.get_event_at_offset(offset)
        except _DECODE_ERRORS:
            return None
        if needs_detail(operation := _operation(event)):
            self.undecoded[operation] += 1
            return None
        self.without_detail += 1
        return event

    def _address(self, detail: int, shown: str) -> str:
        """Both ends of a connection as numbers, or "" when Procmon shows just that. Not every log has the names."""
        flags, source, target, source_port, target_port = _ENDS.unpack_from(self._data, detail)
        source_name, _, target_name = shown.partition(" -> ")
        source, target = self._host(source, flags & 1, source_name), self._host(target, flags & 2, target_name)
        address = f"{source}:{source_port} -> {target}:{target_port}"
        return "" if address == shown else address

    def _host(self, ip: bytes, is_ipv4: int, shown: str) -> str:
        """An IP address the way procmon-parser writes one without a name.

        The own computer has another address in every network, so its name says more.
        """
        if shown.partition(":")[0].partition(".")[0][:_LONGEST_COMPUTER_NAME].lower() == self._computer:
            return self._computer
        return str(IPv4Address(ip[:4])) if is_ipv4 else ":".join(f"{part:x}" for part in struct.unpack(">8H", ip))


def _process(raw: Any) -> Process:
    return Process(
        pid=raw.pid,
        name=raw.process_name,
        image_path=raw.image_path,
        command_line=raw.command_line,
        user=raw.user,
        integrity=raw.integrity,
        version=raw.version,
        is_64bit=bool(raw.is_process_64bit),
        start_time=raw.start_time or 0,
    )


def _operation(raw: Any) -> str:
    if raw.unknown_sub_operation is not None:
        return f"{raw.operation.csv_name} (sub-operation {raw.unknown_sub_operation})"
    return f"{raw.network_protocol} {raw.operation.csv_name}" if raw.network_protocol else str(raw.operation.csv_name)


def _text(name: str, value: Any) -> str:
    """Write a value the way Procmon does."""
    if isinstance(value, bytes):
        return value.hex(" ").upper()
    if isinstance(value, (list, tuple)):
        return ("\n" if name == "Environment" else ", ").join(map(str, value))
    if isinstance(value, int) and name in _HEX_FIELDS:
        return f"0x{value:x}"
    if name == "Exit Status" and isinstance(value, int) and value >= 0x8000_0000:
        value -= 0x1_0000_0000
    return str(value)
