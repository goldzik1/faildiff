"""Read Procmon's native PML format through procmon-parser."""

from __future__ import annotations

import mmap
import struct
from collections.abc import Iterator
from contextlib import suppress
from enum import Enum
from pathlib import Path
from typing import Any, NamedTuple

from procmon_parser import PMLError, PMLStreamReader
from procmon_parser.consts import get_error_message

from ..callsite import Module, ModuleMap
from ..details import REMOTE_THREAD
from ..model import NO_CALL_PATH, Event, Host, InputError, Process, Run, counted
from ..scope import Selection, select
from .common import background_reason, environment, finish, require_target, tidy_detail

# What the parser raises on bytes it does not expect. One odd event must not end the analysis.
_DECODE_ERRORS = (
    PMLError, NotImplementedError, struct.error, ValueError, LookupError, OverflowError, TypeError, AttributeError,
)  # fmt: skip

_MAX_SIZE = 1 << 32  # procmon-parser reads event offsets as 32-bit numbers
_MAX_TEXT = 1 << 18  # longer texts do not occur in real logs and would take the parser minutes to read
_EVENT_COUNT_AT = 0x234
_BYTES_PER_OFFSET = 5

_NUMBER = struct.Struct("<I")
_PROCESS_LINKS = struct.Struct("<IIII")  # index, PID, parent PID, index of the parent
_HEAD = struct.Struct("<IIIHHIQQIHHII")  # start of every event, "CommonEventStruct" in procmon-parser
_CLASSES = {1: "process", 2: "registry", 3: "file", 5: "network", 6: "pipe"}
_PROCESS_CLASS, _THREAD_CREATE, _PROCESS_START = 1, 3, 7

_HEX_FIELDS = frozenset(
    {
        "Image Base", "Image Size", "HandleTags", "UserFlags", "Wow64Flags", "IRP Flags", "Flags", "Arg1", "Arg2",
        "Arg3", "Arg4",
    }
)  # fmt: skip


def load_pml(path: Path, selection: Selection) -> Run:
    try:
        if path.stat().st_size >= _MAX_SIZE:
            raise InputError(
                f"{path.name}: logs of 4 GB and more cannot be read yet. Record a shorter run or use a filter."
            )
        with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return _load(path, data, selection)
    except (OSError, MemoryError, RecursionError) as error:
        raise InputError(f"{path.name}: cannot be read: {error}") from error


def _load(path: Path, data: mmap.mmap, selection: Selection) -> Run:
    reader = _open(path, data)
    header = reader.header
    listed = reader.processes()
    processes = [_process(p) for p in listed]
    numbers = _link_parents(path, data, header.process_table_offset, processes)
    scope = select(processes, selection)
    run = Run(
        label=path.name,
        source=path,
        format="PML",
        processes=processes,
        events=[],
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
        total_events=len(reader.events_offsets),
    )
    require_target(run, selection, [p.name for p in processes])

    events = _Events(data, reader, numbers, scope.members)
    maps: dict[int, ModuleMap] = {}
    for row, position, raw, origin in events:
        operation = REMOTE_THREAD if origin is _Origin.REMOTE else _operation(raw)
        event_path = raw.process.image_path if origin is _Origin.REMOTE else raw.path
        result = get_error_message(raw.result)
        detail = {name: _text(name, value) for name, value in raw.details.items()}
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
        run.events.append(
            Event(
                row=row,
                process=position,
                tid=raw.tid,
                operation=operation,
                path=event_path,
                result=result,
                detail=tidy_detail(detail),
                caller=NO_CALL_PATH if origin is _Origin.PARENT else maps[position].call_path(raw.stacktrace),
                time=raw.date_filetime,
            )
        )
    run.end_time = events.end_time
    run.event_classes = frozenset(events.classes)
    run.has_stacks = any(event.caller.frames for event in run.events)
    if not run.has_stacks:
        run.warnings.append(f"{run.label}: no usable stack traces, so call sites are not shown")
    if events.unreadable:
        run.warnings.append(f"{run.label}: skipped {counted(events.unreadable, 'event')} that could not be decoded")
    if events.without_detail:
        run.warnings.append(f"{run.label}: Detail could not be decoded for {counted(events.without_detail, 'event')}")
    return finish(run, selection)


def _open(path: Path, data: mmap.mmap) -> PMLStreamReader:
    """Check the sizes a damaged or crafted file could lie about, then let procmon-parser read the tables."""
    try:
        count = _NUMBER.unpack_from(data, _EVENT_COUNT_AT)[0]
        if count * _BYTES_PER_OFFSET > len(data):
            raise InputError(f"{path.name}: damaged PML file: it promises more events than it can hold")
        strings = struct.unpack_from("<Q", data, _EVENT_COUNT_AT + 36)[0]
        if strings and _longest_text(data, strings) > _MAX_TEXT:
            raise InputError(f"{path.name}: damaged PML file: impossible text length")
        return PMLStreamReader(data)
    except PMLError as error:
        if "closed cleanly" in str(error):
            raise InputError(
                f"{path.name}: Procmon was not closed properly while it wrote this log. Stop it with "
                "File > Exit or Procmon.exe /Terminate before you copy the log or reset the machine."
            ) from error
        raise InputError(f"{path.name}: not a readable PML file: {error}") from error
    except _DECODE_ERRORS as error:
        raise InputError(f"{path.name}: damaged or incomplete PML file, maybe a copy that was cut off") from error


def _longest_text(data: mmap.mmap, table: int) -> int:
    count = _NUMBER.unpack_from(data, table)[0]
    if count * _NUMBER.size > len(data):
        raise struct.error
    offsets = struct.unpack_from(f"<{count}I", data, table + _NUMBER.size)
    return max((_NUMBER.unpack_from(data, table + offset)[0] for offset in offsets), default=0)


def _link_parents(path: Path, data: mmap.mmap, table: int, processes: list[Process]) -> dict[int, int]:
    """Fill in the parents and return the position of each process by its number inside the file.

    The number of the parent is in the process table, but procmon-parser does not expose it.
    Parent PIDs cannot replace it: PIDs are reused, and in a virtual machine that corrects
    its clock a parent can seem to start after its child.
    """
    count = _NUMBER.unpack_from(data, table)[0]
    offsets = struct.unpack_from(f"<{count}I", data, table + _NUMBER.size * (1 + count))
    links = [_PROCESS_LINKS.unpack_from(data, table + offset) for offset in offsets]
    numbers = {number: i for i, (number, _, _, _) in enumerate(links)}
    if len(numbers) != len(processes):
        raise InputError(f"{path.name}: damaged PML file: the process table contradicts itself")
    for i, (_, _, parent_pid, parent_number) in enumerate(links):
        parent = numbers.get(parent_number, i)
        if parent != i and processes[parent].pid == parent_pid:
            processes[i].parent = parent
    return numbers


class _Origin(Enum):
    """Whose thread made an event. Its thread ID and its stack belong to that process."""

    OWN = "own"
    PARENT = "parent"  # the start of a process and its first thread are the work of the parent
    REMOTE = "remote"  # a process in scope created a thread inside another process


class _Found(NamedTuple):
    row: int
    position: int  # process that the event is attributed to
    event: Any
    origin: _Origin


class _Events:
    """Decodes the events of chosen processes and survives the ones that procmon-parser cannot read."""

    def __init__(self, data: mmap.mmap, reader: PMLStreamReader, numbers: dict[int, int], members: frozenset[int]):
        self._data = data
        self._reader = reader
        self._numbers = numbers
        self._members = members
        self._fallback: PMLStreamReader | None = None
        self._pointer = 8 if reader.header.is_64bit else 4
        self.unreadable = 0
        self.without_detail = 0
        self.end_time = 0
        self.classes: set[str] = set()

    def __iter__(self) -> Iterator[_Found]:
        owner: dict[int, int] = {}  # TID -> process
        starting: set[int] = set()  # processes that still wait for their first thread
        previous = 0
        for row, offset in enumerate(self._reader.events_offsets, 1):
            try:
                head = _HEAD.unpack_from(self._data, offset)
            except struct.error:
                self.unreadable += 1
                continue
            number, tid, group, operation, _, _, _, time, _, depth, _, size, _ = head
            process = self._numbers.get(number, -1)
            if offset <= previous or size > _MAX_TEXT or process < 0:
                self.unreadable += 1
                continue
            previous = offset
            self.end_time = max(self.end_time, time)
            if group in _CLASSES:
                self.classes.add(_CLASSES[group])
            origin, actor = _Origin.OWN, process
            if group == _PROCESS_CLASS and operation == _PROCESS_START:
                origin = _Origin.PARENT
                starting.add(process)
            elif group == _PROCESS_CLASS and operation == _THREAD_CREATE:
                if process in starting:
                    origin = _Origin.PARENT
                    starting.remove(process)
                elif owner.get(tid, process) != process:
                    origin, actor = _Origin.REMOTE, owner[tid]
                self._claim(owner, offset + _HEAD.size + depth * self._pointer, process)
            elif tid:
                owner[tid] = process
            if origin is _Origin.REMOTE and actor not in self._members:
                origin, actor = _Origin.PARENT, process  # somebody else reached into the program
            if actor not in self._members:
                continue
            event = self._decode(offset)
            if event is None:
                self.unreadable += 1
            else:
                yield _Found(row, actor, event, origin)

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
        if _operation(event) == "QueryDirectory":  # without Detail its path lacks the search pattern
            return None
        self.without_detail += 1
        return event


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
        end_time=raw.end_time or 0,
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
