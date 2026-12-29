"""Plain data shared by every stage: runs, processes, events and call paths."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

TICKS_PER_SECOND = 10_000_000
_LONGEST_NUMBER = 20  # digits of a 64-bit number


class InputError(Exception):
    """A log cannot be used. The message is meant for the person who ran the command."""


def counted(number: int, noun: str) -> str:
    """ "1 event", "2 events": for messages."""
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def whole_number(text: str) -> int | None:
    """The number a log field holds, or None. A log can hold anything: "²" counts as a digit, and int() has a limit."""
    digits = text.strip()
    is_number = digits.isascii() and digits.removeprefix("-").isdigit() and len(digits) <= _LONGEST_NUMBER
    return int(digits) if is_number else None


@dataclass(frozen=True, slots=True)
class Build:
    """Identity of one compiled file.

    No single attribute is enough. Versions are often missing, and reproducible builds
    keep the same PE timestamp while every address moves.
    """

    name: str
    size: int
    timestamp: int
    version: str = ""

    @property
    def identity(self) -> str:
        """Equal only for the same compiled file. Empty when the log has no evidence either way."""
        if not self.timestamp and not self.version:
            return ""
        return f"{self.name}/{self.size:x}/{self.timestamp:x}/{self.version}"


@dataclass(frozen=True, slots=True)
class Frame:
    """One stack frame outside the system DLLs.

    `offset` is an RVA, or an absolute address when `module` is empty because the
    address lies outside every module that Procmon recorded.
    """

    module: str
    offset: int
    build: Build | None = None

    def __str__(self) -> str:
        if self.module:
            return f"{self.module}+0x{self.offset:x}"
        return f"0x{self.offset:x} (outside every recorded module)"


@dataclass(frozen=True, slots=True)
class CallPath:
    """How the program reached one operation."""

    frames: tuple[Frame, ...] = ()  # innermost first, system DLLs left out
    via: tuple[str, ...] = ()  # system DLLs between the operation and the first of these frames
    key: str = ""  # equal keys mean the same code in the same builds; "" when that cannot be told


NO_CALL_PATH = CallPath()


@dataclass(slots=True)
class Process:
    pid: int
    name: str
    parent: int | None = None  # position in Run.processes, never a PID
    image_path: str = ""
    command_line: str = ""
    user: str = ""
    integrity: str = ""
    version: str = ""
    is_64bit: bool | None = None
    build: Build | None = None
    start_time: int = 0
    current_directory: str = ""
    environment: dict[str, str] = field(default_factory=dict)
    modules: dict[str, Build] = field(default_factory=dict)  # path -> build, PML only


@dataclass(slots=True)
class Event:
    row: int  # 1-based position in the original, unfiltered log
    process: int  # position in Run.processes
    tid: int | None
    operation: str
    path: str
    result: str
    detail: Mapping[str, str] | None = None  # None: not available, which is not the same as empty
    caller: CallPath = NO_CALL_PATH
    time: int = 0  # ticks of 100 ns; only differences and the time of day are meaningful
    address: str = ""  # path of a network event with numbers, set only when Procmon shows names instead


@dataclass(frozen=True, slots=True)
class Host:
    computer: str = ""
    system: str = ""
    system_root: str = "C:\\Windows"
    processors: int = 0
    memory: int = 0  # bytes


@dataclass(slots=True)
class Run:
    label: str
    source: Path
    format: str  # "PML" or "CSV"
    processes: list[Process]
    events: Sequence[Event]  # only processes in scope, in log order
    targets: list[int]  # processes named by the user, see finish(); compare() puts one first that all runs have
    included: frozenset[int] = frozenset()  # processes added with --include-process
    unseen: frozenset[int] = frozenset()  # processes that the program started and that have no event in the log
    copies: frozenset[int] = frozenset()  # of a program that starts in the log, but these ran before it began
    host: Host = field(default_factory=Host)
    has_threads: bool = True
    has_details: bool = True
    has_date: bool = False  # event times are absolute, not only a time of day
    end_time: int = 0  # time of the last event of the whole log
    event_classes: frozenset[str] = frozenset()  # recorded anywhere in the log, by any process
    dropped: Counter[str] = field(default_factory=Counter)
    undecoded: Counter[str] = field(default_factory=Counter)  # events left out because their Detail was unreadable
    warnings: list[str] = field(default_factory=list)  # about this log, without its name


@dataclass(slots=True)
class Overview:
    """Which processes a log has. Their events are only counted, because reading each one takes much longer."""

    run: Run  # with all processes and without events
    operations: Counter[tuple[int, str]] = field(default_factory=Counter)  # (process, operation) -> number of events
    exits: dict[int, str] = field(default_factory=dict)  # process -> Exit Status as recorded, "" when unknown
    begin_time: int = 0  # time of the first event, in the ticks of Run.end_time
    chosen: frozenset[int] = frozenset()  # the processes that the user wants to see
