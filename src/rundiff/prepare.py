"""Digest one run into the parts that do not depend on what it will be compared with.

Calibration compares the same runs again and again. Doing the per-event work once makes
each further comparison proportional to the number of distinct operations, not events.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .details import ENTRIES, ENTRY_SEPARATOR, compared_fields, is_bookkeeping, operation_of, outcome
from .model import Run, whole_number
from .normalize import Masked, Normalizer, Places, arguments, shape

# A field with more distinct values than this is not compared. Listings of big directories are.
_MAX_VALUES = {ENTRIES: 100_000}
_DEFAULT_MAX_VALUES = 256

_MAX_OUTCOMES = 32  # a longer story of one operation is a polling loop


@dataclass(slots=True)
class Spot:
    """All events of one process that perform the same operation on the same path."""

    process: int
    operation: str
    path: Masked
    first: int  # position in Run.events
    is_bookkeeping: bool
    results: Counter[str] = field(default_factory=Counter)
    first_by_result: dict[str, int] = field(default_factory=dict)
    outcomes: list[str] = field(default_factory=list)  # in order, repetitions collapsed
    fields: dict[str, dict[Masked, int]] = field(default_factory=dict)  # field -> value -> first event
    crowded: set[str] = field(default_factory=set)  # fields with too many values
    callers: set[str] = field(default_factory=set)

    def note(self, name: str, value: Masked, position: int) -> None:
        values = self.fields.setdefault(name, {})
        if len(values) < _MAX_VALUES.get(name, _DEFAULT_MAX_VALUES):
            values.setdefault(value, position)
        elif value not in values:
            self.crowded.add(name)

    def add_result(self, result: str, position: int) -> None:
        self.results[result] += 1
        self.first_by_result.setdefault(result, position)
        end = outcome(result)
        if end and len(self.outcomes) <= _MAX_OUTCOMES and (not self.outcomes or self.outcomes[-1] != end):
            self.outcomes.append(end)


@dataclass(slots=True)
class Thread:
    """Events of one thread in order. A TID that is used again starts a new Thread."""

    process: int
    tid: int  # 0 for network events, which Procmon does not attribute to a thread
    is_main: bool
    events: list[int] = field(default_factory=list)


class Prepared:
    def __init__(self, run: Run, places: Places | None = None):
        self.run = run
        self.normalizer = Normalizer.for_run(run, places)
        self.spots: list[Spot] = []
        self.spot_of: list[int] = []  # event position -> spot
        self.threads: list[Thread] = []
        self.thread_of: list[int] = []  # event position -> thread, empty without TIDs
        self.place_in_thread: list[int] = []
        self.arguments: dict[int, Masked] = {}  # process -> command line without the program
        self.images: dict[int, Masked] = {}  # process -> path of the program
        self._content: dict[int, frozenset[tuple[str, str]]] = {}
        self._collect_spots()
        self.literals = frozenset(self.normalizer.literals)
        self.temporary = frozenset(self.normalizer.temporary)
        if run.has_threads:
            self._collect_threads()

    @property
    def label(self) -> str:
        return self.run.label

    def content(self, process: int) -> frozenset[tuple[str, str]]:
        """What a process did, in a form that can be compared between runs."""
        if not self._content:
            found: dict[int, set[tuple[str, str]]] = {}
            for spot in self.spots:
                found.setdefault(spot.process, set()).add((spot.operation, shape(spot.path)))
            self._content = {number: frozenset(items) for number, items in found.items()}
        return self._content.get(process, frozenset())

    def _collect_spots(self) -> None:
        mask = self.normalizer.mask
        numbers: dict[tuple[int, str, str], int] = {}
        for position, event in enumerate(self.run.events):
            operation = operation_of(event)
            key = (event.process, operation, event.path.lower())
            number = numbers.get(key)
            if number is None:
                number = numbers[key] = len(self.spots)
                path = mask(event.path, network=operation.startswith(("TCP ", "UDP ")))
                bookkeeping = is_bookkeeping(event.path, event.caller)
                self.spots.append(Spot(event.process, operation, path, position, bookkeeping))
            self.spot_of.append(number)
            spot = self.spots[number]
            spot.add_result(event.result, position)
            if spot.is_bookkeeping:
                spot.is_bookkeeping = is_bookkeeping(event.path, event.caller)
            if event.caller.key:
                spot.callers.add(event.caller.key)
            for name, value in compared_fields(event).items():
                for item in value.split(ENTRY_SEPARATOR) if name == ENTRIES else (value,):
                    spot.note(name, mask(item, is_value=True), position)
        for index in {spot.process for spot in self.spots} | set(self.run.targets):
            process = self.run.processes[index]
            self.arguments[index] = mask(arguments(process.command_line), is_value=True)
            self.images[index] = mask(process.image_path or process.name)

    def _collect_threads(self) -> None:
        main = self._main_threads()
        waiting = dict(main)
        current: dict[tuple[int, int], int] = {}
        ended: set[int] = set()
        for position, event in enumerate(self.run.events):
            tid = event.tid or 0
            if self._is_birth(event.process, position, main):
                tid = main[event.process]
            key = (event.process, tid)
            number = current.get(key)
            # The end of a process is recorded after the end of its last thread, with the ID of that thread.
            if number is None or (number in ended and event.operation != "Process Exit"):
                number = current[key] = len(self.threads)
                is_main = waiting.get(event.process) == tid
                if is_main:
                    del waiting[event.process]
                self.threads.append(Thread(event.process, tid, is_main))
            self.thread_of.append(number)
            self.place_in_thread.append(len(self.threads[number].events))
            self.threads[number].events.append(position)
            if event.operation == "Thread Exit":
                ended.add(number)

    def _is_birth(self, process: int, position: int, main: dict[int, int]) -> bool:
        """The start of a process and of its first thread are recorded with the thread ID of the parent."""
        event = self.run.events[position]
        if process not in main:
            return False
        return event.operation == "Process Start" or _created_thread(event.operation, event.detail) == main[process]

    def _main_threads(self) -> dict[int, int]:
        """TID of the first thread of each process."""
        main: dict[int, int] = {}
        for event in self.run.events:
            if event.process in main or event.operation == "Process Start":
                continue
            created = _created_thread(event.operation, event.detail)
            if created or event.tid:
                main[event.process] = created or event.tid or 0
        return main


def _created_thread(operation: str, detail: object) -> int:
    text = detail.get("Thread ID", "") if operation == "Thread Create" and isinstance(detail, dict) else ""
    return whole_number(text) or 0
