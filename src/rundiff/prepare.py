"""Digest one run into the parts that do not depend on what it will be compared with.

Calibration compares the same runs again and again. Doing the per-event work once makes
each further comparison proportional to the number of distinct operations, not events.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field

from .details import ENTRIES, ENTRY_SEPARATOR, LAST_CHANGE, compared_fields, is_bookkeeping, operation_of, outcome
from .model import Run, whole_number
from .normalize import Masked, Normalizer, Places, arguments, shape

# A field with more distinct values than this is not compared. Listings of big directories are.
_MAX_VALUES = {ENTRIES: 100_000}
_DEFAULT_MAX_VALUES = 256

_MAX_OUTCOMES = 32  # a longer story of one operation is a polling loop


@dataclass(slots=True)
class Spot:
    """All requests of one process for the same operation on the same path, as positions in Run.events."""

    process: int
    operation: str
    path: Masked
    is_bookkeeping: bool
    requests: list[int] = field(default_factory=list)
    results: dict[str, int] = field(default_factory=dict)  # result -> first request with it
    outcomes: list[str] = field(default_factory=list)  # in order, repetitions collapsed
    turns: list[int] = field(default_factory=list)  # the request that began each of the outcomes
    fields: dict[str, dict[Masked, int]] = field(default_factory=dict)  # field -> value -> first request with it
    crowded: set[str] = field(default_factory=set)  # fields with too many values
    callers: set[str] = field(default_factory=set)

    @property
    def first(self) -> int:
        return self.requests[0]

    def number_of(self, request: int) -> int:
        """1 for the first request, 2 for the second, and so on."""
        return bisect_right(self.requests, request)

    def add(self, position: int, result: str) -> None:
        self.requests.append(position)
        self.results.setdefault(result, position)
        end = outcome(result)
        if end and len(self.outcomes) <= _MAX_OUTCOMES and (not self.outcomes or self.outcomes[-1] != end):
            self.outcomes.append(end)
            self.turns.append(position)

    def note(self, name: str, value: Masked, position: int) -> None:
        values = self.fields.setdefault(name, {})
        if len(values) < _MAX_VALUES.get(name, _DEFAULT_MAX_VALUES):
            values.setdefault(value, position)
        elif value not in values:
            self.crowded.add(name)


@dataclass(slots=True)
class Thread:
    """Events of one thread in order. A TID that is used again starts a new Thread."""

    process: int
    tid: int  # 0 for network events, which Procmon does not attribute to a thread
    is_main: bool
    events: list[int] = field(default_factory=list)


class Prepared:
    def __init__(self, run: Run, places: Places | None = None, *, with_details: bool = True):
        """`with_details`: every log of the comparison has a Detail column, so it may be part of an operation's name."""
        self.run = run
        self.normalizer = Normalizer.for_run(run, places)
        self._with_details = with_details
        self.spots: list[Spot] = []
        self.spot_of: list[int] = []  # event position -> spot
        self.threads: list[Thread] = []
        self.thread_of: list[int] = []  # event position -> thread, empty without TIDs
        self.place_in_thread: list[int] = []
        self.arguments: dict[int, Masked] = {}  # process -> command line without the program
        self.images: dict[int, Masked] = {}  # process -> path of the program
        self.dated: dict[Masked, int] = {}  # file -> first event that tells when it was last changed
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
            operation = operation_of(event) if self._with_details else event.operation
            key = (event.process, operation, event.path.lower())
            number = numbers.get(key)
            if number is None:
                number = numbers[key] = len(self.spots)
                path = mask(event.path, network=operation.startswith(("TCP ", "UDP ")))
                self.spots.append(Spot(event.process, operation, path, is_bookkeeping(event.path, event.caller)))
            self.spot_of.append(number)
            spot = self.spots[number]
            spot.add(position, event.result)
            if spot.is_bookkeeping:
                spot.is_bookkeeping = is_bookkeeping(event.path, event.caller)
            if event.caller.key:
                spot.callers.add(event.caller.key)
            if event.detail and event.detail.get(LAST_CHANGE) and not spot.is_bookkeeping:
                self.dated.setdefault(spot.path, position)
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
