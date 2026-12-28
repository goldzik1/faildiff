"""Digest one run into the parts that do not depend on what it will be compared with.

Calibration compares the same runs again and again. Doing the per-event work once makes
each further comparison proportional to the number of distinct operations, not events.
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field

from .details import (
    ENTRIES,
    ENTRY_SEPARATOR,
    LAST_CHANGE,
    compared_fields,
    is_bookkeeping,
    is_network,
    listed_folder,
    operation_of,
    outcome,
)
from .model import Event, Run, whole_number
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
    is_blank: bool = False  # the log lacks the Detail of a request that succeeded, so nobody knows all the values
    callers: set[str] = field(default_factory=set)

    @property
    def first(self) -> int:
        return self.requests[0]

    def number_of(self, request: int) -> int:
        """1 for the first request, 2 for the second, and so on."""
        return bisect_right(self.requests, request)

    def twin_of(self, request: int, other: Spot) -> int | None:
        """The request of another run with the same number, if it made as many."""
        number = self.number_of(request)
        return other.requests[number - 1] if number <= len(other.requests) else None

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


class _Listings:
    """Requests that belong to one listing of a folder.

    FindFirstFile gets one name, FindNextFile the others, and Procmon shows the search pattern only for the
    first request. How the names are spread depends on what is in the folder, so all count as one operation.
    """

    def __init__(self) -> None:
        self._open: dict[tuple[int, int | None, str], str] = {}  # folder that a thread lists -> path with the pattern

    def path_of(self, event: Event) -> str:
        if event.operation == "CloseFile" and self._open:
            self._open.pop((event.process, event.tid, event.path.lower()), None)
        if event.operation != "QueryDirectory":
            return event.path
        place = (event.process, event.tid, listed_folder(event.path, event.detail))
        if event.detail and event.detail.get("Filter"):
            self._open[place] = event.path
        path = self._open.get(place, event.path)
        if event.result != "SUCCESS":  # there are no more files
            self._open.pop(place, None)
        return path


class Prepared:
    def __init__(self, run: Run, places: Places | None = None, *, with_details: bool = True):
        """`with_details`: every log of the comparison has a Detail column, so it may be part of an operation's name."""
        self.run = run
        self.places = places or Places()
        self.normalizer = Normalizer.for_run(run, self.places)
        self._with_details = with_details
        self.spots: list[Spot] = []
        self.spot_of: list[int] = []  # event position -> spot
        self.threads: list[Thread] = []
        self.thread_of: list[int] = []  # event position -> thread, empty without TIDs
        self.place_in_thread: list[int] = []
        self.children: dict[int, list[int]] = {}  # process -> those that it started
        self.arguments: dict[int, Masked] = {}  # process -> command line without the program
        self.images: dict[int, Masked] = {}  # process -> path of the program
        self.dated: dict[Masked, int] = {}  # file -> first event that tells when it was last changed
        self._content: dict[int, frozenset[tuple[str, str]]] = {}
        self._refused = self._find_refused()
        self._collect_spots()
        self._collect_processes()
        self.literals = frozenset(self.normalizer.literals)
        self.temporary = frozenset(self.normalizer.temporary)
        if run.has_threads:
            self._collect_threads()

    @property
    def label(self) -> str:
        return self.run.label

    def request_at(self, position: int) -> tuple[str, str]:
        """What an event asked for, and how it ended.

        Procmon writes SUCCESS for every network event. An attempt to connect that failed has another
        name instead, TCP Reconnect, because Windows tries again. If a later attempt succeeds, the
        server was only slow.
        """
        event = self.run.events[position]
        return ("TCP Connect", event.operation) if position in self._refused else (event.operation, event.result)

    def following(self, position: int) -> Iterator[int]:
        """Later events of the same thread, or of the same process if the log has no thread IDs."""
        if self.thread_of:
            steps = self.threads[self.thread_of[position]].events
            yield from (steps[place] for place in range(self.place_in_thread[position] + 1, len(steps)))
        else:
            events = self.run.events
            process = events[position].process
            yield from (later for later in range(position + 1, len(events)) if events[later].process == process)

    def _find_refused(self) -> frozenset[int]:
        """Attempts to connect that failed, and no later one of the same connection succeeded."""
        found, answered = set(), set()
        for position in range(len(self.run.events) - 1, -1, -1):
            event = self.run.events[position]
            if event.operation == "TCP Connect":
                answered.add((event.process, event.address or event.path))
            elif event.operation == "TCP Reconnect" and (event.process, event.address or event.path) not in answered:
                found.add(position)
        return frozenset(found)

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
        listings = _Listings()
        for position, event in enumerate(self.run.events):
            (operation, result), path = self.request_at(position), event.path
            if self._with_details and not is_network(operation):
                operation, path = operation_of(event), listings.path_of(event)
            text = event.address or path  # not every log has the names, and one name can have several addresses
            key = (event.process, operation, text.lower())
            number = numbers.get(key)
            if number is None:
                number = numbers[key] = len(self.spots)
                masked = mask(text, network=is_network(operation))
                self.spots.append(Spot(event.process, operation, masked, is_bookkeeping(event.path, event.caller)))
            self.spot_of.append(number)
            spot = self.spots[number]
            spot.add(position, result)
            spot.is_blank |= not event.detail and outcome(result) == "SUCCESS"
            if spot.is_bookkeeping:
                spot.is_bookkeeping = is_bookkeeping(event.path, event.caller)
            if event.caller.key:
                spot.callers.add(event.caller.key)
            if event.detail and event.detail.get(LAST_CHANGE) and not spot.is_bookkeeping:
                self.dated.setdefault(spot.path, position)
            for name, value in compared_fields(event).items():
                for item in value.split(ENTRY_SEPARATOR) if name == ENTRIES else (value,):
                    spot.note(name, mask(item, is_value=True), position)

    def _collect_processes(self) -> None:
        """Also those without an event: the log still says that they were started."""
        for index, process in enumerate(self.run.processes):
            if process.parent is not None:
                self.children.setdefault(process.parent, []).append(index)
        mask = self.normalizer.mask
        todo = [*self.run.targets, *self.run.included]
        while todo:
            index = todo.pop()
            if index in self.images:
                continue
            process = self.run.processes[index]
            self.arguments[index] = mask(arguments(process.command_line), is_value=True)
            self.images[index] = mask(process.image_path or process.name)
            if index not in self.run.included:
                todo += self.children.get(index, ())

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
        return event.operation == "Process Start" or _created_thread(event) == main[process]

    def _main_threads(self) -> dict[int, int]:
        """TID of the first thread of each process, or of the first one that did something in the log."""
        main: dict[int, int] = {}
        born: set[int] = set()
        for event in self.run.events:
            if event.operation == "Process Start":
                born.add(event.process)
            elif event.process not in main:
                is_birth = event.operation == "Thread Create" and event.process in born
                if tid := _created_thread(event) if is_birth else event.tid:
                    main[event.process] = tid
        return main


def _created_thread(event: Event) -> int:
    text = (event.detail or {}).get("Thread ID", "") if event.operation == "Thread Create" else ""
    return whole_number(text) or 0
