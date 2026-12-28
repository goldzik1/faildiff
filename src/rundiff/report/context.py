"""The steps around an event, merged from both runs into one listing like a unified diff."""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Sequence
from dataclasses import dataclass
from heapq import merge
from itertools import islice

from ..align import align
from ..compare import Analysis
from ..model import Event
from ..views import View

_WINDOW = 200  # steps in which the place is looked for where both runs go on alike
_SEARCH_LIMIT = 5000
_RECENT = 5
_CLOSING = frozenset({"RegCloseKey", "CloseFile"})  # they only repeat an earlier path


@dataclass(slots=True)
class Line:
    mark: str  # "-" never in the bad run, "+" never in a good run, "!" another result here, " " anything else
    operation: str
    path: str
    good_result: str | None
    bad_result: str | None
    is_main: bool = False


@dataclass(frozen=True, slots=True)
class _Place:
    """A gap in a list of events. `skip` is 1 when the event at `index` is the one looked at."""

    events: Sequence[int]
    index: int
    skip: int
    in_thread: bool  # False when these are the events of the whole process


class Surroundings:
    """Looks up what happened before and after an event in the reference run and in the first bad run."""

    def __init__(self, analysis: Analysis):
        self._noise = analysis.noise
        self._good = _Stream(analysis, analysis.lens.reference)
        self._bad = _Stream(analysis, analysis.lens.bad[0])

    def around(self, good_event: int | None, bad_event: int | None, size: int) -> list[Line]:
        """Up to `size` steps of each run before and after. Steps that vary between good runs are left out."""
        good, bad = self._good, self._bad
        good_place, bad_place = self._places(good_event, bad_event)
        above = self._merge(good.before(good_place, _WINDOW), bad.before(bad_place, _WINDOW), size, "!+- ")
        below = self._merge(good.after(good_place, _WINDOW), bad.after(bad_place, _WINDOW), size, "!-+ ")
        mark = "+" if good_event is None else "-" if bad_event is None else "!"
        main = _line(mark, good.event(good_event), bad.event(bad_event))
        main.is_main = True
        return [*reversed(above), main, *below]

    def neighbours(self, good_event: int) -> tuple[int | None, int | None]:
        """For a step that only the good runs do: the step before it, and what the bad run did instead."""
        good_place, bad_place = self._places(good_event, None)
        before, instead = self._good.before(good_place, 1), self._bad.after(bad_place, 1)
        return before[0] if before else None, instead[0] if instead else None

    def _places(self, good_event: int | None, bad_event: int | None) -> tuple[_Place | None, _Place | None]:
        good_place = self._good.place(good_event) if good_event is not None else None
        bad_place = self._bad.place(bad_event) if bad_event is not None else None
        if good_place is None and bad_place is not None:
            good_place = _counterpart(self._bad, bad_place, self._good)
        elif bad_place is None and good_place is not None:
            bad_place = _counterpart(self._good, good_place, self._bad)
        return good_place, bad_place

    def _merge(self, a: list[int], b: list[int], size: int, order: str) -> list[Line]:
        """The `size` steps of each run that are nearest to the event. Both lists begin with the nearest one.

        `order` tells which marks come first where the runs do not go on alike. A step that the other
        run makes at another moment says least.
        """
        mine, theirs = [self._good.view.key_at(event) for event in a], [self._bad.view.key_at(event) for event in b]
        codes = {key: code for code, key in enumerate(dict.fromkeys([*mine, *theirs]))}
        pairs = align([codes[key] for key in mine], [codes[key] for key in theirs])
        outside = next((pair for pair in pairs if max(pair) >= size), (len(a), len(b)))
        end = min(outside[0], size), min(outside[1], size)
        pairs = [pair for pair in pairs if pair[0] < end[0]]
        alone = {j: theirs[j] for j in sorted(set(range(end[1])) - {j for _, j in pairs})}
        moved: dict[int, int] = {}  # the same steps in another order, no need to list them twice
        for i in sorted(set(range(end[0])) - {i for i, _ in pairs}):
            if (j := next((j for j, key in alone.items() if key == mine[i]), None)) is not None:
                moved[i] = j
                del alone[j]
        lines: list[Line] = []
        i_from = j_from = 0
        for i, j in [*pairs, end]:
            only_good = [self._step(a[n], b[moved[n]] if n in moved else None) for n in range(i_from, i)]
            only_bad = [self._step(None, b[n]) for n in range(j_from, j) if n in alone]
            lines += merge(only_good, only_bad, key=lambda line: order.index(line.mark))
            if (i, j) != end:
                lines.append(self._step(a[i], b[j]))
            i_from, j_from = i + 1, j + 1
        return lines

    def _step(self, good_event: int | None, bad_event: int | None) -> Line:
        first, second = self._good.event(good_event), self._bad.event(bad_event)
        if first and second:
            mark = " " if first.result == second.result else "!"
        elif good_event is not None:
            mark = " " if self._good.view.key_at(good_event) in self._bad.view.facts else "-"
        else:
            assert bad_event is not None
            mark = " " if self._noise.seen_in(self._bad.view.key_at(bad_event)) else "+"
        return _line(mark, first, second)


class _Stream:
    """Events of one run as seen from one event: its thread, or its process when it has no TID."""

    def __init__(self, analysis: Analysis, view: View):
        self.view = view
        self.run = view.run
        self.is_reference = view is analysis.lens.reference
        self._lens = analysis.lens
        self.sequences = analysis.sequences
        self._noise = analysis.noise
        self._by_process: dict[int, list[int]] = {}

    def event(self, position: int | None) -> Event | None:
        return None if position is None else self.run.events[position]

    def place(self, position: int, *, in_thread: bool = True) -> _Place:
        if self.sequences and in_thread:
            thread = self.view.prepared.threads[self.view.prepared.thread_of[position]]
            if thread.tid:  # network events have none
                return _Place(thread.events, bisect_left(thread.events, position), 1, in_thread=True)
        events = self._siblings(self.run.events[position].process)
        return _Place(events, bisect_left(events, position), 1, in_thread=False)

    def same_request(self, position: int, other: View) -> int | None:
        """The same step of another run, found without the help of threads."""
        key = self.view.key_at(position)
        mine, theirs = self.view.facts[key], other.facts.get(key)
        if not theirs:
            return None
        return mine.spot.twin_of(position, theirs.spot) if mine.spot and theirs.spot else theirs.first

    def before(self, place: _Place | None, size: int) -> list[int]:
        """The nearest one comes first, here as well."""
        return self._pick(place, range(place.index - 1, -1, -1), size) if place else []

    def after(self, place: _Place | None, size: int) -> list[int]:
        return self._pick(place, range(place.index + place.skip, len(place.events)), size) if place else []

    def _siblings(self, process: int) -> list[int]:
        if process not in self._by_process:
            spots, spot_of = self.view.prepared.spots, self.view.prepared.spot_of
            self._by_process[process] = [i for i, spot in enumerate(spot_of) if spots[spot].process == process]
        return self._by_process[process]

    def _pick(self, place: _Place, order: range, size: int) -> list[int]:
        found: list[int] = []
        for index in order[:_SEARCH_LIMIT]:
            if self._matters(place.events[index]):
                found.append(place.events[index])
                if len(found) == size:
                    break
        return found

    def _matters(self, position: int) -> bool:
        key = self.view.key_at(position)
        if key.operation in _CLOSING or self._lens.is_bookkeeping(key):
            return False
        if self.is_reference or self._noise.seen_in(key):
            return self._noise.is_stable(key)
        return not self._noise.hides(key, self.view)


def _counterpart(known: _Stream, place: _Place, other: _Stream) -> _Place | None:
    """Where the other run was when this event happened: just after the last step they share.

    Threads do not keep their order. So in a whole process several steps have to be over.
    """
    earlier = reversed(place.events[max(0, place.index - _SEARCH_LIMIT) : place.index])
    if known.sequences:
        track = known.sequences.bad[0]
        matched = track.twin if known.is_reference else track.twin_back
        partners = (matched.get(event) for event in earlier)
    else:
        partners = (known.same_request(event, other.view) for event in earlier)
    recent = islice((event for event in partners if event is not None), 1 if place.in_thread else _RECENT)
    if (last := max(recent, default=None)) is None:
        return None
    found = other.place(last, in_thread=place.in_thread)
    return _Place(found.events, found.index + 1, 0, found.in_thread)


def _line(mark: str, good: Event | None, bad: Event | None) -> Line:
    shown = good or bad
    assert shown
    return Line(mark, shown.operation, shown.path, good.result if good else None, bad.result if bad else None)
