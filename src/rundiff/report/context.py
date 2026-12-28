"""The steps around an event, merged from both runs into one listing like a unified diff."""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Sequence
from dataclasses import dataclass

from ..align import align
from ..compare import Analysis
from ..model import Event
from ..views import View

_SEARCH_LIMIT = 5000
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


class Surroundings:
    """Looks up what happened before and after an event in the reference run and in the first bad run."""

    def __init__(self, analysis: Analysis):
        self._noise = analysis.noise
        self._good = _Stream(analysis, analysis.lens.reference)
        self._bad = _Stream(analysis, analysis.lens.bad[0])

    def around(self, good_event: int | None, bad_event: int | None, size: int) -> list[Line]:
        """Up to `size` steps before and after. Steps that already vary between good runs are left out."""
        good, bad = self._good, self._bad
        good_place, bad_place = self._places(good_event, bad_event)
        above = self._merge(good.before(good_place, size), bad.before(bad_place, size))
        below = self._merge(good.after(good_place, size), bad.after(bad_place, size))
        mark = "+" if good_event is None else "-" if bad_event is None else "!"
        main = _line(mark, good.event(good_event), bad.event(bad_event))
        main.is_main = True
        return [*above[-size:], main, *below[:size]]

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

    def _merge(self, a: list[int], b: list[int]) -> list[Line]:
        good, bad = self._good, self._bad
        codes: dict[object, int] = {}

        def encode(stream: _Stream, events: list[int]) -> list[int]:
            return [codes.setdefault(stream.view.key_at(event), len(codes)) for event in events]

        lines = []
        here = {good.view.key_at(event) for event in a}
        i_from = j_from = 0
        for i, j in [*align(encode(good, a), encode(bad, b)), (len(a), len(b))]:
            # A step without a partner in this small window may still have one elsewhere in the other run.
            for event in a[i_from:i]:
                mark = " " if good.view.key_at(event) in bad.view.facts else "-"
                lines.append(_line(mark, good.event(event), None))
            for event in b[j_from:j]:
                key = bad.view.key_at(event)
                if key not in here:
                    lines.append(_line(" " if self._noise.seen_in(key) else "+", None, bad.event(event)))
            if i < len(a) and j < len(b):
                first, second = good.run.events[a[i]], bad.run.events[b[j]]
                lines.append(_line(" " if first.result == second.result else "!", first, second))
            i_from, j_from = i + 1, j + 1
        return lines


class _Stream:
    """Events of one run as seen from one event: its thread, or its process when there are no TIDs."""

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

    def place(self, position: int) -> _Place:
        events: Sequence[int] = ()
        if self.sequences:
            thread = self.view.prepared.threads[self.view.prepared.thread_of[position]]
            events = thread.events if thread.tid else ()  # network events have no thread
        events = events or self._siblings(self.run.events[position].process)
        return _Place(events, bisect_left(events, position), 1)

    def before(self, place: _Place | None, size: int) -> list[int]:
        return self._pick(place, range(place.index - 1, -1, -1), size)[::-1] if place else []

    def after(self, place: _Place | None, size: int) -> list[int]:
        return self._pick(place, range(place.index + place.skip, len(place.events)), size) if place else []

    def _siblings(self, process: int) -> list[int]:
        if process not in self._by_process:
            self._by_process[process] = [i for i, event in enumerate(self.run.events) if event.process == process]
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
        if self.run.events[position].operation in _CLOSING or self._lens.is_bookkeeping(key):
            return False
        if self.is_reference or self._noise.seen_in(key):
            return self._noise.is_stable(key)
        return not self._noise.hides(key, self.view)


def _counterpart(known: _Stream, place: _Place, other: _Stream) -> _Place | None:
    """Where the other run was when this event happened: just after the last step they share."""
    earlier = place.events[max(0, place.index - _SEARCH_LIMIT) : place.index]
    if known.sequences:
        track = known.sequences.bad[0]
        matched = track.twin if known.is_reference else track.twin_back
        partner = next((matched[event] for event in reversed(earlier) if event in matched), None)
    else:
        keys = (known.view.key_at(event) for event in reversed(earlier))
        partner = next((other.view.facts[key].first for key in keys if key in other.view.facts), None)
    if partner is None:
        return None
    found = other.place(partner)
    return _Place(found.events, found.index + 1, 0)


def _line(mark: str, good: Event | None, bad: Event | None) -> Line:
    shown = good or bad
    assert shown
    return Line(mark, shown.operation, shown.path, good.result if good else None, bad.result if bad else None)
