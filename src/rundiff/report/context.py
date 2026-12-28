"""The steps around an event, merged from both runs into one listing like a unified diff."""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from heapq import merge
from itertools import islice

from ..align import align
from ..compare import Analysis
from ..differences import Kind
from ..normalize import forms_of
from ..views import View

_WINDOW = 200  # steps in which the place is looked for where both runs go on alike
_SEARCH_LIMIT = 5000
_RECENT = 5
_NEARBY = 20
_CLOSING = frozenset({"RegCloseKey", "CloseFile"})  # they only repeat an earlier path


@dataclass(slots=True)
class Line:
    mark: str  # "-" never in the bad run, "+" never in a good run, "!" another result or data here, " " anything else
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

    def next(self) -> _Place:
        """The gap right after the event."""
        return _Place(self.events, self.index + 1, 0, self.in_thread)


class Surroundings:
    """Looks up what happened before and after an event in the reference run and in the first bad run."""

    def __init__(self, analysis: Analysis):
        self._noise = analysis.noise
        changed = [difference for difference in analysis.differences if difference.kind is Kind.DETAIL_CHANGED]
        self._other_data = {(difference.good_event, difference.bad_event) for difference in changed}
        self._changed_fields = {difference.key: [c.field for c in difference.changes] for difference in changed}
        self._good = _Stream(analysis, analysis.lens.reference)
        self._bad = _Stream(analysis, analysis.lens.bad[0])

    def around(self, good_event: int | None, bad_event: int | None, size: int) -> list[Line]:
        """Up to `size` steps of each run before and after. Steps that vary between good runs are left out."""
        good, bad = self._good, self._bad
        good_place, bad_place = self._places(good_event, bad_event)
        above = self._merge(good.before(good_place, _WINDOW), bad.before(bad_place, _WINDOW), size, "!+- ")
        below = self._merge(good.after(good_place, _WINDOW), bad.after(bad_place, _WINDOW), size, "!-+ ")
        main = self._step(good_event, bad_event)
        main.is_main = True
        if good_event is not None and bad_event is not None:
            main.mark = "!"
        return [*reversed(above), main, *below]

    def neighbours(self, good_event: int) -> tuple[tuple[int, int] | None, int | None]:
        """For a step that only the good runs do: the last common step before it, and what the bad run did instead.

        The common step is given as it is in both runs.
        """
        good, bad = self._good, self._bad
        places = [good.place(good_event), good.place(good_event, in_thread=False)]
        process, known = good.run.events[good_event].process, set(bad.view.cast.values())
        # The bad run may have no such process, but the parent that should have started it, or the parent of that.
        while good.view.cast[process] not in known and (birth := good.birth(process)) is not None:
            places = [good.place(birth).next(), good.place(birth, in_thread=False).next()]
            process = good.run.events[birth].process
        # The whole process is for a thread that the bad run lacks.
        place = next((place for place in places if next(good.shared(place, bad), None)), places[0])
        common = ((event, twin) for event, twin in good.shared(place, bad) if good.matters(event))
        return next(common, None), self._instead(place)

    def _instead(self, place: _Place) -> int | None:
        """What the bad run does where the good run comes to this place."""
        good, bad = self._good, self._bad
        if place.in_thread:
            return next(iter(bad.after(_counterpart(good, place, bad), 1)), None)
        twins = [twin for _, twin in good.shared(place, bad)]
        if not twins:
            return None
        # Another thread can still be busy with steps that the good run has behind it. They are no reaction.
        nearby = sorted(twins[:_NEARBY])
        start = nearby[len(nearby) // 4]  # not the first one: a single step can have moved far
        steps = bad.after(bad.place(start, in_thread=False).next(), _WINDOW)
        ahead = [step for step in steps if step not in set(twins)][:_RECENT]
        new = (step for step in ahead if not self._noise.seen_in(bad.view.key_at(step)))
        return next(new, next(iter(ahead), None))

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
        good, bad = self._good.request(good_event), self._bad.request(bad_event)
        shown = good or bad
        assert shown
        results = good and good[2], bad and bad[2]
        if good_event is not None and bad_event is not None:
            mark = "!" if results[0] != results[1] or self._has_other_data(good_event, bad_event) else " "
        elif good_event is not None:
            mark = " " if self._good.view.key_at(good_event) in self._bad.view.facts else "-"
        else:
            assert bad_event is not None
            mark = " " if self._noise.seen_in(self._bad.view.key_at(bad_event)) else "+"
        return Line(mark, shown[0], shown[1], *results)

    def _has_other_data(self, good_event: int, bad_event: int) -> bool:
        """The request is part of a difference in its data. A program can make it again and again."""
        if (good_event, bad_event) in self._other_data:
            return True  # also when both values are hidden by now
        key = self._good.view.key_at(good_event)
        for field in self._changed_fields.get(key, ()):
            ever = self._noise.values(key, field).ever
            good, bad = (
                set(forms_of(run.data(event, field), ever).values())
                for run, event in ((self._good, good_event), (self._bad, bad_event))
            )
            if good != bad:
                return True
        return False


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

    def request(self, position: int | None) -> tuple[str, str, str] | None:
        """Operation, path and result of a step."""
        if position is None:
            return None
        operation, result = self.view.prepared.request_at(position)
        return operation, self.run.events[position].path, result

    def data(self, position: int, field: str) -> set[str]:
        return {value for value, _ in self.view.data(position, field, self._lens)}

    def place(self, position: int, *, in_thread: bool = True) -> _Place:
        if self.sequences and in_thread:
            thread = self.view.prepared.threads[self.view.prepared.thread_of[position]]
            if thread.tid:  # network events have none
                return _Place(thread.events, bisect_left(thread.events, position), 1, in_thread=True)
        events = self._siblings(self.run.events[position].process)
        return _Place(events, bisect_left(events, position), 1, in_thread=False)

    def birth(self, process: int) -> int | None:
        """The step of the parent that started a process. Procmon records it right before the first one of the child."""
        parent, first = self.run.processes[process].parent, self._siblings(process)[0]
        if parent is None or self.run.events[first].operation != "Process Start":
            return None
        events = self._siblings(parent)
        index = bisect_left(events, first)
        return events[index - 1] if index else None

    def shared(self, place: _Place, other: _Stream) -> Iterator[tuple[int, int]]:
        """The steps before a place that the other run makes too, with their twins there. The nearest comes first."""
        for event in reversed(place.events[max(0, place.index - _SEARCH_LIMIT) : place.index]):
            if (twin := self._twin(event, other.view)) is not None:
                yield event, twin

    def _twin(self, position: int, other: View) -> int | None:
        """The same step of the other run: by the comparison of threads, or else by the number of the request."""
        if self.sequences:
            track = self.sequences.bad[0]
            return (track.twin if self.is_reference else track.twin_back).get(position)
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
            if self.matters(place.events[index]):
                found.append(place.events[index])
                if len(found) == size:
                    break
        return found

    def matters(self, position: int) -> bool:
        """False for steps that say nothing here: they repeat another one, or not every good run makes them."""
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
    twins = [twin for _, twin in islice(known.shared(place, other), 1 if place.in_thread else _RECENT)]
    if not twins:
        return None
    return other.place(max(twins), in_thread=place.in_thread).next()
