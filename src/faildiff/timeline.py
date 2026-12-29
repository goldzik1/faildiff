"""Put the differences of both sides on one axis and find the point where the runs part."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Sequence
from itertools import accumulate
from statistics import median_low
from typing import NamedTuple

from .differences import Difference, Kind
from .identity import Key
from .noise import Noise
from .seqdiff import Links, Sequences
from .views import Lens

_NEIGHBOURS = 5
CAUTION = 10  # with only a few lost operations the runs have hardly parted
_MIN_PART = 3
_NOTABLE_PART = 0.1

LOST, UNKNOWN, KEPT = 1, 0, -1


class Moment(NamedTuple):
    """Place of a difference: position in the reference run, then order among events that are new there."""

    position: int
    is_new: int
    order: int


class Ahead:
    """How much of what follows a point is lost in the other run, minus what stays the same.

    Walking on from a point, every lost operation counts +1 and every common one -1. The
    highest sum on the way is what lies ahead of that point. It peaks where the runs part.
    """

    def __init__(self, marks: Sequence[tuple[int, int]]):
        self._positions = [position for position, _ in marks]
        self._best = [0] * (len(marks) + 1)
        for i in range(len(marks) - 1, -1, -1):
            self._best[i] = max(0, marks[i][1] + self._best[i + 1])
        self.peak = max(self._best)
        at_peak = (i for i, (_, mark) in enumerate(marks) if mark == LOST and self._best[i] == self.peak)
        self._start = next(at_peak, len(marks))
        self._lost = [0, *accumulate(int(mark == LOST) for _, mark in marks)]

    @property
    def start(self) -> int | None:
        """Position of the first lost operation at the point where the runs part."""
        return self._positions[self._start] if self.peak else None

    def value(self, position: int, *, inclusive: bool, early_is_free: bool) -> float:
        """0 when life goes on as before, close to 1 right before a large part gets lost.

        With `early_is_free` a point long before the part counts as much as one right before
        it. Otherwise the common operations between the two speak against a connection.
        """
        index = (bisect_left if inclusive else bisect_right)(self._positions, position)
        ahead = self.peak if early_is_free and index <= self._start else self._best[index]
        return ahead / (self.peak + CAUTION)

    def lost_from(self, position: int, *, inclusive: bool = True) -> tuple[int, int]:
        """Number of lost operations at or after a position, and the number of all operations there."""
        index = (bisect_left if inclusive else bisect_right)(self._positions, position)
        return self._lost[-1] - self._lost[index], len(self._positions) - index

    def kept_between(self, earlier: int, later: int) -> int:
        a, b = bisect_right(self._positions, earlier), bisect_left(self._positions, later)
        return max(0, (b - a) - (self._lost[b] - self._lost[a])) if b > a else 0


class Aftermath(NamedTuple):
    """What becomes of the runs from a difference on."""

    lost: int  # operations of the good runs that never happen
    total: int  # all that the good runs do
    gained: int  # new operations of the bad run
    in_thread: bool  # the first two tell only of the thread, because another one did the same before


class Timeline:
    def __init__(self, lens: Lens, noise: Noise, sequences: Sequences | None, *, comparable: bool):
        """`comparable`: computer, Windows, account and build are the same, so early changes are not expected."""
        self._lens = lens
        self._noise = noise
        self._sequences = sequences
        self._early_is_free = comparable
        self._reference, self._bad = lens.reference, lens.bad[0]
        good, bad = self._reference.facts, self._bad.facts
        shared = sorted((bad[key].first, facts.first) for key, facts in good.items() if key in bad)
        self._bad_order = shared
        self._good_order = sorted((g, b) for b, g in shared)
        stable = [key for key in good if noise.is_stable(key) and lens.is_ranked(key)]
        self.lost = Ahead(sorted((good[key].first, self._mark(key)) for key in stable))
        done = [key for key in bad if lens.is_ranked(key)]
        self._gained = Ahead(sorted((bad[key].first, self._mark_new(key)) for key in done))
        self._anchors = self._find_anchors() if sequences else None
        self._threads: dict[int, Ahead | None] = {}
        self.parted = max(self.lost.peak, self._gained.peak)  # most operations that are lost or new in one go

    def moment(self, difference: Difference) -> Moment:
        if difference.good_event is not None and difference.kind is not Kind.NEW:
            return Moment(difference.good_event, 0, 0)
        event = difference.bad_event or 0
        return Moment(self.reference_position(event), 1, event)

    def reference_position(self, bad_event: int) -> int:
        """The point of the reference run after which this event of the bad run was added."""
        anchor = self._anchors.get(bad_event) if self._anchors else None
        return anchor if anchor is not None else _nearest(self._bad_order, bad_event, self._good_order)

    def divergence(self, difference: Difference) -> float:
        """How strongly the runs part after this difference, 0 to 1.

        The larger of three views counts: good operations that disappear, operations that
        appear, and steps of the same thread that the bad run no longer makes. A change that good runs
        show as well has to be near the point where the runs part.
        """
        moment, event = self.moment(difference), self._bad_position(difference)
        is_missing, is_new = difference.kind is Kind.MISSING, difference.kind is Kind.NEW
        free = self._early_is_free and not self._noise.shown_by(difference)
        values = [
            self.lost.value(moment.position, inclusive=is_missing, early_is_free=free),
            self._gained.value(event, inclusive=is_new, early_is_free=free),
        ]
        if steps := self._thread(moment.position):
            values.append(steps.value(moment.position, inclusive=is_missing, early_is_free=free))
        return max(values)

    def aftermath(self, difference: Difference) -> Aftermath:
        position, is_missing = self.moment(difference).position, difference.kind is Kind.MISSING
        gained, _ = self._gained.lost_from(self._bad_position(difference))
        process, steps = self.lost.lost_from(position, inclusive=is_missing), self._thread(position)
        thread = steps.lost_from(position, inclusive=is_missing) if steps else process
        in_thread = thread[0] > process[0]
        return Aftermath(*(thread if in_thread else process), gained, in_thread)

    def parting(self) -> int | None:
        """The earliest point where a notable part of the good behaviour stops: the first lost event of the reference.

        One thread failing often makes other threads stop later, so the first one counts,
        not the largest.
        """
        lanes = [self.lost]
        if self._sequences:
            partnered = set.intersection(*(set(track.partner) for track in self._sequences.bad))
            events = (self._reference.prepared.threads[number].events[0] for number in sorted(partnered))
            lanes += [steps for event in events if (steps := self._thread(event))]
        largest = max(lane.peak for lane in lanes)
        notable = [lane.start for lane in lanes if lane.peak >= max(_MIN_PART, _NOTABLE_PART * largest)]
        return min((start for start in notable if start is not None), default=None)

    def lane(self, difference: Difference) -> tuple[int, int]:
        """Differences are grouped only within one lane: a thread, or a process when TIDs are missing."""
        moment = self.moment(difference)
        if not self._anchors:
            return difference.key.role, -1
        if difference.kind is Kind.NEW and self._anchors.get(moment.order) is None:
            return difference.key.role, -2 - self._bad.prepared.thread_of[moment.order]
        return difference.key.role, self._reference.prepared.thread_of[moment.position]

    def unchanged_between(self, earlier: Moment, later: Moment, lane: tuple[int, int]) -> int:
        """Operations common to good and bad runs between two moments."""
        steps = self._thread(earlier.position) if lane[1] >= 0 else None
        return (steps or self.lost).kept_between(earlier.position, later.position)

    def _bad_position(self, difference: Difference) -> int:
        if difference.bad_event is not None:
            return difference.bad_event
        return _nearest(self._good_order, self.moment(difference).position, self._bad_order)

    def _mark(self, key: Key) -> int:
        return KEPT if any(key in view.facts for view in self._lens.bad) else LOST

    def _mark_new(self, key: Key) -> int:
        """The same for an operation of the first bad run. What the other bad runs do not share says nothing."""
        if self._noise.seen_in(key):
            return KEPT
        bad = self._lens.bad
        is_shared = all(key in view.facts for view in bad)
        return LOST if is_shared and not all(self._noise.hides(key, view) for view in bad) else UNKNOWN

    def _find_anchors(self) -> Links:
        """For each event of the bad run: the last step before it that the reference run has too."""
        assert self._sequences
        twin = self._sequences.bad[0].twin_back
        anchors = Links(self._bad)
        for thread in self._bad.prepared.threads:
            if not thread.tid:
                continue  # network events have no order of their own
            last = None
            for event in thread.events:
                if (partner := twin.get(event)) is not None:
                    last = partner
                if last is not None:
                    anchors[event] = last
        return anchors

    def _thread(self, position: int) -> Ahead | None:
        """Steady steps of the thread at this position, one per operation."""
        if not self._sequences:
            return None
        number = self._reference.prepared.thread_of[position]
        if number not in self._threads:
            self._threads[number] = self._thread_ahead(number)
        return self._threads[number]

    def _thread_ahead(self, number: int) -> Ahead | None:
        assert self._sequences
        thread = self._reference.prepared.threads[number]
        tracks = self._sequences.bad
        if not thread.tid or any(number not in track.partner for track in tracks):
            return None
        marks: dict[Key, tuple[int, int]] = {}
        for event in thread.events:
            key = self._reference.key_at(event)
            if key in marks or not self._sequences.steady[event] or not self._lens.is_ranked(key):
                continue
            mark = KEPT if all(event in track.forward for track in tracks) else self._mark(key)
            if mark == KEPT and not any(event in track.forward for track in tracks):
                mark = UNKNOWN  # another thread did it, or the same thread at another moment
            marks[key] = (event, mark)
        return Ahead(list(marks.values()))


def _nearest(order: list[tuple[int, int]], position: int, other_order: list[tuple[int, int]]) -> int:
    """Translate a position with the help of the shared operations just before it.

    The last of them is the place, unless it is far from the others: then another thread did it at another moment.
    Far is a matter of the operations in between. One of them can stand for thousands of events.
    """
    end = bisect_right(order, (position, float("inf")))
    ranks = [bisect_left(other_order, (other, -1)) for _, other in order[max(0, end - _NEIGHBOURS) : end]]
    if not ranks:
        return 0
    last = max(rank for rank in ranks if rank <= median_low(ranks) + _NEIGHBOURS)
    return other_order[last][0]
