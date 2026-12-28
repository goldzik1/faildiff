"""Second comparison: the order of operations inside each thread.

TIDs mean nothing across runs, so threads are paired by the work they do. Pools move
work between threads; such threads stay without a partner and only the set comparison
covers them.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Hashable, Sequence

from .align import align
from .details import outcome
from .differences import STEPS, Difference, FieldChange, Kind, Weight
from .identity import Key
from .noise import Noise
from .views import Lens, View

_MIN_CONTAINMENT = 0.5
_MIN_SHARED = 3  # operations; one or two in common are a coincidence, unless a thread does no more than that
_COMMON = 16  # an operation done by more threads than this does not help to tell them apart
_CONTEXT = 8
_MOVES = 3  # rounds in which moved blocks are searched
_MIN_CUT = 10  # steps; loops that run a few rounds less are nothing special
_MIN_CUT_SHARE = 0.1


class Track:
    """Which event of one run corresponds to which event of another run.

    `forward` holds the steps that both threads do in the same order. `twin` adds blocks of steps
    that moved: Windows loads DLLs in parallel, for example. `twin_back` is `twin` seen from the right.
    """

    def __init__(self, left: View, right: View):
        self.left, self.right = left, right
        self.partner = _pair_threads(left, right)
        self.forward: dict[int, int] = {}
        moved: dict[int, int] = {}
        codes: dict[Hashable, int] = {}
        for mine, theirs in self.partner.items():
            a: Sequence[int] = left.prepared.threads[mine].events
            b: Sequence[int] = right.prepared.threads[theirs].events
            found = {a[i]: b[j] for i, j in _align_twice(left, a, right, b, codes)}
            self.forward |= found
            for _ in range(_MOVES):
                used = set(found.values())
                a, b = [i for i in a if i not in found], [j for j in b if j not in used]
                found = {a[i]: b[j] for i, j in _align_moved(left, a, right, b, codes)}
                if not found:
                    break
                moved |= found
        self.twin = moved | self.forward
        self.twin_back = {j: i for i, j in self.twin.items()}
        self.partner_back = {j: i for i, j in self.partner.items()}


class Sequences:
    """The reference run aligned with every other run of the comparison."""

    def __init__(self, lens: Lens):
        self._lens = lens
        reference = lens.reference
        good = [Track(reference, view) for view in lens.good if view is not reference]
        self.bad = [Track(reference, view) for view in lens.bad]
        events = reference.run.events
        steady = set(range(len(events)))
        for track in good:
            others = track.right.run.events
            steady = {i for i in steady if i in track.forward and others[track.forward[i]].result == events[i].result}
        self.steady = steady  # reference events that every good run repeats at the same place

    def result_changes(self, noise: Noise) -> dict[Key, Difference]:
        """Steady steps that every bad run performs as well, but with another result.

        Two threads that race for one file can swap their results. So a step counts only when
        the process as a whole also got another story of results, or the stories cannot be compared.
        """
        reference, bad = self._lens.reference, self._lens.bad
        found: dict[Key, Difference] = {}
        for i in sorted(self.steady):
            places = [track.forward.get(i) for track in self.bad]
            if None in places:
                continue
            before = reference.run.events[i].result
            after = [view.run.events[j].result for view, j in zip(bad, places) if j is not None]
            if before in after or not before or "" in after:
                continue
            key = reference.key_at(i)
            if key in found or not self._lens.is_ranked(key):
                continue
            if not {outcome(result) for result in after} - {"", outcome(before)}:
                continue
            story = noise.outcomes(key)
            if story and any(view.facts[key].outcomes == story for view in bad if key in view.facts):
                continue
            found[key] = Difference(
                kind=Kind.RESULT_CHANGED,
                weight=Weight.ORDER,
                key=key,
                good_event=i,
                bad_event=places[0],
                changes=[FieldChange("Result", [before], sorted(set(after)))],
                seen_in_good=len(self._lens.good),
                in_sets=False,
            )
        return found

    def shortened(self) -> list[Difference]:
        """Threads that repeat their work far less often. The set comparison does not count, so it cannot see that."""
        view = self._lens.reference
        found = []
        for number, thread in enumerate(view.prepared.threads):
            if not thread.tid or not all(number in track.partner for track in self.bad):
                continue
            steps = [i for i in thread.events if i in self.steady and self._lens.is_ranked(view.key_at(i))]
            cut = [i for i in steps if not any(i in track.twin for track in self.bad)]
            if len(cut) < _MIN_CUT:
                continue
            cut = [i for i in cut if self._is_rarer(view.key_at(i))]  # otherwise another thread did it
            if len(cut) < max(_MIN_CUT, _MIN_CUT_SHARE * len(steps)):
                continue
            difference = Difference(Kind.MISSING, Weight.MISSING, view.key_at(cut[0]), good_event=cut[0])
            difference.changes = [FieldChange(STEPS, [str(len(steps))], [str(len(steps) - len(cut))])]
            difference.seen_in_good = len(self._lens.good)
            difference.in_sets = False
            found.append(difference)
        return found

    def _is_rarer(self, key: Key) -> bool:
        """Every bad run performs the operation, but less often than any good run."""
        good, bad = ([view.facts.get(key) for view in views] for views in (self._lens.good, self._lens.bad))
        fewest = min(facts.requests if facts else 0 for facts in good)
        return all(facts and facts.requests < fewest for facts in bad)

    def confirms(self, difference: Difference) -> bool:
        """The difference sits inside a thread whose previous steps are the same in both runs."""
        good, bad = difference.good_event, difference.bad_event
        if good is None or difference.kind is Kind.NEW:
            track = self.bad[0]
            return bad is not None and _follows(track.right, bad, track.partner_back, track.twin_back)
        if difference.kind is Kind.MISSING:
            is_pair = not any(good in track.twin for track in self.bad)
        else:
            is_pair = self.bad[0].twin.get(good) == bad
        return (
            is_pair
            and good in self.steady
            and all(_follows(track.left, good, track.partner, track.twin) for track in self.bad)
        )


def _follows(view: View, event: int, partner: dict[int, int], matched: dict[int, int]) -> bool:
    prepared = view.prepared
    number = prepared.thread_of[event]
    thread = prepared.threads[number]
    if number not in partner or not thread.tid:
        return False
    place = prepared.place_in_thread[event]
    before = thread.events[max(0, place - _CONTEXT) : place]
    return 2 * sum(e in matched for e in before) >= len(before)


def _align_twice(
    left: View, a: Sequence[int], right: View, b: Sequence[int], codes: dict[Hashable, int]
) -> list[tuple[int, int]]:
    """Align on operation, path and result first, then fill the gaps ignoring the result."""
    pairs = align(_encode(left, a, codes, exact=True), _encode(right, b, codes, exact=True))
    loose_a, loose_b = _encode(left, a, codes), _encode(right, b, codes)
    filled = []
    i_from = j_from = 0
    for i, j in [*pairs, (len(a), len(b))]:
        if i > i_from and j > j_from:
            gap = align(loose_a[i_from:i], loose_b[j_from:j])
            filled += [(i_from + x, j_from + y) for x, y in gap]
        i_from, j_from = i + 1, j + 1
    return sorted(pairs + filled)


def _align_moved(
    left: View, a: Sequence[int], right: View, b: Sequence[int], codes: dict[Hashable, int]
) -> list[tuple[int, int]]:
    """Steps with the same result, and the ones next to them whatever their result is.

    A lone step with another result proves no move: programs look for a file before they create
    it and again before they delete it.
    """
    loose_a, loose_b = _encode(left, a, codes), _encode(right, b, codes)
    shared = set(loose_a) & set(loose_b)
    at_a, at_b = ([i for i, token in enumerate(tokens) if token in shared] for tokens in (loose_a, loose_b))
    exact_a = _encode(left, [a[i] for i in at_a], codes, exact=True)
    exact_b = _encode(right, [b[j] for j in at_b], codes, exact=True)
    pairs = align(exact_a, exact_b)
    found = dict(pairs)
    taken = set(found.values())
    for i, j in pairs:
        for step in (1, -1):
            x, y = i + step, j + step
            while 0 <= x < len(at_a) and 0 <= y < len(at_b) and x not in found and y not in taken:
                if loose_a[at_a[x]] != loose_b[at_b[y]]:
                    break
                found[x] = y
                taken.add(y)
                x, y = x + step, y + step
    return [(at_a[x], at_b[y]) for x, y in sorted(found.items())]


def _encode(view: View, events: Sequence[int], codes: dict[Hashable, int], *, exact: bool = False) -> list[int]:
    """Number the operations. `exact` tells the same operation with another result apart."""
    found = []
    for event in events:
        key = view.key_at(event)
        token: Hashable = (key, view.run.events[event].result) if exact else key
        found.append(codes.setdefault(token, len(codes)))
    return found


def _pair_threads(left: View, right: View) -> dict[int, int]:
    """Greedy best match on rare shared operations.

    Containment, not Jaccard: a thread that dies early did only a small part of what its
    healthy twin did, and exactly that thread matters.
    """
    pairs = _pair_special_threads(left, right)
    taken = set(pairs.values())
    mine = {n: _work(left, n) for n in range(len(left.prepared.threads)) if n not in pairs}
    theirs = {n: _work(right, n) for n in range(len(right.prepared.threads)) if n not in taken}
    spread = Counter(key for work in (*mine.values(), *theirs.values()) for key in work)
    # What only one of the runs does cannot tell which of its threads is which.
    telling = {key for key, count in spread.items() if count <= _COMMON and key in left.facts and key in right.facts}
    mine, theirs = ({number: work & telling for number, work in part.items()} for part in (mine, theirs))
    owners: dict[Key, list[int]] = {}
    for number, work in theirs.items():
        for key in work:
            owners.setdefault(key, []).append(number)

    def value(work: set[Key]) -> float:
        return sum(1 / spread[key] for key in work)

    sizes = {n: value(work) for n, work in theirs.items()}
    candidates = []
    for number, work in mine.items():
        shared: dict[int, float] = {}
        count: Counter[int] = Counter()
        for key in work:
            for other in owners.get(key, ()):
                shared[other] = shared.get(other, 0.0) + 1 / spread[key]
                count[other] += 1
        size = value(work)
        for other, weight in shared.items():
            containment = weight / min(size, sizes[other])
            enough = min(_MIN_SHARED, len(work), len(theirs[other]))  # a thread that dies at once does very little
            if containment >= _MIN_CONTAINMENT and count[other] >= enough:
                candidates.append((-round(weight * containment, 9), number, other))
    used: set[int] = set()
    for _, number, other in sorted(candidates):
        if number not in pairs and other not in used:
            pairs[number] = other
            used.add(other)
    return pairs


def _pair_special_threads(left: View, right: View) -> dict[int, int]:
    """Main threads, and the pseudo-threads that hold the network events of a process."""

    def special(view: View) -> dict[tuple[int, bool], int]:
        found: dict[tuple[int, bool], int] = {}
        for number, thread in enumerate(view.prepared.threads):
            if thread.is_main or not thread.tid:
                found.setdefault((view.cast[thread.process], thread.is_main), number)
        return found

    theirs = special(right)
    return {number: theirs[key] for key, number in special(left).items() if key in theirs}


def _work(view: View, number: int) -> set[Key]:
    """What the thread did, without the events that every thread has, such as its own exit."""
    return {key for event in view.prepared.threads[number].events if (key := view.key_at(event)).path}
