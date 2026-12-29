"""First comparison: sets of operations, without order. Thread scheduling cannot disturb it."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence, Set

from .details import NAME_LISTS, NOT_THERE, is_answer, is_failure, outcome
from .differences import Difference, FieldChange, Kind, Weight
from .identity import Key
from .model import whole_number
from .noise import Noise
from .normalize import VOLATILE, forms_of
from .seqdiff import Sequences
from .views import Facts, Lens, View

_STRENGTH = {weight: place for place, weight in enumerate(Weight)}
_PROGRAM_FILES = (".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr", ".com", ".msi", ".lnk")
_VARIES = re.compile(rf"[*?]|{VOLATILE}")
_SIZES = ("EndOfFile", "Length")
_FAR_SMALLER = 10  # times
_SEARCH_STEP = 8  # requests in one folder before the same file is looked for in the next one


class SetComparison:
    """Differences that hold in every bad run. The ones that hold in only some are counted."""

    def __init__(self, lens: Lens, noise: Noise, sequences: Sequences | None, *, with_details: bool):
        """`sequences` decide nothing here. They only tell which event of the other run to show."""
        self._lens = lens
        self._noise = noise
        self._sequences = sequences
        self._with_details = with_details
        self.partial: Counter[Key] = Counter()  # differences that only some bad runs show
        self.hidden = dict(lens.invented)  # new names that were recognised as noise -> as recorded
        self.found: list[Difference] = []
        self.bookkeeping: list[Difference] = []  # done by Windows around every start, not ranked
        good_roles = [set(view.cast.values()) for view in lens.good]
        bad_roles = [set(view.cast.values()) for view in lens.bad]
        self._lost_roles = set.intersection(*good_roles) - set.union(*bad_roles) - lens.unseen
        self._extra_roles = set.intersection(*bad_roles) - set.union(*good_roles) - lens.unseen
        for key in self._keys():
            if key.role in self._lost_roles or key.role in self._extra_roles:
                continue
            if difference := self._compare(key):
                (self.bookkeeping if lens.is_bookkeeping(key) else self.found).append(difference)
        self._join_searches()
        self.found += self._processes()

    def _keys(self) -> Iterator[Key]:
        views = [self._lens.reference, *self._lens.good, *self._lens.bad]
        return (key for key in dict.fromkeys(k for view in views for k in view.facts) if self._lens.is_compared(key))

    def _compare(self, key: Key) -> Difference | None:
        bad = [view.facts.get(key) for view in self._lens.bad]
        present = [facts for facts in bad if facts]
        seen = self._noise.seen_in(key)
        if not present:
            return self._difference(Kind.MISSING, Weight.MISSING, key) if self._noise.is_stable(key) else None
        if not seen:
            return self._new(key, present)
        if len(present) < len(bad):
            self.partial[key] += self._noise.is_stable(key)
            return None
        found = [d for d in (self._result_change(key, present), *self._detail_changes(key, present)) if d]
        return min(found, key=lambda d: _STRENGTH[d.weight]) if found else self._more_names(key, present)

    def _new(self, key: Key, bad: list[Facts]) -> Difference | None:
        if all(self._noise.hides(key, view) for view in self._lens.bad if key in view.facts):
            self.hidden.setdefault(key.path, next(iter(bad[0].names)))
            return None
        if len(bad) < len(self._lens.bad):
            self.partial[key] += 1
            return None
        failed = all(is_failure(key.operation, key.path, facts.results) for facts in bad)
        return self._difference(Kind.NEW, Weight.FAILED if failed else Weight.NEW, key)

    def _more_names(self, key: Key, bad: list[Facts]) -> Difference | None:
        """A form such as *.exe or agent-<n>.exe must not swallow one program file more than usual."""
        if not key.path.endswith(_PROGRAM_FILES) or not _VARIES.search(key.path):
            return None
        usual = self._noise.most_names(key)
        if any(len(facts.names) <= usual for facts in bad):
            return None
        difference = self._difference(Kind.NEW, Weight.NEW, key)
        good = self._lens.reference.facts.get(key)
        names = [list(facts.names) if facts else [] for facts in (good, bad[0])]
        difference.changes = [FieldChange("Names", *names)]
        return difference

    def _result_change(self, key: Key, bad: list[Facts]) -> Difference | None:
        always, ever = self._noise.results(key)
        got = [set(facts.results) for facts in bad]
        if self._is_left_open(key, always, ever, got):
            return self._never_answered(key, bad, _completed(always))
        # Otherwise an empty result only means that the log ended first. It fits every other result.
        always, ever = _completed(always), _completed(ever)
        got = [_completed(results) or ever for results in got]
        if not ever:
            return None
        lost = always.difference(*got)
        new = [results - ever for results in got]
        gained = set.intersection(*new)
        if not gained and all(map(_outcomes, new)):
            gained = set.union(*new)  # each bad run gets an error of its own
        if not lost and not gained:
            self.partial[key] += any(new) or any(always - results for results in got)
            return self._other_order(key, bad)
        remaining = _outcomes(set().union(*got))
        outcomes_lost = _outcomes(lost) - remaining
        outcomes_gained = _outcomes(gained) - _outcomes(ever)
        if not outcomes_lost and not outcomes_gained:
            return self._other_order(key, bad) or self._changed(key, Weight.STATUS, bad, lost=lost, gained=gained)
        if not gained:
            ends = {result for result in lost if outcome(result) in outcomes_lost}
            firsts = [_first(facts.results, ends) for facts in self._noise.facts(key)]
            if self._stops_asking(key, bad, firsts):
                return self._not_repeated(key, firsts, "Result")
        if not self._noise.is_stable(key):
            weight = Weight.UNSTABLE
        elif outcomes_lost and outcomes_gained:
            weight = Weight.OUTCOME
        else:
            weight = Weight.PARTIAL
        return self._changed(key, weight, bad, lost=lost, gained=gained)

    def _is_left_open(self, key: Key, always: set[str], ever: set[str], got: list[set[str]]) -> bool:
        """Good runs get an answer, the bad run still waits for it when the log ends."""
        if not self._noise.is_stable(key) or not any(map(outcome, always)) or not all("" in results for results in got):
            return False
        return "" not in ever or not any(map(_completed, got))

    def _never_answered(self, key: Key, bad: list[Facts], answers: set[str]) -> Difference | None:
        firsts = [_first(facts.results, answers) for facts in self._noise.facts(key)]
        if self._stops_asking(key, bad, firsts):
            return self._not_repeated(key, firsts, "Result")
        difference = self._changed(key, Weight.PENDING, bad, lost=answers, gained={""})
        answered = firsts[self._lens.good.index(self._lens.reference)]
        difference.good_event, difference.bad_event = self._open_request(key, bad[0]) or (answered, bad[0].results[""])
        return difference

    def _open_request(self, key: Key, bad: Facts) -> tuple[int, int] | None:
        """The first request that waits while the same one of the good run got an answer. Others can wait in both."""
        good_events, bad_events = self._lens.reference.run.events, self._lens.bad[0].run.events
        for event in sorted(request for spot in bad.spots for request in spot.requests):
            if not bad_events[event].result:
                twin = self._same_request(key, event, of_good=False)
                if twin is not None and good_events[twin].result:
                    return twin, event
        return None

    def _changed(self, key: Key, weight: Weight, bad: list[Facts], *, lost: set[str], gained: set[str]) -> Difference:
        difference = self._difference(Kind.RESULT_CHANGED, weight, key)
        good = self._lens.reference.facts.get(key)
        self._show(difference, good.results if good else {}, lost, bad[0].results, gained)
        _, ever = self._noise.results(key)
        got = set().union(*(_completed(facts.results) for facts in bad)) | gained
        new = (got - ever) | gained
        difference.changes = [FieldChange("Result", sorted(_completed(lost) - got), sorted(new), sorted(got - new))]
        return difference

    def _other_order(self, key: Key, bad: list[Facts]) -> Difference | None:
        """The same results in another order: a file that is found, then deleted, then not found."""
        expected = self._noise.outcomes(key)
        stories = {facts.outcomes for facts in bad}
        if not expected or not self._noise.is_stable(key) or len(stories) != 1:
            return None
        story = stories.pop()
        if not story or story == expected:
            return None
        reference = self._lens.reference
        good, other = reference.facts[key].spot, bad[0].spot
        assert good and other
        shorter = min(len(story), len(expected))
        same = next((i for i in range(shorter) if story[i] != expected[i]), shorter)
        if same == len(story):
            firsts = [facts.spot.turns[same] for facts in self._noise.facts(key) if facts.spot]
            if self._stops_asking(key, bad, firsts):
                return self._not_repeated(key, firsts, "Result")
        difference = self._difference(Kind.RESULT_CHANGED, Weight.ORDER, key)
        difference.good_event = good.turns[min(same, len(expected) - 1)]
        difference.bad_event = other.turns[min(same, len(story) - 1)]
        difference.changes = [FieldChange("Results in order", list(expected), list(story))]
        return difference

    def _detail_changes(self, key: Key, bad: list[Facts]) -> Iterator[Difference | None]:
        good = self._lens.reference.facts.get(key)
        if not self._with_details or good is None or not self._noise.is_stable(key):
            return
        changed: list[tuple[str, set[str], set[str]]] = []
        unasked: list[tuple[str, set[str], list[int]]] = []
        for name in sorted(good.fields, key=lambda name: not is_answer(key.operation, name)):
            known = self._noise.values(key, name)
            always, ever = known.always, known.ever
            if not always or not all(facts.fields.get(name) for facts in bad):
                continue
            # A new value is usual then. That a value which every good run got does not come at all is not.
            varies = always != ever and (name, key.operation) not in NAME_LISTS
            found = [set(known.first_events(facts.fields[name])) for facts in bad]
            lost = always.difference(*found)
            gained = set() if varies else set.intersection(*found) - ever
            if not lost and not gained:
                self.partial[key] += any(always - v or (v - ever and not varies) for v in found)
                if known.vary:
                    yield self._far_smaller(key, name)
                continue
            firsts = []
            if not gained:
                firsts = [_first(known.first_events(f.fields[name]), lost) for f in self._noise.facts(key)]
            if firsts and self._stops_asking(key, bad, firsts):
                unasked.append((name, lost, firsts))
            else:
                changed.append((name, lost, gained))
        if unasked:
            name, lost, firsts = unasked[0]
            yield self._not_repeated(key, firsts, name, lost)
        changes = [self._field_change(key, name, lost) for name, lost, _ in changed]
        # The same text can look different when it has the name of one account or computer, but not that of the other.
        real = [i for i, change in enumerate(changes) if not change.good or set(change.good) != set(change.bad)]
        if real:
            name, lost, gained = changed[real[0]]
            weight = Weight.ANSWER if is_answer(key.operation, name) else Weight.REQUEST
            difference = self._difference(Kind.DETAIL_CHANGED, weight, key)
            known = self._noise.values(key, name)
            values = [known.first_events(facts.fields[name]) for facts in (good, bad[0])]
            self._show(difference, values[0], lost, values[1], gained)
            difference.changes = [changes[i] for i in real]
            yield difference

    def _far_smaller(self, key: Key, name: str) -> Difference | None:
        """Any other size is usual here, but not one far below those of all good runs: a page that only says 404."""
        if name not in _SIZES or not is_answer(key.operation, name):
            return None
        views = [*self._lens.good, *self._lens.bad]
        sizes = [largest for view in views if (largest := _largest(view, key, name))]
        runs = self._noise.runs
        if len(sizes) < len(views) or max(sizes[runs:])[0] * _FAR_SMALLER >= min(sizes[:runs])[0]:
            return None
        difference = self._difference(Kind.DETAIL_CHANGED, Weight.ANSWER, key)
        (usual, difference.good_event), (size, difference.bad_event) = (
            sizes[self._lens.good.index(self._lens.reference)],
            sizes[runs],
        )
        difference.changes = [FieldChange(name, [str(usual)], [str(size)])]
        return difference

    def _field_change(self, key: Key, name: str, lost: Set[str]) -> FieldChange:
        known, bad = self._noise.values(key, name), self._lens.bad
        got = set().union(*(known.first_events(view.facts[key].fields[name]) for view in bad))
        same = set() if (name, key.operation) in NAME_LISTS else got & known.ever
        texts = [(lost, [self._lens.reference]), (got - known.ever, bad), (same, bad)]
        return FieldChange(name, *(self._recorded(key, name, wanted, views) for wanted, views in texts))

    def _recorded(self, key: Key, name: str, wanted: Set[str], views: Sequence[View]) -> list[str]:
        """The text in the logs behind values of a Detail field, in log order."""
        found: dict[str, str] = {}
        for view in views:
            values = view.facts[key].fields[name]
            forms = {value: form for value, form in forms_of(values, wanted).items() if form in wanted}
            for position in sorted({values[value] for value in forms}):
                for value, text in view.data(position, name, self._lens):
                    if value in forms:
                        found.setdefault(forms[value], text)
        return list(found.values())

    def _stops_asking(self, key: Key, bad: list[Facts], firsts: Sequence[int]) -> bool:
        """Every good run had to ask more often than any bad run before it got the lost answer.

        So nothing shows that Windows would have answered differently. `firsts` are the requests
        that got it, one for each good run.
        """
        needed = [facts.turn_of(first) for facts, first in zip(self._noise.facts(key), firsts)]
        return all(facts.asked(times) < paths for times, paths in needed for facts in bad)

    def _not_repeated(
        self, key: Key, firsts: Sequence[int], name: str, lost: Set[str] = frozenset()
    ) -> Difference | None:
        """`firsts` are the requests that got what is lost, one for each good run. `lost` are values of Detail."""
        if not self._noise.is_stable(key):
            return None
        difference = self._difference(Kind.MISSING, Weight.MISSING, key)
        reference = self._lens.reference
        event = firsts[self._lens.good.index(reference)]
        difference.good_event, difference.bad_event = event, None
        if name == "Result":
            change = FieldChange(name, [reference.run.events[event].result], [])
        else:
            change = self._field_change(key, name, lost)
        difference.changes = [change]
        return difference

    def _show(
        self, difference: Difference, good: Mapping[str, int], lost: Set[str], bad: Mapping[str, int], gained: Set[str]
    ) -> None:
        """Show the new answer next to the answer that the same request gets in the good run, or the other way round."""
        if gained & bad.keys():
            difference.bad_event = _first(bad, gained)
            twin = self._same_request(difference.key, difference.bad_event, of_good=False)
            difference.good_event = twin if twin is not None or not good else _first(good, lost)
        elif good:
            difference.good_event = _first(good, lost)
            twin = self._same_request(difference.key, difference.good_event, of_good=True)
            difference.bad_event = _first(bad, gained) if twin is None else twin

    def _same_request(self, key: Key, event: int, *, of_good: bool) -> int | None:
        """The step that the thread comparison paired with this one, or else the request with the same number."""
        good, bad = self._lens.reference.facts.get(key), self._lens.bad[0].facts.get(key)
        if self._sequences:
            track = self._sequences.bad[0]
            twin = (track.twin if of_good else track.twin_back).get(event)
            if twin is not None:
                return twin
        if not good or not bad or not good.spot or not bad.spot:
            return None
        mine, other = (good.spot, bad.spot) if of_good else (bad.spot, good.spot)
        twin = mine.twin_of(event, other)
        return other.requests[-1] if twin is None else twin

    def _join_searches(self) -> None:
        """Windows looks for a DLL folder by folder. A file that is nowhere is one difference, not eight."""
        searches: dict[tuple[int, str], list[Difference]] = {}
        changed: dict[tuple[int, str], list[Difference]] = {}
        for difference in self.found:
            folder, _, name = difference.key.path.rpartition("\\")
            if difference.weight is Weight.OUTCOME:
                changed.setdefault((difference.key.role, name), []).append(difference)
            elif (
                difference.weight is Weight.FAILED
                and self._bad_results(difference.key) <= NOT_THERE
                and folder
                and name
            ):
                searches.setdefault((difference.key.role, name), []).append(difference)
        joined: set[int] = set()
        for file, probes in searches.items():
            if self._is_found_later(max(probe.bad_event or 0 for probe in probes)):
                for probe in probes:
                    probe.weight = Weight.NEW  # it was found in the next folder, so nothing failed
                continue
            lead = min(changed.get(file, probes), key=lambda d: d.bad_event or 0)
            folders = dict.fromkeys(self._folder(d) for d in probes)
            if file not in changed:
                if len(folders) < 2:
                    continue
                lead.weight = Weight.NOT_FOUND
            lead.searched = list(folders)
            lead.covers = [d.key for d in probes if d is not lead]
            joined |= {id(d) for d in probes if d is not lead}
        self.found = [d for d in self.found if id(d) not in joined]

    def _bad_results(self, key: Key) -> set[str]:
        return set().union(*(view.facts[key].results for view in self._lens.bad if key in view.facts))

    def _is_found_later(self, probe: int) -> bool:
        """The search goes on from this request, and the file is in one of the next folders."""
        view = self._lens.bad[0]
        name, left = _file_name(view.key_at(probe)), _SEARCH_STEP
        for event in view.prepared.following(probe):
            if _file_name(view.key_at(event)) == name:
                if outcome(view.run.events[event].result) == "SUCCESS":
                    return True
                left = _SEARCH_STEP
            left -= 1
            if not left:
                break
        return False

    def _folder(self, difference: Difference) -> str:
        assert difference.bad_event is not None
        return self._lens.bad[0].run.events[difference.bad_event].path.rpartition("\\")[0]

    def _processes(self) -> Iterator[Difference]:
        """A process that never started is one difference, not one for each of its operations."""
        for lost, roles, view in (
            (True, self._lost_roles, self._lens.reference),
            (False, self._extra_roles, self._lens.bad[0]),
        ):
            work: dict[int, list[Key]] = {}
            for key in view.facts:
                if key.role in roles:
                    work.setdefault(self._topmost(key.role, roles), []).append(key)
            for number, keys in work.items():
                kind, weight = (Kind.MISSING, Weight.MISSING) if lost else (Kind.NEW, Weight.NEW)
                creation = next((d for d in self.found if d.kind is kind and self._creates(d, number)), None)
                if creation:
                    creation.folded += len(keys)
                    creation.covers += keys
                elif first := next((key for key in keys if key.role == number), None):
                    difference = self._difference(kind, weight, first)
                    difference.folded, difference.covers = len(keys), keys
                    yield difference

    def _creates(self, difference: Difference, number: int) -> bool:
        role = self._lens.roles[number]
        return (
            difference.key.operation == "Process Create"
            and role.parent is not None
            and difference.key.role == role.parent.number
            and _file_name(difference.key) == role.image
        )

    def _topmost(self, number: int, roles: set[int]) -> int:
        role = self._lens.roles[number]
        while role.parent and role.parent.number in roles:
            role = role.parent
        return role.number

    def _difference(self, kind: Kind, weight: Weight, key: Key) -> Difference:
        good, bad = self._lens.reference.facts.get(key), self._lens.bad[0].facts.get(key)
        return Difference(
            kind=kind,
            weight=weight,
            key=key,
            good_event=good.first if good else None,
            bad_event=bad.first if bad else None,
            seen_in_good=self._noise.seen_in(key),
        )


def _completed(results: Iterable[str]) -> set[str]:
    return {result for result in results if result}


def _outcomes(results: Iterable[str]) -> set[str]:
    return set(map(outcome, results)) - {""}


def _file_name(key: Key) -> str:
    return key.path.rpartition("\\")[2]


def _largest(view: View, key: Key, name: str) -> tuple[int, int] | None:
    """The largest size that a run got for a file, with the first event that tells it. None for several files."""
    spot, events = view.facts[key].spot, view.run.events
    if spot is None:
        return None
    sizes = [(whole_number((events[event].detail or {}).get(name, "")), event) for event in spot.requests]
    known = [(size, event) for size, event in sizes if size is not None]
    return max(known, key=lambda pair: pair[0], default=None)


def _first(positions: Mapping[str, int], wanted: Iterable[str]) -> int:
    """First event with one of the wanted values, or the first event at all."""
    chosen = [positions[value] for value in wanted if value in positions]
    return min(chosen or positions.values())
