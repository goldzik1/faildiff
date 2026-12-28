"""First comparison: sets of operations, without order. Thread scheduling cannot disturb it."""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from .details import ENTRIES, NAME_LISTS, NOT_THERE, is_answer, is_failure, outcome
from .differences import Difference, FieldChange, Kind, Weight
from .noise import Noise
from .views import Facts, Key, Lens, View

_SHOWN_VALUES = 8
_PROGRAM_FILES = (".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr", ".com", ".msi", ".lnk")


class SetComparison:
    """Differences that hold in every bad run. The ones that hold in only some are counted."""

    def __init__(self, lens: Lens, noise: Noise, *, with_details: bool):
        self._lens = lens
        self._noise = noise
        self._with_details = with_details
        self.partial = 0  # differences that only some bad runs show
        self.hidden = 0  # new names that were recognised as noise
        self.found: list[Difference] = []
        self.bookkeeping: list[Difference] = []  # done by Windows around every start, not ranked
        good_roles = [set(view.cast.values()) for view in lens.good]
        bad_roles = [set(view.cast.values()) for view in lens.bad]
        self._lost_roles = set.intersection(*good_roles) - set.union(*bad_roles)
        self._extra_roles = set.intersection(*bad_roles) - set.union(*good_roles)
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
            self.partial += self._noise.is_stable(key)
            return None
        return self._result_change(key, present) or self._detail_change(key, present) or self._more_names(key, present)

    def _new(self, key: Key, bad: list[Facts]) -> Difference | None:
        if len(bad) < len(self._lens.bad):
            self.partial += 1
            return None
        if all(self._noise.hides(key, view) for view in self._lens.bad):
            self.hidden += 1
            return None
        failed = all(is_failure(key.operation, key.path, facts.results) for facts in bad)
        return self._difference(Kind.NEW, Weight.FAILED if failed else Weight.NEW, key)

    def _more_names(self, key: Key, bad: list[Facts]) -> Difference | None:
        """A learned pattern such as *.exe must not swallow one program file more than usual."""
        if not key.path.endswith(_PROGRAM_FILES) or "*" not in key.path:
            return None
        usual = self._noise.most_names(key)
        if any(len(facts.names) <= usual for facts in bad):
            return None
        difference = self._difference(Kind.NEW, Weight.NEW, key)
        good = self._lens.reference.facts.get(key)
        names = good.names if good else []
        difference.changes = [FieldChange("Names", names[:_SHOWN_VALUES], bad[0].names[:_SHOWN_VALUES])]
        return difference

    def _result_change(self, key: Key, bad: list[Facts]) -> Difference | None:
        always, ever = self._noise.results(key)
        got = [set(facts.results) for facts in bad]
        if self._is_left_open(key, always, ever, got):
            return self._changed(key, Weight.PENDING, bad, lost=_completed(always), gained={""})
        # Otherwise an empty result only means that the log ended first. It fits every other result.
        always, ever = _completed(always), _completed(ever)
        got = [_completed(results) or ever for results in got]
        if not ever:
            return None
        lost = always.difference(*got)
        gained = set.intersection(*got) - ever
        if not lost and not gained:
            self.partial += any(results - ever or always - results for results in got)
            return self._other_order(key, bad)
        remaining = set().union(*got)
        outcomes_lost = {outcome(r) for r in lost} - {outcome(r) for r in remaining} - {""}
        outcomes_gained = {outcome(r) for r in gained} - {outcome(r) for r in ever} - {""}
        if not outcomes_lost and not outcomes_gained:
            weight = Weight.STATUS
        elif not self._noise.is_stable(key):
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

    def _changed(self, key: Key, weight: Weight, bad: list[Facts], *, lost: set[str], gained: set[str]) -> Difference:
        difference = self._difference(Kind.RESULT_CHANGED, weight, key)
        always, ever = self._noise.results(key)
        if good := self._lens.reference.facts.get(key):
            difference.good_event = _first(good.results, lost)
        difference.bad_event = _first(bad[0].results, gained)
        remaining = set().union(*(facts.results for facts in bad))
        difference.changes = [FieldChange("Result", sorted(always or ever), sorted(remaining))]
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
        weight = Weight.PARTIAL if story[-1] != expected[-1] else Weight.ORDER
        difference = self._difference(Kind.RESULT_CHANGED, weight, key)
        difference.changes = [FieldChange("Results in order", list(expected), list(story))]
        return difference

    def _detail_change(self, key: Key, bad: list[Facts]) -> Difference | None:
        reference = self._lens.reference.facts.get(key)
        if not self._with_details or reference is None or not self._noise.is_stable(key):
            return None
        changes: list[FieldChange] = []
        answered = False
        for name in reference.fields:
            always, ever = self._noise.values(key, name)
            values = [facts.fields.get(name) for facts in bad]
            if not always or not all(values):
                continue
            is_list = (name, key.operation) in NAME_LISTS
            if not is_list and always != ever:
                continue  # differs between good runs already
            found = [set(v) for v in values if v]
            lost = always.difference(*found)
            gained = set.intersection(*found) - ever
            if not lost and not gained:
                self.partial += any(always - v or v - ever for v in found)
                continue
            answer = is_answer(key.operation, name)
            change = FieldChange(
                name,
                _raw(self._lens.reference, reference.fields[name], lost or (set() if is_list else always), name),
                _raw(self._lens.bad[0], bad[0].fields[name], gained or (set() if is_list else found[0]), name),
            )
            changes.insert(0 if answer else len(changes), change)
            if (answer and not answered) or len(changes) == 1:
                good_event = _first(reference.fields[name], lost)
                bad_event = _first(bad[0].fields[name], gained)
            answered |= answer
        if not changes:
            return None
        difference = self._difference(Kind.DETAIL_CHANGED, Weight.ANSWER if answered else Weight.REQUEST, key)
        difference.good_event, difference.bad_event = good_event, bad_event
        difference.changes = changes
        return difference

    def _join_searches(self) -> None:
        """Windows looks for a DLL folder by folder. A file that is nowhere is one difference, not eight."""
        searches: dict[tuple[int, str], list[Difference]] = {}
        for difference in self.found:
            if difference.weight is Weight.FAILED and self._bad_results(difference.key) <= NOT_THERE:
                folder, _, name = difference.key.path.rpartition("\\")
                if folder and name:
                    searches.setdefault((difference.key.role, name), []).append(difference)
        joined: set[int] = set()
        for (role, name), probes in searches.items():
            if self._is_found(role, name):
                continue
            outcomes = (d for d in self.found if d.weight is Weight.OUTCOME and d.key.role == role)
            changed = [d for d in outcomes if _file_name(d) == name]
            lead = min(changed or probes, key=lambda d: d.bad_event or 0)
            folders = dict.fromkeys(self._folder(d) for d in probes)
            if not changed and len(folders) < 2:
                continue
            if not changed:
                lead.weight = Weight.NOT_FOUND
            lead.searched = list(folders)
            joined |= {id(d) for d in probes if d is not lead}
        self.found = [d for d in self.found if id(d) not in joined]

    def _bad_results(self, key: Key) -> set[str]:
        return set().union(*(view.facts[key].results for view in self._lens.bad if key in view.facts))

    def _is_found(self, role: int, name: str) -> bool:
        return any(
            key.role == role and key.path.endswith("\\" + name) and "SUCCESS" in map(outcome, facts.results)
            for view in self._lens.bad
            for key, facts in view.facts.items()
        )

    def _folder(self, difference: Difference) -> str:
        assert difference.bad_event is not None
        return self._lens.bad[0].run.events[difference.bad_event].path.rpartition("\\")[0]

    def _processes(self) -> Iterator[Difference]:
        """A process that never started is one difference, not one for each of its operations."""
        for lost, roles, view in (
            (True, self._lost_roles, self._lens.reference),
            (False, self._extra_roles, self._lens.bad[0]),
        ):
            counts: dict[int, int] = {}
            first: dict[int, Key] = {}
            for key in view.facts:
                if key.role in roles:
                    top = self._topmost(key.role, roles)
                    counts[top] = counts.get(top, 0) + 1
                    if key.role == top:
                        first.setdefault(top, key)
            for number, count in counts.items():
                kind, weight = (Kind.MISSING, Weight.MISSING) if lost else (Kind.NEW, Weight.NEW)
                creation = next((d for d in self.found if d.kind is kind and self._creates(d, number)), None)
                if creation:
                    creation.folded += count
                elif number in first:
                    difference = self._difference(kind, weight, first[number])
                    difference.folded = count
                    yield difference

    def _creates(self, difference: Difference, number: int) -> bool:
        role = self._lens.roles[number]
        return (
            difference.key.operation == "Process Create"
            and role.parent is not None
            and difference.key.role == role.parent.number
            and _file_name(difference) == role.image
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


def _file_name(difference: Difference) -> str:
    return difference.key.path.rpartition("\\")[2]


def _first(positions: dict[str, int], wanted: Iterable[str]) -> int:
    """First event with one of the wanted values, or the first event at all."""
    chosen = [positions[value] for value in wanted if value in positions]
    return min(chosen or positions.values())


def _raw(view: View, positions: dict[str, int], wanted: set[str], name: str) -> list[str]:
    """The recorded text behind normalized values, in log order."""
    chosen = sorted((position, value) for value, position in positions.items() if value in wanted)
    if name == ENTRIES:
        return [value for _, value in chosen[:_SHOWN_VALUES]] + _more(len(chosen))
    texts = dict.fromkeys((view.run.events[position].detail or {}).get(name, "") for position, _ in chosen)
    return list(texts)[:_SHOWN_VALUES] + _more(len(texts))


def _more(count: int) -> list[str]:
    return [f"... {count - _SHOWN_VALUES} more"] if count > _SHOWN_VALUES else []
