"""What the good runs teach: whatever already varies between them is noise."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .details import is_network, outcome
from .differences import Difference, Kind
from .identity import Key
from .normalize import NumberedForms, common_form, forms_of
from .views import Facts, Lens, View

Habit = tuple[str, ...]
Site = tuple[int, str, str]  # role, operation and place in the code


@dataclass(frozen=True, slots=True)
class Values:
    """What the good runs have in one field of Detail."""

    always: set[str]  # in every good run
    ever: set[str]

    @property
    def vary(self) -> bool:
        return self.always != self.ever or any("<n>" in value for value in self.ever)

    def first_events(self, values: Mapping[str, int]) -> dict[str, int]:
        """The values of one run in the forms that good runs have, each with the first event that has it."""
        found: dict[str, int] = {}
        for value, form in forms_of(values, self.ever).items():
            found[form] = min(values[value], found.get(form, values[value]))
        return found


class Noise:
    def __init__(self, lens: Lens, habits: Mapping[Habit, int]):
        """`habits` are the kinds of change that calibration found, with the number of good runs that show each."""
        self._lens = lens
        self._habits = habits
        self.runs = len(lens.good)
        self._seen = lens.seen
        self._good = lens.good
        self.varying = sum(count < self.runs for count in lens.seen.values())
        self.patterns = lens.patterns.learned
        self._unrest = self._measure_unrest()
        self._restless = self._find_restless_callers()
        self._ends = self._collect_ends()

    def is_stable(self, key: Key) -> bool:
        return self._seen[key] == self.runs

    def seen_in(self, key: Key) -> int:
        return self._seen[key]

    def facts(self, key: Key) -> list[Facts]:
        """What each good run that performs the operation did there."""
        return [view.facts[key] for view in self._good if key in view.facts]

    def results(self, key: Key) -> tuple[set[str], set[str]]:
        """Results that every good run got, and results that any good run got."""
        return _always_and_ever(set(facts.results) for facts in self.facts(key))

    def outcomes(self, key: Key) -> tuple[str, ...] | None:
        """How the operation ended each time, in order. None if the good runs do not agree."""
        stories = {facts.outcomes for facts in self.facts(key)}
        return stories.pop() if len(stories) == 1 else None

    def values(self, key: Key, name: str) -> Values:
        """Values of one Detail field. Nothing is known if a good run lacks the field."""
        sets = [set(facts.fields.get(name, ())) for facts in self.facts(key)]
        if not all(sets):
            return Values(set(), set())
        always, ever = _always_and_ever(sets)
        if always != ever:
            # normalize.py leaves numbers below 1000 as they are. Between ever other numbers they are no constants.
            forms = NumberedForms(ever - always)
            sets = [{v if v in always else forms.find(v) or v for v in values} for values in sets]
            always, ever = _always_and_ever(sets)
            if not always and (form := common_form(ever)):
                always = ever = {form}
        return Values(always, ever)

    def most_names(self, key: Key) -> int:
        """Largest number of different names behind one pattern in any good run."""
        return max((len(facts.names) for facts in self.facts(key)), default=0)

    def unrest(self, key: Key) -> float:
        """Share of names in the same directory that come and go between good runs, 0 to 1."""
        return self._unrest.get((key.role, _folder(key.path)), 0.0)

    def shown_by(self, difference: Difference) -> int:
        """Number of good runs that differ from the others in the same way, only with another name."""
        return max(self._habits.get(habit, 0) for habit in habits_of(self._lens, difference))

    def hides(self, key: Key, view: View) -> bool:
        """True for a new name made by code that invents a new name in every good run, if the request ends as usual."""
        facts = view.facts[key]
        folder, kind = _folder(key.path), _extension(key.path)
        ends = _ends(facts)
        for caller in facts.callers:
            site = (key.role, key.operation, caller)
            places = self._restless.get(site)
            if places is None or not places & {(folder, kind), (folder, None)} or not ends <= self._ends[site]:
                return False
        return bool(facts.callers)

    def _measure_unrest(self) -> dict[tuple[int, str], float]:
        names: dict[tuple[int, str], dict[str, bool]] = {}
        for key, count in self._seen.items():
            group = names.setdefault((key.role, _folder(key.path)), {})
            group[key.path] = group.get(key.path, True) and count < self.runs
        return {place: sum(group.values()) / len(group) for place, group in names.items() if any(group.values())}

    def _collect_ends(self) -> dict[Site, set[str]]:
        """How the requests of each restless call site end in good runs."""
        ends: dict[Site, set[str]] = {site: set() for site in self._restless}
        for view in self._good if ends else ():
            for key, facts in view.facts.items():
                for caller in facts.callers:
                    if (site := (key.role, key.operation, caller)) in ends:
                        ends[site] |= _ends(facts)
        return ends

    def _find_restless_callers(self) -> dict[Site, set[tuple[str, str | None]]]:
        """Call sites whose paths never repeat between good runs, with the places they write to."""
        if self.runs < 2:
            return {}
        per_run: list[dict[Site, set[str]]] = []
        for view in self._good:
            paths: dict[Site, set[str]] = {}
            for key, facts in view.facts.items():
                for caller in facts.callers:
                    paths.setdefault((key.role, key.operation, caller), set()).add(key.path)
            per_run.append(paths)
        restless = {}
        for site in set.intersection(*(set(paths) for paths in per_run)):
            groups = [paths[site] for paths in per_run]
            if set.intersection(*groups):
                continue
            places: set[tuple[str, str | None]] = {(_folder(p), _extension(p)) for group in groups for p in group}
            if not set.intersection(*({_extension(p) for p in group} for group in groups)):
                places |= {(folder, None) for folder, _ in places}  # the extension is invented as well
            restless[site] = places
        return restless


def habits_of(lens: Lens, difference: Difference) -> set[Habit]:
    """The kind of a change without the name: once with its directory, once with each place in the code."""
    key, kind = difference.key, difference.kind
    what = [change.field for change in difference.changes]
    if kind is Kind.RESULT_CHANGED:
        what += [result for change in difference.changes for result in change.bad]
    elif kind is Kind.DETAIL_CHANGED:  # a value that does not come any more is something else than a new one
        what += [side for c in difference.changes for side in (c.good and "lost", c.bad and "new") if side]
    elif difference.is_new_failure:
        what = ["failed"]
    places = {_folder(key.path) or key.path}
    if not is_network(key.operation):  # one server does not excuse another, although the same code calls both
        for view in (*lens.good, *lens.bad):
            if key in view.facts:
                places |= view.facts[key].callers
    return {(lens.roles[key.role].name, key.operation, kind.value, *what, place) for place in places}


def _ends(facts: Facts) -> set[str]:
    """How the requests ended, "" for one that is still open when the log ends. An intermediate status is no end."""
    return {outcome(result) for result in facts.results if outcome(result) or not result}


def _always_and_ever(sets: Iterable[set[str]]) -> tuple[set[str], set[str]]:
    groups = list(sets)
    return (set.intersection(*groups), set.union(*groups)) if groups else (set(), set())


def _folder(path: str) -> str:
    return path.rpartition("\\")[0]


def _extension(path: str) -> str:
    name = path.rpartition("\\")[2]
    return name.rpartition(".")[2] if "." in name else ""
