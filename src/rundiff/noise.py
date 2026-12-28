"""What the good runs teach: whatever already varies between them is noise."""

from __future__ import annotations

from collections.abc import Iterable, Set

from .differences import Difference, Kind
from .views import Key, Lens, View

Habit = tuple[str, ...]


class Noise:
    def __init__(self, lens: Lens, habits: Set[Habit] = frozenset()):
        """`habits` are the kinds of change that calibration found between good runs."""
        self._lens = lens
        self._habits = habits
        self.runs = len(lens.good)
        self._seen = lens.seen
        self._good = lens.good
        self.varying = sum(count < self.runs for count in lens.seen.values())
        self.patterns = lens.patterns.learned
        self._unrest = self._measure_unrest()
        self._restless = self._find_restless_callers()

    def is_stable(self, key: Key) -> bool:
        return self._seen[key] == self.runs

    def seen_in(self, key: Key) -> int:
        return self._seen[key]

    def results(self, key: Key) -> tuple[set[str], set[str]]:
        """Results that every good run got, and results that any good run got."""
        return _always_and_ever(set(v.facts[key].results) for v in self._good if key in v.facts)

    def outcomes(self, key: Key) -> tuple[str, ...] | None:
        """How the operation ended each time, in order. None if the good runs do not agree."""
        stories = {v.facts[key].outcomes for v in self._good if key in v.facts}
        return stories.pop() if len(stories) == 1 else None

    def values(self, key: Key, name: str) -> tuple[set[str], set[str]]:
        """Values of one Detail field. Nothing is known if a good run lacks the field."""
        sets = [set(v.facts[key].fields.get(name, ())) for v in self._good if key in v.facts]
        return _always_and_ever(sets) if all(sets) else (set(), set())

    def most_names(self, key: Key) -> int:
        """Largest number of different names behind one pattern in any good run."""
        return max((len(v.facts[key].names) for v in self._good if key in v.facts), default=0)

    def unrest(self, key: Key) -> float:
        """Share of names in the same directory that come and go between good runs, 0 to 1."""
        return self._unrest.get((key.role, _folder(key.path)), 0.0)

    def is_habit(self, difference: Difference) -> bool:
        """True when good runs differ from each other in the same way, only with another name."""
        return not self._habits.isdisjoint(habits_of(self._lens, difference))

    def hides(self, key: Key, view: View) -> bool:
        """True for a new name made by code that invents a new name in every good run."""
        callers = view.facts[key].callers
        folder, kind = _folder(key.path), _extension(key.path)
        for caller in callers:
            places = self._restless.get((key.role, key.operation, caller))
            if places is None or not places & {(folder, kind), (folder, None)}:
                return False
        return bool(callers)

    def _measure_unrest(self) -> dict[tuple[int, str], float]:
        names: dict[tuple[int, str], dict[str, bool]] = {}
        for key, count in self._seen.items():
            group = names.setdefault((key.role, _folder(key.path)), {})
            group[key.path] = group.get(key.path, True) and count < self.runs
        return {place: sum(group.values()) / len(group) for place, group in names.items() if any(group.values())}

    def _find_restless_callers(self) -> dict[tuple[int, str, str], set[tuple[str, str | None]]]:
        """Call sites whose paths never repeat between good runs, with the places they write to."""
        if self.runs < 2:
            return {}
        per_run: list[dict[tuple[int, str, str], set[str]]] = []
        for view in self._good:
            paths: dict[tuple[int, str, str], set[str]] = {}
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
    what: list[str] = []
    if kind is Kind.RESULT_CHANGED:
        what = [result for change in difference.changes for result in change.bad if result not in change.good]
    elif kind is Kind.DETAIL_CHANGED:
        what = [change.field for change in difference.changes]
    places = {_folder(key.path)}
    for view in (*lens.good, *lens.bad):
        if key in view.facts:
            places |= view.facts[key].callers
    return {(lens.roles[key.role].name, key.operation, kind.value, *what, place) for place in places}


def _always_and_ever(sets: Iterable[set[str]]) -> tuple[set[str], set[str]]:
    groups = list(sets)
    return (set.intersection(*groups), set.union(*groups)) if groups else (set(), set())


def _folder(path: str) -> str:
    return path.rpartition("\\")[0]


def _extension(path: str) -> str:
    name = path.rpartition("\\")[2]
    return name.rpartition(".")[2] if "." in name else ""
