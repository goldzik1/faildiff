"""See the runs of one comparison through a shared vocabulary, so that equal keys mean equal things."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import NamedTuple

from .aliases import Alias, Renamer, find_aliases
from .details import NAME_LISTS, is_compared
from .identity import Role, RoleTable
from .names import NamePatterns
from .normalize import Masked, constants, render
from .prepare import Prepared, Spot


class Key(NamedTuple):
    """Identity of an operation across runs."""

    role: int
    operation: str
    path: str


@dataclass(slots=True)
class Facts:
    """What one run did under one key. Positions point into Run.events."""

    first: int
    results: dict[str, int] = field(default_factory=dict)  # result -> first event with it
    outcomes: tuple[str, ...] | None = None  # in order; None when several paths share the key
    fields: dict[str, dict[str, int]] = field(default_factory=dict)  # field -> value -> first event with it
    callers: set[str] = field(default_factory=set)
    names: list[str] = field(default_factory=list)  # paths behind the key, more than one only for patterns
    is_bookkeeping: bool = False


class View:
    """One run in the vocabulary of one comparison."""

    def __init__(self, prepared: Prepared, lens: Lens):
        self.prepared = prepared
        self.run = prepared.run
        self.cast = lens.table.cast(prepared)
        self.keys = [Key(self.cast[s.process], s.operation, lens.general_form(s.path)) for s in prepared.spots]
        self.facts = self._collect(lens)

    @property
    def label(self) -> str:
        return self.run.label

    @property
    def paths(self) -> set[str]:
        return {key.path for key in self.keys}

    def key_at(self, position: int) -> Key:
        return self.keys[self.prepared.spot_of[position]]

    def rename(self, renamer: Renamer, lens: Lens) -> None:
        names = {path: renamer(path) for path in self.paths}
        self.keys = [key._replace(path=names[key.path]) for key in self.keys]
        self.facts = self._collect(lens)

    def _collect(self, lens: Lens) -> dict[Key, Facts]:
        facts: dict[Key, Facts] = {}
        for key, spot in zip(self.keys, self.prepared.spots):
            found = facts.get(key)
            if found is None:
                found = Facts(spot.first, outcomes=tuple(spot.outcomes), is_bookkeeping=spot.is_bookkeeping)
                facts[key] = found
            else:
                found.outcomes = None
                found.is_bookkeeping &= spot.is_bookkeeping
            found.names.append(self.run.events[spot.first].path)
            for result, position in spot.first_by_result.items():
                found.results[result] = min(position, found.results.get(result, position))
            for name, value, position in _values(spot, key, lens):
                values = found.fields.setdefault(name, {})
                values[value] = min(position, values.get(value, position))
            found.callers |= spot.callers
        for key, spot in zip(self.keys, self.prepared.spots):
            for name in spot.crowded:
                facts[key].fields.pop(name, None)
        return facts


def _values(spot: Spot, key: Key, lens: Lens) -> list[tuple[str, str, int]]:
    found = []
    for name, values in spot.fields.items():
        folder = ""
        if (name, spot.operation) in NAME_LISTS:
            parent, _, last = key.path.rpartition("\\")
            folder = parent if "*" in last or "?" in last else key.path
        found += [(name, lens.value(value, folder), position) for value, position in values.items()]
    return found


class Lens:
    """Constants, name patterns and process roles for one set of good and bad runs."""

    def __init__(self, good: Sequence[Prepared], bad: Sequence[Prepared]):
        # One good run cannot say which literals vary, so the bad run has to help.
        self._constants = constants(run.literals for run in (good if len(good) > 1 else [*good, *bad]))
        if len(good) > 1:
            # Patterns of temporary names are learned more precisely than the fixed rule could mask them.
            self._constants |= {name for run in (*good, *bad) for name in run.temporary}
        self.patterns = NamePatterns([{render(spot.path, self._constants) for spot in run.spots} for run in good])
        self.table = RoleTable(self.general_form)
        self.good = [View(run, self) for run in good]
        self.bad = [View(run, self) for run in bad]
        self.aliases: list[Alias] = []
        self._apply_aliases()
        views = (*self.good, *self.bad)
        self._bookkeeping = {key for view in views for key, facts in view.facts.items() if facts.is_bookkeeping}
        self.seen = Counter(key for view in self.good for key in view.facts)
        self.reference = max(self.good, key=self._typicality)

    @property
    def roles(self) -> list[Role]:
        return self.table.roles

    def is_compared(self, key: Key) -> bool:
        return is_compared(key.operation, key.path, of_target=self.roles[key.role].kind == "target")

    def is_bookkeeping(self, key: Key) -> bool:
        return key in self._bookkeeping

    def is_ranked(self, key: Key) -> bool:
        """Compared, and not one of the things that Windows does for itself."""
        return self.is_compared(key) and key not in self._bookkeeping

    def general_form(self, masked: Masked) -> str:
        return self.patterns(render(masked, self._constants))

    def value(self, masked: Masked, folder: str = "") -> str:
        """Same as general_form(), for a Detail value. `folder` is where the value is a name."""
        text = render(masked, self._constants)
        return self.patterns(f"{folder}\\{text}").rpartition("\\")[2] if folder else self.patterns(text)

    def _typicality(self, view: View) -> float:
        return sum(self.seen[key] for key in view.facts) / max(1, len(view.facts))

    def _apply_aliases(self) -> None:
        always = set.intersection(*(view.paths for view in self.good))
        ever = set.union(*(view.paths for view in self.good))
        for view in self.bad:
            aliases = find_aliases(always, ever, view.paths)
            if aliases:
                view.rename(Renamer(aliases), self)
                self.aliases += [alias for alias in aliases if alias not in self.aliases]
