"""See the runs of one comparison through a shared vocabulary, so that equal keys mean equal things."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence, Set
from dataclasses import dataclass, field, replace

from .aliases import Alias, Renamer, find_aliases
from .details import ENTRIES, ENTRY_SEPARATOR, NAME_LISTS, is_compared, is_network, listed_folder
from .identity import Key, Role, RoleTable
from .invented import InventedNames
from .names import NamePatterns, places_in_tree
from .normalize import Masked, constants, render
from .pools import Pools
from .prepare import Prepared, Spot

_LEVELS = 5  # of folders with invented names


@dataclass(slots=True)
class Facts:
    """What one run did under one key. Positions point into Run.events."""

    first: int
    is_bookkeeping: bool
    spots: list[Spot] = field(default_factory=list)  # more than one when several paths or processes share the key
    results: Mapping[str, int] = field(default_factory=dict)  # result -> first event with it
    fields: dict[str, dict[str, int]] = field(default_factory=dict)  # field -> value -> first event with it
    callers: frozenset[str] = frozenset()
    requests: int = 0

    @property
    def spot(self) -> Spot | None:
        """Tells the requests in order, which means nothing when they are for several paths."""
        return self.spots[0] if len(self.spots) == 1 else None

    @property
    def names(self) -> dict[str, None]:
        """Paths behind the key, as recorded. There is more than one only for patterns."""
        return dict.fromkeys(spot.recorded_path for spot in self.spots)

    @property
    def outcomes(self) -> tuple[str, ...] | None:
        """How the operation ended each time, in order."""
        return self.spot.outcomes if self.spot else None

    def turn_of(self, request: int) -> tuple[int, int]:
        """(2, 3): it is the second request for its path, and the run had asked for three paths twice by then."""
        numbers = [spot.number_of(request) for spot in self.spots]
        own = next(n for n, spot in zip(numbers, self.spots) if n and spot.requests[n - 1] == request)
        return own, sum(n >= own for n in numbers)

    def asked(self, times: int) -> int:
        """For how many paths the run made at least this many requests."""
        return sum(len(spot.requests) >= times for spot in self.spots)


class View:
    """One run in the vocabulary of one comparison."""

    def __init__(self, prepared: Prepared, lens: Lens):
        self.prepared = prepared
        self.run = prepared.run
        self._renamers: list[Renamer] = []
        self._recorded = prepared.run.events  # also when a report shows something else in their place
        self.cast = lens.table.cast(prepared)
        self.keys = [Key(self.cast[s.process], s.operation, lens.general_form(s.path)) for s in prepared.spots]
        self.facts = self._collect(lens)

    @property
    def label(self) -> str:
        return self.run.label

    @property
    def names(self) -> set[str]:
        """Paths of files and registry keys. Another server is never just another name for the same one."""
        return {key.path for key in self.keys if not is_network(key.operation)}

    def key_at(self, position: int) -> Key:
        return self.keys[self.prepared.spot_of[position]]

    def rename(self, names: Mapping[str, str], lens: Lens) -> None:
        """Use the names of the other runs for paths, and also where Windows or the program tells such a name."""
        renamer = Renamer(names, lens.patterns)
        self._renamers.append(renamer)
        self.rewrite(lambda key: key._replace(path=renamer(key.path)), lens)

    def rewrite(self, change: Callable[[Key], Key], lens: Lens) -> None:
        """Give operations another identity, one that all runs share."""
        changed = {key: change(key) for key in self.facts}
        self.keys = [changed[key] for key in self.keys]
        self.facts = self._collect(lens)

    def work(self, lens: Lens) -> Iterator[Key]:
        """What each process did, and what it started other processes for."""
        yield from self.facts
        for index in self.cast:
            parent = self.run.processes[index].parent
            if parent in self.cast:
                yield Key(self.cast[parent], "Process Create", " ".join(lens.table.look(self.prepared, index)))

    def share_work(self, pools: Pools, lens: Lens) -> None:
        """Give the jobs of a pool, and the processes that its members have started, to the pool."""
        processes = self.run.processes
        for index in sorted(self.cast, key=lambda index: processes[index].start_time):  # parents before their children
            if (parent := processes[index].parent) in self.cast:
                image, arguments = lens.table.look(self.prepared, index)
                helper = pools.helper(self.cast[parent], image, arguments, processes[index].name)
                self.cast[index] = self.cast[index] if helper is None else helper
        self.keys = [
            pools(key._replace(role=self.cast[spot.process])) for key, spot in zip(self.keys, self.prepared.spots)
        ]
        self.facts = self._collect(lens)

    def recorded_paths(self, wanted: Set[str]) -> dict[str, str]:
        """The text in the log behind normalized paths. They may be folders of what the log contains."""
        found: dict[str, str] = {}
        for key, spot in zip(self.keys, self.prepared.spots):
            for path in places_in_tree(key.path):
                if path in wanted and path not in found:
                    below = key.path.count("\\") - path.count("\\")
                    found[path] = self.run.events[spot.first].path.rstrip("\\").rsplit("\\", below)[0]
        return found

    def data(self, position: int, name: str, lens: Lens) -> Iterator[tuple[str, str]]:
        """A Detail field of one request: normalized values with the text in the log. Only a listing has several."""
        text = (self._recorded[position].detail or {}).get(name, "")
        spot, mask = self.prepared.spots[self.prepared.spot_of[position]], self.prepared.normalizer.mask
        folder = self._listed_folder(self.key_at(position), name, spot, position)
        for entry in text.split(ENTRY_SEPARATOR) if name == ENTRIES else (text,):
            yield self._value(mask(entry, is_value=True), folder, lens), entry

    def _value(self, masked: Masked, folder: str, lens: Lens) -> str:
        """A Detail value in the vocabulary of the comparison. `folder` is where it is the name of a file or key."""
        start = folder.removesuffix("\\") + "\\" if folder else ""
        text = lens.general_form((start, *masked) if folder else masked)
        for renamer in self._renamers:
            text = renamer(text) if folder else renamer.in_text(text)
        return text[len(start) :]

    def _listed_folder(self, key: Key, name: str, spot: Spot, position: int) -> str:
        """The folder whose names a Detail field lists, "" for all other fields."""
        if (name, key.operation) not in NAME_LISTS:
            return ""
        event = self._recorded[position]
        listed, path = listed_folder(event.path, event.detail), self._recorded[spot.first].path
        if listed.rstrip("\\").count("\\") < path.rstrip("\\").count("\\"):  # it ends with what is looked for
            return key.path.rpartition("\\")[0]
        return key.path

    def _collect(self, lens: Lens) -> dict[Key, Facts]:
        facts: dict[Key, Facts] = {}
        for key, spot in zip(self.keys, self.prepared.spots):
            found = facts.get(key)
            if found is None:
                found = facts[key] = Facts(spot.first, spot.is_bookkeeping)
            found.spots.append(spot)
            found.requests += len(spot.requests)
            found.is_bookkeeping &= spot.is_bookkeeping
            found.results = _first_events(found.results, spot.results) if found.results else spot.results
            for name, recorded in spot.fields.items():
                values, folder, last = found.fields.setdefault(name, {}), "", -1
                for masked, number in recorded.items():
                    position = spot.requests[number]
                    if position != last:
                        folder, last = self._listed_folder(key, name, spot, position), position
                    value = self._value(masked, folder, lens)
                    values[value] = min(position, values.get(value, position))
            found.callers = found.callers | spot.callers if found.callers else spot.callers
        for key, spot in zip(self.keys, self.prepared.spots):
            if spot.is_blank:
                facts[key].fields.clear()
            for name in spot.crowded:
                facts[key].fields.pop(name, None)
        return facts


def _first_events(a: Mapping[str, int], b: Mapping[str, int]) -> dict[str, int]:
    return {result: min(events[result] for events in (a, b) if result in events) for result in {**a, **b}}


class _Forms:
    """Turns masked texts into keys, with the constants and name patterns of one set of runs."""

    def __init__(self, good: Sequence[Prepared], bad: Sequence[Prepared]):
        # One good run cannot say which literals vary, so the bad run has to help.
        self._constants = constants(run.literals for run in (good if len(good) > 1 else [*good, *bad]))
        if len(good) > 1:
            # Patterns of temporary names are learned more precisely than the fixed rule could mask them.
            self._constants |= {name for run in (*good, *bad) for name in run.temporary}
        self.patterns = NamePatterns([{render(spot.path, self._constants) for spot in run.spots} for run in good])
        self._known: dict[Masked, str] = {}  # the runs have most of their paths and values in common

    def __call__(self, masked: Masked) -> str:
        known = self._known.get(masked)
        if known is None:
            known = self._known[masked] = self.patterns(render(masked, self._constants))
        return known


class Lens:
    """Constants, name patterns and process roles for one set of good and bad runs."""

    def __init__(self, good: Sequence[Prepared], bad: Sequence[Prepared]):
        self.general_form = _Forms(good, bad)
        self.patterns = self.general_form.patterns
        self.table = RoleTable(self.general_form)  # not of the lens itself: such a circle keeps its memory for long
        self.good = [View(run, self) for run in good]
        self.bad = [View(run, self) for run in bad]
        views = (*self.good, *self.bad)
        # One good run cannot say which work moves either.
        if pools := Pools(self.roles, [view.work(self) for view in (self.good if len(good) > 1 else views)]):
            for view in views:
                view.share_work(pools, self)
        self.unseen = set().union(*(self._unseen_in(view, pools) for view in views))
        self.invented: dict[str, str] = {}  # new name that belongs to a pattern without fitting it -> as recorded
        self.aliases: list[Alias] = []  # as recorded
        self._join_invented_names()
        self._apply_aliases()
        if self.aliases:
            self._join_invented_names()  # in the folders that have been paired just now
        self._bookkeeping = {key for view in views for key, facts in view.facts.items() if facts.is_bookkeeping}
        self.seen = Counter(key for view in self.good for key in view.facts)
        self.reference = max(self.good, key=self._typicality)

    @property
    def roles(self) -> list[Role]:
        return self.table.roles

    def title(self, role: int) -> str:
        """Name of a process in the report. The first of several twins needs its number there, also above a child."""
        names = {other.name for other in self.roles}
        title = self.roles[role].name
        above: Role | None = self.roles[role]
        while above:
            name = self.roles[above.number].name  # a redacted one
            if f"{name} #2" in names and title.startswith(name):
                title = f"{name} #1{title[len(name) :]}"
            above = above.parent
        return title

    def _unseen_in(self, view: View, pools: Pools) -> set[int]:
        """Processes that this run had, or could have had, without any trace of what they did."""
        unseen = {view.cast[index] for index in view.run.unseen if index in view.cast}
        unseen |= {pools.of(role) for role in unseen}
        busy = {key.role for key in view.facts} if unseen else set()
        for role in self.roles if unseen else ():  # a parent comes before its children
            if role.parent and role.parent.number in unseen:
                unseen.add(role.number)
            if role.number in busy:
                unseen.discard(role.number)
        return unseen

    def is_compared(self, key: Key) -> bool:
        if key.role in self.unseen:
            return False
        return is_compared(key.operation, key.path, of_target=self.roles[key.role].kind == "target")

    def is_bookkeeping(self, key: Key) -> bool:
        return key in self._bookkeeping

    def is_ranked(self, key: Key) -> bool:
        """Compared, and not one of the things that Windows does for itself."""
        return self.is_compared(key) and key not in self._bookkeeping

    def _typicality(self, view: View) -> float:
        return sum(self.seen[key] for key in view.facts) / max(1, len(view.facts))

    def _join_invented_names(self) -> None:
        """Level by level, because in a folder with an invented name there can be files with such names, too."""
        views = (*self.good, *self.bad)
        for _ in range(_LEVELS):
            known = InventedNames([view.facts for view in self.good])
            found = [known.find(view.facts) for view in views]
            if not any(found):
                break
            for view, names in zip(views, found):
                self.invented |= view.recorded_paths({name for name in names if not known.seen[name]})
                view.rename(names, self)

    def _apply_aliases(self) -> None:
        always = set.intersection(*(view.names for view in self.good))
        ever = set.union(*(view.names for view in self.good))
        for view in self.bad:
            aliases = find_aliases(always, ever, view.names)
            if aliases:
                good = self.good[0].recorded_paths({alias.good for alias in aliases})
                bad = view.recorded_paths({alias.bad for alias in aliases})
                view.rename({alias.bad: alias.good for alias in aliases}, self)
                for alias in aliases:
                    recorded = replace(alias, good=good[alias.good], bad=bad[alias.bad])
                    self.aliases += [] if recorded in self.aliases else [recorded]
