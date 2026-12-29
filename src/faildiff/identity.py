"""Recognise the same process in different runs without looking at its PID.

A role is the image, the arguments, the role of the parent and the order of start.
Each of these can change for harmless reasons: a random pipe name in the arguments, a
helper that did not start and moves all later ordinals. So roles are matched from the
strictest rule to the loosest, and among twins what a process did counts before the order.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Hashable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import NamedTuple

from .normalize import Masked
from .prepare import Prepared

_SIMILAR = 0.5
_MAX_CELLS = 10_000
_LONGEST_NAME = 1000

Content = frozenset[tuple[str, str]]


class Key(NamedTuple):
    """Identity of an operation across runs."""

    role: int
    operation: str
    path: str


@dataclass(eq=False, slots=True)
class Role:
    number: int
    kind: str  # "target", "child" or "service"
    image: str
    arguments: str
    parent: Role | None = None
    name: str = ""
    content: Content = field(default_factory=frozenset, repr=False)


class RoleTable:
    """Roles found so far. The first run defines them, later runs reuse them or add new ones."""

    def __init__(self, general_form: Callable[[Masked], str]):
        """`general_form` turns a masked text into its key, with invented names replaced by patterns."""
        self.roles: list[Role] = []
        self._siblings: dict[tuple[int | None, str], list[Role]] = {}  # number of the parent and kind -> roles
        self._general_form = general_form

    def cast(self, prepared: Prepared) -> dict[int, int]:
        """Give each process of a run the number of its role."""
        processes = prepared.run.processes
        cast: dict[int, int] = {}
        todo: list[tuple[list[int], Role | None, str]] = [
            (list(prepared.run.targets), None, "target"),
            (sorted(prepared.run.included), None, "service"),
        ]
        while todo:
            group, parent, kind = todo.pop()
            group = [index for index in group if index not in cast]
            if kind != "target":  # they have an order of their own
                group.sort(key=lambda index: (processes[index].start_time, index))
            for index, role in self._pair(prepared, group, parent, kind).items():
                cast[index] = role.number
                if kind != "service" and index in prepared.children:
                    todo.append((prepared.children[index], role, "child"))
        return cast

    def _pair(self, run: Prepared, group: list[int], parent: Role | None, kind: str) -> dict[int, Role]:
        siblings = self._siblings.setdefault((parent.number if parent else None, kind), [])
        twins = Counter(role.image for role in siblings)
        free = {role.number: role for role in siblings}
        left = {index: self._candidate(run, index) for index in group}
        known, here = {role.image for role in siblings}, {candidate.image for candidate in left.values()}
        found: dict[int, Role] = {}

        def settle(pairs: list[tuple[_Candidate, Role]]) -> None:
            for candidate, role in pairs:
                found[candidate.index] = role
                del left[candidate.index], free[role.number]

        for mine, theirs in _grouped(left.values(), free.values(), lambda each: (each.image, each.arguments)):
            settle(_by_content(mine, theirs))
        for mine, theirs in _grouped(left.values(), free.values(), lambda each: each.image):
            settle(_by_arguments(mine, theirs))
        for mine, theirs in _grouped(left.values(), free.values(), lambda each: each.image):
            settle(_by_content(mine, theirs))
        if kind == "target":  # one of several programs may be renamed: app_v1.exe and app_v2.exe
            new = [candidate for candidate in left.values() if candidate.image not in known]
            settle(list(zip(new, [role for role in free.values() if role.image not in here])))
        else:  # a child with a random name
            settle(_by_content(list(left.values()), list(free.values()), at_least=_SIMILAR))
        for candidate in left.values():
            role = Role(
                number=len(self.roles),
                kind=kind,
                image=candidate.image,
                arguments=candidate.arguments,
                parent=parent,
                name=title_of(candidate.name, parent, twins[candidate.image]),
                content=candidate.content,
            )
            self.roles.append(role)
            siblings.append(role)
            twins[role.image] += 1
            found[candidate.index] = role
        return found

    def _candidate(self, run: Prepared, index: int) -> _Candidate:
        return _Candidate(index, run.run.processes[index].name, *self.look(run, index), run.content(index))

    def look(self, run: Prepared, index: int) -> tuple[str, str]:
        """Image and arguments of a process, in a form that can be compared between runs."""
        image = self._general_form(run.images[index]).rpartition("\\")[2]
        return image, self._general_form(run.arguments[index])


@dataclass(frozen=True, slots=True)
class _Candidate:
    index: int
    name: str
    image: str
    arguments: str
    content: Content = field(repr=False)


def title_of(name: str, parent: Role | None, twins: int) -> str:
    """Name of a process behind those of its ancestors. `twins` are the ones with the same name before it."""
    # A log can hold thousands of processes with very long names, or a chain of them. All that in each title would
    # fill the memory.
    name = name if len(name) <= _LONGEST_NAME else f"{name[:_LONGEST_NAME]}..."
    own = f"{name} #{twins + 1}" if twins else name
    if not parent:
        return own
    above = parent.name if len(parent.name) <= _LONGEST_NAME else f"{parent.name.partition(' > ')[0]} > ..."
    return f"{above} > {own}"


def _grouped(
    mine: Iterable[_Candidate], theirs: Iterable[Role], key: Callable[[_Candidate | Role], Hashable]
) -> list[tuple[list[_Candidate], list[Role]]]:
    """The members of both sides that are equal in one respect."""
    groups: dict[Hashable, tuple[list[_Candidate], list[Role]]] = {}
    for candidate in mine:
        groups.setdefault(key(candidate), ([], []))[0].append(candidate)
    for role in theirs:
        if group := groups.get(key(role)):
            group[1].append(role)
    return list(groups.values())


def _by_content(
    mine: Sequence[_Candidate], theirs: Sequence[Role], at_least: float = 0.0
) -> list[tuple[_Candidate, Role]]:
    """Pair processes that did the same work, best match first. Start order decides between equals."""
    if len(mine) * len(theirs) > _MAX_CELLS:
        return list(zip(mine, theirs))
    scores = [
        (_likeness(c.content, r.content), -abs(i - j), -i, -j) for i, c in enumerate(mine) for j, r in enumerate(theirs)
    ]
    return [(mine[i], theirs[j]) for i, j in _best_first(scores, at_least)]


def _by_arguments(mine: Sequence[_Candidate], theirs: Sequence[Role]) -> list[tuple[_Candidate, Role]]:
    if len(mine) * len(theirs) > _MAX_CELLS:
        return []
    scores = [
        (_likeness(frozenset(c.arguments.split()), frozenset(r.arguments.split())), -abs(i - j), -i, -j)
        for i, c in enumerate(mine)
        for j, r in enumerate(theirs)
    ]
    return [(mine[i], theirs[j]) for i, j in _best_first(scores, _SIMILAR)]


def _best_first(scores: list[tuple[float, int, int, int]], at_least: float) -> list[tuple[int, int]]:
    pairs = []
    used_rows: set[int] = set()
    used_columns: set[int] = set()
    for likeness, _, i, j in sorted(scores, reverse=True):
        if likeness < at_least:
            break
        if i not in used_rows and j not in used_columns:
            used_rows.add(i)
            used_columns.add(j)
            pairs.append((-i, -j))
    return pairs


def _likeness(a: frozenset[str] | Content, b: frozenset[str] | Content) -> float:
    union = len(a | b)
    return len(a & b) / union if union else 1.0
