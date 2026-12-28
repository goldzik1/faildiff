"""Recognise the same process in different runs without looking at its PID.

A role is the image, the arguments, the role of the parent and the order of start.
Each of these can change for harmless reasons: a random pipe name in the arguments, a
helper that did not start and moves all later ordinals. So roles are matched from the
strictest rule to the loosest, and among twins what a process did counts before the order.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from .normalize import Masked
from .prepare import Prepared

_SIMILAR = 0.5
_MAX_CELLS = 10_000

Content = frozenset[tuple[str, str]]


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
        self._general_form = general_form

    def cast(self, prepared: Prepared) -> dict[int, int]:
        """Give each process of a run the number of its role."""
        processes = prepared.run.processes
        children: dict[int, list[int]] = {}
        for index, process in enumerate(processes):
            if process.parent is not None:
                children.setdefault(process.parent, []).append(index)
        cast: dict[int, int] = {}
        todo: list[tuple[list[int], Role | None, str]] = [
            (list(prepared.run.targets), None, "target"),
            (sorted(prepared.run.included), None, "service"),
        ]
        while todo:
            group, parent, kind = todo.pop()
            group = sorted((i for i in group if i not in cast), key=lambda i: (processes[i].start_time, i))
            for index, role in self._pair(prepared, group, parent, kind).items():
                cast[index] = role.number
                if kind != "service" and index in children:
                    todo.append((children[index], role, "child"))
        return cast

    def _pair(self, run: Prepared, group: list[int], parent: Role | None, kind: str) -> dict[int, Role]:
        free = [role for role in self.roles if role.parent is parent and role.kind == kind]
        left = [self._candidate(run, index) for index in group]
        found: dict[int, Role] = {}

        def settle(pairs: list[tuple[_Candidate, Role]]) -> None:
            for candidate, role in pairs:
                found[candidate.index] = role
                left.remove(candidate)
                free.remove(role)

        for signature in dict.fromkeys((c.image, c.arguments) for c in left):
            settle(
                _by_content(
                    [c for c in left if (c.image, c.arguments) == signature],
                    [r for r in free if (r.image, r.arguments) == signature],
                )
            )
        for image in dict.fromkeys(c.image for c in left):
            settle(_by_arguments([c for c in left if c.image == image], [r for r in free if r.image == image]))
            settle(_by_content([c for c in left if c.image == image], [r for r in free if r.image == image]))
        if kind == "target":  # the program itself may be renamed: app_v1.exe and app_v2.exe
            settle(list(zip(left, free)))
        else:  # a child with a random name
            settle(_by_content(left, free, at_least=_SIMILAR))
        for candidate in list(left):
            role = Role(
                number=len(self.roles),
                kind=kind,
                image=candidate.image,
                arguments=candidate.arguments,
                parent=parent,
                name=self._name(candidate, parent, kind),
                content=candidate.content,
            )
            self.roles.append(role)
            found[candidate.index] = role
        return found

    def _candidate(self, run: Prepared, index: int) -> _Candidate:
        return _Candidate(
            index=index,
            name=run.run.processes[index].name,
            image=self._general_form(run.images.get(index, ())).rpartition("\\")[2],
            arguments=self._general_form(run.arguments.get(index, ())),
            content=run.content(index),
        )

    def _name(self, candidate: _Candidate, parent: Role | None, kind: str) -> str:
        siblings = (role for role in self.roles if role.parent is parent and role.kind == kind)
        twins = sum(role.image == candidate.image for role in siblings)
        name = f"{candidate.name} #{twins + 1}" if twins else candidate.name
        return f"{parent.name} > {name}" if parent else name


@dataclass(frozen=True, slots=True)
class _Candidate:
    index: int
    name: str
    image: str
    arguments: str
    content: Content = field(repr=False)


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
