"""Choose which processes of a log take part in the comparison."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .model import Process


@dataclass(frozen=True, slots=True)
class Selection:
    """What the user asked for: --process and --include-process patterns."""

    targets: tuple[str, ...]
    includes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Scope:
    targets: list[int]
    members: frozenset[int]
    included: frozenset[int]


def matches(process: Process, patterns: Iterable[str]) -> bool:
    """A pattern may name the image (".exe" is optional), its full path or the whole command line. * and ? work."""
    texts = (process.name, process.name.rpartition(".")[0], process.image_path, process.command_line)
    for pattern in patterns:
        parts = (re.escape(p) if p not in "*?" else {"*": ".*", "?": "."}[p] for p in re.split(r"([*?])", pattern) if p)
        expression = re.compile("".join(parts), re.IGNORECASE | re.DOTALL)
        if any(expression.fullmatch(text) for text in texts if text):
            return True
    return False


def select(processes: Sequence[Process], selection: Selection) -> Scope:
    """Take the named processes with all their descendants, then the extra ones."""
    named = {i for i, p in enumerate(processes) if matches(p, selection.targets)}
    members = set(named)
    children: dict[int, list[int]] = {}
    for i, process in enumerate(processes):
        if process.parent is not None:
            children.setdefault(process.parent, []).append(i)
    todo = list(named)
    while todo:
        for child in children.get(todo.pop(), ()):
            if child not in members:
                members.add(child)
                todo.append(child)
    # A named process started by another named process is a child, not a second start of the program.
    roots = [i for i in named if not _has_ancestor(processes, i, named)]
    roots.sort(key=lambda i: (processes[i].start_time, i))
    included = {i for i, p in enumerate(processes) if i not in members and matches(p, selection.includes)}
    return Scope(roots, frozenset(members | included), frozenset(included))


def _has_ancestor(processes: Sequence[Process], index: int, wanted: set[int]) -> bool:
    seen = {index}
    parent = processes[index].parent
    while parent is not None and parent not in seen:
        if parent in wanted:
            return True
        seen.add(parent)
        parent = processes[parent].parent
    return False
