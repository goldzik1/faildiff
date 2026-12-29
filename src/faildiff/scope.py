"""Choose which processes of a log take part in the comparison."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from fnmatch import translate

from .model import Process

# `faildiff record` leaves its request to PowerShell in this variable, so the command line there has the name in it.
RECORDER = "FAILDIFF_RECORD"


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


def wildcards(pattern: str) -> re.Pattern[str]:
    """* and ? work, / fits \\ as well, letter case does not matter, and [ is part of a name."""
    return re.compile(translate(pattern.replace("[", "[[]")).replace("/", r"[/\\]"), re.IGNORECASE)


def matches(process: Process, patterns: Iterable[str]) -> bool:
    """A pattern may name the image (".exe" is optional), its full path or the whole command line. * and ? work."""
    texts = (process.name, process.name.rpartition(".")[0], process.image_path, process.command_line)
    for pattern in patterns:
        expression = wildcards(pattern)
        if any(expression.match(text) for text in texts if text):
            return True
    return False


def _named(processes: Sequence[Process], patterns: Iterable[str]) -> list[int]:
    """What the patterns name. `faildiff record` runs in Python and was typed in a console, and all of that is in the
    log, too. It counts only when nothing else has the name, as for a program that has started the console."""
    found = [i for i, process in enumerate(processes) if matches(process, patterns)]
    recorders: set[int] = set()
    for i, process in enumerate(processes):
        above = i if RECORDER in process.command_line else None
        while above is not None and above not in recorders:
            recorders.add(above)
            above = processes[above].parent
    return [i for i in found if i not in recorders] or found


def select(processes: Sequence[Process], selection: Selection) -> Scope:
    """Take the named processes with all their descendants, then the extra ones.

    Parents can form a circle: a parent ended before the log began, and a descendant has its PID now.
    """
    children: dict[int, list[int]] = {}
    for i, process in enumerate(processes):
        if process.parent is not None:
            children.setdefault(process.parent, []).append(i)
    members: set[int] = set()
    roots: set[int] = set()
    for named in _named(processes, selection.targets):
        if named in members:
            continue
        roots.add(named)
        todo = [named]
        while todo:
            index = todo.pop()
            if index not in members:
                members.add(index)
                todo += children.get(index, ())
            elif index != named:  # started by another named process: a child, not a second start of the program
                roots.discard(index)
    included = {i for i in _named(processes, selection.includes) if i not in members}
    targets = sorted(roots, key=lambda i: (processes[i].start_time, i))
    return Scope(targets, frozenset(members | included), frozenset(included))
