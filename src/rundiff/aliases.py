"""Match names that are constant in all good runs but have another value in the bad one.

A version folder, a machine GUID, the date of the day: each is the same in every good run,
so noise learning calls it stable. In a run from another machine, version or day everything
below it would be missing and new at once.

The two directory trees are walked side by side. When a name exists only in the good runs
and exactly one name of the same form exists only in the bad run, both count as the same
place. The report lists every such pair, because the change itself can be the reason.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from .names import Tree, tree_of
from .normalize import VOLATILE

# Forms that identify an object, so one alone is enough to pair two names.
_STRONG = re.compile(
    VOLATILE + r"|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|(?:19|20)\d\d([-_.]?)[01]\d\1[0-3]\d(?!\d)"
    r"|(?<![0-9a-z])(?=[a-f]*\d)[0-9a-f]{8,}(?![0-9a-z])|(?<!\d)\d{4,}(?!\d)"
)
# Any number. Such names are paired only when the same things lie below them.
_WEAK = re.compile(rf"{_STRONG.pattern}|\d+")
_JOINED = re.compile(r"#(?:[-_. ]?#)+")

# A GUID here names a public class or interface. Another GUID is another object, not another machine.
_GLOBAL_IDS = re.compile(r"\\(?:clsid|interface|typelib|appid|component categories|activatableclasses)(?:\\|$)")

_SAME_CONTENT = 0.5


@dataclass(frozen=True, slots=True)
class Alias:
    good: str
    bad: str
    names: int  # paths of the bad run that this pair affects


def find_aliases(always: Iterable[str], ever: Iterable[str], bad: Iterable[str]) -> list[Alias]:
    """`always` are the paths of every good run, `ever` those of any good run."""
    found = []
    todo = [("", "", tree_of(always), tree_of(ever), tree_of(bad))]
    while todo:
        good_path, bad_path, stable, seen, new = todo.pop()
        lost = {name: below for name, below in stable.items() if name not in new}
        gained = {name: below for name, below in new.items() if name not in seen}
        pairs = [(name, name) for name in stable if name in new]
        if lost and gained and not _GLOBAL_IDS.search(good_path):
            matched = _pair(lost, gained)
            found += [Alias(good_path + a, bad_path + b, _size(gained[b])) for a, b in matched]
            pairs += matched
        todo += [(f"{good_path}{a}\\", f"{bad_path}{b}\\", stable[a], seen[a], new[b]) for a, b in pairs]
    return sorted(found, key=lambda alias: (alias.bad.count("\\"), alias.bad))


class Renamer:
    """Rewrites paths of the bad run with the names of the good runs."""

    def __init__(self, aliases: Iterable[Alias]):
        self._names = {alias.bad: alias.good for alias in aliases}

    def __call__(self, path: str) -> str:
        head = path
        while head:
            if (known := self._names.get(head)) is not None:
                return known + path[len(head) :]
            head = head.rpartition("\\")[0]
        return path


def _pair(lost: Tree, gained: Tree) -> list[tuple[str, str]]:
    pairs = []
    mine, theirs = dict(lost), dict(gained)
    by_form = _by_form(theirs, _STRONG)
    for form, names in _by_form(mine, _STRONG).items():
        partners = by_form.get(form, [])
        if len(names) == 1 and len(partners) == 1 and _compatible(mine[names[0]], theirs[partners[0]]):
            pairs.append((names[0], partners[0]))
    for a, b in pairs:
        del mine[a], theirs[b]
    by_form = _by_form(theirs, _WEAK)
    candidates = sorted(
        (-likeness, a, b)
        for form, names in _by_form(mine, _WEAK).items()
        for a in names
        if mine[a]  # nothing below it, so nothing to compare
        for b in by_form.get(form, ())
        if (likeness := _likeness(mine[a], theirs[b])) >= _SAME_CONTENT
    )
    for _, a, b in candidates:
        if a in mine and b in theirs:
            pairs.append((a, b))
            del mine[a], theirs[b]
    return pairs


def _by_form(names: Iterable[str], pattern: re.Pattern[str]) -> dict[str, list[str]]:
    forms: dict[str, list[str]] = {}
    for name in sorted(names):
        form = _JOINED.sub("#", pattern.sub("#", name))
        if "#" in form:
            forms.setdefault(form, []).append(name)
    return forms


def _compatible(a: Tree, b: Tree) -> bool:
    return not a or not b or _likeness(a, b) > 0


def _likeness(a: Tree, b: Tree) -> float:
    """Share of names directly below that both have."""
    mine, theirs = ({_WEAK.sub("#", name) for name in tree} for tree in (a, b))
    return len(mine & theirs) / min(len(mine), len(theirs)) if mine and theirs else 0.0


def _size(tree: Tree) -> int:
    total, todo = 0, [tree]
    while todo:
        below = todo.pop()
        total += not below
        todo += below.values()
    return total
