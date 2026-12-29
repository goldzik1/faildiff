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
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from itertools import islice

from .names import Tree, places_in_tree, tree_of
from .normalize import VOLATILE

# Forms that identify an object, so one alone is enough to pair two names.
_STRONG = re.compile(
    VOLATILE + r"|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|(?:19|20)\d\d([-_.]?)[01]\d\1[0-3]\d(?!\d)"
    r"|(?<!\d)[0-3]\d([-_.])[0-3]\d\2(?:19|20)\d\d(?!\d)"
    r"|(?<![0-9a-z])(?=[a-f]*\d)[0-9a-f]{8,}(?![0-9a-z])|(?<!\d)\d{4,}(?!\d)"
)
# Any number. Such names are paired only when the same things lie below them.
_WEAK = re.compile(rf"{_STRONG.pattern}|\d+")
_JOINED = re.compile(r"#(?:[-_. ]?#)+")
_ROOT = re.compile(r"(?<![0-9a-z<])(?:[a-z]:|<[a-z]+>|\\|hk[a-z]+)\\")  # begins a path in a longer text
_NAME_END = re.compile(r'[\\\s",;]|$')

# A GUID here names a public class or interface. Another GUID is another object, not another machine.
_GLOBAL_IDS = re.compile(r"\\(?:clsid|interface|typelib|appid|component categories|activatableclasses)(?:\\|$)")

_SAME_CONTENT = 0.5
_MAX_PAIRS = 250_000  # to compare one by one
_MAX_ENDS = 64  # of names behind one place in a text. A crafted command line can have thousands of them.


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
    """Rewrites paths of one run, and all paths below them, with the names of the other runs."""

    def __init__(self, names: Mapping[str, str], patterns: Callable[[str], str]):
        """`patterns` find the general form of what lies below. Under its own name the folder was unknown to them."""
        self._names = names
        self._patterns = patterns
        self._longest = max(map(len, names), default=0)

    def __call__(self, path: str) -> str:
        for place in places_in_tree(path):
            if (known := self._names.get(place)) is not None:
                return self._patterns(known + path[len(place) :])
        return path

    def in_text(self, text: str) -> str:
        """For a value with paths in it, such as a command line."""
        parts, done = [], 0
        for root in _ROOT.finditer(text):
            if (start := root.start()) < done:
                continue
            found = islice(_NAME_END.finditer(text, root.end(), start + self._longest + 1), _MAX_ENDS)
            for end in reversed([end.start() for end in found]):
                if (known := self._names.get(text[start:end])) is not None:
                    parts += [text[done:start], known]
                    done = end
                    break
        return self._patterns("".join((*parts, text[done:]))) if parts else text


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
    for form, names in _by_form(mine, _WEAK).items():
        partners = by_form.get(form, [])
        pairs += _pair_by_content(_contents(mine, names), _contents(theirs, partners))
    return pairs


def _pair_by_content(mine: dict[str, frozenset[str]], theirs: dict[str, frozenset[str]]) -> list[tuple[str, str]]:
    """Names with the same content first, then the most similar ones. There can be thousands on both sides."""
    pairs = []
    by_content: dict[frozenset[str], list[str]] = {}
    for b in reversed(theirs):
        by_content.setdefault(theirs[b], []).append(b)
    for a, content in list(mine.items()):
        if same := by_content.get(content):
            pairs.append((a, same.pop()))
    for a, b in pairs:
        del mine[a], theirs[b]
    if len(mine) * len(theirs) > _MAX_PAIRS:
        return pairs
    candidates = sorted(
        (-likeness, a, b)
        for a, content in mine.items()
        for b, other in theirs.items()
        if (likeness := _likeness(content, other)) >= _SAME_CONTENT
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


def _contents(tree: Tree, names: Iterable[str]) -> dict[str, frozenset[str]]:
    """What lies directly below each name. The ones with nothing below them are left out: nothing can be compared."""
    return {name: _content(tree[name]) for name in names if tree[name]}


def _content(tree: Tree) -> frozenset[str]:
    return frozenset(_WEAK.sub("#", name) for name in tree)


def _compatible(a: Tree, b: Tree) -> bool:
    return not a or not b or _likeness(_content(a), _content(b)) > 0


def _likeness(mine: frozenset[str], theirs: frozenset[str]) -> float:
    """Share of the names that both have. Neither side is empty."""
    return len(mine & theirs) / min(len(mine), len(theirs))


def _size(tree: Tree) -> int:
    total, todo = 0, [tree]
    while todo:
        below = todo.pop()
        total += not below
        todo += below.values()
    return total
