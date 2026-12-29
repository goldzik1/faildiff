"""Learn which names a program invents anew in every run.

Comparing good runs shows that `is-K3F9A.tmp` differs each time, but says nothing about
the name the bad run will invent. So the good runs are merged into one tree of path
components. Where they have names that no other run has, and these names share a form, the
form becomes a pattern (`is-*.tmp`) and the subtrees below it are merged.

Generalising hides differences, so nothing is generalised because it looks random. A part
of a name becomes variable only where the good runs disagree about it, and the pattern stays
as narrow as the examples allow: digits, hex digits, letters or both, within the length seen.
Names made of letters only could be ordinary words. They need three good runs.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field

from .normalize import NumberedForms, with_examples

_SEPARATORS = re.compile(r"([^0-9a-z<>]+)")
# Path.GetRandomFileName of .NET. The extension is random too, so one that means something is no example.
_RANDOM_8_3 = re.compile(
    r"[a-z0-5]{8}\.(?!(?:exe|dll|sys|ocx|cpl|drv|com|scr|msi|cab|zip|jar|bat|cmd|ps1|vbs|hta|lnk|url|dat|bin|tmp|log|txt"
    r"|ini|cfg|xml|htm|css|csv|sql|pdf|doc|xls|ppt|rtf|png|ico|bmp|jpg|gif|ttf|wav|bak|old|pdb|lib|tlb|mui|nls)$)"
    r"[a-z0-5]{3}"
)
_PYTHON = re.compile(r"tmp[a-z0-9_]{8}(?P<suffix>(?:[^a-z0-9_].*)?)")  # tempfile, "_" is not a separator here
_NUMBER = "<n>"  # normalize.py writes this for four or more digits that stand alone
_OPEN = (None, _NUMBER, "<id>")  # pieces of a pattern that are not the same in all its names
_PYTHON_LENGTH = 11  # of such a name without its suffix
_MAX_DEPTH = 48
_CERTAIN = 12  # with fewer sample characters, hex digits can look like a decimal number by accident

_NOTHING = NumberedForms(())

Tree = dict[str, "Tree"]
Pieces = tuple[str | None, ...]


@dataclass(slots=True)
class NamePattern:
    text: str
    expression: re.Pattern[str]
    fixed: int  # number of constant characters, a measure of how specific the pattern is
    pieces: Pieces = ()  # the ones that all its names have, None for the others

    def accepts(self, name: str) -> bool:
        return self.expression.fullmatch(name) is not None


@dataclass(slots=True)
class _Node:
    """What is known about one directory."""

    names: dict[str, _Node] = field(default_factory=dict)
    numbered: NumberedForms = field(default_factory=lambda: _NOTHING)  # those of the names that contain a number
    patterns: list[tuple[NamePattern, _Node]] = field(default_factory=list)  # most specific first
    by_pieces: dict[Pieces, list[int]] = field(default_factory=dict)  # pieces of a pattern -> its positions
    forms: set[tuple[bool, ...]] = field(default_factory=set)  # which of these pieces are the same in all names

    def add(self, pattern: NamePattern, below: _Node) -> None:
        self.names.setdefault(pattern.text, below)  # for a path that has its general form up to here
        self.by_pieces.setdefault(pattern.pieces, []).append(len(self.patterns))
        self.forms.add(tuple(piece is not None for piece in pattern.pieces))
        self.patterns.append((pattern, below))

    def find(self, name: str) -> tuple[str, _Node | None]:
        """General form of a name and what is below it."""
        if name in self.names:
            return name, self.names[name]
        if self.numbered and (form := self.numbered.find(name)):
            return form, self.names[form]
        for position in self._candidates(name) if self.patterns else ():
            pattern, below = self.patterns[position]
            if pattern.accepts(name):
                return pattern.text, below
        return name, None

    def _candidates(self, name: str) -> list[int]:
        """Patterns that have what is constant in them in common with the name. There can be thousands of others."""
        pieces = _SEPARATORS.split(name)
        known: list[Pieces] = [
            tuple(piece if is_fixed else None for piece, is_fixed in zip(pieces, form))
            for form in self.forms
            if len(form) == len(pieces)
        ]
        return sorted(i for key in ((), _python_pieces(name), *known) for i in self.by_pieces.get(key, ()))


class NamePatterns:
    """Maps a path to its general form. Paths without invented names map to themselves."""

    def __init__(self, runs: Sequence[Iterable[str]]):
        self._root = _Node()
        self.learned: list[str] = []
        if len(runs) > 1:
            self._root = self._merge([[tree_of(paths)] for paths in runs], "")

    def __call__(self, path: str) -> str:
        node: _Node | None = self._root
        out = []
        for name in path.split("\\", _MAX_DEPTH):
            text, node = node.find(name) if node else (name, None)
            out.append(text)
        return "\\".join(out)

    def _merge(self, runs: list[list[Tree]], where: str) -> _Node:
        """`runs` holds, for each good run that has this directory, all its subtrees of it."""
        node = _Node()
        entries = [_by_name(trees) for trees in runs]
        names = [sorted(group) for group in entries]
        seen = Counter(name for group in names for name in group)
        for name in sorted(seen):
            if seen[name] > 1:
                node.names[name] = self._merge(_below(entries, [{name}] * len(runs)), f"{where}{name}\\")
        if numbered := NumberedForms(node.names):
            node.numbered = numbered
        found = _patterns([[name for name in group if seen[name] == 1] for group in names])
        for pattern, members in sorted(found, key=lambda pair: (-pair[0].fixed, pair[0].text)):
            self.learned.append(where + pattern.text)
            node.add(pattern, self._merge(_below(entries, members), f"{where}{pattern.text}\\"))
        return node


def _by_name(trees: list[Tree]) -> dict[str, list[Tree]]:
    """All subtrees of each name. Looking through every tree for every name would take far too long."""
    found: dict[str, list[Tree]] = {}
    for tree in trees:
        for name, subtree in tree.items():
            found.setdefault(name, []).append(subtree)
    return found


def _below(runs: list[dict[str, list[Tree]]], members: Sequence[set[str]]) -> list[list[Tree]]:
    found = [[tree for name in sorted(chosen) for tree in run.get(name, ())] for run, chosen in zip(runs, members)]
    return [trees for trees in found if trees]


def tree_of(paths: Iterable[str]) -> Tree:
    root: Tree = {}
    for path in paths:
        node = root
        for name in path.split("\\", _MAX_DEPTH):
            node = node.setdefault(name, {})
    return root


def places_in_tree(path: str) -> Iterator[str]:
    """The path itself and then the folders above it, as far as tree_of() tells them apart.

    A crafted path can have a million backslashes. Cutting off one name at a time would copy the rest each time.
    """
    yield path
    names = path.split("\\", _MAX_DEPTH)
    while len(names) > 1:
        names.pop()
        yield "\\".join(names)


def _patterns(runs: list[list[str]]) -> list[tuple[NamePattern, list[set[str]]]]:
    """Group names by form and keep the forms that at least two runs support."""
    found = _python_patterns(runs)
    taken = {name for _, members in found for names in members for name in names}
    forms: dict[tuple[str, ...], list[dict[str, list[str]]]] = {}
    for run, names in enumerate(runs):
        for name in (name for name in names if name not in taken):
            pieces = _SEPARATORS.split(name)
            has_extension = any(pieces[:-2]) and pieces[-2].endswith(".") and not pieces[-1].isdigit()
            extension = pieces[-1] if has_extension else ""
            forms.setdefault((*pieces[1::2], extension), [{} for _ in runs])[run][name] = pieces
    for form, groups in forms.items():
        live = [group for group in groups if group]
        if len(live) < 2:
            continue
        width = len(next(iter(live[0].values())))
        fixed = [set.intersection(*({pieces[i] for pieces in group.values()} for group in live)) for i in range(width)]
        families: dict[tuple[str | None, ...], list[dict[str, list[str]]]] = {}
        for run, group in enumerate(groups):
            for name, pieces in group.items():
                key = tuple(piece if piece in fixed[i] else None for i, piece in enumerate(pieces))
                families.setdefault(key, [{} for _ in runs])[run][name] = pieces
        for key, members in families.items():
            if pattern := _pattern(key, [group for group in members if group], is_temporary=form[-1] == "tmp"):
                found.append((pattern, [set(group) for group in members]))
                taken.update(name for group in members for name in group)
    random_names = [{name for name in names if name not in taken and _RANDOM_8_3.fullmatch(name)} for names in runs]
    if sum(map(bool, random_names)) > 1:
        found.append((NamePattern("????????.???", _RANDOM_8_3, 1), random_names))
    return found


def _python_patterns(runs: list[list[str]]) -> list[tuple[NamePattern, list[set[str]]]]:
    by_suffix: dict[str, list[set[str]]] = {}
    for run, names in enumerate(runs):
        for name in names:
            if match := _PYTHON.fullmatch(name):
                by_suffix.setdefault(match["suffix"], [set() for _ in runs])[run].add(name)
    found = []
    for suffix, members in by_suffix.items():
        if sum(map(bool, members)) > 1:
            expression = re.compile(rf"tmp[a-z0-9_]{{8}}{re.escape(suffix)}")
            pieces = _python_pieces(next(name for names in members for name in names))
            found.append((NamePattern(f"tmp*{suffix}", expression, 3 + len(suffix), pieces), members))
    return found


def _python_pieces(name: str) -> Pieces:
    """An even number of pieces, so that they are never taken for those of another pattern."""
    return None, name[_PYTHON_LENGTH:]


def _pattern(key: Sequence[str | None], runs: list[dict[str, list[str]]], *, is_temporary: bool) -> NamePattern | None:
    if len(runs) < 2 or None not in key:
        return None
    text, expression, fixed = "", "", 0
    for i, piece in enumerate(key):
        if piece is not None:
            text += piece
            expression += re.escape(piece)
            fixed += len(piece)
            continue
        prefix, rest = _split_prefix(
            [pieces[i].replace(_NUMBER, "0000") for group in runs for pieces in group.values()]
        )
        wild = _wild(rest, len(runs), is_temporary)
        if not wild:
            return None
        text += f"{prefix}*"
        expression += re.escape(prefix) + wild
        fixed += len(prefix)
    pieces = tuple(None if piece in _OPEN else piece for piece in key)
    return NamePattern(text, re.compile(with_examples(expression)), fixed, pieces)


def _split_prefix(samples: list[str]) -> tuple[str, list[str]]:
    """Separate constant letters at the start: `nsea1b7` and `nsb2772` begin with "ns"."""
    first, last = min(samples), max(samples)  # what these two have in common, all have in common
    length = next((i for i, (a, b) in enumerate(zip(first, last)) if a != b), len(first))
    prefix = re.match(r"[a-z]*", first[:length]).group()  # type: ignore[union-attr]
    is_counter = all(sample[len(prefix) :].isdigit() for sample in samples)
    if len(samples) <= 3 and not is_counter and (len(prefix) > 3 or prefix[-1:] in tuple("abcdef")):
        prefix = prefix[:-1]  # two or three random names easily share one more letter
    if len(prefix) < 2:
        prefix = ""
    return prefix, [sample[len(prefix) :] for sample in samples]


def _wild(samples: list[str], runs: int, is_temporary: bool) -> str:
    """Expression for the varying part, or "" when the examples do not justify one."""
    shortest, longest = min(map(len, samples)), max(map(len, samples))
    text = "".join(samples)
    if text.isalpha():
        return f"[a-z]{{{shortest},{longest}}}" if runs > 2 and shortest > 4 else ""
    if text.isdigit():
        characters = "0-9" if len(text) >= _CERTAIN else "0-9a-f"
        shortest, longest = 1, longest + 3  # counters and PIDs gain digits
    elif longest < 4 and not is_temporary:
        return ""
    else:
        characters = "0-9a-f" if re.fullmatch(r"[0-9a-f]+", text) and len(text) >= _CERTAIN else "0-9a-z"
        # GetTempFileName writes one to four hex digits.
        shortest, longest = 1 if is_temporary and longest < 6 else max(1, shortest - 1), longest + 1
    number = f"|{_NUMBER}" if longest >= 4 else ""
    # Atomic, because a number fits both ways. Trying both for each of 40 numbers in one name would never end.
    return f"(?>(?:[{characters}]{{{shortest},{longest}}}{number})(?![0-9a-z]))"
