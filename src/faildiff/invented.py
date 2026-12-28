"""Recognise an invented name by the code that made it.

Three good runs do not show every form that a random name can take: the next one can be longer or have
a "-" in it. When the same place in the code makes the same request in the same folder, for a file of
the same kind, and has made up other names in every good run, then it did the same thing again. But it
can also write another file for once, so a name that looks like a word stays a name of its own.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .details import is_network
from .identity import Key

if TYPE_CHECKING:
    from .views import Facts

_VARIABLE = re.compile(r"[*?]+|<[a-z]+>")
_RANDOM = re.compile(r"[*?]|<(?:tmp|hex|id)>")  # the other ones, such as a GUID or a number, always look alike
_WORD = re.compile(r"[0-9a-z]+")
_DIGIT = re.compile(r"[0-9]")
_MAX_PATTERNS = 50  # for one place in the code. With more of them each one is about something else.

_Site = tuple[int, str, str, str, str]  # role, operation, place in the code, folder and extension
_Names = dict[str, set[str]]  # path -> the names behind it, as recorded in lower case


class _Pattern:
    """A form of invented names, such as job-*.tmp, and what the good runs put in place of the star."""

    def __init__(self, path: str, names: Iterable[str]):
        self.path = path
        self._start, *others = _VARIABLE.split(_stem(_name(path)))
        self._words = _WORD.findall(" ".join(others))
        self.has_words = bool(self._words) or _WORD.search(self._start) is not None
        self.fixed = len(self._start) + sum(map(len, self._words))
        rests = [rest for name in names if (rest := self._rest(name)) is not None]
        self._have_digits = all(map(_DIGIT.search, rests))
        self._shortest, self._longest = min(map(len, rests), default=0), max(map(len, rests), default=0)

    def fits(self, name: str) -> bool:
        """False for `job-crash.tmp` next to `job-k3f9a2.tmp`: a random name has digits or at least the usual length."""
        rest = self._rest(name)
        if rest is None or _DIGIT.search(rest):
            return rest is not None
        return len(rest) >= self._shortest and not (self._have_digits and len(rest) > self._longest)

    def _rest(self, name: str) -> str | None:
        """What is invented in a name. None if it does not begin like the pattern or lacks one of the other words."""
        rest = _stem(name)
        if not rest.startswith(self._start):
            return None
        rest = rest[len(self._start) :]
        invented = ""
        for word in self._words:
            before, found, rest = rest.partition(word)
            if not found:
                return None
            invented += before
        return invented + rest


@dataclass(slots=True)
class _Habit:
    """What the good runs do at one place in the code."""

    patterns: list[_Pattern]
    most: int  # names in one run


class InventedNames:
    def __init__(self, good: Sequence[Mapping[Key, Facts]]):
        self.seen = Counter(path for facts in good for path in {key.path for key in facts})
        self._habits: dict[_Site, _Habit] = {}
        self._same: dict[str, str] = {}  # pattern without a word in it -> a shorter one from the same site
        self._renamed: dict[str, str] = {}  # name that only one good run has -> the pattern it belongs to
        self._folders = {
            path.rpartition("\\")[0] for path, runs in self.seen.items() if runs > 1 and _RANDOM.search(_name(path))
        }
        runs = [self._by_site(facts) for facts in good]
        for site in [site for site in runs[0] if all(site in run for run in runs)]:
            self._learn(site, [run[site] for run in runs])
        for facts in good:  # what one good run calls so is the same thing in the other runs
            self._renamed |= {name: pattern for name, pattern in self.find(facts).items() if self.seen[name] == 1}

    def _learn(self, site: _Site, runs: Sequence[_Names]) -> None:
        counts = [sum(map(len, run.values())) for run in runs]
        recorded: _Names = {}
        for run in runs:
            for path, names in run.items():
                recorded.setdefault(path, set()).update(names)
        paths = [path for path in recorded if self.seen[path] > 1 and _RANDOM.search(_name(path))]
        uses_again = len(set().union(*recorded.values())) < sum(counts)
        if uses_again or not 0 < len(paths) <= _MAX_PATTERNS:
            return
        patterns = [_Pattern(path, recorded[path]) for path in sorted(paths, key=lambda path: (len(path), path))]
        self._habits[site] = _Habit(patterns, max(counts))
        bare = [pattern.path for pattern in patterns if not pattern.has_words]
        self._same.update((path, bare[0]) for path in bare[1:])

    def find(self, facts: Mapping[Key, Facts]) -> dict[str, str]:
        """Names of one run that fit no pattern, each with the pattern it belongs to."""
        found = {}
        for path in dict.fromkeys(key.path for key in facts):
            if path in self._same or path in self._renamed:
                found[path] = self._general(path)
        for site, names in self._by_site(facts).items():
            if (habit := self._habits.get(site)) is None:
                continue
            new = [path for path in names if self.seen[path] < 2 and path not in found]
            # More names than in any good run are not only another form.
            room = habit.most - sum(len(recorded) for path, recorded in names.items() if path not in new)
            for path in new:
                fitting = [pattern for pattern in habit.patterns if all(map(pattern.fits, names[path]))]
                if not fitting:
                    continue
                if len(names[path]) <= room:
                    found[path] = self._general(max(fitting, key=lambda pattern: pattern.fixed).path)
                room -= len(names[path])
        return found

    def _general(self, path: str) -> str:
        path = self._renamed.get(path, path)
        while path in self._same:
            path = self._same[path]
        return path

    def _by_site(self, facts: Mapping[Key, Facts]) -> dict[_Site, _Names]:
        """What a run did in folders where good runs invent names."""
        found: dict[_Site, _Names] = {}
        for key, each in facts.items():
            folder, _, name = key.path.rpartition("\\")
            if folder in self._folders and not is_network(key.operation):
                extension = name.rpartition(".")[2] if "." in name else ""
                names = {_name(path).lower() for path in each.names}
                for caller in sorted(each.callers):
                    site = (key.role, key.operation, caller, folder, extension)
                    found.setdefault(site, {}).setdefault(key.path, set()).update(names)
        return found


def _name(path: str) -> str:
    return path.rpartition("\\")[2]


def _stem(name: str) -> str:
    return name.rpartition(".")[0] or name
