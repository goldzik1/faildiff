"""Recognise an invented name by the code that made it.

Three good runs do not show every form that a random name can take: the next one can be longer or have
a "-" in it. When the same place in the code makes the same request in the same folder, for a file of
the same kind, and has made up other names in every good run, then it did the same thing again.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from .details import is_network
from .identity import Key

if TYPE_CHECKING:
    from .views import Facts

_VARIABLE = re.compile(r"[*?]+|<[a-z]+>")
_WORD = re.compile(r"[0-9a-z]+")
_MAX_PATTERNS = 50  # for one place in the code. With more of them each one is about something else.

_Site = tuple[int, str, str, str, str]  # role, operation, place in the code, folder and extension
_Names = dict[str, set[str]]  # path -> the names behind it, as recorded


class InventedNames:
    def __init__(self, good: Sequence[Mapping[Key, Facts]]):
        self.seen = Counter(path for facts in good for path in {key.path for key in facts})
        self._usual: dict[_Site, int] = {}  # most names in one good run
        self._patterns: dict[_Site, list[str]] = {}
        self._same: dict[str, str] = {}  # pattern without a word in it -> a shorter one from the same site
        self._folders = {
            path.rpartition("\\")[0] for path, runs in self.seen.items() if runs > 1 and _VARIABLE.search(_name(path))
        }
        runs = [self._by_site(facts) for facts in good]
        for site in dict.fromkeys(site for run in runs for site in run):
            names = [set().union(*run[site].values()) for run in runs if site in run]
            if len(set().union(*names)) < sum(map(len, names)):
                continue  # it uses a name again
            patterns = {path for run in runs for path in run.get(site, ()) if self.seen[path] > 1}
            if 0 < len(patterns) <= _MAX_PATTERNS:
                self._usual[site] = max(map(len, names))
                self._patterns[site] = ordered = sorted(patterns, key=lambda path: (len(path), path))
                bare = [path for path in ordered if not _words(path)]
                self._same.update((path, bare[0]) for path in bare[1:])

    def find(self, facts: Mapping[Key, Facts], *, is_good: bool) -> dict[str, str]:
        """Names of one run that fit no pattern, each with the pattern it belongs to."""
        found = {key.path: self._general(key.path) for key in facts if key.path in self._same}
        for site, paths in self._by_site(facts).items():
            if site not in self._patterns:
                continue
            new = [path for path in paths if self.seen[path] <= is_good]
            # More names than in any good run are not only another form.
            room = self._usual[site] - sum(len(names) for path, names in paths.items() if self.seen[path] > is_good)
            for path in new:
                pattern = next((each for each in self._patterns[site] if _fits(path, each)), None)
                if pattern and path not in found and len(paths[path]) <= room:
                    found[path] = self._general(pattern)
                room -= len(paths[path])
        return found

    def _general(self, pattern: str) -> str:
        while pattern in self._same:
            pattern = self._same[pattern]
        return pattern

    def _by_site(self, facts: Mapping[Key, Facts]) -> dict[_Site, _Names]:
        """What a run did in folders where good runs invent names."""
        found: dict[_Site, _Names] = {}
        for key, each in facts.items():
            folder, _, name = key.path.rpartition("\\")
            if folder in self._folders and not is_network(key.operation):
                extension = name.rpartition(".")[2] if "." in name else ""
                names = {_name(path).lower() for path in each.names}
                for caller in each.callers:
                    site = (key.role, key.operation, caller, folder, extension)
                    found.setdefault(site, {}).setdefault(key.path, set()).update(names)
        return found


def _name(path: str) -> str:
    return path.rpartition("\\")[2]


def _words(pattern: str) -> list[str]:
    """What is constant in the name, without the extension."""
    name = _name(pattern)
    return _WORD.findall(_VARIABLE.sub(" ", name.rpartition(".")[0] or name))


def _fits(path: str, pattern: str) -> bool:
    """The name begins like the pattern, and the other words of the pattern follow in the same order."""
    name = _name(path)
    start, *others = _VARIABLE.split(_name(pattern))
    if not name.startswith(start):
        return False
    rest = name[len(start) :]
    for word in _WORD.findall(" ".join(others)):
        _, found, rest = rest.partition(word)
        if not found:
            return False
    return True
