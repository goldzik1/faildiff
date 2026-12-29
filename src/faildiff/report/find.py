"""What became of the operations with a given path, also of those that the report does not show.

Nothing is judged a second time. A verdict is what the comparison has decided. Where it has left no trace of its
reason, the text says only what the runs show.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Sequence
from enum import StrEnum
from typing import NamedTuple

from ..compare import Analysis
from ..conditions import file_states, find_conditions
from ..details import ENTRY_SEPARATOR
from ..differences import Difference, Kind
from ..identity import Key
from ..names import places_in_tree
from ..scope import wildcards
from ..views import View

_MOST = 20  # operations for one text
_MOST_FIELDS = 4
_UNRATED = "but that alone is not rated."
_FILES = {"Last change of ": "Its last change", "Build of ": "Its build"}  # how the names of such conditions begin
_ROOTS = {"HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CURRENT_USER": "HKCU", "HKEY_CLASSES_ROOT": "HKCR", "HKEY_USERS": "HKU"}
_ROOT = re.compile(rf"(?:.*(?P<long>{'|'.join(_ROOTS)})|(?P<short>HKLM|HKCU|HKCR|HKU):)(?=[\\/]|$)", re.IGNORECASE)


class Verdict(StrEnum):
    """What faildiff made of an operation, from strong to weak. If several apply, the first one counts."""

    RANKED = "ranked"  # it has a place of its own
    NEARBY = "nearby"  # another difference next to it has the place
    COVERED = "covered"  # another difference stands for it
    BOOKKEEPING = "bookkeeping"
    PARTIAL = "partial"
    CONDITION = "condition"
    INVENTED = "invented"
    VARIES = "varies"
    NO_DIFFERENCE = "no_difference"
    NOT_COMPARED = "not_compared"


_ORDER = {verdict: number for number, verdict in enumerate(Verdict)}
_TEXTS = {
    Verdict.BOOKKEEPING: "A difference in records that Windows keeps for itself, so it is not ranked.",
    Verdict.INVENTED: "A new name from code that invents another one in every good run, so it counts as noise.",
}


class Hit(NamedTuple):
    """An operation with the path. What is recorded stays in the log, because it may have to be redacted."""

    key: Key
    view: View  # a run that has recorded such a path
    event: int  # and its first request there
    verdict: Verdict
    place: int  # in the ranking, 0 without one
    text: str
    difference: Difference | None  # what the operation has the place for, or why it is a record of Windows
    has_one_path: bool  # the same one in all runs


def as_recorded(text: str) -> str:
    """The text in the form of the paths in a log. People copy it from Explorer, regedit or PowerShell."""
    text = text.strip(' "')
    root = _ROOT.match(text)
    return (root["short"] or _ROOTS[root["long"].upper()]) + text[root.end() :] if root else text


class Finder:
    def __init__(self, analysis: Analysis, top: int):
        """`top` is the number of differences that the report lists."""
        self._analysis, self._lens, self._noise = analysis, analysis.lens, analysis.noise
        good, bad = analysis.lens.good, analysis.lens.bad
        self._views = list(dict.fromkeys((bad[0], analysis.lens.reference, *good, *bad)))
        runs = [view.run for view in self._views]
        self._with_details = all(run.has_details for run in runs) and len({run.format for run in runs}) == 1
        self._places = self._find_places(top)
        self._bookkeeping = {difference.key: difference for difference in analysis.bookkeeping}
        self._changed = {
            _plain(condition.name.removeprefix(start)): what
            for condition in find_conditions(analysis.lens, named=None)
            for start, what in _FILES.items()
            if condition.name.startswith(start)
        }
        self._renamed = {_plain(alias.bad) for alias in analysis.lens.aliases}
        states: dict[tuple[str, str], set[str]] = {}
        for view in self._views if self._with_details else ():  # PML and CSV do not write a time alike
            for path, what, state in file_states(analysis.lens, view.prepared):
                states.setdefault((_plain(path), what), set()).add(state)
        self._unlike = {path: what for (path, what), found in states.items() if len(found) > 1}

    def find(self, text: str) -> tuple[list[Hit], int]:
        """The operations with the text in a recorded path, and how many more there are."""
        fits = wildcards(f"*{text}*").match
        paths = {spot.recorded_path for view in self._views for spot in view.prepared.spots}
        wanted = {path for path in paths if path and fits(path)}
        found: dict[Key, tuple[View, int]] = {}
        for view in self._views:
            for key, spot in zip(view.keys, view.prepared.spots):
                if spot.recorded_path in wanted:
                    found.setdefault(key, (view, spot.first))
        known = {key: self._places.get(key) or (self._verdict(key), 0, "", self._bookkeeping.get(key)) for key in found}
        order = sorted(found, key=lambda key: (_ORDER[known[key][0]], known[key][1], self._moment(key)))
        hits = []
        for key in order[:_MOST]:
            verdict, place, text, difference = known[key]
            has_one_path = len(set(self._paths(key))) == 1
            text = text or self._text(key, verdict)
            hits.append(Hit(key, *found[key], verdict, place, text, difference, has_one_path))
        return hits, len(order[_MOST:])

    def _find_places(self, top: int) -> dict[Key, tuple[Verdict, int, str, Difference | None]]:
        """Everything that has a place in the ranking, or belongs to one, with the place, the text and the reason."""
        found: dict[Key, tuple[Verdict, int, str, Difference | None]] = {}
        entries = [
            (place, entry, " Raise --top to see {}." if place > top else "")
            for place, entry in enumerate(self._analysis.entries, 1)
        ]
        for place, entry, hint in entries:
            text = f"Place {place} of the differences.{hint.format('it')}"
            found.setdefault(entry.lead.key, (Verdict.RANKED, place, text, entry.lead))
        for place, entry, hint in entries:
            text = f"Next to place {place} of the differences, so it is counted there.{hint.format('that place')}"
            for difference in entry.nearby:
                found.setdefault(difference.key, (Verdict.NEARBY, place, text, difference))
        for place, entry, hint in entries:
            for difference in (entry.lead, *entry.nearby):
                text = f"Part of place {place} of the differences: {_whole(difference)}.{hint.format('that place')}"
                for key in difference.covers:
                    found.setdefault(key, (Verdict.COVERED, place, text, None))
        return found

    def _moment(self, key: Key) -> tuple[int, int]:
        """When it happens in the reference run, or where the first bad run has it in between."""
        good, bad = self._lens.reference.facts.get(key), self._lens.bad[0].facts.get(key)
        if good:
            return good.first, 0
        return (self._analysis.timeline.reference_position(bad.first), bad.first + 1) if bad else (sys.maxsize, 0)

    def _verdict(self, key: Key) -> Verdict:
        """For an operation without a place."""
        lens = self._lens
        good, bad = ([view for view in views if key in view.facts] for views in (lens.good, lens.bad))
        if not lens.is_compared(key):
            return Verdict.NOT_COMPARED
        if key in self._bookkeeping:
            return Verdict.BOOKKEEPING
        if self._analysis.partial[key]:
            return Verdict.PARTIAL
        if self._condition(key):
            return Verdict.CONDITION
        if not good and all(self._noise.hides(key, view) for view in bad):
            return Verdict.INVENTED
        if 0 < len(good) < len(lens.good) or self._differing(key, lens.good, as_recorded=True):
            return Verdict.VARIES
        is_shared = len(bad) in (0, len(lens.bad)) and not self._differing(key, lens.bad)
        return Verdict.NO_DIFFERENCE if is_shared else Verdict.PARTIAL

    def _text(self, key: Key, verdict: Verdict) -> str:
        if verdict is Verdict.NOT_COMPARED:
            is_unseen = key.role in self._lens.unseen
            reason = "one of the logs has no events of this process" if is_unseen else "it says nothing by itself"
            return f"Not compared, because {reason}."
        if verdict is Verdict.CONDITION:
            what = f"{self._condition(key)} differs between good and bad runs"
            return f"{what}. That is a condition of the runs, so it is not ranked."
        if verdict is Verdict.PARTIAL:
            return (
                f"Not all bad runs differ here in the same way{self._named(key, self._lens.bad)}, so it is not ranked."
            )
        if verdict is Verdict.VARIES:
            return self._variation(key)
        return self._likeness(key) if verdict is Verdict.NO_DIFFERENCE else _TEXTS[verdict]

    def _condition(self, key: Key) -> str:
        """What the conditions of the runs tell about the path, "" if nothing."""
        paths = self._paths(key)
        if what := next((self._changed[path] for path in paths if path in self._changed), ""):
            return what
        is_renamed = self._renamed and any(folder in self._renamed for path in paths for folder in places_in_tree(path))
        return "A name in its path" if is_renamed else ""

    def _variation(self, key: Key) -> str:
        """In what the good runs differ from each other."""
        good = self._lens.good
        if self._noise.is_stable(key):
            names = self._named(key, good, as_recorded=True)
            return f"The good runs differ from each other here{names}, so it counts as noise."
        what = "Not" if all(key.role in view.cast.values() for view in good) else "This process is not"
        is_there = any(key in view.facts for view in self._lens.bad)
        return f"{what} in every good run, so {'it counts as noise' if is_there else 'its absence says nothing'}."

    def _likeness(self, key: Key) -> str:
        """What can be said without a difference. Which thread asks, and at what time, is not part of it."""
        lens = self._lens
        if not all(key in view.facts for view in self._views) or self._differing(key, self._views):
            return (
                f"The runs are not alike here{self._named(key, self._views)}, but that does not count as a difference."
            )
        if not self._has_all_details(key):
            text = "The same results in all runs. Not all details could be compared."
        elif len(set(self._paths(key))) > 1 or self._differing(key, self._views, as_recorded=True):
            text = "No difference found between the runs, once names and numbers that change are left out."
        else:
            text = "No difference found between the runs."
        good, bad = ([view.facts[key].requests for view in views] for views in (lens.good, lens.bad))
        if len({*good, *bad}) > 1:
            text += f" The number of requests differs (good {_range(good)}, bad {_range(bad)}), {_UNRATED}"
        what = next((self._unlike[path] for path in self._paths(key) if path in self._unlike), "")
        return f"{text} Its {what} is not the same in all runs, {_UNRATED}" if what else text

    def _paths(self, key: Key) -> list[str]:
        """All recorded paths behind the operation, without what makes no difference to Windows."""
        views = [view for view in self._views if key in view.facts]
        return [_plain(path) for view in views for path in view.facts[key].names]

    def _has_all_details(self, key: Key) -> bool:
        """False if a log lacks some, or if there are too many different values to compare."""
        spots = [spot for view in self._views if key in view.facts for spot in view.facts[key].spots]
        is_partly_blank = any(spot.is_blank for spot in spots) and any(spot.fields for spot in spots)
        return self._with_details and not is_partly_blank and not any(spot.crowded for spot in spots)

    def _named(self, key: Key, views: Sequence[View], *, as_recorded: bool = False) -> str:
        """In what these runs do not agree, in parentheses. "" if there is nothing."""
        names = self._differing(key, views, as_recorded=as_recorded)
        shown = ", ".join(names[:_MOST_FIELDS]) + ", ..." * (len(names) > _MOST_FIELDS)
        return f" ({shown})" if names else ""

    def _differing(self, key: Key, views: Sequence[View], *, as_recorded: bool = False) -> list[str]:
        """The columns and Detail fields in which those of these runs that perform the operation do not agree."""
        views = [view for view in views if key in view.facts]
        facts = [view.facts[key] for view in views]
        found = ["Result"] if len({frozenset(each.results) for each in facts}) > 1 else []
        if not found and len({each.outcomes for each in facts if each.outcomes is not None}) > 1:
            found.append("Results in order")
        if self._has_all_details(key):
            told = [_recorded(key, view) if as_recorded else view.facts[key].fields for view in views]
            names = dict.fromkeys(name for fields in told for name in fields)
            found += [name for name in names if len({frozenset(fields.get(name, ())) for fields in told}) > 1]
        return found


def _plain(path: str) -> str:
    """The path without what makes no difference to Windows."""
    return path.lower().rstrip("\\")


def _recorded(key: Key, view: View) -> dict[str, set[str]]:
    """The compared fields of Detail as they are in the log, apart from letter case."""
    found = {}
    for name, values in view.facts[key].fields.items():
        texts = [(view.run.events[event].detail or {}).get(name, "") for event in set(values.values())]
        found[name] = {item for text in texts for item in text.lower().split(ENTRY_SEPARATOR)}  # a listing has several
    return found


def _whole(difference: Difference) -> str:
    """Why one difference stands for several operations."""
    if difference.searched:
        return "the same file is looked for in several folders"
    if difference.folded:
        return f"the whole process is {'missing' if difference.kind is Kind.MISSING else 'new'}"
    return "a thread repeats its work less often"


def _range(numbers: Sequence[int]) -> str:
    least, most = min(numbers), max(numbers)
    return f"{least} to {most}" if least < most else str(least)
