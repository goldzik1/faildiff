"""The result of a comparison before ranking."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from enum import StrEnum

from .identity import Key


class Kind(StrEnum):
    RESULT_CHANGED = "RESULT_CHANGED"
    MISSING = "MISSING"
    NEW = "NEW"
    DETAIL_CHANGED = "DETAIL_CHANGED"


class Weight(StrEnum):
    """How much a difference says on its own, from much to little. The points are in ranking.py."""

    OUTCOME = "outcome"  # success became an error, or the other way round
    NOT_FOUND = "not_found"  # a file was looked for in several folders and found in none
    PENDING = "pending"  # the request never got an answer
    PARTIAL = "partial"  # one outcome disappeared or was added, the others stayed
    ANSWER = "answer"  # the system returned something else
    FAILED = "failed"  # a request that no good run makes, and it failed
    ORDER = "order"  # the same outcomes, but at other moments
    MISSING = "missing"
    UNSTABLE = "unstable"  # the event itself does not occur in every good run
    NEW = "new"
    REQUEST = "request"  # the program asked for something else
    STATUS = "status"  # only intermediate statuses changed


STEPS = "Steps of the thread"  # not a column of Procmon: a thread that repeats its work less often


@dataclass(slots=True)
class FieldChange:
    """One column or Detail field that differs. Values are raw, exactly as recorded."""

    field: str
    good: list[str]  # only good runs have these
    bad: list[str]  # only bad runs have these
    same: list[str] = dataclasses.field(default_factory=list)  # both have these; not filled for listings of names


@dataclass(slots=True)
class Difference:
    kind: Kind
    weight: Weight
    key: Key
    good_event: int | None = None  # position in the events of the reference run
    bad_event: int | None = None  # position in the events of the first bad run
    changes: list[FieldChange] = field(default_factory=list)  # for MISSING: what a repeated request brings
    seen_in_good: int = 0  # number of good runs with this event
    folded: int = 0  # operations of a whole process that this difference stands for
    searched: list[str] = field(default_factory=list)  # folders in which the bad run looked for the file in vain
    covers: list[Key] = field(default_factory=list)  # all the operations that it stands for, if they are several
    in_sets: bool = True  # False when only the comparison of threads found it

    @property
    def is_new_failure(self) -> bool:
        """A request that no good run makes, and it fails. That new names are usual does not excuse it."""
        return self.kind is Kind.NEW and self.weight in (Weight.FAILED, Weight.NOT_FOUND)

    @property
    def is_input(self) -> bool:
        """Windows answered differently. Everything else is something the program did differently."""
        if self.kind is Kind.RESULT_CHANGED:
            return self.weight is not Weight.STATUS
        return self.weight in (Weight.ANSWER, Weight.NOT_FOUND)
