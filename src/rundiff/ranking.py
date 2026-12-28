"""Score differences, fold reactions into groups and order the result. See docs/scoring.md."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from .callsite import is_direct
from .differences import Difference, Weight
from .noise import Noise
from .seqdiff import Sequences
from .timeline import Moment, Timeline
from .views import Lens

POINTS = {
    Weight.OUTCOME: 45,
    Weight.NOT_FOUND: 40,
    Weight.PENDING: 40,
    Weight.PARTIAL: 35,
    Weight.ANSWER: 35,
    Weight.FAILED: 30,
    Weight.ORDER: 25,
    Weight.MISSING: 25,
    Weight.UNSTABLE: 20,
    Weight.NEW: 15,
    Weight.REQUEST: 15,
    Weight.STATUS: 5,
}
MAX_DIVERGENCE = 25
AGREEMENT = 10
OWN_REQUEST = 15
OWN_CODE = 5
MAX_EARLY = 5
MAX_UNREST = -10
HIGH = 80  # out of reach for a difference after which everything goes on as before
VISIBLE_EFFECT = 10  # points for divergence that show that something followed from a difference

_HUNK_GAP = 3  # as in a unified diff: closer differences belong together


@dataclass(slots=True)
class Score:
    difference: int
    divergence: int
    agreement: int
    origin: int
    unrest: int
    early: int = 0

    @property
    def total(self) -> int:
        points = self.difference + self.divergence + self.agreement + self.origin + self.unrest + self.early
        return max(0, min(100, points))


@dataclass(slots=True)
class Entry:
    """One line of the report: a difference with the reactions that directly follow it."""

    lead: Difference
    score: Score
    moment: Moment
    followers: list[Difference] = field(default_factory=list)
    confidence: str = "unrated"  # "high", "medium", "low", or "unrated" without calibration

    @property
    def matters(self) -> bool:
        """A step that is missing or new, after which all goes on as before, is what harmless variation looks like."""
        return self.lead.is_input or self.score.divergence >= VISIBLE_EFFECT


def rank(
    lens: Lens, noise: Noise, sequences: Sequences | None, timeline: Timeline, found: Sequence[Difference]
) -> list[Entry]:
    scores = {id(d): _score(lens, noise, sequences, timeline, d) for d in found}
    entries = []
    for group in _group(timeline, found):
        lead = group[0]
        if not lead.is_input:  # max() keeps the first of equals, and groups are in time order
            lead = max(group, key=lambda d: scores[id(d)].total)
        entries.append(Entry(lead, scores[id(lead)], timeline.moment(lead), [d for d in group if d is not lead]))
    entries.sort(key=lambda entry: (entry.moment, entry.lead.key))
    for place, entry in enumerate(entries):
        entry.score.early = round(MAX_EARLY * (1 - place / len(entries)))
    entries.sort(key=lambda entry: (-entry.score.total, entry.moment, entry.lead.key))
    return entries


def _score(lens: Lens, noise: Noise, sequences: Sequences | None, timeline: Timeline, difference: Difference) -> Score:
    if sequences and not difference.in_sequence:
        difference.in_sequence = sequences.confirms(difference)
    return Score(
        difference=POINTS[difference.weight],
        divergence=round(MAX_DIVERGENCE * timeline.divergence(difference)),
        agreement=AGREEMENT if difference.in_sets and difference.in_sequence else 0,
        origin=_origin(lens, difference),
        unrest=MAX_UNREST if noise.is_habit(difference) else round(MAX_UNREST * noise.unrest(difference.key)),
    )


def _origin(lens: Lens, difference: Difference) -> int:
    """Most points for another answer to a direct request of the program.

    What the program stops doing or starts doing is always its own work, so that says little.
    """
    paths = []
    if difference.good_event is not None:
        paths.append(lens.reference.run.events[difference.good_event].caller)
    if difference.bad_event is not None:
        paths.append(lens.bad[0].run.events[difference.bad_event].caller)
    if not paths or not all(path.frames for path in paths):
        return 0
    return OWN_REQUEST if difference.is_input and all(map(is_direct, paths)) else OWN_CODE


def _group(timeline: Timeline, found: Sequence[Difference]) -> list[list[Difference]]:
    """Fold what the program did differently into the change that precedes it.

    A changed answer from Windows always starts its own group: folding two of them could
    hide the more interesting one.
    """
    lanes: dict[tuple[int, int], list[Difference]] = {}
    for difference in sorted(found, key=lambda d: (timeline.moment(d), d.key)):
        lanes.setdefault(timeline.lane(difference), []).append(difference)
    groups = []
    for lane, members in lanes.items():
        current: list[Difference] = []
        for difference in members:
            near = current and (
                timeline.unchanged_between(timeline.moment(current[-1]), timeline.moment(difference), lane) <= _HUNK_GAP
            )
            if current and near and not difference.is_input:
                current.append(difference)
            else:
                current = [difference]
                groups.append(current)
    return groups
