"""Score differences, fold reactions into groups and order the result. See docs/scoring.md."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from .callsite import is_direct
from .differences import Difference, Weight
from .identity import Key
from .noise import Habit, Noise
from .seqdiff import Sequences
from .timeline import CAUTION, Moment, Timeline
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
FAR = 2  # times as far as good runs part from each other is no longer noise

_HUNK_GAP = 3  # as in a unified diff: closer differences belong together


@dataclass(frozen=True, slots=True)
class Baseline:
    """What calibration found between good runs. All of it is noise."""

    habits: Mapping[Habit, int] = field(default_factory=dict)  # kinds of change, and how many good runs show each
    strongest: int = 0  # score of one difference
    parted: int = 0  # most operations lost or new in one go
    is_rated: bool = False  # False with too few good runs for a judgement


NO_BASELINE = Baseline()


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
    shown_by: int  # number of good runs that differ from the others in the same way
    is_usual: bool  # most of them do, so this is noise
    nearby: list[Difference] = field(default_factory=list)
    confidence: str = "unrated"  # "high", "medium", "low", or "unrated" without calibration

    @property
    def matters(self) -> bool:
        """A step that is missing or new, after which all goes on as before, is what harmless variation looks like."""
        return self.lead.is_input or self.score.divergence >= VISIBLE_EFFECT


def rank(
    lens: Lens,
    noise: Noise,
    sequences: Sequences | None,
    timeline: Timeline,
    found: Sequence[Difference],
    baseline: Baseline,
) -> list[Entry]:
    """What good runs do to each other comes last, however many points it has."""
    stands_apart = timeline.parted > FAR * (baseline.parted + CAUTION)
    scores = {id(d): _score(lens, noise, sequences, timeline, d) for d in found}
    entries = []
    for group in _group(noise, timeline, found):
        lead = group[0]
        if not lead.is_input:  # max() keeps the first of equals, and groups are in time order
            lead = max(group, key=lambda d: scores[id(d)].total)
        shown_by = noise.shown_by(lead)
        # Operations come and go between good runs, too, but not that many at once.
        is_usual = 2 * shown_by > noise.runs and (lead.is_input or not stands_apart)
        nearby = [d for d in group if d is not lead]
        entries.append(Entry(lead, scores[id(lead)], timeline.moment(lead), shown_by, is_usual, nearby))
    entries.sort(key=lambda entry: (entry.moment, entry.lead.key))
    for place, entry in enumerate(entries):
        entry.score.early = round(MAX_EARLY * (1 - place / len(entries)))
    for entry in entries if baseline.is_rated else ():
        entry.confidence = _confidence(entry, baseline, stands_apart=stands_apart)
    entries.sort(key=_place)
    return entries


def _place(entry: Entry) -> tuple[bool, bool, int, Moment, Key]:
    return entry.is_usual, entry.confidence == "low", -entry.score.total, entry.moment, entry.lead.key


def _confidence(entry: Entry, baseline: Baseline, *, stands_apart: bool) -> str:
    """A score means little by itself. The difference has to stand out from everything that pure noise produced.

    Between good runs nothing gets lost afterwards, so their scores lack these points. A run that
    parts much further than they do stands out by that alone.
    """
    score = entry.score.total
    stands_out = score > baseline.strongest or (stands_apart and entry.score.divergence >= VISIBLE_EFFECT)
    if entry.is_usual or not entry.matters or not stands_out:
        return "low"
    return "high" if score >= HIGH and score > baseline.strongest and not entry.shown_by else "medium"


def _score(lens: Lens, noise: Noise, sequences: Sequences | None, timeline: Timeline, difference: Difference) -> Score:
    return Score(
        difference=POINTS[difference.weight],
        divergence=round(MAX_DIVERGENCE * timeline.divergence(difference)),
        agreement=AGREEMENT if difference.in_sets and sequences and sequences.confirms(difference) else 0,
        origin=_origin(lens, difference),
        unrest=_unrest(noise, difference),
    )


def _unrest(noise: Noise, difference: Difference) -> int:
    if noise.shown_by(difference):
        return MAX_UNREST
    return 0 if difference.is_new_failure else round(MAX_UNREST * noise.unrest(difference.key))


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


def _group(noise: Noise, timeline: Timeline, found: Sequence[Difference]) -> list[list[Difference]]:
    """Fold what the program did differently into the change that precedes it.

    A changed answer from Windows always starts its own group: folding two of them could
    hide the more interesting one. What good runs do to each other explains only more of that:
    they went on as usual after it.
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
            is_explained = current and (noise.shown_by(difference) or not noise.shown_by(current[0]))
            if near and is_explained and not difference.is_input:
                current.append(difference)
            else:
                current = [difference]
                groups.append(current)
    return groups
