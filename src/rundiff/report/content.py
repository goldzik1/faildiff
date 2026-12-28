"""Turn a comparison into plain sentences and fields that every output format can show."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field, fields, is_dataclass, replace
from typing import Any

from .. import __version__
from ..callsite import is_direct
from ..compare import Analysis, Comparison, Fold
from ..conditions import Condition
from ..differences import FieldChange, Kind
from ..endings import endings_of, other_ending
from ..model import TICKS_PER_SECOND, Event
from ..ranking import Entry
from ..redact import HIDDEN, Redactor
from ..views import View
from .context import Line, Surroundings
from .wording import reasons_of, summary_of

CONTEXT = 5
_SHOWN_FOLLOWERS = 5
_NOTICEABLE = 5  # points for divergence from which later differences may be consequences


@dataclass(slots=True)
class Side:
    """One recorded event, raw."""

    run: str
    row: int
    time: str
    pid: int
    tid: int | None
    operation: str
    path: str
    result: str
    detail: dict[str, str]
    called_from: list[str]  # innermost first, module+RVA of the return address
    through: list[str]  # Windows DLLs that made the request on behalf of the program


@dataclass(slots=True)
class Item:
    number: int
    kind: str
    summary: str
    score: int
    points: dict[str, int]
    reasons: list[str]
    confidence: str
    process: str
    operation: str
    path: str
    changes: list[FieldChange]
    searched: list[str]
    good: Side | None
    bad: Side | None
    seen_in_good: int
    is_later: bool = False  # after the main difference, so possibly a consequence of it
    followed_by: list[str] = field(default_factory=list)
    followers: int = 0
    context: list[Line] = field(default_factory=list)


@dataclass(slots=True)
class Split:
    """The point where a notable part of the good behaviour stops in the bad run."""

    last_common: Side | None
    only_in_good: Side
    instead: Side | None  # next step of the bad run
    never_happen: int
    of_later: int
    is_explained: bool  # some answer of the system changed at a place that fits
    context: list[Line]


@dataclass(slots=True)
class BadRun:
    """One of several bad runs, compared with the good runs by itself."""

    run: str
    is_same: bool  # its strongest difference is the one that all bad runs share
    is_significant: bool
    other_ending: str
    item: Item | None


@dataclass(slots=True)
class RunEnd:
    run: str
    is_good: bool
    text: str


@dataclass(slots=True)
class NoiseSummary:
    varying_operations: int
    learned_names: list[str]
    hidden_new_names: int
    only_in_some_bad_runs: int
    bookkeeping: list[str]
    dropped_events: dict[str, int]


@dataclass(slots=True)
class Report:
    rundiff: str
    headline: str
    is_significant: bool
    program: str
    good: list[str]
    bad: list[str]
    endings: list[RunEnd]
    other_ending: str  # how the bad runs end and how the good ones do, "" when that is no difference
    differences: int  # including the ones folded into an item
    items: list[Item]
    not_shown: int
    split: Split | None
    bad_runs: list[BadRun]
    bad_runs_differ: bool  # each of them has a stronger difference of its own than the one they share
    conditions: list[Condition]
    calibration: list[Fold]
    noise: NoiseSummary
    warnings: list[str]


def build_report(comparison: Comparison, *, top: int, redactor: Redactor | None = None) -> Report:
    if redactor:
        _hide_secret_data(comparison, redactor)
    analysis = comparison.analysis
    lens, entries = analysis.lens, analysis.entries
    items = _items(analysis, top)
    bad_runs = [_bad_run(analysis, alone) for alone in comparison.alone]
    ending = _other_ending(analysis)
    dropped: Counter[str] = Counter()
    for view in (*lens.good, *lens.bad):
        dropped += view.run.dropped
    report = Report(
        rundiff=__version__,
        headline=_headline(comparison, items, bad_runs, ending),
        is_significant=_is_rated(items) or bool(ending) or any(run.is_significant for run in bad_runs),
        program=lens.reference.run.processes[lens.reference.run.targets[0]].name,
        good=[view.label for view in lens.good],
        bad=[view.label for view in lens.bad],
        endings=[
            RunEnd(ending.label, is_good, ending.text)
            for views, is_good in ((lens.good, True), (lens.bad, False))
            for view in views
            for ending in endings_of(view.run)
        ],
        other_ending=ending,
        differences=len(analysis.differences),
        items=items,
        not_shown=len(entries) - len(items),
        split=_split(analysis),
        bad_runs=bad_runs,
        bad_runs_differ=_fail_differently(items, bad_runs),
        conditions=analysis.conditions,
        calibration=comparison.folds,
        noise=NoiseSummary(
            varying_operations=analysis.noise.varying,
            learned_names=analysis.noise.patterns,
            hidden_new_names=analysis.hidden,
            only_in_some_bad_runs=analysis.partial,
            bookkeeping=[summary_of(analysis, difference) for difference in analysis.bookkeeping],
            dropped_events=dict(sorted(dropped.items())),
        ),
        warnings=comparison.warnings,
    )
    return _map_text(report, redactor) if redactor else report


def _is_rated(items: Sequence[Item]) -> bool:
    """The strongest difference is more than noise, or nobody can tell."""
    return bool(items) and items[0].confidence != "low"


def _other_ending(analysis: Analysis) -> str:
    good, bad = ([view.run for view in views] for views in (analysis.lens.good, analysis.lens.bad))
    return other_ending(good, bad)


def _fail_differently(shared: Sequence[Item], bad_runs: Sequence[BadRun]) -> bool:
    """What two failures have in common is often only the reaction: the same error message, the same early end."""
    limit = shared[0].score if shared else 0
    return bool(bad_runs) and all(
        run.item and _is_rated([run.item]) and not run.is_same and run.item.score > limit for run in bad_runs
    )


def _headline(comparison: Comparison, items: Sequence[Item], bad_runs: Sequence[BadRun], ending: str) -> str:
    if _fail_differently(items, bad_runs):
        return "The bad runs fail in different ways: each has a stronger difference of its own than the one they share."
    if _is_rated(items):
        summary = items[0].summary
        if items[0].confidence != "unrated":
            return f"First significant difference: {summary}"
        return f"Strongest difference, noise {'only partly' if comparison.folds else 'not'} filtered: {summary}"
    if any((run.item and _is_rated([run.item])) or (run.other_ending and not ending) for run in bad_runs):
        return "The bad runs share no significant difference. They may fail for different reasons, see each one below."
    found = "No significant difference found" if items else "No difference found"
    if ending:
        return f"{found} before the end, but the runs end differently: {ending}."
    if items:
        return f"{found}. {_doubt(comparison)}"
    return f"{found} apart from the conditions listed below." if comparison.analysis.conditions else f"{found}."


def _doubt(comparison: Comparison) -> str:
    """Why the strongest candidate is not called significant."""
    entry = comparison.analysis.entries[0]
    summary = summary_of(comparison.analysis, entry.lead)
    if entry.is_known:
        return f"Good runs differ from each other in the same way as in the strongest candidate: {summary}"
    if not entry.matters:
        return f"Little else changes after the strongest candidate, so it may be harmless: {summary}"
    noise = max(fold.strongest for fold in comparison.folds)
    return (
        f"The strongest candidate scores {entry.score.total}, "
        f"and good runs alone differ from each other with a score of {noise}."
    )


def _items(analysis: Analysis, top: int) -> list[Item]:
    surroundings = Surroundings(analysis)
    shown = analysis.entries[:top]
    items = [_item(analysis, surroundings, entry, number) for number, entry in enumerate(shown, 1)]
    if items and shown[0].score.divergence >= _NOTICEABLE:
        for item, entry in zip(items[1:], shown[1:]):
            item.is_later = entry.moment > shown[0].moment
    return items


def _item(analysis: Analysis, surroundings: Surroundings, entry: Entry, number: int) -> Item:
    lens, lead, score = analysis.lens, entry.lead, entry.score
    good_event = lead.good_event if lead.kind is not Kind.NEW else None
    bad_event = lead.bad_event if lead.kind is not Kind.MISSING else None
    good, bad = _side(lens.reference, good_event), _side(lens.bad[0], bad_event)
    shown = good or bad
    assert shown
    points = {
        "difference": score.difference,
        "divergence": score.divergence,
        "agreement": score.agreement,
        "origin": score.origin,
        "early": score.early,
        "unrest": score.unrest,
    }
    return Item(
        number=number,
        kind=lead.kind.value,
        summary=summary_of(analysis, lead),
        score=score.total,
        points={name: value for name, value in points.items() if value},
        reasons=reasons_of(analysis, entry),
        confidence=entry.confidence,
        process=lens.roles[lead.key.role].name,
        operation=lead.key.operation,
        path=shown.path,
        changes=lead.changes,
        searched=lead.searched,
        good=good,
        bad=bad,
        seen_in_good=lead.seen_in_good,
        followed_by=[summary_of(analysis, difference) for difference in entry.followers[:_SHOWN_FOLLOWERS]],
        followers=len(entry.followers),
        context=surroundings.around(good_event, bad_event, CONTEXT),
    )


def _split(analysis: Analysis) -> Split | None:
    parting = analysis.timeline.parting()
    if not parting:
        return None
    lens, surroundings = analysis.lens, Surroundings(analysis)
    before, instead = surroundings.neighbours(parting.first_lost)
    lost, total = analysis.timeline.lost.lost_from(parting.first_lost)
    first = _side(lens.reference, parting.first_lost)
    assert first
    return Split(
        last_common=_side(lens.reference, before),
        only_in_good=first,
        instead=_side(lens.bad[0], instead),
        never_happen=lost,
        of_later=total,
        is_explained=any(
            entry.lead.is_input and entry.confidence != "low" and entry.score.divergence >= _NOTICEABLE
            for entry in analysis.entries
        ),
        context=surroundings.around(parting.first_lost, None, CONTEXT),
    )


def _bad_run(common: Analysis, alone: Analysis) -> BadRun:
    items, ending = _items(alone, 1), _other_ending(alone)
    is_same = bool(common.entries and alone.entries) and common.entries[0].lead.key == alone.entries[0].lead.key
    is_significant = _is_rated(items) or bool(ending)
    return BadRun(alone.lens.bad[0].label, is_same, is_significant, ending, items[0] if items else None)


def _side(view: View, position: int | None) -> Side | None:
    if position is None:
        return None
    event = view.run.events[position]
    return Side(
        run=view.label,
        row=event.row,
        time=_clock(event),
        pid=view.run.processes[event.process].pid,
        tid=event.tid,
        operation=event.operation,
        path=event.path,
        result=event.result,
        detail={k: v for k, v in (event.detail or {}).items() if not k.startswith("%")},
        called_from=[str(frame) for frame in event.caller.frames],
        through=[] if is_direct(event.caller) else list(event.caller.via),
    )


def _clock(event: Event) -> str:
    """Time of day. PML stores UTC, CSV the local time of the PC that exported it."""
    ticks = event.time % (24 * 3600 * TICKS_PER_SECOND)
    seconds, fraction = divmod(ticks, TICKS_PER_SECOND)
    return f"{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}.{fraction:07}" if event.time else ""


def _hide_secret_data(comparison: Comparison, redactor: Redactor) -> None:
    """The name of a registry value can tell that its data is a secret. The data alone does not."""
    for analysis in (comparison.analysis, *comparison.alone):
        for difference in (*analysis.differences, *analysis.bookkeeping):
            if redactor.names_secret(_last_name(difference.key.path)):
                difference.changes = [
                    replace(change, good=[HIDDEN], bad=[HIDDEN]) if change.field == "Data" else change
                    for change in difference.changes
                ]


def _map_text(value: Any, redactor: Redactor) -> Any:
    """Apply redaction to every string, however deep."""
    if isinstance(value, str):
        return redactor.text(value)
    if isinstance(value, Side) and "Data" in value.detail and redactor.names_secret(_last_name(value.path)):
        value = replace(value, detail=value.detail | {"Data": HIDDEN})
    if isinstance(value, Condition) and redactor.names_secret(value.name):
        value = replace(value, good=[HIDDEN], bad=[HIDDEN])
    if is_dataclass(value) and not isinstance(value, type):
        return type(value)(**{f.name: _map_text(getattr(value, f.name), redactor) for f in fields(value)})
    if isinstance(value, dict):
        return {redactor.text(k): _map_text(v, redactor) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_map_text(v, redactor) for v in value]
    return value


def _last_name(path: str) -> str:
    return path.rpartition("\\")[2]
