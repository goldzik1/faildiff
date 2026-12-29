"""Turn a comparison into plain sentences and fields that every output format can show."""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

from .. import __version__
from ..callsite import is_direct
from ..compare import Analysis, Comparison, Fold
from ..conditions import Condition
from ..details import is_failure
from ..differences import FieldChange, Kind
from ..endings import Ending, endings_of, other_ending
from ..identity import Key
from ..model import TICKS_PER_SECOND, Event, Frame
from ..normalize import arguments
from ..ranking import Entry
from ..redact import Redactor
from ..symbols import Symbols
from ..views import Lens, View
from .context import Line, Surroundings
from .find import Finder, Hit
from .wording import reasons_of, summary_of

CONTEXT = 5
_SHOWN_NEARBY = 5
_NOTICEABLE = 5  # points for divergence from which later differences may be consequences


@dataclass(slots=True)
class Side:
    """One recorded event, raw."""

    run: str
    row: int
    time: str
    pid: int
    command_line: str  # of the process
    tid: int | None
    operation: str
    path: str
    result: str
    compared_as: tuple[str, str]  # operation and result, not as recorded for a connection that failed
    detail: dict[str, str]
    called_from: list[str]  # innermost first, module+RVA of the return address; with --symbols also function and line
    through: list[str]  # Windows DLLs that made the request on behalf of the program


@dataclass(slots=True)
class Item:
    number: int
    kind: str
    summary: str
    score: int
    points: dict[str, int]
    reasons: dict[str, str]  # in words, for each of the points
    confidence: str
    process: str
    started_as: list[str]  # command line with arguments; the good and the bad one if they really differ
    operation: str
    path: str
    changes: list[FieldChange]
    searched: list[str]
    good: Side | None
    bad: Side | None
    seen_in_good: int
    shown_by: int = 0  # number of good runs that differ from the others in the same way
    is_later: bool = False  # after the main difference, so possibly a consequence of it
    nearby_summaries: list[str] = field(default_factory=list)
    nearby: int = 0
    context: list[Line] = field(default_factory=list)


@dataclass(slots=True)
class Split:
    """The point where a notable part of the good behaviour stops in the bad run."""

    process: str  # the one of `only_in_good`
    last_common: Side | None
    last_common_bad: Side | None  # the same step in the bad run, where it can have another result
    only_in_good: Side
    instead: Side | None  # next step of the bad run
    never_happen: int
    of_later: int
    is_explained: bool  # some answer of Windows is another one at a place that fits
    is_shown_above: bool  # by the main difference: in its listing, or as a process that is gone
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
    process: str
    is_good: bool
    text: str


@dataclass(slots=True)
class NoiseSummary:
    varying_operations: int
    learned_names: list[str]
    hidden_new_names: list[str]  # from code that invents a name in every good run, so taken for noise
    only_in_some_bad_runs: int
    bookkeeping: list[str]
    dropped_events: dict[str, int]


@dataclass(slots=True)
class Found:
    """What became of one operation that --find has asked for."""

    process: str
    operation: str
    path: str  # the first one with the text, as recorded
    compared_as: str  # "" if all runs have recorded the same path, and if names are hidden
    good: dict[str, int]  # result -> number of runs that get it, empty if none performs the operation
    bad: dict[str, int]
    verdict: str
    place: int | None  # in the ranking
    summary: str


@dataclass(slots=True)
class Search:
    """The answer to one --find."""

    text: str
    operations: list[Found]  # strongest verdict first
    not_shown: int


@dataclass(slots=True)
class Report:
    faildiff: str
    headline: str
    is_significant: bool
    program: str
    good: list[str]
    bad: list[str]
    reference: str  # the good run whose events are shown, the most typical one; of the bad runs it is the first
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
    find: list[Search] = field(default_factory=list)


def build_report(
    comparison: Comparison,
    *,
    top: int,
    redactor: Redactor | None = None,
    symbols: Symbols | None = None,
    find: Sequence[str] = (),
) -> Report:
    """The redactor changes the comparison itself before anything is written, so nothing below has to think of it.

    Only what the user looks for has to be found before that. The symbols come last, so that no finding can depend
    on them.
    """
    groups = comparison.analysis.lens.good, comparison.analysis.lens.bad
    good_ends, bad_ends = ([endings_of(view.run) for view in views] for views in groups)  # reads all events
    finder = Finder(comparison.analysis, top) if find else None
    found = {text: finder.find(text) for text in find} if finder else {}
    if redactor:
        redactor.apply(comparison)  # from now on that would be slow
    analysis = comparison.analysis
    lens, entries = analysis.lens, analysis.entries
    items = _items(analysis, top)
    bad_runs = [
        _bad_run(analysis, alone, other_ending(good_ends, [ends])) for alone, ends in zip(comparison.alone, bad_ends)
    ]
    ending = other_ending(good_ends, bad_ends)
    dropped: Counter[str] = Counter()
    for view in (*lens.good, *lens.bad):
        dropped += view.run.dropped
    report = Report(
        faildiff=__version__,
        headline=_headline(comparison, items, bad_runs, ending),
        is_significant=_is_rated(items) or bool(ending) or any(run.is_significant for run in bad_runs),
        program=lens.reference.run.processes[lens.reference.run.targets[0]].name,
        good=[view.label for view in lens.good],
        bad=[view.label for view in lens.bad],
        reference=lens.reference.label,
        endings=[
            end
            for views, endings in ((lens.good, good_ends), (lens.bad, bad_ends))
            for view, ends in zip(views, endings)
            for end in _run_ends(lens, view, ends, is_good=endings is good_ends)
        ],
        other_ending=ending,
        differences=len(analysis.differences),
        items=items,
        not_shown=len(entries) - len(items),
        split=_split(comparison, items),
        bad_runs=bad_runs,
        bad_runs_differ=_fail_differently(items, bad_runs),
        conditions=analysis.conditions,
        calibration=comparison.folds,
        noise=NoiseSummary(
            varying_operations=analysis.noise.varying,
            learned_names=analysis.noise.patterns,
            hidden_new_names=analysis.hidden,
            only_in_some_bad_runs=analysis.partial.total(),
            bookkeeping=[summary_of(analysis, difference) for difference in analysis.bookkeeping],
            dropped_events=dict(sorted(dropped.items())),
        ),
        warnings=comparison.warnings,
        find=[_search(analysis, text, hits, more, redactor) for text, (hits, more) in found.items()],
    )
    if symbols:
        _name_callers(report, comparison, symbols, redactor)
    return report


def _name_callers(report: Report, comparison: Comparison, symbols: Symbols, redactor: Redactor | None) -> None:
    """Write the function and the line behind each address in the call paths of a finished report."""
    shown = list(_callers(report, comparison))
    names, warnings = symbols.names(frame for _, frames in shown for frame in frames)
    hidden = redactor.names if redactor else str
    for side, frames in shown:
        side.called_from = [f"{frame} {hidden(names[frame])}" if frame in names else str(frame) for frame in frames]
    report.warnings = [*report.warnings, *map(hidden, warnings)]


def _callers(report: Report, comparison: Comparison) -> Iterator[tuple[Side, Sequence[Frame]]]:
    """Every call path in the report. A good side is always of the reference, a bad one of the first bad run."""
    split, lens = report.split, comparison.analysis.lens
    pairs = [(lens, item.good, item.bad) for item in report.items]
    for alone, run in zip(comparison.alone, report.bad_runs):
        if run.item:
            pairs.append((alone.lens, run.item.good, run.item.bad))
    if split:
        pairs += [(lens, split.last_common, split.last_common_bad), (lens, split.only_in_good, split.instead)]
    for lens, good, bad in pairs:
        for view, side in ((lens.reference, good), (lens.bad[0], bad)):
            if side:
                events = view.run.events
                yield side, events[bisect_left(events, side.row, key=lambda event: event.row)].caller.frames


def _run_ends(lens: Lens, view: View, endings: Sequence[Ending], *, is_good: bool) -> Iterator[RunEnd]:
    for target, ending in zip(view.run.targets, endings):
        text = ending.text
        if ending.waiting is not None:
            event = view.run.events[ending.waiting]
            text += f", still waiting for {event.operation} {event.path}"
        yield RunEnd(view.label, lens.title(view.cast[target]), is_good, text)


def _search(analysis: Analysis, text: str, hits: Sequence[Hit], more: int, redactor: Redactor | None) -> Search:
    operations = [_found(analysis, hit) for hit in hits]
    if redactor:
        text = redactor.sought(text, [found.path for found in operations])
        for found in operations:  # numbers and capitals are gone there, and with them the way to recognise a name
            found.compared_as = ""
    return Search(text, operations, more)


def _found(analysis: Analysis, hit: Hit) -> Found:
    lens = analysis.lens
    good, bad = (_results(views, hit.key) for views in (lens.good, lens.bad))
    summary = hit.text
    if hit.difference and good.keys() == bad.keys():  # it is in the details or in the number of requests
        summary += f" {summary_of(analysis, hit.difference)}"
    return Found(
        process=lens.title(hit.key.role),
        operation=hit.key.operation,
        path=hit.view.run.events[hit.event].path,
        compared_as="" if hit.has_one_path else hit.key.path,
        good=good,
        bad=bad,
        verdict=hit.verdict.value,
        place=hit.place or None,
        summary=summary,
    )


def _results(views: Sequence[View], key: Key) -> dict[str, int]:
    return dict(Counter(result for view in views if key in view.facts for result in view.facts[key].results))


def _is_rated(items: Sequence[Item]) -> bool:
    """The strongest difference is more than noise, or nobody can tell."""
    return bool(items) and items[0].confidence != "low"


def _fail_differently(shared: Sequence[Item], bad_runs: Sequence[BadRun]) -> bool:
    """What two failures have in common is often only the reaction: the same error message, the same early end."""
    limit = shared[0].score if shared else 0
    return len({_attempt(run.item) for run in bad_runs if run.item}) > 1 and all(
        run.item and _is_rated([run.item]) and not run.is_same and run.item.score > limit for run in bad_runs
    )


def _attempt(item: Item) -> tuple[object, ...]:
    """What the program tried. A file that only bad runs make can have another random name in each of them."""
    if item.kind != Kind.NEW.value or not item.bad:
        return (item.summary,)
    return item.bad.compared_as, item.path.rpartition("\\")[0], *item.bad.called_from


def _headline(comparison: Comparison, items: Sequence[Item], bad_runs: Sequence[BadRun], ending: str) -> str:
    if _fail_differently(items, bad_runs):
        own = "a stronger difference of its own than the one they share" if items else "a difference of its own"
        return f"The bad runs fail in different ways: each has {own}."
    if _is_rated(items):
        summary = items[0].summary
        if items[0].confidence != "unrated":
            return f"First significant difference: {summary}"
        return f"Strongest difference, noise {'only partly' if comparison.folds else 'not'} filtered: {summary}"
    if any((run.item and _is_rated([run.item])) or (run.other_ending and not ending) for run in bad_runs):
        if items and all(run.is_same for run in bad_runs):
            text = "The same difference comes first in every bad run, but they go on differently after it"
            return f"{text}: {items[0].summary}"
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
    if entry.is_usual:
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
    shown = bad or good
    assert shown
    reasons = {name: text for name, text in reasons_of(analysis, entry).items() if getattr(score, name)}
    return Item(
        number=number,
        kind=lead.kind.value,
        summary=summary_of(analysis, lead),
        score=score.total,
        points={name: getattr(score, name) for name in reasons},
        reasons=reasons,
        confidence=entry.confidence,
        process=lens.title(lead.key.role),
        started_as=_command_lines(lens, lead.key.role, good_event, bad_event),
        operation=lead.key.operation,
        path=shown.path,
        changes=lead.changes,
        searched=lead.searched,
        good=good,
        bad=bad,
        seen_in_good=lead.seen_in_good,
        shown_by=entry.shown_by,
        nearby_summaries=[summary_of(analysis, difference) for difference in entry.nearby[:_SHOWN_NEARBY]],
        nearby=len(entry.nearby),
        context=surroundings.around(good_event, bad_event, CONTEXT),
    )


def _command_lines(lens: Lens, role: int, good_event: int | None, bad_event: int | None) -> list[str]:
    """How each run started the process, also the one that lacks the event. A random name in it is no difference."""
    found: dict[str, str] = {}
    for view, event in ((lens.reference, good_event), (lens.bad[0], bad_event)):
        if event is not None:
            process: int | None = view.run.events[event].process
        else:
            process = next((process for process, played in view.cast.items() if played == role), None)
        if process is not None:
            form = lens.general_form(view.prepared.arguments.get(process, ()))
            found.setdefault(form, view.run.processes[process].command_line)
    return list(found.values()) if any(map(arguments, found.values())) else []


def _split(comparison: Comparison, items: Sequence[Item]) -> Split | None:
    analysis = comparison.analysis
    first_lost = analysis.timeline.parting()
    if first_lost is None:
        return None
    lens, surroundings = analysis.lens, Surroundings(analysis)
    common, instead = surroundings.neighbours(first_lost)
    lost, total = analysis.timeline.lost.lost_from(first_lost)
    first = _side(lens.reference, first_lost)
    assert first
    step = first.compared_as[0], first.path
    listing = items[0].context if items else []
    is_listed = any(line.mark == "-" and (line.operation, line.path) == step for line in listing)
    is_explained = _has_other_answer(lens, common, instead) or any(
        entry.lead.is_input and entry.score.divergence >= _NOTICEABLE
        for one in (analysis, *comparison.alone)  # two bad runs can fail for different reasons
        for entry in one.entries
    )
    return Split(
        process=lens.title(lens.reference.key_at(first_lost).role),
        last_common=_side(lens.reference, common and common[0]),
        last_common_bad=_side(lens.bad[0], common and common[1]),
        only_in_good=first,
        instead=_side(lens.bad[0], instead),
        never_happen=lost,
        of_later=total,
        is_explained=is_explained,
        is_shown_above=(common is None and instead is None) or (is_explained and is_listed),
        context=surroundings.around(first_lost, None, CONTEXT),
    )


def _has_other_answer(lens: Lens, common: tuple[int, int] | None, instead: int | None) -> bool:
    """The last common step ends in another way, or the first other step of the bad run fails."""
    good, bad = lens.reference.prepared, lens.bad[0].prepared
    if common and good.request_at(common[0])[1] != bad.request_at(common[1])[1]:
        return True
    if instead is None:
        return False
    operation, result = bad.request_at(instead)
    return is_failure(operation, bad.run.events[instead].path, {result})


def _bad_run(common: Analysis, alone: Analysis, ending: str) -> BadRun:
    items = _items(alone, 1)
    # Each comparison numbers its roles anew.
    shared, own = (
        [(a.lens.roles[e.lead.key.role].name, *e.lead.key[1:]) for e in a.entries[:1]] for a in (common, alone)
    )
    is_same = bool(own) and shared == own
    is_significant = _is_rated(items) or bool(ending)
    return BadRun(alone.lens.bad[0].label, is_same, is_significant, ending, items[0] if items else None)


def _side(view: View, position: int | None) -> Side | None:
    if position is None:
        return None
    event = view.run.events[position]
    process = view.run.processes[event.process]
    return Side(
        run=view.label,
        row=event.row,
        time=_clock(event),
        pid=process.pid,
        command_line=process.command_line,
        tid=event.tid,
        operation=event.operation,
        path=event.path,
        result=event.result,
        compared_as=view.prepared.request_at(position),
        detail={k: v for k, v in (event.detail or {}).items() if not k.startswith("%")},
        called_from=[str(frame) for frame in event.caller.frames],
        through=[] if is_direct(event.caller) else list(event.caller.via),
    )


def _clock(event: Event) -> str:
    """Time of day. PML stores UTC, CSV the local time of the PC that exported it."""
    ticks = event.time % (24 * 3600 * TICKS_PER_SECOND)
    seconds, fraction = divmod(ticks, TICKS_PER_SECOND)
    return f"{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}.{fraction:07}" if event.time else ""
