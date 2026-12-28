"""Compare good runs with bad runs and check the method against the good runs themselves."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence, Set
from dataclasses import dataclass, field, replace
from statistics import median

from .conditions import Condition, find_conditions, places_of
from .details import event_class
from .differences import Difference, Kind
from .endings import endings_of
from .model import InputError, Run
from .noise import Habit, Noise, habits_of
from .prepare import Prepared
from .ranking import HIGH, Entry, rank
from .seqdiff import Sequences
from .setdiff import SetComparison
from .timeline import Timeline
from .views import Key, Lens

_MIN_FOLDS = 3  # with two good runs each check learns from a single run, so it proves nothing
_ODD_FACTOR = 5
_ODD_MINIMUM = 10
_UNIVERSAL_CLASSES = ("file", "process", "registry")  # no process starts without these; pipes and network are optional


@dataclass(slots=True)
class Analysis:
    """One comparison of good runs with bad runs."""

    lens: Lens
    noise: Noise
    sequences: Sequences | None
    timeline: Timeline
    conditions: list[Condition]
    entries: list[Entry]  # best first
    bookkeeping: list[Difference]  # done by Windows around every start, not ranked
    partial: int  # differences that only some of the bad runs show
    hidden: int  # new names that were recognised as noise

    @property
    def differences(self) -> list[Difference]:
        """Everything that is ranked, one by one."""
        return [difference for entry in self.entries for difference in (entry.lead, *entry.followers)]


@dataclass(frozen=True, slots=True)
class Fold:
    """A good run compared with the other good runs as if it were bad. All it finds is false."""

    label: str
    differences: int
    strongest: int
    kinds: dict[str, int]


@dataclass(slots=True)
class Comparison:
    analysis: Analysis
    alone: list[Analysis]  # each bad run by itself, when there are several
    folds: list[Fold]
    warnings: list[str] = field(default_factory=list)


def compare(good: Sequence[Run], bad: Sequence[Run]) -> Comparison:
    if not good or not bad:
        raise InputError("at least one good run and one bad run are needed")
    runs, warnings = _drop_filtered_classes([*good, *bad])
    prepared = [Prepared(run, places) for run, places in zip(runs, places_of(runs))]
    first, second = prepared[: len(good)], prepared[len(good) :]
    folds: list[Fold] = []
    habits: set[Habit] = set()
    for i, run in enumerate(first if len(first) > 1 else ()):
        check = analyse(first[:i] + first[i + 1 :], [run])
        folds.append(_fold(run.label, check))
        habits |= {habit for difference in check.differences for habit in habits_of(check.lens, difference)}
    analysis = analyse(first, second, habits)
    alone = [analyse(first, [run], habits) for run in second] if len(second) > 1 else []
    if len(folds) >= _MIN_FOLDS:
        for each in (analysis, *alone):
            _rate(each, folds)
    warnings = _warnings(good, bad, analysis, folds) + warnings
    return Comparison(analysis, alone, folds, warnings + [text for run in runs for text in run.warnings])


def analyse(good: Sequence[Prepared], bad: Sequence[Prepared], habits: Set[Habit] = frozenset()) -> Analysis:
    runs = [run.run for run in (*good, *bad)]
    lens = Lens(good, bad)
    noise = Noise(lens, habits)
    conditions = find_conditions(lens)
    sets = SetComparison(lens, noise, with_details=len({run.format for run in runs}) == 1)
    sequences = Sequences(lens) if all(run.has_threads for run in runs) else None
    found = _merge(sets.found, sequences.result_changes(noise)) if sequences else sets.found
    timeline = Timeline(lens, noise, sequences, comparable=not any(c.is_broad for c in conditions))
    return Analysis(
        lens=lens,
        noise=noise,
        sequences=sequences,
        timeline=timeline,
        conditions=conditions,
        entries=rank(lens, noise, sequences, timeline, found),
        bookkeeping=sets.bookkeeping,
        partial=sets.partial,
        hidden=sets.hidden,
    )


def _merge(found: list[Difference], in_threads: dict[Key, Difference]) -> list[Difference]:
    """Join what both comparisons found. The aligned pair of events shows a changed result best."""
    for difference in found:
        aligned = in_threads.pop(difference.key, None)
        if aligned and difference.kind is aligned.kind:
            difference.in_sequence = True
            difference.good_event, difference.bad_event = aligned.good_event, aligned.bad_event
    return found + list(in_threads.values())


def _fold(label: str, check: Analysis) -> Fold:
    kinds = Counter(difference.kind.value for difference in check.differences)
    strongest = max((entry.score.total for entry in check.entries), default=0)
    return Fold(label, kinds.total(), strongest, dict(sorted(kinds.items())))


def _rate(analysis: Analysis, folds: Sequence[Fold]) -> None:
    """A score means little by itself. It has to beat everything that pure noise produced."""
    strongest = max(fold.strongest for fold in folds)
    for entry in analysis.entries:
        score = entry.score.total
        if score <= strongest or not entry.matters:
            entry.confidence = "low"
        elif score < HIGH or analysis.noise.is_habit(entry.lead):
            entry.confidence = "medium"
        else:
            entry.confidence = "high"


def _drop_filtered_classes(runs: Sequence[Run]) -> tuple[list[Run], list[str]]:
    """A capture filter can hide all file or registry activity. That is no difference of the program."""
    warnings = []
    dropped = set()
    for name in sorted(set().union(*(run.event_classes for run in runs))):
        lacking = [run.label for run in runs if name not in run.event_classes]
        if not lacking:
            continue
        text = f"no {name} events at all in {', '.join(lacking)}"
        if name not in _UNIVERSAL_CLASSES:
            warnings.append(f"{text}. If a capture filter hid them, the {name} differences are not real.")
        else:
            dropped.add(name)
            warnings.append(f"{text}, so {name} events are not compared. Was a capture filter active?")
    if not dropped:
        return list(runs), warnings
    kept = [
        replace(run, events=[event for event in run.events if event_class(event.operation, event.path) not in dropped])
        for run in runs
    ]
    if empty := [run.label for run in kept if not run.events]:
        raise InputError(
            f"the logs have no kind of event in common with {', '.join(empty)}. Was a capture filter active?"
        )
    return kept, warnings


def _warnings(good: Sequence[Run], bad: Sequence[Run], analysis: Analysis, folds: Sequence[Fold]) -> list[str]:
    runs = [*good, *bad]
    found = []
    if len(good) == 1:
        found.append("only one good run: noise cannot be told from real differences. Record at least three good runs.")
    elif len(good) == 2:
        found.append(
            "only two good runs: too few to check the method, so differences are not rated. Record a third one."
        )
    found += _odd_endings(good, bad)
    found += _odd_folds(folds)
    if analysis.entries and analysis.entries[0].lead.kind is Kind.MISSING:
        cut = [run.label for run in bad if not endings_of(run)[0].has_exited]
        if cut:
            found.append(
                f"the program does not end in {', '.join(cut)}: what is missing may only lie after the end of the log"
            )
    if all(run.has_date for run in runs) and max(_start(run) for run in good) < min(_start(run) for run in bad):
        found.append(
            "all good runs were recorded before the bad ones. What earlier runs leave behind can look like a "
            "difference; one more good run recorded afterwards rules that out."
        )
    if len({run.format for run in runs}) > 1:
        found.append("PML and CSV logs are mixed, so details are not compared")
    if not all(run.has_threads for run in runs):
        found.append("thread analysis was skipped because at least one log has no thread IDs")
    return found


def _start(run: Run) -> int:
    return run.events[0].time


def _odd_endings(good: Sequence[Run], bad: Sequence[Run]) -> list[str]:
    """A run that was sorted into the wrong group spoils everything, and its exit code often shows it."""
    ends = {run.label: endings_of(run)[0] for run in good}
    usual, count = Counter(end.status for end in ends.values()).most_common(1)[0]
    if count == len(good):
        return []
    failed = {endings_of(run)[0].status for run in bad}
    return [
        f"{label} ends differently from the other good runs{' and like a bad run' if end.status in failed else ''}: "
        f"{end.text}. Is it really a good run?"
        for label, end in ends.items()
        if end.status != usual
    ]


def _odd_folds(folds: Sequence[Fold]) -> list[str]:
    if len(folds) < _MIN_FOLDS:
        return []
    usual = median(fold.differences for fold in folds)
    return [
        f"{fold.label} differs from the other good runs in {fold.differences} places, far more than they do among "
        "themselves. Leave it out or record it again."
        for fold in folds
        if fold.differences >= max(_ODD_MINIMUM, _ODD_FACTOR * usual)
    ]
