"""Compare good runs with bad runs and check the method against the good runs themselves."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from statistics import median

from .conditions import Condition, find_conditions, places_of
from .details import event_class
from .differences import Difference, Kind
from .endings import Ending, endings_of
from .identity import Key
from .model import Event, InputError, Run
from .noise import Habit, Noise, habits_of
from .prepare import Prepared
from .ranking import NO_BASELINE, Baseline, Entry, rank
from .seqdiff import Sequences
from .setdiff import SetComparison
from .timeline import Timeline
from .views import Lens, View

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
    partial: Counter[Key]  # differences that only some of the bad runs show
    hidden: list[str]  # new names that were recognised as noise, as recorded

    @property
    def differences(self) -> list[Difference]:
        """Everything that is ranked, one by one."""
        return [difference for entry in self.entries for difference in (entry.lead, *entry.nearby)]


@dataclass(frozen=True, slots=True)
class Fold:
    """A good run compared with the other good runs as if it were bad. All it finds is false."""

    label: str
    differences: int
    strongest: int  # score of one difference
    parted: int  # most operations lost or new in one go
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
    good, bad = _led_by_one_program(good, bad)
    runs, warnings = _drop_filtered_classes([*good, *bad])
    runs, more_warnings = _drop_undecoded_operations(runs)
    with_details = all(run.has_details for run in runs)
    prepared = [Prepared(run, places, with_details=with_details) for run, places in zip(runs, places_of(runs))]
    first, second = prepared[: len(good)], prepared[len(good) :]
    folds, baseline = _calibrate(first)
    analysis = analyse(first, second, baseline)
    alone = [analyse(first, [run], baseline) for run in second] if len(second) > 1 else []
    warnings = _warnings(good, bad, analysis, folds) + warnings + more_warnings + _remarks(runs)
    return Comparison(analysis, alone, folds, warnings)


def analyse(good: Sequence[Prepared], bad: Sequence[Prepared], baseline: Baseline = NO_BASELINE) -> Analysis:
    runs = [run.run for run in (*good, *bad)]
    lens = Lens(good, bad)
    noise = Noise(lens, baseline.habits)
    conditions = find_conditions(lens)
    sequences = Sequences(lens) if all(run.has_threads for run in runs) else None
    sets = SetComparison(lens, noise, sequences, with_details=len({run.format for run in runs}) == 1)
    found = sets.found
    if sequences:
        found = _merge(found, sequences.result_changes(noise)) + sequences.shortened()
    timeline = Timeline(lens, noise, sequences, comparable=not any(c.is_broad for c in conditions))
    return Analysis(
        lens=lens,
        noise=noise,
        sequences=sequences,
        timeline=timeline,
        conditions=conditions,
        entries=rank(lens, noise, sequences, timeline, found, baseline),
        bookkeeping=sets.bookkeeping,
        partial=sets.partial,
        hidden=list(sets.hidden.values()),
    )


def _merge(found: list[Difference], in_threads: dict[Key, Difference]) -> list[Difference]:
    """Join what both comparisons found. The aligned pair of events shows a changed result best."""
    for difference in found:
        aligned = in_threads.pop(difference.key, None)
        if aligned and difference.kind is aligned.kind and _is_about(difference, aligned):
            difference.good_event, difference.bad_event = aligned.good_event, aligned.bad_event
    return found + list(in_threads.values())


def _is_about(difference: Difference, aligned: Difference) -> bool:
    """The aligned pair has the result in question. The same request can also have got another one elsewhere."""
    told, shown = difference.changes[0], aligned.changes[0]
    if told.field != shown.field:
        return True
    return not set(told.bad or told.good).isdisjoint(shown.bad if told.bad else shown.good)


def _calibrate(good: Sequence[Prepared]) -> tuple[list[Fold], Baseline]:
    """Compare each good run with the other good runs as if it were bad."""
    folds: list[Fold] = []
    habits: Counter[Habit] = Counter()
    for i, run in enumerate(good if len(good) > 1 else ()):
        fold, shown = _fold([*good[:i], *good[i + 1 :]], run)
        folds.append(fold)
        habits.update(shown)
    baseline = Baseline(
        habits=habits,
        strongest=max((fold.strongest for fold in folds), default=0),
        parted=max((fold.parted for fold in folds), default=0),
        is_rated=len(folds) >= _MIN_FOLDS,
    )
    return folds, baseline


def _fold(others: Sequence[Prepared], run: Prepared) -> tuple[Fold, set[Habit]]:
    """Only the numbers and habits are kept. The analysis itself takes a lot of memory."""
    check = analyse(others, [run])
    kinds = Counter(difference.kind.value for difference in check.differences)
    strongest = max((entry.score.total for entry in check.entries), default=0)
    habits = {habit for difference in check.differences for habit in habits_of(check.lens, difference)}
    return Fold(run.label, kinds.total(), strongest, check.timeline.parted, dict(sorted(kinds.items()))), habits


def _drop_undecoded_operations(runs: Sequence[Run]) -> tuple[list[Run], list[str]]:
    """Leave out an operation when some logs lack more of it than others. That would look like missing steps."""
    warnings = []
    dropped = set()
    for operation in sorted(set().union(*(run.undecoded for run in runs))):
        lacking = [run.label for run in runs if operation in run.undecoded]
        if len({run.undecoded[operation] for run in runs}) > 1:
            dropped.add(operation)
            warnings.append(
                f"some {operation} events in {', '.join(lacking)} could not be decoded, so {operation} is not compared"
            )
    if not dropped:
        return list(runs), warnings
    return [
        replace(run, events=[event for event in run.events if event.operation not in dropped]) for run in runs
    ], warnings


def _led_by_one_program(good: Sequence[Run], bad: Sequence[Run]) -> tuple[list[Run], list[Run]]:
    """Put a program that every run has first among the targets.

    What is said about "the program", its path, arguments, build and exit code, is about the first target. With
    several --process names another one can start first in each run, or one of them not at all.
    """
    runs = [*good, *bad]
    names = [[run.processes[index].name.lower() for index in run.targets] for run in runs]
    shared = next((name for name in names[0] if all(name in others for others in names)), None)
    if shared is not None:  # otherwise the program was renamed
        firsts = [run.targets[own.index(shared)] for run, own in zip(runs, names)]
        runs = [
            replace(run, targets=[first, *(index for index in run.targets if index != first)])
            for run, first in zip(runs, firsts)
        ]
    return runs[: len(good)], runs[len(good) :]


def _drop_filtered_classes(runs: Sequence[Run]) -> tuple[list[Run], list[str]]:
    """A capture filter can hide all file or registry activity. That is no difference of the program."""
    warnings = []
    dropped = set()
    for name in sorted(set().union(*(run.event_classes for run in runs))):
        lacking = [run.label for run in runs if name not in run.event_classes]
        if not lacking:
            continue
        text = f"no {name} events at all in {', '.join(lacking)}"
        if name in _UNIVERSAL_CLASSES:
            dropped.add(name)
            warnings.append(f"{text}, so {name} events are not compared. Was a capture filter active?")
        elif any(event_class(e.operation, e.path) == name for run in runs for e in run.events):  # and not only others
            warnings.append(f"{text}. If a capture filter hid them, the {name} differences are not real.")
    if not dropped:
        return list(runs), warnings
    kept = [
        replace(
            run, events=[e for e in run.events if event_class(e.operation, e.path) not in dropped or _is_end(run, e)]
        )
        for run in runs
    ]
    if empty := [run.label for run in kept if all(_is_end(run, event) for event in run.events)]:
        raise InputError(
            f"the logs have no kind of event in common with {', '.join(empty)}. Was a capture filter active?"
        )
    return kept, warnings


def _is_end(run: Run, event: Event) -> bool:
    """The end of the program is told for each run, even if another log has no process events."""
    return event.operation == "Process Exit" and event.process in run.targets


def _warnings(good: Sequence[Run], bad: Sequence[Run], analysis: Analysis, folds: Sequence[Fold]) -> list[str]:
    runs = [*good, *bad]
    found = []
    if len(good) == 1:
        found.append(
            "only one good run: noise cannot be told from real differences, and GUIDs, dates, hex strings and numbers "
            "with four or more digits that differ between the runs are ignored. Record at least three good runs."
        )
    elif len(good) == 2:
        found.append(
            "only two good runs: too few to check the method, so differences are not rated. Record a third one."
        )
    good_ends, bad_ends = (
        _endings(analysis.lens, *group) for group in ((analysis.lens.good, good), (analysis.lens.bad, bad))
    )
    found += _odd_endings(good_ends, bad_ends)
    found += _odd_folds(folds)
    if analysis.entries and analysis.entries[0].lead.kind is Kind.MISSING:
        found += [
            f"{program if len(bad_ends) > 1 else 'the program'} does not end in {', '.join(cut)}: "
            "missing operations may come after the end of the log"
            for program, ends in bad_ends.items()
            if (cut := [label for label, end in ends.items() if end.has_exited is False])
        ]
    if all(run.has_date for run in runs) and max(_start(run) for run in good) < min(_start(run) for run in bad):
        found.append(
            "all good runs were recorded before the bad ones. What earlier runs leave behind can look like a "
            "difference; one more good run recorded afterwards rules that out."
        )
    if len({run.format for run in runs}) > 1:
        found.append("PML and CSV logs are mixed, so details are not compared")
    return found


def _remarks(runs: Sequence[Run]) -> list[str]:
    """What was noticed while the logs were read. If it is true of several logs, it is said once."""
    labels: dict[str, list[str]] = {}
    for run in runs:
        for text in dict.fromkeys(run.warnings):
            labels.setdefault(text, []).append(run.label)
    return [f"{'all logs' if len(names) == len(runs) else ', '.join(names)}: {text}" for text, names in labels.items()]


def _start(run: Run) -> int:
    return run.events[0].time


def _endings(lens: Lens, views: Sequence[View], runs: Sequence[Run]) -> dict[str, dict[str, Ending]]:
    """Program -> run -> how it ended there. The second start of a program is compared with other second starts."""
    found: dict[str, dict[str, Ending]] = {}
    for view, run in zip(views, runs):
        for target, end in zip(run.targets, endings_of(run)):
            if not end.is_background:
                found.setdefault(lens.title(view.cast[target]), {})[run.label] = end
    return found


def _odd_endings(good: dict[str, dict[str, Ending]], bad: dict[str, dict[str, Ending]]) -> list[str]:
    """A run that was sorted into the wrong group spoils everything, and its exit code often shows it."""
    found = []
    for program, ends in good.items():
        known = {label: end for label, end in ends.items() if end.is_known}
        failed = {end.status for end in bad.get(program, {}).values() if end.is_known}
        usual = Counter(end.status for end in known.values()).most_common(1)
        found += [
            f"{f'{program} in ' if len(good) > 1 else ''}{label} ends differently from the other good runs"
            f"{' and like a bad run' if end.status in failed else ''}: {end.text}. Is it really a good run?"
            for label, end in known.items()
            if end.status != usual[0][0]
        ]
    return found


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
