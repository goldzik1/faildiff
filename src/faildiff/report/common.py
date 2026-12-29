"""What the terminal and the HTML page say in the same words.

Nothing is escaped here. Many of these texts quote a log, and each format makes that harmless in its own way.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence

from ..compare import Fold
from ..differences import Kind
from ..model import counted
from .content import BadRun, Found, Item, NoiseSummary, Report, Search, Side, Split
from .context import Line
from .wording import verb

_LISTED_VALUES = 4

BAD_RUNS_TITLE = "Each bad run compared by itself"
CONDITIONS_TITLE = "The runs were not made under the same conditions"
CONDITIONS_TEXT = (
    "What depends on the items below looks like a significant difference. More good runs cannot filter it."
)
NOISE_TEXT = "Each good run compared with the other good runs, as if it were bad. What this finds is false:"
NO_NOISE_TEXT = "Not possible with one good run."
UNEXPLAINED = (  # in lines that fit on a terminal
    "No changed answer from Windows explains this. A log does not show everything a program can look",
    "at: CPU features, timing, DNS answers, its own memory and window messages leave no trace in it.",
)
NOT_FOUND = (
    "No operation that faildiff compares has this text in its path. A log has full paths and no variables",
    "such as %TEMP%, so try the name of the file or key alone. Left out are the events of other processes,",
    "and kinds of events that one of the logs does not have. In that case there is a warning.",
)


def endings(report: Report) -> Iterator[tuple[str, str, str]]:
    """Which runs, the recorded name of a single one, and how they end. Runs of one kind that end alike share a line."""
    has_several = len({end.process for end in report.endings}) > 1
    for is_good, title in ((True, "good"), (False, "bad")):
        ends = [end for end in report.endings if end.is_good is is_good]
        if len(ends) > 1 and len({end.text for end in ends}) == 1:
            yield f"All {title} runs", "", ends[0].text
        else:
            for end in ends:
                yield f"{title.capitalize()} run", end.run + (f", {end.process}" if has_several else ""), end.text


def behaviour(item: Item, side: Side | None, *, is_good: bool, runs: int) -> tuple[str, str]:
    """What the good or the bad runs get for the operation, and how many of them. No number when none performs it."""
    if side is None and not (is_good and item.seen_in_good):
        return "does not happen again" if item.kind == Kind.MISSING and item.changes else "does not happen", ""
    change = next((change for change in item.changes if change.field == "Result"), None)
    found = [*(change.good if is_good else change.bad), *change.same] if change else []
    found = found or ([side.compared_as[1]] if side else [])
    text = " or ".join(result or "(no result)" for result in found)
    return text, f"{item.seen_in_good if is_good else runs} of {runs} runs"


def results(good: str | None, bad: str | None) -> str:
    """One result, or both if they differ. None means that this run has no such step."""
    found = dict.fromkeys(result for result in (good, bad) if result is not None)
    return " -> ".join(result or "(no result)" for result in found)


def remark(line: Line) -> str:
    """What the mark and the results of a step do not tell."""
    if line.mark == " " and None in (line.good_result, line.bad_result):  # the other run does it at another moment
        return f"(here only in the {'good' if line.bad_result is None else 'bad'} run)"
    return "(other data)" if line.mark == "!" and line.good_result == line.bad_result else ""


def source(side: Side | None, run: str) -> str:
    """Where the steps of one side come from. `run` is all there is to say when it does not perform the operation."""
    return f"{side.run}  {ids(side)}" if side else run


def ids(side: Side) -> str:
    return f"PID {side.pid}" + (f", TID {side.tid}" if side.tid else "")


def callers(side: Side) -> str:
    return " <- ".join(side.called_from) + through(side)


def through(side: Side) -> str:
    return f" (through {', '.join(side.through)})" if side.through else ""


def listed(values: Sequence[str]) -> str:
    if not values:
        return "(none)"
    shown = ", ".join(value or "(empty)" for value in values[:_LISTED_VALUES])
    return shown + (f" and {len(values) - _LISTED_VALUES} more" if len(values) > _LISTED_VALUES else "")


def parting_title(split: Split, items: Sequence[Item]) -> str:
    """It names the process unless that is the one of the main difference."""
    is_elsewhere = not items or items[0].process != split.process
    return f"Where the runs diverge{f' (in {split.process})' if is_elsewhere else ''}"


def parting_steps(split: Split) -> Iterator[tuple[str, Side | None, str]]:
    """The steps around that place and their results. The last common one can have another result in the bad run."""
    for title, side, twin in (
        ("Last in common", split.last_common, split.last_common_bad),
        ("Good runs do", split.only_in_good, None),
        ("Bad run does", split.instead, None),
    ):
        yield title, side, results(side.compared_as[1], twin.compared_as[1] if twin else None) if side else ""


def lost_text(split: Split) -> str:
    return f"From here on, {split.never_happen} of {split.of_later} operations of the good runs never happen."


def nearby_title(item: Item) -> str:
    return f"Next to it ({counted(item.nearby, 'more difference')})"


def groups(report: Report) -> Iterator[tuple[str, list[Item]]]:
    """All differences but the main one, under the title that they share."""
    rest = report.items[1:]
    for title, items in (
        ("Later differences, possibly consequences", [item for item in rest if item.is_later]),
        ("Other differences; some may come earlier", [item for item in rest if not item.is_later]),
    ):
        if items:
            yield title, items


def notes(item: Item, main: Item) -> str:
    """What a line of the list adds to the summary."""
    # A text about something without a path names the process itself.
    found = [f"in {item.process}"] if item.process != main.process and item.path else []
    found += [f"+{item.nearby} next to it"] if item.nearby else []
    if count := item.shown_by:
        found.append(f"{counted(count, 'good run')} {verb('differ', count)} in the same way")
    return f"({', '.join(found)})" if found else ""


def not_listed_text(report: Report) -> str:
    return f"Not listed: {counted(report.not_shown, 'weaker difference')}. Raise --top to see more."


def bad_run_text(run: BadRun) -> str:
    """What one of several bad runs has on its own."""
    if not run.item:
        return f"no difference before the end, but {run.other_ending}" if run.other_ending else "no difference"
    if run.is_same:
        return f"the same difference comes first (score {run.item.score}, {run.item.confidence})"
    return f"score {run.item.score}, {run.item.confidence}: {run.item.summary}"


def one_by_one_text(report: Report) -> str:
    """What to do when each bad run fails in a way of its own."""
    rest = " The rest is about the difference that all share." if report.items else ""
    return f"Give only one of them to --bad to see its details.{rest}"


def fold_text(fold: Fold) -> str:
    kinds = ", ".join(f"{count} {kind}" for kind, count in fold.kinds.items())
    return f"{counted(fold.differences, 'difference')} ({kinds}), strongest score {fold.strongest}" if kinds else "none"


def differences_text(report: Report) -> str:
    bad = "bad runs" if len(report.bad) > 1 else "bad run"
    return f"For comparison, the {bad}: {counted(report.differences, 'difference')}."


def search_title(search: Search) -> str:
    return f'What became of "{search.text}"'


def more_found_text(search: Search) -> str:
    return f"... and {search.not_shown} more. Give a longer part of the path to see them."


def found_results(found: Found, report: Report) -> str:
    """What the good and the bad runs get for an operation, and how many of them."""
    parts = []
    for title, results, runs in (("good", found.good, len(report.good)), ("bad", found.bad, len(report.bad))):
        texts = [f"{result or '(no result)'} ({count} of {runs} runs)" for result, count in results.items()]
        parts.append(f"{title}: {' and '.join(texts) or 'not at all'}")
    return ", ".join(parts)


def left_out(noise: NoiseSummary) -> Iterator[tuple[str, int | str, list[str]]]:
    """What the ranking does not show, how many there are or their names, and the whole list if the report has one."""
    records = "records that Windows keeps for itself (Prefetch, application compatibility)"
    for what, count, known in (
        ("Operations that vary between good runs", noise.varying_operations, []),
        ("Differences that only some bad runs show", noise.only_in_some_bad_runs, []),
        (f"Differences in {records}", len(noise.bookkeeping), noise.bookkeeping),
    ):
        if count:
            yield what, count, known
    for what, names in (
        ("Names that change in every run, learned as patterns", noise.learned_names),
        ("New names from code that invents another one in every good run", noise.hidden_new_names),
    ):
        if names:
            yield what, listed(names), names
