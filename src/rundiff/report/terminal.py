"""Plain text report. Everything that comes from a log is untrusted and gets escaped."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..differences import Kind
from ..model import counted
from ..normalize import arguments
from .content import BadRun, Item, NoiseSummary, Report, Side, Split
from .context import Line
from .wording import verb

_LISTED_VALUES = 4
_LISTED_FOLDERS = 10
_LISTED_CONDITIONS = 12
_LABEL = 12

_COLOURS = {
    "bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "cyan": "36", "alarm": "1;31", "calm": "1;32",
}  # fmt: skip
_MARK_COLOURS = {"-": "red", "+": "green", "!": "yellow"}

# Printable for Python, but nothing appears: Default_Ignorable_Code_Point outside category Cf, from
# DerivedCoreProperties.txt of Unicode 16, and the braille pattern without dots.
_INVISIBLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]"
)
_LONG_BLANK = re.compile(" {9,}")


def safe(text: str) -> str:
    """Make visible what a terminal would obey or not show.

    An escape sequence in a file name could rewrite the terminal, and many blanks could push
    the rest of a name into a line of its own, where it looks like a sentence of the report.
    """
    if not text.isprintable():
        text = "".join(c if c.isprintable() else _escaped(c) for c in text)
    text = _INVISIBLE.sub(lambda match: _escaped(match.group()), text)
    return _LONG_BLANK.sub(lambda match: f"<{len(match.group())} blanks>", text)


def _escaped(character: str) -> str:
    return character.encode("unicode_escape").decode("ascii")


def render_terminal(report: Report, *, colour: bool = False, width: int | None = None) -> str:
    """`width` shortens long paths in listings; None keeps them whole, for files and pipes."""
    return "\n".join(_Writer(colour, width).report(report)).rstrip("\n") + "\n"


class _Writer:
    def __init__(self, colour: bool, width: int | None):
        self._colour = colour
        self._width = width

    def paint(self, text: str, name: str) -> str:
        return f"\x1b[{_COLOURS[name]}m{text}\x1b[0m" if self._colour and text and name else text

    def report(self, report: Report) -> Iterator[str]:
        yield self.paint(safe(report.headline), "alarm" if report.is_significant else "calm")
        yield ""
        yield from self._endings(report)
        if report.bad_runs_differ:
            yield from self._bad_runs(report.bad_runs)
            rest = " The rest is about the difference that all share." if report.items else ""
            yield f"Give only one of them to --bad to see its details.{rest}"
            yield ""
        if report.items:
            yield from self._main(report)
        if report.split and _adds_something(report.split, report.items):
            yield from self._split(report.split, report.items)
        yield from self._others(report)
        if not report.bad_runs_differ:
            yield from self._bad_runs(report.bad_runs)
        yield from self._conditions(report)
        yield from self._noise(report)
        yield from self._left_out(report.noise)
        if report.warnings:
            yield self.paint("Warnings", "bold")
            yield from (f"  {safe(warning)}" for warning in report.warnings)
            yield ""

    def _endings(self, report: Report) -> Iterator[str]:
        for is_good, title in ((True, "good"), (False, "bad")):
            ends = [end for end in report.endings if end.is_good is is_good]
            if len(ends) > 1 and len({end.text for end in ends}) == 1:
                yield f"All {title} runs: {safe(ends[0].text)}"
            else:
                yield from (f"{title.capitalize()} run {safe(end.run)}: {safe(end.text)}" for end in ends)
        yield ""

    def _main(self, report: Report) -> Iterator[str]:
        item = report.items[0]
        good, bad = item.good, item.bad
        yield f"{self.paint(item.kind, 'bold')}  score {item.score}/100, confidence {item.confidence}"
        yield from self._field("Process", item.process)
        if any(map(arguments, item.started_as)):  # what cmd.exe was started for, or which one of several helpers it is
            titles = ("Start, good", "Start, bad") if len(item.started_as) > 1 else ("Started as",)
            for title, line in zip(titles, item.started_as):
                yield from self._field(title, self._fit(line, (self._width or 0) - _LABEL - 4, keep_end=False))
        yield from self._field("Operation", item.operation)
        if good and bad and good.path != bad.path:
            yield from self._field("Path, good", good.path)
            yield from self._field("Path, bad", bad.path)
        else:
            yield from self._field("Path", item.path)
        yield from self._field("Good", self._behaviour(item, good, is_good=True, runs=len(report.good)))
        yield from self._field("Bad", self._behaviour(item, bad, is_good=False, runs=len(report.bad)))
        for change in item.changes:
            if change.field != "Result":
                both = f"  (both: {_listed(change.same)})" if change.same else ""
                yield from self._field(change.field, f"{_listed(change.good)}  ->  {_listed(change.bad)}{both}")
        for number, folder in enumerate(item.searched[:_LISTED_FOLDERS]):
            yield from self._field("" if number else "Not found in", folder)
        if (more := len(item.searched) - _LISTED_FOLDERS) > 0:
            yield from self._field("", f"... and {more} more")
        yield from self._call_site(good, bad)
        yield ""
        yield from self._context(report, item)
        yield "Why it ranks first"
        yield from (f"  {safe(reason)}" for reason in item.reasons)
        yield ""

    @staticmethod
    def _field(name: str, value: str) -> Iterator[str]:
        if value:
            yield f"  {safe(name):<{_LABEL}} {safe(value)}"

    @staticmethod
    def _behaviour(item: Item, side: Side | None, *, is_good: bool, runs: int) -> str:
        if side is None and not (is_good and item.seen_in_good):
            return "does not happen again" if item.kind == Kind.MISSING and item.changes else "does not happen"
        change = next((change for change in item.changes if change.field == "Result"), None)
        results = [*(change.good if is_good else change.bad), *change.same] if change else []
        results = results or ([side.compared_as[1]] if side else [])
        text = " or ".join(result or "(no result)" for result in results)
        count = f"{item.seen_in_good if is_good else runs} of {runs} runs"
        # An operation that only some good runs perform can be absent from the one that is shown.
        where = f"; {side.run} row {side.row}, PID {side.pid}" if side else ""
        return f"{text}  [{count}{where}]"

    def _call_site(self, good: Side | None, bad: Side | None) -> Iterator[str]:
        shown = [_callers(side) for side in (good, bad) if side and side.called_from]
        if len(shown) == 2 and shown[0] != shown[1]:
            yield from self._field("Called, good", shown[0])
            yield from self._field("Called, bad", shown[1])
        elif shown:
            yield from self._field("Called from", shown[0])

    def _context(self, report: Report, item: Item) -> Iterator[str]:
        yield self.paint(f"--- {safe(_source(item.good, report.good[0]))}", "red")
        yield self.paint(f"+++ {safe(_source(item.bad, report.bad[0]))}", "green")
        operations = min(30, max((len(safe(line.operation)) for line in item.context), default=0))
        for line in item.context:
            yield self._line(line, operations)
        yield ""

    def _line(self, line: Line, operations: int) -> str:
        result = _results(line.good_result, line.bad_result)
        operation = safe(line.operation)
        note = ""
        if line.mark == " " and None in (line.good_result, line.bad_result):  # the other run does it at another moment
            note = f"  (here only in the {'good' if line.bad_result is None else 'bad'} run)"
        elif line.mark == "!" and line.good_result == line.bad_result:
            note = "  (other data)"
        if line.is_main:
            note += "   <<<"
        room = (self._width or 0) - max(len(operation), operations) - len(result) - len(note) - 6
        text = f"{line.mark} {operation:<{operations}}  {self._fit(safe(line.path), room)}  {result}".rstrip()
        return self.paint(text + note, _MARK_COLOURS.get(line.mark, ""))

    def _fit(self, text: str, room: int, *, keep_end: bool = True) -> str:
        """Shorten in the middle, because the end of a path says more than that. A command line loses its end."""
        if self._width is None or len(text) <= room or room < 12:
            return text
        head = (room - 3) // 3 if keep_end else room - 3
        return f"{text[:head]}...{text[len(text) - (room - 3 - head) :]}"

    def _split(self, split: Split, items: list[Item]) -> Iterator[str]:
        is_elsewhere = not items or items[0].process != split.process
        yield self.paint(f"Where the runs diverge{safe(f' (in {split.process})') if is_elsewhere else ''}", "bold")
        for title, side, twin in (
            ("Last in common", split.last_common, split.last_common_bad),
            ("Good runs do", split.only_in_good, None),
            ("Bad run does", split.instead, None),
        ):
            if side:
                operation, result = side.compared_as
                other = twin.compared_as[1] if twin else None
                yield f"  {title:<15} {safe(f'{operation} {side.path}'.strip())}  {_results(result, other)}"
                if side.called_from:
                    yield f"  {'':<15} {self.paint(safe(f'called from {_callers(side)}'), 'dim')}"
            else:
                yield f"  {title:<15} (nothing)"
        yield f"  From here on, {split.never_happen} of {split.of_later} operations of the good runs never happen."
        if not split.is_explained:
            yield "  No changed answer from Windows explains this. A log does not show everything a program can look"
            yield "  at: CPU features, timing, DNS answers, its own memory and window messages leave no trace in it."
        yield ""

    def _others(self, report: Report) -> Iterator[str]:
        if report.items and report.items[0].followers:
            main = report.items[0]
            yield self.paint(f"Directly after it ({counted(main.followers, 'difference')})", "bold")
            yield from (self.paint(f"  {safe(text)}", "dim") for text in main.followed_by)
            if more := main.followers - len(main.followed_by):
                yield self.paint(f"  ... and {more} more", "dim")
            yield ""
        rest = report.items[1:]
        for title, items in (
            ("Later differences, possibly consequences", [item for item in rest if item.is_later]),
            ("Other differences; some may come earlier", [item for item in rest if not item.is_later]),
        ):
            if not items:
                continue
            yield self.paint(title, "bold")
            for item in items:
                line = f"  #{item.number:<3}{item.score:>3}  {item.confidence:<8} {item.kind:<14}  {safe(item.summary)}"
                notes = [f"in {safe(item.process)}"] if _is_elsewhere(item, report.items[0]) else []
                notes += [f"+{item.followers} right after it"] if item.followers else []
                if count := item.shown_by:
                    notes.append(f"{counted(count, 'good run')} {verb('differ', count)} in the same way")
                yield line + (self.paint(f"  ({', '.join(notes)})", "dim") if notes else "")
            yield ""
        if report.not_shown:
            yield f"Not listed: {counted(report.not_shown, 'weaker difference')}. Raise --top to see more."
            yield ""

    def _bad_runs(self, runs: list[BadRun]) -> Iterator[str]:
        """A difference has to occur in every bad run. This shows what each of them has on its own."""
        if not runs:
            return
        yield self.paint("Each bad run compared by itself", "bold")
        for run in runs:
            if not run.item:
                text = f"no difference before the end, but {run.other_ending}" if run.other_ending else "no difference"
            elif run.is_same:
                text = f"the same difference comes first (score {run.item.score}, {run.item.confidence})"
            else:
                text = f"score {run.item.score}, {run.item.confidence}: {run.item.summary}"
            yield f"  {safe(run.run)}: {safe(text)}"
        yield ""

    def _conditions(self, report: Report) -> Iterator[str]:
        if not report.conditions:
            return
        yield self.paint("The runs were not made under the same conditions", "bold")
        yield "  What depends on the items below looks like a significant difference. More good runs cannot filter it."
        for condition in report.conditions[:_LISTED_CONDITIONS]:
            yield f"  {safe(condition.name)}: {safe(_listed(condition.good))}  ->  {safe(_listed(condition.bad))}"
        if (more := len(report.conditions) - _LISTED_CONDITIONS) > 0:
            yield f"  ... and {more} more"
        yield ""

    def _noise(self, report: Report) -> Iterator[str]:
        yield self.paint("Noise check", "bold")
        if report.calibration:
            yield "  Each good run compared with the other good runs, as if it were bad. What this finds is false:"
            for fold in report.calibration:
                kinds = ", ".join(f"{count} {kind}" for kind, count in fold.kinds.items())
                text = f"{counted(fold.differences, 'difference')} ({kinds}), strongest score {fold.strongest}"
                yield f"  {safe(fold.label)}: {text if kinds else 'none'}"
            bad = "bad runs" if len(report.bad) > 1 else "bad run"
            yield f"  For comparison, the {bad}: {counted(report.differences, 'difference')}."
        else:
            yield "  Not possible with one good run."
        yield ""

    def _left_out(self, noise: NoiseSummary) -> Iterator[str]:
        records = "records that Windows keeps for itself (Prefetch, application compatibility)"
        counts = (
            ("Operations that vary between good runs", noise.varying_operations),
            ("New names from code that invents one in every good run", noise.hidden_new_names),
            ("Differences that only some bad runs show", noise.only_in_some_bad_runs),
            (f"Differences in {records}", len(noise.bookkeeping)),
        )
        lines = [f"  {what}: {count}" for what, count in counts if count]
        if noise.learned_names:
            lines.append(f"  Names that change in every run, learned as patterns: {safe(_listed(noise.learned_names))}")
        if lines:
            yield self.paint("Left out", "bold")
            yield from lines
            yield ""


def _is_elsewhere(item: Item, main: Item) -> bool:
    """Another process than that of the main difference, and the text does not name it."""
    is_named = item.summary.startswith(f"{item.process} ") or f" of {item.process} " in item.summary
    return item.process != main.process and not is_named


def _adds_something(split: Split, items: list[Item]) -> bool:
    """False when the main difference shows where the runs part, in its listing or as a process that is gone."""
    if not split.last_common and not split.instead:
        return False
    return not (split.is_explained and _shows(items, split))


def _shows(items: list[Item], split: Split) -> bool:
    first = split.only_in_good
    step = first.compared_as[0], first.path
    return bool(items) and any(line.mark == "-" and (line.operation, line.path) == step for line in items[0].context)


def _results(good: str | None, bad: str | None) -> str:
    """One result, or both if they differ. None means that this run has no such step."""
    results = dict.fromkeys(result for result in (good, bad) if result is not None)
    return " -> ".join(safe(result) or "(no result)" for result in results)


def _source(side: Side | None, run: str) -> str:
    if not side:
        return run
    return f"{side.run}  PID {side.pid}" + (f", TID {side.tid}" if side.tid else "")


def _callers(side: Side) -> str:
    through = f" (through {', '.join(side.through)})" if side.through else ""
    return " <- ".join(side.called_from) + through


def _listed(values: list[str]) -> str:
    if not values:
        return "(none)"
    shown = ", ".join(value or "(empty)" for value in values[:_LISTED_VALUES])
    return shown + (f" and {len(values) - _LISTED_VALUES} more" if len(values) > _LISTED_VALUES else "")
