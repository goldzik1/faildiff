"""Plain text report. Everything that comes from a log is untrusted and gets escaped."""

from __future__ import annotations

import re
from collections.abc import Iterator

from .common import (
    BAD_RUNS_TITLE,
    CONDITIONS_TEXT,
    CONDITIONS_TITLE,
    NO_NOISE_TEXT,
    NOISE_TEXT,
    NOT_FOUND,
    UNEXPLAINED,
    bad_run_text,
    behaviour,
    callers,
    differences_text,
    endings,
    fold_text,
    found_results,
    groups,
    left_out,
    listed,
    lost_text,
    more_found_text,
    nearby_title,
    not_listed_text,
    notes,
    one_by_one_text,
    parting_steps,
    parting_title,
    remark,
    results,
    search_title,
    source,
)
from .content import BadRun, Item, NoiseSummary, Report, Side, Split
from .context import Line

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


def shortened(text: str, room: int, *, keep_end: bool = True) -> str:
    """Cut out the middle, because the end of a path says more than that. A command line loses its end."""
    if len(text) <= room or room < 12:
        return text
    head = (room - 3) // 3 if keep_end else room - 3
    return f"{text[:head]}...{text[len(text) - (room - 3 - head) :]}"


def render_terminal(report: Report, *, colour: bool = False, width: int | None = None) -> str:
    """`width` shortens long paths in listings; None keeps them whole, for files and pipes."""
    return "\n".join(_Writer(colour, width).report(report)).rstrip("\n") + "\n"


def render_listing(report: Report) -> str:
    """Only the steps around the difference in the headline, like a unified diff. Empty if it names none."""
    if not report.items or report.items[0].confidence == "low" or report.bad_runs_differ:
        return ""
    return "\n".join(_Writer(colour=False, width=None).context(report, report.items[0]))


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
            yield one_by_one_text(report)
            yield ""
        if report.items:
            yield from self._main(report)
        if report.split and not report.split.is_shown_above:
            yield from self._split(report.split, report.items)
        yield from self._others(report)
        if not report.bad_runs_differ:
            yield from self._bad_runs(report.bad_runs)
        yield from self._conditions(report)
        yield from self._noise(report)
        yield from self._left_out(report.noise)
        yield from self._searches(report)
        if report.warnings:
            yield self.paint("Warnings", "bold")
            yield from (f"  {safe(warning)}" for warning in report.warnings)
            yield ""

    def _endings(self, report: Report) -> Iterator[str]:
        for runs, name, text in endings(report):
            yield f"{runs}{f' {safe(name)}' if name else ''}: {safe(text)}"
        yield ""

    def _main(self, report: Report) -> Iterator[str]:
        item = report.items[0]
        good, bad = item.good, item.bad
        yield f"{self.paint(item.kind, 'bold')}  score {item.score}/100, confidence {item.confidence}"
        yield from self._field("Process", item.process)
        # What cmd.exe was started for, or which one of several helpers it is.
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
                both = f"  (both: {listed(change.same)})" if change.same else ""
                yield from self._field(change.field, f"{listed(change.good)}  ->  {listed(change.bad)}{both}")
        for number, folder in enumerate(item.searched[:_LISTED_FOLDERS]):
            yield from self._field("" if number else "Not found in", folder)
        if (more := len(item.searched) - _LISTED_FOLDERS) > 0:
            yield from self._field("", f"... and {more} more")
        yield from self._call_site(good, bad)
        yield ""
        yield from self.context(report, item)
        yield "Why it ranks first"
        yield from (f"  {item.points[name]:+}  {safe(reason)}" for name, reason in item.reasons.items())
        yield ""

    @staticmethod
    def _field(name: str, value: str) -> Iterator[str]:
        if value:
            yield f"  {safe(name):<{_LABEL}} {safe(value)}"

    @staticmethod
    def _behaviour(item: Item, side: Side | None, *, is_good: bool, runs: int) -> str:
        text, count = behaviour(item, side, is_good=is_good, runs=runs)
        # An operation that only some good runs perform can be absent from the one that is shown.
        where = f"; {side.run} row {side.row}, PID {side.pid}" if side else ""
        return f"{text}  [{count}{where}]" if count else text

    def _call_site(self, good: Side | None, bad: Side | None) -> Iterator[str]:
        shown = [callers(side) for side in (good, bad) if side and side.called_from]
        if len(shown) == 2 and shown[0] != shown[1]:
            yield from self._field("Called, good", shown[0])
            yield from self._field("Called, bad", shown[1])
        elif shown:
            yield from self._field("Called from", shown[0])

    def context(self, report: Report, item: Item) -> Iterator[str]:
        yield self.paint(f"--- {safe(source(item.good, report.reference))}", "red")
        yield self.paint(f"+++ {safe(source(item.bad, report.bad[0]))}", "green")
        operations = min(30, max((len(safe(line.operation)) for line in item.context), default=0))
        for line in item.context:
            yield self._line(line, operations)
        yield ""

    def _line(self, line: Line, operations: int) -> str:
        result = safe(results(line.good_result, line.bad_result))
        operation = safe(line.operation)
        note = f"  {text}" if (text := remark(line)) else ""
        if line.is_main:
            note += "   <<<"
        room = (self._width or 0) - max(len(operation), operations) - len(result) - len(note) - 6
        text = f"{line.mark} {operation:<{operations}}  {self._fit(safe(line.path), room)}  {result}".rstrip()
        return self.paint(text + note, _MARK_COLOURS.get(line.mark, ""))

    def _fit(self, text: str, room: int, *, keep_end: bool = True) -> str:
        return text if self._width is None else shortened(text, room, keep_end=keep_end)

    def _split(self, split: Split, items: list[Item]) -> Iterator[str]:
        yield self.paint(safe(parting_title(split, items)), "bold")
        for title, side, result in parting_steps(split):
            if side:
                yield f"  {title:<15} {safe(f'{side.compared_as[0]} {side.path}'.strip())}  {safe(result)}"
                if side.called_from:
                    yield f"  {'':<15} {self.paint(safe(f'called from {callers(side)}'), 'dim')}"
            else:
                yield f"  {title:<15} (nothing)"
        yield f"  {lost_text(split)}"
        if not split.is_explained:
            yield from (f"  {line}" for line in UNEXPLAINED)
        yield ""

    def _others(self, report: Report) -> Iterator[str]:
        if report.items and report.items[0].nearby:
            main = report.items[0]
            yield self.paint(nearby_title(main), "bold")
            yield from (self.paint(f"  {safe(text)}", "dim") for text in main.nearby_summaries)
            if more := main.nearby - len(main.nearby_summaries):
                yield self.paint(f"  ... and {more} more", "dim")
            yield ""
        for title, items in groups(report):
            yield self.paint(title, "bold")
            for item in items:
                line = f"  #{item.number:<3}{item.score:>3}  {item.confidence:<8} {item.kind:<14}  {safe(item.summary)}"
                note = safe(notes(item, report.items[0]))
                yield line + (self.paint(f"  {note}", "dim") if note else "")
            yield ""
        if report.not_shown:
            yield not_listed_text(report)
            yield ""

    def _bad_runs(self, runs: list[BadRun]) -> Iterator[str]:
        """A difference has to occur in every bad run. This shows what each of them has on its own."""
        if runs:
            yield self.paint(BAD_RUNS_TITLE, "bold")
            yield from (f"  {safe(run.run)}: {safe(bad_run_text(run))}" for run in runs)
            yield ""

    def _conditions(self, report: Report) -> Iterator[str]:
        if not report.conditions:
            return
        yield self.paint(CONDITIONS_TITLE, "bold")
        yield f"  {CONDITIONS_TEXT}"
        for condition in report.conditions[:_LISTED_CONDITIONS]:
            yield f"  {safe(condition.name)}: {safe(listed(condition.good))}  ->  {safe(listed(condition.bad))}"
        if (more := len(report.conditions) - _LISTED_CONDITIONS) > 0:
            yield f"  ... and {more} more"
        yield ""

    def _noise(self, report: Report) -> Iterator[str]:
        yield self.paint("Noise check", "bold")
        if report.calibration:
            yield f"  {NOISE_TEXT}"
            yield from (f"  {safe(fold.label)}: {safe(fold_text(fold))}" for fold in report.calibration)
            yield f"  {differences_text(report)}"
        else:
            yield f"  {NO_NOISE_TEXT}"
        yield ""

    def _left_out(self, noise: NoiseSummary) -> Iterator[str]:
        if lines := [f"  {what}: {safe(str(shown))}" for what, shown, _ in left_out(noise)]:
            yield self.paint("Left out", "bold")
            yield from lines
            yield ""

    def _searches(self, report: Report) -> Iterator[str]:
        for search in report.find:
            yield self.paint(safe(search_title(search)), "bold")
            if not search.operations:
                yield from (f"  {line}" for line in NOT_FOUND)
            for found in search.operations:
                note = f"  (in {found.process})" if found.process != report.program else ""
                yield f"  {safe(f'{found.operation}  {found.path}{note}')}"
                if found.compared_as:
                    yield f"    compared as {safe(found.compared_as)}"
                yield f"    {safe(found_results(found, report))}"
                yield f"    {safe(found.summary)}"
            if search.not_shown:
                yield f"  {more_found_text(search)}"
            yield ""
