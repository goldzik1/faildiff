"""The report as one HTML page that loads nothing, neither from a network nor from another file.

All recorded text passes through _text(), and no attribute holds any. Paths, command lines and names are in <code> or
<pre> where they stand alone, and at the start of a summary. That gives them the look of a console, so that nobody takes
them for words of faildiff. Values in a sentence, names in a title or a note, and what a warning quotes do not have it.
"""

from __future__ import annotations

from base64 import b64encode
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from hashlib import sha256
from html import escape
from importlib.resources import files

from ..differences import Kind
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
    ids,
    left_out,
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
    through,
)
from .content import Item, Report, Side, Split
from .context import Line
from .terminal import safe

# Each mark with its class in page.css and with what it says. A colour alone says nothing.
_MARKS = {
    "-": ("gone", "never in the bad run"),
    "+": ("new", "never in a good run"),
    "!": ("other", "another result or other data"),
}
_MARKS_OF_KINDS = {Kind.MISSING.value: "-", Kind.NEW.value: "+"}  # all others are "!"
_FEW = 5  # differences that need no filter

_SIDES = '<thead><tr><td></td><th scope="col">Good</th><th scope="col">Bad</th></tr></thead>'
_TOOLS = """\
<div id="tools" role="search" hidden>
<label for="filter">Filter these differences</label>
<input id="filter" type="search" autocomplete="off" spellcheck="false">
<output for="filter"></output>
<button id="open" type="button">Open all</button>
<button id="close" type="button">Close all</button>
</div>"""


@dataclass(frozen=True, slots=True)
class _Runs:
    """What was compared to find a difference."""

    good: int
    bad: int
    good_name: str  # for a side without an event that could tell its log
    bad_name: str


def render_html(report: Report) -> str:
    return "\n".join(_page(report)) + "\n"


def _page(report: Report) -> Iterator[str]:
    style, script = _part("page.css"), _part("page.js")
    yield "<!DOCTYPE html>"
    yield '<html lang="en">'
    yield "<head>"
    yield '<meta charset="utf-8">'
    yield f'<meta http-equiv="Content-Security-Policy" content="{_policy(style, script)}">'
    yield '<meta name="viewport" content="width=device-width, initial-scale=1">'
    yield f"<title>{_text(report.program)}: faildiff report</title>"
    yield f"<style>{style}</style>"
    yield "</head>"
    yield "<body>"
    yield from _header(report)
    yield "<main>"
    yield from _findings(report)
    yield "</main>"
    yield "<footer>"
    yield f"<p>faildiff {_text(report.faildiff)}. This report shows a correlation, not a proven reason. It can contain"
    yield "names and paths of the computer, so read it before you share it.</p>"
    yield "</footer>"
    yield f"<script>{script}</script>"
    yield "</body>"
    yield "</html>"


def _part(name: str) -> str:
    return files("faildiff.report").joinpath(name).read_text("utf-8")


def _policy(style: str, script: str) -> str:
    """Whatever a log smuggles into the page: only this style and this script count, and nothing is loaded or sent."""
    style, script = (b64encode(sha256(text.encode()).digest()).decode() for text in (style, script))
    return (
        f"default-src 'none'; style-src 'sha256-{style}'; script-src 'sha256-{script}'; "
        "base-uri 'none'; form-action 'none'"
    )


def _text(text: str) -> str:
    return escape(safe(text))


def _code(text: str) -> str:
    return f"<code>{_text(text)}</code>"


def _block(lines: Sequence[str]) -> str:
    """Recorded text that can be long. Every line is a value of its own, a line break inside of one is escaped."""
    return "<pre>" + "\n".join(_text(line or "(empty)") for line in lines) + "</pre>" if lines else "(none)"


def _summary(item: Item) -> str:
    """faildiff has written the text around the recorded part. If that cannot be found, all of it counts as recorded."""
    operation = f"{item.operation} {item.path}" if item.path else f"{item.operation} of {item.process}"
    candidates = (operation, item.path.rpartition("\\")[2], item.process)
    recorded = next((text for text in candidates if text and text in item.summary), item.summary)
    before, _, after = item.summary.partition(recorded)
    return f"{_text(before)}{_code(recorded)}{_text(after)}"


def _sentence(text: str, item: Item | None) -> str:
    """A text that can have the summary of the item in it."""
    if item is None or item.summary not in text:
        return _text(text)
    before, _, after = text.partition(item.summary)
    return f"{_text(before)}{_summary(item)}{_text(after)}"


def _header(report: Report) -> Iterator[str]:
    yield "<header>"
    yield f"<h1>{_sentence(report.headline, report.items[0] if report.items else None)}</h1>"
    yield "<dl>"
    yield from _fact("Program", _code(report.program))
    yield from _fact("Good runs" if len(report.good) > 1 else "Good run", ", ".join(map(_code, report.good)))
    yield from _fact("Bad runs" if len(report.bad) > 1 else "Bad run", ", ".join(map(_code, report.bad)))
    ends = (f"{runs}{f' {_code(name)}' if name else ''}: {_text(text)}" for runs, name, text in endings(report))
    yield from _fact("How they end", *ends)
    yield from _fact("Reference run", _code(report.reference) + ", the most typical good run" * (len(report.good) > 1))
    # On a terminal both are the last thing to be seen. Here they are far down.
    links = [f'<a href="#conditions">{CONDITIONS_TITLE}</a>'] if report.conditions else []
    links += [f'<a href="#find{n}">{_text(search_title(search))}</a>' for n, search in enumerate(report.find, 1)]
    links += [f'<a href="#warnings">Warnings ({len(report.warnings)})</a>'] if report.warnings else []
    if links:
        yield from _fact("See also", *links)
    yield "</dl>"
    yield "</header>"


def _fact(name: str, *values: str) -> Iterator[str]:
    yield f"<dt>{name}</dt>"
    yield from (f"<dd>{value}</dd>" for value in values)


def _findings(report: Report) -> Iterator[str]:
    """In the order of the terminal."""
    if report.bad_runs_differ:
        yield from _bad_runs(report)
    if report.items:
        yield from _main(report, report.items[0])
    if report.split and not report.split.is_shown_above:
        yield from _split(report, report.split)
    yield from _others(report)
    if not report.bad_runs_differ:
        yield from _bad_runs(report)
    yield from _conditions(report)
    yield from _noise(report)
    yield from _left_out(report)
    yield from _searches(report)
    yield from _warnings(report)


def _runs(report: Report) -> _Runs:
    return _Runs(len(report.good), len(report.bad), report.reference, report.bad[0])


def _main(report: Report, item: Item) -> Iterator[str]:
    yield "<section>"
    score = f"<span>score {item.score}/100, confidence {_text(item.confidence)}</span>"
    yield f"<h2>{_mark(item)} {_text(item.kind)} {score}</h2>"
    yield from _difference(item, _runs(report), is_first=True)
    yield "</section>"


def _mark(item: Item) -> str:
    mark = _MARKS_OF_KINDS.get(item.kind, "!")
    return f'<b class="mark {_MARKS[mark][0]}">{mark}</b>'


def _difference(item: Item, runs: _Runs, *, is_first: bool = False) -> Iterator[str]:
    """`is_first` is for the strongest one of a comparison."""
    yield '<table class="facts">'
    yield _SIDES
    yield from _answers(item, runs)
    yield from _request(item)
    yield "</table>"
    yield from _listing(item.context, source(item.good, runs.good_name), source(item.bad, runs.bad_name))
    if is_first:
        marks = ", ".join(f"<code>{mark}</code> {meaning}" for mark, (_, meaning) in _MARKS.items())
        yield f'<p class="legend">{marks}, <code>&lt;&lt;&lt;</code> the difference itself</p>'
    yield f"<h3>{'Why it ranks first' if is_first else 'Points'}</h3>"
    yield '<ul class="points">'
    yield from (f"<li><b>{item.points[name]:+}</b> {_text(reason)}</li>" for name, reason in item.reasons.items())
    yield "</ul>"
    if item.nearby:
        yield f"<h3>{_text(nearby_title(item))}</h3>"
        more = item.nearby - len(item.nearby_summaries)
        yield from _list([*map(_code, item.nearby_summaries), *[f"... and {more} more"] * (more > 0)])


def _row(name: str, *cells: str) -> str:
    """A cell for each side, or a single one for both."""
    wide = ' colspan="2"' if len(cells) == 1 else ""
    return f'<tr><th scope="row">{name}</th>{"".join(f"<td{wide}>{cell}</td>" for cell in cells)}</tr>'


def _answers(item: Item, runs: _Runs) -> Iterator[str]:
    """What the two sides get, and where that is in the logs."""
    sides = item.good, item.bad
    told = [
        behaviour(item, side, is_good=is_good, runs=count)
        for side, is_good, count in zip(sides, (True, False), (runs.good, runs.bad))
    ]
    yield _row("Result", *(_code(text) if count else text for text, count in told))
    for change in item.changes:
        if change.field != "Result":
            yield _row(_text(change.field), _block(change.good), _block(change.bad))
            if change.same:
                yield _row(f"{_text(change.field)}, both", _block(change.same))
    yield _row("Seen in", *(count for _, count in told))
    yield _row("Log", *(f"{_code(side.run)} row {side.row}" if side else "" for side in sides))
    yield _row("IDs", *(ids(side) if side else "" for side in sides))
    if any(side and side.time for side in sides):
        yield _row("Time <small>(UTC in PML logs)</small>", *(_text(side.time) if side else "" for side in sides))


def _request(item: Item) -> Iterator[str]:
    """What was asked for. The two sides share a cell where they are alike."""
    sides = [side for side in (item.good, item.bad) if side]
    yield _row("Process", _code(item.process))
    if item.started_as:
        yield _row("Started as", *(_block([line]) for line in item.started_as))
    yield _row("Operation", _code(item.operation))
    if item.path:
        yield _row("Path", *(_block([path]) for path in dict.fromkeys(side.path for side in sides)))
    if item.searched:
        yield _row("Not found in", _block(item.searched))
    if any(side.called_from for side in sides):
        is_alike = len({callers(side) for side in sides}) == 1
        paths = (_call_path(side) for side in (sides[:1] if is_alike else sides))
        yield _row("Called from <small>(innermost first)</small>", *paths)


def _call_path(side: Side) -> str:
    """One call on each line, so that a triple click takes one and dragging takes all."""
    if not side.called_from:
        return ""
    return _block(side.called_from) + (f"<small>{_text(through(side).strip())}</small>" if side.through else "")


def _listing(lines: Sequence[Line], good: str, bad: str) -> Iterator[str]:
    yield '<div class="listing">'
    yield '<table class="steps">'
    yield f'<caption><span class="gone">--- {_text(good)}</span> <span class="new">+++ {_text(bad)}</span></caption>'
    yield from map(_step, lines)
    yield "</table>"
    yield "</div>"


def _step(line: Line) -> str:
    name, meaning = _MARKS.get(line.mark, ("", ""))
    names = " ".join(filter(None, (name, "main" * line.is_main)))
    row = f'<tr class="{names}">' if names else "<tr>"
    mark = f'<td aria-label="{meaning}">{line.mark}</td>' if name else "<td></td>"
    result = _text(results(line.good_result, line.bad_result))
    result += f" <small>{note}</small>" if (note := remark(line)) else ""
    result += " <b>&lt;&lt;&lt;</b>" if line.is_main else ""
    return f"{row}{mark}<td>{_text(line.operation)}</td><td>{_text(line.path)}</td><td>{result}</td></tr>"


def _split(report: Report, split: Split) -> Iterator[str]:
    yield "<section>"
    yield f"<h2>{_text(parting_title(split, report.items))}</h2>"
    yield '<table class="facts">'
    for title, side, result in parting_steps(split):
        yield _row(title, _parting_step(side, result) if side else "(nothing)")
    yield "</table>"
    yield f"<p>{_text(lost_text(split))}</p>"
    if not split.is_explained:
        yield f"<p>{' '.join(UNEXPLAINED)}</p>"
    listing = _listing(split.context, source(split.only_in_good, ""), source(_same_place(split), report.bad[0]))
    yield from _folded("The steps around it", listing)
    yield "</section>"


def _same_place(split: Split) -> Side | None:
    """A step of the bad run in the thread of its lines. They can also come from several threads, or there are none."""
    good, last = split.only_in_good, split.last_common
    return split.last_common_bad if last and (last.pid, last.tid) == (good.pid, good.tid) else None


def _parting_step(side: Side, result: str) -> str:
    step = _code(f"{side.compared_as[0]} {side.path}".strip())
    calls = f"<small>called from {_code(callers(side))}</small>" if side.called_from else ""
    return f"{step} <b>{_code(result)}</b>{calls}<small>{_code(side.run)} row {side.row}</small>"


def _others(report: Report) -> Iterator[str]:
    if len(report.items) - 1 > _FEW:
        yield _TOOLS
    for title, items in groups(report):
        yield '<section class="group">'
        yield f"<h2>{title}</h2>"
        for item in items:
            yield from _line(item, report.items[0], _runs(report))
        yield "</section>"
    if report.not_shown:
        yield f"<p>{_text(not_listed_text(report))}</p>"


def _line(item: Item, main: Item, runs: _Runs) -> Iterator[str]:
    note = f" <small>{_text(text)}</small>" if (text := notes(item, main)) else ""
    line = (
        f'{_mark(item)} <span>#{item.number}</span> <span class="score">{item.score}</span> '
        f'<span>{_text(item.confidence)}</span> <span class="kind">{_text(item.kind)}</span> '
        f"<span>{_summary(item)}{note}</span>"
    )
    yield from _folded(line, _difference(item, runs), matters=item.confidence != "low")


def _bad_runs(report: Report) -> Iterator[str]:
    if not report.bad_runs:
        return
    yield "<section>"
    yield f"<h2>{BAD_RUNS_TITLE}</h2>"
    for run in report.bad_runs:
        line = f"{_code(run.run)}: {_sentence(bad_run_text(run), run.item)}"
        if run.item:
            runs = _Runs(len(report.good), 1, "good run", run.run)
            yield from _folded(line, _difference(run.item, runs, is_first=True), matters=True)
        else:
            yield f"<p>{line}</p>"
    if report.bad_runs_differ:
        yield f"<p>{_text(one_by_one_text(report))}</p>"
    yield "</section>"


def _conditions(report: Report) -> Iterator[str]:
    if not report.conditions:
        return
    yield '<section id="conditions">'
    yield f"<h2>{CONDITIONS_TITLE}</h2>"
    yield f"<p>{CONDITIONS_TEXT}</p>"
    yield '<table class="facts">'
    yield _SIDES
    for condition in report.conditions:
        yield _row(_text(condition.name), _block(condition.good), _block(condition.bad))
    yield "</table>"
    yield "</section>"


def _noise(report: Report) -> Iterator[str]:
    yield "<section>"
    yield "<h2>Noise check</h2>"
    if report.calibration:
        yield f"<p>{NOISE_TEXT}</p>"
        yield from _list([f"{_code(fold.label)}: {_text(fold_text(fold))}" for fold in report.calibration])
        yield f"<p>{_text(differences_text(report))}</p>"
    else:
        yield f"<p>{NO_NOISE_TEXT}</p>"
    yield "</section>"


def _left_out(report: Report) -> Iterator[str]:
    lines = list(left_out(report.noise))
    if not lines:
        return
    yield "<section>"
    yield "<h2>Left out</h2>"
    for what, shown, known in lines:
        line = f"{what}: {shown if isinstance(shown, int) else _code(shown)}"
        if known and shown != ", ".join(known):
            yield from _folded(line, _list(list(map(_code, known))))
        else:
            yield f"<p>{line}</p>"
    yield "</section>"


def _searches(report: Report) -> Iterator[str]:
    for number, search in enumerate(report.find, 1):
        yield f'<section id="find{number}">'
        yield f"<h2>{_text(search_title(search))}</h2>"
        if not search.operations:
            yield f"<p>{' '.join(NOT_FOUND)}</p>"
        for found in search.operations:
            note = f" (in {_code(found.process)})" if found.process != report.program else ""
            yield f"<h3>{_code(f'{found.operation}  {found.path}')}{note}</h3>"
            if found.compared_as:
                yield f"<p>compared as {_code(found.compared_as)}</p>"
            yield f"<p>{_text(found_results(found, report))}</p>"
            yield f"<p>{_text(found.summary)}</p>"
        if search.not_shown:
            yield f"<p>{more_found_text(search)}</p>"
        yield "</section>"


def _warnings(report: Report) -> Iterator[str]:
    if report.warnings:
        yield '<section id="warnings">'
        yield "<h2>Warnings</h2>"
        yield from _list(list(map(_text, report.warnings)))
        yield "</section>"


def _list(lines: Sequence[str]) -> Iterator[str]:
    yield "<ul>"
    yield from (f"<li>{line}</li>" for line in lines)
    yield "</ul>"


def _folded(line: str, content: Iterator[str], *, matters: bool = False) -> Iterator[str]:
    """What matters is also there on paper, where nothing can be opened."""
    yield '<details class="matters">' if matters else "<details>"
    yield f"<summary>{line}</summary>"
    yield '<div class="body">'
    yield from content
    yield "</div>"
    yield "</details>"
