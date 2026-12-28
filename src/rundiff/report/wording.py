"""Say in plain sentences what differs and why it ranks where it does."""

from __future__ import annotations

from collections.abc import Sequence

from ..compare import Analysis
from ..differences import Difference, Kind, Weight
from ..model import counted
from ..ranking import OWN_REQUEST, Entry

_MAX_VALUES_TEXT = 120

_DIFFERENCE_REASONS = {
    Weight.OUTCOME: "the outcome of an operation that every good run performs has changed",
    Weight.NOT_FOUND: "a file is looked for in several folders and found in none of them",
    Weight.PENDING: "the request is still without an answer when the log ends",
    Weight.PARTIAL: "one possible outcome of the operation appeared or disappeared",
    Weight.ANSWER: "the system returned different data",
    Weight.FAILED: "no good run makes this request, and it fails",
    Weight.ORDER: "the same outcomes, but at other moments",
    Weight.MISSING: "every good run does this and no bad run does",
    Weight.UNSTABLE: "the result is new, but not every good run performs this operation",
    Weight.NEW: "no good run does this",
    Weight.REQUEST: "the program asked for something different",
    Weight.STATUS: "only an intermediate status changed, which often depends on buffers or timing",
}


def summary_of(analysis: Analysis, d: Difference) -> str:
    lens = analysis.lens
    many = len(lens.bad) > 1
    view, position = (lens.reference, d.good_event) if d.good_event is not None else (lens.bad[0], d.bad_event)
    assert position is not None
    path = view.run.events[position].path
    what = f"{d.key.operation} {path}".strip()
    if d.weight is Weight.NOT_FOUND:
        return f"{_file_name(path)} is looked for in {len(d.searched)} folders and found in none of them."
    if d.kind is Kind.RESULT_CHANGED:
        return _result_text(what, d)
    if d.kind is Kind.DETAIL_CHANGED:
        change = d.changes[0]
        if not change.good or not change.bad:
            text = f"has {_values(change.bad)} in addition" if change.bad else f"lacks {_values(change.good)}"
            return f"{what}: {change.field} {text}."
        return f"{what}: {change.field} is {_values(change.bad)} instead of {_values(change.good)}."
    if d.kind is Kind.MISSING:
        whole = f" The whole process is missing, {counted(d.folded, 'operation')}." if d.folded else ""
        return f"{what} never happens in {'any bad run' if many else 'the bad run'}.{whole}"
    if d.changes:
        return f"{what}: more names of this form than in any good run, {_values(d.changes[0].bad)}."
    whole = f" The whole process is new, {counted(d.folded, 'operation')}." if d.folded else ""
    if d.weight is Weight.FAILED:
        assert d.bad_event is not None
        result = lens.bad[0].run.events[d.bad_event].result
        return f"{what} fails with {result}; no good run tries it.{whole}"
    return f"{what} happens only in the bad run{'s' if many else ''}.{whole}"


def _result_text(what: str, d: Difference) -> str:
    change = d.changes[0]
    lost = [result for result in change.good if result not in change.bad]
    gained = [result for result in change.bad if result not in change.good]
    if change.field != "Result":
        text = f"gives {_results(change.bad, ', then ')} instead of {_results(change.good, ', then ')}"
    elif d.weight is Weight.PENDING:
        others = len(change.bad) > 1
        text = "is still waiting when the log ends; " if others else "never completes; "
        text += f"good runs get {_results(change.good)}"
    elif (lost and gained) or not d.in_sets:
        text = f"returns {_results(change.bad)} instead of {_results(change.good)}"
    elif gained:
        text = f"also returns {_results(gained)}, which no good run gets"
    else:
        text = f"never returns {_results(lost)}"
    elsewhere = f", and it is not in {counted(len(d.searched), 'other folder')} either" if d.searched else ""
    return f"{what} {text}{elsewhere}."


def reasons_of(analysis: Analysis, entry: Entry) -> list[str]:
    score = entry.score
    found = [(score.difference, _DIFFERENCE_REASONS[entry.lead.weight])]
    lost, total, gained = analysis.timeline.aftermath(entry.lead)
    after = f"{lost} of {total} later operations of the good runs never happen"
    if gained:
        after += f", {gained} new ones do"
    found.append((score.divergence, f"the runs part from here on: {after}"))
    found.append((score.agreement, "both comparisons agree, sets and thread order"))
    is_request = score.origin == OWN_REQUEST
    origin = "the program's own code asked for it" if is_request else "reached from the program's own code"
    found.append((score.origin, origin))
    found.append((score.early, "early among the differences"))
    is_habit = analysis.noise.is_habit(entry.lead)
    unrest = "good runs differ from each other in the same way" if is_habit else "names here vary between good runs"
    found.append((score.unrest, unrest))
    return [f"{points:+}  {text}" for points, text in found if points]


def _file_name(path: str) -> str:
    return path.rpartition("\\")[2]


def _results(results: Sequence[str], joint: str = " or ") -> str:
    return joint.join(result or "(no result)" for result in results)


def _values(values: Sequence[str]) -> str:
    text = ", ".join(value or "(empty)" for value in values)
    return text if len(text) <= _MAX_VALUES_TEXT else f"{text[: _MAX_VALUES_TEXT - 3]}..."
