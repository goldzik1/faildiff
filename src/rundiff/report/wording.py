"""Say in plain sentences what differs and why it ranks where it does."""

from __future__ import annotations

from collections.abc import Sequence

from ..compare import Analysis
from ..details import EXIT_STATUS, NAME_LISTS, is_answer, outcome
from ..differences import STEPS, Difference, FieldChange, Kind, Weight
from ..endings import describe_exit
from ..model import counted
from ..ranking import OWN_REQUEST, Entry

_MAX_VALUES_TEXT = 120

_DIFFERENCE_REASONS = {
    Weight.OUTCOME: "the outcome of an operation that every good run performs has changed",
    Weight.NOT_FOUND: "a file is looked for in several folders and found in none of them",
    Weight.PENDING: "the request is still without an answer when the log ends",
    Weight.PARTIAL: "some of the requests ended differently",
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
    bad_runs = "the bad runs" if len(lens.bad) > 1 else "the bad run"
    # What has changed is told with the path in the bad run. The one in the good run can be another of the same form.
    is_there = d.kind is not Kind.MISSING and d.bad_event is not None
    view, position = (lens.bad[0], d.bad_event) if is_there else (lens.reference, d.good_event)
    assert position is not None
    path = view.run.events[position].path
    # The start of a process and a few others have no path. Then only the process tells what is meant.
    what = f"{d.key.operation} {path}" if path else f"{d.key.operation} of {lens.title(d.key.role)}"
    if d.weight is Weight.NOT_FOUND:
        return f"{_file_name(path)} is looked for in {len(d.searched)} folders and found in none of them."
    if d.kind is Kind.RESULT_CHANGED:
        return _result_text(what, d)
    if d.kind is Kind.DETAIL_CHANGED:
        change = d.changes[0]
        if change.field == EXIT_STATUS:
            return f"{lens.title(d.key.role)} {_exit_text(change)}."
        is_list = (change.field, d.key.operation) in NAME_LISTS
        text = _values_text(change, is_list=is_list).removesuffix(".")  # a value can end with a full stop itself
        return f"{what}: {'the listing' if is_list else change.field} {text}."
    if d.kind is Kind.MISSING:
        whole = f" The whole process is missing, {counted(d.folded, 'operation')}." if d.folded else ""
        if d.changes:
            return f"{_repeated_text(what, d, bad_runs)}{whole}"
        return f"{what} never happens in {'any bad run' if len(lens.bad) > 1 else 'the bad run'}.{whole}"
    if d.changes:
        return f"{what}: more names of this form than in any good run, {_listed(d.changes[0].bad)}."
    whole = f" The whole process is new, {counted(d.folded, 'operation')}." if d.folded else ""
    return f"{what} {_new_text(lens.bad[0].prepared.request_at(position)[1], d, bad_runs)}{whole}"


def _result_text(what: str, d: Difference) -> str:
    change = d.changes[0]
    if change.field != "Result":
        text = f"gives {_results(change.bad, ', then ')}; good runs get {_results(change.good, ', then ')}"
    elif d.weight is Weight.PENDING:
        text = "is still waiting when the log ends; " if change.same else "never completes; "
        text += f"good runs get {_results([*change.good, *change.same])}"
    elif change.good and change.bad:
        text = f"returns {_results(change.bad)} instead of {_results(change.good)}"
    elif change.bad:
        text = f"also returns {_results(change.bad)}, which no good run gets"
    else:
        text = f"never returns {_results(change.good)}{f', only {_results(change.same)}' if change.same else ''}"
    elsewhere = f", and it is not in {counted(len(d.searched), 'other folder')} either" if d.searched else ""
    return f"{what} {text}{elsewhere}."


def _values_text(change: FieldChange, *, is_list: bool) -> str:
    good, bad = _listed(change.good), _listed(change.bad)
    if is_list:
        if change.good and change.bad:
            return f"has {bad} instead of {good}"
        return f"has {bad} in addition" if change.bad else f"lacks {good}"
    if change.good and change.bad:
        return f"is {bad} instead of {good}"
    return f"is also {bad}, unlike in any good run" if change.bad else f"is never {good}, only {_listed(change.same)}"


def _exit_text(change: FieldChange) -> str:
    good, bad = (" or ".join(map(describe_exit, values)) for values in (change.good, change.bad))
    if good and bad:
        return f"ends with {bad} instead of {good}"
    return f"also ends with {bad}, unlike in any good run" if bad else f"never ends with {good}"


def _repeated_text(what: str, d: Difference, bad_runs: str) -> str:
    """The operation itself happens, but not as often as in good runs."""
    change = d.changes[0]
    if change.field == STEPS:
        steps, kept = int(change.good[0]), int(change.bad[0])
        return f"A thread repeats its work less often: {steps - kept} of its {steps} steps are missing, first {what}."
    value = change.good[0] or "(empty)"
    if change.field == "Result":
        purpose = f"and get {value}"
    else:
        verb = "and get" if is_answer(d.key.operation, change.field) else "with"
        purpose = f"{verb} {change.field} {_listed([value])}"
    return f"{what} is not repeated in {bad_runs}; good runs do it again later {purpose}."


def _new_text(result: str, d: Difference, bad_runs: str) -> str:
    end = outcome(result)
    if d.weight is Weight.FAILED and end != "SUCCESS":
        return f"fails with {result}; no good run tries it."
    if not result:
        return f"happens only in {bad_runs} and is still waiting when the log ends."
    return f"happens only in {bad_runs}{f' and ends with {result}' if end not in ('', 'SUCCESS') else ''}."


def reasons_of(analysis: Analysis, entry: Entry) -> dict[str, str]:
    """In words, what each part of the score stands for."""
    score, lead = entry.score, entry.lead
    is_repeated = lead.kind is Kind.MISSING and bool(lead.changes)
    kind = (
        "every good run does this again later and no bad run does" if is_repeated else _DIFFERENCE_REASONS[lead.weight]
    )
    lost, total, gained, in_thread = analysis.timeline.aftermath(lead)
    steps = "steps of this thread" if in_thread else "operations of the good runs"
    after = [f"{lost} of {total} {steps} never {verb('happen', lost)}"] if lost else []
    if gained:
        after.append(f"{counted(gained, 'new one' if lost else 'new operation')} {verb('happen', gained)}")
    is_request = score.origin == OWN_REQUEST
    shown_by = f"{entry.shown_by} of {counted(analysis.noise.runs, 'good run')}"
    habit = f"{shown_by} {verb('differ', entry.shown_by)} from the others in the same way"
    return {
        "difference": kind,
        "divergence": f"from here on, {' and '.join(after)}",
        "agreement": "both comparisons agree, sets and thread order",
        "origin": "code outside Windows asked for it directly" if is_request else "reached from code outside Windows",
        "early": "early among the differences",
        "unrest": habit if entry.shown_by else "names here vary between good runs",
    }


def verb(word: str, count: int) -> str:
    return f"{word}s" if count == 1 else word


def _file_name(path: str) -> str:
    return path.rpartition("\\")[2]


def _results(results: Sequence[str], joint: str = " or ") -> str:
    return joint.join(result or "(no result)" for result in results)


def _listed(values: Sequence[str]) -> str:
    text = ", ".join(value or "(empty)" for value in values)
    return text if len(text) <= _MAX_VALUES_TEXT else f"{text[: _MAX_VALUES_TEXT - 3]}..."
