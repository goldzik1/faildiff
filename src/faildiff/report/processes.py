"""The list of processes in a log. It shows which name --process needs, and whether the log is complete."""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterator, Sequence

from ..details import is_sample
from ..endings import exit_code
from ..model import TICKS_PER_SECOND, Overview, Process
from .terminal import safe, shortened

_DEEPEST = 10  # levels that are indented; a log can hold a chain of thousands of processes
_NARROWEST = 24  # room for the name of a program on every terminal


def render_processes(overview: Overview, *, with_idle: bool = False, width: int | None = None) -> str:
    """`width` shortens long command lines; None keeps them whole, for files and pipes."""
    counts = _events_of_each(overview)
    listed = {index for index in overview.chosen if with_idle or counts[index]}
    lines = [_title(overview)]
    if listed:
        lines += _table(overview, counts, listed, width)
    if idle := len(overview.chosen) - len(listed):
        noun = "process" if idle == 1 else "processes"
        lines.append(f"  {idle:,}{' more' if listed else ''} {noun} without events, see --all")
    if "process" not in overview.run.event_classes:
        lines.append("  No process events at all, so the log does not tell how a process ended. Was a filter active?")
    lines += [f"  {safe(warning)}" for warning in overview.run.warnings]
    return "\n".join(lines) + "\n"


def _events_of_each(overview: Overview) -> Counter[int]:
    """Without the samples, because a process that does nothing has them, too."""
    counts: Counter[int] = Counter()
    for (index, operation), count in overview.operations.items():
        if not is_sample(operation):
            counts[index] += count
    return counts


def _title(overview: Overview) -> str:
    run, number = overview.run, sum(overview.operations.values())
    text = f"{safe(run.label)}: {run.format}, {number:,} {'event' if number == 1 else 'events'}"
    seconds = max(run.end_time - overview.begin_time, 0) / TICKS_PER_SECOND
    return f"{text} in {seconds:,.1f} s" if run.end_time else text


def _table(overview: Overview, counts: Counter[int], listed: Collection[int], width: int | None) -> Iterator[str]:
    processes = overview.run.processes
    rows = [("PID", "Events", "State", "Program")]
    for index, depth in _tree(processes, listed):
        state = _state(overview, index) if counts[index] else "no events"
        program = "  " * min(depth, _DEEPEST) + _program(processes[index])
        rows.append((str(processes[index].pid), f"{counts[index]:,}", state, program))
    pids, events, states = (max(len(row[column]) for row in rows) for column in range(3))
    for pid, count, state, program in rows:
        start = f"  {pid:>{pids}}  {count:>{events}}  {state:<{states}}  "
        if width is not None:
            # A line that fills the last column of the classic Windows console is followed by an empty one.
            program = shortened(program, max(width - 1 - len(start), _NARROWEST), keep_end=False)
        yield start + program


def _state(overview: Overview, index: int) -> str:
    """What the log shows of the start and the end of a process."""
    has_start = (index, "Process Start") in overview.operations
    if index in overview.exits:
        return exit_code(overview.exits[index]) + ("" if has_start else ", no start")
    if "process" not in overview.run.event_classes:
        return "unknown"
    return "still running" if has_start else "already running"


def _program(process: Process) -> str:
    line = process.command_line.strip() or process.image_path
    return safe(process.name if line in ("", process.name) else f"{process.name}  {line}")


def _tree(processes: Sequence[Process], listed: Collection[int]) -> Iterator[tuple[int, int]]:
    """The listed processes in order of their start, each one with its depth below the process that started it."""
    order = sorted(listed, key=lambda index: (processes[index].start_time, index))
    children: dict[int | None, list[int]] = {}
    for index in order:
        parent = processes[index].parent
        children.setdefault(parent if parent in listed else None, []).append(index)
    placed: set[int] = set()
    for root in [*children.get(None, []), *order]:  # parents can form a circle, see select(), and then none is a root
        todo = [(root, 0)]
        while todo:
            index, depth = todo.pop()
            if index not in placed:
                placed.add(index)
                yield index, depth
                todo += [(child, depth + 1) for child in reversed(children.get(index, []))]
