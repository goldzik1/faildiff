"""Rules shared by both input formats."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Set

from ..details import ENTRIES, ENTRY_SEPARATOR, EXIT_STATUS
from ..model import InputError, Process, Run, whole_number
from ..scope import Selection

_NTFS_FILES = (
    "$mft", "$mftmirr", "$logfile", "$volume", "$attrdef", "$root", "$bitmap", "$boot", "$badclus", "$secure",
    "$upcase", "$extend", "pagefile.sys",
)  # fmt: skip
_RECORDED_BINARY = 16  # Procmon keeps only the start of a binary registry value
_ELEVATION_REQUIRED = -1073740756  # 0xC000042C as a signed number
_LISTED_PROCESSES = 30


def background_reason(operation: str, path: str, result: str, detail: Mapping[str, str] | None) -> str:
    """Say why an event is not the program's own behaviour, or return "".

    The first three rules repeat Procmon's default filter. They are applied to every log, so
    that a log saved with "all events" can be compared with one saved through the filter.
    Paging I/O is added: the memory manager issues it, and it depends on what is cached.
    """
    if operation.endswith(("Profiling", "Statistics", "Defined")):
        return "profiling samples and capture records"
    if operation.startswith(("IRP_MJ_", "FASTIO_")) or result.startswith("FAST IO"):
        return "low-level duplicates (IRP_MJ_*, FASTIO_*, FAST IO)"
    if path.lower().endswith(_NTFS_FILES):
        return "NTFS metadata and page file"
    if detail and "Paging I/O" in detail.get("I/O Flags", ""):
        return "paging I/O"
    return ""


def environment(text: str) -> dict[str, str]:
    """Environment block, one NAME=value per line. Hidden entries such as "=C:=C:\\" are left out."""
    pairs = (line.strip().partition("=") for line in text.split("\n"))
    return {name.upper(): value for name, equals, value in pairs if name and equals}


def tidy_detail(fields: Mapping[str, str]) -> dict[str, str] | None:
    """Give Detail a shape that can be compared field by field.

    A directory listing becomes one field, because one extra file would otherwise shift all
    numbered entries. The environment becomes one field per variable. Binary registry data
    is cut where Procmon stopped recording: a CSV export fills the rest with unrelated bytes.
    """
    if not fields:
        return None
    tidy: dict[str, str] = {}
    entries: list[str] = []
    for name, value in fields.items():
        if name.isdigit():
            entries.append(value)
        elif name == "Environment":
            tidy |= {f"%{variable}%": content for variable, content in environment(value).items()}
        else:
            tidy[name] = value
    if entries:
        tidy[ENTRIES] = ENTRY_SEPARATOR.join(entries)
    length = whole_number(tidy.get("Length", "")) or 0
    if tidy.get("Type") == "REG_BINARY" and length > _RECORDED_BINARY:
        start = " ".join(tidy.get("Data", "").split()[:_RECORDED_BINARY])
        tidy["Data"] = f"{start} ... ({length} bytes, only the first {_RECORDED_BINARY} are recorded)"
    return tidy


def finish(run: Run, selection: Selection, members: Set[int]) -> Run:
    """Checks that need the events of the finished run. `members` are the processes in scope."""
    run.unseen = frozenset(members - {event.process for event in run.events} - set(run.targets) - run.included)
    if run.unseen:
        names = listed(run.processes[index] for index in run.unseen)
        run.warnings.append(
            f"the log has no events of processes that the program started: {names}. They are not compared. "
            "Was a capture filter active?"
        )
    _drop_elevation_requests(run)
    started = {event.process for event in run.events if event.operation == "Process Start"}
    late = [run.processes[i] for i in run.targets if i not in started]
    if late:
        run.warnings.append(f"the start of {describe(late[0])} is not in the log, so its first events may be missing")
    if not run.events:
        raise InputError(f"{run.source}: the log has no usable events of {', '.join(selection.targets)}")
    return run


def _drop_elevation_requests(run: Run) -> None:
    """Forget the stub that Windows starts and ends at once when a program needs administrator rights.

    The real program follows as a second process. Kept, the stub would be compared with the
    program of a run that was elevated from the start.
    """
    stubs = {
        event.process
        for event in run.events
        if event.operation == "Process Exit"
        and event.process in run.targets
        and (event.detail or {}).get(EXIT_STATUS) == str(_ELEVATION_REQUIRED)
    }
    if not stubs or stubs >= set(run.targets):
        return
    run.targets = [index for index in run.targets if index not in stubs]
    run.events = [event for event in run.events if event.process not in stubs]
    run.warnings.append("the program asked for administrator rights (UAC) before this start")


def require_target(run: Run, selection: Selection) -> None:
    if not run.targets:
        raise InputError(
            f"{run.source}: no process matches {', '.join(selection.targets)}. The program may not have started, "
            f"or the capture was filtered. Processes in this log: {listed(run.processes)}"
        )


def listed(processes: Iterable[Process]) -> str:
    """Names of processes for a message."""
    names = sorted({process.name for process in processes}, key=lambda name: (name.lower(), name))
    more = f" and {len(names) - _LISTED_PROCESSES} more" if len(names) > _LISTED_PROCESSES else ""
    return (", ".join(names[:_LISTED_PROCESSES]) or "none") + more


def describe(process: Process) -> str:
    return f"{process.name} (PID {process.pid})"
