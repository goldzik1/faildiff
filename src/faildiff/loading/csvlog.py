"""Read a CSV file exported from Procmon.

CSV is the fallback format: no stack traces, no thread ID unless the user added the
column, and only the rows that the active filter showed.
"""

from __future__ import annotations

import csv
import re
from array import array
from bisect import bisect_left
from collections.abc import Iterator
from pathlib import Path

from ..details import ENTRIES, EXIT_STATUS, event_class, is_sample, listed_folder
from ..model import TICKS_PER_SECOND, Event, Host, InputError, Overview, Process, Run, counted, whole_number
from ..scope import Selection, select
from .common import background_reason, environment, finish, require_target, tidy_detail

_REQUIRED = ("process name", "pid", "operation", "path", "result")
_MAX_FIELD = 16 * 1024 * 1024

# Values may contain ", " and ": ", so a new field is recognised by its known name.
_FIELDS = (
    "Desired Access|Granted Access|Disposition|Options|Attributes|ShareMode|AllocationSize|Impersonating|OpenResult|"
    "Offset|EndingOffset|Length|I/O Flags|Priority|Control|WriteLength|ReadLength|Filter|FileInformationClass|"
    "Information|CreationTime|LastAccessTime|LastWriteTime|ChangeTime|FileAttributes|EndOfFile|NumberOfLinks|"
    "DeletePending|Directory|IndexNumber|EaSize|ReparseTag|SyncType|PageProtection|Delete|Flags|FileName|"
    "ReplaceIfExists|Exclusive|Fail Immediately|VolumeCreationTime|VolumeSerialNumber|SupportsObjects|VolumeLabel|"
    "TotalAllocationUnits|(?:Caller|Actual)?AvailableAllocationUnits|SectorsPerAllocationUnit|BytesPerSector|"
    "FileSystemAttributes|FileSystemName|MaximumComponentNameLength|DeviceType|Characteristics|ObjectId|"
    "FreeSpace(?:StartFiltering|Threshold|StopFiltering)|DefaultQuota(?:Threshold|Limit)|FileSystemControlFlags|"
    "Minor ID|IRP Flags|Arg[1-4]|MDL|Index|Name|Type|Query|SubKeys|Values|HandleTags|UserFlags|"
    "KeySetInformationClass|Wow64Flags|New Name|Hive Path|Data|PID|Parent PID|Command line|Current directory|"
    "Environment|Image Base|Image Size|Thread ID|User Time|Kernel Time|Context Switches|Exit Status|Private Bytes|"
    "Peak Private Bytes|Working Set|Peak Working Set|seqnum|connid|startime|endtime|mss|sackopt|tsopt|wsopt|"
    "rcvwin|rcvwinscale|sndwinscale|[0-9]+"
)
_FIELD = re.compile(rf"(?:^|, )({_FIELDS}): ?")
_LAST_FIELD = ("Data", "Environment")
_LAST_ENTRY = "6"  # number of the last name of a directory listing that Procmon writes, however many there are
_CLOCK = re.compile(r"(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d{1,7}))?\s*([AaPp])?")
_DAY = 24 * 3600 * TICKS_PER_SECOND

# Procmon groups digits the way the exporting PC writes numbers: 4,096 or 4.096 or 4 096.
_NUMBERS = frozenset(
    {
        "Offset", "EndingOffset", "Length", "WriteLength", "ReadLength", "EndOfFile", "AllocationSize", "SubKeys",
        "Values", "Index", "NumberOfLinks", "EaSize", "TotalAllocationUnits", "AvailableAllocationUnits",
        "CallerAvailableAllocationUnits", "ActualAvailableAllocationUnits", "SectorsPerAllocationUnit",
        "BytesPerSector", "MaximumComponentNameLength", "Private Bytes", "Peak Private Bytes", "Working Set",
        "Peak Working Set",
    }
)  # fmt: skip
_GROUPED = re.compile(r"-?\d{1,3}(?:[.,' \u00a0\u202f\u2019]\d{3})+")
_GROUP_MARK = re.compile(r"[.,' \u00a0\u202f\u2019]")


def parse_detail(text: str) -> dict[str, str]:
    """Split Procmon's Detail column into fields. Empty when there is nothing to read."""
    fields: dict[str, str] = {}
    name, start = "", 0
    for match in _FIELD.finditer(text):
        if name in _LAST_FIELD:
            break
        if name == "Command line" and match.group(1) != "Current directory":
            continue  # part of the command line, not a field of its own
        if name:
            fields[name] = text[start : match.start()]
        name, start = match.group(1), match.end()
    if not name:
        return {}
    fields[name] = text[start:]
    if name == "Environment":
        fields[name] = fields[name].replace(";\t", "\n")
    for number in _NUMBERS & fields.keys():
        if ":" in fields[number]:  # QueryNetworkOpenInformationFile: Procmon writes the sizes as dates
            del fields[number]
        elif _GROUPED.fullmatch(fields[number]):
            fields[number] = _GROUP_MARK.sub("", fields[number])
    return fields


def _ticks(clock: str) -> int | None:
    """Time of day in ticks. The format depends on the regional settings of the exporting PC."""
    match = _CLOCK.search(clock)
    if not match:
        return None
    hour, minute, second, fraction, half = match.groups()
    hours = int(hour) % 12 + (12 if half in ("P", "p") else 0) if half else int(hour)
    return ((hours * 60 + int(minute)) * 60 + int(second)) * TICKS_PER_SECOND + int((fraction or "0").ljust(7, "0"))


class _Rows:
    """Numbered rows of the file as {lower-case column: value}. Rows that are cut off or have no PID are skipped."""

    def __init__(self, path: Path):
        self.path = path
        self.columns: list[str] = []
        self.skipped = 0

    def __iter__(self) -> Iterator[tuple[int, dict[str, str]]]:
        self.skipped = 0
        csv.field_size_limit(_MAX_FIELD)
        try:
            with self.path.open(encoding="utf-8-sig", errors="replace", newline="") as stream:
                reader = csv.reader(stream)
                self.columns = [name.strip().lower() for name in next(reader, [])]
                missing = [name for name in _REQUIRED if name not in self.columns]
                if missing:
                    raise InputError(
                        f"{self.path}: not a Procmon PML file, and as CSV it lacks the columns {', '.join(missing)}"
                    )
                for number, values in enumerate(reader, 1):
                    row = dict(zip(self.columns, values))
                    if len(values) >= len(self.columns) and whole_number(row["pid"]) is not None:
                        yield number, row
                    elif values:
                        self.skipped += 1
        except (OSError, csv.Error) as error:
            raise InputError(f"{self.path}: cannot be read as CSV: {error}") from error


class _ProcessTable:
    """Rebuilds process instances from rows. The same PID may belong to several programs in turn."""

    def __init__(self) -> None:
        self.processes: list[Process] = []
        self._owners: dict[int | None, list[int]] = {}  # PID -> its processes, in the order of their first rows
        self._parent_pids: list[int | None] = []
        self._announced: dict[int, tuple[int, str, str, int]] = {}  # PID -> parent, image, command line, row
        self._begun: set[int] = set()  # processes that start within the log

    def owner(self, row: dict[str, str], detail: dict[str, str], order: int) -> int:
        pid = whole_number(row["pid"]) or 0
        name, operation = row["process name"], row["operation"]
        owners = self._owners.setdefault(pid, [])
        index = owners[-1] if owners else None
        if index is not None and (
            self.processes[index].name.lower() != name.lower()
            or pid in self._announced
            or (operation == "Process Start" and index in self._begun)
        ):
            index = None
        if index is None:
            index = self._add(pid, name, row, order)
            owners.append(index)
        process = self.processes[index]
        if operation == "Process Start":
            self._begun.add(index)
            if detail:
                process.command_line = process.command_line or detail.get("Command line", "")
                process.current_directory = detail.get("Current directory", "")
                process.environment = environment(detail.get("Environment", ""))
                if self._parent_pids[index] is None:
                    self._parent_pids[index] = whole_number(detail.get("Parent PID", ""))
        elif operation == "Process Create" and row["result"] == "SUCCESS":
            if (child := whole_number(detail.get("PID", ""))) is not None:
                self._announced[child] = (index, row["path"], detail.get("Command line", ""), order)
        elif operation == "Load Image" and row["path"].rpartition("\\")[2].lower() == name.lower():
            process.image_path = process.image_path or row["path"]
        return index

    def add_unseen(self) -> None:
        """Processes that a row announces and that have no row of their own, because a filter hid them."""
        for pid, (_, image, _, order) in list(self._announced.items()):
            self._add(pid, image.rpartition("\\")[2], {}, order)

    def link_parents(self) -> None:
        """Find the parents that are known only by PID. A child can act before its parent, so this needs all rows."""
        for child, process in enumerate(self.processes):
            if process.parent is None and self._parent_pids[child] != process.pid:  # "Idle" names itself
                process.parent = self._owner_at_birth(child)

    def _owner_at_birth(self, child: int) -> int | None:
        """Who had the parent PID when the child was created. PIDs are used again after a process has ended.

        A process that starts within the log belongs to the last owner before it. Otherwise the parent was
        already running when the log began, so it is the first owner, if that one does not start within the log.
        """
        owners = self._owners.get(self._parent_pids[child], [])
        if child in self._begun and (earlier := bisect_left(owners, child)):
            return owners[earlier - 1]
        return owners[0] if owners and owners[0] not in self._begun else None

    def _add(self, pid: int, name: str, row: dict[str, str], order: int) -> int:
        parent, image, line, _ = self._announced.pop(pid, (None, "", "", 0))
        self._parent_pids.append(whole_number(row.get("parent pid", "")))
        self.processes.append(
            Process(
                pid=pid,
                name=name,
                parent=parent,
                image_path=row.get("image path", "") or image,
                command_line=row.get("command line", "") or line,
                user=row.get("user", ""),
                integrity=row.get("integrity", ""),
                version=row.get("version", ""),
                is_64bit={"64-bit": True, "32-bit": False}.get(row.get("architecture", "")),
                start_time=order,
            )
        )
        return len(self.processes) - 1


def load_overview(path: Path) -> Overview:
    rows, table = _Rows(path), _ProcessTable()
    run = Run(path.name, path, "CSV", table.processes, events=[], targets=[])
    overview = Overview(run)
    first_clock = last_clock = ""
    for owner, row, detail in _owned_rows(rows, table):
        overview.operations[owner, row["operation"]] += 1
        if row["operation"] == "Process Exit":
            overview.exits.setdefault(owner, detail.get(EXIT_STATUS, ""))
        last_clock = row.get("time of day", "")
        first_clock = first_clock or last_clock
    table.add_unseen()
    table.link_parents()
    for owner, _ in overview.operations:
        if (owner, "Process Start") not in overview.operations:
            run.processes[owner].start_time = 0  # older than the log, wherever its first row is
    overview.begin_time, run.end_time = _ticks(first_clock) or 0, _ticks(last_clock) or 0
    if overview.begin_time - run.end_time > _DAY // 2:  # see _check_order()
        run.end_time += _DAY
    operations = {operation for _, operation in overview.operations if not is_sample(operation)}
    run.event_classes = frozenset(event_class(operation, "") for operation in operations)
    if rows.skipped:
        run.warnings.append(f"{counted(rows.skipped, 'incomplete row')} not counted")
    return overview


def _owned_rows(rows: _Rows, table: _ProcessTable) -> Iterator[tuple[int, dict[str, str], dict[str, str]]]:
    """Fill the table of processes. Yields each row with its process, and with its details if the table needs them."""
    for number, row in rows:
        operation = row["operation"]
        if operation == "IRP_MJ_CREATE":
            raise InputError(
                f"{rows.path}: exported with Filter > Enable Advanced Output, which renames all file operations. "
                "Turn it off and export again, or use the PML file."
            )
        detail = parse_detail(row.get("detail", "")) if operation.startswith("Process ") else {}
        yield table.owner(row, detail, number), row, detail


def load_csv(path: Path, selection: Selection) -> Run:
    rows = _Rows(path)
    table = _ProcessTable()
    owners = array("l")
    classes: set[str] = set()
    last_clock = ""
    for owner, row, _ in _owned_rows(rows, table):
        owners.append(owner)
        classes.add(event_class(row["operation"], row["path"]))
        last_clock = row.get("time of day", "")
    columns, skipped = set(rows.columns), rows.skipped
    tid_column = next((name for name in ("tid", "thread id") if name in columns), "")
    table.add_unseen()
    table.link_parents()
    scope = select(table.processes, selection)
    computers = (table.processes[index].environment.get("COMPUTERNAME", "") for index in scope.targets)
    events: list[Event] = []
    run = Run(
        label=path.name,
        source=path,
        format="CSV",
        processes=table.processes,
        events=events,
        targets=scope.targets,
        included=scope.included,
        host=Host(computer=next(filter(None, computers), "")),
        has_threads=bool(tid_column),
        has_details="detail" in columns,
        end_time=_ticks(last_clock) or 0,
        event_classes=frozenset(classes),
    )
    require_target(run, selection)
    cut_listings: set[tuple[int, str]] = set()
    for owner, (number, row) in zip(owners, rows):
        if owner not in scope.members:
            continue
        operation, target, result = row["operation"], row["path"], row["result"]
        detail = parse_detail(row.get("detail", ""))
        reason = background_reason(operation, target, result, detail)
        if reason:
            run.dropped[reason] += 1
            continue
        if _LAST_ENTRY in detail:
            cut_listings.add((owner, listed_folder(target, detail)))
        events.append(
            Event(
                row=number,
                process=owner,
                tid=whole_number(row.get(tid_column, "")) if tid_column else None,
                operation=operation,
                path=target,
                result=result,
                detail=tidy_detail(detail),
                time=_ticks(row.get("time of day", "")) or 0,
            )
        )
    _check_order(run)
    if cut_listings:
        _forget_listings(run, cut_listings)
    if skipped:
        run.warnings.append(f"skipped {counted(skipped, 'incomplete row')}")
    if not tid_column:
        run.warnings.append("no thread IDs (column TID), so the comparison of threads was skipped")
    if not run.has_details:
        run.warnings.append("no Detail column, so details are not compared")
    if "parent pid" not in columns:
        run.warnings.append(
            "no Parent PID column, so child processes are found only through Process Create and Process Start rows"
        )
    return finish(run, selection)


def _forget_listings(run: Run, cut: set[tuple[int, str]]) -> None:
    """Drop the names of directories that Procmon did not write in full: any of them could be a false difference.

    One listing takes several events, and how the names are spread over them is not the same every time.
    So all events of such a directory lose their names, not only the one that was cut.
    """
    for event in run.events:
        if not event.detail or ENTRIES not in event.detail:
            continue
        if (event.process, listed_folder(event.path, event.detail)) in cut:
            event.detail = {name: value for name, value in event.detail.items() if name != ENTRIES}
    run.warnings.append(
        "Procmon exports only the first names of a directory listing, so the names in "
        f"{counted(len(cut), 'larger listing')} are not compared. A PML file has them all."
    )


def _check_order(run: Run) -> None:
    """Procmon exports the rows in time order, and the process table relies on it.

    The time of day may still go back once: at midnight, or when a virtual machine corrects its clock.
    """
    timed = [event for event in run.events if event.time]
    falls = [i for i in range(1, len(timed)) if timed[i].time < timed[i - 1].time]
    if len(falls) > 1:
        raise InputError(f"{run.source}: the rows are not in time order. Export the log again and do not sort it.")
    if falls and timed[falls[0] - 1].time - timed[falls[0]].time > _DAY // 2:
        for event in timed[falls[0] :]:
            event.time += _DAY
    if timed and timed[-1].time - run.end_time > _DAY // 2:
        run.end_time += _DAY
