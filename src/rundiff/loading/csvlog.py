"""Read a CSV file exported from Procmon.

CSV is the fallback format: no stack traces, no thread ID unless the user added the
column, and only the rows that the active filter showed.
"""

from __future__ import annotations

import csv
import re
from array import array
from collections.abc import Iterator
from pathlib import Path

from ..details import event_class
from ..model import TICKS_PER_SECOND, Event, InputError, Process, Run, counted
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
_ENVIRONMENT_BREAK = re.compile(r"\s*;\t")
_CLOCK = re.compile(r"(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d{1,7}))?\s*([AaPp])?")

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
        fields[name] = "\n".join(_ENVIRONMENT_BREAK.split(fields[name]))
    for number in _NUMBERS & fields.keys():
        if _GROUPED.fullmatch(fields[number]):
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


def _number(text: str) -> int | None:
    text = text.strip()
    return int(text) if text.isascii() and text.isdigit() and len(text) < 19 else None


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
                        f"{self.path.name}: not a Procmon PML file, "
                        f"and as CSV it lacks the columns {', '.join(missing)}"
                    )
                for number, values in enumerate(reader, 1):
                    row = dict(zip(self.columns, values))
                    if len(values) >= len(self.columns) and _number(row["pid"]) is not None:
                        yield number, row
                    elif values:
                        self.skipped += 1
        except (OSError, csv.Error) as error:
            raise InputError(f"{self.path.name}: cannot be read as CSV: {error}") from error


class _ProcessTable:
    """Rebuilds process instances from rows. The same PID may belong to several programs in turn."""

    def __init__(self) -> None:
        self.processes: list[Process] = []
        self._live: dict[int, int] = {}
        self._announced: dict[int, tuple[int, str, str]] = {}
        self._begun: set[int] = set()

    def owner(self, row: dict[str, str], detail: dict[str, str], order: int) -> int:
        pid = _number(row["pid"]) or 0
        name, operation = row["process name"], row["operation"]
        index = self._live.get(pid)
        if index is not None and (
            self.processes[index].name.lower() != name.lower()
            or pid in self._announced
            or (operation == "Process Start" and index in self._begun)
        ):
            index = None
        if index is None:
            index = self._add(pid, name, row, order)
        process = self.processes[index]
        if operation == "Process Start":
            self._begun.add(index)
            if detail:
                process.command_line = process.command_line or detail.get("Command line", "")
                process.current_directory = detail.get("Current directory", "")
                process.environment = environment(detail.get("Environment", ""))
                if process.parent is None:
                    process.parent = self._live.get(_number(detail.get("Parent PID", "")) or -1)
        elif operation == "Process Create" and detail and _number(detail.get("PID", "")) is not None:
            self._announced[int(detail["PID"])] = (index, row["path"], detail.get("Command line", ""))
        elif operation == "Load Image" and row["path"].rpartition("\\")[2].lower() == name.lower():
            process.image_path = process.image_path or row["path"]
        return index

    def _add(self, pid: int, name: str, row: dict[str, str], order: int) -> int:
        parent, image, line = self._announced.pop(pid, (None, "", ""))
        if parent is None:
            parent = self._live.get(_number(row.get("parent pid", "")) or -1)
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
        self._live[pid] = len(self.processes) - 1
        return self._live[pid]


def load_csv(path: Path, selection: Selection) -> Run:
    rows = _Rows(path)
    table = _ProcessTable()
    owners = array("l")
    classes: set[str] = set()
    last_clock = ""
    for number, row in rows:
        operation = row["operation"]
        if operation == "IRP_MJ_CREATE":
            raise InputError(
                f"{path.name}: exported with Filter > Enable Advanced Output, which renames all file operations. "
                "Turn it off and export again, or use the PML file."
            )
        interesting = operation.startswith("Process ")
        owners.append(table.owner(row, parse_detail(row.get("detail", "")) if interesting else {}, number))
        classes.add(event_class(operation, row["path"]))
        last_clock = row.get("time of day", "")
    columns, skipped = set(rows.columns), rows.skipped
    tid_column = next((name for name in ("tid", "thread id") if name in columns), "")
    scope = select(table.processes, selection)
    run = Run(
        label=path.name,
        source=path,
        format="CSV",
        processes=table.processes,
        events=[],
        targets=scope.targets,
        included=scope.included,
        has_threads=bool(tid_column),
        has_stacks=False,
        total_events=len(owners),
        end_time=_ticks(last_clock) or 0,
        event_classes=frozenset(classes),
    )
    require_target(run, selection, [p.name for p in table.processes])
    for owner, (number, row) in zip(owners, rows):
        if owner not in scope.members:
            continue
        operation, target, result = row["operation"], row["path"], row["result"]
        detail = parse_detail(row.get("detail", ""))
        reason = background_reason(operation, target, result, detail)
        if reason:
            run.dropped[reason] += 1
            continue
        run.events.append(
            Event(
                row=number,
                process=owner,
                tid=_number(row.get(tid_column, "")) if tid_column else None,
                operation=operation,
                path=target,
                result=result,
                detail=tidy_detail(detail),
                time=_ticks(row.get("time of day", "")) or 0,
            )
        )
    _restore_order(run)
    if skipped:
        run.warnings.append(f"{run.label}: skipped {counted(skipped, 'incomplete row')}")
    if not tid_column:
        run.warnings.append(f"{run.label}: no TID column, so threads are not compared for this log")
    if "detail" not in columns:
        run.warnings.append(f"{run.label}: no Detail column, so details are not compared for this log")
    if "parent pid" not in columns:
        run.warnings.append(
            f"{run.label}: no Parent PID column; child processes are found only through "
            "Process Create and Process Start rows"
        )
    return finish(run, selection)


def _restore_order(run: Run) -> None:
    """Rows are normally in time order, but the file may have been sorted by another column since."""
    times = [event.time for event in run.events]
    falls = [i for i in range(1, len(times)) if times[i] < times[i - 1]]
    if not falls:
        return
    half_day = 12 * 3600 * TICKS_PER_SECOND
    if len(falls) == 1 and times[falls[0] - 1] - times[falls[0]] > half_day:
        for event in run.events[falls[0] :]:  # the capture ran past midnight
            event.time += 2 * half_day
        run.end_time += 2 * half_day
        return
    if all(times):
        run.events.sort(key=lambda event: event.time)
        run.warnings.append(f"{run.label}: rows were not in time order and have been sorted by time")
