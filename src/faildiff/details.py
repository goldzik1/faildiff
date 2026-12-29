"""Which events, and which parts of an event, carry meaning when two runs are compared."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping

from .model import CallPath, Event

ENTRIES = "Entries"  # all names of a directory listing
ENTRY_SEPARATOR = "|"  # cannot occur in a Windows file name
EXIT_STATUS = "Exit Status"
LAST_CHANGE = "LastWriteTime"
REMOTE_THREAD = "Thread Create (remote)"

# Fields that list names below the path of the event, one element at a time.
NAME_LISTS = frozenset({(ENTRIES, "QueryDirectory"), ("Name", "RegEnumKey"), ("Name", "RegEnumValue")})

# Different on every run by nature. Most of them would be learned as noise anyway, but with
# one good run there is nothing to learn from.
_VOLATILE = frozenset(
    {
        "CreationTime", "LastAccessTime", LAST_CHANGE, "ChangeTime", "VolumeCreationTime", "AllocationSize",
        "IndexNumber", "Index", "Offset", "EndingOffset", "PID", "Parent PID", "Thread ID", "Image Base", "Image Size",
        "User Time", "Kernel Time", "Context Switches", "Private Bytes", "Peak Private Bytes", "Working Set",
        "Peak Working Set", "seqnum", "connid", "startime", "endtime", "mss", "sackopt", "tsopt", "wsopt", "rcvwin",
        "rcvwinscale", "sndwinscale", "TotalAllocationUnits", "AvailableAllocationUnits",
        "CallerAvailableAllocationUnits", "ActualAvailableAllocationUnits", "TitleIndex", "MaxNameLen",
        "MaxValueNameLen", "MaxValueDataLen", "MaxClassLen", "ClassOffset", "ClassLength", "HandleTags", "UserFlags",
        "Arg1", "Arg2", "Arg3", "Arg4", "MDL", "Priority", "I/O Flags", "NumberOfLinks", "Wow64Flags", "ObjectId",
        "FileInformationClass", "Filter",
    }
)  # fmt: skip

# What the system answered. The rest of Detail is what the program asked for.
_ANSWERS = frozenset(
    {
        "Type", "Data", "Name", "SubKeys", "Values", "OpenResult", "EndOfFile", "FileAttributes", "Directory",
        "DeletePending", "Entries", "Granted Access", "ReparseTag", "EaSize", "Exit Status", "FileSystemName",
        "FileSystemAttributes", "VolumeSerialNumber", "VolumeLabel", "SupportsObjects", "MaximumComponentNameLength",
        "SectorsPerAllocationUnit", "BytesPerSector", "DeviceType", "Characteristics",
    }
)  # fmt: skip
_WRITING = ("RegSet", "Set", "Write", "Process Create", "Thread Create")
# For other operations the program chooses the value of these fields.
_ANSWERS_OF_ONE_OPERATION = frozenset(
    {
        ("ReadFile", "Length"),  # bytes that were there to read; Procmon keeps this number, not the one asked for
        ("RegCreateKey", "Disposition"),  # the key was there, or Windows had to create it
        ("QueryAttributeTagFile", "Attributes"),
    }
)

# The parameter that decides what is being asked. Without it one path would mix unrelated requests.
_QUALIFIERS = {
    "DeviceIoControl": "Control",
    "FileSystemControl": "Control",
    "RegQueryKey": "Query",
    "RegSetInfoKey": "KeySetInformationClass",
}


def needs_detail(operation: str) -> bool:
    """True when an event cannot be identified without Detail. QueryDirectory keeps the search pattern there."""
    return operation in _QUALIFIERS or operation == "QueryDirectory"


def operation_of(event: Event) -> str:
    """The operation together with the parameter that defines it."""
    qualifier = _QUALIFIERS.get(event.operation)
    value = event.detail.get(qualifier) if qualifier and event.detail else None
    return f"{event.operation} ({value})" if value else event.operation


def listed_folder(path: str, detail: Mapping[str, str] | None) -> str:
    """The folder of a QueryDirectory event, in lower case. The path can end with the search pattern."""
    return path.lower().removesuffix("\\" + (detail or {}).get("Filter", "").lower())


def compared_fields(event: Event) -> Mapping[str, str]:
    """Fields of Detail that may differ between runs for a reason."""
    detail = event.detail
    if not detail or event.operation == "Process Start":  # its fields are conditions of the run, see conditions.py
        return {}
    skipped = _QUALIFIERS.get(event.operation)
    # The length matters only for file content; elsewhere it repeats the data or is a buffer size.
    lengths = event.operation in ("ReadFile", "WriteFile")
    return {
        name: value
        for name, value in detail.items()
        if name not in _VOLATILE and name != skipped and (name != "Length" or lengths)
    }


def is_answer(operation: str, field: str) -> bool:
    """True when the value came from the system, False when the program chose it."""
    if (operation, field) in _ANSWERS_OF_ONE_OPERATION:
        return True
    return field in _ANSWERS and not operation.startswith(_WRITING)


# These follow from another event or say only that something ended. They help to align threads
# but would list every difference twice. TCP Reconnect is here only when the server was slow, see
# Prepared.request_at().
_ECHOES = frozenset({"RegCloseKey", "CloseFile", "Thread Exit", "Process Start", "TCP Reconnect"})


def is_compared(operation: str, path: str, *, of_target: bool) -> bool:
    """False for events that are never a difference on their own."""
    if operation in _ECHOES or (operation == "Thread Create" and not path):
        return False
    return not (of_target and operation == "Process Exit")  # shown separately as the end of the run


# Windows does this around every program start, on a thread of the program. It depends on what ran
# before and on caches, so a first start looks different from a second one.
_BOOKKEEPING = re.compile(
    r"\\prefetch\\[^\\]*\.pf$|\\appcompatflags(?:\\|$)|\\apppatch(?:\\|$)|\\windows\\appcompat(?:\\|$)"
    r"|\\sdbupdates(?:\\|$)|\\apphelp\.dll$|\\services\\bam(?:\\|$)",
    re.IGNORECASE,
)


def is_bookkeeping(path: str, caller: CallPath) -> bool:
    """Prefetch, application compatibility and activity records of Windows itself."""
    return _BOOKKEEPING.search(path) is not None or "apphelp.dll" in caller.via


def is_network(operation: str) -> bool:
    return operation.startswith(("TCP ", "UDP "))


def is_sample(operation: str) -> bool:
    """A record that Process Monitor makes of every process from time to time, also of one that does nothing."""
    return operation.endswith(("Profiling", "Statistics", "Defined"))


def event_class(operation: str, path: str) -> str:
    """The Procmon toolbar button that records this operation."""
    if operation.startswith("Reg"):
        return "registry"
    if is_network(operation):
        return "network"
    if operation.startswith(("Process ", "Thread ", "Load Image")):
        return "process"
    return "pipe" if path.lower().startswith(("\\device\\namedpipe", "\\device\\mailslot")) else "file"


# Statuses that end a request successfully. Procmon shows the lock states for CreateFileMapping.
_SUCCEEDED = frozenset({"SUCCESS", "FILE LOCKED WITH ONLY READERS", "FILE LOCKED WITH WRITERS"})

# Statuses of one step inside a request. They depend on buffer sizes and on timing.
_INTERMEDIATE = frozenset(
    {
        "", "REPARSE", "REPARSE GLOBAL", "BUFFER OVERFLOW", "BUFFER TOO SMALL", "INFO LENGTH MISMATCH",
        "NO MORE ENTRIES", "NO MORE FILES", "NO MORE MATCHES", "MORE ENTRIES", "PREDEFINED HANDLE", "NOTIFY CLEANUP",
        "NOTIFY ENUM DIR", "OPLOCK NOT GRANTED", "OPLOCK HANDLE CLOSED", "OPLOCK BREAK IN PROGRESS",
        "OPLOCK SWITCHED TO NEW HANDLE", "CANNOT BREAK OPLOCK", "WAIT FOR OPLOCK", "CANCELLED",
    }
)  # fmt: skip

NOT_THERE = frozenset({"NAME NOT FOUND", "PATH NOT FOUND", "NO SUCH FILE", "NAME INVALID"})

# Errors that working programs run into all the time and handle.
_ROUTINE_ERRORS = frozenset(
    {
        "NAME COLLISION", "IS DIRECTORY", "END OF FILE", "INVALID PARAMETER", "INVALID DEVICE REQUEST",
        "NO EAS ON FILE", "NOT REPARSE POINT", "OBJECTID NOT FOUND", "NOT SUPPORTED",
    }
)  # fmt: skip
_CONTROL_REQUESTS = ("FileSystemControl", "DeviceIoControl", "Query", "RegQuery", "RegEnum")

# Windows looks for these next to a program or a DLL and normally does not find them.
_OPTIONAL_FILES = (".mui", ".local", ".manifest", ".config", ".pdb")


def outcome(result: str) -> str:
    """How a request ended: "SUCCESS", an error, or "" when the status does not say.

    Used only to weigh a difference. The Result column itself is always compared and
    shown exactly as recorded.
    """
    if result in _SUCCEEDED:
        return "SUCCESS"
    return "" if result in _INTERMEDIATE else result


def is_failure(operation: str, path: str, results: Collection[str]) -> bool:
    """A request that never succeeded, for a reason that working programs do not meet all the time."""
    ends = {outcome(result) for result in results}
    if not ends or ends & {"", "SUCCESS"} or ends <= _ROUTINE_ERRORS:
        return False
    if ends <= NOT_THERE:
        return operation in ("CreateFile", "QueryOpen") and not path.lower().endswith(_OPTIONAL_FILES)
    return operation == "QueryOpen" or not operation.startswith(_CONTROL_REQUESTS)
