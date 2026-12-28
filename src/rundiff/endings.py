"""How the program ended in each run."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .details import EXIT_STATUS
from .model import TICKS_PER_SECOND, Run, whole_number

_SILENCE = 5  # seconds without any event before it is worth mentioning

# Exit codes that say why the process ended.
_MEANINGS = {
    1223: "often: the administrator prompt was declined",
    0xC0000005: "access violation",
    0xC000001D: "illegal instruction",
    0xC0000017: "not enough memory",
    0xC000007B: "invalid image format, often a 32-bit and 64-bit mix",
    0xC00000FD: "stack overflow",
    0xC0000135: "DLL not found",
    0xC0000138: "ordinal not found in a DLL",
    0xC0000139: "entry point not found in a DLL",
    0xC000013A: "ended with Ctrl+C",
    0xC0000142: "DLL initialization failed",
    0xC0000374: "heap corruption",
    0xC0000409: "fail-fast, for example abort() or a stack buffer overrun",
    0xC000042C: "administrator rights required",
    0xC06D007E: "delay-loaded DLL not found",
    0xE0434352: "unhandled .NET exception",
    0xE06D7363: "unhandled C++ exception",
}
_FIRST_STATUS = 0x4000_0000  # larger codes are NTSTATUS or exception codes, usually written in hex


@dataclass(frozen=True, slots=True)
class Ending:
    label: str
    has_exited: bool
    status: str  # as recorded, "" when unknown
    text: str


def endings_of(run: Run) -> list[Ending]:
    """One ending for each start of the program, oldest first."""
    exits = {event.process: event for event in reversed(run.events) if event.operation == "Process Exit"}
    found = []
    for number, target in enumerate(run.targets, 1):
        label = run.label if len(run.targets) == 1 else f"{run.label}, start {number}"
        if event := exits.get(target):
            status = (event.detail or {}).get(EXIT_STATUS, "")
            found.append(Ending(label, True, status, describe_exit(status)))
        else:
            found.append(Ending(label, False, "", f"no exit in the log, {_last_sign(run, target)}"))
    return found


def other_ending(good: Sequence[Run], bad: Sequence[Run]) -> str:
    """How the bad runs end, and how the good ones do. Empty unless the good runs agree and no bad run is like them."""
    groups = [[endings_of(run) for run in runs] for runs in (good, bad)]
    has_codes = all(end.status or not end.has_exited for runs in groups for ends in runs for end in ends)
    usual, *others = ([_in_short(end, has_codes) for end in ends] for ends in groups[0])
    unusual = [[_in_short(end, has_codes) for end in ends] for ends in groups[1]]
    if any(set(ends) != set(usual) for ends in others) or any(set(ends) == set(usual) for ends in unusual):
        return ""
    # A program can start several times. The start that ends in another way tells the most.
    odd = dict.fromkeys(next((end for end in ends if end not in usual), ends[0]) for ends in unusual)
    return f"{' or '.join(odd)} instead of {next((end for end in usual if end not in odd), usual[0])}"


def _in_short(ending: Ending, has_codes: bool) -> str:
    if not ending.has_exited:
        return "no exit in the log"
    return describe_exit(ending.status) if has_codes else "an exit"


def describe_exit(status: str) -> str:
    number = whole_number(status)
    if number is None:
        return "exited, code not recorded"
    code = number & 0xFFFF_FFFF
    meaning = _MEANINGS.get(code)
    return f"exit code {f'0x{code:08X}' if code >= _FIRST_STATUS else code}" + (f" ({meaning})" if meaning else "")


def _last_sign(run: Run, target: int) -> str:
    events = [event for event in run.events if event.process == target]
    silence = (run.end_time - events[-1].time) / TICKS_PER_SECOND if events else 0
    is_silent = silence >= _SILENCE
    text = f"silent for the last {silence:.0f} s of the capture" if is_silent else "active until the capture ended"
    waiting = next((event for event in reversed(events) if not event.result), None)
    return text + (f", still waiting for {waiting.operation} {waiting.path}" if waiting else "")
