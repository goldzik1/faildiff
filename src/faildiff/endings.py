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
    has_exited: bool | None  # None when the log has no process events at all
    status: str  # as recorded, "" when unknown
    text: str
    waiting: int | None = None  # position of the request that a program without an exit still waits for
    is_background: bool = False  # a copy of the program that was already running and did not end either

    @property
    def is_known(self) -> bool:
        """False when the log does not say with which code the program ended, or whether it did."""
        return bool(self.status) or self.has_exited is False


def endings_of(run: Run) -> list[Ending]:
    """One ending for each start of a program that the user named."""
    targets = set(run.targets)
    exits: dict[int, str] = {}  # process -> recorded status
    last: dict[int, int] = {}  # process -> time of its last event
    waiting: dict[int, int] = {}  # process -> position of its last request without an answer
    for position, event in enumerate(run.events):
        if event.process in targets:
            last[event.process] = event.time
            if not event.result:
                waiting[event.process] = position
            if event.operation == "Process Exit":
                exits.setdefault(event.process, (event.detail or {}).get(EXIT_STATUS, ""))
    found = []
    for target in run.targets:
        if target in exits:
            found.append(Ending(True, exits[target], describe_exit(exits[target])))
        elif "process" not in run.event_classes:
            found.append(Ending(None, "", "unknown, the log has no process events", waiting.get(target)))
        else:
            silence = run.end_time - last.get(target, run.end_time)
            text = f"no exit in the log, {_last_sign(silence)}"
            found.append(Ending(False, "", text, waiting.get(target), is_background=target in run.copies))
    return found


def other_ending(good: Sequence[Sequence[Ending]], bad: Sequence[Sequence[Ending]]) -> str:
    """How the bad runs end, and how the good ones do. Empty unless the good runs agree and no bad run is like them.

    A good log that ends before the program does cannot tell how the program ends, and one without process events
    tells nothing at all.
    """
    good, bad = ([[end for end in ends if not end.is_background] for ends in runs] for runs in (good, bad))
    good = [ends for ends in good if all(end.has_exited is not None for end in ends)]
    if not good or any(end.has_exited is None for ends in bad for end in ends):
        return ""
    has_codes = all(end.is_known for ends in (*good, *bad) for end in ends)
    finished = [ends for ends in good if all(end.has_exited for end in ends)]
    usual, *others = ([_in_short(end, has_codes) for end in ends] for ends in finished or good)
    known = [{_in_short(end, has_codes) for end in ends} for ends in good]
    unusual = [[_in_short(end, has_codes) for end in ends] for ends in bad]
    if any(set(ends) != set(usual) for ends in others) or any(set(ends) in known for ends in unusual):
        return ""
    # A program can start several times. The start that ends in another way tells the most.
    odd = dict.fromkeys(next((end for end in ends if end not in usual), ends[0]) for ends in unusual)
    return f"{' or '.join(odd)} instead of {next((end for end in usual if end not in odd), usual[0])}"


def _in_short(ending: Ending, has_codes: bool) -> str:
    if not ending.has_exited:
        return "no exit in the log"
    return describe_exit(ending.status) if has_codes else "an exit"


def describe_exit(status: str) -> str:
    """The exit code and what it means, where that is known."""
    meaning = _MEANINGS.get((whole_number(status) or 0) & 0xFFFF_FFFF)
    return exit_code(status) + (f" ({meaning})" if meaning else "")


def exit_code(status: str) -> str:
    number = whole_number(status)
    if number is None:
        return "exited, code not recorded"
    code = number & 0xFFFF_FFFF
    return f"exit code {f'0x{code:08X}' if code >= _FIRST_STATUS else code}"


def _last_sign(silence: int) -> str:
    """`silence` is the time without any event of the program before the log ends."""
    seconds = silence / TICKS_PER_SECOND
    return (
        f"silent for the last {seconds:.0f} s of the capture"
        if seconds >= _SILENCE
        else "active until the capture ended"
    )
