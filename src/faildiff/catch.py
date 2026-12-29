"""Record runs of a program until one of them fails: for failures that come only now and then."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .endings import describe_exit
from .record import Recording, is_script

ENOUGH = 3  # good runs, without which nothing can be rated
_KEPT_GOOD, _KEPT_BAD = 5, 3  # logs. Hundreds of runs can come before the failure, and each log can have 100 MB.
_SPECIAL = re.compile('["\u201c\u201d\u201e$%`\r\n\t]')  # in PowerShell or cmd, even between quotation marks


@dataclass(slots=True)
class Caught:
    """The logs that were kept, in the order of the runs."""

    good: list[Path] = field(default_factory=list)
    bad: list[Path] = field(default_factory=list)
    runs: int = 0
    program: str = ""  # its full path


def catch(folder: Path, record: Callable[[Path], Recording], *, most: int, tell: Callable[[str], None]) -> Caught:
    """Go on until there are a bad run, a good one after it and enough good ones, or until `most` runs were made.

    `record` makes one recording. A run is good if the program ends with exit code 0. A good run after the failure
    shows that this was not the beginning of something else, such as an update.

    The very first run is seldom like the next ones, because it fills caches and creates files that they find. If it
    is a good one, its log is used only when there are not enough others.
    """
    caught, has_recovered = Caught(), False
    first: list[Path] = []
    while caught.runs < most and not (has_recovered and len(caught.good) >= ENOUGH):
        caught.runs += 1
        log = folder / "run.pml"  # until it is known how the run ends
        run = record(log)
        caught.program = run.program
        ending = "still running" if run.exit_code is None else describe_exit(str(run.exit_code))
        if not run.is_complete:
            log.unlink()
            tell(f"run {caught.runs}: {ending}, but the log lacks events and is not used")
            continue
        is_good = run.exit_code == 0
        kept = caught.bad if not is_good else caught.good if caught.runs > 1 else first
        kept.append(log.rename(folder / f"{'good' if is_good else 'bad'}{caught.runs}.pml"))
        tell(f"run {caught.runs}: {ending}, {run.events:,} events, {kept[-1].name}")
        if is_good and not caught.bad and len(kept) > _KEPT_GOOD:
            kept.pop(0).unlink()
        elif not is_good and len(kept) > _KEPT_BAD:
            kept.pop().unlink()
        has_recovered |= is_good and bool(caught.bad)
        if run.exit_code is None:
            break  # the program is still there, and it would disturb the next run
    if len(caught.good) < ENOUGH:
        caught.good[:0] = first
    else:
        for log in first:
            log.unlink()
    return caught


def pattern_of(program: str, arguments: Sequence[str]) -> str:
    """For --process: only this command, and not other processes of the same program that happen to run.

    The path of the program is between quotation marks, and so is the whole command when cmd.exe gets it. "?" stands
    for them, and for all that a shell would change.
    """
    command = f'{program}" {subprocess.list2cmdline(arguments)}'.rstrip()
    return f"*{_SPECIAL.sub('?', command)}{'?' if is_script(program) else ''}"
