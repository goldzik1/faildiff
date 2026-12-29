"""Record runs of a program until it fails: for failures that come only now and then."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from .endings import describe_exit
from .record import Recording, is_script

ENOUGH = 3  # good runs, without which nothing can be rated
MOST_FAILURES = 3  # to wait for, because more bad logs are not kept
_KEPT_GOOD = 5  # logs of good runs in a row. There can be hundreds before a failure, and each can have 100 MB.
_SPECIAL = re.compile('["\u201c\u201d\u201e$%`\r\n\t]')  # in PowerShell or cmd, even between quotation marks


@dataclass(slots=True)
class Caught:
    """The logs that were kept, in the order of the runs."""

    good: list[Path] = field(default_factory=list)
    bad: list[Path] = field(default_factory=list)
    runs: int = 0
    program: str = ""  # its full path


def catch(
    folder: Path, record: Callable[[Path], Recording], *, failures: int, most: int, tell: Callable[[str], None]
) -> Caught:
    """Go on until there are `failures` bad runs, a good one after them and enough good ones, or `most` runs in all.

    `record` makes one recording. A run is good if the program ends with exit code 0. A good run after the failure
    shows that this was not the beginning of something else, such as an update.

    Of many good runs in a row only the last ones are kept, and the first one after a failure. The good runs next to a
    failure say most, because everything else had the least time to change.

    The very first run is seldom like the next ones, because it fills caches and creates files that they find. If it
    is a good one, its log is used only when there are not enough others.

    Ctrl+C ends the hunt. What there is until then is used if it can be compared.
    """
    caught = Caught()
    first: list[Path] = []
    settled = 0  # good logs that stay: those before the last failure and the next one after it, which has to come
    while caught.runs < most and (len(caught.bad) < failures or len(caught.good) < max(settled, ENOUGH)):
        caught.runs += 1
        log = folder / "run.pml"  # until it is known how the run ends
        try:
            run = record(log)
        except KeyboardInterrupt:
            if not caught.bad or not caught.good + first:
                raise
            tell(f"run {caught.runs}: interrupted, so its log is not used")
            with suppress(OSError):  # when Process Monitor did not answer, it can still have the log open
                log.unlink()
            break
        caught.program = run.program
        ending = "still running" if run.exit_code is None else describe_exit(str(run.exit_code))
        if not run.is_complete:
            log.unlink()
            tell(f"run {caught.runs}: {ending}, but the log lacks events and is not used")
        else:
            is_good = run.exit_code == 0
            kept = caught.bad if not is_good else caught.good if caught.runs > 1 else first
            kept.append(log.rename(folder / f"{'good' if is_good else 'bad'}{caught.runs}.pml"))
            tell(f"run {caught.runs}: {ending}, {run.events:,} events, {kept[-1].name}")
            if not is_good:
                settled = len(caught.good) + 1
                if len(caught.bad) > MOST_FAILURES:
                    caught.bad.pop().unlink()
            elif len(caught.good) > settled + _KEPT_GOOD:
                caught.good.pop(settled).unlink()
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
