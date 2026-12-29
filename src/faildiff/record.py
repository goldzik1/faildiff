"""Record one run with Process Monitor.

record.ps1 does the work and can be used without Python, too. This module hands over what the user typed, unchanged,
and shows what the script answers.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .endings import describe_exit
from .model import InputError
from .report.terminal import safe
from .scope import RECORDER

DOWNLOAD = "https://learn.microsoft.com/sysinternals/downloads/procmon"
FOLDER_VARIABLE = "FAILDIFF_PROCMON"
SCRIPT = Path(__file__).with_name("record.ps1")

# Nothing that the user typed is in this text, because PowerShell reads quotation marks, blanks and $ in its own way.
# The answer goes to a file. The recorded program writes to the console as well, and in a pipe PowerShell loses all
# letters that the code page of the console lacks. The modules are loaded first and by hand: whoever starts faildiff
# in PowerShell 7 hands on a list of folders in which Windows PowerShell finds modules that it cannot use.
_COMMAND = rf"""
$folders = $env:PSModulePath
$env:PSModulePath = $PSHOME + '\Modules'
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility
$env:PSModulePath = $folders
$request = ConvertFrom-Json $env:{RECORDER}
Remove-Item Env:\{RECORDER}
$options = @{{}}
$request.options.PSObject.Properties | ForEach-Object {{ $options[$_.Name] = $_.Value }}
$answer = @{{ log = $null; problem = $null }}
try {{
    $answer.log = & $request.script @options -WarningVariable warnings -WarningAction SilentlyContinue
}} catch {{
    $answer.problem = [string] $_
}} finally {{
    $answer.warnings = @(foreach ($warning in $warnings) {{ [string] $warning }})
    $answer | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath $request.answer
}}
"""


@dataclass(frozen=True, slots=True)
class Recording:
    log: Path
    events: int
    megabytes: float
    program: str  # its full path, "" when the user has started it
    exit_code: int | None  # None: not known, for example because the program is still running
    is_complete: bool  # no event is missing, as far as Process Monitor says


def record(
    log: Path, procmon: str | None, program: Sequence[str], *, directory: Path, timeout: int | None, settle: int | None
) -> Recording:
    """`program` is its name and its arguments. If it is empty, the user starts the program and presses Enter after it.

    None stands for the default of the script.
    """
    if sys.platform != "win32":
        raise InputError("Process Monitor runs on Windows only, so faildiff cannot record on this system")
    if not (procmon := procmon or os.environ.get(FOLDER_VARIABLE)):
        raise InputError(
            f"recording needs Process Monitor. Download it from {DOWNLOAD}, unpack it and name the folder with "
            f"--procmon or in the environment variable {FOLDER_VARIABLE}. Read its licence first, because faildiff "
            "accepts it for you."
        )
    if not is_administrator():
        raise InputError("recording needs administrator rights, so open a console as administrator and record there")
    options: dict[str, Any] = {
        "Procmon": str(Path(procmon).absolute()),
        "Log": str(log.absolute()),
        "WorkingDirectory": str(directory.absolute()),
    }
    if program:
        name, *arguments = program
        # PowerShell looks for a bare name in PATH only, and it cannot always start in the current folder.
        options["Program"] = name if Path(name).name == name else str(Path(name).absolute())
        options["Arguments"] = [subprocess.list2cmdline(arguments)]
    options |= {name: value for name, value in (("Timeout", timeout), ("Settle", settle)) if value is not None}
    done = _run_script(options)
    is_complete = done["Complete"] is not False  # it is None when Process Monitor does not say it
    return Recording(log, done["Events"], done["MB"], done["Program"], done["ExitCode"], is_complete)


def is_script(program: str) -> bool:
    """Windows runs such a file with cmd.exe."""
    return program.lower().endswith((".bat", ".cmd"))


def is_administrator() -> bool:
    if sys.platform != "win32":
        return False
    import ctypes

    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def _run_script(options: dict[str, Any]) -> dict[str, Any]:
    """What the script says about the log. Its warnings are shown at once, and an error is raised."""
    powershell = Path(os.environ["SYSTEMROOT"], r"System32\WindowsPowerShell\v1.0\powershell.exe")
    with tempfile.TemporaryDirectory(prefix="faildiff-", ignore_cleanup_errors=True) as folder:
        file = Path(folder, "answer.json")
        request = {"script": str(SCRIPT), "answer": str(file), "options": options}
        # Ctrl+C reaches the script as well, and before it stops it ends the recording. Here it only gets noticed.
        presses: list[int] = []
        before = signal.signal(signal.SIGINT, lambda number, _: presses.append(number))
        try:
            # Not with `env`: os.environ has all names in capitals, and the recorded program would get them like that.
            os.environ[RECORDER] = json.dumps(request, ensure_ascii=False)
            command = [str(powershell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", _COMMAND]
            status = subprocess.run(command, check=False).returncode
        except (OSError, ValueError) as error:  # ValueError: the arguments are too long
            raise InputError(f"cannot start Windows PowerShell: {error}") from error
        finally:
            signal.signal(signal.SIGINT, before)
            os.environ.pop(RECORDER, None)
        answer = json.loads(file.read_text("utf-8-sig")) if file.exists() else {}
    if presses:
        print(file=sys.stderr)  # the cursor can still be behind a question
    elif not answer:
        raise InputError(f"Windows PowerShell ended without an answer, {describe_exit(str(status))}")
    for warning in answer.get("warnings", ()):
        print(f"Warning: {safe(warning)}", file=sys.stderr)
    if answer.get("problem"):
        raise InputError(answer["problem"])
    if not answer.get("log"):
        raise KeyboardInterrupt
    log: dict[str, Any] = answer["log"]
    return log


def summary_of(recording: Recording) -> str:
    """What was recorded, and what to do next."""
    program = Path(recording.program).name
    text = f"{recording.log}: {recording.events:,} events, {recording.megabytes} MB"
    if recording.exit_code is not None:
        text += f", {program} ended with {describe_exit(str(recording.exit_code))}"
    if not recording.is_complete:
        return safe(text) + "\n"
    if is_script(program):
        program = f"*{program}*"  # the process is cmd.exe, and its command line has the name of the file
    logs = [str(recording.log.with_name(f"{kind}*.pml")) for kind in ("good", "bad")]
    command = ["faildiff", "compare", "--good", logs[0], "--bad", logs[1], "--process", program or "NAME"]
    return (
        f"{safe(text)}\n"
        "Record at least three good runs and, if you can, two bad ones, alternating. Then compare them:\n"
        f"  {safe(subprocess.list2cmdline(command))}\n"
    )
