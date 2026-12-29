"""A folder with the stand-ins for Process Monitor, see fakeprocmon.py. Nothing is recorded there."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import fakeprocmon
from programs import acme
from synth import play

ROOT = Path(__file__).parents[1]
SCRIPT = Path("src", "faildiff", "record.ps1")
FOR_ANYBODY = ("#Requires -RunAsAdministrator\n", "")

# `faildiff` as if by an administrator. The first argument is the copy of the script. The process that runs the tests
# can have a mark that makes it and all programs below it deaf to Ctrl+C.
_COMMAND = """\
import ctypes, sys
from pathlib import Path
from faildiff import cli, record
ctypes.windll.kernel32.SetConsoleCtrlHandler(None, False)
record.SCRIPT = Path(sys.argv.pop(1))
record.is_administrator = lambda: True
sys.exit(cli.main())
"""


def changed(script: Path, *changes: tuple[str, str]) -> str:
    text = script.read_text("ascii")
    for old, new in changes:
        assert text.count(old) == 1
        text = text.replace(old, new)
    return text


def powershell(command: str, folder: Path) -> subprocess.CompletedProcess[str]:
    command = f"Set-Location -LiteralPath '{folder}'; {command}"  # it does not start in a folder with brackets
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=120,
        env=os.environ | {"PYTHONPATH": str(folder)}, cwd=folder,
    )  # fmt: skip


class Desk:
    """A folder with both stand-ins and a copy of the script."""

    def __init__(self, folder: Path):
        folder.mkdir()
        self.folder = folder
        self.calls = folder / "calls.txt"
        self.log = folder / "good1.pml"
        (folder / "log.pml").write_bytes(play(acme, 1).to_bytes())
        python = Path(sys.executable)
        self.console = folder / "procmonc64.cmd"
        self.console.write_text(f'@"{python}" -I -S -B "{fakeprocmon.__file__}" "%~dp0." %*\n', "utf-8")
        # A program without a window that takes options with a slash: Python that never gets to its own ones.
        self.window = python.with_name("pythonw.exe")
        (folder / "sitecustomize.py").write_text(
            "import os, sys\nfrom pathlib import Path\n"
            "if any(argument.startswith('/') for argument in sys.orig_argv):\n"
            f"    sys.path.append({str(Path(__file__).parent)!r})\n    import fakeprocmon\n"
            f"    os._exit(fakeprocmon.main(Path({str(folder)!r}), sys.orig_argv[1:]))\n",
            "utf-8",
        )
        self.script = folder / SCRIPT
        self.script.parent.mkdir(parents=True)
        shorter = ("$Settle = 2", "$Settle = 0"), ("Start-Sleep -Seconds 1", "Start-Sleep -Seconds 0")
        self.script.write_text(changed(ROOT / SCRIPT, FOR_ANYBODY, *shorter), "ascii")

    def lose_patience(self) -> None:
        """For a test in which the script waits in vain. No other one should fail because the computer is busy."""
        shorter = ("$SecondsToStart = 30", "$SecondsToStart = 2"), ("$SecondsToClose = 180", "$SecondsToClose = 1")
        self.script.write_text(changed(self.script, *shorter), "ascii")

    def record(self, *runs: Mapping[str, str | int | Sequence[str]]) -> list[Any]:
        """The result or the error message of each run, all of them in one PowerShell because its start is slow."""
        given = self.folder / "runs.json"
        given.write_text(json.dumps([{"Procmon": str(self.console), **run} for run in runs]), "utf-8")
        command = (
            f"$results = foreach ($run in (Get-Content -Raw -LiteralPath '{given}' | ConvertFrom-Json)) {{ "
            "$options = @{}; $run.PSObject.Properties | ForEach-Object { $options[$_.Name] = $_.Value }; "
            f"try {{ & '{self.script}' @options }} catch {{ \"$_\" }} }}; ConvertTo-Json @($results) -Compress"
        )
        done = powershell(command, self.folder)
        assert not done.stderr
        warnings, _, answer = done.stdout.rpartition("\n[")
        self.printed = " ".join(warnings.split())
        results: list[Any] = json.loads(f"[{answer}" if self.printed else done.stdout)
        return results

    def faildiff(self, *arguments: str, given: str = "", **environment: str) -> subprocess.CompletedProcess[str]:
        """The command itself, in a console of its own that nobody sees. `given` is typed or comes from a pipe."""
        path = os.pathsep.join([str(self.folder), str(ROOT / "src")])
        return subprocess.run(
            [sys.executable, "-B", "-c", _COMMAND, str(self.script), *arguments],
            input=given, capture_output=True, encoding="utf-8", timeout=120, cwd=self.folder,
            env=os.environ | {"PYTHONPATH": path, "PYTHONIOENCODING": "utf-8", **environment},
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )  # fmt: skip

    def cause_trouble(self, **logs: Mapping[str, int]) -> None:
        plan = {f"{log}.pml": trouble for log, trouble in logs.items()}
        (self.folder / "trouble.json").write_text(json.dumps(plan), "utf-8")

    def commands(self) -> list[str]:
        """The calls without their options."""
        return [" ".join(line.split()[:2]) for line in self.calls.read_text("utf-8").splitlines()]

    def program(self, code: str, status: int = 0) -> dict[str, str | int | Sequence[str]]:
        """A program that adds a line to the calls when it starts."""
        file = self.write_program(code, status)
        return {"Program": sys.executable, "Arguments": ["-B", f'"{file}"']}

    def write_program(self, code: str, status: int = 0) -> Path:
        file = self.folder / "program.py"
        file.write_text(f"import sys, time\nopen({str(self.calls)!r}, 'a').write('program\\n')\n{code}\n"
                        f"sys.exit({status})\n", "utf-8")  # fmt: skip
        return file
