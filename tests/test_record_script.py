"""record.ps1 with a stand-in for Process Monitor, see fakeprocmon.py. Nothing is recorded here."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

import pytest

import fakeprocmon
from desk import FOR_ANYBODY, ROOT, SCRIPT, Desk, changed, powershell

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Process Monitor runs on Windows only")

CATEGORIES = "process,file-system,registry,network"
FAILURE = "It does not work."  # says the program in the recordings of the validation


@pytest.fixture
def desk(tmp_path: Path) -> Desk:
    return Desk(tmp_path / "my logs [1]")  # the blank and the brackets are there on purpose


def test_console_version(desk: Desk) -> None:
    [result] = desk.record({"Log": "good1.pml", **desk.program("", status=3)})
    assert (result["Log"], result["ExitCode"]) == ("good1.pml", 3)
    assert result["Events"] > 100
    session = f"--session {fakeprocmon.SESSION}"
    assert desk.calls.read_text("utf-8").splitlines() == [
        f"session start --output {desk.log} --duration 180 --categories {CATEGORIES} --accept-eula",
        f"session status {session}",
        f"session status {session}",
        "program",
        f"session stop {session} --timeout 180",
        f"session results {session}",
        f"session cleanup {session} --yes",
    ]
    assert not desk.printed


def test_window_version(desk: Desk) -> None:
    [result] = desk.record({"Log": "good1.pml", "Procmon": str(desk.window), **desk.program("", status=3)})
    assert (result["Log"], result["ExitCode"]) == ("good1.pml", 3)
    calls = desk.calls.read_text("utf-8").splitlines()
    assert sorted(calls[:2]) == [  # both run at the same time, so either can be the first one
        f"/AcceptEula /Quiet /Minimized /BackingFile {desk.log}",
        "/AcceptEula /WaitForIdle",
    ]
    assert calls[2:] == ["program", "/AcceptEula /Terminate"]


def test_trouble_with_process_monitor(desk: Desk) -> None:
    """A passing error does not matter, and after a lasting one no recording goes on unnoticed."""
    desk.lose_patience()
    desk.cause_trouble(
        passing={"session status": 1}, never={"session status": -1}, lossy={"loss": 1}, silent={"silence": 1},
        untidy={"session cleanup": -1},
    )  # fmt: skip
    names = "passing", "never", "lossy", "silent", "untidy"
    passing, never, *others = desk.record(*({"Log": f"{name}.pml", **desk.program("")} for name in names))
    assert passing["Events"] > 100
    assert [other["Events"] for other in others] == [passing["Events"]] * 3
    assert [passing["Complete"], *(other["Complete"] for other in others)] == [True, False, None, True]
    assert "did not begin to record within 2 seconds" in never
    assert desk.printed.count("has lost events, so this log has gaps") == 1
    assert desk.printed.count("does not say whether it has lost events, so this log may have gaps") == 1
    assert desk.printed.count("could not tidy up: procmonc64.cmd session cleanup failed with exit code 10") == 1
    commands = desk.commands()
    assert commands.count("session start") == commands.count("session stop") == 5
    assert commands.count("program") == 4


def test_log_in_several_parts(desk: Desk) -> None:
    [result] = desk.record({"Log": "good1.pml", **desk.program("open('good1-1.pml', 'w').close()")})
    assert result["Complete"] is False
    assert "split the log into several files" in desk.printed


def test_recording_that_ends_too_early(desk: Desk) -> None:
    """Then the events of the program can be missing, although there is a log."""
    desk.cause_trouble(good1={"session stop": -1})
    [message] = desk.record({"Log": "good1.pml", **desk.program("")})
    assert "session stop failed with exit code 10" in message


def test_program_that_does_not_end(desk: Desk) -> None:
    """A program that hangs is a failure that somebody wants to record as well."""
    [result] = desk.record({"Log": "good1.pml", **desk.program("time.sleep(2.5)"), "Timeout": 1})
    assert result["ExitCode"] is None
    assert result["Events"] > 100
    assert "still running after 1 seconds" in desk.printed


def test_program_that_ends_at_once(desk: Desk) -> None:
    [result] = desk.record({"Log": "good1.pml", "Program": "cmd.exe", "Arguments": ["/c", "exit 7"]})
    assert result["ExitCode"] == 7


def test_log_that_is_never_closed(desk: Desk) -> None:
    (desk.folder / "log.pml").unlink()
    desk.lose_patience()
    [message] = desk.record({"Log": "good1.pml", **desk.program("")})
    assert "good1.pml was not closed within 1 seconds" in message


def test_mistakes_are_found_before_anything_starts(desk: Desk) -> None:
    (desk.folder / "old.pml").touch()
    (desk.folder / "empty").mkdir()
    messages = desk.record(
        {"Log": "good1.txt"},
        {"Log": "good-1.pml"},
        {"Log": "old.pml"},
        {"Log": r"nowhere\good1.pml"},
        {"Log": "good1.pml", "Program": "no-such-program.exe"},
        {"Log": "good1.pml", "Program": "cmd.e*"},
        {"Log": "good1.pml", "WorkingDirectory": str(desk.folder / "nowhere")},
        {"Log": "good1.pml", "Procmon": str(desk.folder / "empty")},
        {"Log": "good1.pml", "Procmon": str(desk.folder / "nowhere")},
    )
    for message, expected in zip(
        messages,
        ["must end in .pml", "names like run-1.pml", "old.pml exists already", "nowhere does not exist",
         "There is no program no-such-program.exe. Write .\\no-such-program.exe if it is in the current folder.",
         "There is no program cmd.e*", "nowhere does not exist", "There is no Process Monitor in",
         "nowhere does not exist"],
        strict=True,
    ):  # fmt: skip
        assert expected in message
    assert not desk.calls.exists()
    assert not desk.log.exists()


def test_recording_ends_when_the_program_cannot_start(desk: Desk) -> None:
    broken = desk.folder / "broken.exe"
    broken.write_bytes(b"not a program")
    [message] = desk.record({"Log": "good1.pml", "Program": str(broken)})
    assert message.startswith(f"{broken} cannot be started: ")
    assert "session stop" in desk.commands()


def test_folder_of_process_monitor(desk: Desk) -> None:
    """The version without a window is preferred. These files are no programs, so the message is about the start."""
    package = desk.folder / "package"
    package.mkdir()
    for name in ("Procmon64.exe", "procmonc64.exe"):
        shutil.copyfile(desk.folder / "log.pml", package / name)
    [message] = desk.record({"Log": "good1.pml", "Procmon": str(package)})
    assert "procmonc64.exe" in message


def test_help_of_the_scripts() -> None:
    """Get-Help misses it without an error when the lines above it are not right."""
    done = powershell(
        f"'{SCRIPT}', 'validation\\run.ps1', 'validation\\sandbox.ps1' | "
        "ForEach-Object { (Get-Help (Convert-Path $_)).Synopsis }",
        ROOT,
    )
    assert done.stdout.splitlines() == [
        "Record one run of a program with Process Monitor and close the log properly.",
        "Record all runs of the validation. It takes a few minutes.",
        "Record all runs of the validation in Windows Sandbox. This computer stays as it is.",
    ]


def build_programs(folder: Path) -> None:
    """The scripts build what is missing, but these files are enough for them."""
    for path in "program/build/testapp.exe", "apps/build/git/cmd/git.exe":
        file = folder / path
        file.parent.mkdir(parents=True)
        file.touch()


def record_validation(desk: Desk, start: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Only the first case, with a small program that fails while something is broken. The second part of the result
    is what happened to its surroundings and which recordings were started."""
    folder = desk.folder / "validation"
    program = folder / "program"
    build_programs(folder)
    others = "    config = $testapp\n    dll = $testapp\n    python = $python\n    git = $git\n"
    (folder / "run.ps1").write_text(changed(ROOT / "validation" / "run.ps1", FOR_ANYBODY, (others, "")), "ascii")
    (program / "world.ps1").write_text(
        f"param($Do)\nAdd-Content -LiteralPath '{desk.calls}' \"world $Do\"\n"
        f"Set-Content -LiteralPath '{program}\\state' $Do\n",
        "ascii",
    )
    code = (
        'class P { static int Main() { if (!System.IO.File.ReadAllText("state").StartsWith("break")) return 0;'
        f' System.Console.Error.WriteLine("{FAILURE}"); return 3; }} }}'
    )
    compiled = desk.folder.parent / "testapp.exe"  # Add-Type cannot write to a folder with brackets
    make = (
        f"Add-Type -OutputType ConsoleApplication -OutputAssembly '{compiled}' '{code}'; "
        f"Move-Item -Force '{compiled}' '{program}\\build\\testapp.exe'"
    )
    done = powershell(f"{make}; {start.format(script=folder / 'run.ps1', procmon=desk.console)}", desk.folder)
    steps = [line.partition(" --duration")[0] for line in desk.calls.read_text("utf-8").splitlines()]
    recording = f"session start --output {folder}\\logs\\registry\\"
    return done, [step.removeprefix(recording) for step in steps if step.startswith(("world", recording))]


def recorded(desk: Desk) -> dict[str, int]:
    """The number of logs in each folder."""
    return {folder.name: len(list(folder.glob("*.pml"))) for folder in (desk.folder / "validation/logs").iterdir()}


def test_recordings_of_the_validation(desk: Desk) -> None:
    """The runs are in the right order, and in the end the surroundings are healthy and removed.

    If a log has gaps, the whole case is recorded once more, because a run can leave something behind.
    """
    desk.cause_trouble(bad1={"loss": 1})
    start = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File '{script}' -Procmon '{procmon}'"
    done, steps = record_validation(desk, start)
    begin = ["world create", "good1.pml", "good2.pml", "world break-registry", "bad1.pml"]
    assert steps == [*begin, "world remove", *begin, "world repair", "good3.pml", "control.pml", "world remove"]
    assert done.stderr.splitlines() == [FAILURE] * 2  # of the two recordings, but not of the runs before them
    text = " ".join(done.stdout.split())
    assert "registry is recorded once more: bad1 is no good recording. Process Monitor has lost events" in text
    assert recorded(desk) == {"registry": 5, "registry-first-attempt": 3}


def test_validation_that_cannot_be_recorded(desk: Desk) -> None:
    """It ends after the second attempt and leaves only logs that evaluate.py does not find. All its output may go
    into a file."""
    desk.cause_trouble(good3={"session start": -1})
    done, steps = record_validation(desk, "& '{script}' -Procmon '{procmon}' *>&1 | Out-File -LiteralPath all.txt")
    assert steps == 2 * [
        "world create", "good1.pml", "good2.pml", "world break-registry", "bad1.pml", "world repair", "good3.pml",
        "world remove",
    ]  # fmt: skip
    assert done.returncode == 1
    assert "session start failed with exit code 10" in " ".join(done.stderr.split())
    assert recorded(desk) == {"registry-first-attempt": 3, "registry-second-attempt": 3}


def test_sandbox_of_the_validation(desk: Desk) -> None:
    """It has no network and can write to nothing but the new folder for the logs. Here it does not really start."""
    folder = desk.folder / "validation"
    build_programs(folder)
    logs = folder / "logs"
    sandbox = desk.folder / "sandbox.cmd"
    sandbox.write_text(f'@echo finished> "{logs}\\result.txt"\n', "ascii")
    stand_in = ("Join-Path $env:SystemRoot 'System32\\WindowsSandbox.exe'", f"'{sandbox}'")
    without_window = ('$null = [Diagnostics.Process]::Start($sandbox, "`"$file`"")', "& $sandbox $file")
    script = changed(ROOT / "validation" / "sandbox.ps1", stand_in, without_window)
    (folder / "sandbox.ps1").write_text(script, "ascii")
    done = powershell(f"& '{folder}\\sandbox.ps1' -Procmon '{desk.console}'", desk.folder)
    assert not done.stderr
    assert "Now run: python validation\\evaluate.py" in " ".join(done.stdout.split())
    settings = ElementTree.parse(logs / "validation.wsb").getroot()
    assert settings.findtext("Networking") == "Disable"
    shares = [
        [share.findtext(tag) for tag in ("SandboxFolder", "HostFolder", "ReadOnly")]
        for share in settings.iter("MappedFolder")
    ]
    assert shares == [
        [r"C:\repository", str(desk.folder), "True"],
        [r"C:\procmon", str(desk.folder), "True"],
        [r"C:\logs", str(logs), "False"],
    ]
    command = settings.findtext("LogonCommand/Command") or ""
    assert command.endswith(r'-File C:\repository\validation\sandbox.ps1 -Tool "procmonc64.cmd"')
