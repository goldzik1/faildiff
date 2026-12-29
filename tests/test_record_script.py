"""record.ps1 with a stand-in for Process Monitor, see fakeprocmon.py. Nothing is recorded here."""

from __future__ import annotations

import re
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
    desk.lose_patience("$SecondsToStart = 30", 6)
    desk.cause_trouble(
        passing={"session status": 1}, never={"session status": -1}, lossy={"loss": 1}, silent={"silence": 1},
        untidy={"session cleanup": -1},
    )  # fmt: skip
    names = "passing", "never", "lossy", "silent", "untidy"
    passing, never, *others = desk.record(*({"Log": f"{name}.pml", **desk.program("")} for name in names))
    assert passing["Events"] > 100
    assert [other["Events"] for other in others] == [passing["Events"]] * 3
    assert [passing["Complete"], *(other["Complete"] for other in others)] == [True, False, None, True]
    assert "did not begin to record within 6 seconds" in never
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
    desk.lose_patience("$SecondsToClose = 180", 1)
    [message] = desk.record({"Log": "good1.pml", **desk.program("")})
    assert "good1.pml was not closed within 1 seconds" in message


def test_script_is_not_in_the_way_of_the_last_events(desk: Desk) -> None:
    """Process Monitor may still have to write while the script looks whether the log is closed. Without a pause between
    the looks, the two meet for sure."""
    desk.script.write_text(changed(desk.script, ("-Milliseconds 200", "-Milliseconds 0")), "ascii")
    desk.lose_patience("$SecondsToClose = 180", 30)
    [result] = desk.record({"Log": "good1.pml", "Procmon": str(desk.window), **desk.program("")})
    assert isinstance(result, dict), result
    assert desk.log.read_bytes() == (desk.folder / "log.pml").read_bytes()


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


def test_brackets_in_a_path_are_no_wildcards(desk: Desk) -> None:
    """For Get-Command they are, so it would name the program in the other folder."""
    other = desk.folder.with_name("my logs 1")
    other.mkdir()
    for folder, status in (desk.folder, 5), (other, 6):
        (folder / "tool.cmd").write_text(f"@exit {status}\n", "ascii")
    [result] = desk.record({"Log": "good1.pml", "Program": str(desk.folder / "tool.cmd")})
    assert result["ExitCode"] == 5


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
        f"'{SCRIPT}', 'validation\\run.ps1', 'validation\\sandbox.ps1', 'validation\\more\\run.ps1' | "
        "ForEach-Object { (Get-Help (Convert-Path $_)).Synopsis }",
        ROOT,
    )
    assert done.stdout.splitlines() == [
        "Record one run of a program with Process Monitor and close the log properly.",
        "Record all runs of the validation. It takes a few minutes.",
        "Record all runs of the validation in Windows Sandbox. This computer stays as it is.",
        "Record all runs of the second round of the validation.",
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


# Two cases of a small program. One has something to break, and the other one fails in the second, third and sixth
# of its runs, counted from the one that is not recorded.
SMALL_CASES = """\
$testapp, $copies, $git = '{folder}\\program', '{folder}\\apps\\build', '{folder}\\apps\\build\\git\\cmd\\git.exe'
function Add-Step($text) {{ Add-Content -LiteralPath '{calls}' $text }}
$command = @{{ Program = '{python}'; Arguments = '-I', '-S', '-B', '"{program}"'; ExitCodes = 0, 3; Result = 'result' }}
$cases = [ordered]@{{
    state = $command + @{{
        Create = {{ Add-Step create }}
        Break = {{ param($folder) Add-Step break; Set-Content -LiteralPath "$folder\\broken" yes }}
        Repair = {{ param($folder) Add-Step repair; Remove-Item -LiteralPath "$folder\\broken" }}
        Remove = {{ Add-Step remove }}
    }}
    rare = $command + @{{ Create = {{ param($folder) Add-Step create; Set-Content -LiteralPath "$folder\\rare" 0 }} }}
}}
"""
SMALL_PROGRAM = """\
import sys
from pathlib import Path
with open({calls!r}, "a") as calls:
    print("run", "again" if Path("result").exists() else "from the start", file=calls)
fails = Path("broken").exists()
if (count := Path("rare")).exists():
    number = int(count.read_text("ascii")) + 1
    count.write_text(str(number), "ascii")
    fails = number in (2, 3, 6)
print("It does not work." if fails else "done")
if fails:
    sys.exit({status})
Path("result").touch()
"""


def second_round(desk: Desk, options: str, status: int = 3) -> subprocess.CompletedProcess[str]:
    folder = desk.folder / "validation"
    build_programs(folder)
    (folder / "program/build/next").mkdir()
    (folder / "program/build/next/testapp.exe").touch()
    (folder / "more").mkdir()
    (folder / "more/run.ps1").write_text(changed(ROOT / "validation/more/run.ps1", FOR_ANYBODY), "ascii")
    program = desk.folder / "small.py"
    program.write_text(SMALL_PROGRAM.format(calls=str(desk.calls), status=status), "utf-8")
    cases = SMALL_CASES.format(folder=folder, calls=desk.calls, python=sys.executable, program=program)
    (folder / "more/cases.ps1").write_text(cases, "ascii")
    return powershell(f"$env:LOCALAPPDATA = '{desk.folder}'; & '{folder}\\more\\run.ps1' {options}", desk.folder)


def steps_of(desk: Desk) -> list[str]:
    """What happened to the surroundings, the recordings and the runs. All runs find the same."""
    steps = []
    for line in desk.calls.read_text("utf-8").splitlines():
        if line.startswith("session start"):
            steps.append(line.partition(" --duration")[0].rpartition("\\")[2])
        elif not line.startswith("session"):
            assert line != "run again"
            steps.append(line.removesuffix(" from the start"))
    return steps


def test_recordings_of_the_second_round(desk: Desk) -> None:
    """The same order as in the first round, and a failure that comes by itself is recorded until there is one."""
    desk.cause_trouble(good3={"loss": 1})
    done = second_round(desk, f"-Procmon '{desk.console}'")
    assert not done.stderr
    begin = ["create", "run", "good1.pml", "run", "good2.pml", "run", "break", "run", "bad1.pml", "run", "repair"]
    first = [*begin, "run", "good3.pml", "run", "remove"]
    second = [*begin, "run", "good3.pml", "run", "control.pml", "run", "remove"]
    rare = ["create", "run"]
    for attempt in range(1, 8):
        rare += [f"attempt{attempt:02}.pml", "run"]
    assert steps_of(desk) == [*first, *second, *rare]
    assert "state is recorded once more: good3 is no good recording" in " ".join(done.stdout.split())
    ends = re.findall(r"^rare +(\w+) +(\d) +\d+ events, ", done.stdout, re.MULTILINE)
    assert ends == [("bad1", "3"), ("good1", "0"), ("good2", "0"), ("good3", "0"), ("control", "0")]
    assert "rare: 7 runs were made, and 3 of them failed." in done.stdout
    logs = desk.folder / "validation/more/logs"
    assert {folder.name: len(list(folder.iterdir())) for folder in logs.iterdir()} == {
        "state": 5, "state-first-attempt": 4, "rare": 5,
    }  # fmt: skip
    assert not (desk.folder / "FaildiffTest").exists()


def test_rehearsal_of_the_second_round(desk: Desk) -> None:
    """It takes every step without Process Monitor."""
    done = second_round(desk, "-Rehearse")
    assert not done.stderr
    lines = [line.split(maxsplit=3) for line in done.stdout.splitlines()]
    assert lines[1:6] == [
        ["state", "good1", "0", "done"], ["state", "good2", "0", "done"], ["state", "bad1", "3", FAILURE],
        ["state", "good3", "0", "done"], ["state", "control", "0", "done"],
    ]  # fmt: skip
    assert [line[1] for line in lines[6:11]] == ["bad1", "good1", "good2", "good3", "control"]
    assert done.stdout.splitlines()[-1] == "All runs have ended as they should."
    state = ["create", *["run"] * 3, "break", *["run"] * 2, "repair", *["run"] * 3, "remove"]
    assert steps_of(desk) == [*state, "create", *["run"] * 8]


def test_rehearsal_finds_mistakes(desk: Desk) -> None:
    """The bad runs end with another exit code than expected. All cases are played all the same."""
    done = second_round(desk, "-Rehearse -Case 'state, rare'", status=4)
    text = " ".join(done.stdout.split())
    assert f"state: bad1 ended with exit code '4', so it is not what it should be. {FAILURE}" in text
    assert "state control 0 done" in text
    assert "rare: attempt01 ended with exit code '4', so it is neither good nor bad." in text
    assert "2 of the steps did not end as they should." in " ".join(done.stderr.split())
    assert steps_of(desk).count("create") == 2


def test_trial_of_the_second_round(desk: Desk) -> None:
    """It cannot be mistaken for the real recording."""
    done = second_round(desk, f"-Procmon '{desk.console}' -Case rare")
    assert "Give it a folder of its own: -Logs." in " ".join(done.stderr.split())
    assert not desk.calls.exists()


def start_sandbox(desk: Desk, options: str, logs: Path) -> subprocess.CompletedProcess[str]:
    """Here it does not really start."""
    folder = desk.folder / "validation"
    sandbox = desk.folder / "sandbox.cmd"
    sandbox.write_text(f'@echo finished> "{logs}\\result.txt"\n', "ascii")
    stand_in = ("Join-Path $env:SystemRoot 'System32\\WindowsSandbox.exe'", f"'{sandbox}'")
    without_window = ('$null = [Diagnostics.Process]::Start($sandbox, "`"$file`"")', "& $sandbox $file")
    script = changed(ROOT / "validation" / "sandbox.ps1", stand_in, without_window)
    (folder / "sandbox.ps1").write_text(script, "ascii")
    return powershell(f"& '{folder}\\sandbox.ps1' -Procmon '{desk.console}' {options}", desk.folder)


@pytest.mark.parametrize(
    ("options", "logs", "command", "advice"),
    [
        ("-Round more", "more/logs", "-Round more", "evaluate.py \"{logs}\" validation\\more\\cases.toml"),
        ("-Round more -Rehearse", "more/rehearsal", "-Round more -Rehearse", "ended as they should"),
        ("-Round more -Case busy, race -Logs trial", "../trial", "-Round more -Case busy,race",
         "python validation\\more\\look.py"),
        ("-Round more -Rehearse -Case 'busy, race'", "more/rehearsal", "-Round more -Rehearse -Case busy,race",
         "The rehearsal runs in Windows Sandbox."),
    ],
)  # fmt: skip
def test_sandbox_of_the_second_round(desk: Desk, options: str, logs: str, command: str, advice: str) -> None:
    folder = desk.folder / "validation"
    build_programs(folder)
    (folder / "program/build/next").mkdir()
    (folder / "program/build/next/testapp.exe").touch()
    target = (folder / logs).resolve()
    done = start_sandbox(desk, options, target)
    assert not done.stderr
    assert advice.format(logs=target) in " ".join(done.stdout.split())
    settings = ElementTree.parse(target / "validation.wsb").getroot()
    assert (settings.findtext("LogonCommand/Command") or "").endswith(f'-Tool "procmonc64.cmd" {command}')


# In place of run.ps1. It says what it was given and leaves a log when it should.
INSIDE = """\
[CmdletBinding()]
param([string] $Procmon, [string] $Logs, [switch] $Rehearse, [string[]] $Case)
foreach ($file in 'src\\faildiff\\record.ps1', 'procmon\\tool.exe', {needed}) {{
    if (-not (Test-Path "Box:\\faildiff\\$file")) {{ throw "$file is missing." }}
}}
if (Test-Path Box:\\faildiff\\validation\\more\\logs) {{ throw 'The old logs are there, too.' }}
"given: $($PSBoundParameters.GetEnumerator() | Sort-Object Key | ForEach-Object {{ "$($_.Key)=$($_.Value)" }})"
if ($Logs) {{ $null = New-Item -Force "$Logs\\busy\\good1.pml" }}
"""


@pytest.mark.parametrize(
    ("options", "given"),
    [
        ("", r"Logs=Box:\faildiff\logs Procmon=Box:\faildiff\procmon\tool.exe Verbose=True"),
        ("-Round more -Case 'busy,race'",  # one text, as from the command line of the sandbox
         r"Case=busy,race Logs=Box:\faildiff\logs Procmon=Box:\faildiff\procmon\tool.exe Verbose=True"),
        ("-Round more -Rehearse", "Rehearse=True Verbose=True"),
    ],
)  # fmt: skip
def test_inside_the_sandbox(tmp_path: Path, options: str, given: str) -> None:
    """The part that runs there. Here it has a drive of its own in place of C:, and Windows is not shut down."""
    validation = tmp_path / "repository/validation"
    script, needed = "run.ps1", ["program/world.ps1", "apps/world.ps1"]
    if "more" in options:
        script, needed = "more/run.ps1", [*needed, "more/cases.ps1", "more/programs/start.ps1"]
    files = {validation / name: "" for name in (*needed, "more/logs/old.pml")}
    files[validation / script] = INSIDE.format(needed=", ".join(f"'validation\\{name}'" for name in needed))
    files |= {
        tmp_path / name: ""
        for name in ("repository/src/faildiff/record.ps1", "procmon/tool.exe", "logs/validation.wsb")
    }
    for file, text in files.items():
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, "ascii")
    text = changed(ROOT / "validation" / "sandbox.ps1", ("Stop-Computer -Force", "'Windows would stop here.'"))
    (tmp_path / "sandbox.ps1").write_text(text.replace("C:\\", "Box:\\"), "ascii")
    drive = f"$null = New-PSDrive Box FileSystem '{tmp_path}'"
    done = powershell(f"{drive}; & '{tmp_path}\\sandbox.ps1' -Tool tool.exe {options}", tmp_path)
    assert (tmp_path / "logs/result.txt").read_text("ascii") == "finished\n"
    assert f"given: {given}" in (tmp_path / "logs/transcript.txt").read_text("utf-8-sig").splitlines()
    assert (tmp_path / "logs/busy/good1.pml").exists() == ("Rehearse" not in options)
    assert "Windows would stop here." in done.stdout


def test_sandbox_of_the_validation(desk: Desk) -> None:
    """It has no network and can write to nothing but the new folder for the logs."""
    folder = desk.folder / "validation"
    build_programs(folder)
    logs = folder / "logs"
    done = start_sandbox(desk, "", logs)
    assert not done.stderr
    assert done.stdout.rstrip().endswith("Now run: python validation\\evaluate.py")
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
