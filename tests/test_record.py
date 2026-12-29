"""`faildiff record` with a stand-in for Process Monitor, see fakeprocmon.py. Nothing is recorded here."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from desk import ROOT, SCRIPT, Desk
from faildiff import record
from faildiff.cli import main
from synth import Capture

on_windows = pytest.mark.skipif(sys.platform != "win32", reason="Process Monitor runs on Windows only")

NEXT = "Record at least three good runs and, if you can, two bad ones, alternating. Then compare them:"
# What PowerShell, cmd or a careless join of the arguments would change.
ODD_ARGUMENTS = [
    "--fast", "two words", 'say "hi"', "C:\\Temp\\", "C:\\My Files\\", 'a\\\\b\\"c', "", "--", "-x:1", "%PATH%",
    "^&|<>", "$HOME `n", "it's", "\u2018\u2019\u201c", "zażółć 日本 😀", "*.txt", "@file", "{a;b}", "#", "(1,2)",
]  # fmt: skip


@pytest.fixture
def desk(tmp_path: Path) -> Desk:
    return Desk(tmp_path / "Zoë's logs [1] żółć")  # each of these characters has a meaning somewhere


def told(desk: Desk) -> Any:
    return json.loads((desk.folder / "told.json").read_text("utf-8"))


@on_windows
def test_program_gets_its_arguments_unchanged(desk: Desk) -> None:
    file = desk.write_program("import json\njson.dump(sys.argv[1:], open('told.json', 'w'))", status=3)
    program = [sys.executable, "-B", str(file), *ODD_ARGUMENTS]
    done = desk.faildiff("record", "good1.pml", "--procmon", str(desk.console), "--settle", "0", "--", *program)
    assert told(desk) == ODD_ARGUMENTS
    assert done.returncode == 0  # the log is good, whatever the program says
    assert done.stdout == (
        f"good1.pml: 163 events, 0 MB, python.exe ended with exit code 3\n{NEXT}\n"
        "  faildiff compare --good good*.pml --bad bad*.pml --process python.exe\n"
    )
    assert not done.stderr
    assert desk.log.read_bytes() == (desk.folder / "log.pml").read_bytes()


@on_windows
def test_program_runs_as_if_the_user_had_started_it(desk: Desk) -> None:
    """In the folder of the user, with the same variables and with the input that faildiff gets."""
    (desk.folder / "work [2]").mkdir()
    desk.write_program(
        "import json, os, nt\njson.dump([os.getcwd(), dict(nt.environ), sys.stdin.read()], open('../told.json', 'w'))"
    )
    # PowerShell 7 leaves such a folder in front of the others, and Windows PowerShell cannot use what is in it.
    module = desk.folder / "modules" / "Microsoft.PowerShell.Utility"
    module.mkdir(parents=True)
    (module / f"{module.name}.psd1").write_text(
        "@{ ModuleVersion = '7.0'; PowerShellVersion = '7.0'; CmdletsToExport = 'ConvertFrom-Json', 'Write-Warning' }"
    )
    environment = {"PSModulePath": str(module.parent), "FAILDIFF_PROCMON": str(desk.console), "OneMore": "1"}
    done = desk.faildiff(
        "record", "good1.pml", "--directory", "work [2]", "--", sys.executable, "-B", r"..\program.py",
        given="first\nsecond\n", **environment,
    )  # fmt: skip
    assert not done.stderr
    assert done.returncode == 0
    folder, variables, text = told(desk)
    assert (folder, text) == (str(desk.folder / "work [2]"), "first\nsecond\n")
    assert variables["OneMore"] == "1"
    assert str(module.parent) in variables["PSModulePath"].split(";")
    assert not {"FAILDIFF_RECORD", "PSEXECUTIONPOLICYPREFERENCE"} & {name.upper() for name in variables}


@on_windows
def test_batch_file(desk: Desk) -> None:
    """It is found from the folder of the user, not from that of the program, and its process has another name."""
    (desk.folder / "work").mkdir()
    (desk.folder / "tool [2].cmd").write_text("@cd> told.txt\n@exit 5\n", "ascii")
    options = "--procmon", str(desk.console), "--directory", "work"
    done = desk.faildiff("record", "good1.pml", *options, "--", r".\tool [2].cmd")
    assert (done.returncode, done.stderr) == (0, "")
    assert (desk.folder / "work" / "told.txt").exists()
    first, *_, last = done.stdout.splitlines()
    assert first.endswith(", tool [2].cmd ended with exit code 5")
    assert last.endswith(' --process "*tool [2].cmd*"')


@on_windows
def test_program_that_the_user_starts(desk: Desk) -> None:
    done = desk.faildiff("record", r"..\bad1.pml", "--procmon", str(desk.window), given="\n")
    assert done.returncode == 0
    assert done.stdout.lstrip("\n") == (
        f"..\\bad1.pml: 163 events, 0 MB\n{NEXT}\n"
        "  faildiff compare --good ..\\good*.pml --bad ..\\bad*.pml --process NAME\n"
    )


@on_windows
@pytest.mark.parametrize(
    ("trouble", "message", "summary"),
    [
        (
            {"loss": 1},
            "Warning: Process Monitor has lost events, so this log has gaps. Record the run again.",
            "good1.pml: 163 events, 0 MB, python.exe ended with exit code 0\n",
        ),
        ({"session stop": 1}, "faildiff: procmonc64.cmd session stop failed with exit code 10: ", ""),
    ],
    ids=["gaps", "error"],
)
def test_log_that_is_not_good(desk: Desk, trouble: dict[str, int], message: str, summary: str) -> None:
    """The message is that of the script. PowerShell adds no lines to an error and does not repeat a warning."""
    desk.cause_trouble(good1=trouble)
    file = desk.write_program("")
    done = desk.faildiff("record", "good1.pml", "--procmon", str(desk.console), "--", sys.executable, "-B", str(file))
    assert (done.returncode, done.stdout) == (2, summary)
    assert done.stderr.startswith(message)
    assert done.stderr.count("\n") == 1


@on_windows
@pytest.mark.parametrize("version", ["console", "window"])
def test_ctrl_c_ends_the_recording_properly(desk: Desk, version: str) -> None:
    """The program sends it to all that share its console, like the keyboard does. It goes on itself, as programs with
    windows do."""
    tool, *end = {
        "console": (desk.console, "session stop", "session results", "session cleanup"),
        "window": (desk.window, "/AcceptEula /Terminate"),
    }[version]
    file = desk.write_program(
        "import ctypes, signal\nsignal.signal(signal.SIGINT, signal.SIG_IGN)\n"
        "ctypes.windll.kernel32.GenerateConsoleCtrlEvent(0, 0)\n"
        f"for _ in range(200):\n    if {end[-1]!r} in open('calls.txt').read(): break\n    time.sleep(0.1)\n"
        "open('calls.txt', 'a').write('end\\n')"
    )
    done = desk.faildiff("record", "good1.pml", "--procmon", str(tool), "--", sys.executable, "-B", str(file))
    assert done.returncode == 2
    assert done.stderr.splitlines() == [
        "",
        f"Warning: The recording was interrupted. {desk.log} is closed and has what happened until then.",
        "faildiff: interrupted",
    ]
    assert desk.log.read_bytes() == (desk.folder / "log.pml").read_bytes()
    assert desk.commands()[-len(end) - 2 :] == ["program", *end, "end"]


@on_windows
def test_ctrl_c_when_process_monitor_does_not_answer(desk: Desk) -> None:
    desk.cause_trouble(good1={"session stop": -1})
    file = desk.write_program("import ctypes\nctypes.windll.kernel32.GenerateConsoleCtrlEvent(0, 0)\ntime.sleep(60)")
    done = desk.faildiff("record", "good1.pml", "--procmon", str(desk.console), "--", sys.executable, "-B", str(file))
    assert done.returncode == 2
    assert "Warning: The recording was interrupted, and Process Monitor may still be running: " in done.stderr


@on_windows
def test_ctrl_c_ends_a_hunt_with_a_report(desk: Desk) -> None:
    """The second run fails, and somebody presses the keys during the third one."""
    file = desk.write_program(
        "import ctypes\nruns = open('calls.txt').read().split().count('program')\n"
        "if runs == 3:\n    ctypes.windll.kernel32.GenerateConsoleCtrlEvent(0, 0)\n    time.sleep(60)\n"
        "sys.exit(runs - 1)"
    )
    log = Capture(1)
    log.start(sys.executable, f'-B "{file}"').main.do("CreateFile", r"C:\Acme\a.txt")
    (desk.folder / "log.pml").write_bytes(log.to_bytes())
    options = "--failures", "2", "--procmon", str(desk.console)
    done = desk.faildiff("catch", "hunt", *options, "--", sys.executable, "-B", str(file))
    progress, remark, notice, headline, *_ = done.stdout.split("\n\n")
    assert progress.splitlines()[2:] == ["run 3: interrupted, so its log is not used"]
    assert remark == "Only 1 failure instead of 2 in 3 runs, so faildiff compares what there is."
    assert notice.startswith("The logs of 1 good run and 1 bad run are in hunt. ")
    assert headline.startswith("No difference found"), "it was the same log"
    assert done.returncode == 0
    assert {path.name for path in (desk.folder / "hunt").iterdir()} == {"good1.pml", "bad2.pml"}


@on_windows
def test_mistakes_are_named(desk: Desk) -> None:
    by_hand = "--timeout and --directory need a program that faildiff starts. Write it at the end, after --"
    for arguments, message in (
        (["--", "app.exe"], r"There is no program app.exe. Write .\app.exe if it is in the current folder."),
        (["--", r"new\app.exe"], rf"There is no program {desk.folder}\new\app.exe."),
        (["--directory", "nowhere", "--", "cmd.exe"], rf"The folder {desk.folder}\nowhere does not exist."),
        (["--timeout", "9"], by_hand),
    ):
        done = desk.faildiff("record", "good1.pml", "--procmon", str(desk.console), *arguments)
        assert (done.returncode, done.stdout, done.stderr) == (2, "", f"faildiff: {message}\n")
    assert not desk.calls.exists()


def test_what_is_missing_is_said_in_one_line(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(record.FOLDER_VARIABLE, raising=False)
    monkeypatch.setattr(record, "is_administrator", lambda: False)
    monkeypatch.setattr(record, "SCRIPT", Path("must not run"))
    messages = []
    for system, option in (("win32", []), ("win32", ["--procmon", "C:\\Tools"]), ("linux", ["--procmon", "/tools"])):
        monkeypatch.setattr(sys, "platform", system)
        assert main(["record", "good1.pml", *option]) == 2
        messages.append(capsys.readouterr().err)
    assert messages == [
        "faildiff: recording needs Process Monitor. Download it from "
        "https://learn.microsoft.com/sysinternals/downloads/procmon, unpack it and name the folder with --procmon or "
        "in the environment variable FAILDIFF_PROCMON. Read its licence first, because faildiff accepts it for you.\n",
        "faildiff: recording needs administrator rights, so open a console as administrator and record there\n",
        "faildiff: Process Monitor runs on Windows only, so faildiff cannot record on this system\n",
    ]


def test_forgotten_hyphens_before_the_program(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        main(["record", "good1.pml", "--procmon", "C:\\Tools", "app.exe", "--fast"])
    assert stop.value.code == 2
    message = "faildiff: error: unrecognized arguments: app.exe --fast. The program to record comes after --\n"
    assert capsys.readouterr().err.endswith(message)


def test_limits_are_those_of_the_script(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHON_COLORS", "0")  # Python 3.14 colours the help when FORCE_COLOR is set
    script = (ROOT / SCRIPT).read_text("ascii")
    with pytest.raises(SystemExit):
        main(["record", "--help"])
    about = " ".join(capsys.readouterr().out.split())
    limits = re.findall(r"\[ValidateRange\((\d+), (\d+)\)\] \[int\] \$(\w+) = (\d+)", script)
    assert [name for *_, name, _ in limits] == ["Timeout", "Settle"]
    for least, most, name, default in limits:
        option = f"--{name.lower()}"
        assert re.search(rf"{option} SECONDS [^(]+\(default: {default}, at most {most}\)", about)
        for number in (str(int(least) - 1), str(int(most) + 1), "1.5"):
            with pytest.raises(SystemExit):
                main(["record", "good1.pml", option, number])
            message = f"argument {option}: must be a whole number from {least} to {most}"
            assert message in capsys.readouterr().err
