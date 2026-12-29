"""The command itself, run like a user would run it. All logs are SYNTHETIC."""

from __future__ import annotations

import errno
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

import faildiff
from faildiff.cli import ISSUES, main
from programs import SETTINGS, acme
from synth import Capture, play, runs, script

SOURCE = Path(faildiff.__file__).parents[1]


def save(folder: Path, *logs: Capture) -> list[str]:
    folder.mkdir(exist_ok=True)
    return [str(log.save(folder)) for log in logs]


@pytest.fixture
def good(tmp_path: Path) -> list[str]:
    return save(tmp_path, *runs(acme))


@pytest.fixture
def bad(tmp_path: Path) -> str:
    return save(tmp_path, play(acme, 9, failure="config"))[0]


def test_exit_code_tells_whether_something_was_found(
    good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["compare", "--good", *good, "--bad", bad, "--process", "app.exe"]) == 1
    assert capsys.readouterr().out.startswith(f"First significant difference: CreateFile {SETTINGS}")
    same = save(tmp_path, play(acme, 8))
    assert main(["compare", "--good", *good, "--bad", *same, "--process", "app.exe"]) == 0
    assert capsys.readouterr().out.startswith("No difference found.")


def test_options_can_be_repeated(good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """--process has to be repeated, so why not the others? No log may be ignored without a word."""
    works = save(tmp_path, play(acme, 8))[0]
    each = [text for path in good for text in ("--good", path)]
    main(["compare", *each, "--bad", bad, "--bad", works, "--process", "app.exe"])
    text = capsys.readouterr().out
    assert "All good runs: exit code 0" in text
    assert "Bad run run9.pml: exit code 5" in text
    assert "Bad run run8.pml: exit code 0" in text


@pytest.mark.parametrize("count", [1, 2])
def test_difference_that_cannot_be_rated_counts_for_the_exit_code(good: list[str], bad: str, count: int) -> None:
    """Fewer than three good runs do not show what is noise. That is no reason to call the runs equal."""
    assert main(["compare", "--good", *good[:count], "--bad", bad, "--process", "app.exe"]) == 1


@pytest.mark.parametrize("culprit", ["service.exe", "client.exe"])
def test_several_programs_are_compared_together(tmp_path: Path, culprit: str) -> None:
    """Neither of the two starts the other one, so each has to be named with an option of its own."""

    def suite(log: Capture, *, failing: str = "") -> None:
        for name in ("service.exe", "client.exe"):
            result = "ACCESS DENIED" if name == failing else "SUCCESS"
            script(("CreateFile", r"C:\Acme\queue.db", result), image=rf"C:\Acme\{name}")(log)

    good, bad = save(tmp_path, *runs(suite)), save(tmp_path, play(suite, 9, failing=culprit))
    target = tmp_path / "report.json"
    programs = ["--process", "service.exe", "--process", "client.exe"]
    assert main(["compare", "--good", *good, "--bad", *bad, *programs, "--json", str(target)]) == 1
    assert [item["process"] for item in json.loads(target.read_text("utf-8"))["items"]] == [culprit]


@pytest.mark.parametrize(
    ("option", "listed"), [([], 20), (["--top", "1"], 1), (["--top", "30"], 30)], ids=["default", "one", "all"]
)
def test_number_of_listed_differences(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], option: list[str], listed: int
) -> None:
    """The report says when it leaves some out, so that nobody takes the list for complete."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        script(*[("RegOpenKey", rf"HKLM\Software\Acme\{number}", result) for number in range(30)])(log)

    good, bad = save(tmp_path, *runs(app)), save(tmp_path, play(app, 9, result="ACCESS DENIED"))
    target = tmp_path / "report.json"
    main(["compare", "--good", *good, "--bad", *bad, "--process", "app.exe", "--json", str(target), *option])
    data = json.loads(target.read_text("utf-8"))
    assert (len(data["items"]), data["not_shown"]) == (listed, 30 - listed)
    assert ("Not listed: " in capsys.readouterr().out) == (listed < 30)


def test_wildcards_are_resolved(good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """PowerShell and cmd hand them over as they are."""
    folder = tmp_path / "set [1]"
    folder.mkdir()
    for number, path in enumerate(good):
        Path(path).rename(folder / f"good{number}.pml")
    assert main(["compare", "--good", str(folder / "good?.pml"), "--bad", bad, "--process", "app.exe"]) == 1
    assert "[3 of 3 runs; " in capsys.readouterr().out
    assert main(["compare", "--good", str(folder / "none*.pml"), "--bad", bad, "--process", "app.exe"]) == 2
    assert "no file matches" in capsys.readouterr().err


def test_problem_with_the_input_is_one_line(good: list[str], bad: str, capsys: pytest.CaptureFixture[str]) -> None:
    for arguments in (
        ["--good", *good, "--bad", bad, "--process", "other.exe"],
        ["--good", *good, "--bad", good[0], "--process", "app.exe"],
        ["--good", *good, "--bad", "missing.pml", "--process", "app.exe"],
        ["--good", *good, "--bad", __file__, "--process", "app.exe"],
    ):
        assert main(["compare", *arguments]) == 2
        output = capsys.readouterr()
        assert output.out == ""
        assert output.err.startswith("faildiff: ")
        assert output.err.count("\n") == 1


def test_mistakes_in_file_names_are_found_first(
    good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Reading can take minutes, and in the end the report would replace a log."""
    content = Path(bad).read_bytes()
    pattern, detour, new = tmp_path / "*.pml", tmp_path / "logs" / ".." / Path(bad).name, tmp_path / "new"
    for arguments, message in (
        (["--bad", str(tmp_path)], f"{tmp_path} is a folder. Name the logs in it, for example {pattern}"),
        (["--bad", str(pattern)], f"the same log is given twice: {good[0]}, {good[1]}, {good[2]}"),
        (["--bad", bad, "--json", str(detour)], f"--json would overwrite the log {detour}"),
        (["--bad", bad, "--json", str(tmp_path)], f"--json needs the name of a file, but {tmp_path} is a folder"),
        (["--bad", bad, "--json", str(new / "r.json")], f"--json: the folder {new} does not exist"),
    ):
        assert main(["compare", "--good", *good, *arguments, "--process", "app.exe"]) == 2
        output = capsys.readouterr()
        assert (output.out, output.err) == ("", f"faildiff: {message}\n")
    assert Path(bad).read_bytes() == content


def test_missing_log_is_noticed_before_the_others_are_read(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "damaged.pml").write_bytes(b"PML_")
    logs = [str(tmp_path / name) for name in ("damaged.pml", "missing.pml")]
    assert main(["compare", "--good", logs[0], "--bad", logs[1], "--process", "app.exe"]) == 2
    assert capsys.readouterr().err == f"faildiff: {logs[1]}: No such file or directory\n"


def test_log_that_another_program_has_open(
    good: list[str], bad: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(path: Path, *_: object) -> None:
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(Path, "open", refused)
    assert main(["compare", "--good", *good, "--bad", bad, "--process", "app.exe"]) == 2
    message = f"faildiff: {good[0]}: Permission denied. Maybe Process Monitor still has it open\n"
    assert capsys.readouterr().err == message


@pytest.mark.parametrize("option", ["--process", "--include-process"])
def test_name_that_matches_no_process(
    good: list[str], bad: str, option: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """After a typo, "No difference found" would look as if that process had been compared."""
    assert main(["compare", "--good", *good, "--bad", bad, "--process", "app.exe", option, "servise.exe"]) == 2
    assert capsys.readouterr().err == (
        "faildiff: no process matches servise.exe in any log. Processes in the logs: app.exe, explorer.exe. "
        "More about them: faildiff processes LOG\n"
    )


def test_name_that_matches_in_some_logs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A program can have a new name. A service that never ran can be the reason for everything that follows."""

    def app(log: Capture, *, name: str = "app.exe", service: bool = True) -> None:
        if service:
            log.start(r"C:\Acme\service.exe").main.do("ReadFile", r"C:\Acme\service.ini")
        log.start(rf"C:\Acme\{name}").main.do("ReadFile", r"C:\Acme\a.txt")

    good, bad = save(tmp_path, *runs(app)), save(tmp_path, play(app, 9, name="app2.exe", service=False))
    names = ["--process", "app.exe", "--process", "app2.exe", "--include-process", "service.exe"]
    main(["compare", "--good", *good, "--bad", *bad, *names])
    lines = [line.strip() for line in capsys.readouterr().out.splitlines() if "no process matches" in line]
    assert lines == ["run9.pml: no process matches service.exe"]


def test_crash_does_not_look_like_a_difference(
    good: list[str], bad: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python ends with exit code 1 after an exception. Here that means "difference found"."""

    def compare(*_: object) -> None:
        raise ValueError("C:\\Users\\kim\\secret.txt \x1b[2J")

    monkeypatch.setattr("faildiff.cli.compare", compare)
    monkeypatch.delenv("FAILDIFF_DEBUG", raising=False)
    arguments = ["compare", "--good", *good, "--bad", bad, "--process", "app.exe"]
    assert main(arguments) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err.startswith("faildiff: internal error, ValueError in cli.py line ")
    assert output.err.endswith(f" {ISSUES}\n")
    assert output.err.count("\n") == 1
    assert "kim" not in output.err
    monkeypatch.setenv("FAILDIFF_DEBUG", "1")
    with pytest.raises(ValueError, match="kim"):
        main(arguments)


def test_ctrl_c_ends_in_one_line(
    good: list[str], bad: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def compare(*_: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("faildiff.cli.compare", compare)
    try:
        assert main(["compare", "--good", *good, "--bad", bad, "--process", "app.exe"]) == 2
    except KeyboardInterrupt:  # would end the whole test run
        pytest.fail("the user sees a traceback")
    assert capsys.readouterr().err == "faildiff: interrupted\n"


def test_json_file(good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "report.json"
    arguments = ["compare", "--good", *good, "--bad", bad, "--process", "app.exe", "--json"]
    assert main([*arguments, str(target)]) == 1
    data = json.loads(target.read_text("utf-8"))
    assert data["items"][0]["path"] == SETTINGS
    assert capsys.readouterr().out.startswith(data["headline"])


def test_report_is_shown_even_when_the_json_file_cannot_be_written(
    good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: object, **__: object) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")

    target = tmp_path / "report.json"
    monkeypatch.setattr(Path, "write_text", refuse)
    assert main(["compare", "--good", *good, "--bad", bad, "--process", "app.exe", "--json", str(target)]) == 2
    output = capsys.readouterr()
    assert output.out.startswith("First significant difference: ")
    assert output.err == f"faildiff: {target}: No space left on device\n"


def test_report_that_does_not_fit_on_the_disk(
    good: list[str], bad: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """As in `faildiff ... > report.txt`. Exit code 1 would mean that the report is there."""

    class FullDisk(io.StringIO):
        def flush(self) -> None:
            raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr("sys.stdout", FullDisk())
    assert main(["compare", "--good", *good, "--bad", bad, "--process", "app.exe"]) == 2
    assert capsys.readouterr().err == "faildiff: cannot write the report: No space left on device\n"


def test_reader_that_stops_early(good: list[str], bad: str) -> None:
    """As in `faildiff ... | head -1`."""
    command = [sys.executable, "-m", "faildiff", "compare", "--good", *good, "--bad", bad, "--process", "app.exe"]
    environment = os.environ | {"PYTHONPATH": str(SOURCE)}
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment) as process:
        assert process.stdout and process.stderr
        process.stdout.close()
        assert process.stderr.read() == b""
    assert process.returncode == 1


@pytest.mark.parametrize(
    ("variable", "is_terminal", "has_colours"),
    [("", True, True), ("", False, False), ("NO_COLOR", True, False), ("TERM", True, False)],
)
def test_colours_and_short_lines_are_for_terminals(
    good: list[str], bad: str, variable: str, is_terminal: bool, has_colours: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In a file every path is complete."""

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return is_terminal

    monkeypatch.setenv("COLUMNS", "65")
    for name in ("NO_COLOR", "TERM"):
        monkeypatch.delenv(name, raising=False)
    if variable:
        monkeypatch.setenv(variable, "dumb")
    monkeypatch.setattr("faildiff.cli._enable_windows_colours", lambda: True)
    monkeypatch.setattr("sys.stdout", screen := Terminal())
    main(["compare", "--good", *good, "--bad", bad, "--process", "app.exe"])
    assert ("\x1b[" in screen.getvalue()) is has_colours
    assert (f"{SETTINGS}  SUCCESS -> ACCESS DENIED" in screen.getvalue()) is not is_terminal


@pytest.mark.parametrize("command", ["compare", "processes"])
def test_someone_who_waits_at_a_terminal_sees_what_goes_on(
    good: list[str], bad: str, command: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    arguments = ["compare", "--good", *good, "--bad", bad, "--process", "app.exe"]
    arguments = arguments if command == "compare" else ["processes", *good, bad]
    main(arguments)
    report, nothing = capsys.readouterr()
    assert nothing == "", "a file or a pipe gets no such lines"

    monkeypatch.setenv("COLUMNS", "50")
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    main(arguments)
    same, progress = capsys.readouterr()
    steps = [f"Reading {Path(log).name} ({number} of 4)" for number, log in enumerate([*good, bad], start=1)]
    steps += ["Comparing 4 runs", ""] if command == "compare" else [""]
    assert progress == "".join(f"\r{step:49}\r" for step in steps), "each one covers the last one, and nothing stays"
    assert same == report


def test_redacted_report(good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "report.json"
    main(["compare", "--good", *good, "--bad", bad, "--process", "app.exe", "--redact", "--json", str(target)])
    for text in (capsys.readouterr().out, target.read_text("utf-8")):
        assert "kim" not in text
        assert "SYNTH-PC" not in text


@pytest.mark.parametrize("options", [[], ["--top", "1", "--json", "my report.json"]], ids=["bare", "all"])
def test_demo_shows_the_command_that_does_the_same(
    options: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """For somebody who has nothing recorded yet. The command can be pasted, so names with a blank are in quotes."""
    monkeypatch.chdir(tmp_path)
    assert main(["demo", *options]) == 0, "1 would look like an error here"
    notice, line, empty, report = capsys.readouterr().out.split("\n", 3)
    assert "invented" in notice
    assert empty == ""
    files = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    assert len(files) == options.count("--json")
    program, *command = (quoted or plain for quoted, plain in re.findall(r'"([^"]*)"|(\S+)', line))
    assert program == "faildiff"
    assert main(command) == 1
    assert capsys.readouterr().out == report
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == files


def test_demo_without_names(capsys: pytest.CaptureFixture[str]) -> None:
    """The command would name the folder of faildiff, which is often in a profile."""
    assert main(["demo", "--redact"]) == 0
    notice, empty, headline, _ = capsys.readouterr().out.split("\n", 3)
    assert notice.endswith(" The command for the same report is left out, because nothing in it can be hidden.")
    assert (empty, headline.partition(":")[0]) == ("", "First significant difference")


def test_demo_that_cannot_write_its_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo", "--json", str(tmp_path)]) == 2
    assert capsys.readouterr().err.startswith("faildiff: --json needs the name of a file")


def test_equal_file_names_are_told_apart_by_their_folder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    logs = [play(acme, seed, label="log.pml", failure="config" if seed == 9 else "") for seed in (1, 2, 3, 9)]
    paths = [save(tmp_path / f"run{number}", log)[0] for number, log in enumerate(logs)]
    main(["compare", "--good", *paths[:3], "--bad", paths[3], "--process", "app.exe"])
    text = capsys.readouterr().out
    assert "Bad run run3/log.pml: exit code 5" in text
    assert "run0/log.pml: none" in text
    main(["compare", "--good", *paths[:3], "--bad", paths[3], "--process", "other.exe"])
    assert capsys.readouterr().err.startswith(f"faildiff: {paths[0]}: no process matches other.exe")


def test_equal_folder_names_are_told_apart_as_well(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    logs = [play(acme, seed, label="log.pml", failure="config" if seed == 9 else "") for seed in (1, 2, 3, 9)]
    folders = [tmp_path / name for name in ("good/1", "good/2", "good/3", "bad/1")]
    for folder in folders:
        folder.parent.mkdir(exist_ok=True)
    paths = [save(folder, log)[0] for folder, log in zip(folders, logs)]
    main(["compare", "--good", *paths[:3], "--bad", paths[3], "--process", "app.exe"])
    text = capsys.readouterr().out
    assert "\n--- good/1/log.pml  PID " in text
    assert "\n+++ bad/1/log.pml  PID " in text


@pytest.mark.parametrize("lacks", ["", "--good", "--bad", "--process"])
def test_wrong_usage(lacks: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHON_COLORS", "0")  # Python 3.14 colours the usage when FORCE_COLOR is set
    options = {"--good": "a.pml", "--bad": "b.pml", "--process": "app.exe"}
    given = [part for option, value in options.items() if option != lacks for part in (option, value)]
    with pytest.raises(SystemExit) as stop:
        main(["compare", *given] if lacks else [])
    assert stop.value.code == 2
    error = capsys.readouterr().err
    assert "usage: faildiff" in error
    assert f"the following arguments are required: {lacks or 'command'}\n" in error


@pytest.mark.parametrize("number", ["0", "-1", "1.5", "all"])
def test_impossible_number_of_differences(number: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["compare", "--top", number])
    assert "argument --top: must be a whole number, at least 1" in capsys.readouterr().err


def test_output_does_not_depend_on_the_hash_seed(good: list[str], bad: str) -> None:
    """Sets of strings have another order in every Python process. The report must not."""
    command = [sys.executable, "-m", "faildiff", "compare", "--good", *good, "--bad", bad, "--process", "app.exe"]
    outputs = set()
    for seed in ("0", "1", "2", "3"):
        environment = os.environ | {"PYTHONHASHSEED": seed, "PYTHONPATH": str(SOURCE), "PYTHONIOENCODING": "utf-8"}
        done = subprocess.run(command, capture_output=True, env=environment, check=False)
        assert done.returncode == 1, done.stderr
        assert done.stderr == b""
        outputs.add(done.stdout)
    assert len(outputs) == 1


def test_console_that_cannot_show_every_character(tmp_path: Path) -> None:
    """A Windows console with an old code page must not end in UnicodeEncodeError."""
    odd = "C:\\Acme\\日本語 😀.txt"

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        process = log.start()
        process.main.do("CreateFile", odd, result)
        process.exit()

    good, bad = save(tmp_path, *runs(app)), save(tmp_path, play(app, 9, result="ACCESS DENIED"))
    command = [sys.executable, "-m", "faildiff", "compare", "--good", *good, "--bad", *bad, "--process", "app.exe"]
    environment = os.environ | {"PYTHONPATH": str(SOURCE), "PYTHONIOENCODING": "cp1250"}
    done = subprocess.run(command, capture_output=True, env=environment, check=False)
    assert done.returncode == 1, done.stderr
    assert rb"\u65e5\u672c\u8a9e" in done.stdout
