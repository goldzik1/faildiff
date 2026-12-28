"""The command itself, run like a user would run it. All logs are SYNTHETIC."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import rundiff
from programs import SETTINGS, acme
from rundiff.cli import main
from synth import Capture, play, runs

SOURCE = Path(rundiff.__file__).parents[1]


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
        assert output.err.startswith("rundiff: ")
        assert output.err.count("\n") == 1


def test_crash_does_not_look_like_a_difference(
    good: list[str], bad: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python ends with exit code 1 after an exception. Here that means "difference found"."""

    def compare(*_: object) -> None:
        raise ValueError("C:\\Users\\kim\\secret.txt \x1b[2J")

    monkeypatch.setattr("rundiff.cli.compare", compare)
    monkeypatch.delenv("RUNDIFF_DEBUG", raising=False)
    arguments = ["compare", "--good", *good, "--bad", bad, "--process", "app.exe"]
    assert main(arguments) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err.startswith("rundiff: internal error, ValueError in cli.py line ")
    assert output.err.count("\n") == 1
    assert "kim" not in output.err
    monkeypatch.setenv("RUNDIFF_DEBUG", "1")
    with pytest.raises(ValueError, match="kim"):
        main(arguments)


def test_json_file(good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "report.json"
    arguments = ["compare", "--good", *good, "--bad", bad, "--process", "app.exe", "--json"]
    assert main([*arguments, str(target)]) == 1
    data = json.loads(target.read_text("utf-8"))
    assert data["items"][0]["path"] == SETTINGS
    assert capsys.readouterr().out.startswith(data["headline"])


def test_report_is_shown_even_when_the_json_file_cannot_be_written(
    good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "no" / "such" / "folder.json"
    arguments = ["compare", "--good", *good, "--bad", bad, "--process", "app.exe", "--json", str(target)]
    assert main(arguments) == 2
    output = capsys.readouterr()
    assert output.out.startswith("First significant difference: ")
    assert "folder.json" in output.err


def test_reader_that_stops_early(good: list[str], bad: str) -> None:
    """As in `rundiff ... | head -1`."""
    command = [sys.executable, "-m", "rundiff", "compare", "--good", *good, "--bad", bad, "--process", "app.exe"]
    environment = os.environ | {"PYTHONPATH": str(SOURCE)}
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment) as process:
        assert process.stdout and process.stderr
        process.stdout.close()
        assert process.stderr.read() == b""
    assert process.returncode == 1


def test_redacted_report(good: list[str], bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "report.json"
    main(["compare", "--good", *good, "--bad", bad, "--process", "app.exe", "--redact", "--json", str(target)])
    for text in (capsys.readouterr().out, target.read_text("utf-8")):
        assert "kim" not in text
        assert "SYNTH-PC" not in text


def test_equal_file_names_are_told_apart_by_their_folder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    logs = [play(acme, seed, label="log.pml", failure="config" if seed == 9 else "") for seed in (1, 2, 3, 9)]
    paths = [save(tmp_path / f"run{number}", log)[0] for number, log in enumerate(logs)]
    main(["compare", "--good", *paths[:3], "--bad", paths[3], "--process", "app.exe"])
    text = capsys.readouterr().out
    assert "Bad run run3/log.pml: exit code 5" in text
    assert "run0/log.pml: none" in text


@pytest.mark.parametrize(
    "arguments", [[], ["compare"], ["compare", "--good", "a", "--bad", "b"], ["compare", "--top", "0"]]
)
def test_wrong_usage(arguments: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        main(arguments)
    assert stop.value.code == 2
    assert "usage: rundiff" in capsys.readouterr().err


def test_output_does_not_depend_on_the_hash_seed(good: list[str], bad: str) -> None:
    """Sets of strings have another order in every Python process. The report must not."""
    command = [sys.executable, "-m", "rundiff", "compare", "--good", *good, "--bad", bad, "--process", "app.exe"]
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
    command = [sys.executable, "-m", "rundiff", "compare", "--good", *good, "--bad", *bad, "--process", "app.exe"]
    environment = os.environ | {"PYTHONPATH": str(SOURCE), "PYTHONIOENCODING": "cp1250"}
    done = subprocess.run(command, capture_output=True, env=environment, check=False)
    assert done.returncode == 1, done.stderr
    assert rb"\u65e5\u672c\u8a9e" in done.stdout
