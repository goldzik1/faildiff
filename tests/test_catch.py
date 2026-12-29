"""`faildiff catch`: recording until a run fails. Nothing is recorded here, and all logs are SYNTHETIC."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from faildiff import cli
from faildiff.catch import Caught, catch, pattern_of
from faildiff.cli import main
from faildiff.model import Process
from faildiff.record import Recording
from faildiff.scope import matches
from programs import LICENSE, SETTINGS, acme
from synth import play

PROGRAM = r"C:\Acme\app.exe"
GAPS = "gaps"  # a run whose log lacks events
STUCK = "stuck"  # the same, and the program does not end
CTRL_C = "Ctrl+C"


def play_runs(
    folder: Path, endings: Sequence[int | str | None], *, failures: int = 1, most: int = 99
) -> tuple[Caught, list[str]]:
    """Catch a failure of a program that ends like this, again and again in the last way."""
    told: list[str] = []
    waiting = list(endings)

    def record(log: Path) -> Recording:
        assert not log.exists()
        log.write_bytes(b"log")
        assert len(list(folder.iterdir())) <= 1 + 6 * failures + 3, "first run, good ones next to failures, bad ones"
        ending = waiting.pop(0) if len(waiting) > 1 else waiting[0]
        if ending == CTRL_C:
            raise KeyboardInterrupt
        code = ending if isinstance(ending, int) else 0 if ending == GAPS else None
        return Recording(log, 41022, 12.5, PROGRAM, code, ending not in (GAPS, STUCK))

    return catch(folder, record, failures=failures, most=most, tell=told.append), told


def names(paths: Sequence[Path]) -> list[str]:
    return [path.name for path in paths]


def test_goes_on_until_a_good_run_after_the_failure(tmp_path: Path) -> None:
    caught, told = play_runs(tmp_path, [0, 0, 0, 0, 0, 0, 0, 1, 0])
    assert names(caught.good) == ["good3.pml", "good4.pml", "good5.pml", "good6.pml", "good7.pml", "good9.pml"]
    assert names(caught.bad) == ["bad8.pml"]
    assert (caught.runs, caught.program) == (9, PROGRAM)
    assert {path.name for path in tmp_path.iterdir()} == {*names(caught.good), "bad8.pml"}, "older logs are deleted"
    assert told[0] == "run 1: exit code 0, 41,022 events, good1.pml"
    assert told[7] == "run 8: exit code 1, 41,022 events, bad8.pml"


def test_waits_for_more_failures_and_keeps_the_good_runs_next_to_them(tmp_path: Path) -> None:
    """These say most, because everything else had the least time to change."""
    caught, _ = play_runs(tmp_path, [*[0] * 8, 1, *[0] * 9, 1, *[0] * 9, 1, 0], failures=3)
    good = [*range(4, 9), 10, *range(14, 19), 20, *range(24, 29), 30]
    assert names(caught.good) == [f"good{number}.pml" for number in good]
    assert names(caught.bad) == ["bad9.pml", "bad19.pml", "bad29.pml"]
    assert {path.name for path in tmp_path.iterdir()} == {*names(caught.good), *names(caught.bad)}


def test_gives_up_with_fewer_failures_than_wanted(tmp_path: Path) -> None:
    caught, _ = play_runs(tmp_path, [0, 0, 1, 0], failures=2, most=12)
    assert (caught.runs, names(caught.bad)) == (12, ["bad3.pml"])
    assert names(caught.good) == [f"good{number}.pml" for number in (2, 4, 8, 9, 10, 11, 12)]


def test_early_failure_needs_more_good_runs(tmp_path: Path) -> None:
    caught, _ = play_runs(tmp_path, [1, 0, 1, 0, 0])
    assert names(caught.good) == ["good2.pml", "good4.pml", "good5.pml"]
    assert names(caught.bad) == ["bad1.pml", "bad3.pml"]


def test_frequent_failures_do_not_fill_the_disk(tmp_path: Path) -> None:
    caught, _ = play_runs(tmp_path, [1, 1, 1, 1, 1, 0, 0, 0])
    assert names(caught.bad) == ["bad1.pml", "bad2.pml", "bad3.pml"]
    assert len(list(tmp_path.iterdir())) == 6


def test_help_says_how_many_logs_there_can_be(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    row, counts = [0] * 9, []
    for failures in (1, 2, 3):
        folder = tmp_path / str(failures)
        folder.mkdir()
        play_runs(folder, [*row, *[1, *row] * (failures - 1), 1, 1, 1, 1, 0], failures=failures)
        counts.append(len(list(folder.iterdir())))
    with pytest.raises(SystemExit):
        main(["catch", "--help"])
    about = " ".join(capsys.readouterr().out.split())
    assert "at most {} logs: ".format(*counts) in about
    assert "With --failures 2 or 3 there can be {1} or {2}.".format(*counts) in about


@pytest.mark.parametrize(("ending", "good", "bad"), [(0, 5, 0), (1, 0, 3)], ids=["never", "always"])
def test_failure_that_does_not_come_or_does_not_go(ending: int, good: int, bad: int, tmp_path: Path) -> None:
    caught, _ = play_runs(tmp_path, [ending], most=12)
    assert (caught.runs, len(caught.good), len(caught.bad)) == (12, good, bad)


def test_log_with_gaps_is_not_used(tmp_path: Path) -> None:
    caught, told = play_runs(tmp_path, [1, GAPS, 0, 0, 0])
    assert names(caught.good) == ["good3.pml", "good4.pml", "good5.pml"]
    assert told[1] == "run 2: exit code 0, but the log lacks events and is not used"
    assert not (tmp_path / "run.pml").exists()


def test_first_run_is_used_only_if_there_are_not_enough_others(tmp_path: Path) -> None:
    """It fills caches, so it differs from the others. Yet it can be the only good one, if it breaks the next runs."""
    for folder, endings, good in (
        ("others", [0, 0, 1, 0], ["good2.pml", "good4.pml", "good5.pml"]),
        ("alone", [0, 1], ["good1.pml"]),
    ):
        (tmp_path / folder).mkdir()
        caught, _ = play_runs(tmp_path / folder, endings, most=6)
        assert names(caught.good) == good
        assert {path.name for path in (tmp_path / folder).iterdir()} == {*good, *names(caught.bad)}


@pytest.mark.parametrize("failures", [1, 2])
def test_program_that_hangs_is_the_last_run(failures: int, tmp_path: Path) -> None:
    caught, told = play_runs(tmp_path, [0, 0, None], failures=failures)
    assert (names(caught.good), names(caught.bad)) == (["good1.pml", "good2.pml"], ["bad3.pml"])
    assert told[-1] == "run 3: still running, 41,022 events, bad3.pml"


def test_program_that_hangs_is_the_last_run_even_without_a_usable_log(tmp_path: Path) -> None:
    caught, told = play_runs(tmp_path, [0, 0, STUCK, 0])
    assert (caught.runs, caught.bad) == (3, [])
    assert told[-1] == "run 3: still running, but the log lacks events and is not used"


@pytest.mark.parametrize("before", [[0, 1], [0, 0, 1, 0, 0]], ids=["at once", "later"])
def test_ctrl_c_ends_the_hunt(before: list[int], tmp_path: Path) -> None:
    caught, told = play_runs(tmp_path, [*before, CTRL_C], failures=2)
    assert (caught.runs, len(caught.good), len(caught.bad)) == (len(before) + 1, max(1, len(before) - 2), 1)
    assert told[-1] == f"run {caught.runs}: interrupted, so its log is not used"
    assert {path.name for path in tmp_path.iterdir()} == {*names(caught.good), *names(caught.bad)}


@pytest.mark.parametrize("before", [[], [0, 0], [1]], ids=["first run", "no failure", "no good run"])
def test_ctrl_c_with_nothing_to_compare(before: list[int], tmp_path: Path) -> None:
    with pytest.raises(KeyboardInterrupt):
        play_runs(tmp_path, [*before, CTRL_C])


@pytest.mark.parametrize(
    ("program", "arguments", "line"),
    [
        (PROGRAM, [], f'"{PROGRAM}"'),
        (PROGRAM, ["--fast", "two words"], f'"{PROGRAM}" --fast "two words"'),
        (PROGRAM, ['say "$HOME"', "100%"], f'"{PROGRAM}" "say \\"$HOME\\"" 100%'),
        (r"C:\Acme\run.cmd", [], r'C:\Windows\system32\cmd.exe /c ""C:\Acme\run.cmd""'),
        (r"C:\Acme\run.cmd", ["--fast"], r'C:\Windows\system32\cmd.exe /c ""C:\Acme\run.cmd" --fast"'),
    ],
)
def test_pattern_names_only_this_command(program: str, arguments: list[str], line: str) -> None:
    """Another process can run the same program, for example an editor that checks Python files all the time."""
    pattern = pattern_of(program, arguments)
    assert not re.search(r'["$%`]', pattern), "a shell would change it"
    others = f"{line} --slow", line.replace("Acme", "Other"), line.replace("--fast", "--slow")
    for other in {line, *others}:
        assert matches(Process(pid=4, name="x", command_line=other), [pattern]) is (other == line), other


@pytest.fixture
def recordings(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Stands in for the recording. Each item is the failure of a run, and all runs after them are good."""
    failures: list[str] = []

    def record(log: Path, procmon: str | None, program: Sequence[str], **options: Any) -> Recording:
        failure = failures.pop(0) if failures else ""
        log.write_bytes(play(acme, seed=len(failures) + 1, failure=failure).to_bytes())
        return Recording(log, 163, 0.1, program[0], 5 if failure else 0, True)

    monkeypatch.setattr(cli, "record", record)
    return failures


def test_command_compares_what_it_has_caught(
    recordings: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    symbols: list[list[Path]] = []
    monkeypatch.setattr(cli, "Symbols", symbols.append)  # which finds none
    recordings += ["", "", "", "config", ""]
    options = "--top", "3", "--markdown", "my logs/report.md", "--symbols", "build", "--symbols", "my libs"
    assert main(["catch", "my logs", *options, "--", PROGRAM]) == 1
    progress, notice, report = capsys.readouterr().out.split("\n\n", 2)
    assert progress.splitlines() == [
        "run 1: exit code 0, 163 events, good1.pml",
        "run 2: exit code 0, 163 events, good2.pml",
        "run 3: exit code 0, 163 events, good3.pml",
        "run 4: exit code 5, 163 events, bad4.pml",
        "run 5: exit code 0, 163 events, good5.pml",
    ]
    said, line = notice.splitlines()
    assert said == "The logs of 3 good runs and 1 bad run are in my logs. This command gives the same report:"
    assert SETTINGS in report.splitlines()[0]
    program, *command = (quoted or plain for quoted, plain in re.findall(r'"([^"]*)"|(\S+)', line))
    assert (program, main(command)) == ("faildiff", 1)
    assert capsys.readouterr().out == report
    assert symbols == [[Path("build"), Path("my libs")]] * 3, "before the first run, for the report, by hand"


def test_nothing_private_is_beside_the_report(
    recordings: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Somebody copies all of it. The command for the same report has the folder and the arguments of the program."""
    recordings += ["", "", "", "config", ""]
    assert main(["catch", str(tmp_path / "logs"), "--redact", "--", PROGRAM]) == 1
    _, notice, report = capsys.readouterr().out.split("\n\n", 2)
    assert notice == (
        "The logs of 3 good runs and 1 bad run are in the folder. "
        "The command for the same report is left out, because nothing in it can be hidden."
    )
    assert SETTINGS in report.splitlines()[0]


@pytest.mark.parametrize(
    ("options", "remark"),
    [
        (["--failures", "2"], ""),
        (
            ["--failures", "3", "--runs", "7"],
            "Only 2 failures instead of 3 in 7 runs, so faildiff compares what there is.\n\n",
        ),
    ],
    ids=["enough", "too few"],
)
def test_two_failures_with_different_reasons(
    options: list[str], remark: str, recordings: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recordings += ["", "", "", "config", "", "registry", ""]
    assert main(["catch", str(tmp_path / "logs"), *options, "--", PROGRAM]) == 1
    progress, _, rest = capsys.readouterr().out.partition("\n\n")
    assert progress.splitlines()[-1] == "run 7: exit code 0, 163 events, good7.pml"
    assert rest.startswith(f"{remark}The logs of 4 good runs and 2 bad runs are in ")
    report = rest.partition("\n\nThe bad runs fail in different ways: ")[2]
    assert re.findall(r"^  bad\d\.pml: score .* (\S+) returns", report, re.MULTILINE) == [SETTINGS, LICENSE]


@pytest.mark.parametrize("number", ["0", "4", "two"])
def test_impossible_number_of_failures(number: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["catch", "logs", "--failures", number, "--", PROGRAM])
    assert "argument --failures: must be a whole number from 1 to 3" in capsys.readouterr().err


def test_wrong_folder_of_symbols_is_found_before_the_first_run(recordings: list[str], tmp_path: Path) -> None:
    recordings += ["config"]
    assert main(["catch", str(tmp_path / "logs"), "--symbols", str(tmp_path / "typo"), "--", PROGRAM]) == 2
    assert recordings == ["config"]


def test_command_without_a_failure(recordings: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["catch", str(tmp_path / "logs"), "--runs", "2", "--", PROGRAM]) == 0
    assert capsys.readouterr().out.endswith("\n\nNo failure in 2 runs, so there is nothing to compare.\n")


def test_command_that_cannot_go_on(recordings: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    full = tmp_path / "full"
    full.mkdir()
    (full / "notes.txt").touch()
    (tmp_path / "taken").touch()
    for folder, program, message in (
        ("new", [], "catch needs a program that it can start again and again. Write it at the end, after --"),
        ("full", ["--", PROGRAM], f"{full} is not empty. Each failure needs a folder of its own"),
        ("taken", ["--", PROGRAM], f"{tmp_path / 'taken'} is a file, but the logs need a folder"),
        ("new", ["--runs", "2", "--", PROGRAM], "no run was good, so there is nothing to compare with"),
    ):
        recordings[:] = ["config", "config"]
        assert main(["catch", str(tmp_path / folder), *program]) == 2
        assert capsys.readouterr().err == f"faildiff: {message}\n"
