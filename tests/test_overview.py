"""The command "faildiff processes", run like a user would run it. All logs are SYNTHETIC."""

from __future__ import annotations

import io
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

import pytest

from faildiff.cli import main
from synth import MORNING, SECOND, VM, Capture, play, reads, script

DAY = 24 * 3600 * SECOND
FORMATS = pytest.mark.parametrize("csv", [False, True], ids=["PML", "CSV"])


def family(log: Capture) -> None:
    """A program with a child and a grandchild, and a tool that is there before the log begins."""
    tool = log.running(r"C:\Acme\tool.exe", "--tray")
    app = log.start(arguments="--fast")
    app.main.do("ReadFile", r"C:\Acme\a.txt", after=2.0)
    helper = log.start(r"C:\Acme\helper.exe", by=app)
    log.start(r"C:\Acme\worker.exe", "--id 1", by=helper).exit(0xC0000005)
    tool.main.do("ReadFile", r"C:\Acme\tool.ini")
    tool.exit(3)
    app.exit()


def save(folder: Path, *logs: Capture, csv: bool = False) -> list[str]:
    return [str(log.save_csv(folder) if csv else log.save(folder)) for log in logs]


def listing(capsys: pytest.CaptureFixture[str], *arguments: str) -> str:
    assert main(["processes", *arguments]) == 0
    return capsys.readouterr().out


def rows(text: str) -> list[tuple[str, ...]]:
    """PID, number of events, state and program of the listed processes. A program keeps its indentation."""
    _, head, *lines = text.splitlines()
    first, second, third = head.index("PID") + 3, head.index("Events") + 6, head.index("Program")
    columns = slice(first), slice(first, second), slice(second, third)
    lines = [line for line in lines if line[:first].strip().isdigit()]
    return [(*(line[column].strip() for column in columns), line[third:]) for line in lines]


@FORMATS
def test_what_is_shown_of_a_log(tmp_path: Path, capsys: pytest.CaptureFixture[str], csv: bool) -> None:
    """Which name to give to --process, and whether the log has the program from its start to its end."""
    log = play(family, 1)
    text = listing(capsys, *save(tmp_path, log, csv=csv))
    seconds = (log.clock - log.writer.events[0].time) / SECOND
    assert text.startswith(f"{'run1.csv: CSV' if csv else 'run1.pml: PML'}, 32 events in {seconds:.1f} s\n")
    assert seconds > 1
    explorer, tool, app, helper, worker = (str(program.pid) for program in log.programs)
    assert rows(text) == [
        (explorer, "4", "already running", r"explorer.exe  C:\Windows\explorer.exe"),
        (tool, "3", "exit code 3, no start", r'  tool.exe  "C:\Acme\tool.exe" --tray'),
        (app, "10", "exit code 0", r'  app.exe  "C:\Acme\app.exe" --fast'),
        (helper, "7", "still running", r'    helper.exe  "C:\Acme\helper.exe"'),
        (worker, "8", "exit code 0xC0000005", r'      worker.exe  "C:\Acme\worker.exe" --id 1'),
    ]


def test_processes_that_a_parent_starts_are_in_order_of_time(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The log can list them in another order."""
    log = Capture(1)
    app = log.start()
    for name in ("b", "a", "c"):
        log.start(rf"C:\Acme\{name}.exe", by=app)
    begin = [process.start_time for process in log.writer.processes]
    log.writer.processes[2:] = [
        replace(process, start_time=time) for process, time in zip(log.writer.processes[2:], (begin[3], begin[4], 7))
    ]
    programs = [row[3].split()[0] for row in rows(listing(capsys, *save(tmp_path, log)))]
    assert programs == ["explorer.exe", "app.exe", "c.exe", "b.exe", "a.exe"]


def test_processes_that_do_nothing_are_only_counted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Process Monitor takes samples of every process, so all of them have records."""
    log = Capture(1)
    idle = [log.running(rf"C:\Acme\idle{number}.exe") for number in range(3)]
    app = log.start()
    for program in (*idle, app):
        program.main.do("Process Profiling")
    path = save(tmp_path, log)[0]
    text = listing(capsys, path)
    assert [row[1:] for row in rows(text)][1:] == [("6", "still running", r'  app.exe  "C:\Acme\app.exe"')]
    assert text.endswith("  3 more processes without events, see --all\n")
    text = listing(capsys, path, "--all")
    assert [row[1:3] for row in rows(text)] == [
        ("4", "already running"), *[("0", "no events")] * 3, ("6", "still running"),
    ]  # fmt: skip
    assert "without events" not in text
    assert listing(capsys, path, "--process", "idle1.exe").endswith("\n  1 process without events, see --all\n")


@pytest.mark.parametrize(
    ("patterns", "names"),
    [
        (["APP"], ["app.exe", "helper.exe", "worker.exe"]),
        (["*--id 1"], ["worker.exe"]),
        (["tool.exe", "worker.exe"], ["tool.exe", "worker.exe"]),
    ],
)
@FORMATS
def test_only_one_program_and_what_it_starts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], csv: bool, patterns: Sequence[str], names: Sequence[str]
) -> None:
    options = [part for pattern in patterns for part in ("--process", pattern)]
    found = rows(listing(capsys, *save(tmp_path, play(family, 1), csv=csv), *options))
    assert [row[3].split()[0] for row in found] == names
    assert not found[0][3].startswith(" "), "its parent is not listed"


def test_one_bad_log_does_not_hide_the_others(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    logs = save(tmp_path, play(family, 1), play(script(), 2, on=VM), play(family, 3))
    damaged = tmp_path / "damaged.pml"
    damaged.write_bytes(b"PML_")
    assert main(["processes", str(damaged), *logs, "--process", "tool.exe"]) == 2
    output = capsys.readouterr()
    titles = [line.partition(",")[0] for line in output.out.splitlines() if " events in " in line]
    assert titles == ["run1.pml: PML", "run3.pml: PML"]
    first, second = output.err.splitlines()
    assert first == f"faildiff: {damaged}: damaged or incomplete PML file, maybe a copy that was cut off"
    assert second.startswith(f"faildiff: {logs[1]}: no process matches tool.exe. The program may not have started")
    assert main(["processes", str(damaged)]) == 2
    assert capsys.readouterr().out == ""


def test_names_and_secrets_are_hidden_like_in_a_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    arguments = r"--user kim --password hunter2 --out C:\Users\lee\out.txt"
    logs = [play(script(arguments=arguments), seed, label="kim.pml") for seed in (1, 2)]
    for name in "ab":
        (tmp_path / name).mkdir()
    paths = [save(tmp_path / name, log)[0] for name, log in zip("ab", logs)]
    text = listing(capsys, *paths, "--redact")
    assert text.count(r"--user <user1> --password <redacted> --out C:\Users\<user2>\out.txt") == 2
    assert "a/<user1>.pml: PML" in text
    assert "hunter2" in listing(capsys, *paths)


@pytest.mark.parametrize("columns", [30, 70, 100])
def test_long_command_lines_are_shortened_on_a_terminal_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, columns: int
) -> None:
    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    path = save(tmp_path, play(script(arguments="--open file.txt " * 50 + "--end"), 1))[0]
    monkeypatch.setenv("COLUMNS", str(columns))
    assert "--open file.txt --end\n" in listing(capsys, path)
    with monkeypatch.context() as patch:
        patch.setattr("sys.stdout", screen := Terminal())
        assert main(["processes", path]) == 0
    text = screen.getvalue()
    assert max(map(len, text.splitlines())) < max(columns, 70), "a terminal can be too narrow for the names"
    assert "  app.exe  " in text
    assert text.count("...\n") == (1 if columns == 100 else 2), "explorer.exe fits into the widest one"


@FORMATS
def test_text_of_a_log_cannot_deceive(tmp_path: Path, capsys: pytest.CaptureFixture[str], csv: bool) -> None:
    app = script(image="C:\\Acme\\a\u202ecod.exe", arguments="--name \x1b[2J\n  1234  5  exit code 0  other.exe")
    text = listing(capsys, *save(tmp_path, play(app, 1), csv=csv))
    assert r"a\u202ecod.exe" in text
    assert r"--name \x1b[2J\n  1234  5  exit code 0" in text
    assert len(rows(text)) == 2


def test_parents_that_form_a_circle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The parent had ended before the log began, and one of its descendants has got its process ID."""
    header = "Process Name,PID,Operation,Path,Result,Parent PID,Time of Day\n"
    lines = [f"{name}.exe,{pid},ReadFile,C:\\a,SUCCESS,{by},10:00:00\n" for name, pid, by in (("a", 4, 8), ("b", 8, 4))]
    log = tmp_path / "log.csv"
    log.write_text(header + "".join(lines), "utf-8")
    assert [row[3] for row in rows(listing(capsys, str(log)))] == ["a.exe", "  b.exe"]


def test_long_chain_of_processes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Each one starts the next. With all levels indented, the list of a small log would fill the disk."""
    log = Capture(1)
    last = log.desktop
    for _ in range(3000):
        last = log.running(by=last)
        last.main.do("ReadFile", r"C:\Acme\a.txt")
    text = listing(capsys, *save(tmp_path, log))
    assert len(rows(text)) == 3001
    assert max(map(len, text.splitlines())) < 100


@FORMATS
def test_log_without_process_events(tmp_path: Path, capsys: pytest.CaptureFixture[str], csv: bool) -> None:
    """A process that was not there before would look like one that was."""
    log = play(family, 1)
    log.writer.events = [event for event in log.writer.events if event.op in ("ReadFile", "Process Profiling")]
    text = listing(capsys, *save(tmp_path, log, csv=csv))
    assert text.count("unknown") == 2
    assert "  No process events at all, so the log does not tell how a process ended. Was a filter active?\n" in text


@pytest.mark.parametrize("before", [0.0, 1.0], ids=["day", "night"])
def test_csv_log_that_goes_on_after_midnight(tmp_path: Path, capsys: pytest.CaptureFixture[str], before: float) -> None:
    """The export has the time of day only."""
    begin = MORNING - MORNING % DAY + DAY - int(before * SECOND)
    log = Capture(0, begin=begin)
    log.wait(5)
    assert " events in 5.0 s\n" in listing(capsys, *save(tmp_path, log, csv=True))


def test_export_without_details(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = play(family, 1).save_csv(tmp_path, without=["Detail", "Command Line", "Time of Day"])
    text = listing(capsys, str(path))
    assert text.startswith("run1.csv: CSV, 32 events\n")
    assert rows(text)[2][2:] == ("exited, code not recorded", r"  app.exe  C:\Acme\app.exe")


def test_events_that_nobody_can_decode_are_counted_all_the_same(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Counting takes no look into them, which is also what makes it fast."""
    unknown = ("RegQueryKey", r"HKCU\Acme", {"information_class": 99})
    text = listing(capsys, *save(tmp_path, play(script(unknown, *reads(5)), 1)))
    assert rows(text)[1][1] == "14"
    assert "not counted" not in text


def test_damaged_parts_of_a_log(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = play(script(*reads(5)), 1)
    log.writer.events[-1].process = 99
    path = log.save(tmp_path)
    assert listing(capsys, str(path)).endswith("\n  1 damaged event not counted\n")
    path = play(script(*reads(5)), 1).save_csv(tmp_path)
    path.write_bytes(path.read_bytes()[:-60])
    assert listing(capsys, str(path)).endswith("\n  1 incomplete row not counted\n")
