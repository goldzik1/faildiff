"""Command line interface."""

from __future__ import annotations

import argparse
import errno
import gc
import glob
import os
import re
import shutil
import sys
import traceback
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path

from . import __version__
from .catch import MOST_FAILURES, catch, pattern_of
from .compare import compare
from .loading import load_overview, load_runs
from .model import InputError, Run, counted, whole_number
from .record import DOWNLOAD, FOLDER_VARIABLE, Recording, record, summary_of
from .redact import Redactor
from .report.content import Report, build_report
from .report.find import as_recorded
from .report.html import render_html
from .report.jsonfile import render_json
from .report.markdown import render_markdown
from .report.processes import render_processes
from .report.terminal import render_terminal, safe
from .scope import Selection
from .symbols import Symbols

EXIT_SAME, EXIT_DIFFERENT, EXIT_ERROR = 0, 1, 2
EXIT_OK = 0  # of a command that does not tell with its exit code whether there is a difference
ISSUES = "https://github.com/goldzik1/faildiff/issues"

_TOP = 20  # differences in a report
_WITH_PROGRAM = ("record", "catch")  # commands with a program after --

# Reports in files, by the option that names the file.
_FORMATS: Mapping[str, Callable[[Report], str]] = {
    "html": render_html,
    "markdown": render_markdown,
    "json": render_json,
}

_RECORDING = """\
how to record:
  "faildiff record" does all of this, see faildiff record --help. By hand it goes like this:

  1. Start Process Monitor as administrator. It captures at once.
  2. Run the program until it works or fails.
  3. Stop the capture (Ctrl+E) and save it under a new name: File > Save, "All events",
     format PML. Events that you do not save are gone when Process Monitor is closed.
  4. Clear the list (Ctrl+X) and start the capture again (Ctrl+E) for the next run.

  Record at least three good runs and, if you can, two bad ones. Alternate them (good, bad,
  good, bad, good) and start each run from the same state. What differs between good runs is
  noise, so it helps when nothing else differs between good and bad ones.

  A CSV export works too, but has no call sites. Do not sort it.

exit code:
  0  no significant difference
  1  a significant difference was found, or the bad runs end in another way than the good ones.
     With fewer than three good runs nothing can be rated, so any difference gives 1.
  2  error
"""

_STATES = """\
states:
  exit code 0            the process ended within the log
  still running          it started within the log and did not end there
  already running        it started before the log began and did not end in it
  exit code 0, no start  it started before the log began, so the log lacks what it did first

Records that Process Monitor makes of every process from time to time do not count as its events.
"""

_DEMO_EXIT = """\
exit code:
  0  the report was written. It shows a significant difference, so "faildiff compare" would end
     with 1 here, but in a demonstration that would look like an error.
  2  error
"""

_PROCESS_MONITOR = f"""\
Process Monitor is not included. Download it from
{DOWNLOAD} and read its licence, because faildiff
accepts it for you."""

_ABOUT_RECORDING = f"""\
{_PROCESS_MONITOR}

Recording needs administrator rights, and a program that faildiff starts gets them as well. If it
should not have them, leave it out and start it yourself.

Ctrl+C ends the recording early. The log is closed properly then, too.

examples:
  faildiff record good1.pml --procmon C:\\Tools\\ProcessMonitor -- C:\\Acme\\app.exe /fast
  faildiff record bad1.pml --procmon C:\\Tools\\ProcessMonitor

exit code:
  0  the log is complete
  2  error, or the log lacks events
"""

_ABOUT_CATCHING = f"""\
A run is good when the program ends with exit code 0. A program that says it in another way needs
a script around it. A run that takes longer than --timeout is bad and the last one, because the
program is still there. After the last failure faildiff goes on until there are three good runs
and one of them came later. Ctrl+C ends the hunt, and what was caught until then is compared.

FOLDER keeps at most 9 logs: the last five good runs before the failure, one after it and three
bad ones. With --failures 2 or 3 there can be 15 or 21. While faildiff records, the log of the
first run is there as well. Each log can have 100 MB, because Process Monitor records the whole
computer.

{_PROCESS_MONITOR}

Recording needs administrator rights, and the program gets them as well.

example, for a test that fails now and then:
  faildiff catch flaky --procmon C:\\Tools\\ProcessMonitor -- py -m pytest tests\\test_sync.py

exit code:
  0  no run has failed, or there is no significant difference
  1  a significant difference was found, see faildiff compare --help
  2  error
"""


def main(arguments: Sequence[str] | None = None) -> int:
    own, program = _without_program(sys.argv[1:] if arguments is None else arguments)
    parser = _parser()
    options, unknown = parser.parse_known_args(own, argparse.Namespace(program=program))
    if unknown:
        hint = ". The program to record comes after --" if options.command in _WITH_PROGRAM else ""
        parser.error(f"unrecognized arguments: {' '.join(unknown)}{hint}")
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    # Millions of events stay in memory until the end. Looking through them for garbage as often as usual took an
    # eighth of the time and saved no memory.
    gc.set_threshold(200_000, 20, 100)
    try:
        return int(options.run(options))  # each command says which function does its work
    except InputError as error:
        _complain(error)
    except KeyboardInterrupt:
        print("faildiff: interrupted", file=sys.stderr)
    except Exception as error:  # Python would exit with 1, which means "difference found"
        if os.environ.get("FAILDIFF_DEBUG"):
            raise
        print(
            f"faildiff: internal error, {_place(error)}. FAILDIFF_DEBUG=1 shows the traceback, which can contain "
            f"names from the logs. Please report the error at {ISSUES}",
            file=sys.stderr,
        )
    return EXIT_ERROR


def _complain(error: InputError) -> None:
    print(f"faildiff: {safe(str(error))}", file=sys.stderr)


def _place(error: Exception) -> str:
    """Kind of the error and the last line of faildiff that was reached."""
    package = Path(__file__).parent
    lines = [step for step in traceback.extract_tb(error.__traceback__) if Path(step.filename).is_relative_to(package)]
    return f"{type(error).__name__} in {Path(lines[-1].filename).name} line {lines[-1].lineno}"


def _without_program(arguments: Sequence[str]) -> tuple[Sequence[str], Sequence[str]]:
    """Take off the program that should run. argparse loses it when an option comes between it and the name before."""
    if "--" not in arguments or arguments[0] not in _WITH_PROGRAM:
        return arguments, []
    end = arguments.index("--")
    return arguments[:end], arguments[end + 1 :]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="faildiff", description="git diff for runs of the same program on Windows, based on Process Monitor logs."
    )
    parser.add_argument("--version", action="version", version=f"faildiff {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    _add_compare(commands)
    _add_record(commands)
    _add_catch(commands)
    _add_processes(commands)
    _add_demo(commands)
    return parser


def _add_compare(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    command = commands.add_parser(
        "compare",
        help="find the first significant difference between good and bad runs",
        description="Compare logs of runs that work with at least one run that does not.",
        epilog=_RECORDING,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    command.set_defaults(run=_compare)
    command.add_argument(
        "--good", nargs="+", action="extend", required=True, metavar="LOG",
        help="logs of good runs, three or more if possible; * and ? allowed",
    )  # fmt: skip
    command.add_argument(
        "--bad", nargs="+", action="extend", required=True, metavar="LOG", help="logs of bad runs; * and ? allowed"
    )
    command.add_argument(
        "--process", action="append", required=True, metavar="NAME",
        help="program to compare, with its child processes: name, full path or command line, * and ? allowed; "
        "may be repeated",
    )  # fmt: skip
    command.add_argument(
        "--include-process", action="append", default=[], metavar="NAME",
        help="also take this process, for example a service that works for the program; may be repeated",
    )  # fmt: skip
    command.add_argument(
        "--find", action="append", default=[], metavar="TEXT",
        help="also say what became of each operation with this text in its path, for example of a file that the report "
        "does not show; * and ? allowed; may be repeated",
    )  # fmt: skip
    _add_symbols(command)
    _add_report_options(command)


def _add_processes(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    command = commands.add_parser(
        "processes",
        help="list the processes in a log, to find the name for --process and to check a recording",
        description="List the processes in logs, each one below the process that started it.",
        epilog=_STATES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    command.set_defaults(run=_processes)
    command.add_argument("logs", nargs="+", metavar="LOG", help="logs, PML or CSV; * and ? allowed")
    command.add_argument(
        "--process", action="append", default=[], metavar="NAME",
        help="list only this program with its child processes; the name works like in compare; may be repeated",
    )  # fmt: skip
    command.add_argument("--all", action="store_true", help="also list the processes without events")
    _add_redact(command)


def _add_demo(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    command = commands.add_parser(
        "demo",
        help="show the report for an invented program, without recording anything",
        description="Show what a report looks like: compare the logs of an invented program that come with faildiff.",
        epilog=_DEMO_EXIT,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    command.set_defaults(run=_demo)
    _add_report_options(command)


def _add_symbols(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--symbols", action="append", default=[], type=Path, metavar="FOLDER",
        help="folder with the program files and their PDB files, to name the function and the line of each call; "
        "may be repeated, works only on Windows",
    )  # fmt: skip


def _add_report_options(command: argparse.ArgumentParser) -> None:
    """What every command that ends in a report has in common."""
    command.add_argument(
        "--html", type=Path, metavar="FILE",
        help="also write the report as a web page: one file with more details, which loads nothing from a network",
    )  # fmt: skip
    command.add_argument(
        "--markdown", type=Path, metavar="FILE",
        help="also write the report as Markdown, for an issue or a pull request",
    )  # fmt: skip
    command.add_argument("--json", type=Path, metavar="FILE", help="also write the report as JSON")
    command.add_argument(
        "--top", type=_positive, default=_TOP, metavar="N",
        help=f"number of differences to list in each report (default: {_TOP})",
    )  # fmt: skip
    _add_redact(command)


def _add_redact(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--redact", action="store_true",
        help="hide user names, computer names, account IDs, mail addresses and secrets; read the output all the same "
        "before you share it",
    )  # fmt: skip


def _add_record(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    command = commands.add_parser(
        "record",
        help="record one run with Process Monitor",
        usage="%(prog)s [options] LOG [-- PROGRAM [ARGUMENT ...]]",
        description="Record one run of a program with Process Monitor and close the log properly.\n\n"
        "After -- comes the program with its arguments. Without it, you start the program yourself and press\n"
        "Enter when it has ended.",
        epilog=_ABOUT_RECORDING,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    command.set_defaults(run=_record)
    command.add_argument("log", type=Path, metavar="LOG", help="the log to write, a new file with the ending .pml")
    _add_recording_options(command)


def _add_catch(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    command = commands.add_parser(
        "catch",
        help="record a program again and again until it fails, and compare the failure with the good runs",
        usage="%(prog)s [options] FOLDER -- PROGRAM [ARGUMENT ...]",
        description="Find out about a failure that comes only now and then: record one run after the other until one\n"
        "fails, and compare it with the good ones.",
        epilog=_ABOUT_CATCHING,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    command.set_defaults(run=_catch)
    command.add_argument("folder", type=Path, metavar="FOLDER", help="where to put the logs, a new or empty folder")
    command.add_argument(
        "--failures", type=_between(1, MOST_FAILURES), default=1, metavar="N",
        help=f"go on until the program has failed this number of times, 1 to {MOST_FAILURES} (default: 1); a second "
        "failure removes what merely happened by chance in the first",
    )  # fmt: skip
    command.add_argument(
        "--runs", type=_positive, default=100, metavar="N", help="give up after this number of runs (default: 100)"
    )
    _add_recording_options(command)
    _add_symbols(command)
    _add_report_options(command)


def _add_recording_options(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--procmon", metavar="FOLDER",
        help="folder with the unpacked Process Monitor, or one of the programs in it "
        f"(default: the environment variable {FOLDER_VARIABLE})",
    )  # fmt: skip
    command.add_argument(
        "--directory", type=Path, metavar="FOLDER", help="current directory of the program (default: this one)"
    )
    command.add_argument(
        "--timeout", type=_between(1, 3000), metavar="SECONDS",
        help="how long to wait for the end of the program; then the recording ends and the program goes on "
        "(default: 120, at most 3000)",
    )  # fmt: skip
    command.add_argument(
        "--settle", type=_between(0, 60), metavar="SECONDS",
        help="how long to go on recording after the end of the program, because some events arrive late "
        "(default: 2, at most 60)",
    )  # fmt: skip


def _between(least: int, most: int) -> Callable[[str], int]:
    def number(text: str) -> int:
        value = whole_number(text)
        if value is None or not least <= value <= most:
            raise argparse.ArgumentTypeError(f"must be a whole number from {least} to {most}")
        return value

    return number


def _positive(text: str) -> int:
    value = whole_number(text)
    if value is None or value < 1:
        raise argparse.ArgumentTypeError("must be a whole number, at least 1")
    return value


def _compare(options: argparse.Namespace) -> int:
    find = [as_recorded(text) for text in options.find]
    if "" in find:
        raise InputError("--find needs a text, for example a part of the name of a file")
    selection = Selection(tuple(options.process), tuple(options.include_process))
    good_paths, bad_paths = _expand(options.good), _expand(options.bad)
    paths = [*good_paths, *bad_paths]
    files = _files(options)
    _check_names(paths, files)
    symbols = Symbols(options.symbols) if options.symbols else None
    with _progress() as tell:
        runs = load_runs(paths, selection, lambda path: tell(_reading(path, paths)))
        _label(runs)
        good, bad = runs[: len(good_paths)], runs[len(good_paths) :]
        redactor = Redactor(runs, map(str, options.symbols)) if options.redact else None
        tell(f"Comparing {len(runs)} runs")
        report = build_report(compare(good, bad), top=options.top, redactor=redactor, symbols=symbols, find=find)
    problems = []
    for name, path in files.items():
        text = _FORMATS[name](report)
        # The policy of the page has hashes of its style and script. Line ends of Windows would change both.
        line_end = "\n" if name == "html" else None
        try:
            path.write_text(text, encoding="utf-8", newline=line_end)
        except OSError as error:
            problems.append(f"{path}: {error.strerror or error}")
    _show(render_terminal(report, colour=_supports_colour(), width=_width()))
    if problems:
        raise InputError("; ".join(problems))
    return EXIT_DIFFERENT if report.is_significant else EXIT_SAME


def _processes(options: argparse.Namespace) -> int:
    paths = _expand(options.logs)
    _check_names(paths, {})
    overviews, problems = [], []
    with _progress() as tell:
        for path in paths:
            tell(_reading(path, paths))
            try:
                overviews.append(load_overview(path, Selection(tuple(options.process))))
            except InputError as error:  # what is wrong with one log must not hide the others
                problems.append(error)
    if runs := [overview.run for overview in overviews]:
        _label(runs)
        if options.redact:
            redactor = Redactor(runs)
            for run in runs:
                redactor.apply_to_run(run)
        _show("\n".join(render_processes(one, with_idle=options.all, width=_width()) for one in overviews))
    for problem in problems:
        _complain(problem)
    return EXIT_ERROR if problems else EXIT_OK


def _demo(options: argparse.Namespace) -> int:
    """Print a command that compares the example logs, and do the same as this command."""
    logs = Path(__file__).parent / "demo"
    command = ["compare", "--good", str(logs / "good*.pml"), "--bad", str(logs / "bad1.pml"), "--process", "app.exe"]
    command += _report_options(options)
    _compare_openly("app.exe and its four logs are invented.", command)
    return EXIT_OK


def _compare_openly(notice: str, command: Sequence[str]) -> int:
    """Say which command does the same, and do it."""
    if "--redact" in command:  # it has to work when it is pasted, so no mark can stand for a password in it
        _show(f"{notice} The command for the same report is left out, because nothing in it can be hidden.\n\n")
    else:
        _show(f"{notice} This command gives the same report:\nfaildiff {' '.join(map(_quoted, command))}\n\n")
    return _compare(_parser().parse_args(command))


def _files(options: argparse.Namespace) -> dict[str, Path]:
    """The reports to write, by the option that names the file."""
    return {name: path for name in _FORMATS if (path := getattr(options, name))}


def _report_options(options: argparse.Namespace) -> list[str]:
    """What _add_report_options() has understood, as somebody would type it."""
    given = [part for name, path in _files(options).items() for part in (f"--{name}", str(path))]
    given += ["--top", str(options.top)] if options.top != _TOP else []
    return given + ["--redact"] * options.redact


def _quoted(argument: str) -> str:
    """Double quotes are the only ones that PowerShell and cmd have in common."""
    return argument if re.fullmatch(r"[\w.-]+", argument) else f'"{argument}"'


def _record(options: argparse.Namespace) -> int:
    if not options.program and (options.timeout is not None or options.directory):
        raise InputError("--timeout and --directory need a program that faildiff starts. Write it at the end, after --")
    recording = _record_to(options.log, options)
    _show(summary_of(recording))
    return EXIT_OK if recording.is_complete else EXIT_ERROR


def _record_to(log: Path, options: argparse.Namespace) -> Recording:
    return record(
        log, options.procmon, options.program,
        directory=options.directory or Path.cwd(), timeout=options.timeout, settle=options.settle,
    )  # fmt: skip


def _catch(options: argparse.Namespace) -> int:
    if not options.program:
        raise InputError("catch needs a program that it can start again and again. Write it at the end, after --")
    folder = options.folder
    if folder.is_file():
        raise InputError(f"{folder} is a file, but the logs need a folder")
    try:
        folder.mkdir(exist_ok=True)
        if any(folder.iterdir()):
            raise InputError(f"{folder} is not empty. Each failure needs a folder of its own")
    except OSError as error:
        raise InputError(f"{folder}: {error.strerror or error}") from error
    _check_names([], _files(options))
    if options.symbols:
        Symbols(options.symbols)  # so that nobody learns of a wrong name only after the last run
    caught = catch(
        folder, lambda log: _record_to(log, options),
        failures=options.failures, most=options.runs, tell=lambda line: _show(f"{safe(line)}\n"),
    )  # fmt: skip
    if not caught.bad:
        _show(f"\nNo failure in {counted(caught.runs, 'run')}, so there is nothing to compare.\n")
        return EXIT_SAME
    if not caught.good:
        raise InputError("no run was good, so there is nothing to compare with")
    if len(caught.bad) < options.failures:
        found = f"{counted(len(caught.bad), 'failure')} instead of {options.failures}"
        _show(f"\nOnly {found} in {caught.runs} runs, so faildiff compares what there is.\n")
    command = ["compare", "--good", str(folder / "good*.pml"), "--bad", str(folder / "bad*.pml")]
    command += ["--process", pattern_of(caught.program, options.program[1:]), *_report_options(options)]
    command += [part for symbols in options.symbols for part in ("--symbols", str(symbols))]
    kept = f"{counted(len(caught.good), 'good run')} and {counted(len(caught.bad), 'bad run')}"
    place = "the folder" if options.redact else folder
    return _compare_openly(f"\nThe logs of {kept} are in {place}.", command)


def _check_names(logs: Sequence[Path], reports: Mapping[str, Path]) -> None:
    """Find mistakes before the logs are read. That can take minutes, and in the end a report would replace a log."""
    times = Counter(path.resolve() for path in logs)
    if repeated := [str(path) for path in times if times[path] > 1]:
        raise InputError(f"the same log is given twice: {', '.join(repeated)}")
    taken: dict[Path, str] = {}
    for name, report in reports.items():
        if report.resolve() in times:
            raise InputError(f"--{name} would overwrite the log {report}")
        if report.is_dir():
            raise InputError(f"--{name} needs the name of a file, but {report} is a folder")
        if not report.absolute().parent.is_dir():
            raise InputError(f"--{name}: the folder {report.parent} does not exist")
        if other := taken.get(report.resolve()):
            raise InputError(f"--{other} and --{name} name the same file, {report}")
        taken[report.resolve()] = name


@contextmanager
def _progress() -> Iterator[Callable[[str], None]]:
    """A line that says what takes so long. It is gone in the end, and only a terminal gets it."""
    width = shutil.get_terminal_size().columns - 1 if sys.stderr.isatty() else 0

    def tell(text: str) -> None:
        if width > 0:
            print(f"\r{safe(text)[:width]:{width}}", end="\r", file=sys.stderr, flush=True)

    try:
        yield tell
    finally:
        tell("")


def _reading(path: Path, paths: Sequence[Path]) -> str:
    return f"Reading {path.name} ({paths.index(path) + 1} of {len(paths)})"


def _show(text: str) -> None:
    try:
        print(text, end="", flush=True)
    except OSError as error:
        if not isinstance(error, BrokenPipeError) and error.errno != errno.EINVAL:  # EINVAL is a broken pipe on Windows
            raise InputError(f"cannot write the report: {error.strerror or error}") from error
        # Whoever reads the output, `head` for example, has seen enough. Python would complain once more at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _expand(patterns: Sequence[str]) -> list[Path]:
    """Neither PowerShell nor cmd resolves wildcards for a program."""
    found = []
    for pattern in patterns:
        if "*" not in pattern and "?" not in pattern:
            found.append(Path(pattern))
        elif matches := sorted(glob.glob(pattern.replace("[", "[[]"))):  # noqa: PTH207 (it takes no absolute pattern)
            found += map(Path, matches)
        else:
            raise InputError(f"no file matches {pattern}")
    return found


def _label(runs: Sequence[Run]) -> None:
    """The file name, with as many folders before it as it takes to tell all runs apart."""
    paths = [run.source.resolve().parts for run in runs]
    depth = next(n for n in range(1, max(map(len, paths)) + 1) if len({path[-n:] for path in paths}) == len(paths))
    for run, path in zip(runs, paths):
        run.label = Path(*path[-depth:]).as_posix()


def _width() -> int | None:
    """In a file or a pipe every line is complete."""
    return shutil.get_terminal_size().columns if sys.stdout.isatty() else None


def _supports_colour() -> bool:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return sys.platform != "win32" or _enable_windows_colours()


def _enable_windows_colours() -> bool:
    """The classic console prints escape codes as text until it is told to interpret them."""
    if sys.platform != "win32":
        return True
    import ctypes

    kernel32 = ctypes.windll.kernel32
    handle = kernel32.GetStdHandle(-11)
    mode = ctypes.c_uint32()
    enable_virtual_terminal_processing = 4
    if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        return False
    return bool(kernel32.SetConsoleMode(handle, mode.value | enable_virtual_terminal_processing))
