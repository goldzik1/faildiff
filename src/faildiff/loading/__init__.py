"""Reading logs from disk."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path

from ..model import InputError, Overview, Run
from ..scope import Selection, matches, select
from .common import SEE_MORE, listed, require_target


def load_runs(
    paths: Sequence[Path], selection: Selection, tell: Callable[[Path], None] = lambda path: None
) -> list[Run]:
    """Read all logs of a comparison. `tell` hears of each one before it is read, because that can take a while.

    A pattern that matches nothing may be a typo, and then "No difference found" would look as if
    that process had been compared.
    """
    loaders = [_loader(path) for path in paths]  # a wrong name is reported before the first log is read
    runs = []
    for load, path in zip(loaders, paths):
        tell(path)
        runs.append(load(path, selection))
    for pattern in (*selection.targets, *selection.includes):
        without = [run for run in runs if not any(matches(process, [pattern]) for process in run.processes)]
        if len(without) == len(runs):
            names = listed(process for run in runs for process in run.processes)
            raise InputError(f"no process matches {pattern} in any log. Processes in the logs: {names}. {SEE_MORE}")
        if pattern in selection.includes:
            for run in without:
                run.warnings.append(f"no process matches {pattern}")
    if len({run.format for run in runs}) > 1:
        for run in runs:
            for event in run.events:
                event.address = ""  # a CSV file has only the names, so PML files are compared by them too
    return runs


def load_overview(path: Path, selection: Selection) -> Overview:
    """Find out which processes a log has: those that the user names with their descendants, or else all."""
    if _is_pml(path):
        from . import pml

        overview = pml.load_overview(path)
    else:
        from . import csvlog

        overview = csvlog.load_overview(path)
    run = overview.run
    if not selection.targets:
        overview.chosen = frozenset(range(len(run.processes)))
        return overview
    scope = select(run.processes, selection)
    run.targets, overview.chosen = scope.targets, scope.members
    require_target(run, selection)
    return overview


def _loader(path: Path) -> Callable[[Path, Selection], Run]:
    """The function that reads this kind of file."""
    if _is_pml(path):
        from .pml import load_pml

        return load_pml
    from .csvlog import load_csv

    return load_csv


def _is_pml(path: Path) -> bool:
    """Every other file is taken for CSV."""
    if path.is_dir():
        raise InputError(f"{path} is a folder. Name the logs in it, for example {path / '*.pml'}")
    try:
        with path.open("rb") as stream:
            signature = stream.read(4)
    except PermissionError as error:
        raise InputError(f"{path}: {error.strerror}. Maybe Process Monitor still has it open") from error
    except OSError as error:
        raise InputError(f"{path}: {error.strerror or error}") from error
    return signature == b"PML_"
