"""Reading logs from disk."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path

from ..model import InputError, Run
from ..scope import Selection, matches
from .common import listed


def load_runs(paths: Sequence[Path], selection: Selection) -> list[Run]:
    """Read all logs of a comparison.

    A pattern that matches nothing may be a typo, and then "No difference found" would look as if
    that process had been compared.
    """
    loaders = [_loader(path) for path in paths]  # a wrong name is reported before the first log is read
    runs = [load(path, selection) for load, path in zip(loaders, paths)]
    for pattern in (*selection.targets, *selection.includes):
        without = [run for run in runs if not any(matches(process, [pattern]) for process in run.processes)]
        if len(without) == len(runs):
            names = listed(process for run in runs for process in run.processes)
            raise InputError(f"no process matches {pattern} in any log. Processes in the logs: {names}")
        if pattern in selection.includes:
            for run in without:
                run.warnings.append(f"{run.label}: no process matches {pattern}")
    if len({run.format for run in runs}) > 1:
        for run in runs:
            for event in run.events:
                event.address = ""  # a CSV file has only the names, so PML files are compared by them too
    return runs


def load_run(path: Path, selection: Selection) -> Run:
    """Read one log and keep the events of the selected processes."""
    return _loader(path)(path, selection)


def _loader(path: Path) -> Callable[[Path, Selection], Run]:
    """The function that reads this kind of file."""
    if path.is_dir():
        raise InputError(f"{path} is a folder. Name the logs in it, for example {path / '*.pml'}")
    try:
        with path.open("rb") as stream:
            signature = stream.read(4)
    except OSError as error:
        raise InputError(f"{path}: {error.strerror or error}") from error
    if signature == b"PML_":
        from .pml import load_pml

        return load_pml
    from .csvlog import load_csv

    return load_csv
