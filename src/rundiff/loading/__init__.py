"""Reading logs from disk."""

from __future__ import annotations

from pathlib import Path

from ..model import InputError, Run
from ..scope import Selection


def load_run(path: Path, selection: Selection) -> Run:
    """Read one log and keep the events of the selected processes."""
    try:
        with path.open("rb") as stream:
            signature = stream.read(4)
    except OSError as error:
        raise InputError(f"{path}: {error.strerror or error}") from error
    if signature == b"PML_":
        from .pml import load_pml

        return load_pml(path, selection)
    from .csvlog import load_csv

    return load_csv(path, selection)
