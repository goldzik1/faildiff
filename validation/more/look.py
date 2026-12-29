"""Does Process Monitor show what cases.toml expects? A plain search in a trial recording, without a comparison.

    python validation/more/look.py folder

For each case that was recorded it prints the rows of bad1.pml that fit the expected one, and what became of the same
request in good1.pml.
"""

from __future__ import annotations

import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

HERE = Path(__file__).parent
sys.path.append(str(HERE.parent))  # Python only looks beside this script for it

from evaluate import Case, read_cases  # noqa: E402
from faildiff.loading import load_runs  # noqa: E402
from faildiff.model import Event, InputError, Run  # noqa: E402
from faildiff.report.terminal import safe  # noqa: E402
from faildiff.scope import Selection  # noqa: E402

SHOWN = 10  # rows of each log


def rows(run: Run, events: Iterable[Event]) -> list[str]:
    return [
        f"row {event.row}: {run.processes[event.process].name} {event.operation} {event.path} {event.result}"
        for event in events
    ]


def listing(title: str, lines: Sequence[str]) -> str:
    more = [f"and {len(lines) - SHOWN} more"] if len(lines) > SHOWN else []
    return "\n".join([f"  {title}: {len(lines)}", *(f"    {safe(line)}" for line in [*lines[:SHOWN], *more])])


def look(case: Case, folder: Path) -> bool:
    good, bad = load_runs([folder / "good1.pml", folder / "bad1.pml"], Selection((case.process,), ()))
    asked = {run.label: [event for event in run.events if case.asks_for(event)] for run in (good, bad)}
    expected = [event for event in asked[bad.label] if event.result == case.result]
    print(listing("expected rows in bad1.pml", rows(bad, expected)))
    print(listing("the same operation and path in good1.pml", rows(good, asked[good.label])))
    return bool(expected)


def main(arguments: Sequence[str], cases: Path = HERE / "cases.toml") -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    if len(arguments) != 1:
        print("look: needs the folder with the recordings", file=sys.stderr)
        return 2
    folder = Path(arguments[0])
    recorded = [case for case in read_cases(cases) if (folder / case.name).is_dir()]
    missing = []
    for case in recorded:
        print(f"{case.name}: {case}")
        try:
            if not look(case, folder / case.name):
                missing.append(case.name)
        except InputError as error:
            print(f"  {safe(str(error))}")
            missing.append(case.name)
    if not recorded:
        print(f"look: {folder} has no recording of any case", file=sys.stderr)
        return 2
    print(f"Not as expected: {', '.join(missing)}" if missing else "Every bad run has the expected row.")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
