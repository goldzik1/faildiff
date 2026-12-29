"""How much does the result depend on the choice of the logs? No criterion, only a measurement.

    python validation/resample.py [folder]

It compares the recordings of run.ps1 in other combinations, chosen at random: each bad run with three good runs
of the same program, and good runs with three others. They can come from different cases. It takes a few minutes.
"""

from __future__ import annotations

import random
import sys
from collections import Counter
from collections.abc import Iterator, Sequence
from itertools import combinations
from pathlib import Path

from evaluate import HERE, Case, load, read_cases
from faildiff.compare import compare
from faildiff.model import InputError, Run
from faildiff.report.content import Report, build_report
from faildiff.report.terminal import safe

COUNT = 200  # comparisons of good runs, and of each program's bad runs together
SHOWN = 5


def report_of(good: Sequence[Run], bad: Run) -> Report:
    return build_report(compare(good, [bad]), top=1000)


def good_runs(good: Sequence[Run], luck: random.Random, count: int) -> Iterator[str]:
    pairs = [(three, one) for one in good for three in combinations([run for run in good if run is not one], 3)]
    reports = [report_of(three, one) for three, one in luck.sample(pairs, min(count, len(pairs)))]
    high = sum(any(item.confidence == "high" for item in report.items) for report in reports)
    significant = Counter(report.headline for report in reports if report.is_significant)
    yield f"{len(reports)} times a good run with three others"
    yield f"  a difference with high confidence: {high}, no difference at all: {sum(not r.items for r in reports)}"
    yield f"  called significant: {significant.total()}"
    yield from (f"    {times} x {safe(text)}" for text, times in significant.most_common(SHOWN))


def bad_run(case: Case, good: Sequence[Run], bad: Run, luck: random.Random, count: int) -> Iterator[str]:
    choices = list(combinations(good, 3))
    found: Counter[str] = Counter()
    for three in luck.sample(choices, min(count, len(choices))):
        item = next((item for item in report_of(three, bad).items if case.is_shown_by(item)), None)
        found[f"in place {item.number} with {item.confidence} confidence" if item else "not listed"] += 1
    yield f"{found.total()} times the bad run of {case.name} with three good ones"
    yield from (f"  known cause {text}: {times}" for text, times in sorted(found.items()))


def main(arguments: Sequence[str], cases: Path = HERE / "cases.toml", count: int = COUNT) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    folder = Path(arguments[0]) if arguments else HERE / "logs"
    luck = random.Random(1)
    programs: dict[str, list[Case]] = {}
    for case in read_cases(cases):
        programs.setdefault(case.process, []).append(case)
    try:
        for name, own in programs.items():
            good: list[Run] = []
            bad: list[Run] = []
            for case in own:
                runs = load(case, folder / case.name)
                for run in runs:
                    run.label = f"{case.name}/{run.label}"
                good += [*runs[:3], runs[4]]
                bad.append(runs[3])
            print(name)
            for line in good_runs(good, luck, count):
                print(f"  {line}")
            for case, run in zip(own, bad, strict=True):
                for line in bad_run(case, good, run, luck, count // len(own)):
                    print(f"  {line}", flush=True)
    except InputError as error:
        print(f"resample: {safe(str(error))}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
