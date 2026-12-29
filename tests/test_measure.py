"""scripts/measure.py on SYNTHETIC logs."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from measure import main
from synth import play, reads, script

KEY = r"HKLM\Software\Acme"
GOOD, BAD = (script(*reads(30), ("RegOpenKey", KEY, result), *reads(5)) for result in ("SUCCESS", "ACCESS DENIED"))


def test_report_and_measurement(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    logs = [play(GOOD, seed, label=f"good{seed}.pml") for seed in (1, 2, 3)]
    good, bad = [log.save(tmp_path) for log in logs], play(BAD, 9, label="bad1.pml").save_csv(tmp_path)
    arguments = ["compare", "--good", *map(str, good), "--bad", str(bad), "--process", "app.exe"]
    assert main(arguments) == 1
    output = capsys.readouterr()
    assert KEY in output.out
    assert "in scope" not in output.out
    assert re.findall(r"in scope  (.*)", output.err) == [str(path) for path in (*good, bad)]
    lines = [line.split() for line in output.err.splitlines() if line]
    total, in_scope = int(lines[0][2]), int(lines[0][4])
    assert total == len(logs[0].writer.events)
    assert 30 < in_scope < total
    assert (int(lines[3][2]), int(lines[3][4])) == (total, in_scope)  # of the CSV file
    assert [line[0] for line in lines[4:]] == ["reading", "comparing", "reporting", "peak"]
    assert re.search(r"^peak +\d{2,} MB$", output.err, re.MULTILINE)


def test_nothing_to_measure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good, bad = (str(play(GOOD, seed, label=f"log{seed}.pml").save(tmp_path)) for seed in (1, 2))
    assert main(["compare", "--good", good, "--bad", bad, "--process", "other.exe"]) == 2
    error = capsys.readouterr().err
    assert "no process matches other.exe" in error
    assert "peak" not in error
