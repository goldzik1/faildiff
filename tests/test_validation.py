"""validation/evaluate.py on SYNTHETIC logs. The recordings of real programs are not part of the repository."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from evaluate import HERE, PLACES, SHORTER, main, read_cases
from programs import LICENSE, acme
from synth import play

CASE = """\
[licence]
process = "app.exe"
operations = ["RegQueryValue"]
path = '{path}'
result = "NAME NOT FOUND"
"""


def record(folder: Path, *, failure: str = "registry", control: str = "", jobs: int = 300) -> None:
    """Three good runs, a bad one and one more that should be good."""
    target = folder / "licence"
    target.mkdir()
    states = {"good1": "", "good2": "", "good3": "", "bad1": failure, "control": control}
    for seed, (name, state) in enumerate(states.items(), 1):
        play(acme, seed, label=f"{name}.pml", failure=state, jobs=jobs).save(target)


def evaluate(folder: Path, path: str = r"\Software\A*\LicenseServer") -> int:
    cases = folder / "cases.toml"
    cases.write_text(CASE.format(path=path), "utf-8")
    return main([str(folder)], cases)


def test_all_criteria_are_met(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record(tmp_path)
    assert evaluate(tmp_path) == 0
    text = capsys.readouterr().out
    assert "known cause in place 1 of" in text
    assert "control run without a difference" in text
    assert text.count("  met  ") == 3
    assert text.endswith("All criteria are met.\n")


def test_nothing_is_glossed_over(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The report names something else, the control run fails as well, and the logs are as short as the report."""
    record(tmp_path, control="config", jobs=2)
    assert evaluate(tmp_path, path=r"\Software\Acme\Other") == 1
    text = capsys.readouterr().out
    assert rf"known cause not listed. First significant difference: RegQueryValue {LICENSE}" in text
    assert "confidence high: CreateFile" in text
    assert text.count("NOT MET") == 3
    assert text.endswith("The validation has failed.\n")


def test_recordings_that_are_missing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record(tmp_path)
    (tmp_path / "licence" / "good2.pml").unlink()
    assert evaluate(tmp_path) == 2
    assert "needs three good runs and a bad one, but has 2 and 1" in capsys.readouterr().err


def test_criteria_are_the_ones_in_the_text() -> None:
    """They were fixed before the first recording. Whoever changes them later has to do it in the open."""
    assert (PLACES, SHORTER) == (5, 10)
    text = " ".join((HERE / "README.md").read_text("utf-8").split())
    assert "**The known cause is among the first five differences** of the report" in text
    assert "at most a tenth of the lines that a diff" in text


def test_expected_causes_fit_the_scripts() -> None:
    cases = read_cases(HERE / "cases.toml")
    recorded = re.findall(r"^    (\w+) = \$(testapp|python|git)$", (HERE / "run.ps1").read_text("ascii"), re.MULTILINE)
    assert [name for name, _ in recorded] == [case.name for case in cases]
    scripts = {program: (HERE / "apps" / "world.ps1").read_text("ascii") for program in ("python", "git")}
    scripts["testapp"] = (HERE / "program" / "testapp.cpp").read_text("ascii")
    rows = {
        line.split("`")[1]: line for line in (HERE / "README.md").read_text("utf-8").splitlines() if line[:3] == "| `"
    }
    for case, (_, program) in zip(cases, recorded, strict=True):
        name = case.path.rpartition("\\")[2]
        assert case.process == f"{program}.exe"
        assert re.search(rf"""["'\\]{re.escape(name)}["']""", scripts[program])
        assert name in rows[case.name]
        assert case.result in rows[case.name]
        assert all(f"`{operation}`" in rows[case.name] for operation in case.operations)
