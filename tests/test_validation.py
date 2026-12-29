"""validation/evaluate.py on SYNTHETIC logs. The recordings of real programs are not part of the repository."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import look
import resample
from evaluate import HERE, PLACES, SHORTER, line_diff, main, places, read_cases
from faildiff.loading import load_runs
from faildiff.scope import Selection
from programs import LICENSE, SETTINGS, acme
from synth import Capture, play, reads, script

MORE = HERE / "more"
CASE = """\
[licence]
process = "app.exe"
operations = ["RegQueryValue"]
path = '{path}'
result = "NAME NOT FOUND"
"""


def record(folder: Path, *, control: str = "", jobs: int = 300, without: dict[str, str] | None = None) -> None:
    """In the order of the validation. `without` says for a log how the operations begin that it does not show."""
    target = folder / "licence"
    target.mkdir()
    states = {"good1": "", "good2": "", "bad1": "registry", "good3": "", "control": control}
    for seed, (name, state) in enumerate(states.items(), 1):
        log = play(acme, seed, label=f"{name}.pml", failure=state, jobs=jobs)
        if hidden := (without or {}).get(name):
            log.writer.events = [event for event in log.writer.events if not event.op.startswith(hidden)]
        log.save(target)


def evaluate(folder: Path, path: str = r"\Software\A*\LicenseServer") -> int:
    cases = folder / "cases.toml"
    cases.write_text(CASE.format(path=path), "utf-8")
    return main([str(folder), str(cases)])


def test_all_criteria_are_met(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record(tmp_path)
    assert evaluate(tmp_path) == 0
    text = capsys.readouterr().out
    assert "known cause in place 1 of" in text
    assert "control run: No difference found.\n" in text
    assert text.count("  met  ") == 3
    assert "warning" not in text
    assert text.endswith("All criteria are met.\n")


def test_nothing_is_glossed_over(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The report names something else, the control run fails as well, and the logs are as short as the report."""
    record(tmp_path, control="config", jobs=2)
    assert evaluate(tmp_path, path=r"\Software\Acme\Other") == 1
    text = capsys.readouterr().out
    assert rf"known cause not listed. First significant difference: RegQueryValue {LICENSE}" in text
    assert rf"control run: First significant difference: CreateFile {SETTINGS} returns ACCESS DENIED" in text
    assert "1 with high confidence" in text
    assert text.count("NOT MET") == 3
    assert text.endswith("The validation has failed.\n")


def test_cause_beside_a_difference_does_not_count(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The report joins neighbours into one difference. Only the strongest of them has a place."""
    record(tmp_path)
    cases = CASE.replace("RegQueryValue", "CreateFile").replace("NAME NOT FOUND", "SUCCESS")
    (tmp_path / "cases.toml").write_text(cases.format(path=r"\Acme\error.log"), "utf-8")
    assert main([str(tmp_path), str(tmp_path / "cases.toml")]) == 1
    text = capsys.readouterr().out
    assert "  NOT MET  known cause only among the steps around place 1. First significant difference:" in text


def test_recordings_that_are_missing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record(tmp_path)
    (tmp_path / "licence" / "good2.pml").unlink()
    assert evaluate(tmp_path) == 2
    assert "needs three good runs and one bad run, but has 2 and 1" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("name", "operation"), [("good2", "Process Start"), ("bad1", "Process Exit"), ("control", "Process Exit")]
)
def test_log_without_the_start_or_the_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, operation: str
) -> None:
    """It is no valid recording, and this is said before anybody has seen a result."""
    record(tmp_path, jobs=2, without={name: operation})
    assert evaluate(tmp_path) == 2
    printed = capsys.readouterr()
    assert f"{name}.pml: the start or the end of app.exe is missing in this log" in printed.err
    assert not printed.out


@pytest.mark.parametrize("name", ["bad1", "control"])
def test_warnings_are_shown(tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str) -> None:
    record(tmp_path, without={name: "Reg"})
    evaluate(tmp_path)
    assert f"  warning  no registry events at all in {name}.pml" in capsys.readouterr().out


def test_everything_about_the_control_run_is_told(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Also the differences that the report leaves out, because it lists only 20, and that the conditions differ."""
    (tmp_path / "licence").mkdir()
    for seed, name in enumerate(("good1", "good2", "bad1", "good3", "control"), 1):
        result, mode = ("NAME NOT FOUND", "test") if name == "control" else ("SUCCESS", "normal")
        values = [("RegQueryValue", rf"HKCU\Software\Acme\Option{number}", result) for number in range(35)]
        log = play(script(*values, environment={"ACME_MODE": mode}), seed, label=f"{name}.pml")
        log.save(tmp_path / "licence")
    evaluate(tmp_path)
    text = capsys.readouterr().out
    assert "(35 with medium confidence; other conditions: Environment variable ACME_MODE)" in text


def test_line_diff_counts_only_what_an_export_shows(tmp_path: Path) -> None:
    """The runs differ in the length of a read and in the data of a registry value. Only the first of them counts."""

    def run(number: int) -> Capture:
        registry = ("RegSetValue", r"HKCU\Software\Acme\LastRun", {"Type": "REG_DWORD", "Data": number})
        return play(script(registry, ("ReadFile", SETTINGS, {"Length": number})), 1, label=f"run{number}.pml")

    good, bad = load_runs([run(number).save(tmp_path) for number in (1, 2)], Selection(("app.exe",), ()))
    assert line_diff(good, bad) == 2


def test_other_combinations_of_the_same_logs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record(tmp_path, jobs=20)
    evaluate(tmp_path)
    capsys.readouterr()
    assert resample.main([str(tmp_path), str(tmp_path / "cases.toml")], count=3) == 0
    assert capsys.readouterr().out.splitlines() == [
        "app.exe",
        "  3 times a good run with three others",
        "    a difference with high confidence: 0, no difference at all: 3",
        "    called significant: 0",
        "  3 times the bad run of licence with three good ones",
        "    known cause in place 1 with high confidence: 3",
    ]


def test_only_runs_with_the_same_command_line_are_mixed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """In the second round Python runs three scripts that have nothing in common."""
    (tmp_path / "cases.toml").write_text("".join(CASE.replace("licence", name).format(path="*") for name in "abc"))
    for name, argument in {"a": "pack.py", "b": "sort.py", "c": "pack.py"}.items():
        (tmp_path / name).mkdir()
        for seed, label in enumerate(("good1", "good2", "bad1", "good3", "control"), 1):
            work = script(*reads(20, argument), arguments=argument)
            play(work, seed, label=f"{label}.pml").save(tmp_path / name)
    assert resample.main([str(tmp_path), str(tmp_path / "cases.toml")], count=6) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line for line in lines if line.startswith("app.exe")] == ["app.exe in a, c", "app.exe in b"]
    assert [line for line in lines if " times " in line] == [
        "  6 times a good run with three others",
        "  3 times the bad run of a with three good ones",
        "  3 times the bad run of c with three good ones",
        "  4 times a good run with three others",
        "  4 times the bad run of b with three good ones",
    ]
    assert lines.count("    a difference with high confidence: 0, no difference at all: 6") == 1
    assert lines.count("    a difference with high confidence: 0, no difference at all: 4") == 1


def test_defaults_are_the_first_round() -> None:
    assert places([]) == (HERE / "logs", HERE / "cases.toml")
    assert places(["trial"]) == (Path("trial"), HERE / "cases.toml")


def test_look_shows_the_expected_row(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """It only searches. What was not recorded in a trial is left out."""
    record(tmp_path, jobs=2)
    cases = tmp_path / "cases.toml"
    case = CASE.format(path=r"\Software\A*\LicenseServer")
    cases.write_text(case + case.replace("licence", "other"), "utf-8")
    assert look.main([str(tmp_path)], cases) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[:2] == [
        r"licence: RegQueryValue ...\Software\A*\LicenseServer with NAME NOT FOUND",
        "  expected rows in bad1.pml: 1",
    ]
    assert re.fullmatch(rf"    row \d+: app.exe RegQueryValue {re.escape(LICENSE)} NAME NOT FOUND", lines[2])
    assert lines[3] == "  the same operation and path in good1.pml: 1"
    assert re.fullmatch(rf"    row \d+: app.exe RegQueryValue {re.escape(LICENSE)} SUCCESS", lines[4])
    assert lines[5:] == ["Every bad run has the expected row."]


def test_look_says_when_the_row_is_missing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record(tmp_path, jobs=2)
    cases = tmp_path / "cases.toml"
    cases.write_text(CASE.format(path="*").replace("NAME NOT FOUND", "ACCESS DENIED"), "utf-8")
    assert look.main([str(tmp_path)], cases) == 1
    text = capsys.readouterr().out
    assert "  expected rows in bad1.pml: 0\n" in text
    assert text.endswith("Not as expected: licence\n")
    (tmp_path / "licence" / "bad1.pml").unlink()
    assert look.main([str(tmp_path)], cases) == 1
    assert "bad1.pml" in capsys.readouterr().out
    assert look.main([str(tmp_path / "licence")], cases) == 2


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


def test_expected_causes_of_the_second_round_fit_the_scripts() -> None:
    cases = read_cases(MORE / "cases.toml")
    table = (MORE / "cases.ps1").read_text("ascii")
    programs = {path.name: path.read_text("ascii") for path in (MORE / "programs").iterdir() if path.is_file()}
    programs["testapp.cpp"] = (HERE / "program" / "testapp.cpp").read_text("ascii").replace("\\\\", "\\")
    traces = {
        "blocked": (table, "report.ps1", "Zone.Identifier"),
        "com": (table + programs["inventory.js"], "FaildiffTest.Files"),
        "busy": (table, "report.xlsx"),
        "offline": (table, "8417"),
        "race": (table + programs["sort_letters.py"], "sorted"),
        "account": (programs["backup.py"], "backup.log"),
        "upgrade": (programs["testapp.cpp"], r"Software\FaildiffTestApp", r"\2.0\Report"),
        "silent": (table + programs["stand_in.py"], r"SOFTWARE\Oracle\VirtualBox Guest Additions"),
        "large": (table, r"source\customer-200\letter-020.txt"),
    }
    text = (MORE / "README.md").read_text("utf-8")
    rows = {line.split("`")[1]: line for line in text.splitlines() if line[:3] == "| `"}
    names = [case.name for case in cases]
    assert names == re.findall(r"^    (\w+) = @\{$", table, re.MULTILINE) == list(rows) == list(traces)
    for case in cases:
        script, *expected = traces[case.name]
        for name in expected:
            assert name in case.path
            assert name in script
            assert name.rpartition("\\")[2] in rows[case.name]
        assert case.result in rows[case.name]
        assert all(f"`{operation}`" in rows[case.name] for operation in case.operations)
