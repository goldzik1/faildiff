"""Which changes of the Result column count. All logs are SYNTHETIC."""

from __future__ import annotations

import pytest

from conftest import Lab
from synth import play, reads, runs, script

KEY = r"HKLM\Software\Acme\Value"
FILE = r"C:\Acme\file.dat"
BEFORE, AFTER = reads(10, "before"), reads(10, "after")

Outcomes = list[str]


def compare(lab: Lab, operation: str, path: str, good: list[Outcomes], bad: Outcomes):  # type: ignore[no-untyped-def]
    """Runs that differ only in the results of one operation."""

    def steps(results: Outcomes) -> list[tuple[str, ...]]:
        return [*BEFORE, *((operation, path, result) for result in results), *AFTER]

    logs = [play(script(*steps(results)), seed) for seed, results in enumerate(good, 1)]
    return lab.compare(logs, play(script(*steps(bad)), 9))


@pytest.mark.parametrize(
    ("operation", "path", "good", "bad"),
    [
        ("RegQueryValue", KEY, ["SUCCESS"], ["BUFFER OVERFLOW", "SUCCESS"]),
        ("RegOpenKey", KEY, ["SUCCESS"], ["REPARSE", "SUCCESS"]),
        (
            "CreateFileMapping",
            FILE,
            ["FILE LOCKED WITH ONLY READERS", "SUCCESS"],
            ["FILE LOCKED WITH WRITERS", "SUCCESS"],
        ),
    ],
)
def test_intermediate_statuses_are_shown_but_never_significant(
    lab: Lab, operation: str, path: str, good: Outcomes, bad: Outcomes
) -> None:
    """They depend on buffer sizes and timing. Hiding them would mask Result, so they only rank last."""
    report = compare(lab, operation, path, [good] * 3, bad)
    assert [item.points["difference"] for item in report.items] == [5]
    assert report.items[0].confidence != "high"
    assert "intermediate status" in report.items[0].reasons[0]


def test_file_that_disappears_again(lab: Lab) -> None:
    """Good and bad runs see the same set of results. Only the order shows that something removed the file."""
    good, bad = ["NAME NOT FOUND", "SUCCESS", "SUCCESS"], ["NAME NOT FOUND", "SUCCESS", "NAME NOT FOUND"]
    report = compare(lab, "CreateFile", FILE, [good] * 3, bad)
    assert report.differences == 1
    main = report.items[0]
    assert (main.kind, main.path) == ("RESULT_CHANGED", FILE)
    assert main.good and main.bad
    assert (main.good.result, main.bad.result) == ("SUCCESS", "NAME NOT FOUND")


def test_key_that_only_the_bad_machine_has(lab: Lab) -> None:
    """From an error to SUCCESS is as important as the other way round: think of a check for VMware Tools."""
    report = compare(
        lab, "RegOpenKey", r"HKLM\SOFTWARE\VMware, Inc.\VMware Tools", [["NAME NOT FOUND"]] * 3, ["SUCCESS"]
    )
    assert report.differences == 1
    assert report.items[0].summary.endswith("VMware Tools returns SUCCESS instead of NAME NOT FOUND.")


@pytest.mark.parametrize("count", [1, 2, 3])
def test_result_that_no_good_run_ever_got(lab: Lab, count: int) -> None:
    """The operation varies between good runs, but the new error is not part of that."""
    good = [["NAME NOT FOUND", "SUCCESS"], ["SUCCESS"], ["SUCCESS"]][:count]
    report = compare(lab, "CreateFile", FILE, good, ["SUCCESS", "ACCESS DENIED"])
    assert report.items[0].path == FILE
    assert report.items[0].bad and report.items[0].bad.result == "ACCESS DENIED"


def test_result_that_already_varies_is_noise(lab: Lab) -> None:
    good = [["NAME NOT FOUND", "SUCCESS"], ["SUCCESS"], ["SUCCESS"]]
    assert compare(lab, "CreateFile", FILE, good, ["NAME NOT FOUND", "SUCCESS"]).differences == 0


def test_request_without_a_recorded_answer_is_no_difference(lab: Lab) -> None:
    """Procmon writes the result when a request completes. A log that ends first has an empty one."""
    watch = ("NotifyChangeDirectory", r"C:\Acme")
    settings = ("CreateFile", FILE)
    good = script(watch, *BEFORE, settings, *AFTER)
    bad = script((*watch, ""), *BEFORE, (*settings, "NAME NOT FOUND"), *AFTER)
    report = lab.compare(runs(good), play(bad, 9))
    assert report.items[0].path == FILE
    assert all(item.path != r"C:\Acme" or item.score < report.items[0].score for item in report.items[1:])


def test_request_that_is_never_answered(lab: Lab) -> None:
    """The program hangs in one call. Good runs get an answer to it."""
    pipe = r"\Device\NamedPipe\acme-service"
    good = script(*BEFORE, ("CreateFile", pipe), *AFTER)
    bad = script(*BEFORE, ("CreateFile", pipe, ""), status=None)
    report = lab.compare(runs(good), play(bad, 9))
    assert report.items[0].summary == f"CreateFile {pipe} never completes; good runs get SUCCESS."
    assert report.endings[-1].text.endswith(f"still waiting for CreateFile {pipe}")


def test_values_of_result_are_never_rewritten(lab: Lab) -> None:
    """Every status keeps its own text, even when it looks like noise."""
    report = compare(lab, "CreateFile", FILE, [["SHARING VIOLATION"]] * 3, ["ACCESS DENIED"])
    main = report.items[0]
    assert (main.changes[0].good, main.changes[0].bad) == (["SHARING VIOLATION"], ["ACCESS DENIED"])
