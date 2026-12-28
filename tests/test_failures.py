"""What the tool promises, on SYNTHETIC logs: the known change comes first, and no change means silence."""

from __future__ import annotations

import pytest

from conftest import Lab
from faildiff.differences import Weight
from faildiff.report.terminal import render_terminal
from programs import ENGINE, LICENSE, SEARCH_ORDER, SETTINGS, acme
from synth import Capture, play, reads, runs, script


@pytest.mark.parametrize("seed", [7, 8, 9])
@pytest.mark.parametrize(
    ("failure", "operation", "path", "result"),
    [
        ("registry", "RegQueryValue", LICENSE, "NAME NOT FOUND"),
        ("config", "CreateFile", SETTINGS, "ACCESS DENIED"),
        ("dll", "CreateFile", rf"C:\Acme\{ENGINE}", "NAME NOT FOUND"),
    ],
)
def test_known_change_comes_first(lab: Lab, failure: str, operation: str, path: str, result: str, seed: int) -> None:
    report = lab.compare(runs(acme), play(acme, seed, failure=failure))
    main = report.items[0]
    assert main.good and main.bad
    assert (main.kind, main.operation, main.path) == ("RESULT_CHANGED", operation, path)
    assert (main.good.result, main.bad.result) == ("SUCCESS", result)
    assert main.confidence == "high"
    assert report.headline == f"First significant difference: {main.summary}"


@pytest.mark.parametrize("seed", [7, 8, 9])
def test_another_good_run_shows_no_difference(lab: Lab, seed: int) -> None:
    report = lab.compare(runs(acme), play(acme, seed))
    assert report.differences == 0
    assert not report.is_significant
    assert report.headline == "No difference found."
    assert [fold.differences for fold in report.calibration] == [0, 0, 0]


@pytest.mark.parametrize("without", [[], ["TID"]], ids=["threads", "no threads"])
@pytest.mark.parametrize("others", [0, 5])
def test_dll_that_is_found_in_the_next_folder(lab: Lab, others: int, without: list[str]) -> None:
    """The error box loads a DLL that lies in System32. That Windows looks elsewhere first is no failure.

    Some programs try several names in each folder before they go on to the next one.
    """
    dialog = [
        ("CreateFile", r"C:\Acme\dbghelp.dll", "NAME NOT FOUND"),
        *(("QueryOpen", rf"C:\Acme\dbghelp.{number}") for number in range(others)),
        ("CreateFile", r"C:\Windows\System32\dbghelp.dll"),
    ]
    good, bad = script(*reads(10), *reads(60, "model")), script(*reads(10), *dialog, status=1)
    *first, last = lab.save([*runs(good), play(bad, 9)], csv=bool(without), without=without)
    assert lab.compare(first, last).items[0].path == r"C:\Acme\model0.bin"
    assert lab.comparison
    weights = {d.key.path: d.weight for d in lab.comparison.analysis.differences if d.key.path.endswith("dbghelp.dll")}
    assert set(weights.values()) == {Weight.NEW}


def test_missing_file_with_a_name_that_other_folders_have(lab: Lab) -> None:
    """Every plugin has a config.json. The program gives up at the first one that is missing, it does not search."""
    plugins = [("CreateFile", rf"C:\Acme\{name}\config.json") for name in ("one", "two")]
    missing = ("CreateFile", r"C:\Acme\old\config.json", "NAME NOT FOUND")
    report = lab.compare(runs(script(*plugins, *reads(40))), play(script(*plugins, missing, status=1), 9))
    assert report.items[0].summary == (
        r"CreateFile C:\Acme\old\config.json fails with NAME NOT FOUND; no good run tries it."
    )


def test_what_follows_is_grouped_and_marked_as_later(lab: Lab) -> None:
    report = lab.compare(runs(acme), play(acme, 9, failure="config"))
    assert report.items[0].nearby > 10
    assert len(report.items) < 10 < report.differences
    assert all(item.is_later for item in report.items[1:])


def test_dll_that_the_loader_cannot_find(lab: Lab) -> None:
    """The process dies before any code of the program runs, so only Windows is on the stack."""

    def app(log: Capture, *, has_runtime: bool = True) -> None:
        process = log.start()
        for folder in SEARCH_ORDER:
            is_there = has_runtime and folder == r"C:\Windows\System32"
            process.main.do(
                "CreateFile", rf"{folder}\runtime9.dll", "SUCCESS" if is_there else "NAME NOT FOUND", at=None
            )
            if is_there:
                break
        else:
            return process.exit(0xC0000135)
        for operation, path in reads(30):
            process.main.do(operation, path)
        return process.exit()

    report = lab.compare(runs(app), play(app, 9, has_runtime=False))
    main = report.items[0]
    assert main.path == r"C:\Windows\System32\runtime9.dll"
    assert main.searched == [r"C:\Windows\System", r"C:\Windows", r"C:\Tools\bin"]
    assert report.endings[-1].text == "exit code 0xC0000135 (DLL not found)"


@pytest.mark.parametrize("extra", [False, True])
def test_file_that_is_looked_for_in_vain(lab: Lab, extra: bool) -> None:
    """Good runs never ask for the plugin, so there is no result to compare with, only a search that fails.

    That one good run opens one more file in the same folder is no excuse for it.
    """
    search = [("CreateFile", rf"{folder}\plugin.dll", "NAME NOT FOUND") for folder in SEARCH_ORDER]
    good = runs(script(*reads(20)))
    if extra:
        good[1] = play(script(*reads(20), ("CreateFile", r"C:\Acme\welcome.txt")), 2)
    report = lab.compare(good, play(script(*reads(10), *search, status=1), 9))
    main = report.items[0]
    assert (main.kind, main.searched) == ("NEW", list(SEARCH_ORDER))
    assert main.summary == "plugin.dll is looked for in 5 folders and found in none of them."
    assert (main.confidence, main.points.get("unrest", 0)) == ("high", 0)


def test_search_in_several_folders_is_one_difference(lab: Lab) -> None:
    """The bad run wants a plug-in that no good run asks for, and goes on without it."""
    folders = [r"C:\Acme", r"C:\Acme\plugins", r"C:\Windows\System32"]

    def app(log: Capture, *, looks_in: int = 0) -> None:
        search = [("CreateFile", rf"{folder}\extra.dll", "NAME NOT FOUND") for folder in folders[:looks_in]]
        script(*reads(10), *search, *reads(10, "after"))(log)

    report = lab.compare(runs(app), play(app, 9, looks_in=3))
    assert (report.differences, report.items[0].searched) == (1, folders)
    assert report.items[0].path == r"C:\Acme\extra.dll"
    report = lab.compare(runs(app), play(app, 9, looks_in=1))
    assert (report.items[0].searched, report.items[0].points["difference"]) == ([], 30)


def test_long_search_is_cut(lab: Lab) -> None:
    folders = [rf"C:\path{number}" for number in range(13)]
    good = script(*reads(8), ("CreateFile", rf"{folders[0]}\need.dll"), *reads(30, "after"))
    search = [("CreateFile", rf"{folder}\need.dll", "NAME NOT FOUND") for folder in folders]
    text = render_terminal(lab.compare(runs(good), play(script(*reads(8), *search), 9)))
    assert text.partition("\n")[0].endswith(", and it is not in 12 other folders either.")
    assert "\n               C:\\path10\n               ... and 2 more\n" in text


@pytest.mark.parametrize(
    ("operation", "path", "result"),
    [
        ("RegOpenKey", r"HKCU\Software\Acme\Trace", "NAME NOT FOUND"),
        ("CreateFile", r"C:\Acme\de-DE\app.exe.mui", "PATH NOT FOUND"),
        ("CreateFile", r"C:\Acme\app.exe.local", "NAME NOT FOUND"),
        ("ReadFile", r"C:\Acme\app.log", "END OF FILE"),
        ("CreateFile", r"C:\Acme\cache", "NAME COLLISION"),
        ("QueryStandardInformationFile", r"C:\Acme\app.log", "ACCESS DENIED"),
        ("DeviceIoControl", r"C:\Acme\app.log", "ACCESS DENIED"),
    ],
)
def test_new_request_that_ends_with_an_ordinary_error(lab: Lab, operation: str, path: str, result: str) -> None:
    """Programs meet it all the time, so it is no failure. The sentence says how the request ended."""
    report = lab.compare(runs(script(*reads(20))), play(script(*reads(20), (operation, path, result)), 9))
    assert [item.points["difference"] for item in report.items] == [15]
    assert report.items[0].summary.endswith(f" {path} happens only in the bad run and ends with {result}.")


@pytest.mark.parametrize(
    "results",
    [["NAME NOT FOUND", "NAME NOT FOUND", "SUCCESS"], ["ACCESS DENIED"] * 3],
    ids=["found in the last folder", "locked everywhere"],
)
def test_file_that_exists_was_not_looked_for_in_vain(lab: Lab, results: list[str]) -> None:
    search = [("CreateFile", rf"{folder}\plugin.dll", result) for folder, result in zip(SEARCH_ORDER, results)]
    report = lab.compare(runs(script(*reads(20))), play(script(*reads(20), *search), 9))
    assert report.differences == 3
    assert not any(item.searched for item in report.items)


def test_program_that_leaves_without_a_visible_reason(lab: Lab) -> None:
    """A CPUID or timing check leaves no event. All that can be shown is where the runs part."""

    def sample(log: Capture, *, in_vm: bool = False) -> None:
        process = log.start()
        for number in range(12):
            process.main.do("RegOpenKey", rf"HKLM\Software\Sample\{number}", at=0x1A2B)
        for number in range(0 if in_vm else 30):
            process.main.do("WriteFile", rf"C:\Acme\loot{number}.bin", at=0x2F10)
        process.exit()

    report = lab.compare(runs(sample), play(sample, 9, in_vm=True))
    split = report.split
    assert split and split.last_common
    assert split.last_common.path == r"HKLM\Software\Sample\11"
    assert split.last_common.called_from[0] == "app.exe+0x1a2b"
    assert split.only_in_good.path == r"C:\Acme\loot0.bin"
    assert split.only_in_good.called_from[0] == "app.exe+0x2f10"
    assert split.never_happen == 30
    assert not split.is_explained
    assert report.is_significant


def test_program_that_is_still_waiting_when_the_capture_ends(lab: Lab) -> None:
    def app(log: Capture, *, hangs: bool = False) -> None:
        process = log.start()
        for operation, path in reads(10):
            process.main.do(operation, path)
        if hangs:
            return log.wait(180)
        for operation, path in reads(10, "later"):
            process.main.do(operation, path)
        return process.exit()

    report = lab.compare(runs(app), play(app, 9, hangs=True))
    assert report.endings[-1].text == "no exit in the log, silent for the last 180 s of the capture"
    assert any("the program does not end in run9.pml" in warning for warning in report.warnings)


def test_report_stays_short_when_much_is_missing(lab: Lab) -> None:
    lengths = []
    for jobs in (24, 480):
        report = lab.compare(runs(acme, jobs=jobs), play(acme, 9, failure="config"))
        assert report.differences > 3 * jobs
        lengths.append(len(render_terminal(report).splitlines()))
    assert max(lengths) < 80
    assert abs(lengths[0] - lengths[1]) < 5
