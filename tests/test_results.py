"""Which changes of the Result column count. All logs are SYNTHETIC."""

from __future__ import annotations

import pytest

from conftest import Lab
from faildiff.report.terminal import render_terminal
from synth import Capture, Script, play, reads, runs, script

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
    ("good", "bad", "points"),
    [
        (["SUCCESS"], ["ACCESS DENIED"], 45),
        (["SUCCESS"], ["SUCCESS", "ACCESS DENIED"], 35),
        (["NAME NOT FOUND", "SUCCESS"], ["NAME NOT FOUND", "NAME NOT FOUND"], 35),
        (["NAME NOT FOUND", "SUCCESS"], ["NAME NOT FOUND"], 25),
        (["NAME NOT FOUND", "SUCCESS"], ["SUCCESS", "NAME NOT FOUND", "SUCCESS"], 25),
        (["NAME NOT FOUND", "SUCCESS"], ["SUCCESS", "NAME NOT FOUND"], 25),
        (["NAME NOT FOUND", "SUCCESS"], ["SUCCESS", "BUFFER OVERFLOW", "NAME NOT FOUND"], 25),
    ],
    ids=[
        "another outcome", "one more", "one less", "not repeated", "another order", "the other way round",
        "the other way round and a status",
    ],
)  # fmt: skip
def test_points_of_a_changed_result(lab: Lab, good: Outcomes, bad: Outcomes, points: int) -> None:
    """The table in docs/scoring.md."""
    report = compare(lab, "CreateFile", FILE, [good] * 3, bad)
    assert [item.points["difference"] for item in report.items] == [points]


def test_operation_that_some_good_run_lacks_counts_less(lab: Lab) -> None:
    """Two files are locked in the bad run. Only one of them is opened by every good run."""
    rare = r"C:\Acme\rare.dat"

    def app(log: Capture, *, paths: tuple[str, ...] = (FILE, rare), result: str = "SUCCESS") -> None:
        script(*BEFORE, *(("CreateFile", path, result) for path in paths), *AFTER)(log)

    good = [play(app, 1, paths=(FILE,)), play(app, 2), play(app, 3)]
    report = lab.compare(good, play(app, 9, result="SHARING VIOLATION"))
    assert [(item.path, item.points["difference"]) for item in report.items] == [(FILE, 45), (rare, 20)]


@pytest.mark.parametrize(
    ("operation", "path", "good", "bad"),
    [
        ("RegQueryValue", KEY, ["SUCCESS"], ["BUFFER OVERFLOW", "SUCCESS"]),
        ("RegOpenKey", KEY, ["SUCCESS"], ["REPARSE", "SUCCESS"]),
        ("RegEnumKey", KEY, ["SUCCESS"], ["SUCCESS", "NO MORE ENTRIES"]),
        ("QueryDirectory", r"C:\Acme\plugins", ["SUCCESS"], ["SUCCESS", "NO MORE FILES"]),
        ("RegQueryKey", KEY, ["SUCCESS"], ["BUFFER TOO SMALL", "SUCCESS"]),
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
    assert "intermediate status" in report.items[0].reasons["difference"]


def test_file_that_disappears_again(lab: Lab) -> None:
    """Good and bad runs see the same set of results. Only the order shows that something removed the file."""
    good, bad = ["NAME NOT FOUND", "SUCCESS", "SUCCESS"], ["NAME NOT FOUND", "SUCCESS", "NAME NOT FOUND"]
    report = compare(lab, "CreateFile", FILE, [good] * 3, bad)
    assert report.differences == 1
    main = report.items[0]
    assert (main.kind, main.path) == ("RESULT_CHANGED", FILE)
    assert main.summary == (
        f"CreateFile {FILE} gives NAME NOT FOUND, then SUCCESS, then NAME NOT FOUND; "
        "good runs get NAME NOT FOUND, then SUCCESS."
    )
    assert main.good and main.bad
    assert (main.good.result, main.bad.result) == ("SUCCESS", "NAME NOT FOUND")


def test_file_that_disappears_again_without_thread_ids(lab: Lab) -> None:
    """The default CSV export has no thread ID, so the sets have to find the place in the story themselves."""

    def steps(*results: str) -> Script:
        return script(*BEFORE, *(("CreateFile", FILE, result) for result in results), *AFTER)

    good, bad = steps("NAME NOT FOUND", "SUCCESS", "SUCCESS"), steps("NAME NOT FOUND", "SUCCESS", "NAME NOT FOUND")
    logs = lab.save([*runs(good), play(bad, 9)], csv=True, without=["TID"])
    main = lab.compare(logs[:3], logs[3]).items[0]
    assert main.good and main.bad
    assert (main.good.result, main.bad.result) == ("SUCCESS", "NAME NOT FOUND")


def test_early_end_is_no_other_answer(lab: Lab) -> None:
    """The bad run never asks for the lock file again. So nothing shows that Windows would answer differently."""
    lock = "CreateFile", r"C:\Acme\work.lock"
    start = [*BEFORE, (*lock, "NAME NOT FOUND"), lock, *reads(20)]
    good = script(*start, (*lock, "NAME NOT FOUND"), *AFTER, *reads(30, "end"))
    report = lab.compare(runs(good), play(script(*start), 9))
    main = report.items[0]
    assert main.summary == (
        r"CreateFile C:\Acme\work.lock is not repeated in the bad run; good runs do it again later and get NAME NOT "
        "FOUND."
    )
    assert (main.kind, main.confidence, main.bad) == ("MISSING", "medium", None)
    assert main.good and main.good.result == "NAME NOT FOUND"
    assert main.reasons["difference"] == "every good run does this again later and no bad run does"
    assert report.split and not report.split.is_explained
    text = render_terminal(report)
    assert "  Bad          does not happen again\n" in text
    assert "\n  CreateFile  C:\\Acme\\work.lock  NAME NOT FOUND  (here only in the good run)   <<<\n" in text


def test_answer_in_the_sentence_is_the_one_that_is_shown(lab: Lab) -> None:
    """The bad run stops after the first of three requests. Good runs get two other answers later."""
    first, *later = (("CreateFile", FILE, result) for result in ("SUCCESS", "SHARING VIOLATION", "NAME NOT FOUND"))
    main = lab.compare(runs(script(*BEFORE, first, *later, *AFTER)), play(script(*BEFORE, first), 9)).items[0]
    assert main.summary == (
        rf"CreateFile {FILE} is not repeated in the bad run; good runs do it again later and get SHARING VIOLATION."
    )
    assert main.good and main.good.result == "SHARING VIOLATION"


def test_new_answer_is_shown_and_not_an_usual_one_at_an_unusual_place(lab: Lab) -> None:
    usual = ["SUCCESS", "ACCESS DENIED", "SUCCESS", "SUCCESS"]
    stories = [usual, ["SUCCESS", *usual], usual, ["SUCCESS", "SHARING VIOLATION", *usual]]
    logs = [
        play(
            script(*(step for n, end in enumerate(story) for step in (("CreateFile", FILE, end), *reads(1, f"{n}-")))),
            n,
        )
        for n, story in enumerate(stories, 1)
    ]
    main = lab.compare(logs[:3], logs[3]).items[0]
    assert main.summary == rf"CreateFile {FILE} also returns SHARING VIOLATION, which no good run gets."
    assert main.bad and main.bad.result == "SHARING VIOLATION"


@pytest.mark.parametrize("files", [1, 2, 5])
def test_early_end_among_files_with_invented_names(lab: Lab, files: int) -> None:
    """Good runs look for each of their two temporary files twice, before they create it and before they delete it."""

    def app(log: Capture, *, files: int = 2, stops: bool = False) -> None:
        names = [rf"{log.machine.temp}\acm{log.random.getrandbits(16):04X}.tmp" for _ in range(files)]
        create = [step for name in names for step in (("QueryOpen", name, "NAME NOT FOUND"), ("CreateFile", name))]
        delete = [("QueryOpen", name) for name in names]
        script(*BEFORE, *create, *reads(6), *([] if stops else [*delete, *AFTER]))(log)

    report = lab.compare(runs(app), play(app, 9, files=files, stops=True))
    assert (report.items[0].kind, report.items[0].operation) == ("MISSING", "QueryOpen")
    assert " is not repeated in the bad run; good runs do it again later and get SUCCESS." in report.items[0].summary
    assert report.split and not report.split.is_explained


@pytest.mark.parametrize("odd", [1, 2, 3])
@pytest.mark.parametrize("stops", [True, False])
def test_answer_that_one_good_run_got_only_at_its_second_request(lab: Lab, odd: int, stops: bool) -> None:
    """It created the missing file. The other good runs found it at once, so for them Windows did answer differently."""

    def app(log: Capture, *, results: Outcomes) -> None:
        found = results[-1] == "SUCCESS"
        opened = [("ReadFile", FILE)] if found else []
        end = AFTER if found or not stops else []
        script(*BEFORE, *(("CreateFile", FILE, result) for result in results), *opened, *end)(log)

    missing = "NAME NOT FOUND"
    good = [play(app, n, results=[missing, "SUCCESS"] if n == odd else ["SUCCESS"]) for n in (1, 2, 3)]
    report = lab.compare(good, play(app, 9, results=[missing]))
    assert report.items[0].summary == f"CreateFile {FILE} never returns SUCCESS, only {missing}."
    assert report.is_significant


def test_answer_that_comes_too_early_counts(lab: Lab) -> None:
    """The bad run asks less often as well, but already its first answer is not what good runs get."""
    start = [*BEFORE, ("CreateFile", FILE, "NAME NOT FOUND")]
    good = script(*start, ("CreateFile", FILE), *AFTER)
    bad = script(*BEFORE, ("CreateFile", FILE), *AFTER[:3])
    report = lab.compare(runs(good), play(bad, 9))
    main = report.items[0]
    assert main.summary == rf"CreateFile {FILE} never returns NAME NOT FOUND, only SUCCESS."
    assert main.kind == "RESULT_CHANGED"


def test_same_request_is_shown_on_both_sides(lab: Lab) -> None:
    """The file is opened twice and only the second time fails. The default CSV export has no thread ID."""
    first, second = [("CreateFile", FILE), *reads(10, "first")], [("CreateFile", FILE), *reads(10, "second")]
    denied = [("CreateFile", FILE, "ACCESS DENIED")]
    logs = [*runs(script(*BEFORE, *first, *second, *AFTER)), play(script(*BEFORE, *first, *denied), 9)]
    for without in ([], ["TID"]):
        *good, bad = lab.save(logs, csv=True, without=without)
        main = lab.compare(good, bad).items[0]
        assert main.summary == rf"CreateFile {FILE} also returns ACCESS DENIED, which no good run gets."
        assert main.good and main.bad
        assert main.good.row == main.bad.row
        marks = [(line.mark, line.path) for line in main.context]
        assert marks[4:7] == [(" ", r"C:\Acme\first9.bin"), ("!", FILE), ("-", r"C:\Acme\second0.bin")]


def test_key_that_only_the_bad_machine_has(lab: Lab) -> None:
    """From an error to SUCCESS is as important as the other way round: think of a check for VMware Tools."""
    report = compare(
        lab, "RegOpenKey", r"HKLM\SOFTWARE\VMware, Inc.\VMware Tools", [["NAME NOT FOUND"]] * 3, ["SUCCESS"]
    )
    assert report.differences == 1
    assert report.items[0].summary.endswith("VMware Tools returns SUCCESS instead of NAME NOT FOUND.")


def test_answer_that_differs_is_quoted(lab: Lab) -> None:
    """Good runs find the file at the second attempt. The first one would show the same answer on both sides."""
    main = compare(lab, "CreateFile", FILE, [["NAME NOT FOUND", "SUCCESS"]] * 3, ["NAME NOT FOUND"]).items[0]
    assert main.good
    assert main.good.result == "SUCCESS"


def test_file_that_cannot_be_opened_is_not_closed_either(lab: Lab) -> None:
    """The missing CloseFile follows from the error. It is no second difference."""
    good = script(*BEFORE, ("CreateFile", FILE), ("CloseFile", FILE), *AFTER)
    bad = script(*BEFORE, ("CreateFile", FILE, "ACCESS DENIED"), *AFTER)
    assert lab.compare(runs(good), play(bad, 9)).differences == 1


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


def test_request_without_a_recorded_answer_is_not_the_main_difference(lab: Lab) -> None:
    """Procmon writes the result when a request completes. The bad log ends before anything in the folder changes."""
    watch = ("NotifyChangeDirectory", r"C:\Acme")
    settings = ("CreateFile", FILE)
    good = script(watch, *BEFORE, settings, *AFTER)
    bad = script((*watch, ""), *BEFORE, (*settings, "NAME NOT FOUND"), *AFTER)
    report = lab.compare(runs(good), play(bad, 9))
    assert [item.path for item in report.items[:2]] == [FILE, r"C:\Acme"]
    assert report.items[1].summary == r"NotifyChangeDirectory C:\Acme never completes; good runs get SUCCESS."


def test_request_that_is_never_answered(lab: Lab) -> None:
    """The program hangs in one call. Good runs get an answer to it."""
    pipe = r"\Device\NamedPipe\acme-service"
    watch = ("NotifyChangeDirectory", r"C:\Acme", "")  # open in every run
    good = script(*BEFORE, watch, ("CreateFile", pipe), *AFTER)
    bad = script(*BEFORE, watch, ("CreateFile", pipe, ""), status=None)
    report = lab.compare(runs(good), play(bad, 9))
    assert report.items[0].summary == f"CreateFile {pipe} never completes; good runs get SUCCESS."
    assert report.endings[-1].text.endswith(f"still waiting for CreateFile {pipe}")


def test_answer_that_no_good_run_waits_for(lab: Lab) -> None:
    """The good logs end before the folder changes. That it changes in the bad run is no other answer."""
    assert compare(lab, "NotifyChangeDirectory", r"C:\Acme", [[""]] * 3, ["SUCCESS"]).differences == 0


@pytest.mark.parametrize("without", [[], ["TID"]], ids=["thread IDs", "no thread IDs"])
@pytest.mark.parametrize(
    ("good", "bad", "shown"),
    [
        (["SUCCESS", "SUCCESS"], ["SUCCESS", ""], ("SUCCESS", "")),
        (["NAME NOT FOUND", "NAME NOT FOUND", "SUCCESS"], ["NAME NOT FOUND"] * 3, ("SUCCESS", "NAME NOT FOUND")),
        (["NAME NOT FOUND", "SUCCESS"], ["NAME NOT FOUND", "NAME NOT FOUND"], ("SUCCESS", "NAME NOT FOUND")),
    ],
    ids=["waits", "not there", "gone again"],
)
def test_request_with_the_other_answer_is_shown_on_both_sides(
    lab: Lab, good: Outcomes, bad: Outcomes, shown: tuple[str, str], without: list[str]
) -> None:
    """The last request makes the difference. The bad run does something else before, so its rows have other numbers."""

    def steps(results: Outcomes, *first: tuple[str, str]) -> Script:
        return script(*first, *BEFORE, *(("CreateFile", FILE, result) for result in results), *AFTER)

    logs = [*runs(steps(good)), play(steps(bad, *reads(2, "extra")), 9)]
    *others, last = lab.save(logs, csv=True, without=without)
    main = next(item for item in lab.compare(others, last).items if item.path == FILE)
    assert main.good and main.bad
    assert (main.good.result, main.bad.result) == shown
    assert main.bad.row == main.good.row + 2


@pytest.mark.parametrize(
    ("good", "bad"),
    [
        ([["NAME NOT FOUND", "SUCCESS"], ["NAME NOT FOUND", "SUCCESS"], []], ["SUCCESS", "NAME NOT FOUND"]),
        ([["NAME NOT FOUND", "SUCCESS"], ["NAME NOT FOUND", "SUCCESS"], []], ["NAME NOT FOUND"]),
    ],
    ids=["another order", "not repeated"],
)
def test_story_of_a_request_that_one_good_run_does_not_make(lab: Lab, good: list[Outcomes], bad: Outcomes) -> None:
    """Whether it happens at all is up to chance, so its order and number say nothing."""
    assert compare(lab, "CreateFile", FILE, good, bad).differences == 0


def test_new_error_before_the_answer_that_good_runs_wait_for(lab: Lab) -> None:
    """The bad run asks less often, but it did not just stop: it got an error that no good run gets."""
    good, bad = ["NAME NOT FOUND", "NAME NOT FOUND", "SUCCESS"], ["NAME NOT FOUND", "ACCESS DENIED"]
    main = compare(lab, "CreateFile", FILE, [good] * 3, bad).items[0]
    assert (main.kind, main.changes[0].bad) == ("RESULT_CHANGED", ["ACCESS DENIED"])


@pytest.mark.parametrize(
    ("attempts", "kind", "text"),
    [
        (2, "MISSING", "is not repeated in the bad run; good runs do it again later and get SUCCESS."),
        (3, "RESULT_CHANGED", "never returns SUCCESS, only NAME NOT FOUND."),
    ],
)
def test_program_that_asks_until_the_file_is_there(lab: Lab, attempts: int, kind: str, text: str) -> None:
    """The good runs get it at their third, seventh and fifth attempt. Two attempts are no proof that it never comes."""
    good = [["NAME NOT FOUND"] * count + ["SUCCESS"] for count in (2, 6, 4)]
    main = compare(lab, "QueryOpen", FILE, good, ["NAME NOT FOUND"] * attempts).items[0]
    assert (main.kind, main.summary) == (kind, f"QueryOpen {FILE} {text}")


def test_results_that_both_runs_get_are_shown_next_to_the_new_one(lab: Lab) -> None:
    report = compare(lab, "CreateFile", FILE, [["SUCCESS"]] * 3, ["SUCCESS", "ACCESS DENIED"])
    assert "  Bad          ACCESS DENIED or SUCCESS  [1 of 1 runs" in render_terminal(report)


def test_request_that_is_repeated_more_often_in_vain(lab: Lab) -> None:
    """The bad run asks five times and not three times, so it did not stop asking. The file is just not there again."""
    good, bad = ["SUCCESS", "NAME NOT FOUND", "SUCCESS"], ["SUCCESS", *["NAME NOT FOUND"] * 4]
    main = compare(lab, "CreateFile", FILE, [good] * 3, bad).items[0]
    assert (main.kind, main.points["difference"]) == ("RESULT_CHANGED", 25)


@pytest.mark.parametrize("csv", [False, True])
def test_request_that_waits_in_good_runs_too(lab: Lab, csv: bool) -> None:
    """Nothing answers the first request in any run. So only the second one can tell the runs apart."""
    watch, inbox = "NotifyChangeDirectory", r"C:\Acme\inbox"
    start = [*BEFORE, (watch, inbox, ""), *reads(5, "between")]
    logs = [
        *runs(script(*start, (watch, inbox), *AFTER)),
        play(script(*start, (watch, inbox, ""), *AFTER), 8),
        play(script(*start), 9),
    ]
    *good, waits, stops = lab.save(logs, csv=csv, without=["TID"] if csv else [])
    main = lab.compare(good, waits).items[0]
    assert main.summary == f"{watch} {inbox} never completes; good runs get SUCCESS."
    assert main.good and main.bad
    assert (main.good.result, main.bad.result) == ("SUCCESS", "")
    assert main.good.row == main.bad.row
    main = lab.compare(good, stops).items[0]
    assert main.summary.startswith(f"{watch} {inbox} is not repeated in the bad run")
    assert (main.kind, main.points["difference"]) == ("MISSING", 25)
    for bad in ([stops, waits], [waits, stops]):
        report = lab.compare(good, bad)
        assert report.items[0].summary == f"{watch} {inbox} never completes; good runs get SUCCESS."
        assert f"! {watch}  {inbox}  SUCCESS -> (no result)   <<<" in render_terminal(report).splitlines()


def test_open_request_that_a_good_run_does_not_even_make(lab: Lab) -> None:
    """Whether it happens at all is up to chance, so an answer that is missing says nothing."""
    assert compare(lab, "CreateFile", FILE, [[], ["SUCCESS"], ["SUCCESS"]], [""]).differences == 0


def test_values_of_result_are_never_rewritten(lab: Lab) -> None:
    """Every status keeps its own text, even when it looks like noise."""
    report = compare(lab, "CreateFile", FILE, [["SHARING VIOLATION"]] * 3, ["ACCESS DENIED"])
    main = report.items[0]
    assert (main.changes[0].good, main.changes[0].bad) == (["SHARING VIOLATION"], ["ACCESS DENIED"])
