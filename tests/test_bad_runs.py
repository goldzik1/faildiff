"""More than one bad run, and good runs that are not good. All logs are SYNTHETIC."""

from __future__ import annotations

import pytest

from conftest import Lab
from faildiff.report.terminal import render_terminal
from synth import Capture, Script, play, reads, runs, script

WORK = reads(25, "work")
FILE = r"C:\Acme\a.db"

Step = tuple[object, ...]


def denied(path: str) -> tuple[str, str, str]:
    return ("CreateFile", path, "ACCESS DENIED")


def mode(data: str) -> Step:
    return ("RegQueryValue", r"HKCU\Software\Acme\Mode", {"Type": "REG_SZ", "Data": data})


def test_difference_must_occur_in_every_bad_run(lab: Lab) -> None:
    """A second bad run removes what only looked like a difference."""

    def app(log: Capture, *, fails: bool = False, extra: int = 0) -> None:
        steps = [*reads(20), *[("RegOpenKey", rf"HKCU\Chance\{n}") for n in range(extra)]]
        script(*steps, *([denied(r"C:\Acme\a.db")] if fails else [("CreateFile", r"C:\Acme\a.db"), *WORK]))(log)

    alone = lab.compare(runs(app), play(app, 8, fails=True, extra=6))
    assert alone.differences == 1 + 25 + 6
    both = lab.compare(runs(app), [play(app, 8, fails=True, extra=6), play(app, 9, fails=True)])
    assert both.differences == 1 + 25
    assert both.items[0].path == r"C:\Acme\a.db"
    assert both.noise.only_in_some_bad_runs == 6
    assert [run.is_same for run in both.bad_runs] == [True, True]
    assert "  For comparison, the bad runs: 26 differences." in render_terminal(both).splitlines()


@pytest.mark.parametrize("skipped", [(20, 20), (0, 19)], ids=["the same work", "one step less, not the same one"])
def test_two_bad_runs_without_a_significant_difference(lab: Lab, skipped: tuple[int, int]) -> None:
    steps = reads(20)
    bad = [script(*steps[:number], *steps[number + 1 :]) for number in skipped]
    report = lab.compare(runs(script(*steps)), [play(app, seed) for seed, app in enumerate(bad, 8)])
    assert (report.headline, report.is_significant) == ("No difference found.", False)


def test_only_one_of_the_bad_runs_fails(lab: Lab) -> None:
    """The other one does all that the good runs do. Both have nothing in common, and still there is a finding."""
    good = script(*reads(20), ("CreateFile", FILE), *WORK)
    report = lab.compare(runs(good), [play(good, 8), play(script(*reads(20), denied(FILE)), 9)])
    assert (report.items, [run.is_significant for run in report.bad_runs]) == ([], [False, True])
    assert report.headline.startswith("The bad runs share no significant difference.")
    assert report.is_significant


def test_order_of_the_bad_runs_does_not_matter(lab: Lab) -> None:
    """What only one of them does after the failure must not count for the difference they share."""

    def app(log: Capture, *, fails: bool = False, extra: int = 0) -> None:
        dump = [("CreateFile", rf"C:\Acme\dump\{log.random.getrandbits(40):x}.dmp") for _ in range(extra)]
        script(*reads(20), *([denied(r"C:\Acme\a.db"), *dump] if fails else [("CreateFile", r"C:\Acme\a.db")]))(log)

    bad = [play(app, 8, fails=True, extra=30), play(app, 9, fails=True)]
    first, second = lab.compare(runs(app), bad), lab.compare(runs(app), bad[::-1])
    assert first.items[0].path == second.items[0].path == r"C:\Acme\a.db"
    assert first.items[0].points == second.items[0].points
    assert "divergence" not in first.items[0].points


@pytest.mark.parametrize(
    ("usual", "odd"),
    [([("CreateFile", FILE)], [denied(FILE)]), ([mode("fast")], [mode("slow")]), ([("CreateFile", FILE)], [])],
    ids=["result", "answer", "missing"],
)
def test_change_in_only_one_bad_run_is_left_out(lab: Lab, usual: list[Step], odd: list[Step]) -> None:
    good, bad = script(*reads(10), *usual, *WORK), script(*reads(10), *odd, *WORK)
    report = lab.compare(runs(good), [play(bad, 8), play(good, 9)])
    assert (report.differences, report.noise.only_in_some_bad_runs) == (0, 1)


def test_each_bad_run_invents_its_own_name(lab: Lab) -> None:
    """These are no differences that only some of the bad runs show."""
    words = {"run1": "orange", "run2": "two words", "run3": "fig-tree", "run8": "x.y", "run9": "melon_9"}

    def app(log: Capture) -> None:
        name = rf"C:\Acme\cache\{words[log.label[:4]]}.bin"
        script(*reads(10), ("CreateFile", name, {"at": 0x1700}), ("WriteFile", name, {"at": 0x1710}))(log)

    report = lab.compare(runs(app), [play(app, 8), play(app, 9)])
    assert (report.differences, report.noise.only_in_some_bad_runs, len(report.noise.hidden_new_names)) == (0, 0, 2)


@pytest.mark.parametrize("helps", [True, False], ids=["missing", "new"])
def test_process_that_differs_in_only_one_bad_run(lab: Lab, helps: bool) -> None:
    """The bad runs do not share it, so it says nothing about both of them."""

    def app(log: Capture, *, helps: bool = helps) -> None:
        parent = log.start()
        if helps:
            log.start(r"C:\Acme\helper.exe", by=parent).exit()
        parent.exit()

    report = lab.compare(runs(app), [play(app, 8, helps=not helps), play(app, 9)])
    assert report.items == []
    assert [run.item is not None for run in report.bad_runs] == [True, False]


@pytest.mark.parametrize(
    ("usual", "odd"),
    [
        ([("CreateFile", FILE)], [("CreateFile", FILE), denied(FILE)]),
        ([denied(FILE), ("CreateFile", FILE)], [denied(FILE), denied(FILE)]),
        ([mode("fast")], [mode("fast"), mode("slow")]),
        ([mode("fast"), mode("slow")], [mode("fast"), mode("fast")]),
    ],
    ids=["one more result", "one result less", "one more answer", "one answer less"],
)
def test_partial_change_in_only_one_bad_run_is_counted(lab: Lab, usual: list[Step], odd: list[Step]) -> None:
    good, bad = script(*reads(10), *usual, *WORK), script(*reads(10), *odd, *WORK)
    report = lab.compare(runs(good), [play(bad, 8), play(good, 9)])
    assert (report.differences, report.noise.only_in_some_bad_runs) == (0, 1)


def test_answers_that_only_some_bad_runs_get_are_listed_as_well(lab: Lab) -> None:
    def bad(own: str) -> Script:
        return script(*reads(10), mode("slow"), mode(own), *WORK)

    report = lab.compare(runs(script(*reads(10), mode("fast"), *WORK)), [play(bad("red"), 8), play(bad("blue"), 9)])
    change = next(change for change in report.items[0].changes if change.field == "Data")
    assert (change.good, change.bad) == (["fast"], ["slow", "red", "blue"])


def test_detail_that_one_bad_run_does_not_have(lab: Lab) -> None:
    """Its CSV was exported without that column. Nobody knows what it was answered, so the change is not shared."""
    good, bad = script(*reads(10), mode("fast"), *WORK), script(*reads(10), mode("slow"), *WORK)
    logs = lab.save([play(bad, 8)], csv=True) + lab.save([play(bad, 9)], csv=True, without=["Detail"])
    report = lab.compare(lab.save(runs(good), csv=True), logs)
    assert report.differences == 0
    assert [run.item is not None for run in report.bad_runs] == [True, False]


@pytest.mark.parametrize(
    ("again", "points", "text"),
    [
        ([], 45, "returns ACCESS DENIED or SHARING VIOLATION instead of SUCCESS."),
        ([("CreateFile", FILE)], 35, "also returns ACCESS DENIED or SHARING VIOLATION, which no good run gets."),
    ],
    ids=["always", "once"],
)
def test_each_bad_run_gets_an_error_of_its_own(lab: Lab, again: list[Step], points: int, text: str) -> None:
    good = script(*reads(10), ("CreateFile", FILE), *again, *WORK)
    locked = script(*reads(10), ("CreateFile", FILE, "SHARING VIOLATION"), *again, *WORK)
    report = lab.compare(runs(good), [play(script(*reads(10), denied(FILE), *again, *WORK), 8), play(locked, 9)])
    assert report.items[0].changes[0].bad == ["ACCESS DENIED", "SHARING VIOLATION"]
    assert (report.items[0].summary, report.items[0].points["difference"]) == (f"CreateFile {FILE} {text}", points)


def test_same_failure_in_a_pool_of_workers(lab: Lab) -> None:
    """The first bad run starts one more program at the end, which shifts the numbers of all roles after it."""

    def app(log: Capture, *, denied: int = -1, reports: bool = False) -> None:
        parent = log.start()
        pool = [log.start(r"C:\Acme\worker.exe", by=parent) for _ in range(4)]
        for job in range(24):
            result = "ACCESS DENIED" if job == denied else "SUCCESS"
            log.random.choice(pool).main.do("CreateFile", rf"C:\Acme\{job}.job", result)
        for child in pool:
            child.exit()
        if reports:
            log.start(r"C:\Acme\report.exe", by=parent).exit()
        parent.exit()

    report = lab.compare(runs(app), [play(app, 8, denied=17, reports=True), play(app, 9, denied=17)])
    assert report.items[0].path == r"C:\Acme\17.job"
    assert [run.is_same for run in report.bad_runs] == [True, True]


def test_work_that_another_bad_run_still_does_is_not_lost(lab: Lab) -> None:
    """Both get the error, but only one of them stops. So the error is no reason to stop."""
    good = script(*reads(10), ("CreateFile", FILE), *WORK)
    stops, goes_on = script(*reads(10), denied(FILE)), script(*reads(10), denied(FILE), *WORK)
    report = lab.compare(runs(good), [play(stops, 8), play(goes_on, 9)])
    assert report.items[0].path == FILE
    assert "divergence" not in report.items[0].points


def test_bad_runs_that_fail_in_different_places(lab: Lab) -> None:
    """The common rest only says that both stopped. Each run has its own first difference."""
    files = [r"C:\Acme\a.db", r"C:\Acme\b.db", r"C:\Acme\c.db"]
    good = script(*reads(10), *[("CreateFile", path) for path in files], *WORK)
    first = script(*reads(10), denied(files[0]), status=1)
    second = script(*reads(10), ("CreateFile", files[0]), denied(files[1]), status=1)
    report = lab.compare(runs(good), [play(first, 8), play(second, 9)])
    assert [run.item.path for run in report.bad_runs if run.item] == files[:2]
    assert not any(run.is_same for run in report.bad_runs)
    assert report.is_significant
    assert report.bad_runs_differ
    assert report.headline == (
        "The bad runs fail in different ways: each has a stronger difference of its own than the one they share."
    )
    text = render_terminal(report)
    assert text.index("Each bad run compared by itself") < text.index("The rest is about the difference that all share")
    assert report.split and report.split.is_explained
    assert "No changed answer" not in text


def test_answer_that_only_one_bad_run_gets_explains_where_they_stop(lab: Lab) -> None:
    """Both go on for a few steps after their own error, so the place where the runs part does not show it."""
    other, some = r"C:\Acme\b.db", reads(4, "next")
    good = script(*reads(10), ("CreateFile", FILE), ("CreateFile", other), *some, *WORK)
    first = script(*reads(10), denied(FILE), ("CreateFile", other), *some)
    second = script(*reads(10), ("CreateFile", FILE), denied(other), *some)
    split = lab.compare(runs(good), [play(first, 8), play(second, 9)]).split
    assert split and split.last_common and split.last_common.path == some[-1][1]
    assert split.is_explained


def test_bad_runs_that_have_nothing_in_common(lab: Lab) -> None:
    """The third one even works. That must not hide what is wrong with the others."""
    good = script(*reads(10), ("CreateFile", FILE), ("CreateFile", r"C:\Acme\b.db"), *WORK)
    first = script(*reads(10), denied(FILE), status=1)
    second = script(*reads(10), ("CreateFile", FILE), denied(r"C:\Acme\b.db"), status=1)
    report = lab.compare(runs(good), [play(first, 7), play(second, 8), play(good, 9)])
    assert (report.items, report.is_significant) == ([], True)
    assert report.headline.startswith("The bad runs share no significant difference.")
    lines = render_terminal(report).partition("Each bad run compared by itself\n")[2].splitlines()
    assert lines[0].startswith("  run7.pml: score ")
    assert FILE in lines[0]
    assert lines[1].startswith("  run8.pml: score ")
    assert r"C:\Acme\b.db" in lines[1]
    assert lines[2] == "  run9.pml: no difference"


def test_bad_runs_with_nothing_but_a_difference_of_their_own(lab: Lab) -> None:
    def app(log: Capture, *, wrong: str = "") -> None:
        values = [("RegQueryValue", rf"HKCU\Acme\{name}", {"Data": name == wrong}) for name in ("Mode", "Limit")]
        script(*reads(10), *values, *WORK)(log)

    report = lab.compare(runs(app), [play(app, 8, wrong="Mode"), play(app, 9, wrong="Limit")])
    assert report.items == []
    assert report.headline == "The bad runs fail in different ways: each has a difference of its own."
    assert "The rest is about" not in render_terminal(report)


def test_only_one_of_the_bad_runs_stops_at_the_same_difference(lab: Lab) -> None:
    good, stops, goes_on = (
        script(*reads(10), *step, *rest) for step, rest in (([("ReadFile", FILE)], WORK), ([], WORK[:0]), ([], WORK))
    )
    report = lab.compare(runs(good), [play(stops, 8), play(goes_on, 9)])
    assert [(run.is_same, run.is_significant) for run in report.bad_runs] == [(True, True), (True, False)]
    assert report.headline == (
        "The same difference comes first in every bad run, but they go on differently after it: "
        f"ReadFile {FILE} never happens in any bad run."
    )


def test_harmless_step_that_the_bad_runs_share(lab: Lab) -> None:
    """One of them does nothing else in another way. The other one has a real problem, which must not be hidden."""
    step = ("RegOpenKey", r"HKCU\Chance")
    good = script(*reads(10), ("CreateFile", FILE), *WORK)
    fails, works = script(*reads(10), step, denied(FILE)), script(*reads(10), step, ("CreateFile", FILE), *WORK)
    report = lab.compare(runs(good), [play(fails, 8), play(works, 9)])
    assert [(run.is_same, run.is_significant) for run in report.bad_runs] == [(False, True), (True, False)]
    assert report.items[0].path == step[1]
    assert report.headline.startswith("The bad runs share no significant difference.")


def test_new_name_that_only_one_bad_run_may_use(lab: Lab) -> None:
    """The code opens another document in every run. One of the two bad runs is not allowed to."""
    names = {"run1": "letter", "run2": "plan", "run3": "taxes 2026", "run8": "offer", "run9": "offer"}

    def app(log: Capture) -> None:
        document = rf"C:\Users\kim\Documents\{names[log.label[:4]]}.docx"
        result = "ACCESS DENIED" if log.label == "run9.pml" else "SUCCESS"
        script(*reads(10), ("CreateFile", document, result, {"at": 0x1700}), *WORK)(log)

    report = lab.compare(runs(app), [play(app, 8), play(app, 9)])
    assert [item.path for item in report.items] == [r"C:\Users\kim\Documents\offer.docx"]


def test_same_failure_with_another_random_name(lab: Lab) -> None:
    """Both bad runs may not write their report about the crash. The name of that file is not what they differ in."""

    def app(log: Capture, *, fails: bool = False) -> None:
        name = "".join(log.random.choices("abcdefgh0123456789", k=12))
        crash = ("CreateFile", rf"C:\Acme\crashes\{name}.dmp", "ACCESS DENIED", {"at": 0x1700})
        script(*reads(10), *([crash] if fails else WORK))(log)

    report = lab.compare(runs(app), [play(app, 8, fails=True), play(app, 9, fails=True)])
    assert [run.item.kind for run in report.bad_runs if run.item] == ["NEW", "NEW"]
    assert not report.bad_runs_differ
    assert report.items[0].path == WORK[0][1]


def test_harmless_steps_of_single_bad_runs_are_not_significant(lab: Lab) -> None:
    """Each of them does one small thing that no good run does, and then goes on as usual."""
    first, second = (script(*reads(10), ("RegOpenKey", rf"HKCU\Chance\{name}"), *WORK) for name in ("one", "two"))
    report = lab.compare(runs(script(*reads(10), *WORK)), [play(first, 8), play(second, 9)])
    assert [run.item.confidence for run in report.bad_runs if run.item] == ["low", "low"]
    assert not report.is_significant


def test_one_bad_run_with_a_problem_of_its_own(lab: Lab) -> None:
    """The shared difference explains one of the runs, so it stays the answer."""
    good = script(*reads(10), ("CreateFile", r"C:\Acme\a.db"), *WORK)
    first = script(*reads(10), denied(r"C:\Acme\a.db"), status=1)
    locked = ("ReadFile", r"C:\Acme\part5.bin", "SHARING VIOLATION")
    second = script(*reads(5), locked, *reads(10)[6:], denied(r"C:\Acme\a.db"), status=1)
    report = lab.compare(runs(good), [play(first, 8), play(second, 9)])
    assert [run.is_same for run in report.bad_runs] == [True, False]
    assert not report.bad_runs_differ
    assert report.headline.startswith(r"First significant difference: CreateFile C:\Acme\a.db returns ACCESS DENIED")


def test_good_run_that_was_cut_short(lab: Lab) -> None:
    """Everything after its end would count as noise. The report has to say so."""
    whole = script(*reads(60), ("CreateFile", r"C:\Acme\late.db"), *reads(5, "end"))
    cut = script(*reads(20), status=None)
    bad = script(*reads(60), denied(r"C:\Acme\late.db"), status=1)
    good = [play(whole, 1), play(whole, 2), play(cut, 3)]
    report = lab.compare(good, play(bad, 9))
    assert any(warning.startswith("run3.pml ends differently from the other good runs") for warning in report.warnings)
    assert any(
        warning.startswith("run3.pml differs from the other good runs in 46 places") for warning in report.warnings
    )
    assert report.items[0].path == r"C:\Acme\late.db"


@pytest.mark.parametrize("odd", [1, 3])
def test_failed_run_among_the_good_ones(lab: Lab, odd: int) -> None:
    good = script(*reads(20), ("CreateFile", r"C:\Acme\a.db"), *WORK)
    bad = script(*reads(20), denied(r"C:\Acme\a.db"), status=5)
    report = lab.compare([play(bad if seed == odd else good, seed) for seed in (1, 2, 3)], play(bad, 9))
    warning = next(text for text in report.warnings if text.startswith(f"run{odd}.pml ends differently"))
    assert "like a bad run: exit code 5. Is it really a good run?" in warning


def test_good_run_with_an_exit_code_of_its_own(lab: Lab) -> None:
    good, odd, bad = (script(*reads(20), status=status) for status in (0, 3, 5))
    report = lab.compare([play(good, 1), play(good, 2), play(odd, 3)], play(bad, 9))
    text = "run3.pml ends differently from the other good runs: exit code 3. Is it really a good run?"
    assert text in report.warnings


@pytest.mark.parametrize("status", [1, None], ids=["ends", "waits"])
def test_ordinary_comparison_has_no_warning(lab: Lab, status: int | None) -> None:
    """The bad run was recorded between two good ones and does less than they do."""
    good = script(*reads(20), ("CreateFile", FILE), *WORK)
    bad = script(*reads(20), *([denied(FILE)] if status is None else []), status=status)
    assert lab.compare([play(good, 1), play(good, 2), play(good, 12)], play(bad, 9)).warnings == []


def test_only_logs_that_were_cut_are_named(lab: Lab) -> None:
    whole, cut = script(*reads(10)), script(*reads(10), status=None)
    report = lab.compare(runs(script(*reads(40))), [play(whole, 8), play(cut, 9)])
    assert any(text.startswith("the program does not end in run9.pml: ") for text in report.warnings)


def test_one_good_run_cannot_filter_noise(lab: Lab) -> None:
    report = lab.compare([play(script(*reads(20)), 1)], play(script(*reads(20), denied(r"C:\x")), 9))
    assert report.items[0].confidence == "unrated"
    assert report.calibration == []
    assert report.headline.startswith("Strongest difference, noise not filtered: ")
    assert any("only one good run: noise cannot be told from real differences" in text for text in report.warnings)


def test_one_good_run_cannot_tell_which_numbers_vary(lab: Lab) -> None:
    """With three good runs this is a difference. With one it could be a process ID, and the report says so."""

    def app(value: str) -> Script:
        return script(*reads(5), ("RegQueryValue", r"HKLM\Software\Acme\Limit", "SUCCESS", {"Data": value}), *WORK)

    one, three = (lab.compare(runs(app("5000"), count), play(app("1000"), 9)) for count in (1, 3))
    assert three.items[0].summary.endswith("Data is 1000 instead of 5000.")
    assert one.differences == 0
    assert any("numbers with four or more digits that differ between the runs are ignored" in w for w in one.warnings)


def test_two_good_runs_give_no_rating(lab: Lab) -> None:
    report = lab.compare(runs(script(*reads(20)), 2), play(script(*reads(20), denied(r"C:\x")), 9))
    assert report.items[0].confidence == "unrated"
    assert len(report.calibration) == 2
    assert report.headline.startswith("Strongest difference, noise only partly filtered: ")
    assert any(text.startswith("only two good runs") for text in report.warnings)


def test_order_of_recording_is_checked(lab: Lab) -> None:
    """Good, good, good, bad: whatever the first runs leave behind differs in the last one."""
    app = script(*reads(5))
    late, between = play(app, 9), play(app, 2)
    assert any("recorded before the bad ones" in text for text in lab.compare(runs(app), late).warnings)
    good = [play(app, 1), play(app, 3), play(app, 4)]
    assert not any("recorded before the bad ones" in text for text in lab.compare(good, between).warnings)


def test_order_of_recording_that_says_nothing(lab: Lab) -> None:
    """One bad run was recorded between the good ones, or the logs have only the time of the day."""
    app = script(*reads(5))
    mixed = lab.compare([play(app, 1), play(app, 3), play(app, 4)], [play(app, 2), play(app, 9)])
    *good, bad = lab.save([*runs(app), play(app, 9)], csv=True, without=["Date & Time"])
    for report in (mixed, lab.compare(good, bad)):
        assert not any("recorded before the bad ones" in text for text in report.warnings)
