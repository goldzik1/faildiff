"""More than one bad run, and good runs that are not good. All logs are SYNTHETIC."""

from __future__ import annotations

from conftest import Lab
from rundiff.report.terminal import render_terminal
from synth import Capture, Script, play, reads, runs, script

WORK = reads(25, "work")


def denied(path: str) -> tuple[str, str, str]:
    return ("CreateFile", path, "ACCESS DENIED")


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
    assert report.headline.startswith("The bad runs fail in different ways")
    text = render_terminal(report)
    assert text.index("Each bad run compared by itself") < text.index("The rest is about the difference that all share")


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


def test_failed_run_among_the_good_ones(lab: Lab) -> None:
    good = script(*reads(20), ("CreateFile", r"C:\Acme\a.db"), *WORK)
    bad = script(*reads(20), denied(r"C:\Acme\a.db"), status=5)
    report = lab.compare([play(good, 1), play(good, 2), play(bad, 3)], play(bad, 9))
    warning = next(text for text in report.warnings if text.startswith("run3.pml ends differently"))
    assert "like a bad run: exit code 5. Is it really a good run?" in warning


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
