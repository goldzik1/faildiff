"""Thread order: pairing without TIDs, moved work, loops and waiting. All logs are SYNTHETIC."""

from __future__ import annotations

import random

from conftest import Lab
from synth import Capture, play, reads, runs, script

LICENCE = r"C:\Acme\licence.dat"


def test_thread_that_dies_early_is_still_paired(lab: Lab) -> None:
    """It did a tenth of the usual work, and exactly this thread matters."""

    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        worker, *idle = (process.thread() for _ in range(3))
        for number, (operation, path) in enumerate(reads(200)):
            if fails and number == 20:
                worker.do("CreateFile", LICENCE, "ACCESS DENIED", at=0x2000)
                break
            if number == 20:
                worker.do("CreateFile", LICENCE, at=0x2000)
            worker.do(operation, path, at=0x2100)
        for thread in (worker, *idle):
            thread.do("Thread Exit", at=None)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, fails=True))
    assert report.items[0].path == LICENCE
    assert report.items[0].points["agreement"] == 10
    assert report.items[0].followers == 180


def test_the_thread_that_failed_comes_before_the_one_that_waits(lab: Lab) -> None:
    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        worker = process.thread()
        for operation, path in reads(10):
            worker.do(operation, path, at=0x2000)
        worker.do("CreateFile", LICENCE, "ACCESS DENIED" if fails else "SUCCESS", at=0x2100)
        if fails:
            return log.wait(60)
        for operation, path in reads(40, "result"):
            process.main.do(operation, path, at=0x3000)
        return process.exit()

    report = lab.compare(runs(app), play(app, 9, fails=True))
    assert report.items[0].path == LICENCE
    assert report.endings[-1].text.startswith("no exit in the log, silent for the last 60 s")


def test_loads_that_move_between_threads(lab: Lab) -> None:
    """The loader of Windows 10 and later spreads DLL loads over helper threads as it likes."""

    def app(log: Capture, *, settings: str = "SUCCESS") -> None:
        process = log.start()
        helper = process.thread(at=0x1500)
        for name in ("x.dll", "y.dll", "z.dll"):
            thread = log.random.choice([process.main, helper])
            for operation in ("QueryOpen", "CreateFile", "CreateFileMapping", "CloseFile"):
                thread.do(operation, rf"C:\Windows\System32\{name}", at=None)
        for operation, path in reads(5, "a"):
            process.main.do(operation, path)
        process.main.do("CreateFile", r"C:\Acme\b.cfg", settings)
        for operation, path in reads(5, "c"):
            process.main.do(operation, path)
        process.exit()

    assert lab.compare(runs(app), play(app, 9)).differences == 0
    report = lab.compare(runs(app), play(app, 9, settings="NAME NOT FOUND"))
    assert report.differences == 1
    assert report.items[0].path == r"C:\Acme\b.cfg"
    assert [fold.differences for fold in report.calibration] == [0, 0, 0]


def test_block_that_moved_inside_one_thread(lab: Lab) -> None:
    """The bad run loads two groups in the other order. That must not look like missing work."""
    first = [("RegOpenKey", rf"HKLM\Policy\{number}") for number in range(30)]
    second = [("CreateFile", rf"C:\Acme\{number}.dll") for number in range(30)]
    good = script(*first, *second, *reads(20))
    bad = script(*second, *first, *reads(20))
    assert lab.compare(runs(good), play(bad, 9)).differences == 0


def test_two_threads_that_race_for_one_file(lab: Lab) -> None:
    """One creates the file and one finds it already there. Which one is chance."""

    def app(log: Capture) -> None:
        process = log.start()
        threads = [process.thread(at=0x1500 + number) for number in range(2)]
        for number, thread in enumerate(threads):
            for operation, path in reads(6, f"thread{number}-"):
                thread.do(operation, path, at=0x2000)
        log.random.shuffle(threads)
        for thread, result in zip(threads, ("NAME NOT FOUND", "SUCCESS")):
            thread.do("CreateFile", r"C:\Acme\shared.lock", result, at=0x2100)
        process.exit()

    assert lab.compare(runs(app), play(app, 9)).differences == 0
    assert lab.compare(runs(app), play(app, 10)).differences == 0


def test_change_behind_a_long_uneven_loop(lab: Lab) -> None:
    """Nothing in the loop is unique, so there is no anchor near the change."""
    loop = [("QueryOpen", r"C:\Acme\queue"), ("RegOpenKey", r"HKCU\Software\Acme"), ("ReadFile", r"C:\Acme\queue")]

    def app(log: Capture, *, rounds: int, fails: bool = False) -> None:
        source = random.Random(log.random.random())
        steps = [step for step in loop * rounds if source.random() > 0.005]
        licence = ("CreateFile", LICENCE, "ACCESS DENIED" if fails else "SUCCESS")
        script(*reads(50), *steps, licence, *([] if fails else reads(100, "end")))(log)

    report = lab.compare(runs(app, rounds=1500), play(app, 9, rounds=1000, fails=True))
    main = report.items[0]
    assert main.path == LICENCE
    assert main.points["agreement"] == 10
    assert any(line.is_main and line.mark == "!" for line in main.context)


def test_waiting_for_something_that_never_comes(lab: Lab) -> None:
    """Good runs leave the loop when the file appears. The bad one asks until the log ends."""
    ask = ("QueryOpen", r"C:\Acme\ready.flag", "NAME NOT FOUND")
    good = script(*reads(20), *[ask] * 10, ("QueryOpen", r"C:\Acme\ready.flag"), *reads(30, "end"))
    bad = script(*reads(20), *[ask] * 500, status=None)
    report = lab.compare(runs(good), play(bad, 9))
    main = report.items[0]
    assert main.summary == r"QueryOpen C:\Acme\ready.flag never returns SUCCESS."
    assert main.confidence == "high"


def test_thread_id_that_is_used_again(lab: Lab) -> None:
    """Windows gives the ID of a finished thread to a new one. They are two threads."""

    def app(log: Capture) -> None:
        process = log.start()
        first = process.thread()
        for operation, path in reads(10, "first"):
            first.do(operation, path, at=0x2000)
        first.do("Thread Exit", at=None)
        second = process.thread()
        second.tid = first.tid if log.label == "run9.pml" else second.tid
        for operation, path in reads(10, "second"):
            second.do(operation, path, at=0x3000)
        process.exit()

    report = lab.compare(runs(app), play(app, 9))
    assert report.differences == 0
    assert lab.comparison
    bad = lab.comparison.analysis.lens.bad[0].prepared
    assert sorted(len(thread.events) for thread in bad.threads if not thread.is_main) == [10, 11]


def test_work_that_moves_to_the_main_thread(lab: Lab) -> None:
    def app(log: Capture, *, mode: str = "SUCCESS") -> None:
        process = log.start()
        worker = process.thread()
        thread = process.main if log.label == "run1.pml" else worker
        for operation, path in reads(12):
            thread.do(operation, path, at=0x2000)
        process.main.do("RegQueryValue", r"HKCU\Acme\Mode", mode, Type="REG_DWORD", Data=1)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, mode="NAME NOT FOUND"))
    assert report.differences == 1
    assert report.items[0].path == r"HKCU\Acme\Mode"
    assert [fold.differences for fold in report.calibration] == [0, 0, 0]
