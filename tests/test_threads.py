"""Thread order: pairing without TIDs, moved work, loops and waiting. All logs are SYNTHETIC."""

from __future__ import annotations

import random
import re
from dataclasses import replace
from time import perf_counter
from typing import Any

import pytest

from conftest import Lab
from faildiff.loading import load_runs
from faildiff.prepare import Prepared
from faildiff.scope import Selection
from faildiff.seqdiff import Sequences
from faildiff.views import Lens
from synth import PC, Capture, play, reads, runs, script

LICENCE = r"C:\Acme\licence.dat"


def test_thousands_of_temporary_files_and_an_early_end(lab: Lab) -> None:
    """They share one name with a pattern. Looking through all of them for each missing step would take minutes."""

    def app(log: Capture, *, files: int = 2000) -> None:
        names = [rf"C:\Temp\acm{log.random.getrandbits(32):08x}.tmp" for _ in range(files)]
        script(*((step, name) for name in names for step in ("CreateFile", "WriteFile", "ReadFile")))(log)

    paths = lab.save([*runs(app), play(app, 9, files=900)])
    logs = [Prepared(run) for run in load_runs(paths, Selection(("app.exe",)))]
    sequences = Sequences(Lens(logs[:3], logs[3:]))
    start = perf_counter()
    assert [(found.changes[0].good, found.changes[0].bad) for found in sequences.shortened()] == [(["6004"], ["2704"])]
    assert perf_counter() - start < 0.5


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
    assert report.items[0].nearby == 180


@pytest.mark.parametrize("change", [{"result": "ACCESS DENIED"}, {"Data": "off"}], ids=["result", "answer"])
def test_both_sides_of_a_change_belong_to_the_same_thread(lab: Lab, change: dict[str, str]) -> None:
    """Two threads read one setting. In the bad run the worker comes first, and only its answer is another one."""
    setting = r"HKLM\Software\Acme\Mode"

    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        worker = process.thread()
        for thread in (worker, process.main) if fails else (process.main, worker):
            for operation, path in reads(10, "main" if thread is process.main else "page"):
                thread.do(operation, path, at=0x2000)
            answer: dict[str, Any] = {"at": 0x2100, "Type": "REG_SZ", "Data": "on"}
            if fails and thread is worker:
                answer |= change
            thread.do("RegQueryValue", setting, **answer)
        process.exit()

    good, bad = runs(app), play(app, 9, fails=True)
    main = lab.compare(good, bad).items[0]
    rows = {log.label: [row for row, e in enumerate(log.writer.events, 1) if e.path == setting] for log in (*good, bad)}
    assert main.good and main.bad
    assert (main.path, main.good.row, main.bad.row) == (setting, rows[main.good.run][1], rows["run9.pml"][0])


def test_race_that_one_thread_wins_in_all_good_runs(lab: Lab) -> None:
    """In the bad run the other one is first. Chance could have done that in a good run as well."""

    def app(log: Capture, *, worker_first: bool = False) -> None:
        process = log.start()
        worker = process.thread()
        lanes = {"main": process.main, "page": worker}
        for name, thread in lanes.items():
            for operation, path in reads(10, name):
                thread.do(operation, path, at=0x2000)
        first, second = (worker, process.main) if worker_first else (process.main, worker)
        first.do("CreateFile", LICENCE, at=0x2100)
        second.do("CreateFile", LICENCE, "SHARING VIOLATION", at=0x2100)
        for name, thread in lanes.items():
            for operation, path in reads(10, f"{name}-after"):
                thread.do(operation, path, at=0x2000)
        process.exit()

    assert lab.compare(runs(app), play(app, 9, worker_first=True)).differences == 0


def test_step_that_fails_only_here_although_the_error_is_a_usual_one(lab: Lab) -> None:
    """A worker finds the file locked in some good runs and tries again. The main thread always gets it at once."""

    def app(log: Capture, *, tries: int, fails: bool = False) -> None:
        process = log.start()
        worker = process.thread()
        for operation, path in reads(10, "page"):
            worker.do(operation, path, at=0x2000)
        for _ in range(tries):
            worker.do("CreateFile", LICENCE, "SHARING VIOLATION", at=0x2100)
        worker.do("CreateFile", LICENCE, at=0x2100)
        for operation, path in reads(10, "main"):
            process.main.do(operation, path)
        process.main.do("CreateFile", LICENCE, "SHARING VIOLATION" if fails else "SUCCESS")
        for operation, path in reads(10, "after"):
            process.main.do(operation, path)
        process.exit()

    good = [play(app, tries + 1, tries=tries) for tries in (0, 1, 2)]
    report = lab.compare(good, play(app, 9, tries=1, fails=True))
    main = report.items[0]
    assert (report.differences, main.kind, main.path, main.points["difference"]) == (1, "RESULT_CHANGED", LICENCE, 25)
    assert "agreement" not in main.points  # the sets of outcomes show nothing


@pytest.mark.parametrize("lacks", ["Detail", "start"])
def test_main_thread_of_an_incomplete_log(lab: Lab, lacks: str) -> None:
    """The first `Thread Create` of a process is written with a thread of its parent, all others with one of its own."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        process = log.start()
        if lacks == "start" and result != "SUCCESS":
            log.writer.events = log.writer.events[:4]  # the capture began too late
        worker = process.thread()
        for operation, path in reads(5):
            worker.do(operation, path, at=0x2000)
            process.main.do(operation, path.replace("part", "main"))
        process.main.do("CreateFile", LICENCE, result)
        for operation, path in reads(20, "later") if result == "SUCCESS" else ():
            process.main.do(operation, path)
        process.exit()

    without = ["Detail"] if lacks == "Detail" else []
    bad = lab.save([play(app, 9, result="ACCESS DENIED")], csv=True, without=without)[0]
    main = lab.compare(lab.save(runs(app), csv=True), bad).items[0]
    assert (main.path, main.points["agreement"]) == (LICENCE, 10)


@pytest.mark.parametrize("step", [0, 1, 2])
def test_thread_that_dies_at_once_is_still_paired(lab: Lab, step: int) -> None:
    """There is hardly any work to recognise it by. The denied keys in the main thread do no harm."""

    def app(log: Capture) -> None:
        is_admin = log.machine.integrity == "High"
        process = log.start()
        for number in range(12):
            key = rf"HKLM\Software\Acme\Machine{number}"
            process.main.do("RegOpenKey", key, "SUCCESS" if is_admin else "ACCESS DENIED")
        for operation, path in reads(12, "main"):
            process.main.do(operation, path)
        worker = process.thread()
        for number in range(step):
            worker.do("CreateFile", rf"C:\Acme\db\{number}.wal", at=0x2000)
        worker.do("CreateFile", r"C:\Acme\db\main.db", "SUCCESS" if is_admin else "ACCESS DENIED", at=0x2000)
        for operation, path in reads(60, "page") if is_admin else ():
            worker.do(operation, path, at=0x2100)
        worker.do("Thread Exit", at=None)
        process.exit(0 if is_admin else 5)

    good = runs(app, on=replace(PC, integrity="High"))
    main = lab.compare(good, play(app, 9, on=replace(PC, integrity="Low"))).items[0]
    assert main.path == r"C:\Acme\db\main.db"
    assert main.points["agreement"] == 10


@pytest.mark.parametrize("step", [1, 2, 3])
@pytest.mark.parametrize("tries", [1, 3])
def test_thread_that_dies_at_a_new_request_is_still_paired(lab: Lab, step: int, tries: int) -> None:
    """No good run asks for the old journals, so they cannot tell which thread this is."""

    def app(log: Capture, *, has_journal: bool = False) -> None:
        process = log.start()
        worker = process.thread()
        for number in range(step if has_journal else 4):
            worker.do("CreateFile", rf"C:\Acme\db\{number}.wal", at=0x2000)
        for number in range(tries if has_journal else 0):
            worker.do("CreateFile", rf"C:\Acme\db\{number}.journal", "ACCESS DENIED", at=0x2000)
        for operation, path in reads(12, "page") if not has_journal else ():
            worker.do(operation, path, at=0x2100)
        worker.do("Thread Exit", at=None)
        for operation, path in reads(60) if not has_journal else ():
            process.main.do(operation, path)
        process.exit()

    main = lab.compare(runs(app), play(app, 9, has_journal=True)).items[0]
    assert main.path == r"C:\Acme\db\0.journal"
    assert main.points["agreement"] == 10


def test_threads_are_paired_by_their_work(lab: Lab) -> None:
    """All of them read the same files first. In the bad run they are created in the other order."""

    def app(log: Capture, *, jobs: tuple[int, ...] = (0, 1, 2), licence: str = "SUCCESS") -> None:
        process = log.start()
        for job in jobs:
            worker = process.thread()
            for operation, path in [*reads(30, "shared"), *reads(5, f"job{job}-")]:
                worker.do(operation, path, at=0x2000)
            if job == 2:
                worker.do("CreateFile", LICENCE, licence, at=0x2100)
        process.exit()

    main = lab.compare(runs(app), play(app, 9, jobs=(2, 1, 0), licence="ACCESS DENIED")).items[0]
    assert (main.path, main.points.get("agreement")) == (LICENCE, 10)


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


def test_runs_part_where_the_first_thread_stops(lab: Lab) -> None:
    """The main thread notices later that a result is missing. It loses more, but the worker stopped first."""

    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        worker = process.thread()
        for operation, path in reads(10):
            worker.do(operation, path, at=0x2000)
        for number in range(8):
            if not fails:
                worker.do("ReadFile", rf"C:\Acme\job{number}.bin", at=0x2000)
            for operation, path in reads(2, f"main{number}-"):
                process.main.do(operation, path, at=0x3000)
        for operation, path in [] if fails else reads(60, "result"):
            process.main.do(operation, path, at=0x3000)
        process.exit()

    split = lab.compare(runs(app), play(app, 9, fails=True)).split
    assert split and split.only_in_good.path == r"C:\Acme\job0.bin"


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


@pytest.mark.parametrize("number", [0, 15, 29])
def test_step_that_fails_inside_a_block_that_moved(lab: Lab, number: int) -> None:
    first = [("RegOpenKey", rf"HKLM\Policy\{n}") for n in range(30)]
    second, failed = (
        [("CreateFile", rf"C:\Acme\{n}.dll", result if n == number else "SUCCESS") for n in range(30)]
        for result in ("SUCCESS", "ACCESS DENIED")
    )
    good, bad = script(*first, *second, *reads(20)), script(*failed, *first, *reads(20))
    report = lab.compare(runs(good), play(bad, 9))
    assert [(item.path, item.points["agreement"]) for item in report.items] == [(rf"C:\Acme\{number}.dll", 10)]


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


def test_agreement_needs_the_same_step_of_the_same_thread(lab: Lab) -> None:
    """Every job opens the same database, and a free worker takes the next job. One open fails."""

    def app(log: Capture, *, fails: int = -1) -> None:
        process = log.start()
        workers = [process.thread() for _ in range(4)]
        for job in range(24):
            worker = log.random.choice(workers)
            worker.do("CreateFile", r"C:\Acme\main.db", "ACCESS DENIED" if job == fails else "SUCCESS", at=0x2000)
            worker.do("ReadFile", rf"C:\Acme\job{job}.bin", at=0x2100)
        process.exit()

    for seed in (7, 8, 9):
        report = lab.compare(runs(app), play(app, seed, fails=12))
        assert lab.comparison and lab.comparison.analysis.sequences
        difference = lab.comparison.analysis.entries[0].lead
        assert difference.key.path.endswith("main.db")
        pair = lab.comparison.analysis.sequences.bad[0].twin.get(difference.good_event or 0)
        assert ("agreement" in report.items[0].points) <= (pair == difference.bad_event)
        assert all(line.mark in " !" for line in report.items[0].context)


def test_loop_that_stops_early(lab: Lab) -> None:
    """Every operation still occurs, so the sets are equal. Only the number of rounds tells."""

    def copy(log: Capture, *, blocks: int = 300, status: int = 0) -> None:
        rounds = [
            (operation, path, {"at": at, "Offset": 4096 * block, "Length": 4096})
            for block in range(blocks)
            for operation, path, at in (("ReadFile", r"C:\in.dat", 0x2100), ("WriteFile", r"C:\out.dat", 0x2200))
        ]
        script(*reads(10), *rounds, ("CloseFile", r"C:\out.dat"), status=status)(log)

    assert lab.compare(runs(copy), play(copy, 9)).differences == 0
    assert lab.compare(runs(copy), play(copy, 9, blocks=298)).differences == 0
    report = lab.compare(runs(copy), play(copy, 9, blocks=200, status=0xC0000005))
    assert report.headline == (
        "No significant difference found before the end, but the runs end differently: "
        "exit code 0xC0000005 (access violation) instead of exit code 0."
    )
    main = report.items[0]
    assert re.fullmatch(
        r"A thread repeats its work less often: 200 of its 6\d\d steps are missing, first ReadFile C:\\in\.dat\.",
        main.summary,
    )
    assert main.good and main.good.detail["Offset"] == str(4096 * 200)
    assert main.confidence == "low"


def test_one_of_two_equal_threads_stops_early(lab: Lab) -> None:
    def app(log: Capture, *, files: int = 40) -> None:
        process = log.start()
        for name, at, count in (("reader", 0x2000, 40), ("uploader", 0x3000, files)):
            thread = process.thread(at=0x1500)
            thread.do("CreateFile", rf"C:\Acme\{name}.cfg", at=at)
            for number in range(count):
                thread.do("ReadFile", rf"C:\Photos\{number}.jpg", at=at)
        process.exit()

    report = lab.compare(runs(app), play(app, 9, files=1))
    assert [item.summary for item in report.items] == [
        r"A thread repeats its work less often: 39 of its 41 steps are missing, first ReadFile C:\Photos\1.jpg."
    ]


def test_reason_when_another_thread_did_the_same_before(lab: Lab) -> None:
    """Both threads read the same files. In the bad run neither of them does."""

    def app(log: Capture, *, licence: str = "SUCCESS") -> None:
        process = log.start()
        worker = process.thread()
        shared = reads(12, "shared") if licence == "SUCCESS" else []
        for thread, steps in (
            (process.main, [*reads(5), *shared]),
            (worker, [*reads(5, "own"), *([("CreateFile", LICENCE, licence)] if licence else []), *shared]),
        ):
            for step in steps:
                thread.do(*step)
        process.exit()

    main = lab.compare(runs(app), play(app, 9, licence="ACCESS DENIED")).items[0]
    assert main.path == LICENCE
    assert main.points["divergence"] == 14
    assert main.reasons["divergence"] == "from here on, 12 of 12 steps of this thread never happen"
    missing = next(item for item in lab.compare(runs(app), play(app, 9, licence="")).items if item.path == LICENCE)
    assert missing.points["divergence"] == 14
    assert missing.reasons["divergence"] == "from here on, 13 of 13 steps of this thread never happen"


def test_changed_result_that_only_the_thread_shows(lab: Lab) -> None:
    """Two workers get the same file sooner or later, so the results of the whole process mean nothing."""
    shared = r"C:\Acme\shared.db"

    def app(log: Capture, *, refused: bool = False) -> None:
        process = log.start()
        for operation, path in reads(6):
            process.main.do(operation, path)
        workers = [process.thread(at=0x1500), process.thread(at=0x1510)]
        luck = log.random.sample([["SUCCESS"], ["SHARING VIOLATION", "SUCCESS"]], 2)
        for number, (worker, results) in enumerate(zip(workers, luck)):
            for operation, path in reads(5, f"worker{number}"):
                worker.do(operation, path, at=0x1600)
            for result in results:
                worker.do("CreateFile", shared, result, at=0x1700)
        process.main.do("CreateFile", shared, "SHARING VIOLATION" if refused else "SUCCESS", at=0x1200)
        for operation, path in () if refused else reads(20, "item"):
            process.main.do(operation, path)
        process.exit()

    for seed in range(9, 14):
        main = lab.compare(runs(app, 5), play(app, seed, refused=True)).items[0]
        assert main.summary == f"CreateFile {shared} returns SHARING VIOLATION instead of SUCCESS.", seed


def test_waiting_for_something_that_never_comes(lab: Lab) -> None:
    """Good runs leave the loop when the file appears. The bad one asks until the log ends."""
    ask = ("QueryOpen", r"C:\Acme\ready.flag", "NAME NOT FOUND")
    good = script(*reads(20), *[ask] * 10, ("QueryOpen", r"C:\Acme\ready.flag"), *reads(30, "end"))
    bad = script(*reads(20), *[ask] * 500, status=None)
    report = lab.compare(runs(good), play(bad, 9))
    main = report.items[0]
    assert main.summary == r"QueryOpen C:\Acme\ready.flag never returns SUCCESS, only NAME NOT FOUND."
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
