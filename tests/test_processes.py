"""Finding the same process in every log without its PID. All logs are SYNTHETIC."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

import pytest

from conftest import Lab
from faildiff.identity import Role, title_of
from faildiff.model import InputError
from faildiff.report.content import Report
from faildiff.report.terminal import render_terminal
from synth import SECOND, Capture, Program, play, reads, runs, script

HELPER = r"C:\Acme\helper.exe"


def test_child_processes_belong_to_the_program(lab: Lab) -> None:
    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        parent = log.start()
        child = log.start(HELPER, by=parent)
        grandchild = log.start(r"C:\Windows\System32\cmd.exe", "/c run", by=child)
        grandchild.main.do("CreateFile", r"C:\Acme\data.db", result, at=None)
        grandchild.exit()
        child.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    assert report.differences == 1
    assert report.items[0].process == "app.exe > helper.exe > cmd.exe"


def test_child_that_is_never_started_is_one_difference(lab: Lab) -> None:
    def app(log: Capture, *, starts: bool = True) -> None:
        parent = log.start()
        for operation, path in reads(10):
            parent.main.do(operation, path)
        if starts:
            child = log.start(HELPER, by=parent)
            for operation, path in reads(50, "child"):
                child.main.do(operation, path)
            child.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, starts=False))
    assert report.items[0].operation == "Process Create"
    assert "The whole process is missing" in report.items[0].summary
    assert report.differences == 1


def test_child_that_only_the_bad_run_starts_is_one_difference(lab: Lab) -> None:
    """A crash handler, for example. What it does itself is not worth fifty lines."""

    def app(log: Capture, *, crashes: bool = False) -> None:
        parent = log.start()
        for operation, path in reads(10):
            parent.main.do(operation, path)
        if crashes:
            handler = log.start(r"C:\Windows\System32\WerFault.exe", "-u", by=parent)
            for operation, path in reads(50, "dump"):
                handler.main.do(operation, path)
            handler.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, crashes=True))
    assert report.items[0].operation == "Process Create"
    assert "The whole process is new" in report.items[0].summary
    assert report.differences == 1


def test_child_that_one_good_run_does_not_start_is_no_difference(lab: Lab) -> None:
    def app(log: Capture) -> None:
        parent = log.start()
        if log.label != "run2.pml":
            log.start(HELPER, by=parent).exit()
        parent.exit()

    assert lab.compare(runs(app), play(app, 9)).differences == 0


def test_each_missing_child_stands_for_its_own_operations(lab: Lab) -> None:
    def app(log: Capture, *, starts: bool = True) -> None:
        parent = log.start()
        for name, count in (("first", 3), ("second", 7)) if starts else ():
            child = log.start(rf"C:\Acme\{name}.exe", by=parent)
            for operation, path in reads(count, name):
                child.main.do(operation, path)
            child.exit()
        parent.exit()

    lab.compare(runs(app), play(app, 9, starts=False))
    assert lab.comparison
    first, second = lab.comparison.analysis.differences
    assert (first.key.path, second.key.path) == (r"c:\acme\first.exe", r"c:\acme\second.exe")
    assert second.folded - first.folded == 7 - 3


def test_missing_child_takes_its_own_children_along(lab: Lab) -> None:
    def app(log: Capture, *, starts: bool = True) -> None:
        parent = log.start()
        if starts:
            child = log.start(HELPER, by=parent)
            log.start(r"C:\Windows\System32\cmd.exe", "/c run", by=child).exit()
            child.exit()
        parent.exit()

    assert lab.compare(runs(app), play(app, 9, starts=False)).differences == 1


def test_child_with_other_work_is_another_program(lab: Lab) -> None:
    """Comparing the two step by step would give forty differences and no insight."""

    def app(log: Capture, *, name: str = "backup") -> None:
        parent = log.start()
        child = log.start(rf"C:\Acme\{name}.exe", by=parent)
        for operation, path in reads(20, name):
            child.main.do(operation, path)
        child.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, name="upload"))
    text = " ".join(line for item in report.items for line in (item.summary, *item.nearby_summaries))
    assert report.differences == 2
    assert "The whole process is missing" in text
    assert "The whole process is new" in text


def test_child_with_a_name_of_its_own_in_every_run(lab: Lab) -> None:
    """An installer unpacks a helper under a new name each time. Only its work tells that it is the same one."""
    names = {"run1.pml": "oslo", "run2.pml": "rome", "run3.pml": "lima", "run9.pml": "bern"}

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        parent = log.start()
        child = log.start(rf"C:\Acme\{names[log.label]}.exe", by=parent)
        for operation, path in reads(10):
            child.main.do(operation, path)
        child.main.do("CreateFile", r"C:\Acme\target.db", result)
        child.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    assert [(item.path, item.kind, item.confidence) for item in report.items] == [
        (r"C:\Acme\target.db", "RESULT_CHANGED", "medium"),
        (r"C:\Acme\bern.exe", "NEW", "low"),  # the image that it loads
    ]


def test_children_without_a_single_event(lab: Lab) -> None:
    """The capture filter hid them, but every process is in the list of the log."""

    def app(log: Capture) -> None:
        parent = log.start()
        children = [log.start(HELPER, arguments, by=parent) for arguments in ("/a", "/b")]
        for operation, path in reads(10):
            parent.main.do(operation, path)
        parent.exit()
        hidden = {child.index for child in children}
        log.writer.events = [event for event in log.writer.events if event.process not in hidden]

    assert lab.compare(runs(app), play(app, 9)).differences == 0


@pytest.mark.parametrize("has_random_part", [False, True])
def test_helpers_are_told_apart_by_their_arguments(lab: Lab, has_random_part: bool) -> None:
    """They do the same work, and in the bad run they start in the other order."""

    def app(log: Capture, *, roles: tuple[str, ...] = ("gpu", "net"), failing: str = "") -> None:
        parent = log.start()
        for role in roles:
            pipe = f" --pipe {''.join(log.random.choices('kqvwxz', k=8))}" if has_random_part else ""
            child = log.start(HELPER, f"--role {role}{pipe}", by=parent)
            for operation, path in reads(10):
                child.main.do(operation, path)
            child.main.do("CreateFile", r"C:\Acme\lock", "ACCESS DENIED" if role == failing else "SUCCESS")
            child.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, roles=("net", "gpu"), failing="net"))
    assert [item.process for item in report.items] == ["app.exe > helper.exe #2"]


def test_twins_are_told_apart_by_their_work(lab: Lab) -> None:
    """Three helpers with one command line. If the first one is missing, order alone would shift all others."""

    def app(log: Capture, *, sizes: tuple[int, ...] = (6, 9, 50), fails: bool = False) -> None:
        parent = log.start()
        for size in sizes:
            child = log.start(HELPER, "--worker", by=parent)
            for operation, path in reads(size, f"job{size}-"):
                child.main.do(operation, path)
            child.main.do(
                "CreateFile", rf"C:\Acme\out{size}.db", "ACCESS DENIED" if fails and size == 50 else "SUCCESS"
            )
            child.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, sizes=(9, 50), fails=True))
    paths = {item.path: item for item in report.items}
    assert paths[r"C:\Acme\out50.db"].kind == "RESULT_CHANGED"
    assert report.differences == 2
    missing = next(item for item in report.items if "The whole process is missing" in item.summary)
    assert missing.summary.startswith("Process Start of app.exe > helper.exe #1 never happens"), "the others do start"


@pytest.mark.parametrize("failing", [0, 1, 2])
def test_twins_with_the_same_work_are_told_apart_by_their_order(lab: Lab, failing: int) -> None:
    def app(log: Capture, *, failing: int = -1) -> None:
        parent = log.start()
        for number in range(3):
            child = log.start(HELPER, by=parent)
            for operation, path in reads(4):
                child.main.do(operation, path)
            child.main.do("CreateFile", r"C:\Acme\lock", "ACCESS DENIED" if number == failing else "SUCCESS")
            for operation, path in reads(8, "after") if number != failing else ():
                child.main.do(operation, path)
            child.exit()
        parent.exit()

    main = lab.compare(runs(app), play(app, 9, failing=failing)).items[0]
    assert main.summary == r"CreateFile C:\Acme\lock returns ACCESS DENIED instead of SUCCESS."
    assert main.process == f"app.exe > helper.exe #{failing + 1}"


def test_first_of_two_twins_has_its_number_everywhere(lab: Lab) -> None:
    """It ends in the middle of its work, and with another exit code. The other one goes on as before."""

    def app(log: Capture, *, fails: bool = False) -> None:
        parent = log.start()
        for number in (1, 2):
            child = log.start(HELPER, by=parent)
            stops = fails and number == 1
            for operation, path in reads(20, f"job{number}-")[: 5 if stops else 20]:
                child.main.do(operation, path)
            child.exit(3 if stops else 0)
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, fails=True))
    assert report.items[0].process == "app.exe > helper.exe #1"
    assert report.split and report.split.process == "app.exe > helper.exe #1"
    texts = [text for item in report.items for text in (item.summary, *item.nearby_summaries)]
    assert "app.exe > helper.exe #1 ends with exit code 3 instead of exit code 0." in texts


def test_first_of_two_twins_above_the_process_that_fails(lab: Lab) -> None:
    def app(log: Capture, *, fails: bool = False) -> None:
        parent = log.start()
        for number in (1, 2):
            helper = log.start(HELPER, by=parent)
            helper.main.do("ReadFile", rf"C:\Acme\job{number}.txt")
            tool = log.start(r"C:\Acme\tool.exe", by=helper)
            tool.main.do("CreateFile", rf"C:\Acme\out{number}", "ACCESS DENIED" if fails and number == 1 else "SUCCESS")
            tool.exit()
            helper.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, fails=True))
    assert [item.process for item in report.items] == ["app.exe > helper.exe #1 > tool.exe"]


@pytest.mark.parametrize("arguments", ["--worker", "--worker {number}", "-c spawn_main(pipe={handle})"])
@pytest.mark.parametrize("workers", [(4, 4), (4, 6)])
def test_identical_processes_that_share_work(lab: Lab, workers: tuple[int, int], arguments: str) -> None:
    """Whoever is free takes the next job. Every good run opens each file, only in another process.

    Python's multiprocessing gives each worker the number of a handle.
    """

    def app(log: Capture, *, denied: int = -1) -> None:
        parent = log.start()
        pool = [
            log.start(HELPER, arguments.format(number=number, handle=log.random.randrange(200, 3000, 4)), by=parent)
            for number in range(log.random.randint(*workers))
        ]
        for job in range(24):
            result = "ACCESS DENIED" if job == denied else "SUCCESS"
            log.random.choice(pool).main.do("CreateFile", rf"C:\Acme\{job}.bin", result, at=0x2000)
        for child in pool:
            child.exit()
        for operation, path in reads(30) if denied < 0 else ():
            parent.main.do(operation, path)
        parent.exit()

    assert not lab.compare(runs(app), play(app, 9)).is_significant
    report = lab.compare(runs(app), play(app, 9, denied=17))
    main = report.items[0]
    assert main.summary == r"CreateFile C:\Acme\17.bin returns ACCESS DENIED instead of SUCCESS."
    assert (main.process, main.confidence) == ("app.exe > helper.exe (any of them)", "high")
    assert main.good and main.bad and main.context


@pytest.mark.parametrize("reads_itself", [True, False])
def test_processes_that_the_members_of_a_pool_start(lab: Lab, reads_itself: bool) -> None:
    """Every job has a compiler of its own, and that starts an assembler. Which worker started them says nothing."""

    def app(log: Capture, *, denied: int = -1) -> None:
        parent = log.start()
        pool = [log.start(HELPER, "--worker", by=parent) for _ in range(3)]
        for job in range(16):
            worker = log.random.choice(pool)
            if reads_itself:
                worker.main.do("CreateFile", rf"C:\src\{job}.xml")
            compiler = log.start(r"C:\Acme\compile.exe", rf"C:\src\{job}.c", by=worker)
            compiler.main.do("CreateFile", r"C:\src\common.h")
            assembler = log.start(r"C:\Acme\assemble.exe", by=compiler)
            assembler.main.do("CreateFile", rf"C:\src\{job}.obj", "ACCESS DENIED" if job == denied else "SUCCESS")
            for process in (assembler, compiler):
                process.exit(2 if job == denied else 0)
        for operation, path in reads(30) if denied < 0 else ():
            parent.main.do(operation, path)
        parent.exit()

    quiet = lab.compare(runs(app), play(app, 9))
    assert (quiet.differences, [fold.differences for fold in quiet.calibration]) == (0, [0, 0, 0])
    main = lab.compare(runs(app), play(app, 9, denied=9)).items[0]
    assert main.summary == r"CreateFile C:\src\9.obj returns ACCESS DENIED instead of SUCCESS."
    assert (main.process, main.confidence) == (
        "app.exe > helper.exe (any of them) > compile.exe #10 > assemble.exe", "high",
    )  # fmt: skip


def test_two_processes_that_share_work(lab: Lab) -> None:
    """The smallest pool. With two members a job often stays with the same one by chance."""

    def app(log: Capture) -> None:
        parent = log.start()
        pool = [log.start(HELPER, "--worker", by=parent) for _ in range(2)]
        for job in range(24):
            log.random.choice(pool).main.do("CreateFile", rf"C:\Acme\{job}.bin", at=0x2000)
        for child in pool:
            child.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9))
    assert (report.differences, [fold.differences for fold in report.calibration]) == (0, [0, 0, 0])


def test_step_that_every_member_of_a_pool_takes(lab: Lab) -> None:
    """Each worker reads its settings before it takes jobs. If one of them cannot, the others do not make up for it."""

    def app(log: Capture, *, fails: bool = False) -> None:
        parent = log.start()
        pool = [log.start(HELPER, "--worker", by=parent) for _ in range(3)]
        for number, child in enumerate(pool):
            child.main.do("CreateFile", r"C:\Acme\worker.cfg", "ACCESS DENIED" if fails and number == 1 else "SUCCESS")
        for job in range(24):
            log.random.choice(pool).main.do("CreateFile", rf"C:\Acme\{job}.bin", at=0x2000)
        for child in pool:
            child.exit()
        parent.exit()

    report = lab.compare(runs(app), play(app, 9, fails=True))
    assert report.differences == 1
    assert report.items[0].summary == r"CreateFile C:\Acme\worker.cfg returns ACCESS DENIED instead of SUCCESS."
    assert "any of them" not in report.items[0].process


def test_worker_that_is_replaced(lab: Lab) -> None:
    """The fifth one is new, but it begins like the other four. That does not tell who does which job."""

    def app(log: Capture, *, denied: int = -1) -> None:
        parent = log.start()

        def worker() -> Program:
            child = log.start(HELPER, "--worker", by=parent)
            for operation, path in reads(60, "common"):
                child.main.do(operation, path)
            return child

        pool = [worker() for _ in range(4)]
        for job in range(24):
            child = log.random.choice(pool)
            child.main.do("CreateFile", rf"C:\Acme\{job}.bin", "ACCESS DENIED" if job == denied else "SUCCESS")
            if job == denied:
                child.exit(1)
                pool[pool.index(child)] = worker()
        for child in pool:
            child.exit()
        parent.exit()

    main = lab.compare(runs(app), play(app, 9, denied=17)).items[0]
    assert main.summary == r"CreateFile C:\Acme\17.bin returns ACCESS DENIED instead of SUCCESS."
    assert main.process == "app.exe > helper.exe (any of them)"


def test_one_more_helper_does_not_make_a_pool(lab: Lab) -> None:
    """The first one always does the same and so does the second one. One good run starts a third."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        parent = log.start()
        for number in range(3 if log.label == "run2.pml" else 2):
            child = log.start(HELPER, by=parent)
            for operation, path in (*reads(60, "common"), *(reads(20, f"own{number}-") if number < 2 else ())):
                child.main.do(operation, path)
            child.main.do("CreateFile", rf"C:\Acme\{number}.cfg", result if number == 1 else "SUCCESS")
            child.exit()
        parent.exit()

    main = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED")).items[0]
    assert (main.path, main.process) == (r"C:\Acme\1.cfg", "app.exe > helper.exe #2")


def hide(log: Capture, *images: str) -> Capture:
    """Saved through a filter. The list of processes in a PML log still has all of them."""
    log.writer.events = [event for event in log.writer.events if log.programs[event.process].image not in images]
    return log


@pytest.mark.parametrize("csv", [False, True], ids=["PML", "CSV"])
@pytest.mark.parametrize("filtered", [0, 3], ids=["good", "bad"])
def test_child_whose_events_a_filter_hid(lab: Lab, filtered: int, csv: bool) -> None:
    """The log says that the program started it, so it is not missing. Only nobody knows what it did."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        parent = log.start()
        child = log.start(HELPER, "--convert", by=parent)
        tool = log.start(r"C:\Acme\tool.exe", by=child)
        for operation, path in reads(20):
            for process in (parent, child, tool):
                process.main.do(operation, path.replace("part", process.image[8:11]))
        parent.main.do("CreateFile", r"C:\Acme\data.db", result)
        for process in (tool, child, parent):
            process.exit()

    def compare(result: str) -> Report:
        logs = [*runs(app), play(app, 9, result=result)]
        hide(logs[filtered], HELPER, r"C:\Acme\tool.exe")
        paths = lab.save(logs, csv=csv)
        return lab.compare(paths[:3], paths[3])

    report = compare("SUCCESS")
    assert report.differences == 0
    hidden = "helper.exe" if csv else "helper.exe, tool.exe"  # only the helper could tell that it started a tool
    assert any(
        f"the log has no events of processes that the program started: {hidden}. They are not compared." in warning
        for warning in report.warnings
    )
    report = compare("ACCESS DENIED")
    assert [(item.process, item.path) for item in report.items] == [("app.exe", r"C:\Acme\data.db")]


def test_child_of_a_process_whose_events_a_filter_hid(lab: Lab) -> None:
    """All logs have the events of the child itself, so it is compared like any other process."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        parent = log.start()
        child = log.start(HELPER, by=parent)
        tool = log.start(r"C:\Acme\tool.exe", by=child)
        tool.main.do("CreateFile", r"C:\Acme\data.db", result)
        for process in (tool, child, parent):
            process.exit()

    main = lab.compare(runs(app), hide(play(app, 9, result="ACCESS DENIED"), HELPER)).items[0]
    assert (main.process, main.path) == ("app.exe > helper.exe > tool.exe", r"C:\Acme\data.db")


def test_pool_whose_events_a_filter_hid(lab: Lab) -> None:
    def app(log: Capture) -> None:
        parent = log.start()
        pool = [log.start(HELPER, "--worker", by=parent) for _ in range(4)]
        for operation, path in reads(40):
            log.random.choice(pool).main.do(operation, path)
        for process in (*pool, parent):
            process.exit()

    assert lab.compare(runs(app), hide(play(app, 9), HELPER)).differences == 0
    good = runs(app)
    assert lab.compare([hide(good[0], HELPER), *good[1:]], play(app, 9)).differences == 0


def test_name_at_the_end_of_a_long_chain() -> None:
    """Each process starts the next one. The names of all of them in every title would fill the memory."""
    role = None
    for number in range(5000):
        role = Role(number, "child", "a.exe", "", role, title_of("a.exe", role, 0))
    assert role and role.name.startswith("a.exe > ... > a.exe > ")
    assert len(role.name) < 1100


def test_very_long_name_above_thousands_of_processes() -> None:
    name = "a" * 100_000
    parent = Role(0, "target", name, "", None, title_of(name, None, 0))
    assert parent.name == f"{'a' * 1000}..."
    assert len(title_of(name, parent, 7)) < 2100


def test_process_without_a_path_is_named(lab: Lab) -> None:
    """The log starts after the helper, so its creation is not in it."""

    def app(log: Capture, *, starts: bool = True) -> None:
        parent = log.start()
        if starts:
            log.start(HELPER, by=parent).exit()
        for operation, path in reads(10):
            parent.main.do(operation, path)
        parent.exit()
        log.writer.events = [event for event in log.writer.events if event.op != "Process Create"]

    report = lab.compare(runs(app), play(app, 9, starts=False))
    summary = "Process Start of app.exe > helper.exe never happens in the bad run. The whole process is missing"
    assert report.items[0].summary.startswith(summary)


def test_program_that_starts_itself_through_another_one(lab: Lab) -> None:
    """--process fits both. The second one is a descendant of the first, not another start of the program."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        parent = log.start()
        shell = log.start(r"C:\Windows\System32\cmd.exe", "/c app.exe", by=parent)
        again = log.start(by=shell)
        again.main.do("CreateFile", r"C:\Acme\data.db", result)
        for program in (again, shell, parent):
            program.exit()

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    assert [item.process for item in report.items] == ["app.exe > cmd.exe > app.exe"]
    assert [end.run for end in report.endings] == ["run1.pml", "run2.pml", "run3.pml", "run9.pml"]


def test_program_that_is_started_twice(lab: Lab) -> None:
    """The second start fails. Both have an exit code of their own."""

    def app(log: Capture, *, status: int = 0) -> None:
        script(*reads(10))(log)
        script(*reads(10), *([] if status else reads(10, "more")), status=status)(log)

    report = lab.compare(runs(app), play(app, 9, status=7))
    endings = {end.process: end.text for end in report.endings if end.run == "run9.pml"}
    assert endings == {"app.exe #1": "exit code 0", "app.exe #2": "exit code 7"}
    assert report.other_ending == "exit code 7 instead of exit code 0"
    assert report.items[0].process == "app.exe #2"
    assert "Bad run run9.pml, app.exe #2: exit code 7\n" in render_terminal(report)


def test_warnings_look_at_the_second_start_too(lab: Lab) -> None:
    """The first start always works. The second one failed in a run that was taken for a good one."""

    def app(log: Capture, *, status: int | None = 0, last: int = 25) -> None:
        script(*reads(10, "launcher"))(log)
        script(*reads(last), status=status)(log)

    report = lab.compare([*runs(app), play(app, 4, status=7, last=20)], play(app, 9, status=7, last=20))
    odd = "app.exe #2 in run4.pml ends differently from the other good runs and like a bad run: exit code 7. "
    assert any(warning.startswith(odd) for warning in report.warnings)
    report = lab.compare(runs(app), play(app, 9, status=None, last=5))
    assert any(warning.startswith("app.exe #2 does not end in run9.pml: ") for warning in report.warnings)


SERVER, CLIENT = r"C:\Acme\server.exe", r"C:\Acme\client.exe"


def two_programs(log: Capture, *, starts: Sequence[str] = (SERVER, CLIENT), pipe: str = "SUCCESS") -> None:
    for image in starts:
        program = log.start(image)
        for operation, path in reads(20, "server" if image == SERVER else "client"):
            program.main.do(operation, path)
        if image == CLIENT:
            program.main.do("CreateFile", r"\Device\NamedPipe\acme", pipe)
            for operation, path in reads(20, "answer") if pipe == "SUCCESS" else ():
                program.main.do(operation, path)
        program.exit(0 if pipe == "SUCCESS" or image == SERVER else 2)


def test_two_programs_that_start_in_another_order(lab: Lab) -> None:
    bad = play(two_programs, 9, starts=(CLIENT, SERVER))
    report = lab.compare(runs(two_programs), bad, process=("server.exe", "client.exe"))
    assert (report.differences, report.conditions, report.program) == (0, [], "server.exe")


@pytest.mark.parametrize("starts", [(CLIENT,), (CLIENT, CLIENT)], ids=["one start", "two starts"])
def test_one_of_two_programs_does_not_start(lab: Lab, starts: tuple[str, ...]) -> None:
    """So the other one cannot open its pipe. A second start of the client is no server under another name."""
    bad = play(two_programs, 9, starts=starts, pipe="NAME NOT FOUND")
    report = lab.compare(runs(two_programs), bad, process=("server.exe", "client.exe"))
    assert report.items[0].summary == r"CreateFile \Device\NamedPipe\acme returns NAME NOT FOUND instead of SUCCESS."
    assert report.items[0].process == ("client.exe" if len(starts) == 1 else "client.exe #1")
    assert (report.program, report.conditions) == ("client.exe", [])
    assert any(item.summary.startswith("Process Start of server.exe never happens") for item in report.items)


def test_ending_says_which_of_two_programs_it_was(lab: Lab) -> None:
    report = lab.compare(
        runs(two_programs), play(two_programs, 9, pipe="ACCESS DENIED"), process=("client.exe", "server.exe")
    )
    text = render_terminal(report)
    assert "All good runs: exit code 0\n" in text
    assert "Bad run run9.pml, client.exe: exit code 2\n" in text


def test_one_of_two_programs_has_another_name(lab: Lab) -> None:
    """The bad run uses a newer client, which gives up early and has hardly anything in common with the old one."""

    def both(log: Capture, *, client: str = "client.exe", work: int = 20) -> None:
        server, other = log.start(r"C:\Acme\server.exe"), log.start(rf"C:\Acme\{client}")
        for operation, path in reads(20, "server"):
            server.main.do(operation, path)
        for operation, path in reads(work, "client"):
            other.main.do(operation, path)
        other.exit()
        server.exit()

    report = lab.compare(runs(both), play(both, 9, client="client2.exe", work=5), process=("server.exe", "client*.exe"))
    assert (report.items[0].path, report.items[0].nearby) == (r"C:\Acme\client5.bin", 14)


def test_program_whose_parent_is_not_in_the_log(lab: Lab) -> None:
    app = script(*reads(10))
    bad = play(app, 9)
    bad.writer.processes[1] = replace(bad.writer.processes[1], parent=None, parent_pid=99999)
    assert lab.compare(runs(app), bad).differences == 0


def test_child_that_seems_older_than_its_parent(lab: Lab) -> None:
    """A virtual machine that corrects its clock can do that. The link in the file is still right."""

    def app(log: Capture) -> None:
        parent = log.start()
        child = log.start(HELPER, by=parent)
        for operation, path in reads(10):
            child.main.do(operation, path)
        child.exit()
        parent.exit()

    bad = play(app, 9)
    bad.writer.processes[2] = replace(bad.writer.processes[2], start_time=bad.clock - 7200 * SECOND)
    assert lab.compare(runs(app), bad).differences == 0


def test_process_id_that_is_used_twice(lab: Lab) -> None:
    """The second owner of the PID is another program and none of our business."""

    def app(log: Capture) -> None:
        script(*reads(10))(log)
        stranger = log.start(r"C:\Windows\notepad.exe")
        stranger.main.do("CreateFile", rf"C:\Users\{log.random.random()}.txt")

    bad = play(app, 9)
    bad.writer.processes[2] = replace(bad.writer.processes[2], pid=bad.writer.processes[1].pid)
    assert lab.compare(runs(app), bad).differences == 0


def test_elevation_prompt_leaves_a_stub(lab: Lab) -> None:
    """Without administrator rights the program is started twice. The first start ends at once."""

    def app(log: Capture, *, asks: bool = False, result: str = "SUCCESS") -> None:
        if asks:
            stub = log.start()
            stub.main.do("QueryOpen", r"C:\Acme\app.exe")
            stub.exit(0xC000042C)
        script(*reads(20), ("CreateFile", r"C:\Windows\acme.sys", result), *reads(5, "end"))(log)

    report = lab.compare(runs(app), play(app, 9, asks=True, result="ACCESS DENIED"))
    assert report.differences == 1
    assert report.items[0].path == r"C:\Windows\acme.sys"
    assert [warning for warning in report.warnings if warning.startswith("run9.pml")] == [
        "run9.pml: the program asked for administrator rights (UAC) before this start"
    ]


def test_thread_created_inside_another_process(lab: Lab) -> None:
    """Code injection. The victim is not a child, so only the creation of the thread shows it."""

    def sample(log: Capture, *, injects: bool = True) -> None:
        process = log.start()
        for operation, path in reads(10):
            process.main.do(operation, path)
        if injects:
            log.desktop.thread(by=process.main)
        process.exit()

    def record(seed: int, *, injects: bool = True) -> Capture:
        log = play(sample, seed, injects=injects)
        for event in log.writer.events:  # Procmon lists the event under the victim, with the TID of the creator
            if event.op == "Thread Create" and event.process == 1 and event.tid == log.programs[1].main.tid:
                event.process = 0
        return log

    assert lab.compare([record(seed) for seed in (1, 2, 3)], record(9)).differences == 0
    report = lab.compare([record(seed) for seed in (1, 2, 3)], record(9, injects=False))
    main = report.items[0]
    assert (main.kind, main.operation, main.path) == ("MISSING", "Thread Create (remote)", r"C:\Windows\explorer.exe")


def test_service_that_works_for_the_program(lab: Lab) -> None:
    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        service = log.start(r"C:\Windows\System32\svchost.exe", "-k acme")
        process = log.start()
        service.main.do("RegOpenKey", r"HKLM\Software\Acme\Service", result, at=None)
        process.exit()

    good, bad = runs(app), play(app, 9, result="ACCESS DENIED")
    assert lab.compare(good, bad).differences == 0
    report = lab.compare(good, bad, include=["svchost.exe"])
    assert report.differences == 1
    assert report.items[0].process == "svchost.exe"


def test_other_programs_of_an_included_service_are_left_out(lab: Lab) -> None:
    """A service starts programs for everybody."""

    def app(log: Capture, *, is_busy: bool = False) -> None:
        service = log.start(r"C:\Windows\System32\svchost.exe", "-k acme")
        process = log.start()
        for operation, path in reads(10):
            process.main.do(operation, path)
        service.main.do("RegOpenKey", r"HKLM\Software\Acme")
        if is_busy:
            log.start(r"C:\Windows\System32\taskhostw.exe", by=service).exit()
        process.exit()

    report = lab.compare(runs(app), play(app, 9, is_busy=True), include=["svchost.exe"])
    assert [(item.process, item.operation) for item in report.items] == [("svchost.exe", "Process Create")]


@pytest.mark.parametrize("pattern", ["APP.EXE", "app", r"C:\Acme\app.exe", "*--profile test*", "a?p.exe"])
def test_process_can_be_named_in_several_ways(lab: Lab, pattern: str) -> None:
    app = script(*reads(3), arguments="--profile test")
    assert lab.compare(runs(app), play(app, 9), process=pattern).program == "app.exe"


def test_unknown_process_lists_what_is_there(lab: Lab) -> None:
    with pytest.raises(InputError, match=r"no process matches other\.exe.*app\.exe, explorer\.exe"):
        lab.compare(runs(script()), play(script(), 9), process="other.exe")
