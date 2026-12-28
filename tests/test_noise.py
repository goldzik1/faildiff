"""What the good runs teach. All logs are SYNTHETIC."""

from __future__ import annotations

import random
import string
import uuid
from collections.abc import Callable, Sequence

import pytest

from conftest import Lab
from synth import PC, Capture, play, reads, runs, script

BEFORE, AFTER = reads(15, "before"), reads(15, "after")
OPENING = ("QueryOpen", "CreateFile", "QueryStandardInformationFile", "ReadFile")
TEMP = PC.temp

Namer = Callable[[random.Random], str]


def letters(source: random.Random, count: int) -> str:
    return "".join(source.choices(string.ascii_lowercase, k=count))


NAMES: dict[str, Namer] = {
    "GetTempFileName": lambda r: f"acm{r.randrange(1, 1 << 16):X}.tmp",
    "Inno Setup": lambda r: f"is-{''.join(r.choices(string.ascii_uppercase + string.digits, k=5))}.tmp",
    "NSIS": lambda r: f"ns{r.choice(string.ascii_lowercase)}{r.randrange(1 << 16):04X}.tmp",
    "Python tempfile": lambda r: f"tmp{''.join(r.choices(string.ascii_lowercase + string.digits + '_', k=8))}",
    "GUID": lambda r: f"{{{uuid.UUID(int=r.getrandbits(128))}}}",
    "time stamp": lambda r: f"setup_202612{r.randrange(10, 28)}_{r.randrange(24):02}{r.randrange(60):02}31.log",
    "hash": lambda r: f"{r.getrandbits(128):032x}.bin",
}


@pytest.mark.parametrize("kind", NAMES)
def test_new_random_name_is_no_difference(lab: Lab, kind: str) -> None:
    def app(log: Capture) -> None:
        path = rf"{TEMP}\{NAMES[kind](log.random)}"
        created = {"Disposition": "Create", "OpenResult": "Created"}
        script(*BEFORE, ("CreateFile", path, created), ("WriteFile", path), *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9))
    assert report.differences == 0
    assert [fold.differences for fold in report.calibration] == [0, 0, 0]


@pytest.mark.parametrize(
    "names",
    [("3f2a", "a91b", "77ce", "4821"), ("3f2a", "4821", "77ce", "a91b"), ("812", "9144", "77", "640")],
    ids=["bad run", "good run", "process ID"],
)
def test_random_name_that_looks_like_a_number(lab: Lab, names: tuple[str, ...]) -> None:
    """One of seven random names with four hex digits has no letter."""
    steps = [("CreateFile", rf"{TEMP}\log_{name}.txt") for name in names]
    logs = [play(script(*BEFORE, step, *AFTER), seed) for seed, step in enumerate(steps, 1)]
    assert lab.compare(logs[:3], logs[3]).differences == 0


@pytest.mark.parametrize(
    "numbers",
    [
        ("12345678", "23456789", "34567891", "9876543"),
        ("1234", "2345", "3456", "812"),
        ("812", "1234", "2345", "34567891"),
        ("309714052", "1200450777", "5551212", "-1769276481"),
        ("fa206ece", "1b7c9d0e", "8a3e5f71", "c221893"),
        ("1371x607", "1091x1244", "1228x1124", "380x264"),
        ("1638,847", "1302,720", "1304,639", "612,1037"),
        ("9dac758d-21715", "1b7c9d0e-4711", "8a3e5f71-30202", "aa3dbe87-192"),
        ("20261226-5120", "20261226-7344", "20261227-21716", "20261228-1432"),
    ],
    ids=["shorter", "small", "longer", "negative", "hex", "size", "position", "two parts", "date and process ID"],
)
def test_number_with_another_count_of_digits(lab: Lab, numbers: tuple[str, ...]) -> None:
    """Process IDs, counters and times since the start of Windows are other numbers in every run."""

    def app(log: Capture, *, number: str) -> None:
        counter = ("RegQueryValue", r"HKCU\Software\Acme\Counter", {"Type": "REG_SZ", "Data": number})
        script(*BEFORE, ("CreateFile", rf"C:\Acme\job-{number}.lock"), counter)(log)
        helper = log.start(r"C:\Acme\helper.exe", f"--port {number}", by=log.programs[0])
        helper.main.do("ReadFile", r"C:\Acme\helper.ini")
        helper.exit()

    logs = [play(app, seed, number=number) for seed, number in enumerate(numbers, 1)]
    assert lab.compare(logs[:3], logs[3]).differences == 0


def test_zero_is_no_number_like_the_others(lab: Lab) -> None:
    def app(log: Capture, *, size: int | None = None) -> None:
        size = log.random.randrange(1000, 90_000) if size is None else size
        query = ("QueryStandardInformationFile", r"C:\Acme\cache.db", {"EndOfFile": size})
        script(*BEFORE, query, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, size=0))
    assert [item.path for item in report.items] == [r"C:\Acme\cache.db"]
    assert report.items[0].changes[0].bad == ["0"]


@pytest.mark.parametrize("kind", ["GUID", "time stamp", "hash"])
def test_form_that_marks_an_invented_name_needs_one_good_run(lab: Lab, kind: str) -> None:
    """One run cannot show which names change. For these forms the bad run is enough to tell."""

    def app(log: Capture) -> None:
        script(*BEFORE, ("CreateFile", rf"{TEMP}\{NAMES[kind](log.random)}"), *AFTER)(log)

    report = lab.compare(runs(app, 1), play(app, 9))
    assert (report.differences, report.conditions) == (0, [])


@pytest.mark.parametrize("kind", NAMES)
def test_changed_result_behind_a_random_name_is_found(lab: Lab, kind: str) -> None:
    """The name is noise, the file is not. The report shows the real names of both runs."""

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        path = rf"{TEMP}\{NAMES[kind](log.random)}"
        script(*BEFORE, ("CreateFile", path, result), *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    main = report.items[0]
    assert report.differences == 1
    assert main.kind == "RESULT_CHANGED"
    assert main.good and main.bad
    assert main.good.path != main.bad.path


UNUSUAL_FORMS = {
    "longer": ("EyMxByGP", "QwhzKptr", "LkjhGfds", "AbcdEfghIjk"),
    "with a separator": ("7z9t8BSN7X6K", "NIiNOWyrOwEq", "Y8H0l3vHYI19", "LfZ6fDI-gt_s"),
    "without a separator": ("7z9t-BSN7X6K", "NI-NOWyrOwEq", "Y8H0l3v-YI19", "LfZ6fDILgtxs"),
    "after a word": ("job-7z9t8B", "job-NIiN3O", "job-Y8H0l3", "job-LfZ6_f-DI"),
}


def temporary(log: Capture, *, names: Sequence[str], result: str = "SUCCESS", goes_on: bool = True) -> None:
    paths = [rf"{TEMP}\{name}.tmp" for name in names]
    steps = [
        (op, path, result, {"at": 0x1700 + n}) for path in paths for n, op in enumerate(("CreateFile", "WriteFile"))
    ]
    script(*BEFORE, *steps, *(AFTER if goes_on else ()))(log)


@pytest.mark.parametrize("form", UNUSUAL_FORMS)
def test_random_name_of_a_form_that_no_good_run_shows(lab: Lab, form: str) -> None:
    """The place in the code tells what it is. If the program stops later, this name must not take the blame."""
    *known, other = UNUSUAL_FORMS[form]
    good = [play(temporary, seed, names=[name]) for seed, name in enumerate(known, 1)]
    assert lab.compare(good, play(temporary, 9, names=[other])).differences == 0
    stopped = lab.compare(good, play(temporary, 9, names=[other], goes_on=False))
    assert stopped.items[0].path == AFTER[0][1]
    denied = lab.compare(good, play(temporary, 9, names=[other], result="ACCESS DENIED"))
    assert (denied.items[0].kind, denied.items[0].good is not None) == ("RESULT_CHANGED", True)


def test_new_name_from_the_code_that_invents_names(lab: Lab) -> None:
    """It is only another random name if there are not more of them than usual, and if it looks like them."""
    good = [play(temporary, seed, names=[name]) for seed, name in enumerate(UNUSUAL_FORMS["after a word"][:3], 1)]
    more = lab.compare(good, play(temporary, 9, names=["job-LfZ6fD", "job-out-of-order"]))
    assert [(item.kind, item.path) for item in more.items] == [("NEW", rf"{TEMP}\job-out-of-order.tmp")]
    other = lab.compare(good, play(temporary, 9, names=["crash"]))
    texts = [text for item in other.items for text in (item.summary, *item.nearby_summaries)]
    assert any(r"\crash.tmp happens only in the bad run" in text for text in texts)


def test_new_name_is_noise_only_if_the_request_succeeds(lab: Lab) -> None:
    """The same code opens another document in every run. In the bad run it may not."""
    names = {"run1": "letter.docx", "run2": "plan.docx", "run3": "taxes 2026.docx", "run9": "offer.docx"}

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        document = ("CreateFile", rf"C:\Users\kim\Documents\{names[log.label[:4]]}", result, {"at": 0x1700})
        script(*BEFORE, document, *(AFTER if result == "SUCCESS" else ()))(log)

    calm = lab.compare(runs(app), play(app, 9))
    assert (calm.differences, calm.noise.hidden_new_names) == (0, 1)
    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    main = report.items[0]
    assert (
        main.summary == r"CreateFile C:\Users\kim\Documents\offer.docx fails with ACCESS DENIED; no good run tries it."
    )
    assert (main.confidence, main.points.get("unrest")) == ("medium", None)
    report = lab.compare(runs(app), play(app, 9, result=""))
    text = (
        r"CreateFile C:\Users\kim\Documents\offer.docx happens only in the bad run and is still waiting when the log "
    )
    assert f"{text}ends." in (report.items[0].summary, *report.items[0].nearby_summaries)


def test_new_names_do_not_make_a_harmless_step_significant(lab: Lab) -> None:
    """The program opens other documents each time. That is not what follows from the one step more."""
    words = [
        "letter",
        "plan",
        "taxes",
        "offer",
        "menu",
        "ideas",
        "travel",
        "recipes",
        "budget",
        "minutes",
        "poem",
        "map",
    ]

    def app(log: Capture, *, extra: Sequence[tuple[str, str]] = ()) -> None:
        first = {"run1": 0, "run2": 3, "run3": 6, "run9": 9}[log.label[:4]]
        paths = [rf"C:\Users\kim\Documents\{word}.docx" for word in words[first : first + 3]]
        steps = [(op, path, {"at": 0x1700 + n}) for path in paths for n, op in enumerate(OPENING)]
        script(*BEFORE, *extra, *steps, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, extra=[("ReadFile", r"C:\Acme\tip.txt")]))
    assert report.noise.hidden_new_names == 3
    assert [(item.path, item.confidence) for item in report.items] == [(r"C:\Acme\tip.txt", "low")]


def test_payload_with_a_random_name_is_missed(lab: Lab) -> None:
    """Six letters could be a word, but three good runs with three different ones say otherwise."""

    def dropper(log: Capture, *, drops: bool = True) -> None:
        app = log.start()
        for operation, path in BEFORE:
            app.main.do(operation, path)
        if drops:
            payload = rf"{TEMP}\{letters(log.random, 6)}.exe"
            app.main.do("CreateFile", payload, at=0x1500, Disposition="Create", OpenResult="Created")
            app.main.do("WriteFile", payload, at=0x1500)
            log.start(payload, by=app).exit()
        for operation, path in AFTER:
            app.main.do(operation, path)
        app.exit()

    assert lab.compare(runs(dropper), play(dropper, 9)).differences == 0
    report = lab.compare(runs(dropper), play(dropper, 9, drops=False))
    found = [report.items[0].summary, *report.items[0].nearby_summaries]
    assert any("Process Create" in text and "The whole process is missing" in text for text in found)


def test_one_more_program_next_to_random_ones(lab: Lab) -> None:
    """The pattern *.exe learned from random names must not swallow update.exe."""

    def dropper(log: Capture, *, extra: tuple[str, ...] = ()) -> None:
        names = [f"{letters(log.random, 6)}.exe", "setup.exe", *extra]
        script(*BEFORE, *(("CreateFile", rf"{TEMP}\{name}") for name in names), *AFTER)(log)

    assert lab.compare(runs(dropper), play(dropper, 9)).differences == 0
    report = lab.compare(runs(dropper), play(dropper, 9, extra=("update.exe",)))
    assert report.differences == 1
    assert report.items[0].kind == "NEW"
    assert any(name.endswith("update.exe") for name in report.items[0].changes[0].bad)


def test_guid_that_all_good_runs_share_is_a_name(lab: Lab) -> None:
    """Masking every GUID would merge all COM lookups and hide the one missing registration."""
    ids = [uuid.UUID(int=random.Random(number).getrandbits(128)) for number in range(3)]

    def app(log: Capture, *, second: str = "SUCCESS") -> None:
        hive = rf"\REGISTRY\A\{{{uuid.UUID(int=log.random.getrandbits(128))}}}\Settings"
        results = ("SUCCESS", second, "NAME NOT FOUND")
        opens = [("RegOpenKey", rf"HKCR\CLSID\{{{i}}}\InprocServer32", r) for i, r in zip(ids, results)]
        script(*BEFORE, ("RegOpenKey", hive), *opens, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, second="NAME NOT FOUND"))
    assert report.differences == 1
    assert str(ids[1]) in report.items[0].path


def test_number_equal_to_a_process_id_stays_a_name(lab: Lab) -> None:
    """Replacing every number that happens to be a PID would change constant names in one run only."""

    def app(log: Capture) -> None:
        library = f"Microsoft.UI.Xaml.CBS_9.{log.programs[0].pid if log.label == 'run2.pml' else 2504}.3002.0"
        constant = r"C:\Windows\SystemApps\Microsoft.UI.Xaml.CBS_9.2504.3002.0\resources.pri"
        script(*BEFORE, ("ReadFile", constant), ("ReadFile", rf"C:\Cache\{library}\x.pri"), *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9))
    assert all("resources.pri" not in item.path for item in report.items)


def test_operation_that_only_some_good_runs_do_is_noise(lab: Lab) -> None:
    def app(log: Capture) -> None:
        extra = reads(5, "cache") if log.label in ("run1.pml", "run9.pml") else []
        script(*BEFORE, *extra, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9))
    assert report.differences == 0
    assert report.noise.varying_operations == 5


def test_loop_that_runs_a_different_number_of_times(lab: Lab) -> None:
    def app(log: Capture, *, rounds: int = 0) -> None:
        loop = [("QueryOpen", r"C:\Acme\ready.flag", "NAME NOT FOUND"), ("RegOpenKey", r"HKCU\Software\Acme")]
        script(*BEFORE, *(loop * (rounds or log.random.randrange(20, 400))), *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9, rounds=900)).differences == 0


def test_order_of_independent_threads_is_noise(lab: Lab) -> None:
    def app(log: Capture) -> None:
        process = log.start()
        workers = [process.thread() for _ in range(5)]
        with log.parallel():
            for number, worker in enumerate(workers):
                for operation, path in reads(20, f"worker{number}-"):
                    worker.do(operation, path, at=0x2000 + number * 0x100)
        process.exit()

    report = lab.compare(runs(app), play(app, 9))
    assert report.differences == 0
    assert [fold.differences for fold in report.calibration] == [0, 0, 0]
