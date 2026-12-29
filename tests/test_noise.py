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


def test_results_of_files_with_random_names_count_together(lab: Lab) -> None:
    """Which of these files the virus scanner still holds is chance."""

    def app(log: Capture, *, results: Sequence[str] = ("SUCCESS", "SHARING VIOLATION")) -> None:
        files = [("CreateFile", rf"{TEMP}\{NAMES['GetTempFileName'](log.random)}", result) for result in results]
        script(*BEFORE, *files, *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9, results=("SHARING VIOLATION", "SUCCESS"))).differences == 0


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
        ("997", "998", "999", "1000"),
    ],
    ids=[
        "shorter", "small", "longer", "negative", "hex", "size", "position", "two parts", "date and process ID",
        "one digit more",
    ],
)  # fmt: skip
@pytest.mark.parametrize("csv", [False, True])
def test_number_with_another_count_of_digits(lab: Lab, numbers: tuple[str, ...], csv: bool) -> None:
    """Process IDs, counters and times since the start of Windows are other numbers in every run."""

    def app(log: Capture, *, number: str) -> None:
        program = log.start()
        for operation, path in (*BEFORE, ("CreateFile", rf"C:\Acme\job-{number}.lock")):
            program.main.do(operation, path)
        program.main.do("RegQueryValue", r"HKCU\Software\Acme\Counter", Type="REG_SZ", Data=number)
        helper = log.start(r"C:\Acme\helper.exe", f"--port {number}", by=program)
        helper.main.do("ReadFile", r"C:\Acme\helper.ini")
        helper.exit()
        program.exit()

    logs = lab.save([play(app, seed, number=number) for seed, number in enumerate(numbers, 1)], csv=csv)
    assert lab.compare(logs[:3], logs[3]).differences == 0


@pytest.mark.parametrize("numbers", [("12", "7", "95"), ("812", "7344", "95")], ids=["all small", "one large"])
def test_small_numbers_that_are_never_the_same(lab: Lab, numbers: tuple[str, ...]) -> None:
    """Any other one is no news. But 0 often says that there is nothing."""

    def app(log: Capture, *, number: str) -> None:
        script(*BEFORE, ("RegQueryValue", r"HKCU\Acme\Left", {"Type": "REG_DWORD", "Data": number}), *AFTER)(log)

    good = [play(app, seed, number=number) for seed, number in enumerate(numbers, 1)]
    assert lab.compare(good, play(app, 8, number="40")).differences == 0
    report = lab.compare(good, play(app, 9, number="0"))
    assert [item.summary for item in report.items] == [
        rf"RegQueryValue HKCU\Acme\Left: Data is 0 instead of {numbers[0]}."
    ]


@pytest.mark.parametrize(("size", "is_found"), [(900, True), (5_000, False), (90_000, False)])
def test_file_that_is_far_smaller_than_usual(lab: Lab, size: int, is_found: bool) -> None:
    """The download has another size every time. A page that only says 404 is far below all of them."""

    def app(log: Capture, *, size: int = 0) -> None:
        size = size or log.random.randrange(20_000, 40_000)
        script(*BEFORE, ("QueryStandardInformationFile", r"C:\Acme\update.cab", {"EndOfFile": size}), *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, size=size))
    assert [(item.path, item.changes[0].bad) for item in report.items] == (
        [(r"C:\Acme\update.cab", ["900"])] if is_found else []
    )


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
    "with a dot": ("7z9t8BSN7X6K", "NIiNOWyrOwEq", "Y8H0l3vHYI19", "LfZ6.fDI-gt_s"),
}


def temporary(
    log: Capture,
    *,
    names: Sequence[str],
    result: str = "SUCCESS",
    goes_on: bool = True,
    at: int = 0x1700,
    kind: str = ".tmp",
) -> None:
    paths = [rf"{TEMP}\{name}{kind}" for name in names]
    steps = [(op, path, result, {"at": at + n}) for path in paths for n, op in enumerate(("CreateFile", "WriteFile"))]
    script(*BEFORE, *steps, *(AFTER if goes_on else ()))(log)


@pytest.mark.parametrize("form", UNUSUAL_FORMS)
def test_random_name_of_a_form_that_no_good_run_shows(lab: Lab, form: str) -> None:
    """The place in the code tells what it is. If the program stops later, this name must not take the blame."""
    *known, other = UNUSUAL_FORMS[form]
    good = [play(temporary, seed, names=[name]) for seed, name in enumerate(known, 1)]
    calm = lab.compare(good, play(temporary, 9, names=[other]))
    assert (calm.differences, calm.noise.hidden_new_names) == (0, [rf"{TEMP}\{other}.tmp"])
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
    assert other.noise.hidden_new_names == []


@pytest.mark.parametrize(
    ("known", "new", "at"),
    [
        ("{}.tmp", "AbcdEfghIjk.tmp", 0x2700),
        ("{}-state.tmp", "crash.tmp", 0x1700),
        ("{}-old-new.tmp", "x7k2-new-old.tmp", 0x1700),
        ("state-{}-state.tmp", "state-x7_k2.tmp", 0x1700),
        ("job-{}.tmp", "job-LfZ6_f.exe", 0x1700),
        ("job-{}", "job-LfZ6_f.exe", 0x1700),
    ],
    ids=["other code", "without the word", "other order", "only one of two words", "other extension", "new extension"],
)
def test_new_name_that_only_looks_like_another_form(lab: Lab, known: str, new: str, at: int) -> None:
    names = [known.format(part) for part in ("7z9t8B", "NIiN3O", "Y8H0l3")]
    good = [play(temporary, seed, names=[name], kind="") for seed, name in enumerate(names, 1)]
    report = lab.compare(good, play(temporary, 9, names=[new], kind="", at=at))
    texts = [text for item in report.items for text in (item.summary, *item.nearby_summaries)]
    assert any(rf"\{new} happens only in the bad run" in text for text in texts)


@pytest.mark.parametrize(
    "names",
    [
        ("7z9t8BSN7X6K", "NIiNOWyrOwEq", "LfZ6fDI-gt_s"),
        ("7z9t8BSN7X6K", "NIiNOWyrOwEq", "Y8H0-3vHYI19", "LfZ6-DILgtxs"),
    ],
    ids=["one odd name", "two of each form"],
)
def test_good_runs_show_more_than_one_form(lab: Lab, names: tuple[str, ...]) -> None:
    """Every good run writes the file, whatever it is called there. So it is missing in a run that does not."""
    good = [play(temporary, seed, names=[name]) for seed, name in enumerate(names, 1)]
    calm = lab.compare(good, play(temporary, 9, names=["K3F9aQ7x2LmN"]))
    assert (calm.differences, calm.noise.varying_operations, calm.noise.hidden_new_names) == (0, 0, [])
    report = lab.compare(good, play(temporary, 9, names=[]))
    assert [(item.kind, item.seen_in_good, item.nearby) for item in report.items] == [("MISSING", len(names), 1)]


@pytest.mark.parametrize("kind", [".tmp", ""])
def test_names_with_different_words_are_different_files(lab: Lab, kind: str) -> None:
    """One function writes both. When one of them is missing, the other one is no replacement."""
    words = ("job", "state")
    good = [
        play(temporary, seed, names=[f"{word}-{part}" for word in words], kind=kind)
        for seed, part in enumerate(("7z9t8B", "NIiN3O", "Y8H0l3"), 1)
    ]
    both = play(temporary, 9, names=[f"{word}-LfZ6_f-DI" for word in words], kind=kind)
    assert lab.compare(good, both).differences == 0
    report = lab.compare(good, play(temporary, 9, names=["job-LfZ6_f-DI"], kind=kind))
    assert [(item.kind, item.path) for item in report.items] == [("MISSING", rf"{TEMP}\state-7z9t8B{kind}")]


def test_usual_name_is_not_taken_for_another_one(lab: Lab) -> None:
    """The bad run leaves out the first of two files. The second one has a name like in every run."""
    good = [
        play(temporary, seed, names=[f"job-{part}", f"job-{part}-state"])
        for seed, part in enumerate(("7z9t8B", "NIiN3O", "Y8H0l3"), 1)
    ]
    report = lab.compare(good, play(temporary, 9, names=["job-K3F9aQ-state"]))
    assert [(item.kind, item.path) for item in report.items] == [("MISSING", rf"{TEMP}\job-7z9t8B.tmp")]


def test_code_that_uses_a_name_again_does_not_invent_all_of_them(lab: Lab) -> None:
    known = UNUSUAL_FORMS["with a separator"][:3]
    good = [play(temporary, seed, names=["state", name]) for seed, name in enumerate(known, 1)]
    report = lab.compare(good, play(temporary, 9, names=["state", "crash-report"]))
    texts = [text for item in report.items for text in (item.summary, *item.nearby_summaries)]
    assert any(r"\crash-report.tmp happens only in the bad run" in text for text in texts)


def test_no_more_new_names_than_any_good_run_has(lab: Lab) -> None:
    names = (["7z9t8BSN7X6K"], ["NIiNOWyrOwEq", "Y8H0l3vHYI19"], ["K3F9aQ7x2LmN"])
    good = [play(temporary, seed, names=group) for seed, group in enumerate(names, 1)]
    odd = ["LfZ6fDI-gt_s", "aB-cDeF7gHiJ", "x_1-Q"]
    assert lab.compare(good, play(temporary, 9, names=odd[:2])).differences == 0
    report = lab.compare(good, play(temporary, 9, names=odd))
    assert [(item.kind, item.path, item.nearby) for item in report.items] == [("NEW", rf"{TEMP}\{odd[2]}.tmp", 1)]


def test_code_that_invents_names_in_two_folders(lab: Lab) -> None:
    """A new name belongs to the folder it is in."""

    def app(log: Capture, *, name: str) -> None:
        paths = [rf"{folder}\{name}.tmp" for folder in (TEMP, r"C:\Acme\cache")]
        script(*BEFORE, *(("CreateFile", path, {"at": 0x1700}) for path in paths), *AFTER)(log)

    good = [play(app, seed, name=name) for seed, name in enumerate(UNUSUAL_FORMS["longer"][:3], 1)]
    assert lab.compare(good, play(app, 9, name=UNUSUAL_FORMS["longer"][3])).differences == 0


@pytest.mark.parametrize(
    ("known", "word"),
    [
        (("7z9t8BSN", "NIiN3OWy", "Y8H0l3vH"), "crash"),
        (("7z9t8BSN", "NIiN3OWy", "Y8H0l3vH"), "configuration"),
        (("hqzkwmtr", "txbvrlfd", "pwnrjcks"), "crash"),
        (("job-7z9t8B", "job-NIiN3O", "job-Y8H0l3"), "job-all"),
    ],
    ids=["shorter", "longer", "next to letters", "behind another word"],
)
def test_word_next_to_invented_names(lab: Lab, known: tuple[str, ...], word: str) -> None:
    """A random name has a digit or at least the usual length. A name without them says what the file is for."""
    good = [play(temporary, seed, names=[name]) for seed, name in enumerate(known, 1)]
    report = lab.compare(good, play(temporary, 9, names=[word]))
    texts = [text for item in report.items for text in (item.summary, *item.nearby_summaries)]
    assert report.noise.hidden_new_names == []
    assert any(rf"\{word}.tmp happens only in the bad run" in text for text in texts)


@pytest.mark.parametrize("csv", [False, True], ids=["PML", "CSV"])
def test_random_names_in_a_folder_with_a_random_name(lab: Lab, csv: bool) -> None:
    """Installers work like this. The files occur in paths, in the listing of the folder and in the registry."""

    def app(log: Capture, *, goes_on: bool = True, length: int = 8) -> None:
        part, name = (letters(log.random, count).upper() + "7" for count in (length - 3, length))
        folder = rf"{TEMP}\is-{part}.tmp"
        steps = [
            ("CreateFile", folder, {"at": 0x1700}),
            ("CreateFile", rf"{folder}\{name}.dat", {"at": 0x1710}),
            ("QueryDirectory", folder, {"names": [f"{name}.dat", "setup.dll"]}),
            ("QueryDirectory", folder, {"Filter": f"{name}.dat", "names": [f"{name}.dat"]}),
            ("RegSetValue", r"HKCU\Acme\Unpacked", {"Type": "REG_SZ", "Data": rf"{folder}\{name}.dat"}),
        ]
        script(*BEFORE, *steps, *(AFTER if goes_on else ()))(log)

    logs = lab.save([*runs(app), play(app, 8), play(app, 9, goes_on=False)], csv=csv)
    assert lab.compare(logs[:3], logs[3]).differences == 0
    assert lab.compare(logs[:3], logs[4]).items[0].path == AFTER[0][1]
    unusual = lab.save([play(app, 7, length=14)], csv=csv)
    assert (lab.compare(logs[:3], unusual).differences == 0) is not csv, "only a PML log tells who invented a name"


@pytest.mark.parametrize("names", [("812", "5120", "7344", "95"), ("5120", "7344", "812", "95")])
def test_search_for_one_file_with_a_number_in_its_name(lab: Lab, names: tuple[str, ...]) -> None:
    """The path of such a request ends with the name, and Windows answers with the same one."""

    def app(log: Capture, *, name: str) -> None:
        find = ("QueryDirectory", r"C:\Acme\jobs", {"Filter": f"job-{name}.log", "names": [f"job-{name}.log"]})
        script(*BEFORE, find, *AFTER)(log)

    logs = [play(app, seed, name=name) for seed, name in enumerate(names, 1)]
    assert lab.compare(logs[:3], logs[3]).differences == 0


def test_folder_that_is_searched_for_and_then_listed(lab: Lab) -> None:
    """Both requests have the same path. The first one gets the name of the folder, the second one what is in it."""

    def app(log: Capture) -> None:
        folder, name = f"is-{letters(log.random, 5).upper()}7.tmp", f"{letters(log.random, 8)}7.dat"
        steps = [
            ("QueryDirectory", TEMP, {"Filter": folder, "names": [folder]}),
            ("QueryDirectory", rf"{TEMP}\{folder}", {"names": [name, "setup.dll"]}),
            ("ReadFile", rf"{TEMP}\{folder}\{name}"),
        ]
        script(*BEFORE, *steps, *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9)).differences == 0


def test_new_name_is_noise_only_if_the_request_succeeds(lab: Lab) -> None:
    """The same code opens another document in every run. In the bad run it may not."""
    names = {"run1": "letter.docx", "run2": "plan.docx", "run3": "taxes 2026.docx", "run9": "offer.docx"}

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        document = ("CreateFile", rf"C:\Users\kim\Documents\{names[log.label[:4]]}", result, {"at": 0x1700})
        script(*BEFORE, document, *(AFTER if result == "SUCCESS" else ()))(log)

    calm = lab.compare(runs(app), play(app, 9))
    assert (calm.differences, calm.noise.hidden_new_names) == (0, [r"C:\Users\kim\Documents\offer.docx"])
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
    assert len(report.noise.hidden_new_names) == 3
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


@pytest.mark.parametrize("name", ["agent-{}.exe", "20261227-{}.dll", "0x{:x}.exe"])
def test_one_more_program_with_a_number_in_its_name(lab: Lab, name: str) -> None:
    def app(log: Capture, *, count: int = 1) -> None:
        files = [rf"{TEMP}\{name.format(log.random.randrange(1 << 16, 1 << 20))}" for _ in range(count)]
        script(*BEFORE, *(("CreateFile", file) for file in files), *AFTER)(log)

    assert lab.compare(runs(app), play(app, 8)).differences == 0
    report = lab.compare(runs(app), play(app, 9, count=2))
    assert [(item.kind, [len(change.bad) for change in item.changes]) for item in report.items] == [("NEW", [2])]


def test_as_many_random_programs_as_in_the_busiest_good_run(lab: Lab) -> None:
    def dropper(log: Capture) -> None:
        count = {"run1.pml": 1, "run2.pml": 3, "run3.pml": 2}.get(log.label, 3)
        names = [f"{letters(log.random, 6)}.exe" for _ in range(count)]
        script(*BEFORE, *(("CreateFile", rf"{TEMP}\{name}") for name in names), *AFTER)(log)

    assert lab.compare(runs(dropper), play(dropper, 9)).differences == 0


def test_new_name_with_an_invented_extension(lab: Lab) -> None:
    """Neither part of the name is like the ones of the good runs. Only the place in the code is the same."""

    def app(log: Capture) -> None:
        name = f"{letters(log.random, 9)} {letters(log.random, 7)}.{letters(log.random, 4)}"
        script(*BEFORE, ("CreateFile", rf"C:\Acme\{name}", {"at": 0x2000}), *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9))
    assert (report.differences, len(report.noise.hidden_new_names)) == (0, 1)


def test_more_temporary_files_than_in_any_good_run(lab: Lab) -> None:
    """Only programs are counted. How many temporary files there are depends on the work."""

    def app(log: Capture, *, count: int = 2) -> None:
        names = [rf"{TEMP}\acm{log.random.getrandbits(16):04X}.tmp" for _ in range(count)]
        script(*BEFORE, *(("CreateFile", name) for name in names), *AFTER)(log)

    assert lab.compare(runs(app), play(app, 9, count=6)).differences == 0


def test_one_more_program_in_only_one_bad_run(lab: Lab) -> None:
    def dropper(log: Capture, *, extra: tuple[str, ...] = ()) -> None:
        names = [f"{letters(log.random, 6)}.exe", *extra]
        script(*BEFORE, *(("CreateFile", rf"{TEMP}\{name}") for name in names), *AFTER)(log)

    report = lab.compare(runs(dropper), [play(dropper, 8, extra=("update.exe",)), play(dropper, 9)])
    assert report.items == []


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
    """In one good run the program happens to have this PID. Replacing it would make the name differ in that run."""
    path = rf"C:\Acme\Xaml_9.{Capture(2).start().pid}.3002.0\resources.pri"

    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        script(*BEFORE, ("ReadFile", path, result), *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED"))
    assert (report.items[0].path, report.items[0].points["difference"]) == (path, 45)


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


def test_unusual_name_belongs_to_the_pattern_that_says_most(lab: Lab) -> None:
    """One function writes two files with the same random part. Both patterns fit the second name."""
    good = [
        play(temporary, seed, names=[f"job-{part}", f"job-{part}-state"])
        for seed, part in enumerate(("7z9t8B", "NIiN3O", "Y8H0l3"), 1)
    ]
    assert lab.compare(good, play(temporary, 9, names=["job-K3_9Aq", "job-K3_9Aq-state"])).differences == 0
    report = lab.compare(good, play(temporary, 9, names=["job-K3_9Aq-state"]))
    assert [(item.kind, item.path) for item in report.items] == [("MISSING", rf"{TEMP}\job-7z9t8B.tmp")]


@pytest.mark.parametrize("names", [["job-LfZ6_f-DI", "crash"], ["crash", "job-LfZ6_f-DI"]], ids=["last", "first"])
def test_name_of_another_kind_takes_no_place(lab: Lab, names: list[str]) -> None:
    good = [play(temporary, seed, names=[name]) for seed, name in enumerate(UNUSUAL_FORMS["after a word"][:3], 1)]
    report = lab.compare(good, play(temporary, 9, names=names))
    assert report.noise.hidden_new_names == [rf"{TEMP}\job-LfZ6_f-DI.tmp"]
    assert report.items[0].path == rf"{TEMP}\crash.tmp"


def test_unusual_name_that_one_good_run_has_as_well(lab: Lab) -> None:
    names = ("7z9t8BSN7X6K", "NIiNOWyrOwEq", "LfZ6fDI-gt_s")
    good = [play(temporary, seed, names=[name]) for seed, name in enumerate(names, 1)]
    assert lab.compare(good, play(temporary, 9, names=["LfZ6fDI-gt_s"])).differences == 0


def test_code_that_only_one_good_run_reaches_proves_nothing(lab: Lab) -> None:
    def app(log: Capture, *, name: str, other: str = "") -> None:
        steps = [("CreateFile", rf"{TEMP}\{name}.tmp", {"at": 0x1700})]
        steps += [("CreateFile", rf"{TEMP}\{other}.tmp", {"at": 0x5000})] if other else []
        script(*BEFORE, *steps, *AFTER)(log)

    good = [play(app, 1, name="k3f9ab", other="m2x7qd"), play(app, 2, name="7qz1bc"), play(app, 3, name="p0w4rt")]
    report = lab.compare(good, play(app, 9, name="z5y1xw", other="crash-report"))
    assert [(item.kind, item.path) for item in report.items] == [("NEW", rf"{TEMP}\crash-report.tmp")]


@pytest.mark.parametrize("form", ["longer", "with a separator", "after a word"])
def test_unusual_name_in_an_answer(lab: Lab, form: str) -> None:
    """The program looks for the file that it has just made. Windows answers with the same name."""

    def app(log: Capture, *, name: str, goes_on: bool = True) -> None:
        file = rf"{TEMP}\{name}.tmp"
        find = ("QueryDirectory", TEMP, {"Filter": f"{name}.tmp", "names": [f"{name}.tmp"]})
        steps = [("CreateFile", file, {"at": 0x1700}), ("WriteFile", file, {"at": 0x1710}), find]
        script(*BEFORE, *steps, *(AFTER if goes_on else ()))(log)

    *known, other = UNUSUAL_FORMS[form]
    good = [play(app, seed, name=name) for seed, name in enumerate(known, 1)]
    assert lab.compare(good, play(app, 9, name=other)).differences == 0
    assert lab.compare(good, play(app, 9, name=other, goes_on=False)).items[0].path == AFTER[0][1]
