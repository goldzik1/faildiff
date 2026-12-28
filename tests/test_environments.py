"""Runs from another machine, account, folder or build. All logs are SYNTHETIC."""

from __future__ import annotations

from dataclasses import replace

from conftest import Lab
from rundiff.report.content import Report
from synth import PC, VM, Capture, Machine, play, reads, runs, script

BEFORE, AFTER = reads(20, "before"), reads(20, "after")


def conditions(report: Report) -> dict[str, tuple[list[str], list[str]]]:
    return {condition.name: (condition.good, condition.bad) for condition in report.conditions}


def test_same_work_on_another_computer(lab: Lab) -> None:
    """Profile, TEMP, account ID and computer name differ. The program does the same."""

    def app(log: Capture) -> None:
        on = log.machine
        steps = [
            ("CreateFile", rf"{on.temp}\acme.cache"),
            ("CreateFile", rf"{on.profile}\AppData\Roaming\Acme\state.json"),
            ("RegOpenKey", rf"HKU\{on.sid}\Software\Acme"),
            ("CreateFile", rf"C:\ProgramData\Acme\{on.computer}.lic"),
        ]
        script(*BEFORE, *steps, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, on=VM))
    assert report.differences == 0
    found = conditions(report)
    assert found["Computer"] == (["SYNTH-PC"], ["SYNTH-VM"])
    assert found["Windows"] == (["Windows 10.0.26100"], ["Windows 10.0.19045"])
    assert found["User"] == (["SYNTH-PC\\kim"], ["SYNTH-VM\\lee"])


def test_other_integrity_level_is_named(lab: Lab) -> None:
    """User against administrator. rundiff cannot tell which of the denials matters, but it says why they are there."""

    def app(log: Capture) -> None:
        denied = log.machine.integrity == "Low"
        keys = [("RegOpenKey", rf"HKLM\Software\{i}", "ACCESS DENIED" if denied else "SUCCESS") for i in range(10)]
        target = ("CreateFile", r"C:\Acme\db.sqlite", "ACCESS DENIED" if denied else "SUCCESS")
        script(*keys, *BEFORE, target, *([] if denied else AFTER), status=int(denied))(log)

    report = lab.compare(runs(app), play(app, 9, on=replace(PC, integrity="Low")))
    assert conditions(report)["Integrity"] == (["Medium"], ["Low"])
    assert report.items[0].path == r"C:\Acme\db.sqlite"


def test_early_changes_lose_their_bonus_when_machines_differ(lab: Lab) -> None:
    """On one machine, a change long before the failure is a suspect. On another machine it is expected."""

    def app(log: Capture, *, other: bool = False) -> None:
        early = ("RegQueryValue", r"HKLM\System\Locale", "NAME NOT FOUND" if other else "SUCCESS")
        check = (
            "RegOpenKey",
            r"HKLM\Software\Oracle\VirtualBox Guest Additions",
            *([] if other else ["NAME NOT FOUND"]),
        )
        script(early, *reads(60), check, *([] if other else AFTER))(log)

    report = lab.compare(runs(app), play(app, 9, on=VM, other=True))
    assert report.items[0].path.endswith("VirtualBox Guest Additions")


def test_program_in_another_folder_under_another_name(lab: Lab) -> None:
    def app(log: Capture, *, image: str) -> None:
        folder = image.rpartition("\\")[0]
        script(*BEFORE, ("CreateFile", image), ("CreateFile", rf"{folder}\payload.bin"), *AFTER, image=image)(log)

    good = runs(app, image=r"C:\Users\kim\Desktop\3f2a9c.exe")
    bad = play(app, 9, image=r"C:\mal\sample.exe")
    report = lab.compare(good, bad, process='*.exe"')
    assert report.differences == 0
    assert conditions(report)["Program path"] == ([r"C:\Users\kim\Desktop\3f2a9c.exe"], [r"C:\mal\sample.exe"])


def test_folder_named_after_a_version(lab: Lab) -> None:
    """Ten files in 1.2.0 against the same ten in 1.3.0, one of which is missing."""

    def app(log: Capture, *, version: str = "1.2.0", missing: int = -1) -> None:
        files = [
            ("CreateFile", rf"C:\Vendor\{version}\{n}.dll", "NAME NOT FOUND" if n == missing else "SUCCESS")
            for n in range(10)
        ]
        script(*BEFORE, *files, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, version="1.3.0", missing=9))
    assert report.differences == 1
    main = report.items[0]
    assert main.good and main.bad
    assert (main.good.path, main.bad.path) == (r"C:\Vendor\1.2.0\9.dll", r"C:\Vendor\1.3.0\9.dll")
    assert conditions(report)["Name in 10 paths"] == ([r"C:\Vendor\1.2.0"], [r"C:\Vendor\1.3.0"])


def test_other_name_of_the_same_form_is_shown_as_recorded(lab: Lab) -> None:
    """Both count as the same file, because the number may mean anything. The report has to say so."""

    def app(log: Capture, *, profile: int = 1001) -> None:
        script(*BEFORE, ("CreateFile", rf"C:\Acme\Profile_{profile}.json"), *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, profile=2002))
    assert report.differences == 0
    assert report.headline == "No difference found apart from the conditions listed below."
    assert conditions(report) == {"Name in 1 path": ([r"C:\Acme\Profile_1001.json"], [r"C:\Acme\Profile_2002.json"])}


def test_file_that_was_edited_before_the_bad_run(lab: Lab) -> None:
    """The size is the same. Only the time of the last change tells."""
    first, second = 133_965_440_000_000_000, 133_999_136_000_000_000

    def app(log: Capture, *, changed: int = first, **other: object) -> None:
        asks = [
            ("QueryNetworkOpenInformationFile", path, {"LastWriteTime": time, "EndOfFile": 120})
            for path, time in (
                (r"C:\Acme\Settings.ini", changed),
                (r"C:\Acme\app.log", log.clock),
                (r"C:\Windows\win.ini", first),
            )
        ]
        script(*BEFORE, *asks, *AFTER)(log)

    report = lab.compare(runs(app), play(app, 9, changed=second))
    assert report.differences == 0
    assert conditions(report) == {
        r"Last change of C:\Acme\Settings.ini": (["2025-07-09 14:13:20 UTC"], ["2025-08-17 14:13:20 UTC"])
    }
    # With one good run every log file would look like that, and on another computer every file.
    assert conditions(lab.compare(runs(app, 1), play(app, 9, changed=second))) == {}
    assert not any(name.startswith("Last") for name in conditions(lab.compare(runs(app), play(app, 9, on=VM))))


def test_argument_that_only_one_side_has(lab: Lab) -> None:
    report = lab.compare(runs(script(*BEFORE)), play(script(*BEFORE, arguments="--safe-mode"), 9))
    assert conditions(report) == {"Arguments": (["(none)"], ["--safe-mode"])}


def test_identifier_of_the_machine(lab: Lab) -> None:
    """A network card has a GUID that never changes on one machine, so it looks like a constant."""

    def app(log: Capture, *, card: str) -> None:
        script(*BEFORE, ("RegOpenKey", rf"HKLM\System\Tcpip\Interfaces\{{{card}}}"), *AFTER)(log)

    good = runs(app, card="11111111-2222-3333-4444-555555555555")
    bad = play(app, 9, on=VM, card="99999999-8888-7777-6666-555555555555")
    report = lab.compare(good, bad)
    assert report.differences == 0
    assert "Name in 1 path" in conditions(report)


def test_day_in_a_file_name(lab: Lab) -> None:
    """All good runs are from one day, so the date looks like a part of the name."""

    def app(log: Capture, *, day: str) -> None:
        script(*BEFORE, ("WriteFile", rf"C:\Acme\logs\app_{day}.log"), *AFTER)(log)

    assert lab.compare(runs(app, day="20261210"), play(app, 9, day="20261211")).differences == 0


def test_another_class_id_is_another_object(lab: Lab) -> None:
    """Under CLSID a GUID names a public class. Pairing two of them would hide the difference."""

    def app(log: Capture, *, clsid: str) -> None:
        script(*BEFORE, ("RegOpenKey", rf"HKCR\CLSID\{{{clsid}}}\LocalServer32"), *AFTER)(log)

    good = runs(app, clsid="11111111-2222-3333-4444-555555555555")
    bad = play(app, 9, clsid="99999999-8888-7777-6666-555555555555")
    assert lab.compare(good, bad).differences == 2


def test_common_word_as_account_name(lab: Lab) -> None:
    """An account called "test" must not turn every other "test" into a placeholder."""

    def app(log: Capture) -> None:
        script(*BEFORE, ("CreateFile", r"C:\ProgramData\test\admin.dat"), *AFTER)(log)

    good = runs(app, on=Machine(user="test"))
    assert lab.compare(good, play(app, 9, on=Machine(user="admin"))).differences == 0


def test_other_build_is_named_and_call_sites_are_not_mixed_up(lab: Lab) -> None:
    """Same version and time stamp, other size: a reproducible build of changed code."""

    def app(log: Capture, *, shift: int = 0, size: int = 0xE5000) -> None:
        steps = [(operation, path, {"at": 0x2000 + shift}) for operation, path in BEFORE]
        script(*steps, version="", size=size)(log)

    report = lab.compare(runs(app), play(app, 9, shift=0x40, size=0xCC000))
    assert report.differences == 0
    assert "Program build" in conditions(report)
