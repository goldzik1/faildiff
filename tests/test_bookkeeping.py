"""What Windows records around every program start must not win. All logs are SYNTHETIC."""

from __future__ import annotations

from typing import Any

import pytest

from conftest import Lab
from synth import Capture, play, reads, runs, script

PREFETCH = r"C:\Windows\Prefetch\APP.EXE-1A2B3C4D.pf"
SETTINGS = r"C:\Acme\cfg.ini"


def app(log: Capture, *, is_first_start: bool = False, settings: str = "SUCCESS") -> None:
    nowhere = {"at": None}
    if is_first_start:
        start = [
            ("CreateFile", PREFETCH, "NAME NOT FOUND", nowhere),
            ("CreateFile", r"C:\Windows\System32\apphelp.dll", nowhere),
            ("CreateFile", r"C:\Windows\apppatch\sysmain.sdb", nowhere),
            (
                "RegOpenKey",
                r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags",
                "NAME NOT FOUND",
                nowhere,
            ),
        ]
    else:
        start = [("CreateFile", PREFETCH, nowhere), ("ReadFile", PREFETCH, nowhere)]
    rest = reads(30, "after") if settings == "SUCCESS" else []
    script(*start, *reads(30), ("CreateFile", SETTINGS, settings), *rest, status=int(settings != "SUCCESS"))(log)


def test_first_start_after_an_installation(lab: Lab) -> None:
    report = lab.compare(runs(app), play(app, 9, is_first_start=True, settings="ACCESS DENIED"))
    assert report.items[0].path == SETTINGS
    assert all("Prefetch" not in item.path and "app" not in item.path.rpartition("\\")[2] for item in report.items[1:])
    assert len(report.noise.bookkeeping) == 5


def test_first_start_that_works(lab: Lab) -> None:
    report = lab.compare(runs(app), play(app, 9, is_first_start=True))
    assert report.items == []
    assert report.headline == "No difference found."
    assert report.noise.bookkeeping


@pytest.mark.parametrize(
    "record",
    [
        ("CreateFile", r"C:\Windows\appcompat\Programs\Amcache.hve", {"at": None}),
        ("RegOpenKey", r"HKLM\System\CurrentControlSet\Services\bam\State\UserSettings", {"at": None}),
        ("CreateFile", r"C:\Acme\app.ini", {"at": None, "via": ["apphelp.dll"]}),
    ],
    ids=["programs", "activity", "requests of apphelp.dll"],
)
def test_other_records_of_windows(lab: Lab, record: tuple[Any, ...]) -> None:
    """They are counted and not ranked, whichever of the runs has them."""
    without, with_record = script(*reads(20)), script(record, *reads(20))
    for good, bad in (without, with_record), (with_record, without):
        report = lab.compare(runs(good), play(bad, 9))
        assert (report.items, len(report.noise.bookkeeping)) == ([], 1)


def test_missing_dll_with_only_windows_on_the_stack_stays(lab: Lab) -> None:
    """The loader works for the program. Its requests are no bookkeeping."""
    folders = [rf"C:\{name}" for name in ("Acme", "Windows\\System32", "Windows")]
    search = [("CreateFile", rf"{folder}\need.dll", "NAME NOT FOUND", {"at": None}) for folder in folders]
    good = script(("CreateFile", r"C:\Acme\need.dll", {"at": None}), *reads(20))
    report = lab.compare(runs(good), play(script(*search, status=0xC0000135), 9))
    assert report.items[0].path == r"C:\Acme\need.dll"
