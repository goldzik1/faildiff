"""The fixed rules that make names comparable between runs."""

from __future__ import annotations

from pathlib import Path

import pytest

from rundiff.model import Host, Process, Run
from rundiff.normalize import Normalizer, NumberedForms, Places, arguments, render, shape

SID = "S-1-5-21-1111-2222-3333"


def rules(
    user: str = "SYNTH-PC\\kim", computer: str = "SYNTH-PC", places: Places | None = None, **environment: str
) -> Normalizer:
    process = Process(pid=4, name="app.exe", user=user, environment=environment)
    return Normalizer.for_run(Run("a", Path("a"), "PML", [process], [], [0], host=Host(computer=computer)), places)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (r"C:\Users\kim\AppData\Local\Temp\x.txt", r"<temp>\x.txt"),
        (r"C:\Users\kim\Documents\x.txt", r"<profile>\documents\x.txt"),
        (r"C:\Users\kimono\x.txt", r"c:\users\kimono\x.txt"),
        (r"\\?\C:\Users\kim\x.txt", r"<profile>\x.txt"),
        (r"C:\Windows\System32\a.dll", r"<windir>\system32\a.dll"),
        (r"C:\WindowsApps\a.dll", r"c:\windowsapps\a.dll"),
        (rf"HKU\{SID}-1001\Software\X", r"hkcu\software\x"),
        (rf"HKU\{SID}-1001_Classes\X", r"hkcu\software\classes\x"),
        (r"HKU\.DEFAULT\Software\X", r"hku\.default\software\x"),
        (rf"C:\$Recycle.Bin\{SID}-1001", r"c:\$recycle.bin\<sid>"),
        (rf"HKLM\SAM\{SID}-500", r"hklm\sam\<machine>-500"),
        (rf"HKLM\SAM\{SID}-{'9' * 5000}", r"hklm\sam\<sid>"),
        (r"HKLM\System\ControlSet001\Services", r"hklm\system\currentcontrolset\services"),
        (r"C:\ProgramData\SYNTH-PC.lic", r"c:\programdata\<host>.lic"),
        (r"C:\Data\kim\x", r"c:\data\<user>\x"),
        (r"C:\Acme\\"[:-1], r"c:\acme"),
        ("C:\\", "c:\\"),
    ],
)
def test_names_of_the_environment(text: str, expected: str) -> None:
    assert shape(rules().mask(text)) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("{0D2E1F11-1111-2222-3333-444455556666}", "{<guid>}"),
        ("app-20261210.log", "app-<date>.log"),
        ("app_2026-12-10_143015.log", "app_<date>_<n>.log"),
        ("app-20261210-5120.log", "app-<date>-<n>.log"),
        ("app-20261210143015.log", "app-<date>.log"),
        ("app-20261210T1430.log", "app-<date>.log"),
        ("2026-12-10 14:30:15", "<date>"),
        ("acm1F3A.tmp", "<tmp>.tmp"),
        ("~DF0123456789ABCDEF.TMP", "<tmp>.tmp"),
        ("cache-deadbeef01", "cache-<id>"),
        ("0x7ff612340000", "<hex>"),
        (r"\Device\HarddiskVolume3\x", r"\device\harddiskvolume<volume>\x"),
        ("pid-5120.log", "pid-<n>.log"),
        ("ticks-123456789", "ticks-<n>"),
        ("balance -1234", "balance <n>"),
        ("img-1920x1080.png", "img-1920x1080.png"),
        ("page-812", "page-812"),
        ("version 1.2.3", "version 1.2.3"),
        ("api-ms-win-core-file-l1-2-0.dll", "api-ms-win-core-file-l1-2-0.dll"),
        ("facade.dll", "facade.dll"),
        ("msvcp140.dll", "msvcp140.dll"),
    ],
)
def test_volatile_parts(text: str, expected: str) -> None:
    assert shape(rules().mask(text)) == expected


def test_literal_stays_when_every_good_run_has_it() -> None:
    masked = rules().mask(r"HKCR\CLSID\{0D2E1F11-1111-2222-3333-444455556666}")
    literal = "0d2e1f11-1111-2222-3333-444455556666"
    assert literal in render(masked, frozenset({literal}))
    assert literal not in render(masked, frozenset())


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("job-812.log", "job-<n>.log"),
        ("job-<n>.log", "job-<n>.log"),
        ("job-0.log", None),
        ("job-<id>.log", None),
        ("job812.log", None),
        ("2-key-<n>", "2-key-<id>"),
        ("3-key-<n>", None),
        ("2-key-812", None),
        ("2-key-1a2b3c4", "2-key-<id>"),
        ("2-key-facade", None),
        ("job--812.log", "job-<n>.log"),
        ("<guid>-812", "<guid>-<n>"),
        ("other", None),
    ],
)
def test_form_that_a_number_is_an_example_of(text: str, expected: str | None) -> None:
    assert NumberedForms(["job-<n>.log", "2-key-<id>", "<guid>-<n>", "other"]).find(text) == expected


def test_temp_folder_from_the_environment_wins() -> None:
    assert shape(rules(TEMP=r"D:\scratch").mask(r"D:\Scratch\x.txt")) == r"<temp>\x.txt"


@pytest.mark.parametrize("name", ["admin", "test", "user"])
def test_account_named_like_a_common_word(name: str) -> None:
    normalizer = rules(user=f"PC\\{name}")
    assert shape(normalizer.mask(rf"C:\ProgramData\{name}\x")) == rf"c:\programdata\{name}\x"
    assert shape(normalizer.mask(rf"C:\Users\{name}\x")) == r"<profile>\x"


def test_service_accounts_are_no_users() -> None:
    assert shape(rules(user="NT AUTHORITY\\SYSTEM").mask(r"C:\Windows\System32\config\system")).endswith(
        r"config\system"
    )


def test_moved_and_renamed_program() -> None:
    normalizer = rules(places=Places({r"D:\Tools\App": "<appdir>"}, "app_v2.exe"))
    assert shape(normalizer.mask(r"D:\Tools\App\app_v2.exe")) == r"<appdir>\<program>"
    assert (
        shape(normalizer.mask(r"C:\Windows\Prefetch\APP_V2.EXE-1A2B3C4D.pf")) == r"<windir>\prefetch\<program>-<id>.pf"
    )


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('"C:\\Program Files\\app.exe" --x 1', "--x 1"),
        ("app.exe --x 1", "--x 1"),
        ("app.exe", ""),
        ('"unclosed', ""),
        ("", ""),
    ],
)
def test_arguments_without_the_program(line: str, expected: str) -> None:
    assert arguments(line) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("SYNTH-PC.local:50123 -> server.example:443", "<host>:<port> -> server.example:443"),
        ("127.0.0.1:50123 -> 127.0.0.1:443", "<host>:<port> -> <host>:443"),
        ("0:0:0:0:0:0:0:1:50123 -> 0:0:0:0:0:0:0:1:443", "<host>:<port> -> <host>:443"),
        ("192.0.2.10:50123 -> 192.0.2.10:50124", "<host>:<port> -> <host>:<port>"),
    ],
)
def test_network_endpoints(text: str, expected: str) -> None:
    assert shape(rules().mask(text, network=True)) == expected
