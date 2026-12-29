"""Function and line of a call, from PDB files next to the program. Logs, programs and PDB files are SYNTHETIC.

A stand-in plays the part of dbghelp.dll, so nearly all of this runs on every system. The tests at the end use the real
one with a program that they compile.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import sys
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from conftest import Lab, quickly
from faildiff.cli import main
from faildiff.dbghelp import DbgHelp, Pdb, Place
from faildiff.model import Build, Frame
from faildiff.report.terminal import render_terminal
from faildiff.symbols import Symbols
from synth import Capture, play, reads, runs, script

GUID = bytes(range(16))
STAMP, SIZE = 0x66000000, 0x40000  # of app.exe in synthetic logs, if a test does not say something else
KEY = r"HKCU\Software\Acme\LicenseServer"

MAIN = Place("main", r"D:\src\main.cpp", 12)
LOAD = Place("LoadLicense", r"D:\src\license.cpp", 57)
NEXT = Place("SaveLicense", r"D:\src\license.cpp", 60)
SOURCE = {range(0x1000, 0x1100): MAIN, range(0x1300, 0x1340): LOAD, range(0x1340, 0x1400): NEXT}


def app(log: Capture, *, result: str = "SUCCESS", stamp: int = STAMP, size: int = SIZE, at: Any = 0x1340) -> None:
    process = log.start(timestamp=stamp, size=size)
    process.load(r"C:\Acme\core.dll")
    for operation, path in reads(10):
        process.main.do(operation, path)
    process.main.do("RegQueryValue", KEY, result, at=at)
    process.exit()


def program(
    stamp: int = STAMP, size: int = SIZE, *, pdb: str = r"D:\out\app.pdb", guid: bytes = GUID, is_64bit: bool = True
) -> bytes:
    """The headers of a program file and one section, which holds the debug directory with the path of the PDB file."""
    record = b"RSDS" + guid + struct.pack("<I", 1) + pdb.encode() + b"\0"
    entries = struct.pack("<12x4I", 13, 4, 0, 0) + struct.pack("<12x4I", 2, len(record), 0x1038, 0x438)
    optional, numbers = bytearray(240 if is_64bit else 224), 108 if is_64bit else 92
    struct.pack_into("<H54xI", optional, 0, 0x20B if is_64bit else 0x10B, size)
    struct.pack_into("<I48xII", optional, numbers, 16, 0x1000 * bool(pdb), len(entries) * bool(pdb))
    data = struct.pack("<2s58xI", b"MZ", 64) + struct.pack("<4sHHI8xHH", b"PE", 0x8664, 1, stamp, len(optional), 0x22)
    data += optional + struct.pack("<8s4I16x", b".rdata", 0x1000, 0x1000, 0x1000, 0x400)
    return data.ljust(0x400, b"\0") + entries + record


class Shelf:
    """Stands in for DbgHelp. What the PDB files say is not in them, but here."""

    def __init__(self) -> None:
        self.contents: dict[Path, tuple[bytes, dict[range, Place]]] = {}
        self.opened: list[Path] = []

    def read(self, path: Path, size: int, addresses: Collection[int]) -> Pdb | None:
        self.opened.append(path)
        if path not in self.contents:
            return None
        guid, source = self.contents[path]
        places = {address: place for address in addresses for part, place in source.items() if address in part}
        return Pdb(guid, 1, places)

    def build(self, folder: Path, source: dict[range, Place] = SOURCE, *, name: str = "app", **changes: Any) -> Path:
        """Write a program file and its PDB file, as a compiler does."""
        folder.mkdir(parents=True, exist_ok=True)
        values: dict[str, Any] = {"pdb": rf"D:\out\{name}.pdb"} | changes
        (folder / f"{name}.exe").write_bytes(program(**values))
        (folder / f"{name}.pdb").write_bytes(b"")
        self.contents[folder / f"{name}.pdb"] = changes.get("guid", GUID), source
        return folder


@pytest.fixture
def shelf() -> Shelf:
    return Shelf()


def called(*rvas: int, stamp: int = STAMP, size: int = SIZE, name: str = "app.exe") -> list[Frame]:
    return [Frame(name, rva, Build(name, size, stamp)) for rva in rvas]


def test_function_and_line_follow_the_address(lab: Lab, shelf: Shelf, tmp_path: Path) -> None:
    """The return address lies in the next function already, because the call is the last instruction of its own."""
    symbols = Symbols([shelf.build(tmp_path / "build")], shelf.read)
    report = lab.compare(runs(app), play(app, 9, result="NAME NOT FOUND"), symbols=symbols)
    main = report.items[0]
    assert main.good and main.bad
    expected = ["app.exe+0x1340 LoadLicense license.cpp:57", "app.exe+0x1010 main main.cpp:12"]
    assert main.good.called_from == main.bad.called_from == expected
    assert f"\n  Called from  {' <- '.join(expected)}\n" in render_terminal(report)
    assert not any("symbols" in warning for warning in report.warnings)


def sides(value: Any) -> list[dict[str, Any]]:
    """Every recorded event in a report that is written as JSON."""
    if isinstance(value, dict):
        return [value] if "called_from" in value else [side for part in value.values() for side in sides(part)]
    return [side for part in value for side in sides(part)] if isinstance(value, (list, tuple)) else []


def test_every_call_path_is_named_and_nothing_else_changes(lab: Lab, shelf: Shelf, tmp_path: Path) -> None:
    """Both bad runs may not write the same file from the same address, but only one of the two builds has symbols.

    The report calls that one failure. Names that are only shown must not decide such things.
    """

    def sample(log: Capture, *, stamp: int = STAMP, fails: bool = False) -> None:
        name = "".join(log.random.choices("abcdefgh0123456789", k=12))
        crash = ("CreateFile", rf"C:\Acme\crashes\{name}.dmp", "ACCESS DENIED", {"at": 0x1340})
        script(*reads(10), *([crash] if fails else reads(10, "later")), timestamp=stamp)(log)

    good = lab.save(runs(sample))
    bad = lab.save([play(sample, 8, fails=True), play(sample, 9, fails=True, stamp=STAMP + 1)])
    folder = shelf.build(tmp_path / "build")
    symbols = Symbols([folder], shelf.read)
    plain, named = asdict(lab.compare(good, bad)), asdict(lab.compare(good, bad, symbols=symbols))
    assert not plain["bad_runs_differ"]
    assert {side["run"] for side in sides(named["split"])} == {"run1.pml", "run8.pml"}
    assert {side["run"] for side in sides(named["bad_runs"])} == {"run8.pml", "run9.pml"}
    for side in sides(named):
        assert side["called_from"][-1] == "app.exe+0x1010" + " main main.cpp:12" * (side["run"] != "run9.pml")
        side["called_from"] = [text.partition(" ")[0] for text in side["called_from"]]
    assert [text for text in named["warnings"] if text not in plain["warnings"]] == [
        f"the logs also have a build of app.exe that is not in {folder}, so its calls are shown without names"
    ]
    assert named | {"warnings": plain["warnings"]} == plain


def test_each_run_is_read_with_its_own_build(lab: Lab, shelf: Shelf, tmp_path: Path) -> None:
    """In both builds the PDB file has the same name, and the same address is another function."""
    shelf.build(tmp_path / "a", stamp=1)
    shelf.build(tmp_path / "b", {range(0x1300, 0x1340): NEXT}, stamp=2, guid=bytes(16))
    bad = play(app, 9, result="NAME NOT FOUND", stamp=2)
    report = lab.compare(runs(app, stamp=1), bad, symbols=Symbols([tmp_path], shelf.read))
    main = report.items[0]
    assert main.good and main.good.called_from[0] == "app.exe+0x1340 LoadLicense license.cpp:57"
    assert main.bad and main.bad.called_from == ["app.exe+0x1340 SaveLicense license.cpp:60", "app.exe+0x1010"]
    text = render_terminal(report)
    assert "\n  Called, good app.exe+0x1340 LoadLicense license.cpp:57 <- app.exe+0x1010 main main.cpp:12\n" in text
    assert "\n  Called, bad  app.exe+0x1340 SaveLicense license.cpp:60 <- app.exe+0x1010\n" in text


@pytest.mark.parametrize("other", [{"stamp": STAMP + 1}, {"size": SIZE + 0x1000}], ids=["time stamp", "size"])
def test_another_build_is_not_used(lab: Lab, shelf: Shelf, tmp_path: Path, other: dict[str, Any]) -> None:
    """Its functions are at other addresses, so every name would be wrong."""
    folder = shelf.build(tmp_path / "build", **other)
    report = lab.compare(runs(app), play(app, 9, result="NAME NOT FOUND"), symbols=Symbols([folder], shelf.read))
    assert report.items[0].bad and report.items[0].bad.called_from == ["app.exe+0x1340", "app.exe+0x1010"]
    text = f"app.exe in {folder} is another build than the one in the logs, so its symbols are not used"
    assert [warning for warning in report.warnings if "app.exe" in warning] == [text]
    assert shelf.opened == []


def test_build_of_only_some_calls(shelf: Shelf, tmp_path: Path) -> None:
    folder = shelf.build(tmp_path / "build", stamp=2)
    old, new = called(0x1340, stamp=1), called(0x1340, stamp=2)
    names, warnings = Symbols([folder], shelf.read).names([*old, *new])
    assert names == {new[0]: "LoadLicense license.cpp:57"}
    text = f"the logs also have a build of app.exe that is not in {folder}, so its calls are shown without names"
    assert warnings == [text]


def test_the_fitting_file_is_found_among_others(shelf: Shelf, tmp_path: Path) -> None:
    """There are older builds and something else with that name. Windows does not care for upper and lower case."""
    shelf.build(tmp_path / "build" / "Debug", {range(0x1300, 0x1340): NEXT}, stamp=1, guid=bytes(16))
    (tmp_path / "build" / "app.exe").write_text("no program")
    shelf.build(tmp_path / "build" / "x64" / "Release", name="APP")
    names, warnings = Symbols([tmp_path / "build"], shelf.read).names(called(0x1340))
    assert (list(names.values()), warnings) == (["LoadLicense license.cpp:57"], [])


def test_folders_can_be_repeated(shelf: Shelf, tmp_path: Path) -> None:
    """Some projects keep their PDB files elsewhere. Nothing is read or said twice for a folder that is given twice."""
    program_folder, pdb_folder = tmp_path / "bin", tmp_path / "pdb"
    shelf.build(program_folder)
    pdb_folder.mkdir()
    shelf.contents[pdb_folder / "app.pdb"] = shelf.contents[program_folder / "app.pdb"]
    (program_folder / "app.pdb").rename(pdb_folder / "app.pdb")
    names, warnings = Symbols([program_folder, pdb_folder], shelf.read).names(called(0x1340))
    assert (len(names), warnings, shelf.opened) == (1, [], [pdb_folder / "app.pdb"])
    _, warnings = Symbols([program_folder, tmp_path, program_folder], shelf.read).names(called(0x1340, stamp=1))
    assert [warning.partition(" is another build ")[0] for warning in warnings] == [f"app.exe in {program_folder}"]


def test_calls_without_symbols_stay_as_they_are(lab: Lab, shelf: Shelf, tmp_path: Path) -> None:
    """A DLL of somebody else and unpacked code. That is normal, so there is no warning."""
    path = [(r"C:\Acme\core.dll", 0x88), ("?", 0x1340), ("", 0x1340), ("", 0x3000)]
    good, bad = lab.save(runs(app, at=path)), play(app, 9, result="NAME NOT FOUND", at=path)
    report = lab.compare(good, bad, symbols=Symbols([shelf.build(tmp_path / "build")], shelf.read))
    assert report.items[0].bad
    library, unpacked, own, unknown = report.items[0].bad.called_from
    assert (library, own, unknown) == ("core.dll+0x88", "app.exe+0x1340 LoadLicense license.cpp:57", "app.exe+0x3000")
    assert re.fullmatch(r"0x[0-9a-f]+ \(outside every recorded module\)", unpacked)
    assert not any("symbols" in warning or "names" in warning for warning in report.warnings)


def test_folder_that_does_not_help(lab: Lab, shelf: Shelf, tmp_path: Path) -> None:
    """Without a word, a wrong folder would look like a program without functions."""
    folder = tmp_path / "wrong"
    folder.mkdir()
    symbols = Symbols([folder], shelf.read)
    report = lab.compare(runs(app), play(app, 9, result="NAME NOT FOUND"), symbols=symbols)
    assert f"--symbols has no effect: no symbols of app.exe are in {folder}" in report.warnings
    report = lab.compare(runs(app), play(app, 9), symbols=symbols)
    assert "--symbols has no effect: no call is shown" in report.warnings


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"guid": bytes(16)}, "no app.pdb that belongs to it was found"),
        ({"pdb": r"D:\out\renamed.pdb"}, "no renamed.pdb that belongs to it was found"),
        ({"pdb": r"D:\out\app.exe"}, "it was built without a PDB file"),
        ({"pdb": ""}, "it was built without a PDB file"),
    ],
)
def test_program_without_its_pdb_file(shelf: Shelf, tmp_path: Path, change: dict[str, Any], reason: str) -> None:
    """A PDB file of another build would give wrong names, and only a PDB file may ever get to dbghelp."""
    folder = shelf.build(tmp_path / "build")
    (folder / "app.exe").write_bytes(program(**change))
    names, warnings = Symbols([folder], shelf.read).names(called(0x1340))
    text = f"app.exe in {folder} is the build in the logs, but {reason}, so its calls are shown without names"
    assert (names, warnings) == ({}, [text])
    assert {path.suffix for path in shelf.opened} <= {".pdb"}


@pytest.mark.parametrize(
    ("place", "text"),
    [
        (Place("acme::Load", "C:/src/license.cpp", 7), "acme::Load license.cpp:7"),
        (Place("`anonymous namespace'::Batch::load", r"D:\src\batch.cpp", 7), "Batch::load batch.cpp:7"),
        (Place("``anonymous namespace'::run'::`2'::<lambda_1>::operator()"), "run::<lambda_1>::operator()"),
        (Place("Load"), "Load"),
        (Place("Load", distance=0x3F), "Load+0x40"),
        (Place("Load", r"D:\src\load.asm", 7, 0x3F), "Load+0x40 load.asm:7"),
        (Place("Load", r"D:\src\license.cpp", 0xFEEFEE), "Load"),
        (Place("", r"D:\src\license.cpp", 7), None),
        (Place("std::map<" + "int," * 5000 + ">::find", "a" * 5000 + ".cpp", 7), None),
    ],
    ids=[
        "path",
        "nameless",
        "lambda",
        "without lines",
        "without an end",
        "with a line, but without an end",
        "code of the compiler",
        "without a function",
        "very long",
    ],
)
def test_what_is_shown_of_a_name(shelf: Shelf, tmp_path: Path, place: Place, text: str | None) -> None:
    folder = shelf.build(tmp_path / "build", {range(0x1300, 0x1340): place})
    name = next(iter(Symbols([folder], shelf.read).names(called(0x1340))[0].values()), None)
    if len(place.function) < 100:
        assert name == text
    else:
        assert name and len(name) < 210
        assert re.fullmatch(r"std::map<int,.*\.\.\..*int,>::find a+\.\.\.a+\.cpp:7", name)


def test_names_are_as_untrusted_as_a_log(lab: Lab, shelf: Shelf, tmp_path: Path) -> None:
    place = Place("Load\x1b[2J\n", "D:\\src\\\u202efile.cpp", 7)
    symbols = Symbols([shelf.build(tmp_path / "build", {range(0x1300, 0x1340): place})], shelf.read)
    text = render_terminal(lab.compare(runs(app), play(app, 9, result="NAME NOT FOUND"), symbols=symbols))
    assert r"app.exe+0x1340 Load\x1b[2J\n \u202efile.cpp:7 <- app.exe+0x1010" in text


@pytest.mark.parametrize("is_64bit", [True, False])
@pytest.mark.parametrize(
    ("at", "form"),
    [
        (60, "I"),  # offset of the PE header
        (64 + 6, "H"),  # number of sections
        (64 + 20, "H"),  # size of the optional header
        (64 + 24 + 108 + 4 + 48, "I"),  # debug directory of a 64-bit program, and its size
        (64 + 24 + 108 + 4 + 52, "I"),
        (64 + 24 + 92 + 4 + 48, "I"),  # and of a 32-bit one
        (64 + 24 + 92 + 4 + 52, "I"),
        (0x400 + 28 + 24, "I"),  # offset of the record about the PDB file
    ],
)
def test_crafted_program_file(shelf: Shelf, tmp_path: Path, is_64bit: bool, at: int, form: str) -> None:
    """Every number in the headers can be a lie."""
    folder = shelf.build(tmp_path / "build")
    whole = program(is_64bit=is_64bit)
    assert at + struct.calcsize(form) <= len(whole)
    with quickly(5):
        for value in (0, 1, 0x40, 0x7FFF, 0xFFFF, 0x7FFF_FFFF, 0xFFFF_FFFF):
            data = bytearray(whole)
            struct.pack_into(f"<{form}", data, at, value & (1 << 8 * struct.calcsize(form)) - 1)
            (folder / "app.exe").write_bytes(data)
            names, warnings = Symbols([folder], shelf.read).names(called(0x1340))
            assert bool(names) is not bool(warnings)


def test_program_file_that_is_cut_off(shelf: Shelf, tmp_path: Path) -> None:
    folder, whole = shelf.build(tmp_path / "build"), program()
    for length in range(0, len(whole) - 10, 5):
        (folder / "app.exe").write_bytes(whole[:length])
        names, warnings = Symbols([folder], shelf.read).names(called(0x1340))
        assert (names, len(warnings)) == ({}, 1), length


def test_only_files_in_the_given_folders_are_opened(shelf: Shelf, tmp_path: Path) -> None:
    """The program file names a PDB file on a server, and the log is as free to name whatever it likes."""
    folder, outside = shelf.build(tmp_path / "build"), shelf.build(tmp_path / "outside")
    (folder / "app.pdb").unlink()
    modules = ["app.exe", "../outside/app.exe", str(outside / "app.exe").lower()]
    for path in (
        str(outside / "app.pdb"),
        r"..\outside\app.pdb",
        r"\\192.0.2.1\share\app.pdb",
        "//192.0.2.1/x/app.pdb",
    ):
        (folder / "app.exe").write_bytes(program(pdb=path))
        frames = [frame for module in modules for frame in called(0x1340, name=module)]
        names, warnings = Symbols([folder], shelf.read).names(frames)
        assert (names, len(warnings)) == ({}, 1)
    assert shelf.opened == []


def test_links_are_not_followed(shelf: Shelf, tmp_path: Path) -> None:
    """In a folder from somebody else a link could lead to a server. The folder that is given can be a link itself."""
    outside, folder = shelf.build(tmp_path / "outside"), tmp_path / "build"
    folder.mkdir()
    try:
        (folder / "below").symlink_to(outside, target_is_directory=True)
        (folder / "app.exe").symlink_to(outside / "app.exe")
    except OSError:
        pytest.skip("Windows lets only administrators and developers make symbolic links")
    assert Symbols([folder], shelf.read).names(called(0x1340))[0] == {}
    shelf.contents[folder / "below" / "app.pdb"] = shelf.contents[outside / "app.pdb"]
    assert len(Symbols([folder / "below"], shelf.read).names(called(0x1340))[0]) == 1


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows has junctions")
def test_junction_that_leads_in_a_circle(shelf: Shelf, tmp_path: Path) -> None:
    folder = shelf.build(tmp_path / "build")
    junction = ["cmd.exe", "/d", "/c", "mklink", "/J", str(folder / "again"), str(folder)]
    subprocess.run(junction, check=True, capture_output=True)
    _, warnings = Symbols([folder], shelf.read).names(called(0x1340, stamp=1))
    assert [warning.partition(" is another build ")[0] for warning in warnings] == [f"app.exe in {folder}"]


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows reads such a name as another one")
def test_folder_with_a_dot_at_the_end(shelf: Shelf, tmp_path: Path) -> None:
    """Windows reads "below." as "below" in a path. That can be a link, and such a link is not followed."""
    outside, folder = shelf.build(tmp_path / "outside"), tmp_path / "build"
    folder.mkdir()
    subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(folder / "below"), str(outside)], check=True)
    trap = Path(rf"\\?\{folder}\below.")  # only so Windows makes it, but a disk image can have it, too
    trap.mkdir()
    try:
        assert (folder / "below." / "app.exe").exists()
        Symbols([folder], shelf.read).names(called(0x1340))
        assert shelf.opened == []
    finally:
        trap.rmdir()


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows reads such a name as another one")
def test_file_with_a_blank_at_the_end(shelf: Shelf, tmp_path: Path) -> None:
    """Windows opens "app.exe" for "app.exe ". A log can ask for such a name, and "app.exe" can be a link."""
    folder = shelf.build(tmp_path / "build")
    trap = Path(rf"\\?\{folder}\app.exe ")
    trap.touch()
    try:
        assert (folder / "app.exe ").read_bytes()
        assert Symbols([folder], shelf.read).names(called(0x1340, name="app.exe "))[0] == {}
    finally:
        trap.unlink()


def test_folder_with_too_many_files(shelf: Shelf, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The files near to the top are found all the same, and the report says that this was not all."""
    shelf.build(tmp_path / "a" / "b", name="other")
    shelf.build(tmp_path / "z")
    monkeypatch.setattr("faildiff.symbols._MOST_FILES", 5)
    names, warnings = Symbols([tmp_path], shelf.read).names([*called(0x1340), *called(0x1340, name="other.exe")])
    assert [frame.module for frame in names] == ["app.exe"]
    assert warnings == [f"--symbols has looked at only 5 files in {tmp_path}. Give it a smaller folder."]


def test_many_pdb_files_with_one_name(shelf: Shelf, tmp_path: Path) -> None:
    """The one next to the program is tried first, and not all others when it does not fit."""
    for number in range(200):
        shelf.build(tmp_path / f"test{number:03}", stamp=number, guid=bytes(16))
    folder = shelf.build(tmp_path / "test150")
    symbols = Symbols([tmp_path], shelf.read)
    assert len(symbols.names(called(0x1340))[0]) == 1
    assert shelf.opened == [folder / "app.pdb"]
    (folder / "app.pdb").unlink()
    assert symbols.names(called(0x1340))[0] == {}
    assert len(shelf.opened) < 100


def save(folder: Path, *logs: Capture) -> list[str]:
    folder.mkdir(exist_ok=True)
    return [str(log.save(folder)) for log in logs]


def test_symbols_on_the_command_line(
    shelf: Shelf, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """One person is named in the logs and in a function, and another one in the folder that a warning quotes."""
    monkeypatch.setattr("faildiff.symbols.DbgHelp", lambda: shelf)
    source = SOURCE | {range(0x1300, 0x1340): Place("kim::Load", r"C:\Users\kim\kim.cpp", 7)}
    folder = shelf.build(tmp_path / "c" / "Users" / "annika" / "build", source)
    other = shelf.build(folder / "old", name="core", stamp=1)
    (other / "core.exe").rename(other / "core.dll")
    path = [("", 0x1340), (r"C:\Acme\core.dll", 0x88)]
    good = save(tmp_path / "logs", *runs(app, at=path))
    bad = save(tmp_path / "logs", play(app, 9, result="NAME NOT FOUND", at=path))
    target = tmp_path / "report.json"
    arguments = ["compare", "--good", *good, "--bad", *bad, "--process", "app.exe", "--json", str(target)]
    assert main([*arguments, "--symbols", str(folder)]) == 1
    for text in (capsys.readouterr().out, target.read_text("utf-8")):
        assert "app.exe+0x1340 kim::Load kim.cpp:7" in text
        assert "annika" in text
    assert main([*arguments, "--symbols", str(folder), "--redact"]) == 1
    for text in (capsys.readouterr().out, target.read_text("utf-8")):
        assert "::Load <user" in text
        assert "core.dll in " in text
        assert "kim" not in text
        assert "annika" not in text
    called_from = json.loads(target.read_text("utf-8"))["items"][0]["bad"]["called_from"]
    assert re.fullmatch(r"app\.exe\+0x1340 (<user\d>)::Load \1\.cpp:7", called_from[0])


def test_mistakes_are_found_before_the_logs_are_read(
    shelf: Shelf, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, file, log = shelf.build(tmp_path / "build"), tmp_path / "build" / "app.exe", tmp_path / "damaged.pml"
    log.write_bytes(b"PML_")
    arguments = ["compare", "--good", str(log), "--bad", str(tmp_path / "missing.pml"), "--process", "app.exe"]
    with monkeypatch.context() as context:
        context.setattr("faildiff.symbols.DbgHelp", lambda: shelf)
        for wrong, problem in ((folder / "x", "does not exist"), (file, "is not a folder")):
            assert main([*arguments, "--symbols", str(folder), "--symbols", str(wrong)]) == 2
            assert capsys.readouterr().err == f"faildiff: --symbols: {wrong} {problem}\n"
    monkeypatch.setattr("sys.platform", "linux")
    assert main([*arguments, "--symbols", str(folder)]) == 2
    message = "--symbols works only on Windows, because it needs dbghelp.dll"
    assert capsys.readouterr().err == f"faildiff: {message}\n"


# From here on nothing stands in for dbghelp.dll.

only_on_windows = pytest.mark.skipif(sys.platform != "win32", reason="dbghelp.dll is a part of Windows")

TINY = r"""#include <intrin.h>
#include <stdio.h>
extern "C" char __ImageBase;

__declspec(noinline) void call(const char* name) {  // prints where it returns to, as the address in a log does
    printf("%s %x\n", name, static_cast<unsigned>(static_cast<char*>(_ReturnAddress()) - &__ImageBase));
}

namespace acme {
template <typename T> struct License {
    __declspec(noinline) void load(T number, const char* text) {
        call("load");
        printf("%d %s\n", number, text);
    }
};
}  // namespace acme

int main() {
    call("main");
    acme::License<int>().load(1, "");
}
"""


def visual_studio() -> str:
    """The folder of Visual Studio, found as in validation/program/build.ps1, or "" without the C++ tools."""
    finder = Path(os.environ.get("PROGRAMFILES(X86)", ""), "Microsoft Visual Studio", "Installer", "vswhere.exe")
    if not finder.is_file():
        return ""
    tools = "Microsoft.VisualStudio.Component.VC.Tools.x86.x64"
    command = [str(finder), "-products", "*", "-latest", "-requires", tools, "-property", "installationPath"]
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture(scope="module")
def tiny(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A real program in a folder of its own, compiled as for a release."""
    if not (studio := visual_studio()):
        pytest.skip("Visual Studio with the C++ tools is not installed")
    folder = tmp_path_factory.mktemp("tiny")
    (folder / "tiny.cpp").write_text(TINY, "utf-8")
    compiler = (
        rf'call "{studio}\VC\Auxiliary\Build\vcvars64.bat" && cl /nologo /O2 /Zi tiny.cpp'
        " /link /DEBUG /PDBSTRIPPED:stripped.pdb"
    )
    environment = os.environ | {"VSCMD_SKIP_SENDTELEMETRY": "1"}
    done = subprocess.run(
        f'cmd.exe /d /s /c "{compiler}"', cwd=folder, env=environment, capture_output=True, check=False
    )
    assert done.returncode == 0, done.stdout
    return folder


def calls_of(folder: Path) -> tuple[Build, dict[str, int]]:
    """Its build, and where it calls from: the program says that itself."""
    data = (folder / "tiny.exe").read_bytes()
    header = struct.unpack_from("<I", data, 60)[0]
    build = Build(
        "tiny.exe", struct.unpack_from("<I", data, header + 80)[0], struct.unpack_from("<I", data, header + 8)[0]
    )
    lines = subprocess.run([folder / "tiny.exe"], capture_output=True, text=True, check=True).stdout.splitlines()
    return build, {name: int(address, 16) for name, address in (line.split() for line in lines[:2])}


def line_of(name: str) -> int:
    """Where the program makes the call that it prints under this name."""
    return next(number for number, line in enumerate(TINY.splitlines(), 1) if f'call("{name}")' in line)


@only_on_windows
def test_program_that_was_really_compiled(lab: Lab, tiny: Path) -> None:
    build, calls = calls_of(tiny)

    def sample(log: Capture, *, result: str = "SUCCESS") -> None:
        process = log.start(r"C:\Acme\tiny.exe", timestamp=build.timestamp, size=build.size)
        for operation, path in reads(10):
            process.main.do(operation, path)
        process.main.do("RegQueryValue", KEY, result, at=[("", calls["load"]), ("", calls["main"])])
        process.exit()

    bad = play(sample, 9, result="NAME NOT FOUND")
    report = lab.compare(runs(sample), bad, process="tiny.exe", symbols=Symbols([tiny]))
    assert report.items[0].bad
    assert report.items[0].bad.called_from == [
        f"tiny.exe+0x{calls['load']:x} acme::License<int>::load tiny.cpp:{line_of('load')}",
        f"tiny.exe+0x{calls['main']:x} main tiny.cpp:{line_of('main')}",
    ]


@only_on_windows
def test_windows_looks_nowhere_else(tiny: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The program file holds the full path of its PDB file, and the environment names the folder with it."""
    build, calls = calls_of(tiny)
    frames = [Frame("tiny.exe", address, build) for address in calls.values()]
    monkeypatch.setenv("_NT_SYMBOL_PATH", str(tiny))
    monkeypatch.setenv("_NT_ALT_SYMBOL_PATH", str(tiny))
    monkeypatch.chdir(tiny)
    shutil.copy(tiny / "tiny.exe", tmp_path)
    assert str(tiny / "tiny.pdb").encode() in (tmp_path / "tiny.exe").read_bytes()
    names, warnings = Symbols([tmp_path]).names(frames)
    assert (names, ["no tiny.pdb that belongs to it was found" in warning for warning in warnings]) == ({}, [True])
    for wrong in (b"", b"no PDB file", (tiny / "tiny.exe").read_bytes(), (tiny / "tiny.pdb").read_bytes()[:50_000]):
        (tmp_path / "tiny.pdb").write_bytes(wrong)
        assert Symbols([tmp_path]).names(frames)[0] == {}
    shutil.copy(tiny / "tiny.pdb", tmp_path)
    assert len(Symbols([tmp_path]).names(frames)[0]) == 2


@only_on_windows
def test_gap_between_two_functions_has_no_name(tiny: Path) -> None:
    """dbghelp.dll answers with the function before it, however far away that is."""
    build, calls = calls_of(tiny)
    addresses = range(calls["load"], calls["load"] + 0x200)
    pdb = DbgHelp().read(tiny / "tiny.pdb", build.size, [*addresses, build.size - 1])
    assert pdb
    assert pdb.places[calls["load"]].function == "acme::License<int>::load"
    assert set(pdb.places) < set(addresses)


@only_on_windows
def test_symbol_without_an_end(tiny: Path, tmp_path: Path) -> None:
    """A stripped PDB file only says where a function starts. Behind it can come another one that nobody has named."""
    build, calls = calls_of(tiny)
    whole = DbgHelp().read(tiny / "tiny.pdb", build.size, range(calls["load"] - 0x40, calls["load"]))
    assert whole
    start = min(address for address, place in whole.places.items() if place.function == "acme::License<int>::load")
    shutil.copy(tiny / "tiny.exe", tmp_path)
    shutil.copy(tiny / "stripped.pdb", tmp_path / "tiny.pdb")
    names, warnings = Symbols([tmp_path]).names([Frame("tiny.exe", calls["load"], build)])
    assert (list(names.values()), warnings) == ([f"acme::License<int>::load+0x{calls['load'] - start:x}"], [])


@only_on_windows
def test_folder_that_is_called_like_a_variable(tiny: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """dbghelp.dll puts the value into the path. So it would open another file, and even follow a link to a server."""
    build, calls = calls_of(tiny)
    folder, outside = tmp_path / "%FAILDIFF_TEST%", tmp_path / "outside"
    for copy in (folder, outside):
        copy.mkdir()
        shutil.copy(tiny / "tiny.pdb", copy)
    dbghelp = DbgHelp()
    monkeypatch.setenv("FAILDIFF_TEST", "outside")
    assert dbghelp.read(folder / "tiny.pdb", build.size, calls.values()) is None
    monkeypatch.delenv("FAILDIFF_TEST")
    assert dbghelp.read(folder / "tiny.pdb", build.size, calls.values())


@only_on_windows
def test_several_threads(tiny: Path) -> None:
    """dbghelp.dll is made for one thread at a time. With two it crashes, or finds nothing."""
    build, calls = calls_of(tiny)
    dbghelp = DbgHelp()
    with ThreadPoolExecutor(3) as pool:
        found = list(pool.map(lambda _: dbghelp.read(tiny / "tiny.pdb", build.size, calls.values()), range(12)))
    assert found[0]
    assert found == found[:1] * 12
