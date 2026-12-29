"""Name the function and the source line of a call, from the PDB files in folders that the user has given.

These files can come from somebody else, such as a malware sample with its PDB file. So faildiff opens only what its own
search has found there. Names from a log or from a program file are compared with the names of these files, and never
used as a path.
"""

from __future__ import annotations

import os
import re
import struct
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence, Set
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, BinaryIO

from .dbghelp import DbgHelp, Pdb, Place
from .model import Build, Frame, InputError

Reader = Callable[[Path, int, Collection[int]], Pdb | None]  # DbgHelp.read, or what stands in for it

_MOST_FILES = 100_000  # that the search looks at, which takes a few seconds
_MOST_READ = 50  # PDB files with the same name
_LONGEST_NAME = 100  # of a function or a source file. Templates can make it longer than a page.
_NO_LINE = (0, 0xFEEFEE, 0xF00F00)  # with the last two a compiler marks code that is not in the source
_SCOPE = re.compile(r"`(?:anonymous namespace|\d+)'::")  # parts of a name that nobody has written
_JUNCTION = 0xA0000003  # IO_REPARSE_TAG_MOUNT_POINT
_LISTED = 3

_DOS_HEADER = struct.Struct("<2s58xI")  # "MZ", offset of the PE header
_PE_HEADER = struct.Struct("<4s2xHI8xH2x")  # "PE", number of sections, time stamp, size of the optional header
_OPTIONAL_HEADER = struct.Struct("<H54xI")  # kind, SizeOfImage
_DIRECTORIES = struct.Struct("<I48xII")  # how many there are, RVA and size of the seventh one, for debug data
_DIRECTORIES_AT = {0x10B: 92, 0x20B: 108}  # in the optional header, by its kind: 32-bit and 64-bit programs
_SECTION = struct.Struct("<12xIII16x")  # RVA, size in the file, offset in the file
_DEBUG_ENTRY = struct.Struct("<12xI8xI")  # type, offset in the file
_CODEVIEW_TYPE, _MOST_ENTRIES = 2, 32
_CODEVIEW = struct.Struct("<4s16sI")  # "RSDS", GUID and age of the PDB file; its path follows
_LONGEST_PATH = 4096


@dataclass(frozen=True, slots=True)
class _Program:
    """What an EXE or DLL file says about itself."""

    path: Path
    timestamp: int
    size: int  # in memory
    pdb: str  # name of its PDB file in lower case, "" if it was built without one
    key: tuple[bytes, int]  # GUID and age, which only the PDB file of the same build has

    def is_build(self, build: Build) -> bool:
        return (self.timestamp, self.size) == (build.timestamp, build.size)


class Symbols:
    """The folders of --symbols. A mistake in them is found at once, but files are read only for a report."""

    def __init__(self, folders: Sequence[Path], read: Reader | None = None):
        self._read = read or DbgHelp().read
        self._folders = folders
        for folder in folders:
            if not folder.is_dir():
                problem = "is not a folder" if folder.exists() else "does not exist"
                raise InputError(f"--symbols: {folder} {problem}")

    def names(self, frames: Iterable[Frame]) -> tuple[dict[Frame, str], list[str]]:
        """What to write behind each frame that is known, and warnings for the report."""
        calls: dict[str, dict[Build, list[Frame]]] = {}
        for frame in dict.fromkeys(frames):
            if frame.build and frame.offset:
                calls.setdefault(frame.build.name, {}).setdefault(frame.build, []).append(frame)
        files, is_complete = _search(self._folders, calls.keys())
        names: dict[Frame, str] = {}
        warnings: list[str] = []
        for name, builds in calls.items():
            known, problems = self._names_in(name, builds, files)
            names |= known
            warnings += problems
        where = _listed(self._folders)
        if not names and not warnings:
            reason = f"no symbols of {_listed(calls)} are in {where}" if calls else "no call is shown"
            warnings.append(f"--symbols has no effect: {reason}")
        if not is_complete:
            warnings.append(f"--symbols has looked at only {_MOST_FILES:,} files in {where}. Give it a smaller folder.")
        return names, warnings

    def _names_in(
        self, name: str, builds: Mapping[Build, Sequence[Frame]], files: Mapping[str, Sequence[Path]]
    ) -> tuple[dict[Frame, str], list[str]]:
        """The calls of one module, of which the runs can have several builds."""
        paths = files.get(name, ())
        programs = [program for path in paths if (program := _read_program(path))]
        fitting = {build: [program for program in programs if program.is_build(build)] for build in builds}
        names: dict[Frame, str] = {}
        warnings = []
        if paths and not all(fitting.values()):
            warnings.append(_another_build(name, paths, is_one_there=any(fitting.values())))
        for build, copies in fitting.items():
            known = self._look_up(builds[build], copies, files) if copies else {}
            if known is None:
                warnings.append(_without_pdb(name, copies))
            else:
                names |= known
        return names, warnings

    def _look_up(
        self, frames: Sequence[Frame], copies: Sequence[_Program], files: Mapping[str, Sequence[Path]]
    ) -> dict[Frame, str] | None:
        """Read the PDB file of one build. None if there is none that belongs to any copy of the program."""
        folders, keys = {copy.path.parent for copy in copies}, {copy.key for copy in copies}
        paths = [path for pdb in dict.fromkeys(copy.pdb for copy in copies) for path in files.get(pdb, ())]
        paths.sort(key=lambda path: path.parent not in folders)
        # A call returns to the next instruction. That can be in the next line, or in the next function.
        calls = {frame: frame.offset - 1 for frame in frames}
        for path in paths[:_MOST_READ]:
            pdb = self._read(path, copies[0].size, calls.values())
            if pdb and (pdb.guid, pdb.age) in keys:
                places = ((frame, pdb.places.get(address)) for frame, address in calls.items())
                return {frame: _described(place) for frame, place in places if place and place.function}
        return None


def _described(place: Place) -> str:
    """The function, and the source file without its folder: "LoadLicense license.cpp:57"."""
    function, file = place.function, PureWindowsPath(place.file).name
    if "`" in function:  # `anonymous namespace'::Batch::load, `main'::`2'::<lambda_1>::operator()
        function = _SCOPE.sub("", function).replace("`", "").replace("'", "")
    is_known = bool(file) and place.line not in _NO_LINE
    # The call can be in a later function that has no name. As in a debugger, the distance shows how likely that is.
    distance = "" if place.distance is None else f"+0x{place.distance + 1:x}"  # to the return address, like the RVA
    return _shortened(function) + distance + (f" {_shortened(file)}:{place.line}" if is_known else "")


def _shortened(name: str) -> str:
    """Leave out the middle. The end says most, because the function comes behind its namespace and class."""
    if len(name) <= _LONGEST_NAME:
        return name
    head = _LONGEST_NAME // 3
    return f"{name[:head]}...{name[len(name) - (_LONGEST_NAME - 3 - head) :]}"


def _another_build(name: str, paths: Iterable[Path], *, is_one_there: bool) -> str:
    where = _listed(path.parent for path in paths)
    if is_one_there:
        return f"the logs also have a build of {name} that is not in {where}, so its calls are shown without names"
    return f"{name} in {where} is another build than the one in the logs, so its symbols are not used"


def _without_pdb(name: str, copies: Sequence[_Program]) -> str:
    pdb = next((copy.pdb for copy in copies if copy.pdb), "")
    reason = f"no {_shortened(pdb)} that belongs to it was found" if pdb else "it was built without a PDB file"
    where = _listed(copy.path.parent for copy in copies)
    return f"{name} in {where} is the build in the logs, but {reason}, so its calls are shown without names"


def _listed(things: Iterable[object]) -> str:
    texts = list(dict.fromkeys(map(str, things)))
    more = f" and {len(texts) - _LISTED} more" if len(texts) > _LISTED else ""
    return ", ".join(texts[:_LISTED]) + more


def _search(folders: Collection[Path], wanted: Set[str]) -> tuple[dict[str, list[Path]], bool]:
    """The wanted files and all PDB files by their name in lower case, and whether the search came to its end.

    What is near to the top comes first. Links are left out, because they can lead in a circle or to another computer.
    """
    found: dict[str, list[Path]] = {}
    todo = list(dict.fromkeys(folders))
    left = _MOST_FILES
    for folder in todo:  # its own folders are added behind the others
        for entry in _entries(folder):
            if not left:
                return found, False
            left -= 1
            name = entry.name.lower()
            if entry.is_dir():
                if (path := Path(entry.path)) not in folders:
                    todo.append(path)
            elif name in wanted or name.endswith(".pdb"):
                found.setdefault(name, []).append(Path(entry.path))
    return found, True


def _entries(folder: Path) -> list[os.DirEntry[str]]:
    """Files and folders in a fixed order, without links. Nothing if there is no access."""
    try:
        with os.scandir(folder) as entries:
            return sorted((entry for entry in entries if not _leads_away(entry)), key=lambda entry: entry.name)
    except OSError:
        return []


def _leads_away(entry: os.DirEntry[str]) -> bool:
    """A link, or a name such as "build.", which Windows reads as "build" in a path. That can be a link."""
    status = entry.stat(follow_symlinks=False)
    is_link = entry.is_symlink() or getattr(status, "st_reparse_tag", 0) == _JUNCTION
    return is_link or entry.name.endswith((".", " "))


def _read_program(path: Path) -> _Program | None:
    """Read the headers of a program file. None if it is none: every number in a crafted one can point anywhere."""
    try:
        with path.open("rb") as stream:
            magic, start = _at(stream, 0, _DOS_HEADER)
            signature, sections, timestamp, length = _at(stream, start, _PE_HEADER)
            optional = start + _PE_HEADER.size
            kind, size = _at(stream, optional, _OPTIONAL_HEADER)
            if (magic, signature) != (b"MZ", b"PE\0\0") or kind not in _DIRECTORIES_AT:
                return None
            pdb, key = _codeview(stream, optional + _DIRECTORIES_AT[kind], optional + length, sections)
            return _Program(path, timestamp, size, pdb, key)
    except (OSError, struct.error):
        return None


def _codeview(stream: BinaryIO, directories: int, table: int, sections: int) -> tuple[str, tuple[bytes, int]]:
    """Name and key of the PDB file. Its path is cut off, because nobody should follow it."""
    count, address, size = _at(stream, directories, _DIRECTORIES)
    stream.seek(table)
    headers = _SECTION.iter_unpack(stream.read(sections * _SECTION.size))
    places = (offset + address - start for start, length, offset in headers if start <= address < start + length)
    if count > 6 and (place := next(places, 0)):
        stream.seek(place)
        entries = stream.read(min(size // _DEBUG_ENTRY.size, _MOST_ENTRIES) * _DEBUG_ENTRY.size)
        for kind, offset in _DEBUG_ENTRY.iter_unpack(entries):
            if kind == _CODEVIEW_TYPE:
                magic, guid, age = _at(stream, offset, _CODEVIEW)
                recorded = stream.read(_LONGEST_PATH).partition(b"\0")[0].decode("utf-8", "replace")
                name = PureWindowsPath(recorded).name.lower()
                if magic == b"RSDS" and name.endswith(".pdb"):
                    return name, (guid, age)
    return "", (b"", 0)


def _at(stream: BinaryIO, offset: int, form: struct.Struct) -> tuple[Any, ...]:
    stream.seek(offset)
    return form.unpack(stream.read(form.size))
