"""Look up addresses in a PDB file with dbghelp.dll, a part of Windows. No other module talks to it.

It gets the path of a PDB file and nothing else. In a program file it would read where the PDB file is, and a crafted
one can name a server there: Windows would connect to it and log on. The options forbid that, too.
"""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Callable, Collection
from ctypes import POINTER, Structure, byref, c_int, c_ubyte, c_uint32, c_uint64, c_void_p, c_wchar, c_wchar_p, sizeof
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

from .model import InputError

_FROM_SYSTEM32 = 0x800  # LOAD_LIBRARY_SEARCH_SYSTEM32, so that no dbghelp.dll of another folder is loaded
_OPTIONS = {
    "SYMOPT_UNDNAME": 0x2,  # names as in the source code, without parameters
    "SYMOPT_LOAD_LINES": 0x10,
    "SYMOPT_IGNORE_CVREC": 0x80,  # the path of the PDB inside a program file
    "SYMOPT_FAIL_CRITICAL_ERRORS": 0x200,  # no dialogs
    "SYMOPT_EXACT_SYMBOLS": 0x400,
    "SYMOPT_IGNORE_NT_SYMPATH": 0x1000,  # the environment variable, which often names a server
    "SYMOPT_SECURE": 0x40000,
    "SYMOPT_NO_PROMPTS": 0x80000,
    "SYMOPT_DISABLE_SYMSRV_AUTODETECT": 0x2000000,
}
_NO_SEARCH_PATH = ""  # None would mean the current folder and the environment variables
_SESSION = 0xFA11D1FF  # dbghelp wants a process handle, but any number does
_BASE = 1 << 32  # where the module is said to lie in memory
_DEBUG_SYMBOLS = (3, 7)  # SymPdb and SymDia
_LONGEST_NAME = 2000  # MAX_SYM_NAME
_ONE_THREAD = Lock()  # dbghelp crashes when two of them use it at a time


@dataclass(frozen=True, slots=True)
class Place:
    """Where an address is in the source code."""

    function: str
    file: str = ""  # with its path; "" if the PDB file has no line numbers
    line: int = 0
    distance: int | None = None  # from the start of the function, if the PDB file does not tell where it ends


@dataclass(frozen=True, slots=True)
class Pdb:
    """What a PDB file says."""

    guid: bytes  # together with the age it is the same in the program file that belongs to it
    age: int
    places: dict[int, Place]  # by RVA, without the unknown ones


class DbgHelp:
    _library: ctypes.CDLL
    _expanded: Callable[[str], str]

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise InputError("--symbols works only on Windows, because it needs dbghelp.dll")
        import winreg

        self._expanded = winreg.ExpandEnvironmentStrings
        try:
            self._library = ctypes.WinDLL("dbghelp.dll", winmode=_FROM_SYSTEM32)
            for name, (result, *arguments) in _FUNCTIONS.items():
                function = getattr(self._library, name)
                function.restype, function.argtypes = result, arguments
        except (OSError, AttributeError) as error:
            raise InputError(f"--symbols needs dbghelp.dll of Windows, but it cannot be used: {error}") from error
        self._library.SymSetOptions(sum(_OPTIONS.values()))

    def read(self, path: Path, size: int, addresses: Collection[int]) -> Pdb | None:
        """Look up some RVAs. `size` is that of the module in memory. None means that this is no readable PDB file."""
        with _ONE_THREAD:
            try:
                if not self._library.SymInitializeW(_SESSION, _NO_SEARCH_PATH, False):
                    return None
                try:
                    return self._read(str(path.absolute()), size, addresses)
                finally:
                    self._library.SymCleanup(_SESSION)
            except OSError:  # ctypes reports a crash inside of the DLL like this
                return None

    def _read(self, path: str, size: int, addresses: Collection[int]) -> Pdb | None:
        module = _Module(sizeof(_Module))
        # dbghelp fills in variables: a folder can be called %OS%, and Windows_NT beside it can be a link to a server.
        if not (
            self._expanded(path) == path
            and self._library.SymLoadModuleExW(_SESSION, None, path, None, _BASE, size, None, 0)
            and self._library.SymGetModuleInfoW64(_SESSION, _BASE, byref(module))
            and module.SymType in _DEBUG_SYMBOLS
        ):
            return None
        places = {address: place for address in addresses if (place := self._place(_BASE + address))}
        return Pdb(bytes(module.PdbSig70), module.PdbAge, places)

    def _place(self, address: int) -> Place | None:
        symbol = _Symbol(_Symbol.Name.offset + 4, MaxNameLen=_LONGEST_NAME)  # the size of the C type with an empty name
        distance = c_uint64()
        if not self._library.SymFromAddrW(_SESSION, address, byref(distance), byref(symbol)):
            return None
        if symbol.Size and distance.value >= symbol.Size:  # behind the end of the nearest function, so in another one
            return None
        unsure = None if symbol.Size else distance.value
        line = _Line(sizeof(_Line))
        if not self._library.SymGetLineFromAddrW64(_SESSION, address, byref(c_uint32()), byref(line)):
            return Place(symbol.Name, distance=unsure)
        return Place(symbol.Name, line.FileName or "", line.LineNumber, unsure)


class _Module(Structure):
    """IMAGEHLP_MODULEW64"""

    _fields_ = (
        ("SizeOfStruct", c_uint32), ("BaseOfImage", c_uint64), ("ImageSize", c_uint32), ("TimeDateStamp", c_uint32),
        ("CheckSum", c_uint32), ("NumSyms", c_uint32), ("SymType", c_uint32), ("ModuleName", c_wchar * 32),
        ("ImageName", c_wchar * 256), ("LoadedImageName", c_wchar * 256), ("LoadedPdbName", c_wchar * 256),
        ("CVSig", c_uint32), ("CVData", c_wchar * 780), ("PdbSig", c_uint32), ("PdbSig70", c_ubyte * 16),
        ("PdbAge", c_uint32), ("PdbUnmatched", c_int), ("DbgUnmatched", c_int), ("LineNumbers", c_int),
        ("GlobalSymbols", c_int), ("TypeInfo", c_int), ("SourceIndexed", c_int), ("Publics", c_int),
        ("MachineType", c_uint32), ("Reserved", c_uint32),
    )  # fmt: skip


class _Symbol(Structure):
    """SYMBOL_INFOW"""

    _fields_ = (
        ("SizeOfStruct", c_uint32), ("TypeIndex", c_uint32), ("Reserved", c_uint64 * 2), ("Index", c_uint32),
        ("Size", c_uint32), ("ModBase", c_uint64), ("Flags", c_uint32), ("Value", c_uint64), ("Address", c_uint64),
        ("Register", c_uint32), ("Scope", c_uint32), ("Tag", c_uint32), ("NameLen", c_uint32),
        ("MaxNameLen", c_uint32), ("Name", c_wchar * _LONGEST_NAME),
    )  # fmt: skip


class _Line(Structure):
    """IMAGEHLP_LINEW64"""

    _fields_ = (
        ("SizeOfStruct", c_uint32), ("Key", c_void_p), ("LineNumber", c_uint32), ("FileName", c_wchar_p),
        ("Address", c_uint64),
    )  # fmt: skip


_FUNCTIONS = {  # the result, then the arguments
    "SymSetOptions": (c_uint32, c_uint32),
    "SymInitializeW": (c_int, c_void_p, c_wchar_p, c_int),
    "SymLoadModuleExW": (
        c_uint64, c_void_p, c_void_p, c_wchar_p, c_wchar_p, c_uint64, c_uint32, c_void_p, c_uint32,
    ),
    "SymGetModuleInfoW64": (c_int, c_void_p, c_uint64, POINTER(_Module)),
    "SymFromAddrW": (c_int, c_void_p, c_uint64, POINTER(c_uint64), POINTER(_Symbol)),
    "SymGetLineFromAddrW64": (c_int, c_void_p, c_uint64, POINTER(c_uint32), POINTER(_Line)),
    "SymCleanup": (c_int, c_void_p),
}  # fmt: skip
