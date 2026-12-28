"""Turn raw stack addresses into module+RVA, the form that IDA and Ghidra understand.

Addresses on a stack are return addresses: the call is the instruction just before.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace

from .model import NO_CALL_PATH, Build, CallPath, Frame
from .normalize import usual_path

MAX_FRAMES = 5
_KEY_FRAMES = 3  # the first frame alone is often a shared wrapper such as fopen in a runtime DLL

# Windows keeps its own DLLs here. Other folders below it, such as Temp and Tasks, hold files of anybody.
_SYSTEM_FOLDERS = ("system32", "syswow64", "sysnative", "winsxs", "microsoft.net", "assembly", "systemapps", "system")

# These say nothing about the caller even when they are installed next to the program.
_RUNTIME = re.compile(
    r"(?:ucrtbase|vcruntime|msvcp|msvcr|concrt|vcomp|mfc)\d*\w*\.dll|api-ms-win-.*\.dll", re.IGNORECASE
)

# DLLs that only pass a request on. Whoever calls them made the decision.
_THIN = frozenset(
    {
        "ntdll.dll", "kernelbase.dll", "kernel32.dll", "advapi32.dll", "sechost.dll", "msvcrt.dll", "ws2_32.dll",
        "user32.dll", "win32u.dll", "shlwapi.dll", "shcore.dll", "version.dll", "wow64.dll", "wow64base.dll",
        "wow64con.dll", "wow64cpu.dll", "wow64win.dll",
    }
)  # fmt: skip


@dataclass(frozen=True, slots=True)
class Module:
    path: str
    base: int
    size: int
    timestamp: int = 0
    version: str = ""


class ModuleMap:
    """Resolves the stacks of one process."""

    def __init__(self, modules: Iterable[Module], *, image_path: str, system_root: str, is_64bit_system: bool = True):
        modules = (replace(m, path=usual_path(m.path, system_root)) for m in modules)
        self._modules = sorted(modules, key=lambda m: m.base)
        self._bases = [m.base for m in self._modules]
        self._user_limit = 0x8000_0000_0000 if is_64bit_system else 0x8000_0000
        self._image = image_path.lower()
        self._system = system_root.rstrip("\\").lower() + "\\"
        self._places: dict[int, Frame | str] = {}  # address -> frame, or the name of a system DLL
        self._paths: dict[tuple[tuple[str, ...], tuple[int, ...]], CallPath] = {}

    @property
    def image_build(self) -> Build | None:
        """Identity of the program file itself."""
        return next((_build(m) for m in self._modules if m.path.lower() == self._image), None)

    @property
    def builds(self) -> dict[str, Build]:
        return {m.path: _build(m) for m in self._modules}

    def call_path(self, stack: Sequence[int]) -> CallPath:
        """The innermost frames outside the system DLLs, at most MAX_FRAMES of them."""
        if not self._modules:
            return NO_CALL_PATH
        own: list[int] = []
        via: list[str] = []
        for address in stack:
            if address >= self._user_limit:
                continue
            place = self._places.get(address)
            if place is None:
                place = self._places[address] = self._resolve(address)
            if isinstance(place, str):
                if not own and place not in via:
                    via.append(place)
                continue
            own.append(address)
            if len(own) == MAX_FRAMES:
                break
        key = (tuple(via), tuple(own))
        found = self._paths.get(key)
        if found is None:
            frames = tuple(frame for a in own if isinstance(frame := self._places[a], Frame))
            found = self._paths[key] = CallPath(frames, key[0], _key(frames[:_KEY_FRAMES]))
        return found

    def _resolve(self, address: int) -> Frame | str:
        index = bisect_right(self._bases, address) - 1
        if index >= 0:
            module = self._modules[index]
            if address < module.base + module.size:
                name = _file_name(module.path)
                if self._is_system(module.path):
                    return name.lower()
                return Frame(name, address - module.base, _build(module))
        return Frame("", address)

    def _is_system(self, path: str) -> bool:
        path = path.lower()
        if path == self._image:  # rundll32.exe is the program under test when the user names it
            return False
        if path.startswith(self._system):
            folder, _, rest = path.removeprefix(self._system).partition("\\")
            if not rest or folder in _SYSTEM_FOLDERS:
                return True
        return _RUNTIME.fullmatch(_file_name(path)) is not None


def is_direct(path: CallPath) -> bool:
    """The program asked for the operation itself, not a Windows component on its behalf."""
    return bool(path.frames) and all(name in _THIN or _RUNTIME.fullmatch(name) for name in path.via)


def _key(frames: Sequence[Frame]) -> str:
    """Join build and RVA. Frames without a known build become "?" because ASLR moves them."""
    parts = [f"{f.build.identity}+{f.offset:x}" if f.build and f.build.identity else "?" for f in frames]
    return "|".join(parts) if any(part != "?" for part in parts) else ""


def _build(module: Module) -> Build:
    return Build(_file_name(module.path).lower(), module.size, module.timestamp, module.version)


def _file_name(path: str) -> str:
    return path.rpartition("\\")[2]
