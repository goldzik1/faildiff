"""Write small SYNTHETIC Procmon backing files (PML version 9, 64-bit).

procmon-parser only reads PML, so the tests need a writer to push made-up events
through the real parser. Only the fields that the parser reads are filled in; the
layout follows "docs/PML Format.md" and stream_logs_detail_format.py of
procmon-parser 0.4.0. Files written here are test data, not Procmon captures.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
from typing import Any

HEADER_SIZE = 0x3A8

RESULT_CODES = {
    "SUCCESS": 0,
    "": 0x103,
    "REPARSE": 0x104,
    "FILE LOCKED WITH ONLY READERS": 0x12A,
    "FILE LOCKED WITH WRITERS": 0x12B,
    "BUFFER OVERFLOW": 0x80000005,
    "NO MORE FILES": 0x80000006,
    "NO MORE ENTRIES": 0x8000001A,
    "INVALID PARAMETER": 0xC000000D,
    "NO SUCH FILE": 0xC000000F,
    "END OF FILE": 0xC0000011,
    "ACCESS DENIED": 0xC0000022,
    "BUFFER TOO SMALL": 0xC0000023,
    "NAME NOT FOUND": 0xC0000034,
    "NAME COLLISION": 0xC0000035,
    "PATH NOT FOUND": 0xC000003A,
    "SHARING VIOLATION": 0xC0000043,
    "FAST IO DISALLOWED": 0xC01C0004,
}

REG_TYPES = {"REG_SZ": 1, "REG_EXPAND_SZ": 2, "REG_BINARY": 3, "REG_DWORD": 4}

PROCESS, REGISTRY, FILE, PROFILING, NETWORK, PIPE = 1, 2, 3, 4, 5, 6
NO_PARENT = 0xFFFFFFFF


@dataclass(frozen=True)
class SynthModule:
    path: str
    base: int
    size: int
    timestamp: int = 0
    version: str = ""
    company: str = ""


@dataclass(frozen=True)
class SynthProcess:
    pid: int
    parent_pid: int
    name: str
    image_path: str
    command_line: str
    user: str = "SYNTH-PC\\kim"
    integrity: str = "Medium"
    version: str = ""
    company: str = ""
    start_time: int = 0
    end_time: int = 0
    modules: tuple[SynthModule, ...] = ()
    parent: int | None = None  # position in the process table, None when the parent is not in the log
    is_64bit: bool = True


@dataclass
class SynthEvent:
    process: int
    tid: int
    op: str
    path: str
    result: str = "SUCCESS"
    detail: Mapping[str, Any] = field(default_factory=dict)
    time: int = 0
    duration: int = 100
    stack: Sequence[int] = ()


def _text(value: str) -> bytes:
    return value.encode("utf-16-le")


def _info(value: str) -> bytes:
    return struct.pack("<H", len(_text(value)) // 2)


def _fixed(value: str, size: int) -> bytes:
    raw = _text(value)[: size - 2]
    return raw + b"\0" * (size - len(raw))


def _sized(value: str) -> bytes:
    return struct.pack("<I", len(_text(value))) + _text(value)


def _ip(address: str) -> bytes:
    return ip_address(address).packed.ljust(16, b"\0")


def _reg_data(kind: str, data: Any) -> bytes:
    if kind in ("REG_SZ", "REG_EXPAND_SZ"):
        return _text(str(data)) + b"\0\0"
    if kind == "REG_DWORD":
        return struct.pack("<I", int(data))
    return bytes(data)


def _file_detail(sub_op: int, path: str, details_io: bytes = b"", tail: bytes = b"") -> bytes:
    return struct.pack("<B3x", sub_op) + details_io.ljust(60, b"\0") + _info(path) + b"\0\0" + _text(path) + tail


def _encode(event: SynthEvent) -> tuple[int, int, bytes, bytes]:
    """Return (event class, operation number, detail bytes, extra detail bytes)."""
    op, path, detail = event.op, event.path, event.detail
    ok = event.result == "SUCCESS"
    if op == "RegOpenKey":
        return REGISTRY, 0, _info(path) + b"\0\0" + struct.pack("<I", 0x20019) + _text(path), b""
    if op == "RegCreateKey":
        extra = struct.pack("<II", 0xF003F, detail.get("disposition", 2)) if ok else b""
        return REGISTRY, 1, _info(path) + b"\0\0" + struct.pack("<I", 0xF003F) + _text(path), extra
    if op == "RegCloseKey":
        return REGISTRY, 2, _info(path) + _text(path), b""
    if op == "RegQueryKey":
        head = _info(path) + b"\0\0" + struct.pack("<II", 144, detail.get("information class", 3))
        return REGISTRY, 3, head + _text(path), b""
    if op == "RegSetValue":
        kind = detail.get("Type", "REG_SZ")
        data = _reg_data(kind, detail.get("Data", ""))
        head = _info(path) + b"\0\0" + struct.pack("<III", REG_TYPES[kind], len(data), len(data))
        return REGISTRY, 4, head + _text(path) + data, b""
    if op == "RegQueryValue":
        extra = b""
        if ok:
            kind = detail.get("Type", "REG_SZ")
            data = _reg_data(kind, detail.get("Data", ""))
            extra = struct.pack("<III", 0, REG_TYPES[kind], len(data)) + data
        information_class = detail.get("information class", 2)
        head = _info(path) + b"\0\0" + struct.pack("<II", detail.get("Length", 144), information_class)
        return REGISTRY, 5, head + _text(path), extra
    if op == "RegEnumValue":
        name, data = _text(detail["Name"]), _text(detail["Data"]) + b"\0\0"
        # KEY_VALUE_FULL_INFORMATION: title index, type, offset of the data, length of the data, length of the name
        extra = struct.pack("<IIIII", 0, REG_TYPES["REG_SZ"], 20 + len(name), len(data), len(name)) + name + data
        head = _info(path) + b"\0\0" + struct.pack("<III", 220, detail.get("Index", 0), 1)
        return REGISTRY, 6, head + _text(path), extra
    if op == "RegEnumKey":
        extra = b""
        if ok:
            name = _text(detail.get("Name", ""))
            extra = struct.pack("<QII", 0, 0, len(name)) + name
        head = _info(path) + b"\0\0" + struct.pack("<III", 288, detail.get("Index", 0), 0)
        return REGISTRY, 7, head + _text(path), extra
    if op == "CreateFile":
        disposition = {"Open": 1, "Create": 2, "OpenIf": 3, "OverwriteIf": 5}[detail.get("Disposition", "Open")]
        io = bytearray(60)
        struct.pack_into("<I", io, 20, disposition << 24 | 0x60)
        struct.pack_into("<HH", io, 28, 0, 1)
        opened = {"Opened": 1, "Created": 2, "Overwritten": 3}[detail.get("OpenResult", "Opened")]
        tail = struct.pack("<IB3x", detail.get("access", 0x120089), 0)
        return FILE, 20, _file_detail(0, path, bytes(io), tail), struct.pack("<I", opened) if ok else b""
    if op in ("ReadFile", "WriteFile"):
        io = bytearray(60)
        flags = 0x3 if detail.get("paging") else 0
        struct.pack_into("<I", io, 4, flags | 3 << 17)
        struct.pack_into("<I", io, 12, detail.get("Length", 4096))
        struct.pack_into("<q", io, 28, detail.get("Offset", 0))
        extra = struct.pack("<I", detail.get("Length", 4096)) if ok else b""
        return FILE, 23 if op == "ReadFile" else 24, _file_detail(0, path, bytes(io)), extra
    if op == "QueryNameInformationFile":
        name = _text(path[2:])  # without the drive
        extra = struct.pack("<I", len(name)) + name if ok else b""
        return FILE, 25, _file_detail(9, path, struct.pack("<QII", 0, 9, 4 + len(name))), extra
    if op == "QueryStandardInformationFile":
        size = detail.get("EndOfFile", 0)
        extra = struct.pack("<QQIBB", (size + 4095) // 4096 * 4096, size, 1, 0, 0) if ok else b""
        return FILE, 25, _file_detail(5, path), extra
    if op == "QueryNetworkOpenInformationFile":
        times = [detail.get(name, 0) for name in ("CreationTime", "LastAccessTime", "LastWriteTime", "ChangeTime")]
        size = detail.get("EndOfFile", 0)
        extra = struct.pack("<6QI", *times, (size + 4095) // 4096 * 4096, size, 0x20) if ok else b""
        return FILE, 25, _file_detail(0x22, path), extra
    if op == "QueryDirectory":
        names, pattern = [_text(n) for n in detail.get("names", ())], detail.get("Filter", "")
        entries = bytearray()
        for i, name in enumerate(names):
            body = struct.pack("<II", 0, len(name)) + name
            body += b"\0" * (-(len(body) + 4) % 8)
            entries += struct.pack("<I", 0 if i == len(names) - 1 else len(body) + 4) + body
        io = bytearray(60)
        struct.pack_into("<I", io, 28, 12)
        return FILE, 32, _file_detail(1, path, bytes(io), _info(pattern) + _text(pattern)), bytes(entries)
    if op == "NotifyChangeDirectory":
        return FILE, 32, _file_detail(2, path), b""
    if op == "QueryOpen":
        return FILE, 6, _file_detail(0, path), b""
    if op == "CloseFile":
        return FILE, 38, _file_detail(0, path), b""
    if op == "LockFile":  # procmon-parser does not decode Detail for this one
        return FILE, 37, _file_detail(1, path), b""
    if op == "CreateFileMapping":
        io = bytearray(60)
        struct.pack_into("<II", io, 12, 1, 0x20)
        return FILE, 19, _file_detail(0, path, bytes(io)), b""
    if op == "IRP_MJ_CLOSE":
        return FILE, 22, _file_detail(0, path), b""
    if op in ("DeviceIoControl", "FileSystemControl"):
        io = bytearray(60)
        struct.pack_into("<I", io, 28, detail.get("ioctl", 0x70000))
        return FILE, 34 if op == "DeviceIoControl" else 33, _file_detail(0, path, bytes(io)), b""
    if op == "Load Image":
        body = struct.pack("<QI", detail["Image Base"], detail["Image Size"]) + _info(path) + b"\0\0" + _text(path)
        return PROCESS, 5, body, b""
    if op == "Process Create":
        line = detail.get("Command line", "")
        body = b"\0" * 4 + struct.pack("<I", detail["PID"]) + b"\0" * 0x24 + b"\0\0"
        body += _info(path) + _info(line) + b"\0\0" + _text(path) + _text(line)
        return PROCESS, 1, body, b""
    if op == "Process Start":
        line, cwd = detail.get("Command line", ""), detail.get("Current directory", "")
        env = b"".join(_text(f"{k}={v}") + b"\0\0" for k, v in detail.get("Environment", {}).items()) + b"\0\0"
        body = struct.pack("<I", detail["Parent PID"]) + _info(line) + _info(cwd) + struct.pack("<I", len(env) // 2)
        return PROCESS, 7, body + _text(line) + _text(cwd) + env, b""
    if op == "Process Exit":
        return PROCESS, 2, struct.pack("<I6Q", detail.get("Exit Status", 0), 1, 1, 1, 1, 1, 1), b""
    if op == "Thread Create":
        return PROCESS, 3, struct.pack("<I", detail["Thread ID"]), b""
    if op == "Thread Exit":
        return PROCESS, 4, struct.pack("<IQQ", 0, 1, 1), b""
    if op == "Process Profiling":
        return PROFILING, 1, struct.pack("<4Q", 1, 1, 1, 1), b""
    if op.startswith(("TCP ", "UDP ")):
        protocol, _, action = op.partition(" ")
        number = {"Send": 2, "Receive": 3, "Connect": 5, "Disconnect": 6, "Reconnect": 7}[action]
        ends = [end.rsplit(":", 1) for end in path.split(" -> ")]
        flags = 0b100 * (protocol == "TCP") | sum(1 << side for side, (ip, _) in enumerate(ends) if "." in ip)
        body = struct.pack("<H2xI", flags, detail.get("Length", 0)) + b"".join(_ip(ip) for ip, _ in ends)
        body += struct.pack("<HH", *(int(port) for _, port in ends))
        more = [text for name, value in detail.items() if name != "Length" for text in (name, value)]
        return NETWORK, number, body + b"".join(_text(text) + b"\0\0" for text in more), b""
    raise ValueError(f"the synthetic writer cannot encode {op!r}")


class PmlWriter:
    def __init__(self, computer: str = "SYNTH-PC", system_root: str = "C:\\Windows", build: int = 26100, cpus: int = 8):
        self.computer = computer
        self.system_root = system_root
        self.build = build
        self.cpus = cpus
        self.processes: list[SynthProcess] = []
        self.events: list[SynthEvent] = []
        self.hosts: dict[str, str] = {}  # IP address -> name, where Procmon found one
        self.ports: dict[int, str] = {}  # the same for TCP ports
        self._strings: dict[str, int] = {}

    def _string(self, value: str) -> int:
        return self._strings.setdefault(value, len(self._strings))

    def _process_record(self, index: int, p: SynthProcess) -> bytes:
        out = struct.pack("<IIII", index, p.pid, p.parent_pid, NO_PARENT if p.parent is None else p.parent)
        out += struct.pack("<QIIQQII", 0, 1, 0, p.start_time, p.end_time, 0, int(p.is_64bit))
        texts = (p.integrity, p.user, p.name, p.image_path, p.command_line, p.company, p.version, p.name)
        out += struct.pack("<8I", *(self._string(t) for t in texts))
        out += struct.pack("<IIQI", 0, 0, 0, len(p.modules))
        for m in p.modules:
            strings = (self._string(t) for t in (m.path, m.version, m.company, ""))
            out += struct.pack("<QQI4II24x", 0, m.base, m.size, *strings, m.timestamp)
        return out

    def to_bytes(self) -> bytes:
        body = bytearray(HEADER_SIZE)
        offsets = {}
        # Process Monitor learns late of what happens in the network. Such events are at the end of the file, and
        # only the table of offsets has the order of time.
        for event in sorted(self.events, key=lambda event: event.op.startswith(("TCP ", "UDP "))):
            offsets[id(event)] = len(body)
            event_class, number, detail, extra = _encode(event)
            if event_class == FILE and event.path.startswith("\\Device\\NamedPipe"):
                event_class = PIPE
            stack = struct.pack(f"<{len(event.stack)}Q", *event.stack)
            extra_offset = 52 + len(stack) + len(detail) if extra else 0
            head = (
                event.process, event.tid, event_class, number, 0, 0, event.duration, event.time,
                RESULT_CODES[event.result], len(event.stack), 0, len(detail), extra_offset,
            )  # fmt: skip
            body += struct.pack("<IIIHHIQQIHHII", *head) + stack + detail
            if extra:
                body += struct.pack("<H", len(extra)) + extra
        offsets_at = len(body)
        for event in self.events:
            body += struct.pack("<IB", offsets[id(event)], 0)

        processes_at = len(body)
        records = [self._process_record(i, p) for i, p in enumerate(self.processes)]
        position = 4 + 8 * len(records)
        body += struct.pack("<I", len(records)) + struct.pack(f"<{len(records)}I", *range(len(records)))
        for record in records:
            body += struct.pack("<I", position)
            position += len(record)
        body += b"".join(records)

        strings_at = len(body)
        texts = [_text(s) + b"\0\0" for s in self._strings]
        position = 4 + 4 * len(texts)
        body += struct.pack("<I", len(texts))
        for text in texts:
            body += struct.pack("<I", position)
            position += 4 + len(text)
        for text in texts:
            body += struct.pack("<I", len(text)) + text

        icons_at = len(body)
        body += struct.pack("<I", 0)
        hosts_at = len(body)
        body += struct.pack("<I", len(self.hosts)) + b"".join(_ip(ip) + _sized(name) for ip, name in self.hosts.items())
        body += struct.pack("<I", len(self.ports))
        body += b"".join(struct.pack("<HH", port, 1) + _sized(name) for port, name in self.ports.items())

        header = b"PML_" + struct.pack("<II", 9, 1) + _fixed(self.computer, 0x20) + _fixed(self.system_root, 0x208)
        header += struct.pack("<IQ", len(self.events), 0)
        header += struct.pack("<5Q", HEADER_SIZE, offsets_at, processes_at, strings_at, icons_at)
        header += struct.pack("<QI4I", 0x7FFFFFFEFFFF, 284, 10, 0, self.build, 2) + b"\0" * (0x32 + 0xD6)
        header += struct.pack("<IQQQ", self.cpus, 16 << 30, HEADER_SIZE, hosts_at)
        assert len(header) == HEADER_SIZE
        body[:HEADER_SIZE] = header
        return bytes(body)

    def save(self, path: Path) -> Path:
        path.write_bytes(self.to_bytes())
        return path
