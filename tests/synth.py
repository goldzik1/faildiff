"""Record SYNTHETIC captures of imaginary programs.

`Capture` plays the role of Process Monitor. Whatever changes by itself between two real
runs, such as PIDs, thread IDs, load addresses and times, comes from the seed. Everything
else is what the test says. The captures go through a real PML file and the real parser,
but nothing in them happened: they show that the code does what it should, not that the
method works on real programs.
"""

from __future__ import annotations

import csv
import io
import random
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from procmon_parser import PMLStreamReader

from pmlwriter import PmlWriter, SynthEvent, SynthModule, SynthProcess

SECOND = 10_000_000  # Procmon counts in 100 ns
MORNING = 134_000_000_000_000_000  # some day in 2025
KERNEL = 0xFFFFF800_00001000
SYSTEM_DLLS = ("ntdll.dll", "kernelbase.dll", "kernel32.dll")
SHARE = r"\Device\vmsmb\VSMB-{dcc079ae-60ba-4d07-847c-3493609c0870}\os"  # C: of the computer around Windows Sandbox

# Something else is always running, so a log has every kind of event unless a filter was active.
_OTHER_WORK = (
    ("RegOpenKey", "HKCU\\Software\\Desktop"),
    ("CreateFile", "C:\\Windows\\win.ini"),
    ("CreateFile", "\\Device\\NamedPipe\\desktop"),
    ("TCP Send", "192.0.2.10:50001 -> 198.51.100.1:443"),
)


@dataclass(frozen=True)
class Machine:
    computer: str = "SYNTH-PC"
    user: str = "kim"
    sid: str = "S-1-5-21-1111-2222-3333-1001"
    build: int = 26100
    integrity: str = "Medium"
    is_sandbox: bool = False

    @property
    def profile(self) -> str:
        return f"C:\\Users\\{self.user}"

    @property
    def temp(self) -> str:
        return f"{self.profile}\\AppData\\Local\\Temp"


PC = Machine()
VM = Machine("SYNTH-VM", "lee", "S-1-5-21-4444-5555-6666-1002", build=19045)


@dataclass(eq=False)
class Program:
    """A running process of the capture."""

    capture: Capture
    index: int
    pid: int
    image: str
    main: Thread = field(init=False)
    modules: dict[str, SynthModule] = field(default_factory=dict)  # lower-case file name -> module

    def __post_init__(self) -> None:
        self.main = Thread(self, self.capture.new_id())

    @property
    def folder(self) -> str:
        return self.image.rpartition("\\")[0]

    def load(
        self, path: str, *, version: str = "10.0.1", timestamp: int = 0x5A000000, size: int = 0x100000
    ) -> SynthModule:
        """Map a DLL. ASLR puts it somewhere else in every run."""
        name = path.rpartition("\\")[2].lower()
        if self.capture.machine.is_sandbox and path.startswith("C:\\Windows\\"):
            path, version, timestamp = SHARE + path[2:], "", 0
        if name not in self.modules:
            base = 0x7F00_0000_0000 + self.capture.random.randrange(1 << 16) * 0x10000 + len(self.modules) * (1 << 33)
            self.modules[name] = SynthModule(path, base, size, timestamp, version)
        return self.modules[name]

    def thread(self, *, by: Thread | None = None, at: int = 0x1800) -> Thread:
        new = Thread(self, self.capture.new_id())
        (by or self.main).do("Thread Create", at=at, Thread_ID=new.tid)
        return new

    def exit(self, status: int = 0) -> None:
        self.main.do("Thread Exit", at=None)
        self.main.do("Process Exit", at=None, Exit_Status=status & 0xFFFF_FFFF)


@dataclass(eq=False)
class Thread:
    program: Program
    tid: int

    def do(self, op: str, path: str = "", result: str = "SUCCESS", *, at: Any = 0x1000, via: Sequence[str] = (),
           after: float = 0.0001, **detail: Any) -> Thread:  # fmt: skip
        """Perform one operation.

        `at` is the place in the program that asked for it: an RVA, a list of ("file.dll", RVA)
        pairs from the inside out, or None when only Windows itself is on the stack. `via` names
        Windows DLLs that passed the request on. `after` is the pause before it in seconds.
        Everything else is a field of Detail, with "_" for a space.
        """
        fields = {name.replace("_", " "): value for name, value in detail.items()}
        self.program.capture.record(self, op, path, result, self._stack(at, via), after, fields)
        return self

    def _stack(self, at: Any, via: Sequence[str]) -> list[int]:
        program = self.program
        system = [f"C:\\Windows\\System32\\{name}" for name in ("ntdll.dll", "kernelbase.dll", *via)]
        stack = [KERNEL, *(program.load(path).base + 0x1230 for path in system)]
        own = [("", at), ("", 0x1010)] if isinstance(at, int) else at or []
        for name, rva in own:
            if name == "?":  # code outside every module, as after unpacking
                stack.append(program.capture.random.randrange(1, 1 << 20) * 0x10000 + rva)
            else:
                stack.append(program.modules[(name or program.image).rpartition("\\")[2].lower()].base + rva)
        return [*stack, program.load("C:\\Windows\\System32\\kernel32.dll").base + 0x17340]


class Capture:
    """One recorded log."""

    def __init__(self, seed: int = 0, *, on: Machine = PC, begin: int = MORNING, label: str = ""):
        self.random = random.Random(seed)
        self.machine = on
        self.label = label or f"run{seed}.pml"
        self.clock = begin + seed * 60 * SECOND
        self.writer = PmlWriter(on.computer, build=on.build)
        self.programs: list[Program] = []
        self._ids: set[int] = set()
        self._waiting: list[tuple[Thread, SynthEvent, float]] | None = None
        self.desktop = self._add("C:\\Windows\\explorer.exe", "", None, on, "10.0", 0x40000, True)
        for operation, path in _OTHER_WORK:
            self.desktop.main.do(operation, path, at=None)

    def new_id(self) -> int:
        """PIDs and TIDs are multiples of four from one pool."""
        while (number := self.random.randrange(1000, 30000) * 4) in self._ids:
            pass
        self._ids.add(number)
        return number

    def start(self, image: str = "C:\\Acme\\app.exe", arguments: str = "", *, by: Program | None = None,
              at: int = 0x1900, environment: dict[str, str] | None = None, on: Machine | None = None,
              version: str = "1.0.0.0", timestamp: int = 0x66000000, size: int = 0x40000,
              is_64bit: bool = True, directory: str = "") -> Program:  # fmt: skip
        """Start a program, from another one or from the desktop."""
        on = on or self.machine
        parent = by or self.desktop
        line = f'"{image}" {arguments}'.strip()
        program = self._add(image, line, parent, on, version, size, is_64bit, timestamp)
        if by:
            by.main.do("Process Create", image, at=at, PID=program.pid, Command_line=line)
        block = {"USERPROFILE": on.profile, "TEMP": on.temp, "TMP": on.temp, "COMPUTERNAME": on.computer}
        born = Thread(program, parent.main.tid)  # Procmon records a birth with the thread ID of the parent
        born.do(
            "Process Start", at=None, Parent_PID=parent.pid, Command_line=line,
            Current_directory=directory or f"{program.folder}\\", Environment=block | (environment or {}),
        )  # fmt: skip
        born.do("Thread Create", at=None, Thread_ID=program.main.tid)
        for module in list(program.modules.values()):
            program.main.do("Load Image", module.path, at=None, Image_Base=module.base, Image_Size=module.size)
        return program

    def running(self, image: str = "C:\\Acme\\app.exe", arguments: str = "", *, by: Program | None = None) -> Program:
        """A program that was started before the capture. The log lists it, but does not show its start."""
        line = f'"{image}" {arguments}'.strip()
        return self._add(image, line, by or self.desktop, self.machine, "1.0.0.0", 0x40000, True)

    def _add(self, image: str, line: str, parent: Program | None, on: Machine, version: str, size: int,
             is_64bit: bool, timestamp: int = 0x66000000) -> Program:  # fmt: skip
        program = Program(self, len(self.programs), self.new_id(), image)
        self.programs.append(program)
        self.writer.processes.append(
            SynthProcess(
                pid=program.pid,
                parent_pid=parent.pid if parent else 4,
                name=image.rpartition("\\")[2],
                image_path=image,
                command_line=line,
                user=f"{on.computer}\\{on.user}",
                integrity=on.integrity,
                version=version,
                start_time=self.clock,
                parent=parent.index if parent else None,
                is_64bit=is_64bit,
            )
        )
        program.load(image, version=version, timestamp=timestamp, size=size)
        for name in SYSTEM_DLLS:
            program.load(f"C:\\Windows\\System32\\{name}")
        return program

    def record(
        self, thread: Thread, op: str, path: str, result: str, stack: list[int], after: float, detail: dict[str, Any]
    ) -> None:
        event = SynthEvent(thread.program.index, thread.tid, op, path, result, detail, stack=stack)
        if op.startswith(("TCP ", "UDP ")):  # Procmon attributes network events to the process only
            # Windows records these two while the program is still in the call, and the others later.
            event = replace(event, tid=0, stack=stack if op in ("UDP Send", "TCP Disconnect") else ())
        if self._waiting is not None:
            self._waiting.append((thread, event, after))
        else:
            self._write(event, after)

    def _write(self, event: SynthEvent, after: float) -> None:
        self.clock += int(after * SECOND * self.random.uniform(0.5, 1.5))
        event.time = self.clock
        self.writer.events.append(event)

    @contextmanager
    def parallel(self) -> Iterator[None]:
        """Interleave what different threads do at random. Each thread keeps its own order."""
        self._waiting = []
        yield
        lanes: dict[int, list[tuple[SynthEvent, float]]] = {}
        for thread, event, after in self._waiting:
            lanes.setdefault(thread.tid, []).append((event, after))
        self._waiting = None
        while lanes:
            tid = self.random.choice([tid for tid, lane in lanes.items() for _ in lane])
            self._write(*lanes[tid].pop(0))
            if not lanes[tid]:
                del lanes[tid]

    def wait(self, seconds: float) -> None:
        """Let time pass while other processes go on working, so that the log ends later."""
        self.clock += int(seconds * SECOND)
        self.desktop.main.do("RegOpenKey", "HKCU\\Software\\Desktop", at=None)

    def to_bytes(self) -> bytes:
        self.writer.processes = [
            replace(process, modules=tuple(program.modules.values()))
            for process, program in zip(self.writer.processes, self.programs)
        ]
        return self.writer.to_bytes()

    def save(self, folder: Path) -> Path:
        path = folder / self.label
        path.write_bytes(self.to_bytes())
        return path

    def save_csv(self, folder: Path, *, without: Sequence[str] = ()) -> Path:
        """Export like Procmon does. The text of the Detail column comes from procmon-parser."""
        path = folder / f"{Path(self.label).stem}.csv"
        rows = [event.get_compatible_csv_info() for event in PMLStreamReader(io.BytesIO(self.to_bytes()))]
        names = [column for column in rows[0] if str(column) not in without]
        with path.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
            writer.writerow(map(str, names))
            writer.writerows([row[name] for name in names] for row in rows)
        return path


Script = Callable[..., None]


def play(
    script: Script, seed: int, *, on: Machine = PC, begin: int = MORNING, label: str = "", **options: Any
) -> Capture:
    """Record one run: `script(capture, **options)` does the work."""
    capture = Capture(seed, on=on, begin=begin, label=label)
    script(capture, **options)
    return capture


def runs(script: Script, count: int = 3, *, first: int = 1, **options: Any) -> list[Capture]:
    """Record the same program several times. Only what the seed decides differs."""
    return [play(script, seed, **options) for seed in range(first, first + count)]


def script(*steps: Sequence[Any], status: int | None = 0, **start: Any) -> Script:
    """A program whose main thread performs the given steps and exits.

    A step is (operation, path), then a result if it is not SUCCESS, then a dict with further
    arguments of Thread.do(). With `status=None` the program is still running at the end.
    """

    def run(log: Capture) -> None:
        app = log.start(**start)
        for operation, path, *rest in steps:
            result = next((item for item in rest if isinstance(item, str)), "SUCCESS")
            options = next((item for item in rest if isinstance(item, dict)), {})
            app.main.do(operation, path, result, **options)
        if status is not None:
            app.exit(status)

    return run


def reads(count: int, name: str = "part") -> list[tuple[str, str]]:
    """Ordinary work that is the same in every run."""
    return [("ReadFile", rf"C:\Acme\{name}{number}.bin") for number in range(count)]
