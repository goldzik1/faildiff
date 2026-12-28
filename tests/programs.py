"""An imaginary program with several threads and deliberate noise. Nothing here was recorded."""

from __future__ import annotations

import uuid
from pathlib import Path

from synth import Capture, Thread, play

SETTINGS = r"C:\Acme\settings.json"
LICENSE = r"HKCU\Software\Acme\LicenseServer"
ENGINE = "engine.dll"
SEARCH_ORDER = (r"C:\Acme", r"C:\Windows\System32", r"C:\Windows\System", r"C:\Windows", r"C:\Tools\bin")


def acme(log: Capture, *, failure: str = "", jobs: int = 24) -> None:
    """Read settings and licence, load a DLL, work through a queue with four threads, show a window.

    `failure` is "registry", "config" or "dll". The noise is random temporary names, a new
    GUID, a file per process ID, and a queue whose jobs land on another thread every time.
    """
    app = log.start()
    main = app.main
    main.do("CreateFile", rf"C:\ProgramData\Acme\lock-{app.pid}", at=0x1100, Disposition="Create", OpenResult="Created")

    main.do("CreateFile", SETTINGS, "ACCESS DENIED" if failure == "config" else "SUCCESS", at=0x1200)
    if failure == "config":
        return _give_up(main, 5)
    main.do("ReadFile", SETTINGS, at=0x1240, Length=812).do("CloseFile", SETTINGS, at=0x1260)

    main.do("RegOpenKey", r"HKCU\Software\Acme", at=0x1300)
    if failure == "registry":
        main.do("RegQueryValue", LICENSE, "NAME NOT FOUND", at=0x1340)
        return _give_up(main, 3)
    main.do("RegQueryValue", LICENSE, at=0x1340, Type="REG_SZ", Data="licence.example")

    if failure == "dll":
        for folder in SEARCH_ORDER:
            main.do("CreateFile", rf"{folder}\{ENGINE}", "NAME NOT FOUND", at=0x1400)
        return _give_up(main, 126)
    engine = app.load(rf"C:\Acme\{ENGINE}", version="1.4", timestamp=0x65000000)
    main.do("CreateFile", engine.path, at=0x1400).do("CloseFile", engine.path, at=0x1400)
    main.do("Load Image", engine.path, at=0x1400, Image_Base=engine.base, Image_Size=engine.size)

    session = rf"{log.machine.temp}\{{{uuid.UUID(int=log.random.getrandbits(128))}}}"
    main.do("CreateFile", session, at=0x1500, Disposition="Create", OpenResult="Created")
    workers = [app.thread(at=0x1600) for _ in range(4)]
    with log.parallel():
        for job in range(jobs):
            _job(log.random.choice(workers), log, session, job)
        for view in range(8):
            main.do("CreateFile", rf"C:\Acme\views\{view}.xml", at=0x1700)
            main.do("ReadFile", rf"C:\Acme\views\{view}.xml", at=0x1740, Length=2048)
    main.do("RegSetValue", r"HKCU\Software\Acme\LastRun", at=0x1800, Type="REG_DWORD", Data=log.random.getrandbits(31))
    app.exit()
    return None


def _job(worker: Thread, log: Capture, session: str, number: int) -> None:
    source = rf"C:\Acme\data\part{number}.bin"
    scratch = rf"{log.machine.temp}\acm{log.random.getrandbits(16):X}.tmp"
    worker.do("CreateFile", source, at=0x2100).do("ReadFile", source, at=0x2140, Length=65536)
    worker.do("CreateFile", scratch, at=0x2200, Disposition="Create", OpenResult="Created")
    worker.do("WriteFile", scratch, at=0x2240, Length=65536)
    worker.do("WriteFile", rf"{session}\result{number}.dat", at=0x2300, Length=100)


def _give_up(main: Thread, status: int) -> None:
    main.do("CreateFile", r"C:\Acme\error.log", at=0x4000, Disposition="OpenIf", OpenResult="Created")
    main.do("WriteFile", r"C:\Acme\error.log", at=0x4040, Length=80)
    main.program.exit(status)


def record_example(folder: Path) -> list[Path]:
    """Three good runs and a bad one, for trying faildiff without Process Monitor. They go into data/synthetic."""
    logs = [play(acme, seed, label=f"good{number}.pml") for number, seed in enumerate((1, 3, 4), 1)]
    logs.append(play(acme, 2, label="bad1.pml", failure="registry"))
    return [log.save(folder) for log in logs]


if __name__ == "__main__":
    target = Path(__file__).parent / "data" / "synthetic"
    target.mkdir(parents=True, exist_ok=True)
    print(*record_example(target), sep="\n")
