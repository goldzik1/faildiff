"""Stand-in for the two programs of Process Monitor, to test the recording script without them.

It answers like their documentation says (version 4.21) and writes a SYNTHETIC log in place of a
recording. It cannot show that the script works with the real programs.

Its folder has a file "log.pml", the log that it hands out. Each call adds a line to "calls.txt".
"trouble.json" can say for the name of a log how often a command fails, for example
{"good1.pml": {"session start": 1}}, and with "loss" how often events are lost. -1 means always. With
"silence" it does not say whether events are lost.
"""

from __future__ import annotations

import json
import shutil
import sys
import time
from collections.abc import Sequence
from pathlib import Path

SESSION = "0123456789abcdef0123456789abcdef"
_UNFINISHED = b"PML_" + bytes(932)  # the header of a log before it is closed


def main(folder: Path, arguments: Sequence[str]) -> int:
    _note(folder, " ".join(arguments))
    return _console(folder, arguments) if arguments[0] == "session" else _window(folder, arguments)


def _note(folder: Path, call: str) -> None:
    """Two calls can come at the same time, and on Windows one of them could overwrite the line of the other."""
    lock = folder / "calls.lock"
    deadline = time.monotonic() + 10  # a call that was killed can have left the lock behind
    while time.monotonic() < deadline:
        try:
            lock.mkdir()
            break
        except OSError:  # it exists, or is just being deleted
            time.sleep(0.01)
    with (folder / "calls.txt").open("a", encoding="utf-8") as calls:
        calls.write(f"{call}\n")
    lock.rmdir()


def _console(folder: Path, arguments: Sequence[str]) -> int:
    """procmonc64.exe: each call does one thing, prints JSON and ends."""
    command = " ".join(arguments[:2])
    options = dict(zip(arguments[2::2], arguments[3::2]))
    target = folder / "output.txt"
    if command == "session start":
        target.write_text(options["--output"], "utf-8")
    elif options["--session"] != SESSION:
        return _fail("PMON_NOT_FOUND", 3)
    output = Path(target.read_text("utf-8"))
    trouble = _trouble(folder, output.name, command)
    if trouble.get(command):
        if command == "session stop":  # there is nothing to stop, because the recording is over already
            _finish(folder, output)
        return _fail("PMON_INTERNAL_ERROR", 10)
    data = {"state": "completed", "loss_detected": None if trouble.get("silence") else bool(trouble.get("loss"))}
    if command == "session start":
        output.write_bytes(_UNFINISHED)
        data["state"] = "starting"
    elif command == "session status":
        asked = folder / "asked.txt"
        data["state"] = "recording" if asked.exists() else "starting"
        asked.touch()
    elif command == "session stop":
        _finish(folder, output)
    print(json.dumps({"version": 1, "ok": True, "command": command, "data": data, "meta": {"session_id": SESSION}}))
    return 0


def _trouble(folder: Path, log: str, command: str) -> dict[str, int]:
    """What goes wrong now, and one time less is left of it."""
    file = folder / "trouble.json"
    plan: dict[str, dict[str, int]] = json.loads(file.read_text("utf-8")) if file.exists() else {}
    now = dict(plan.get(log, {}))
    for name in (command, "loss") if command == "session results" else (command,):
        if now.get(name, 0) > 0:
            plan[log][name] -= 1
            file.write_text(json.dumps(plan), "utf-8")
    return now


def _fail(name: str, status: int) -> int:
    print(json.dumps({"version": 1, "ok": False, "error": {"id": name, "retryable": False}}), file=sys.stderr)
    return status


def _window(folder: Path, arguments: Sequence[str]) -> int:
    """Procmon64.exe: the first call goes on until another one ends it."""
    stop, target = folder / "stop.txt", folder / "output.txt"
    if "/BackingFile" in arguments:
        output = Path(arguments[arguments.index("/BackingFile") + 1])
        time.sleep(0.2)
        output.write_bytes(_UNFINISHED)
        target.write_text(str(output), "utf-8")
        _wait_for(stop)
        time.sleep(0.2)
        _write_in_parts(folder / "log.pml", output)
    elif "/WaitForIdle" in arguments:
        _wait_for(target)
    elif "/Terminate" in arguments:
        stop.touch()
    return 0


def _finish(folder: Path, output: Path) -> None:
    log = folder / "log.pml"
    if log.exists():
        shutil.copyfile(log, output)


def _write_in_parts(log: Path, output: Path) -> None:
    """The header comes last, and each part opens the file again. That is not known of the real one. But if a reader is
    in the way only once, the log stays unfinished, so a test notices it."""
    data = log.read_bytes()
    size = len(data) // 200 + 1
    for start in reversed(range(0, len(data), size)):
        with output.open("r+b") as file:
            file.seek(start)
            file.write(data[start : start + size])


def _wait_for(path: Path) -> None:
    """At most a minute, so that a failed test leaves no process behind."""
    deadline = time.monotonic() + 60
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2:]))
