"""The ZIP file for computers without Python. CI makes the real one and runs it."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import venv
import zipfile
from pathlib import Path

import pytest

import portable

_PROGRAM = """
import sys, time
print("ready", flush=True)
try:
    time.sleep(60)
except KeyboardInterrupt:
    sys.exit(f"interrupted {sys.argv[1:]}")
"""
_KEY = """
import ctypes, signal, subprocess, sys
ctypes.windll.kernel32.SetConsoleCtrlHandler(None, False)  # a shell can have told its programs to ignore Ctrl+C
signal.signal(signal.SIGINT, lambda *_: None)  # all programs of a console get it, and this one has to go on
with open("CONIN$") as keyboard:
    child = subprocess.Popen(sys.argv[1:], stdin=keyboard, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
child.stdout.readline()
ctypes.windll.kernel32.GenerateConsoleCtrlEvent(0, 0)
print(*child.communicate(timeout=20), child.returncode)
"""


def embeddable() -> bytes:
    """What the script relies on in the package of python.org."""
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("python.exe", "a signed program")
        archive.writestr(
            "python314._pth", "python314.zip\n.\n\n# Uncomment to run site.main() automatically\n#import site\n"
        )
    return data.getvalue()


def test_python_finds_faildiff_and_nothing_else_has_changed(tmp_path: Path) -> None:
    portable.lay_out(embeddable(), tmp_path / "faildiff")
    files = {file.relative_to(tmp_path / "faildiff").as_posix() for file in tmp_path.rglob("*") if file.is_file()}
    assert files == {"README.txt", "faildiff.cmd", "python/python.exe", "python/python314._pth"}
    assert (tmp_path / "faildiff/python/python.exe").read_text() == "a signed program"
    assert (tmp_path / "faildiff/python/python314._pth").read_text() == "python314.zip\n.\n..\\lib\n"


@pytest.mark.skipif(sys.platform != "win32", reason="the ZIP file is for Windows")
def test_ctrl_c_ends_the_program_without_a_question(tmp_path: Path) -> None:
    """A batch file that is interrupted asks whether to go on, and waits for an answer."""
    folder = tmp_path / "with a blank"
    portable.lay_out(embeddable(), folder)
    (folder / "faildiff.py").write_text(_PROGRAM)
    venv.create(folder / "python")
    shutil.copy(folder / "python/Scripts/python.exe", folder / "python/python.exe")
    done = subprocess.run(
        [sys.executable, "-c", _KEY, folder / "faildiff.cmd", "demo", "two words"],
        # Python 3.14 and newer warn at the start that python.exe is in another folder than usual.
        env=os.environ | {"PYTHONPATH": str(folder), "PYTHONWARNINGS": "ignore"},
        creationflags=subprocess.CREATE_NO_WINDOW,
        capture_output=True,
        text=True,
    )
    assert done.stdout.split("\n")[0] == "interrupted ['demo', 'two words']", done.stderr
    assert done.stdout.split()[-1] == "1"


def test_another_python_than_the_expected_one_is_refused() -> None:
    with pytest.raises(SystemExit, match="has the SHA-256"):
        portable.checked(embeddable())
