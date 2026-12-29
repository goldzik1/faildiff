"""Put faildiff and a Python for it into one ZIP file, for Windows computers without Python.

    python scripts/portable.py dist/faildiff-0.1.0-py3-none-any.whl

The ZIP file is written next to the package. Python is the "embeddable package" of python.org. Its programs and
libraries stay as they are, with the signatures of the Python Software Foundation. This needs Windows and pip.
"""

from __future__ import annotations

import hashlib
import io
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

PYTHON = "3.14.11"
SHA256 = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"
URL = f"https://www.python.org/ftp/python/{PYTHON}/python-{PYTHON}-embed-amd64.zip"

# After Ctrl+C cmd.exe asks "Terminate batch job (Y/N)?". The goto fails and ends the batch file first, so none is left.
_START = '@(goto) 2>nul & "%~dp0python\\python.exe" -m faildiff %*\n'
_README = f"""\
faildiff for Windows, with Python {PYTHON}. Nothing has to be installed.

Open a console in this folder and type:

    .\\faildiff demo

To use it from everywhere, add this folder to PATH. The documentation is at https://github.com/goldzik1/faildiff

lib       faildiff and the two packages that it needs, procmon-parser and construct. Each has its licence in its
          folder "dist-info".
python    The embeddable package of https://www.python.org, see LICENSE.txt there. Only python*._pth was changed, so
          that Python finds the folder lib.
"""


def download() -> bytes:
    with urllib.request.urlopen(URL, timeout=60) as answer:
        data: bytes = answer.read()
    return checked(data)


def checked(data: bytes) -> bytes:
    if (found := hashlib.sha256(data).hexdigest()) != SHA256:
        raise SystemExit(f"{URL} has the SHA-256 {found}, but {SHA256} is expected.")
    return data


def lay_out(python: bytes, folder: Path) -> None:
    """Everything but the folder lib."""
    folder.mkdir()
    (folder / "faildiff.cmd").write_text(_START, "ascii")
    (folder / "README.txt").write_text(_README, "ascii")
    with zipfile.ZipFile(io.BytesIO(python)) as archive:
        archive.extractall(folder / "python")
    [search_path] = (folder / "python").glob("python*._pth")
    search_path.write_text(f"{search_path.stem}.zip\n.\n..\\lib\n", "ascii")


def install(package: Path, folder: Path) -> None:
    lib = folder / "lib"
    pip = "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-compile", "--target"
    subprocess.run([sys.executable, *pip, lib, package], check=True)
    shutil.rmtree(lib / "bin")  # starts the Python that runs this script
    for file in lib.glob("*.dist-info/direct_url.json"):  # where the package was on this computer
        file.unlink()
    compileall = "-m", "compileall", "-q", "--invalidation-mode", "checked-hash"  # unpacking changes the times of files
    subprocess.run([folder / "python" / "python.exe", *compileall, lib], check=True)


def main(package: Path) -> Path:
    name = "-".join([*package.name.split("-")[:2], "windows"])  # faildiff-0.1.0-windows
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary, name)
        lay_out(download(), folder)
        install(package, folder)
        return Path(shutil.make_archive(str(package.with_name(name)), "zip", temporary, name))


if __name__ == "__main__":
    print(main(Path(sys.argv[1]).resolve()))
