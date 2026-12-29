"""The ZIP file for computers without Python. CI makes the real one and runs it."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

import portable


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


def test_another_python_than_the_expected_one_is_refused() -> None:
    with pytest.raises(SystemExit, match="has the SHA-256"):
        portable.checked(embeddable())
