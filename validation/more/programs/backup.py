"""Packs the letters beside it into an archive in the folder for temporary files.

Its log is the mistake. It lies beside the program, and below C:\\Program Files only an administrator may write.
"""

from __future__ import annotations

import logging
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    logging.basicConfig(filename=HERE / "backup.log", format="%(asctime)s %(message)s", level=logging.INFO)
    letters = sorted((HERE / "letters").iterdir())
    logging.info("%d letters", len(letters))
    target = Path(tempfile.gettempdir()) / "FaildiffTest-letters.zip"
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for letter in letters:
            archive.write(letter, letter.name)
    logging.info("%d bytes in %s", target.stat().st_size, target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
