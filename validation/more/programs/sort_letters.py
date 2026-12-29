"""Copies letters into one folder for each month, with several threads.

It has a common mistake. Between the question whether a folder exists and the attempt to create it, another
thread can have created it. This happens only now and then, and nothing outside of the program is broken.
"""

from __future__ import annotations

import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

THREADS = 4
LONGEST_PAUSE = 0.02  # seconds, in place of a server that would have to be asked about each letter


def copy_letter(letter: Path) -> int:
    text = letter.read_text("utf-8")
    month = text.partition("\n")[0]
    time.sleep(random.uniform(0, LONGEST_PAUSE))
    folder = os.path.join("sorted", month)  # noqa: PTH118 (the mistake looks like this in many programs)
    if not os.path.isdir(folder):  # noqa: PTH112
        os.mkdir(folder)  # noqa: PTH102
    Path(folder, letter.name).write_text(text, "utf-8")
    return len(text)


def main() -> int:
    Path("sorted").mkdir()
    letters = sorted(Path("letters").iterdir())
    with ThreadPoolExecutor(THREADS) as threads:
        sizes = list(threads.map(copy_letter, letters))
    print(f"{len(sizes)} letters with {sum(sizes)} characters")
    return 0


if __name__ == "__main__":
    sys.exit(main())
