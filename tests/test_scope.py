"""Choosing processes. A log can hold thousands of them, with command lines that somebody made up."""

from __future__ import annotations

from time import perf_counter

import pytest

from faildiff.model import Process
from faildiff.scope import Selection, matches, select


@pytest.mark.parametrize(
    ("pattern", "is_match"),
    [
        ("app [1]", True),
        ("APP [1].EXE", True),
        ("app [?].exe", True),
        (r"c:\acme*", True),
        ("*--safe*", True),
        ("*--safe", False),
        ("app 1.exe", False),
        ("app", False),
    ],
)
def test_pattern_fits_the_whole_name_or_command_line(pattern: str, is_match: bool) -> None:
    line = r'"C:\Acme\app [1].exe" --safe --open "a.txt"'
    process = Process(pid=4, name="app [1].exe", image_path=r"C:\Acme\app [1].exe", command_line=line)
    assert matches(process, [pattern]) is is_match


def test_starts_of_the_program() -> None:
    """In order of time. A program that starts itself again counts once, even if the log lists the child first."""
    processes = [Process(pid=4, name="app.exe", start_time=time) for time in (3, 5, 1, 9)]
    processes[0].parent = 2
    assert select(processes, Selection(("app.exe",))).targets == [2, 1, 3]


def test_wildcards_on_a_long_command_line() -> None:
    process = Process(pid=4, name="app.exe", command_line="--open file " * 2700)
    start = perf_counter()
    assert not matches(process, ["*--open*file*--safe*"])
    assert perf_counter() - start < 1


def test_long_chain_of_processes() -> None:
    """Each starts the next one, and the last one starts the program again and again."""
    chain = [Process(pid=4, name="other.exe", parent=number - 1 if number else None) for number in range(12_000)]
    starts = [Process(pid=4, name="app.exe", parent=len(chain) - 1) for _ in range(12_000)]
    start = perf_counter()
    assert len(select([*chain, *starts], Selection(("app.exe",))).targets) == len(starts)
    assert perf_counter() - start < 2
