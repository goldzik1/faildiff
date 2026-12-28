"""The anchor alignment against an exact solution, and its cost."""

from __future__ import annotations

import random
from itertools import pairwise
from time import perf_counter

import pytest

from faildiff.align import align, longest_increasing


def exact_length(a: list[int], b: list[int]) -> int:
    """Length of the longest common subsequence by the textbook method, quadratic."""
    row = [0] * (len(b) + 1)
    for x in a:
        previous = 0
        for j, y in enumerate(b):
            row[j + 1], previous = (previous + 1 if x == y else max(row[j + 1], row[j])), row[j + 1]
    return row[-1]


def check(a: list[int], b: list[int]) -> list[tuple[int, int]]:
    pairs = align(a, b)
    assert all(a[i] == b[j] for i, j in pairs)
    assert all(i < k and j < m for (i, j), (k, m) in pairwise(pairs))
    return pairs


@pytest.mark.parametrize("alphabet", [2, 5, 50, 1000])
def test_short_sequences_are_solved_exactly(alphabet: int) -> None:
    source = random.Random(alphabet)
    for _ in range(100):
        a, b = ([source.randrange(alphabet) for _ in range(source.randrange(60))] for _ in range(2))
        assert len(check(a, b)) == exact_length(a, b)


@pytest.mark.parametrize("noise", [0.01, 0.1, 0.3])
def test_long_sequences_come_close(noise: float) -> None:
    """Edited copies of one sequence, half of it a loop without anything unique."""
    source = random.Random(7)
    original = [*range(400), *([-1, -2, -3] * 150), *range(400, 800)]

    def edited() -> list[int]:
        kept = [token for token in original if source.random() > noise]
        return [
            new
            for token in kept
            for new in ([token, source.randrange(10**6, 10**7)] if source.random() < noise else [token])
        ]

    a, b = edited(), edited()
    assert len(check(a, b)) >= 0.95 * exact_length(a, b)


def test_edges() -> None:
    assert align([], [1, 2]) == []
    assert align([1, 2], [3, 4]) == []
    assert align([1, 2, 3], [1, 2, 3]) == [(0, 0), (1, 1), (2, 2)]
    assert longest_increasing([]) == []
    assert longest_increasing([(0, 5), (1, 1), (2, 2), (3, 0), (4, 3)]) == [(1, 1), (2, 2), (4, 3)]


@pytest.mark.parametrize("kind", ["distinct", "loop", "reversed", "random"])
def test_cost_grows_with_the_length_not_with_its_square(kind: str) -> None:
    """Four times the length may take about four times as long, never sixteen times."""

    def seconds(length: int) -> float:
        source = random.Random(3)
        a = {
            "distinct": list(range(length)),
            "loop": [1, 2, 3, 4] * (length // 4),
            "reversed": list(range(length)),
            "random": [source.randrange(20) for _ in range(length)],
        }[kind]
        b = a[::-1] if kind == "reversed" else [token for token in a if source.random() > 0.02]
        best = float("inf")
        for _ in range(3):
            start = perf_counter()
            align(a, b)
            best = min(best, perf_counter() - start)
        return best

    assert seconds(32_000) < 9 * seconds(8_000) + 0.05
