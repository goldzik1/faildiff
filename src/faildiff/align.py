"""Align two event sequences on anchors.

Tokens that occur exactly once in both windows are anchors. The longest increasing
subsequence of anchors splits the problem, and each gap is solved the same way.
A gap without anchors (a polling loop, say) is walked with a small exact LCS that
slides along it. The cost grows linearly with length, never with its square.
"""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from collections.abc import Sequence

Pair = tuple[int, int]

_MAX_LCS_CELLS = 16384
_WINDOW = 48
_MAX_DEPTH = 24


def align(a: Sequence[int], b: Sequence[int]) -> list[Pair]:
    """Return index pairs (i, j) with a[i] == b[j], strictly increasing in both."""
    shared = set(a) & set(b)
    at_a = [i for i, token in enumerate(a) if token in shared]
    at_b = [j for j, token in enumerate(b) if token in shared]
    pairs = _align([a[i] for i in at_a], [b[j] for j in at_b])
    return [(at_a[i], at_b[j]) for i, j in pairs]


def _align(a: Sequence[int], b: Sequence[int]) -> list[Pair]:
    pairs: list[Pair] = []
    todo = [(0, len(a), 0, len(b), 0)]
    while todo:
        a_lo, a_hi, b_lo, b_hi, depth = todo.pop()
        while a_lo < a_hi and b_lo < b_hi and a[a_lo] == b[b_lo]:
            pairs.append((a_lo, b_lo))
            a_lo += 1
            b_lo += 1
        while a_lo < a_hi and b_lo < b_hi and a[a_hi - 1] == b[b_hi - 1]:
            a_hi -= 1
            b_hi -= 1
            pairs.append((a_hi, b_hi))
        if a_lo == a_hi or b_lo == b_hi:
            continue
        if (a_hi - a_lo) * (b_hi - b_lo) <= _MAX_LCS_CELLS:
            pairs.extend(_exact(a, a_lo, a_hi, b, b_lo, b_hi))
            continue
        anchors = _anchors(a, a_lo, a_hi, b, b_lo, b_hi) if depth < _MAX_DEPTH else []
        if not anchors:
            pairs.extend(_slide(a, a_lo, a_hi, b, b_lo, b_hi))
            continue
        for i, j in anchors:
            pairs.append((i, j))
            todo.append((a_lo, i, b_lo, j, depth + 1))
            a_lo, b_lo = i + 1, j + 1
        todo.append((a_lo, a_hi, b_lo, b_hi, depth + 1))
    pairs.sort()
    return pairs


def _anchors(a: Sequence[int], a_lo: int, a_hi: int, b: Sequence[int], b_lo: int, b_hi: int) -> list[Pair]:
    count_a = Counter(a[a_lo:a_hi])
    count_b = Counter(b[b_lo:b_hi])
    place_b = {b[j]: j for j in range(b_lo, b_hi) if count_b[b[j]] == 1}
    common = [(i, place_b[a[i]]) for i in range(a_lo, a_hi) if count_a[a[i]] == 1 and a[i] in place_b]
    return longest_increasing(common)


def longest_increasing(pairs: Sequence[Pair]) -> list[Pair]:
    """Longest subsequence of pairs, already sorted by i, whose j also increases."""
    tails: list[int] = []
    tail_at: list[int] = []
    previous = [-1] * len(pairs)
    for index, (_, j) in enumerate(pairs):
        slot = bisect_left(tails, j)
        if slot == len(tails):
            tails.append(j)
            tail_at.append(index)
        else:
            tails[slot] = j
            tail_at[slot] = index
        previous[index] = tail_at[slot - 1] if slot else -1
    chain: list[Pair] = []
    index = tail_at[-1] if tail_at else -1
    while index >= 0:
        chain.append(pairs[index])
        index = previous[index]
    chain.reverse()
    return chain


def _exact(a: Sequence[int], a_lo: int, a_hi: int, b: Sequence[int], b_lo: int, b_hi: int) -> list[Pair]:
    """Longest common subsequence of two short windows.

    The usual table with one number per row: a bit is 0 where the length grows by one from one
    column to the next (Hyyrö, "Bit-parallel LCS-length computation revisited", 2004). Both
    sequences are read from the end, so the pairs can be collected from the start.
    """
    rows, cols = a_hi - a_lo, b_hi - b_lo
    places: dict[int, int] = {}
    for bit, token in enumerate(reversed(b[b_lo:b_hi])):
        places[token] = places.get(token, 0) | 1 << bit
    everything = (1 << cols) - 1
    table = [everything] * (rows + 1)
    for i in range(rows - 1, -1, -1):
        below = table[i + 1]
        found = below & places.get(a[a_lo + i], 0)
        table[i] = (below + found | below - found) & everything
    pairs: list[Pair] = []
    j, left = 0, cols - table[0].bit_count()  # `left` pairs are still to come
    for i in range(rows):
        if not left:
            break
        token = a[a_lo + i]
        if token != b[b_lo + j]:
            ahead = cols - j
            if ahead - (table[i + 1] & (1 << ahead) - 1).bit_count() == left:
                continue  # as many without this row
            while token != b[b_lo + j]:
                j += 1
        pairs.append((a_lo + i, b_lo + j))
        j, left = j + 1, left - 1
    return pairs


def _slide(a: Sequence[int], a_lo: int, a_hi: int, b: Sequence[int], b_lo: int, b_hi: int) -> list[Pair]:
    pairs: list[Pair] = []
    half = _WINDOW // 2
    i, j = a_lo, b_lo
    while i < a_hi and j < b_hi:
        if a[i] == b[j]:
            pairs.append((i, j))
            i += 1
            j += 1
            continue
        i_end, j_end = min(i + _WINDOW, a_hi), min(j + _WINDOW, b_hi)
        block = _exact(a, i, i_end, b, j, j_end)
        if i_end < a_hi or j_end < b_hi:
            # The far half of a window is cut off from what follows it, so it is solved again.
            block = [pair for pair in block if pair[0] < i + half and pair[1] < j + half] or block[:1]
        if block:
            pairs.extend(block)
            i, j = block[-1][0] + 1, block[-1][1] + 1
        else:
            i += half
            j += half
    return pairs
