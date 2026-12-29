"""Patterns for invented names, checked against the generators that programs really use."""

from __future__ import annotations

import random
import re
import string
from collections.abc import Callable

import pytest

from conftest import quickly
from faildiff.names import NamePatterns, places_in_tree, tree_of

LOWER, UPPER, DIGITS = string.ascii_lowercase, string.ascii_uppercase, string.digits
Generator = Callable[[random.Random], str]


def pick(characters: str, count: int) -> Generator:
    return lambda source: "".join(source.choices(characters, k=count))


def around(before: str, middle: Generator, after: str = "") -> Generator:
    return lambda source: f"{before}{middle(source)}{after}"


GENERATORS: dict[str, Generator] = {
    "GetTempFileName": around("abc", lambda r: f"{r.randrange(1, 1 << 16):X}", ".tmp"),
    "GetRandomFileName": around("", lambda r: pick(LOWER + "012345", 8)(r) + "." + pick(LOWER + "012345", 3)(r)),
    "NSIS plugin folder": around("ns", lambda r: f"{r.choice(LOWER)}{r.randrange(1 << 16):04X}", ".tmp"),
    "Inno Setup": around("is-", pick(UPPER + DIGITS, 5), ".tmp"),
    "Windows Installer": around("MSI", lambda r: f"{r.randrange(1 << 16):04X}", ".tmp"),
    "OLE compound file": around("~DF", lambda r: f"{r.getrandbits(64):016X}", ".TMP"),
    "Python": around("tmp", pick(LOWER + DIGITS + "_", 8)),
    "Python with suffix": around("tmp", pick(LOWER + DIGITS + "_", 8), ".json"),
    "PyInstaller": around("_MEI", lambda r: str(r.randrange(10000, 999999))),
    "Go": around("build", lambda r: str(r.randrange(10**8, 10**10))),
    "Rust": around(".tmp", pick(LOWER + UPPER + DIGITS, 6)),
    "Chromium": around("scoped_dir", lambda r: f"{r.randrange(1000, 30000)}_{r.randrange(10**8, 10**9)}"),
    "Squirrel": around("", pick(DIGITS + "abcdef", 40), ".nupkg"),
    "random program": around("", pick(LOWER, 8), ".exe"),
}


def learn(generator: Generator, seed: int, runs: int = 3) -> tuple[NamePatterns, random.Random]:
    source = random.Random(seed)
    folders = [[rf"<temp>\{generator(source).lower()}", r"<temp>\constant.txt"] for _ in range(runs)]
    return NamePatterns(folders), source


@pytest.mark.parametrize("name", GENERATORS)
def test_next_random_name_fits_the_pattern(name: str) -> None:
    """Learn from three runs, then try the name that a fourth one invents. 1000 times."""
    misses = 0
    for seed in range(1000):
        patterns, source = learn(GENERATORS[name], seed)
        path = rf"<temp>\{GENERATORS[name](source).lower()}"
        misses += patterns(path) == path
        misses += patterns(r"<temp>\constant.txt") != r"<temp>\constant.txt"
    assert misses <= 20


@pytest.mark.parametrize("name", GENERATORS)
def test_ordinary_names_do_not_fit(name: str) -> None:
    """Names that programs really use, in the same directory. A pattern that takes them hides a new file."""
    ordinary = ("update.exe", "config.json", "payload.dll", "acme.log", "unins000.dat", "data1.cab", "readme.txt")
    swallowed = 0
    for seed in range(200):
        patterns, _ = learn(GENERATORS[name], seed)
        swallowed += sum(patterns(rf"<temp>\{file}") != rf"<temp>\{file}" for file in ordinary)
    assert swallowed == 0


def test_nothing_is_learned_from_one_run_or_from_equal_names() -> None:
    assert NamePatterns([[r"a\x1", r"a\x2"]]).learned == []
    assert NamePatterns([[r"a\x1"], [r"a\x1"], [r"a\x1"]]).learned == []


def test_letters_need_three_good_runs() -> None:
    """Two words of equal length are no evidence for a random name."""
    assert NamePatterns([[r"a\orange.exe"], [r"a\banana.exe"]]).learned == []
    assert NamePatterns([[r"a\orange.exe"], [r"a\banana.exe"], [r"a\cherry.exe"]]).learned == [r"a\*.exe"]


def test_folder_and_everything_below_it_are_merged() -> None:
    runs = [
        [rf"<temp>\is-{name}.tmp\{file}" for file in ("setup.exe", "unzip.dll", f"part-{part}.dat")]
        for name, part in (("k3f9a", 401), ("7qz1b", 77))
    ]
    patterns = NamePatterns(runs)
    assert patterns(r"<temp>\is-m8n2c.tmp\setup.exe") == r"<temp>\is-*.tmp\setup.exe"
    assert patterns(r"<temp>\is-m8n2c.tmp\part-9.dat") == r"<temp>\is-*.tmp\part-*.dat"
    assert patterns(r"<temp>\is-m8n2c.tmp\virus.exe") == r"<temp>\is-*.tmp\virus.exe"


def test_fixed_parts_of_a_name_stay() -> None:
    patterns = NamePatterns([[r"c\app-1234-main.log"], [r"c\app-87-main.log"], [r"c\app-90210-main.log"]])
    assert patterns(r"c\app-5-main.log") == r"c\app-*-main.log"
    assert patterns(r"c\app-5-crash.log") == r"c\app-5-crash.log"


@pytest.mark.parametrize(("mark", "number"), [("<n>", "812"), ("<id>", "c221893"), ("<id>", "<n>")])
def test_number_next_to_a_random_part(mark: str, number: str) -> None:
    """The number is another one in every run as well, so the count of its digits means nothing."""
    patterns = NamePatterns([[rf"c\{mark}_{name}.tmp"] for name in ("k3f9ab", "7qz1bc", "m4p7tx")])
    assert patterns(rf"c\{number}_p0w4rt.tmp") == rf"c\{mark}_*.tmp"
    assert patterns(r"c\word_p0w4rt.tmp") == r"c\word_p0w4rt.tmp"


def test_name_that_fits_two_patterns() -> None:
    """The one that says more about it counts."""
    runs = [
        ["cache-1a2b.tmp", "k3f9a-5e6f.tmp"],
        ["cache-2b3c.tmp", "z81xq-6f7a.tmp"],
        ["cache-3c4d.tmp", "m4p7t-7a8b.tmp"],
    ]
    patterns = NamePatterns(runs)
    assert patterns.learned == ["cache-*.tmp", "*-*.tmp"]
    assert [patterns(name) for name in ("cache-4d5e.tmp", "w5r8y-4d5e.tmp")] == patterns.learned


def test_number_with_fewer_digits_in_thousands_of_names() -> None:
    """Every name has two numbers that mean something and one that is another one in every run."""
    names = [rf"c:\cache\tile-{x}-{y}-" for x in range(150) for y in range(150)]
    with quickly(25):
        patterns = NamePatterns([[f"{name}<n>.png" for name in names]] * 3)
        assert [patterns(f"{name}812.png") for name in names] == [f"{name}<n>.png" for name in names]


@pytest.mark.parametrize("number", ["812", "81234", "0"])
def test_number_in_an_invented_name_can_have_fewer_digits(number: str) -> None:
    patterns = NamePatterns([["job-<n>-k3f9a.tmp"], ["job-<n>-z81xq.tmp"], ["job-<n>-m4p7t.tmp"]])
    assert patterns.learned == ["job-<n>-*.tmp"]
    name = f"job-{number}-w5r8y.tmp"
    assert patterns(name) == (name if number == "0" else "job-<n>-*.tmp")


@pytest.mark.parametrize(
    "form",
    [
        r"{random}\file{number}.bin",
        "item{number}-{random}.tmp",
        "{random}-item{number}.obj",
        "lib-{random}-item{number}.tmp",
        "tmp{random}-item{number}.txt",
    ],
)
def test_thousands_of_invented_names_in_one_folder(form: str) -> None:
    """A build does that. Trying every name with every folder or with every pattern would take far too long."""
    source = random.Random(1)
    runs = [[form.format(random=f"{source.getrandbits(32):08x}", number=n) for n in range(6000)] for _ in range(4)]
    with quickly(15):
        patterns = NamePatterns(runs[:3])
        assert [patterns(path) for path in runs[3]] == [form.format(random="*", number=n) for n in range(6000)]


def test_very_deep_and_very_long_paths() -> None:
    deep = "\\".join(["x"] * 5000)
    patterns = NamePatterns([[deep, "a" * 100_000 + "1"], [deep, "a" * 100_000 + "2"]])
    assert patterns(deep) == deep
    assert re.fullmatch(r"\*|a+\*|a+3", patterns("a" * 100_000 + "3"))


def test_very_long_names_that_begin_in_different_ways() -> None:
    names = [f"q{letter}{'k' * 900_000}1234.tmp" for letter in "abcd"]
    with quickly(10):
        patterns = NamePatterns([[name] for name in names[:3]])
        assert patterns(names[3]) == patterns.learned[0] == "*.tmp"


@pytest.mark.parametrize("path", [r"c:\acme\a.txt", r"\\server\share\a.txt", "a.txt", "\\".join("x" * 60), "a\\" * 48])
def test_places_that_the_tree_of_names_knows(path: str) -> None:
    known, todo = set(), [("", tree_of([path]))]
    while todo:
        above, tree = todo.pop()
        known |= {above + name for name in tree}
        todo += [(f"{above}{name}\\", below) for name, below in tree.items()]
    assert set(places_in_tree(path)) == known
    assert next(places_in_tree(path)) == path


def test_name_with_many_numbers() -> None:
    """Each number fits two parts of the pattern. Trying every combination would never end."""
    source = random.Random(1)
    names = ["-".join(str(source.randrange(1000)) for _ in range(40)) for _ in range(4)]
    with quickly(25):
        patterns = NamePatterns([[f"{name}.tmp"] for name in names[:3]])
        assert patterns(f"{names[3]}-other.tmp") == f"{names[3]}-other.tmp"
