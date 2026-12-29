"""The documentation must not promise anything that the code does not do."""

from __future__ import annotations

import re
import tomllib
from dataclasses import fields
from pathlib import Path

import pytest

from faildiff import __version__
from faildiff.cli import ISSUES, main
from faildiff.compare import Fold
from faildiff.conditions import Condition
from faildiff.differences import FieldChange, Weight
from faildiff.ranking import (
    AGREEMENT,
    FAR,
    HIGH,
    MAX_DIVERGENCE,
    MAX_EARLY,
    MAX_UNREST,
    OWN_CODE,
    OWN_REQUEST,
    POINTS,
    VISIBLE_EFFECT,
)
from faildiff.report.content import BadRun, Found, Item, NoiseSummary, Report, RunEnd, Search, Side, Split
from faildiff.report.context import Line
from faildiff.report.find import Verdict
from faildiff.timeline import CAUTION
from notes import notes_of
from programs import record_example

ROOT = Path(__file__).parents[1]
README = (ROOT / "README.md").read_text("utf-8")
RECORDING = (ROOT / "docs" / "recording.md").read_text("utf-8")
SCORING = (ROOT / "docs" / "scoring.md").read_text("utf-8")
JSON = (ROOT / "docs" / "json.md").read_text("utf-8")
EXAMPLE = ROOT / "src" / "faildiff" / "demo"


def test_example_in_the_readme_is_what_the_tool_prints(capsys: pytest.CaptureFixture[str]) -> None:
    good, bad = str(EXAMPLE / "good*.pml"), str(EXAMPLE / "bad1.pml")
    assert main(["compare", "--good", good, "--bad", bad, "--process", "app.exe"]) == 1
    example = re.search(r"```text\n(.*?)```", README, re.DOTALL)
    assert example
    assert capsys.readouterr().out.startswith(example[1])


def test_version_is_the_same_everywhere() -> None:
    """The names of the files of a release contain it. The changelog begins with it, unless a new section is in work."""
    named = re.findall(r"faildiff-([\d.]+\d)|/v([\d.]+\d)", README)
    assert {file or tag for file, tag in named} == {__version__}
    sections = re.findall(r"^## (\S+)", (ROOT / "CHANGELOG.md").read_text("utf-8"), re.MULTILINE)
    assert __version__ in sections[:2]


def test_notes_of_a_release_have_whole_paragraphs() -> None:
    """The page of a release shows every line break. The code must stay as it is."""
    new = "One long\nline.\n\n```console\na\nb\n```\n\n- first\n  item\n- second"
    text = f"# Changelog\n\n## 2.0 (now)\n\n{new}\n\n## 1.0\n\nOld.\n"
    assert notes_of("2.0", text) == "One long line.\n\n```console\na\nb\n```\n\n- first item\n- second"
    assert (notes_of("1.0", text), notes_of("3.0", text)) == ("Old.", "")
    assert notes_of(__version__, (ROOT / "CHANGELOG.md").read_text("utf-8"))


def test_example_logs_are_the_synthetic_ones(tmp_path: Path) -> None:
    """Nobody can replace them with a real log without breaking this test."""
    written = {path.name: path.read_bytes() for path in record_example(tmp_path)}
    assert written == {path.name: path.read_bytes() for path in EXAMPLE.iterdir()}


def test_every_command_and_every_option_is_described(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PYTHON_COLORS", "0")  # Python 3.14 colours the help when FORCE_COLOR is set

    def help_of(*command: str) -> str:
        with pytest.raises(SystemExit):
            main([*command, "--help"])
        return capsys.readouterr().out

    listed = re.search(r"\{([a-z,]+)\}", help_of())
    assert listed
    commands = listed[1].split(",")
    assert {command for command in commands if f"faildiff {command}" not in README} == set()
    options = {option for command in commands for option in re.findall(r"--[a-z-]+", help_of(command))}
    assert options - {"--help"} == set(re.findall(r"`(--[a-z-]+)`", README + RECORDING))


@pytest.mark.parametrize("name", ["README.md", "CONTRIBUTING.md", "docs", "validation"])
def test_links_lead_somewhere(name: str) -> None:
    """Links to files of this repository and to headings in them."""
    found = [ROOT / name] if name.endswith(".md") else (ROOT / name).glob("**/*.md")
    pages = [page for page in found if "build" not in page.relative_to(ROOT).parts]
    assert pages
    for page in pages:
        text = re.sub(r"^```.*?^```", "", page.read_text("utf-8"), flags=re.MULTILINE | re.DOTALL)
        links = re.findall(r'\]\(([^)\s]+)\)|(?:src|srcset)="([^"]+)"', text)
        for link in (one or other for one, other in links):
            if link.startswith("https://"):
                continue
            file, _, heading = link.partition("#")
            target = (page.parent / file) if file else page
            assert target.exists(), f"{link} in {page.name}"
            if heading:
                titles = re.findall(r"^#+ (.+)$", target.read_text("utf-8"), re.MULTILINE)
                known = {re.sub(r"[^\w\- ]", "", title).lower().replace(" ", "-") for title in titles}
                assert heading in known, f"{link} in {page.name}"


def test_every_field_of_the_json_report_is_described() -> None:
    def described(title: str) -> list[str]:
        section = JSON.partition(f"\n## {title}\n")[2].partition("\n## ")[0]
        return re.findall(r"\w+", "".join(re.findall(r"^\| (`.*?) \|", section, re.MULTILINE)))

    for title, kind in (
        ("Report", Report),
        ("Difference", Item),
        ("Event", Side),
        ("Where the runs diverge", Split),
        ("What became of a path", Found),
    ):
        assert set(described(title)) - {"format"} == {field.name for field in fields(kind)}, title
    for part in RunEnd, BadRun, NoiseSummary, Fold, Condition, FieldChange, Line, Search:
        assert {field.name for field in fields(part)} <= set(re.findall(r"`(\w+)`", JSON)), part
    assert described("Verdicts") == [verdict.value for verdict in Verdict]  # in the same order


def test_program_package_and_readme_give_the_same_address() -> None:
    clone = re.search(r"git clone (\S+)", README)
    assert clone
    assert f"{clone[1]}/issues" == ISSUES
    assert f"({ISSUES})" in README
    package = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    changelog = f"{clone[1]}/blob/main/CHANGELOG.md"
    assert package["urls"] == {"Changelog": changelog, "Repository": clone[1], "Issues": ISSUES}


def test_points_in_the_documentation_are_the_points_in_the_code() -> None:
    table = {name: int(points) for points, name in re.findall(r"^\| (\d+) \| ([a-z_]+) \|", SCORING, re.MULTILINE)}
    assert table == {weight.value: points for weight, points in POINTS.items()}
    others = re.findall(r"^\| ([-\d]+(?: to \d+)?) \| [A-Z]", SCORING, re.MULTILINE)
    assert others == [str(AGREEMENT), str(OWN_REQUEST), str(OWN_CODE), f"0 to {MAX_EARLY}", f"{MAX_UNREST} to 0"]
    assert f"### What follows from it: 0 to {MAX_DIVERGENCE}" in SCORING
    assert f"At least {HIGH} points" in SCORING
    highest = max(POINTS.values()) + AGREEMENT + OWN_REQUEST + MAX_EARLY
    assert f"reaches at most {highest}." in SCORING
    assert highest + MAX_DIVERGENCE == 100
    text = " ".join(SCORING.split())
    assert f"fewer than {VISIBLE_EFFECT} points for what follows from it" in text
    assert f"the highest such value in the whole run plus {CAUTION}," in text
    assert f"in one go, and add {CAUTION}. A bad run that loses or adds more than {FAR} times that number" in text


def test_weights_are_ordered_by_their_points() -> None:
    """When one operation differs in several ways, the first of them in this order is reported."""
    points = [POINTS[weight] for weight in Weight]
    assert points == sorted(points, reverse=True)
