"""The report for issues and chats. All logs are SYNTHETIC."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from conftest import Lab
from faildiff import __version__
from faildiff.cli import main
from faildiff.report.content import Report
from faildiff.report.markdown import render_markdown
from faildiff.report.terminal import render_terminal, safe
from synth import play, reads, runs, script

TARGET = r"C:\Acme\db.sqlite"
GOOD = script(*reads(8, "before"), ("CreateFile", TARGET), *reads(8, "after"))


def outside_of_code(text: str) -> str:
    """What a reader of Markdown interprets. A block ends at its own fence, code in a line at its own delimiter."""
    text = re.sub(r"^(`{3,})(\w+)\n.*?^\1$", r"[\2]", text, flags=re.MULTILINE | re.DOTALL)
    return re.sub(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)", "[code]", text)


def frame(blocks: str, runs: str = "3 good runs with 1 bad run") -> str:
    return f"""\
**[code]**

{blocks}<details>
<summary>The whole report</summary>

[text]

</details>

[faildiff](https://github.com/goldzik1/faildiff) {__version__} compared {runs} of [code]. \
It shows a correlation, not a proven reason.
"""


def denied(lab: Lab, target: str = TARGET) -> Report:
    good = script(*reads(8, "before"), ("CreateFile", target), *reads(8, "after"))
    bad = script(*reads(8, "before"), ("CreateFile", target, "ACCESS DENIED"), status=5)
    return lab.compare(runs(good), play(bad, 9))


def test_headline_and_listing_come_before_the_folded_report(lab: Lab) -> None:
    report = denied(lab)
    text, whole = render_markdown(report), render_terminal(report)
    assert outside_of_code(text) == frame("[diff]\n\n")
    assert text.startswith(f"**`{report.headline}`**\n\n```diff\n--- run1.pml  PID ")
    assert f"\n```text\n{whole}```\n" in text
    listing = text[text.index("```diff\n") + 8 : text.index("```\n\n<details>")]
    assert f"! CreateFile  {TARGET}  SUCCESS -> ACCESS DENIED   <<<\n" in listing
    assert listing in whole


def test_names_from_a_log_stay_inside_the_code(lab: Lab) -> None:
    """GitHub would link, notify, fold or draw what it finds outside of it."""
    for name in (
        "```\n</details><img src=x>",
        "`````",
        "a` @everyone #1 **b** `",
        "~~~",
        "https://example.org/`x`",
        "<!--",
    ):
        report = denied(lab, rf"C:\Acme\{name}")
        text = render_markdown(report)
        assert outside_of_code(text) == frame("[diff]\n\n"), name
        assert safe(rf"C:\Acme\{name}") in text


def test_without_a_significant_difference_there_is_no_listing(lab: Lab) -> None:
    """A listing right below "No difference found" would look like one."""
    assert outside_of_code(render_markdown(lab.compare(runs(GOOD), play(GOOD, 9)))) == frame("")


def test_every_bad_run_with_a_difference_of_its_own(lab: Lab) -> None:
    """The headline names none of them, so there is nothing that a listing could belong to."""
    other = r"C:\Acme\other.db"
    good = script(*reads(10), ("CreateFile", TARGET), ("CreateFile", other), *reads(12, "after"))
    first = script(*reads(10), ("CreateFile", TARGET, "ACCESS DENIED"), status=1)
    second = script(*reads(10), ("CreateFile", TARGET), ("CreateFile", other, "ACCESS DENIED"), status=1)
    report = lab.compare(runs(good), [play(first, 8), play(second, 9)])
    assert report.items
    assert report.bad_runs_differ
    assert outside_of_code(render_markdown(report)) == frame("", "3 good runs with 2 bad runs")


def test_option(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "report.md"
    assert main(["demo", "--markdown", str(target)]) == 0
    report = capsys.readouterr().out.partition("\n\n")[2]
    text = target.read_text("utf-8")
    assert text.startswith(f"**`{report.splitlines()[0]}`**\n\n```diff\n")
    assert f"```text\n{report}```\n" in text
