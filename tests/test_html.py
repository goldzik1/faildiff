"""The report as a web page: what it says, what it may do, and that no log can change that. All logs are SYNTHETIC."""

from __future__ import annotations

import dataclasses
import errno
import json
import re
from base64 import b64encode
from collections.abc import Iterator
from hashlib import sha256
from html.parser import HTMLParser
from itertools import pairwise
from pathlib import Path
from time import process_time
from typing import Any

import pytest

from conftest import Lab
from faildiff.cli import main
from faildiff.report.content import Item, Report
from faildiff.report.html import render_html
from faildiff.report.terminal import render_terminal, safe
from programs import SETTINGS, acme
from synth import VM, Capture, Script, play, reads, runs, script

FILE = r"C:\Acme\a.db"
OTHER = r"C:\Acme\b.db"
MODE = r"HKCU\Software\Acme\Mode"
WORK = reads(25, "work")

INLINE = frozenset({"a", "b", "code", "small", "span"})
WITHOUT_END = frozenset({"input", "meta"})
UNSEEN = frozenset({"script", "style", "title"})

# Tags, quotes, entities, a comment, and characters that control, turn around, cannot be seen or cannot be written.
EVIL = str.maketrans(
    {
        "a": "a</code></pre></summary></details></td></tr></table></section></main><script>alert(1)</script>",
        "e": "e\"'><img src=x onerror=alert(1)>&lt;&#60;&amp;<!--",
        "o": "o\x1b[2J\r\n\x00\u202e\u2066\u200b\u3164\ufe0f\ud800]]>",
        "S": "S</style></script></title><style>*{display:none}</style>",
    }
)
CONSTANTS = frozenset({"kind", "confidence", "mark", "verdict"})  # faildiff writes them, and decides by them


class Page(HTMLParser):
    """What a browser finds in the page."""

    def __init__(self, html: str):
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.inside: dict[str, list[str]] = {}  # name of an element -> what is in each of them, without the tags
        self._open: list[tuple[str, int]] = []
        self._read: list[str] = []
        self.feed(html)
        self.close()
        assert self._open == []

    def text(self, element: str = "body") -> str:
        return flat(self.inside[element][0])

    def values(self, attribute: str) -> list[str | None]:
        return [attributes[attribute] for _, attributes in self.tags if attribute in attributes]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        if tag not in INLINE:
            self._read.append(" ")
        if tag not in WITHOUT_END:
            self._open.append((tag, len(self._read)))

    def handle_endtag(self, tag: str) -> None:
        name, start = self._open.pop()
        assert name == tag
        self.tags.append((f"/{tag}", {}))
        self.inside.setdefault(tag, []).append("".join(self._read[start:]))
        if tag in UNSEEN:
            del self._read[start:]
        if tag not in INLINE:
            self._read.append(" ")

    def handle_data(self, data: str) -> None:
        self._read.append(data)

    def handle_comment(self, data: str) -> None:
        self.tags.append(("comment", {}))


def flat(text: str) -> str:
    return " ".join(text.split())


def hostile(value: Any, name: str = "") -> Any:
    """The same report with something evil in every text. Texts that are equal stay equal."""
    if isinstance(value, str):
        return value if name in CONSTANTS or value == "Result" else value.translate(EVIL)
    if isinstance(value, (list, tuple)):
        return type(value)(map(hostile, value))
    if isinstance(value, dict):
        return {key: hostile(entry) for key, entry in value.items()}
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        names = [field.name for field in dataclasses.fields(value)]
        return dataclasses.replace(value, **{name: hostile(getattr(value, name), name) for name in names})
    return value


def denied(path: str) -> tuple[str, str, str]:
    return ("CreateFile", path, "ACCESS DENIED")


def mode(data: str) -> tuple[object, ...]:
    return ("RegQueryValue", MODE, {"Type": "REG_SZ", "Data": data})


def moves(log: Capture, *, result: str = "SUCCESS", at: int = 0x1100) -> None:
    """The file has another name in every run, and another place in the code can ask for it."""
    path = rf"{log.machine.temp}\acm{log.random.getrandbits(16):04X}.tmp"
    script(*reads(8), ("CreateFile", path, result, {"at": at}), *reads(8, "after"))(log)


def lists(count: int, value: str) -> Script:
    """Thirteen variables and the names in a folder."""
    names = [f"{letter}.txt" for letter in "abcdefgh"[:count]]
    variables = {f"ACME_{letter}": value for letter in "ABCDEFGHIJKLM"}
    listing = ("QueryDirectory", r"C:\Acme\*", {"names": names})
    return script(*reads(8), listing, *reads(8, "after"), environment=variables, arguments=f"--mode {value}")


def invents(log: Capture) -> None:
    """Every run writes a file with a name that follows no pattern. Windows takes a note about the last run."""
    words = {"run1": "orange", "run2": "two words", "run3": "fig-tree", "run9": "melon_9"}
    note = ("CreateFile", r"C:\Windows\appcompat\Programs\Amcache.hve", {"at": None})
    invented = ("CreateFile", rf"C:\Acme\cache\{words[log.label[:4]]}.bin", {"at": 0x1700})
    script(*([note] if log.label == "run9.pml" else []), *reads(10), invented)(log)


def many(log: Capture, *, result: str = "SUCCESS") -> None:
    script(*[("RegOpenKey", rf"HKLM\Software\Acme\{number}", result) for number in range(30)])(log)


def suite(log: Capture, *, fails: bool = False) -> None:
    """The helper reads another setting. The program may not open a file, and a good run has that with another one."""
    parent = log.start()
    for path, is_open in ((FILE, not fails), (OTHER, log.label != "run2.pml")):
        parent.main.do("CreateFile", path, "SUCCESS" if is_open else "ACCESS DENIED")
    helper = log.start(r"C:\Acme\helper.exe", by=parent)
    helper.main.do("RegQueryValue", MODE, Type="REG_SZ", Data="slow" if fails else "fast")
    for operation, path in [] if fails else reads(9):
        helper.main.do(operation, path)
    parent.exit(int(fails))


def starts(log: Capture, *, fails: bool = False) -> None:
    """Windows does not start the helper, and the program gives up."""
    helper, parent = r"C:\Acme\helper.exe", log.start()
    for operation, path in reads(8):
        parent.main.do(operation, path)
    if fails:
        parent.main.do("Process Create", helper, "ACCESS DENIED", at=0x1900, PID=0, Command_line=f'"{helper}"')
        return
    child = log.start(helper, by=parent)
    for operation, path in reads(15, "child"):
        child.main.do(operation, path)
    child.exit()


@pytest.fixture(scope="module")
def reports(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Report]:
    """Several kinds of reports. Together they have every sentence that a report can have."""
    lab = Lab(tmp_path_factory.mktemp("logs"))
    good = lab.save(runs(acme))
    step, without = script(*reads(8), ("CreateFile", FILE), *WORK), script(*reads(8), *WORK)
    twice = [script(*reads(8), ("CreateFile", FILE), last, *WORK) for last in (("CreateFile", FILE), denied(FILE))]
    both = script(*reads(9), ("CreateFile", FILE), ("CreateFile", OTHER), *WORK)
    first = script(*reads(9), denied(FILE), status=1)
    second = script(*reads(9), ("CreateFile", FILE), denied(OTHER), status=1)
    late = script(("CreateFile", FILE), *reads(30), ("RegOpenKey", MODE), *WORK)
    early = script(denied(FILE), *reads(30), ("RegOpenKey", MODE, "BUFFER OVERFLOW"), denied(OTHER))
    csv = lab.save([play(step, 1), play(first, 9)], csv=True, without=["TID"])
    return {
        "registry": lab.compare(good, play(acme, 9, failure="registry")),
        "config": lab.compare(good, play(acme, 9, failure="config")),
        "dll": lab.compare(good, play(acme, 9, failure="dll")),
        "searches": lab.compare(good, play(acme, 9, failure="dll"), find=["engine", "acm", "lock-", "nowhere"]),
        "nothing": lab.compare(good, play(acme, 9)),
        "another computer": lab.compare(good, play(acme, 9, on=VM, failure="config")),
        "missing": lab.compare(runs(step), play(without, 9)),
        "new": lab.compare(runs(without), play(step, 9)),
        "twice": lab.compare(runs(twice[0]), play(twice[1], 9)),
        "values": lab.compare(runs(script(mode("on"), mode("fast"))), play(script(mode("on"), mode("slow")), 9)),
        "another file": lab.compare(runs(moves), play(moves, 9, result="ACCESS DENIED", at=0x1200)),
        "lists": lab.compare(runs(lists(8, "on")), play(lists(2, "off"), 9)),
        "many": lab.compare(runs(many), play(many, 9, result="ACCESS DENIED"), top=12),
        "names": lab.compare(runs(invents), play(invents, 9)),
        "two programs": lab.compare(runs(suite), play(suite, 9, fails=True)),
        "helper": lab.compare(runs(starts), play(starts, 9, fails=True)),
        "parting": lab.compare(runs(late), play(early, 9)),
        "no reason": lab.compare(runs(without), play(script(*reads(8), status=None), 9)),
        "same failure": lab.compare(good, [play(acme, seed, failure="dll") for seed in (8, 9)]),
        "own failures": lab.compare(runs(both), [play(first, 8), play(second, 9)]),
        "nothing shared": lab.compare(runs(both), [play(first, 7), play(second, 8), play(both, 9)]),
        "one good run": lab.compare(csv[:1], csv[1]),
        "good run cut short": lab.compare([play(step, 1), play(step, 2), play(script(*reads(3)), 3)], play(first, 9)),
        "search in a helper": lab.compare(runs(suite), play(suite, 9, fails=True), find=[MODE]),
    }


def said(report: Report) -> Iterator[str]:
    """What the terminal says, line by line. Where the page has a table, each cell comes by itself."""
    is_table = False
    for line in render_terminal(report).splitlines():
        if is_table and line:
            line = re.sub(r"(, | and |\.\.\. and )\d+ more\b", "", line)  # the page leaves nothing out
            yield from re.split(r"^  Called, \w+ |  +(?:->  |\[|\(both: )?|; |: |, | <- |[\])]$", line)
        else:
            yield line
            is_table = bool(re.match(r"[A-Z_]+  score |The runs were not made", line))


def test_page_says_what_the_terminal_says(reports: dict[str, Report]) -> None:
    for name, report in reports.items():
        text = Page(render_html(report)).text()
        assert [line for line in map(flat, said(report)) if line not in text] == [], name


def test_these_reports_have_every_sentence_of_the_terminal(reports: dict[str, Report]) -> None:
    """Otherwise the test above could not find what is missing."""
    everything = "".join(map(render_terminal, reports.values()))
    for part in (
        "Path, good", "Called, good", "Start, good", "Not found in", "(both: ", " or SUCCESS", "Next to it", " more\n",
        "Where the runs diverge\n", "Where the runs diverge (in ", "(nothing)", "called from ", "No changed answer",
        "Later differences", "Other differences", "  (in app.exe, ", " next to it)", "in the same way)", "Not listed: ",
        "Each bad run compared by itself", "The rest is about", ": no difference\n", "The runs were not made",
        "as if it were bad", "Not possible with one", "Operations that vary", "Differences that only some",
        "Differences in records", "Names that change", "New names from code", "Warnings\n", "(other data)",
        "(here only in the ", "What became of ", "compared as ", "not at all", "No operation that faildiff compares",
    ):  # fmt: skip
        assert part in everything


def test_nothing_in_a_log_changes_the_page(reports: dict[str, Report]) -> None:
    """The elements, their attributes, the style and the script stay the same, whatever the names in a log are."""
    for name, report in reports.items():
        evil = hostile(report)
        html = render_html(evil)
        page, original = Page(html), Page(render_html(report))
        assert page.tags == original.tags, name
        assert all(page.inside[part] == original.inside[part] for part in ("style", "script"))
        assert [character for character in html if not character.isprintable() and character != "\n"] == []
        assert not {"\u3164", "\ufe0f"} & set(html)
        assert flat(safe(evil.headline)) in page.text("h1")
        assert flat(safe(evil.program)) in page.text("title")


def test_names_with_tags_in_a_real_log(lab: Lab) -> None:
    """A file cannot have such a name, but a value of the registry and a command line can."""
    evil = "HKCU\\Software\\</code></h1><script>alert('1')</script>&lt;b&gt;\x1b[2J\u202e"
    steps = [("RegQueryValue", evil, result) for result in ("SUCCESS", "NAME NOT FOUND")]
    good, bad = (script(*reads(8), step, *WORK, arguments='"</pre><img src=x>"') for step in steps)
    page = Page(render_html(lab.compare(runs(good), play(bad, 9))))
    names = [tag for tag, _ in page.tags]
    assert (names.count("script"), names.count("h1"), "img" in names) == (1, 1, False)
    assert rf"{safe(evil)} returns NAME NOT FOUND" in page.text("h1")
    assert '"</pre><img src=x>"' in page.text()


def test_name_of_a_process_looks_like_recorded_text(reports: dict[str, Report]) -> None:
    """Also where it stands for a path that the operation does not have."""
    item = next(item for item in reports["helper"].items if not item.path)
    assert f"{item.operation} of {item.process} never happens" in item.summary
    assert f"{item.operation} of {item.process}" in Page(render_html(reports["helper"])).inside["code"]


def test_page_loads_nothing(reports: dict[str, Report]) -> None:
    """The browser accepts the one style and the one script and refuses everything else. The page asks for no more."""
    page = Page(render_html(reports["many"]))
    names, style, script = [tag for tag, _ in page.tags], page.inside["style"][0], page.inside["script"][0]
    hashes = (b64encode(sha256(text.encode()).digest()).decode() for text in (style, script))
    policy = "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; base-uri 'none'; form-action 'none'"
    metas = [attributes for tag, attributes in page.tags if tag == "meta"]
    assert metas[1] == {"http-equiv": "Content-Security-Policy", "content": policy.format(*hashes)}
    assert (names.count("style"), names.count("script")) == (1, 1)
    assert names.index("title") < names.index("style")  # and all meta elements come before both
    assert not {"link", "img", "iframe", "object", "embed", "form", "base"} & set(names)
    attributes = {name for _, attributes in page.tags for name in attributes}
    assert not {"src", "srcset", "style", "action", "ping"} & attributes
    assert not [name for name in attributes if name.startswith("on")]
    assert not re.search(r"url\(|@import|://|\bimport\b|fetch|XMLHttpRequest|WebSocket|sendBeacon", style + script)


def test_page_can_be_read_without_eyes_and_mouse(reports: dict[str, Report]) -> None:
    """Landmarks, headings in order, a name for each control, and links that lead somewhere."""
    for name, report in reports.items():
        page = Page(render_html(report))
        tags = [tag for tag, _ in page.tags]
        assert page.values("lang") == ["en"]
        assert [tags.count(landmark) for landmark in ("header", "main", "footer")] == [1, 1, 1]
        levels = [int(tag[1]) for tag in tags if re.fullmatch("h[1-6]", tag)]
        assert (levels[0], levels.count(1)) == (1, 1)
        assert all(below <= above + 1 for above, below in pairwise(levels)), name
        ids = page.values("id")
        assert len(ids) == len(set(ids))
        assert {f"#{place}" for place in ids} >= {*page.values("href")}
        assert {*page.values("for")} <= {*ids}


def test_long_page_names_what_is_far_down(reports: dict[str, Report]) -> None:
    """On a terminal the warnings are the last thing to be seen. On a page nobody would scroll to them."""
    header = Page(render_html(reports["another computer"])).text("header")
    assert "The runs were not made under the same conditions" in header
    assert f"Warnings ({len(reports['another computer'].warnings)})" in header
    quiet = dataclasses.replace(reports["registry"], warnings=[])
    assert "See also" not in Page(render_html(quiet)).text("header")


def details(item: Item) -> Iterator[str]:
    """What has to be there for one difference."""
    yield item.process
    yield item.operation
    for side in (item.good, item.bad):
        if side:
            yield f"{side.run} row {side.row}"
            yield f"PID {side.pid}, TID {side.tid}"
            yield from (side.time, side.path, *side.called_from)
    yield from item.searched
    yield from (f"{item.points[name]:+} {reason}" for name, reason in item.reasons.items())
    yield from (f"{line.mark} {line.operation} {line.path}".strip() for line in item.context)


def test_every_difference_can_be_opened(reports: dict[str, Report]) -> None:
    """The first one is open from the start. A line of the list opens to the same details, without a script."""
    for name in ("dll", "many", "two programs"):
        report = reports[name]
        page = Page(render_html(report))
        assert [text for text in details(report.items[0]) if text not in page.text("section")] == []
        lines = [flat(text) for text in page.inside["details"]]
        for item in report.items[1:]:
            (line,) = (text for text in lines if re.match(rf"[-+!] #{item.number} {item.score} ", text))
            assert [text for text in details(item) if text not in line] == []


def test_sides_share_a_cell_unless_they_differ(reports: dict[str, Report]) -> None:
    alike, other = (reports[name].items[0] for name in ("registry", "another file"))
    assert alike.good and other.good and other.bad
    text = Page(render_html(reports["registry"])).text("section")
    assert f"Path {alike.path} Called from (innermost first) {' '.join(alike.good.called_from)} --- " in text
    text = Page(render_html(reports["another file"])).text("section")
    assert f"Path {other.good.path} {other.bad.path} Called from " in text
    assert f"(innermost first) {' '.join([*other.good.called_from, *other.bad.called_from])} --- " in text


def test_listing_names_only_a_thread_that_its_lines_come_from(lab: Lab, reports: dict[str, Report]) -> None:
    """Where the runs diverge, the good run connects to a server. Such an event has no thread, so both threads count."""

    def app(log: Capture, *, fails: bool = False) -> None:
        process = log.start()
        loader = process.thread()
        for number, (operation, path) in enumerate(reads(30)):
            (loader if number > 25 else process.main).do(operation, path)
        if fails:
            process.main.do("CreateFile", r"C:\Acme\error.log")
        else:
            process.main.do("TCP Connect", "192.0.2.10:50123 -> 203.0.113.7:443")
            for operation, path in WORK:
                process.main.do(operation, path)
        process.exit()

    several = lab.compare(runs(app), play(app, 9, fails=True))
    for report, is_one_thread in ((several, False), (reports["parting"], True)):
        split = report.split
        assert split and split.instead and split.instead.tid and not split.is_shown_above
        good, bad = split.only_in_good, split.last_common_bad
        assert bad
        first = f"--- {good.run} PID {good.pid}" + (f", TID {good.tid}" if good.tid else "")
        second = f"+++ {report.bad[0]}" + (f" PID {bad.pid}, TID {bad.tid}" if is_one_thread else "")
        assert flat(Page(render_html(report)).inside["caption"][1]) == f"{first} {second}"


def test_paper_shows_what_nobody_can_open_there(reports: dict[str, Report]) -> None:
    """Browsers print the lines of this class as if they were open. That leaves out what is rated low."""
    first, *rest = reports["registry"].items
    ratings = ("high", "medium", "unrated", "low")
    items = [first, *(dataclasses.replace(item, confidence=rating) for item, rating in zip(rest, ratings))]
    page = Page(render_html(dataclasses.replace(reports["registry"], items=items)))
    classes = [attributes.get("class") for tag, attributes in page.tags if tag == "details"]
    assert classes == ["matters", "matters", "matters", None]
    assert ".matters::details-content" in page.inside["style"][0].partition("@media print")[2]


def test_each_bad_run_can_be_opened(reports: dict[str, Report]) -> None:
    """The terminal has only a line for each of them, and says to compare it by itself for more."""
    report = reports["own failures"]
    opened = Page(render_html(report)).inside["details"]
    for run, text in zip(report.bad_runs, opened):
        assert run.item
        assert flat(text).startswith(f"{run.run}: score {run.item.score}, ")
        assert [part for part in details(run.item) if part not in flat(text)] == []
        assert "Seen in 3 of 3 runs 1 of 1 runs" in flat(text)
    second = dataclasses.replace(report.bad_runs[1], item=reports["missing"].items[0])
    page = Page(render_html(dataclasses.replace(report, bad_runs=[second])))
    assert f" +++ {second.run} " in flat(page.inside["details"][0])  # it has no event that could tell its name


def test_lists_that_the_terminal_cuts_are_complete(reports: dict[str, Report]) -> None:
    text = Page(render_html(reports["lists"])).text()
    assert "Entries c.txt d.txt e.txt f.txt g.txt h.txt (none)" in text
    assert "Environment variable ACME_M on off" in text
    names = [f"{number}.tmp" for number in range(9)]
    noise = dataclasses.replace(reports["names"].noise, learned_names=names)
    text = Page(render_html(dataclasses.replace(reports["names"], noise=noise))).text()
    assert "learned as patterns: 0.tmp, 1.tmp, 2.tmp, 3.tmp and 5 more " + " ".join(names) in text


def test_name_of_digits_is_not_taken_for_a_number(reports: dict[str, Report]) -> None:
    """It is recorded text like every other name, and has to look like it."""
    noise = dataclasses.replace(reports["names"].noise, learned_names=["2024"])
    page = Page(render_html(dataclasses.replace(reports["names"], noise=noise)))
    assert "2024" in page.inside["code"]


def test_controls_are_only_there_when_they_work(reports: dict[str, Report]) -> None:
    """They need a script, so they are hidden until it runs. A list of a few lines does not need them."""
    page = Page(render_html(reports["many"]))
    controls = [attributes for tag, attributes in page.tags if tag in ("input", "button")]
    assert len(controls) == 3
    (tools,) = (attributes for _, attributes in page.tags if "hidden" in attributes)
    assert tools["id"] == "tools"
    assert not {"input", "button"} & {tag for tag, _ in Page(render_html(reports["dll"])).tags}
    used = re.findall(r'getElementById\("(\w+)"\)', page.inside["script"][0])
    assert {*used} == {tools["id"], *(control["id"] for control in controls)}


def test_page_with_a_thousand_differences(reports: dict[str, Report]) -> None:
    report = reports["dll"]
    more = [dataclasses.replace(report.items[0], number=number) for number in range(2, 1001)]
    start = process_time()
    html = render_html(dataclasses.replace(report, items=[report.items[0], *more]))
    assert process_time() - start < 1
    assert len(Page(html).inside["details"]) == 999


def test_text_does_not_promise_too_much(reports: dict[str, Report]) -> None:
    """faildiff finds differences. Which of them made the program fail, a log does not say."""
    for report in reports.values():
        page = Page(render_html(report))
        assert not re.search(r"\bcauses?\b", page.text(), re.IGNORECASE)
        assert "a correlation, not a proven reason" in page.text("footer")
        assert "read it before you share it" in page.text("footer")


@pytest.fixture
def command(tmp_path: Path) -> list[str]:
    good, bad = (list(map(str, Lab(tmp_path).save(logs))) for logs in (runs(acme), [play(acme, 9, failure="config")]))
    return ["compare", "--good", *good, "--bad", *bad, "--process", "app.exe"]


def test_page_and_json_beside_the_terminal(
    command: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(command) == 1
    shown = capsys.readouterr().out
    page, data = tmp_path / "report.html", tmp_path / "report.json"
    assert main([*command, "--html", str(page), "--json", str(data)]) == 1
    assert capsys.readouterr().out == shown
    headline = json.loads(data.read_text("utf-8"))["headline"]
    assert Page(page.read_text("utf-8")).text("h1") == headline == shown.splitlines()[0]
    assert SETTINGS in headline


def test_policy_fits_the_bytes_of_the_file(command: list[str], tmp_path: Path) -> None:
    """Also on Windows, where a text file gets other line ends. A browser would undo that, other programs do not."""
    target = tmp_path / "report.html"
    main([*command, "--html", str(target)])
    content = target.read_bytes()
    for name in (b"style", b"script"):
        part = content.partition(b"<%b>" % name)[2].partition(b"</%b>" % name)[0]
        assert b"%b-src 'sha256-%b'" % (name, b64encode(sha256(part).digest())) in content


def test_redacted_page(command: list[str], tmp_path: Path) -> None:
    target = tmp_path / "report.html"
    main([*command, "--redact", "--html", str(target)])
    assert not re.search("kim|SYNTH-PC", target.read_text("utf-8"))


def test_mistakes_in_the_name_of_the_page(
    command: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log, target, nowhere = tmp_path / "run1.pml", tmp_path / "report", tmp_path / "new" / "report"
    content, detour = log.read_bytes(), tmp_path / ".." / tmp_path.name / "report"
    for options, message in (
        (["--html", str(log)], f"--html would overwrite the log {log}"),
        (["--html", str(tmp_path)], f"--html needs the name of a file, but {tmp_path} is a folder"),
        (["--html", str(nowhere)], f"--html: the folder {nowhere.parent} does not exist"),
        (["--html", str(target), "--json", str(detour)], f"--html and --json name the same file, {detour}"),
    ):
        assert main([*command, *options]) == 2
        output = capsys.readouterr()
        assert (output.out, output.err) == ("", f"faildiff: {message}\n")
    assert log.read_bytes() == content
    assert not target.exists()


@pytest.mark.parametrize("lost", [("html",), ("html", "json")], ids=["the page", "both"])
def test_report_is_shown_even_when_the_page_cannot_be_written(
    command: list[str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    lost: tuple[str, ...],
) -> None:
    files = {kind: tmp_path / f"report.{kind}" for kind in ("json", "html")}
    write = Path.write_text

    def refuse(path: Path, text: str, **options: Any) -> int:
        if path in [files[kind] for kind in lost]:
            raise OSError(errno.ENOSPC, "No space left on device")
        return write(path, text, **options)

    monkeypatch.setattr(Path, "write_text", refuse)
    assert main([*command, "--html", str(files["html"]), "--json", str(files["json"])]) == 2
    output = capsys.readouterr()
    assert output.out.startswith("First significant difference: ")
    problems = "; ".join(f"{files[kind]}: No space left on device" for kind in lost)
    assert output.err == f"faildiff: {problems}\n"
    assert files["json"].exists() == ("json" not in lost)
