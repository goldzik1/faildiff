"""--redact: what must not be left in a report that is shown to others. All data is made up."""

from __future__ import annotations

import pytest

from conftest import Lab
from rundiff.redact import HIDDEN, Redactor
from rundiff.report.jsonfile import render_json
from rundiff.report.terminal import render_terminal
from synth import PC, Capture, Machine, play, reads, runs, script

OWNER = Machine("ANNAS-LAPTOP", "Anna Kowalska", "S-1-5-21-1111-2222-3333-1001")
SECRETS = ("hunter2", "s3cr3t-token", "ghp_0123456789abcdefghijABCDEFGHIJ")


def app(log: Capture, *, result: str = "SUCCESS") -> None:
    on = log.machine
    steps = [
        ("CreateFile", rf"{on.profile}\Documents\plan.txt"),
        ("CreateFile", r"C:\Users\ANNAKO~1\AppData\Local\Temp\x.txt"),
        ("RegOpenKey", rf"HKU\{on.sid}\Software\Acme"),
        ("CreateFile", rf"\\{on.computer}\share\db.sqlite", result),
        ("RegQueryValue", r"HKCU\Software\Acme\ApiKey", {"Type": "REG_SZ", "Data": f"key-{result}-s3cr3t-token"}),
        ("CreateFile", r"C:\Users\somebody.else\Desktop\notes.txt", result),
    ]
    line = f"--user anna.kowalska@example.com --password hunter2 --gh ghp_0123456789abcdefghijABCDEFGHIJ -{result}"
    script(*reads(5), *steps, arguments=line, environment={"DB_PASSWORD": f"hunter2-{result}"})(log)


def test_nothing_personal_is_left(lab: Lab) -> None:
    good, bad = runs(app, on=OWNER), play(app, 9, on=OWNER, result="ACCESS DENIED")
    plain = lab.compare(good, bad)
    assert "Anna Kowalska" in render_json(plain)
    report = lab.compare(good, bad, redact=True)
    for text in (render_json(report), render_terminal(report)):
        for word in ("Anna", "Kowalska", "ANNAKO", "ANNAS-LAPTOP", OWNER.sid, "somebody", "example.com", *SECRETS):
            assert word.lower() not in text.lower(), word


def test_redaction_keeps_the_finding(lab: Lab) -> None:
    report = lab.compare(runs(app, on=OWNER), play(app, 9, on=OWNER, result="ACCESS DENIED"), redact=True)
    assert report.items[0].bad and report.items[0].bad.result == "ACCESS DENIED"
    assert r"\\<host>\share\db.sqlite" in [item.path for item in report.items]
    plain = lab.compare(runs(app, on=OWNER), play(app, 9, on=OWNER, result="ACCESS DENIED"))
    assert [item.score for item in report.items] == [item.score for item in plain.items]


@pytest.mark.parametrize(
    "text",
    [
        "--password=hunter2",
        "--password hunter2",
        "/password:hunter2",
        '--password "hunter2"',
        "-p hunter2",
        "/p:hunter2",
        "PGPASSWORD=hunter2",
        "Server=db;User Id=sa;Password=hunter2;",
        "https://kim:hunter2@example.org/x",
        "--api-key hunter2",
        "--client-secret=hunter2",
        "Authorization: Bearer hunter2",
        "?access_token=hunter2&x=1",
        '{"token": "hunter2"}',
        "--pass 'hunter2'",
        "-pw hunter2",
    ],
)
def test_secret_in_a_command_line(text: str) -> None:
    redacted = Redactor([]).text(text)
    assert "hunter2" not in redacted
    assert HIDDEN in redacted


@pytest.mark.parametrize(
    "text",
    [
        r"C:\Windows\System32\passwordless.dll", r"HKLM\Software\Microsoft\Cryptography", "--port 8080 --verbose",
        "C:\\Program Files\\App\\token_ring.dll", r"C:\Users\Public\Documents\a.txt",
    ],
)  # fmt: skip
def test_ordinary_text_stays(text: str) -> None:
    assert Redactor([]).text(text) == text


def test_user_name_inside_another_word_stays(lab: Lab) -> None:
    good = script(*reads(3), ("CreateFile", r"C:\Acme\kimono.txt"))
    bad = script(*reads(3), ("CreateFile", r"C:\Acme\kimono.txt", "ACCESS DENIED"))
    report = lab.compare(runs(good, on=PC), play(bad, 9, on=PC), redact=True)
    assert report.items[0].path == r"C:\Acme\kimono.txt"
