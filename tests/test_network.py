"""Network events have no result, no thread and a new local port each time. All logs are SYNTHETIC."""

from __future__ import annotations

from conftest import Lab
from synth import VM, Capture, play, reads, runs

SERVER = "203.0.113.7:443"


def client(log: Capture, *, reaches: str = "answer") -> None:
    process = log.start()
    for operation, path in reads(20):
        process.main.do(operation, path)
    local = f"192.0.2.{log.random.randrange(2, 250)}:{log.random.randrange(49152, 65535)}"
    if reaches == "answer":
        process.main.do("TCP Connect", f"{local} -> {SERVER}")
        process.main.do("TCP Send", f"{local} -> {SERVER}", Length=log.random.randrange(100, 900))
        process.main.do("TCP Receive", f"{local} -> {SERVER}", Length=log.random.randrange(100, 9000))
    elif reaches == "no answer":
        for _ in range(3):
            process.main.do("TCP Reconnect", f"{local} -> {SERVER}")
    process.exit(0 if reaches == "answer" else 1)


def test_same_server_from_another_port_and_computer(lab: Lab) -> None:
    report = lab.compare(runs(client), play(client, 9, on=VM))
    assert report.differences == 0
    assert [fold.differences for fold in report.calibration] == [0, 0, 0]


def test_connection_that_is_never_made(lab: Lab) -> None:
    report = lab.compare(runs(client), play(client, 9, reaches="nothing"))
    main = report.items[0]
    assert (main.kind, main.operation) == ("MISSING", "TCP Connect")
    assert main.path.endswith(f" -> {SERVER}")
    assert main.good and main.good.tid == 0


def test_server_that_does_not_answer(lab: Lab) -> None:
    """Procmon records SUCCESS for the attempt too. TCP Reconnect is the only sign."""
    report = lab.compare(runs(client), play(client, 9, reaches="no answer"))
    everything = [item.summary for item in report.items] + [text for item in report.items for text in item.followed_by]
    assert any(text.startswith("TCP Reconnect") for text in everything)
    assert any(text.startswith("TCP Connect") and "never happens" in text for text in everything)
    assert report.items[0].operation.startswith("TCP ")
