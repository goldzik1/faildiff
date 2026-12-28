"""Network events have no result, no thread and a new local port each time. All logs are SYNTHETIC."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

import pytest

from conftest import Lab
from synth import PC, VM, Capture, Machine, play, reads, runs, script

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


IP_4, IP_6 = "203.0.113.7", "2001:db8:0:0:0:0:0:7"


def visits(log: Capture, *, servers: Sequence[str] = (IP_4, IP_6), name: str = "server.example") -> None:
    """Procmon looks up the names of addresses and ports by itself. An empty `name` means that it found none."""
    process = log.start()
    for server in servers:
        local = "192.0.2.10" if "." in server else "2001:db8:0:0:0:0:0:10"
        process.main.do("TCP Connect", f"{local}:50123 -> {server}:443")
    process.exit()
    if name:
        log.writer.hosts = {IP_4: name, IP_6: name}
        log.writer.ports = {443: "https"}


@pytest.mark.parametrize("name", ["", "edge7.cdn.example"])
def test_server_has_the_same_address_under_every_name(lab: Lab, name: str) -> None:
    assert lab.compare(runs(visits), play(visits, 9, name=name)).differences == 0


def test_two_servers_with_one_name(lab: Lab) -> None:
    """The address tells them apart. The report shows what Procmon shows."""
    report = lab.compare(runs(visits), play(visits, 9, servers=[IP_4]))
    assert [(item.kind, item.path) for item in report.items] == [
        ("MISSING", "2001:db8:0:0:0:0:0:10:50123 -> server.example:https")
    ]


@pytest.mark.parametrize(
    ("server", "other"),
    [
        ("203.0.113.7:8080", "203.0.113.7:9090"),
        ("203.0.113.7:443", "203.0.113.8:443"),
        ("2001:db8:0:0:0:0:0:1234:443", "2001:db8:0:0:0:0:0:5678:443"),
    ],
)
def test_other_server_is_not_another_name_for_the_same_one(lab: Lab, server: str, other: str) -> None:
    """Version folders and dates of the same form are taken as one place. Addresses must not be."""

    def app(log: Capture, *, server: str = server) -> None:
        local = "192.0.2.10" if "." in server else "2001:db8:0:0:0:0:0:10"
        script(*reads(5), ("TCP Connect", f"{local}:50123 -> {server}"))(log)

    report = lab.compare(runs(app), play(app, 9, server=other))
    assert {(item.kind, item.path.partition(" -> ")[2]) for item in report.items} == {
        ("MISSING", server),
        ("NEW", other),
    }


def test_other_port_is_what_the_bad_run_does_instead(lab: Lab) -> None:
    """A connection has no thread. Its place in the other run is one among the steps of the whole process."""

    def app(log: Capture, *, port: int = 8443) -> None:
        process = log.start()
        worker = process.thread()
        with log.parallel():
            for thread, name in ((process.main, "main"), (worker, "worker")):
                for operation, path in reads(20, name):
                    thread.do(operation, path)
        process.main.do("TCP Connect", f"192.0.2.10:50123 -> 203.0.113.7:{port}")
        for operation, path in reads(15, "after") if port == 8443 else ():
            process.main.do(operation, path)
        process.exit()

    split = lab.compare(runs(app), play(app, 9, port=9090)).split
    assert split and split.instead
    assert (split.only_in_good.path[-5:], split.instead.path[-5:]) == (":8443", ":9090")


def test_server_on_the_same_computer(lab: Lab) -> None:
    """It has the address of the program, whether Procmon found the name of the computer or not."""

    def app(log: Capture, *, is_named: bool = True) -> None:
        own = "192.0.2.10" if log.machine is PC else "198.51.100.20"
        if is_named:
            log.writer.hosts = {own: f"{log.machine.computer}.lan"}
        process = log.start()
        process.main.do("TCP Connect", f"{own}:50123 -> {own}:8080")
        process.exit()

    assert lab.compare(runs(app), play(app, 9, on=VM, is_named=False)).differences == 0


@pytest.mark.parametrize("machine", [VM, replace(VM, computer="SYNTH-WITH-A-LONG-NAME")])
def test_other_address_of_the_same_computer(lab: Lab, machine: Machine) -> None:
    """A computer can have several addresses, and they change with the network. Its name does not."""

    def app(log: Capture) -> None:
        network, domain = ("192.0.2", "lan") if log.machine is PC else ("198.51.100", "corp.example")
        log.writer.hosts = {f"{network}.{number}": f"{log.machine.computer}.{domain}" for number in (10, 11)}
        process = log.start()
        process.main.do("TCP Connect", f"{network}.10:50123 -> {network}.11:8080")
        process.exit()

    assert lab.compare(runs(app), play(app, 9, on=machine)).differences == 0
