"""Network events have no result, no thread and a new local port each time. All logs are SYNTHETIC."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import replace

import pytest

from conftest import Lab
from faildiff.report.terminal import render_terminal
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
    process.exit(0 if reaches == "answer" else 1)


def test_same_server_from_another_port_and_computer(lab: Lab) -> None:
    report = lab.compare(runs(client), play(client, 9, on=VM))
    assert report.differences == 0
    assert [fold.differences for fold in report.calibration] == [0, 0, 0]


def test_packets_from_another_port_and_address(lab: Lab) -> None:
    """Every question to the name server leaves from another port, and the bad run was recorded in another network."""

    def app(log: Capture, *, address: str = "192.0.2.10", gets_answer: bool = True) -> None:
        link = f"{address}:{log.random.randrange(49152, 65535)} -> 203.0.113.53:53"
        answer = [("UDP Receive", link, {"Length": 120})] if gets_answer else []
        script(*reads(10), ("UDP Send", link, {"Length": 40}), *answer, *reads(10, "after"))(log)

    assert lab.compare(runs(app), play(app, 9, address="198.51.100.4")).differences == 0
    report = lab.compare(runs(app), play(app, 9, address="198.51.100.4", gets_answer=False))
    assert [(item.kind, item.operation) for item in report.items] == [("MISSING", "UDP Receive")]


def test_connection_that_is_never_made(lab: Lab) -> None:
    report = lab.compare(runs(client), play(client, 9, reaches="nothing"))
    main = report.items[0]
    assert (main.kind, main.operation) == ("MISSING", "TCP Connect")
    assert main.path.endswith(f" -> {SERVER}")
    assert main.good and main.good.tid == 0


def download(log: Capture, *, attempts: Sequence[str] = ("TCP Connect",)) -> None:
    """The work after the connection needs the server. `attempts` are the events of one connection."""
    process = log.start()
    for operation, path in reads(20):
        process.main.do(operation, path)
    link = f"192.0.2.10:{log.random.randrange(49152, 65535)} -> {SERVER}"
    for attempt in attempts:
        process.main.do(attempt, link)
    for operation, path in reads(15, "page") if "TCP Connect" in attempts else ():
        process.main.do(operation, path)
    process.exit()


@pytest.mark.parametrize("csv", [False, True])
def test_server_that_does_not_answer(lab: Lab, csv: bool) -> None:
    """Procmon records SUCCESS for the attempt too. Another name of the event is the only sign."""
    logs = lab.save([*runs(download), play(download, 9, attempts=["TCP Reconnect"] * 2)], csv=csv)
    report = lab.compare(logs[:3], logs[3])
    main = report.items[0]
    assert (main.kind, main.operation) == ("RESULT_CHANGED", "TCP Connect")
    assert main.summary.endswith(f" -> {SERVER} returns TCP Reconnect instead of SUCCESS.")
    assert main.bad and (main.bad.operation, main.bad.result) == ("TCP Reconnect", "SUCCESS")  # as recorded
    text = render_terminal(report)
    assert re.search(r"^  Bad +TCP Reconnect +\[1 of 1 runs", text, re.MULTILINE)
    assert re.search(r"^! TCP Connect .* SUCCESS -> TCP Reconnect   <<<$", text, re.MULTILINE)
    assert "No changed answer from Windows explains this" not in text


def test_server_that_answers_the_second_attempt(lab: Lab) -> None:
    """It was slow, but it answered. The report shows both events as they are in the log and calls neither a failure."""
    slow = play(download, 9, attempts=["TCP Reconnect", "TCP Connect"])
    assert lab.compare(runs(download), slow).differences == 0
    link = f"192.0.2.10:50123 -> {SERVER}"
    connects = script(*reads(20), ("TCP Reconnect", link), ("TCP Connect", link))
    new, lost = (
        lab.compare(runs(good), play(bad, 9)).items[0]
        for good, bad in ((script(*reads(20)), connects), (connects, script(*reads(20))))
    )
    assert new.summary == f"TCP Connect {link} happens only in the bad run."
    added = [(line.operation, line.bad_result) for line in new.context if line.mark == "+"]
    assert added == [("TCP Reconnect", "SUCCESS"), ("TCP Connect", "SUCCESS")]
    assert lost.summary == f"TCP Connect {link} never happens in the bad run."
    assert lost.good and (lost.good.operation, lost.good.compared_as) == ("TCP Connect", ("TCP Connect", "SUCCESS"))


@pytest.mark.parametrize("csv", [False, True])
def test_server_that_stops_to_answer(lab: Lab, csv: bool) -> None:
    """The program always uses the same local port. That it got through once does not excuse the later failure."""
    link = f"192.0.2.10:50123 -> {SERVER}"
    good = script(*reads(8), ("TCP Connect", link), *reads(8, "page"), ("TCP Connect", link), *reads(15, "after"))
    bad = script(*reads(8), ("TCP Connect", link), *reads(8, "page"), *[("TCP Reconnect", link)] * 3)
    logs = lab.save([*runs(good), play(bad, 9)], csv=csv)
    summaries = [item.summary for item in lab.compare(logs[:3], logs[3]).items]
    assert f"TCP Connect {link} also returns TCP Reconnect, which no good run gets." in summaries


def test_last_common_step_is_an_attempt_to_connect(lab: Lab) -> None:
    """An error comes long before the runs part. Without TIDs a connection is a step among all others."""
    early = r"C:\Acme\settings.json"

    def app(log: Capture, *, fails: bool = False) -> None:
        log_in = [("TCP Reconnect" if fails else "TCP Connect", f"192.0.2.10:50123 -> {SERVER}")]
        start = [("CreateFile", early, "ACCESS DENIED" if fails else "SUCCESS"), *reads(20)]
        script(*start, *log_in, *([] if fails else reads(15, "page")))(log)

    logs = lab.save([*runs(app), play(app, 9, fails=True)], csv=True, without=["TID"])
    lines = render_terminal(lab.compare(logs[:3], logs[3])).splitlines()
    assert f"  Last in common  TCP Connect 192.0.2.10:50123 -> {SERVER}  SUCCESS -> TCP Reconnect" in lines


def test_attempt_to_connect_that_the_bad_run_does_not_make(lab: Lab) -> None:
    """No server answers in the good runs either. The listing shows that the runs part there, and once is enough."""
    first = r"C:\Acme\settings.json"
    good = script(("CreateFile", first), ("TCP Reconnect", f"192.0.2.10:50123 -> {SERVER}"), *reads(15))
    bad = script(("CreateFile", first, "ACCESS DENIED"))
    logs = lab.save([*runs(good), play(bad, 9)], csv=True, without=["TID"])
    text = render_terminal(lab.compare(logs[:3], logs[3]))
    assert re.search(r"^- TCP Connect .*  TCP Reconnect$", text, re.MULTILINE)
    assert "Where the runs diverge" not in text


def test_other_server_that_does_not_answer(lab: Lab) -> None:
    other = "TCP Reconnect", "192.0.2.10:50123 -> 203.0.113.99:443"
    report = lab.compare(runs(script(*reads(5))), play(script(*reads(5), other), 9))
    assert report.items[0].summary == f"TCP Connect {other[1]} fails with TCP Reconnect; no good run tries it."
    assert re.search(r"^  Bad +TCP Reconnect +\[1 of 1 runs", render_terminal(report), re.MULTILINE)


def test_failure_of_one_server_does_not_excuse_another(lab: Lab) -> None:
    """In one good run the statistics server is down, and the program works all the same."""

    def app(log: Capture, *, fails: bool = False) -> None:
        attempt = "TCP Reconnect" if log.label == "run2.pml" else "TCP Connect"
        steps = [*reads(10), (attempt, "192.0.2.10:50122 -> 198.51.100.9:443")]
        licence = "TCP Reconnect" if fails else "TCP Connect", f"192.0.2.10:50123 -> {SERVER}"
        script(*steps, licence, *([] if fails else reads(20, "after")), status=int(fails))(log)

    report = lab.compare(runs(app), play(app, 9, fails=True))
    assert report.calibration[1].kinds == {"RESULT_CHANGED": 1}
    assert report.items[0].path.endswith(SERVER)
    assert (report.items[0].confidence, report.items[0].points.get("unrest", 0)) == ("medium", 0)


@pytest.mark.parametrize("operation", ["UDP Send", "TCP Disconnect"])
def test_servers_that_are_called_from_the_same_code(lab: Lab, operation: str) -> None:
    """Procmon records these two with a call stack. One function sends everything, whoever gets it."""

    def app(log: Capture, *, fails: bool = False) -> None:
        statistics = [] if log.label == "run2.pml" else [(operation, "192.0.2.10:50122 -> 198.51.100.9:8125")]
        licence = [] if fails else [(operation, "192.0.2.10:50123 -> 203.0.113.7:1947"), *reads(12, "after")]
        script(*reads(20), *statistics, *reads(5, "middle"), *licence, status=int(fails))(log)

    items = lab.compare(runs(app), play(app, 9, fails=True)).items
    licence = next(item for item in items if item.path.endswith("203.0.113.7:1947"))
    assert (licence.operation, licence.confidence) == (operation, "medium")
    assert licence.points["unrest"] > -10
    assert licence.good and licence.good.called_from


def test_program_that_gets_another_server_each_time(lab: Lab) -> None:
    """A CSV log can have the name of a server only. A new one is as usual here as a new file name elsewhere."""
    names = {"run1.pml": "oslo", "run2.pml": "rome", "run3.pml": "lima", "run9.pml": "bern"}

    def app(log: Capture) -> None:
        steps = [*reads(10), ("TCP Connect", f"192.0.2.10:50122 -> {IP_4}:443")]
        script(*steps, *reads(10, "after"))(log)
        log.writer.hosts = {IP_4: f"{names[log.label]}.cdn.example"}

    report = lab.compare(lab.save(runs(app), csv=True), lab.save([play(app, 9)], csv=True)[0])
    assert [(item.kind, item.confidence) for item in report.items] == [("NEW", "low")]
    assert report.items[0].points["unrest"] < 0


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
