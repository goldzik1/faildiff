"""--redact: what must not be left in a report that is shown to others. All data is made up."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest

from conftest import Lab, quickly
from faildiff.model import Event, Host, Process, Run
from faildiff.passwords import HIDDEN
from faildiff.redact import Redactor
from faildiff.report.content import Report, build_report
from faildiff.report.jsonfile import render_json
from faildiff.report.terminal import render_terminal
from synth import PC, VM, Capture, Machine, Script, play, reads, runs, script

OWNER = Machine("ANNAS-LAPTOP", "Anna Kowalska", "S-1-5-21-1111-2222-3333-1001")
SECRETS = ("hunter2", "s3cr3t-token", "ghp_0123456789abcdefghijABCDEFGHIJ")
MARK = re.compile(r"<(?:user|host|sid|mail)\d*>|<redacted>")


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


def process(user: str = r"PC-1\kim", pid: int = 8, /, **environment: str) -> Process:
    return Process(pid, "app.exe", user=user, environment=environment)


def redactor(*paths: str, processes: Sequence[Process] = ()) -> Redactor:
    """Has seen a log with these paths and processes, or with one process of kim."""
    events = [Event(row, 0, 1, "CreateFile", path, "SUCCESS") for row, path in enumerate(paths, 1)]
    return Redactor([Run("a", Path("a"), "PML", list(processes) or [process()], events, [0])])


def output(report: Report) -> str:
    """Everything that a user can pass on."""
    return render_terminal(report) + render_json(report)


def test_nothing_personal_is_left(lab: Lab) -> None:
    good, bad = runs(app, on=OWNER), play(app, 9, on=OWNER, result="ACCESS DENIED")
    plain = lab.compare(good, bad)
    assert "Anna Kowalska" in render_json(plain)
    report = lab.compare(good, bad, redact=True)
    for text in (render_json(report), render_terminal(report)):
        for word in ("Anna", "Kowalska", "ANNAKO", "ANNAS-LAPTOP", OWNER.sid, "somebody", "example.com", *SECRETS):
            assert word.lower() not in text.lower(), word


@pytest.mark.parametrize("render", [render_terminal, render_json])
def test_redaction_keeps_the_finding(lab: Lab, render: Callable[[Report], str]) -> None:
    """Headline, reasons and all the rest read the same. Marks stand for names and secrets and for nothing else."""
    good, bad = runs(app, on=OWNER), play(app, 9, on=OWNER, result="ACCESS DENIED")
    plain, report = (lab.compare(good, bad, redact=redact) for redact in (False, True))
    assert report.headline == (
        r"First significant difference: CreateFile \\<host>\share\db.sqlite returns ACCESS DENIED instead of SUCCESS."
    )
    replaced: set[str] = set()
    for line, shown in zip(render(plain).splitlines(), render(report).splitlines(), strict=True):
        found = re.fullmatch("(.+?)".join(map(re.escape, MARK.split(shown))), line)
        assert found, f"{line} became {shown}"
        replaced |= set(found.groups())
    assert replaced == {
        "Anna Kowalska", "ANNAKO~1", "somebody.else", "ANNAS-LAPTOP", OWNER.sid, "anna.kowalska@example.com",
        "hunter2", "hunter2-SUCCESS", "hunter2-ACCESS DENIED", "ghp_0123456789abcdefghijABCDEFGHIJ",
        "key-SUCCESS-s3cr3t-token", "key-ACCESS DENIED-s3cr3t-token",
    }  # fmt: skip


def test_program_named_after_its_user(lab: Lab) -> None:
    """What good runs do to each other is known by the name of the program, and that has become a mark."""

    def moody(log: Capture) -> None:
        locked = int(log.label[3])  # another file in every run
        files = [("CreateFile", rf"C:\Acme\{n}.db", *["SHARING VIOLATION"] * (n == locked)) for n in range(12)]
        script(*reads(10), *files, image=r"C:\Acme\kim.exe")(log)

    good, bad = runs(moody), play(moody, 9)
    plain, report = (lab.compare(good, bad, process="kim.exe", redact=redact) for redact in (False, True))
    assert (report.program, report.items[0].process) == ("<user>.exe", "<user>.exe")
    assert report.items[0].reasons == plain.items[0].reasons
    assert report.items[0].reasons["unrest"] == "3 of 3 good runs differ from the others in the same way"


def test_two_people_and_two_computers_stay_apart(lab: Lab) -> None:
    """ "Works on my machine": the profile folder of the developer is in the code. Equal marks would hide that."""
    path = r"C:\Users\kim\source\settings.json"
    good = script(*reads(8), ("CreateFile", path), *reads(8, "after"))
    bad = script(*reads(8), ("CreateFile", path, "PATH NOT FOUND"), status=5)
    report = lab.compare(runs(good, on=PC), play(bad, 9, on=VM), redact=True)
    assert report.items[0].path == r"C:\Users\<user1>\source\settings.json"
    conditions = {condition.name: (condition.good, condition.bad) for condition in report.conditions}
    assert conditions["Computer"] == (["<host1>"], ["<host2>"])
    assert conditions["User"] == ([r"<host1>\<user1>"], [r"<host2>\<user2>"])


def test_all_names_of_one_person_have_one_number() -> None:
    folders = [r"C:\Users\ANNAKO~1", r"C:\Users\CAROL~1.KIN", r"C:\Users\carol.king"]
    known = redactor(*folders, processes=[process(r"PC-1\Anna Kowalska", USERPROFILE=r"C:\Users\anna.corp")])
    assert known.text(r"C:\Users\ANNAKO~1;D:\Anna Kowalska;D:\anna.corp") == r"C:\Users\<user1>;D:\<user1>;D:\<user1>"
    assert known.text(r"C:\Users\CAROL~1.KIN;D:\Carol.King") == r"C:\Users\<user2>;D:\<user2>"


def test_account_whose_name_is_not_known() -> None:
    """Procmon writes its ID then. The folder of the profile still has the name."""
    known = redactor(processes=[process(OWNER.sid, USERPROFILE=r"D:\Home\kim")])
    assert known.text(rf"{OWNER.sid} of kim") == "<sid> of <user>"


def test_two_people_whose_names_begin_alike() -> None:
    known = redactor(r"C:\Users\kim\x", processes=[process(r"PC-1\kimberly")])
    assert known.text(r"C:\Users\kimberly;C:\Users\kim") == r"C:\Users\<user1>;C:\Users\<user2>"


def test_computer_of_somebody_from_a_domain() -> None:
    """The account names only the domain. The computer is in the header of the log."""
    log = Run("a", Path("a"), "PML", [process(r"CORP\kim")], [], [0], host=Host("PC-1"))
    assert Redactor([log]).text(r"\\PC-1\c$ of CORP\kim") == r"\\<host1>\c$ of <host2>\<user>"


@pytest.mark.parametrize("csv", [False, True], ids=["pml", "csv"])
def test_whole_name_of_the_own_computer(lab: Lab, csv: bool) -> None:
    """Windows cuts it after 15 characters. Only the network events have the rest, and with a CSV nothing else."""

    def app(log: Capture, *, status: int = 0) -> None:
        log.writer.hosts = {"192.0.2.10": "annas-new-laptop-2.example", "192.0.2.20": "api.shop.example"}
        connection = "192.0.2.10:50123 -> 192.0.2.20:443"
        ends = () if status else (("TCP Send", connection), *reads(8, "after"))
        script(*reads(8), ("TCP Connect", connection), *ends, status=status)(log)

    on = Machine("ANNAS-NEW-LAPTO")
    *good, bad = lab.save([*runs(app, on=on), play(app, 9, on=on, status=5)], csv=csv)
    lab.compare(good, bad, redact=True)
    assert lab.comparison
    events = lab.comparison.analysis.lens.good[0].run.events
    assert "<host>:50123 -> api.shop.example:443" in {event.path for event in events}
    assert "annas" not in output(lab.compare(good, bad, redact=True)).lower()


def test_whole_name_of_a_computer_that_a_program_asks_for() -> None:
    """Every program that uses the network does it, also when the log has no event of the network."""
    value = r"HKLM\System\CurrentControlSet\Services\Tcpip\Parameters\Hostname"
    asked = Event(1, 0, 1, "RegQueryValue", value, "SUCCESS", {"Type": "REG_SZ", "Data": "Annas-new-laptop-2"})
    own = process(r"ANNAS-NEW-LAPTO\kim")
    run = Run("a", Path("a"), "PML", [own], [asked], [0], host=Host("ANNAS-NEW-LAPTO"))
    assert Redactor([run]).text("annas-new-laptop-2 ANNAS-NEW-LAPTO") == "<host> <host>"


def test_names_without_a_column_for_the_user() -> None:
    """A CSV log often has none. The environment names the user, and services name the computer in his place."""
    block = {"USERDOMAIN": "CORP", "USERDNSDOMAIN": "corp.example", "CLIENTNAME": "Console"}
    known = redactor(processes=[process("", USERNAME="PC-1$", **block), process("", USERNAME="kim", **block)])
    assert known.text(r"\\corp.example\kim on Console") == r"\\<host>\<user> on Console"


@pytest.mark.parametrize("variable", ["COMPUTERNAME", "USERDOMAIN", "USERDNSDOMAIN", "CLIENTNAME"])
def test_computers_in_the_environment(variable: str) -> None:
    known = redactor(processes=[process(r"CORP\kim", **{variable: "ANNAS-TABLET"})])
    assert known.text(r"D:\Logs\annas-tablet.txt") == r"D:\Logs\<host1>.txt"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (r"C:\Users\kim\Temp\hsperfdata_kim\4711", r"C:\Users\<user>\Temp\hsperfdata_<user>\4711"),
        (r"C:\ProgramData\PC-1_settings.ini", r"C:\ProgramData\<host>_settings.ini"),
        (r"D:\Backup\KIM.zip", r"D:\Backup\<user>.zip"),
        (r"HKU\S-1-5-21-1111-2222-3333-1001_Classes", r"HKU\<sid>_Classes"),
        (r"HKU\S-1-12-1-1111-2222-3333-4444", r"HKU\<sid>"),  # an account of Entra ID
        (r"HKU\S-1-5-18\Software", r"HKU\S-1-5-18\Software"),
        ("https://example.com/?hint=kim.lee%40example.com", "https://example.com/?hint=<mail>"),
        (r"C:\Outlook\kim.lee@example.com_2024\x.ost", r"C:\Outlook\<mail>\x.ost"),
    ],
)
def test_known_names_are_replaced_as_whole_words(text: str, expected: str) -> None:
    assert redactor().text(text) == expected


@pytest.mark.parametrize("folder", ["İbrahim", "İbrahim".lower(), "ibrahim", "IBRAHIM"], ids=ascii)
def test_name_with_a_letter_that_grows_in_lower_case(folder: str) -> None:
    """Python makes two characters of a Turkish capital "i", so the name was not found again."""
    for known in (redactor(processes=[process(r"PC-1\İbrahim")]), redactor(r"C:\Users\İbrahim\x")):
        assert re.fullmatch(r"D:\\<user2?>\\x", known.text(rf"D:\{folder}\x"))


def test_account_ids_and_mail_addresses_stay_apart() -> None:
    known = redactor()
    assert known.text(r"HKU\S-1-5-21-1-2-3-1001\X") == r"HKU\<sid>\X"
    assert known.text(r"HKU\S-1-5-21-1-2-3-1002\X") == r"HKU\<sid2>\X"
    assert known.text("Mail to lee@example.com, KIM@example.com") == "Mail to <mail>, <mail2>"
    assert known.text("kim@example.com and S-1-5-21-1-2-3-1002") == "<mail2> and <sid2>"


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Users\bob.smith\x.txt",
        r"\Device\HarddiskVolume3\Users\bob.smith\x.txt",
        r"\\PC-1\c$\Users\bob.smith\x.txt",
        "file:///C:/Users/bob.smith/x.txt",
        r"C:\Documents and Settings\bob.smith\x.txt",
        r"HKCU\Software\Layers\C:\Users\bob.smith",
        r"\\192.0.2.7\Users\bob.smith\x.txt",
        r"\\192.0.2.7\profiles$\bob.smith.V6\AppData\Roaming\x.ini",
        r"C:\Windows.old\Users\bob.smith\AppData\Local\x.ini",
        r"D:\Profiles\bob.smith\NTUSER.DAT",
    ],
)
def test_people_are_known_by_their_profiles(path: str) -> None:
    """Bob runs nothing in this log. Once a path has named him, his name is replaced everywhere."""
    known = redactor(path)
    assert "bob" not in known.text(path)
    assert known.text(r"D:\Backup\bob.smith.zip") == r"D:\Backup\<user2>.zip"


@pytest.mark.parametrize("start", ["\\\\", "\\\\?\\UNC\\", "\\Device\\Mup\\", "\\Device\\Mup\\;Z:0001\\"])
def test_whole_name_of_a_profile_on_a_server(start: str) -> None:
    path = rf"{start}filesrv\Users\Anna Nowak\plan.txt"
    assert redactor(path).text(path) == rf"{start}<host2>\Users\<user2>\plan.txt"


@pytest.mark.parametrize(
    "seen",
    [
        Process(8, "app.exe", image_path=r"C:\Users\bob.smith\app.exe"),
        Process(8, "app.exe", current_directory="C:\\Users\\bob.smith\\"),
        Process(8, "app.exe", environment={"Path": r"C:\Windows;C:\Users\bob.smith\bin"}),
        Process(8, "app.exe", command_line=r"app.exe --out C:\Users\bob.smith\x"),
        Event(1, 0, 1, "RegQueryValue", r"HKCU\Acme", "SUCCESS", {"Data": r"C:\Users\bob.smith\x"}),
        Event(1, 0, 1, "Process Create", r"C:\Acme\b.exe", "SUCCESS", {"Command line": r"b.exe C:\Users\bob.smith\x"}),
    ],
    ids=["program", "current directory", "environment", "command line", "data", "command line of a child"],
)
def test_people_are_known_from_all_recorded_text(seen: Process | Event) -> None:
    processes, events = ([seen], []) if isinstance(seen, Process) else ([process()], [seen])
    known = Redactor([Run("a", Path("a"), "PML", processes, events, [0])])
    assert re.fullmatch(r"D:\\Backup\\<user\d?>\.zip", known.text(r"D:\Backup\bob.smith.zip"))


def test_people_in_a_listing_of_all_profiles(lab: Lab) -> None:
    everybody = (".", "..", "bob", "carol", "desktop.ini", "kim", "Public")

    def app(*names: str) -> Script:
        return script(*reads(8), ("QueryDirectory", r"C:\Users\*", {"names": names}), *reads(8, "after"))

    report = lab.compare(runs(app(*everybody)), play(app("kim", "Public"), 9), redact=True)
    assert report.items[0].summary == (
        r"QueryDirectory C:\Users\*: the listing lacks ., .., <user2>, <user3>, desktop.ini."
    )
    assert not re.search("kim|bob|carol", output(report))


def test_everybody_on_a_large_server() -> None:
    """A terminal server has many profiles, and the last one belongs to somebody, too."""
    known = redactor(*(rf"C:\Users\person{number:04}\NTUSER.DAT" for number in range(2000)))
    assert known.text(r"D:\person1999.zip") == r"D:\<user2001>.zip"


def test_computers_are_known_by_their_shares() -> None:
    known = redactor(r"\\FILESRV\projects\x", r"\\dc7.corp.example\netlogon", r"\\192.0.2.7\c$")
    assert known.text(r"\\dc7.corp.example\netlogon") == r"\\<host3>\netlogon"
    assert known.text(r"D:\Logs\filesrv\dc7.txt") == r"D:\Logs\<host2>\<host3>.txt"


@pytest.mark.parametrize(
    "text",
    [
        r"\\?\UNC\FILESRV\projects\x", r"\Device\Mup\FILESRV\projects\x", "file://FILESRV/projects/x.html",
        "//FILESRV/projects/x", r"/LOG:\\FILESRV\logs\run.log", r"HKCU\Software\MountPoints2\##FILESRV#projects",
        r"\Device\LanmanRedirector\;Z:000000000001a2b3\FILESRV\projects",
    ],
)  # fmt: skip
def test_other_ways_to_write_a_share(text: str) -> None:
    assert redactor(text).text(text) == text.replace("FILESRV", "<host2>")


@pytest.mark.parametrize(
    "text",
    [
        r"C:\Users\Public\Documents\a.txt", r"C:\Users\desktop.ini", r"HKLM\SAM\Domains\Account\Users\Names\x",
        r"C:\dev\shop\src\users\index.ts", r"HKLM\System\CurrentControlSet\Services", r"C:\Program Files\Desktop\x",
        r'{"icon": "%ProgramData%\\Acme\\Setup\\x.ico"}', r"\\wsl.localhost\Ubuntu\bin\wsl",
    ],
)  # fmt: skip
def test_what_is_no_name_of_anybody(text: str) -> None:
    accounts = [process(r"DESKTOP\admin"), process(r"DESKTOP\system")]
    assert redactor(text, processes=accounts).text(text) == text


@pytest.mark.parametrize("name", ["224.0.0.251", "fe80::1", "igmp.mcast.net", "kubernetes.docker.internal"])
def test_address_that_is_no_name_of_this_computer(name: str) -> None:
    """The local end of a connection is this computer. But Docker gives it names, and a group has one as well."""
    text = rf"C:\Program Files\Kubernetes\igmp\{name.replace(':', '-')}"
    connection = Event(1, 0, 1, "UDP Receive", f"{name}:5353 -> peer.example:5353", "SUCCESS")
    assert Redactor([Run("a", Path("a"), "PML", [process()], [connection], [0])]).text(text) == text


@pytest.mark.parametrize("domain", ["NT AUTHORITY", "NT-AUTORITÄT", "ZARZĄDZANIE NT"])
def test_accounts_of_windows_are_nobody(domain: str) -> None:
    """Process 4 is Windows. It shows what their domain is called in the language of this computer."""
    service = rf"{domain}\LOKALER DIENST"
    accounts = [process(rf"{domain}\SYSTEM", 4), process(service), process(r"NT VIRTUAL MACHINE\4F2A"), process()]
    known = redactor(processes=accounts)
    assert known.text(service) == service
    assert known.text(r"PC-1\kim") == r"<host>\<user>"


def test_request_that_is_never_answered(lab: Lab) -> None:
    """The sentence about it contains a path."""
    path = r"C:\Users\kim\x.lock"
    good, bad = script(*reads(8), ("CreateFile", path)), script(*reads(8), ("CreateFile", path, ""), status=None)
    report = lab.compare(runs(good), play(bad, 9), redact=True)
    assert report.endings[-1].text.endswith(r"still waiting for CreateFile C:\Users\<user>\x.lock")


def test_log_named_after_a_person(lab: Lab) -> None:
    """The names of the files are in warnings, too. In these sentences "token=" does not announce a secret."""
    good = [play(script(*reads(9)), number, label=f"kim-token={number}.pml") for number in (1, 2, 3)]
    bad = play(script(*reads(2), status=None), 9, label="kim-token=9.pml")
    report = lab.compare(good, bad, redact=True)
    assert (report.good[0], report.bad) == ("<user>-token=1.pml", ["<user>-token=9.pml"])
    assert any("the program does not end in <user>-token=9.pml: missing" in warning for warning in report.warnings)
    assert "kim" not in output(report)


def test_name_in_a_search_in_a_call_site_and_in_a_pattern(lab: Lab) -> None:
    def app(log: Capture, *, finds: bool = True) -> None:
        program = log.start()
        program.load(r"C:\Acme\bob.dll")
        name = "".join(log.random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=5))
        for operation, path in (*reads(8), ("CreateFile", rf"C:\Users\bob\is-{name}.tmp")):
            program.main.do(operation, path)
        for folder in () if finds else (r"C:\Users\bob\bin", r"D:\bob"):
            program.main.do("CreateFile", rf"{folder}\plugin.dll", "NAME NOT FOUND", at=[("bob.dll", 0x10)])
        program.exit()

    report = lab.compare(runs(app), play(app, 9, finds=False), redact=True)
    main = report.items[0]
    assert main.searched == [r"C:\Users\<user2>\bin", r"D:\<user2>"]
    assert main.bad and main.bad.called_from == ["<user2>.dll+0x10"]
    assert report.noise.learned_names == [r"c:\users\<user2>\is-*.tmp"]


def test_long_value_is_redacted_before_it_is_cut(lab: Lab) -> None:
    """Nobody recognises half a name."""

    def app(end: str) -> Script:
        value = "x" * 105 + rf"\annakowalska\{end}"
        return script(*reads(8), ("RegQueryValue", r"HKCU\Software\Acme", {"Data": value}), *reads(8, "after"))

    on = Machine(user="annakowalska")
    good, bad = runs(app("one"), on=on), play(app("two"), 9, on=on)
    plain, report = (lab.compare(good, bad, redact=redact) for redact in (False, True))
    assert r"\annakowalsk... instead of" in plain.items[0].summary
    assert r"\<user>\two instead of" in report.items[0].summary


@pytest.mark.parametrize(
    ("operation", "path", "detail"),
    [
        ("RegQueryValue", r"HKCU\Software\Acme\Password", {}),
        ("RegEnumValue", r"HKCU\Software\Acme", {"Name": "Password"}),
        ("RegQueryValue", r"HKCU\Software\Acme\ApiKey\(Default)", {}),
    ],
)
def test_secret_in_the_registry(lab: Lab, operation: str, path: str, detail: dict[str, str]) -> None:
    """Only the name next to the data tells that it is one."""

    def app(secret: str) -> Script:
        return script(*reads(8), (operation, path, {"Data": secret, **detail}), *reads(8, "after"))

    report = lab.compare(runs(app("hunter2")), play(app("Tr0ub4dor"), 9), redact=True)
    assert report.items[0].summary == f"{operation} {path}: Data is {HIDDEN} instead of {HIDDEN}."
    assert not re.search("hunter2|Tr0ub4dor", output(report))


def test_only_the_secret_among_several_values_is_hidden(lab: Lab) -> None:
    """RegEnumValue reads all values of a key, so one difference can be about several of them."""

    def app(mode: str, password: str) -> Script:
        values = (("Password", password), ("Mode", mode))
        steps = [("RegEnumValue", r"HKCU\Software\Acme", {"Name": name, "Data": data}) for name, data in values]
        return script(*reads(8), *steps, *reads(8, "after"))

    report = lab.compare(runs(app("fast", "hunter2")), play(app("safe", "Tr0ub4dor"), 9), redact=True)
    assert [(change.good, change.bad) for change in report.items[0].changes] == [([HIDDEN, "fast"], [HIDDEN, "safe"])]


def test_secret_that_is_not_read_again(lab: Lab) -> None:
    """The good runs change the password and read the new one. The bad run stops before that."""
    path, old, new = r"HKCU\Software\Acme\Password", {"Data": "hunter2"}, {"Data": "Tr0ub4dor"}
    good = script(*reads(8), ("RegQueryValue", path, old), *reads(8, "after"), ("RegQueryValue", path, new))
    bad = script(*reads(8), ("RegQueryValue", path, old), *reads(8, "after"))
    report = lab.compare(runs(good), play(bad, 9), redact=True)
    assert report.items[0].summary.endswith(f"good runs do it again later and get Data {HIDDEN}.")
    assert not re.search("hunter2|Tr0ub4dor", output(report))


def test_secrets_of_bad_runs_that_fail_in_different_ways(lab: Lab) -> None:
    """What only one of them does is in no common difference, but the report shows it for this run."""

    def app(first: str, second: str) -> Script:
        values = {"a": first, "b": second}
        steps = [("RegQueryValue", rf"HKCU\Acme\{name}\Token", {"Data": data}) for name, data in values.items()]
        return script(*reads(8), *steps, *reads(8, "after"))

    bad = [play(app("Tr0ub4dor", "hunter2"), 8), play(app("hunter2", "Tr0ub4dor"), 9)]
    report = lab.compare(runs(app("hunter2", "hunter2")), bad, redact=True)
    assert [run.item and run.item.summary for run in report.bad_runs] == [
        rf"RegQueryValue HKCU\Acme\{name}\Token: Data is {HIDDEN} instead of {HIDDEN}." for name in "ab"
    ]
    assert not re.search("hunter2|Tr0ub4dor", output(report))


def test_secret_in_the_records_of_windows(lab: Lab) -> None:
    """These records are counted and not ranked, but the JSON report lists them."""
    layers = r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"

    def app(data: str) -> Script:
        return script(*reads(8), ("RegQueryValue", rf"{layers}\Token", {"Data": data}), *reads(8, "after"))

    report = lab.compare(runs(app("hunter2")), play(app("Tr0ub4dor"), 9), redact=True)
    assert report.noise.bookkeeping == [rf"RegQueryValue {layers}\Token: Data is {HIDDEN} instead of {HIDDEN}."]


def test_secret_that_is_still_the_same_in_some_requests(lab: Lab) -> None:
    path, texts = r"HKCU\Software\Acme\Password", ({"Data": "hunter2"}, {"Data": "Tr0ub4dor"})
    good, bad = (
        script(*reads(8), *(("RegQueryValue", path, text) for text in order), *reads(8, "after"))
        for order in (texts, (texts[0], texts[0]))
    )
    report = lab.compare(runs(good), play(bad, 9), redact=True)
    assert report.items[0].summary == f"RegQueryValue {path}: Data is never {HIDDEN}, only {HIDDEN}."
    assert not re.search("hunter2|Tr0ub4dor", output(report))


def test_working_folder_and_password_have_the_same_name(lab: Lab) -> None:
    """PWD is the current folder in Git Bash. In the registry it is what it says."""

    def app(folder: str, password: str) -> Script:
        step = ("RegQueryValue", r"HKCU\Software\Acme\PWD", {"Type": "REG_SZ", "Data": password})
        return script(*reads(8), step, *reads(8, "after"), environment={"PWD": folder})

    report = lab.compare(runs(app("/c/one", "hunter2")), play(app("/c/two", "Tr0ub4dor"), 9), redact=True)
    assert [(condition.good, condition.bad) for condition in report.conditions] == [(["/c/one"], ["/c/two"])]
    assert report.items[0].summary.endswith(rf"\PWD: Data is {HIDDEN} instead of {HIDDEN}.")
    assert not re.search("hunter2|Tr0ub4dor", output(report))


def test_number_in_the_registry_is_no_password(lab: Lab) -> None:
    """This policy of Windows decides what an administrator may do over the network."""
    path = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\LocalAccountTokenFilterPolicy"

    def app(value: int) -> Script:
        step = ("RegQueryValue", path, {"Type": "REG_DWORD", "Data": value})
        return script(*reads(8), step, *reads(8, "after"))

    report = lab.compare(runs(app(1)), play(app(0), 9), redact=True)
    assert report.items[0].summary == f"RegQueryValue {path}: Data is 0 instead of 1."


def test_port_of_a_server_with_an_unlucky_name() -> None:
    connection = Event(1, 0, 1, "TCP Connect", "PC-1:50001 -> token.example.com:8443", "SUCCESS")
    run = Run("a", Path("a"), "PML", [process()], [connection], [0])
    assert Redactor([run])._event(connection).path == "<host>:50001 -> token.example.com:8443"


def test_marks_next_to_events_do_not_depend_on_redaction(lab: Lab) -> None:
    """The listing says where a request got other data. Hidden data are all equal, the recorded ones are not."""

    def app(*passwords: str) -> Script:
        path = r"HKCU\Software\Acme\Password"
        return script(*reads(8), *(("RegQueryValue", path, {"Data": word}) for word in passwords), *reads(8, "after"))

    good, bad = runs(app("one", "hunter2")), play(app("two", "Tr0ub4dor"), 9)
    shown = [lab.compare(good, bad, redact=redact).items[0].context for redact in (False, True)]
    marks = [[line.mark for line in context] for context in shown]
    assert marks[0] == marks[1]
    assert marks[0].count("!") == 2


def test_name_that_was_taken_for_noise(lab: Lab) -> None:
    """The report lists it, so it can tell whose folder it is in."""
    names = {"run1": "letter", "run2": "plan", "run3": "taxes 2026", "run9": "offer"}

    def app(log: Capture) -> None:
        document = rf"{OWNER.profile}\Documents\{names[log.label[:4]]}.docx"
        script(*reads(10), ("CreateFile", document, {"at": 0x1700}), *reads(10, "after"))(log)

    report = lab.compare(runs(app, on=OWNER), play(app, 9, on=OWNER), redact=True)
    assert report.noise.hidden_new_names == [r"C:\Users\<user>\Documents\offer.docx"]
    assert "Kowalska" not in output(report)


@pytest.mark.parametrize("bad", [["ACCESS DENIED"], ["SUCCESS", "SUCCESS"]], ids=["changed", "not repeated"])
def test_results_are_never_touched(lab: Lab, bad: list[str]) -> None:
    """Even if a user is called like a part of them."""
    good = ["SUCCESS", "SUCCESS", "NAME NOT FOUND"] if len(bad) > 1 else ["NAME NOT FOUND"]
    path, on = r"C:\Acme\found.txt", Machine(user="Found")
    logs = [script(*reads(8), *(("CreateFile", path, result) for result in results)) for results in (good, bad)]
    main = lab.compare(runs(logs[0], on=on), play(logs[1], 9, on=on), redact=True).items[0]
    assert r"CreateFile C:\Acme\<user>.txt" in main.summary
    assert "NAME NOT FOUND" in main.summary
    assert main.good and main.good.result == "NAME NOT FOUND"


def test_paths_in_the_conditions(lab: Lab) -> None:
    """Some conditions are about one file, and its path is a part of their name."""
    notes = r"C:\Users\kim\notes.txt"

    def app(log: Capture, *, year: int = 2024, day: int = 1, version: str = "2.0") -> None:
        process = log.start()
        module = process.load(r"C:\Users\kim\engine.dll", version=version)
        process.main.do("Load Image", module.path, Image_Base=module.base, Image_Size=module.size)
        process.main.do("QueryNetworkOpenInformationFile", notes, LastWriteTime=(134_000 + day) * 10**12)
        for operation, path in (*reads(8), ("CreateFile", rf"C:\Users\kim\report-{year}.xlsx")):
            process.main.do(operation, path)
        process.exit()

    good, bad = runs(app), play(app, 9, year=2025, day=2, version="3.0")
    plain, report = (lab.compare(good, bad, redact=redact) for redact in (False, True))
    names = [condition.name for condition in report.conditions]
    assert names == [re.sub("kim", "<user>", condition.name) for condition in plain.conditions]
    assert [name for name in names if "<user>" in name]
    assert "kim" not in output(report).lower()


def test_secret_in_the_environment(lab: Lab) -> None:
    good = script(*reads(8), environment={"API_TOKEN": "hunter2", "MODE": "fast"})
    bad = script(*reads(8), environment={"MODE": "safe"})
    report = lab.compare(runs(good), play(bad, 9), redact=True)
    conditions = [(condition.name, condition.good, condition.bad) for condition in report.conditions]
    assert conditions == [
        ("Environment variable API_TOKEN", [HIDDEN], ["(not set)"]),
        ("Environment variable MODE", ["fast"], ["safe"]),
    ]


@pytest.mark.parametrize("process", ["7z.exe", "app.exe"])
def test_password_that_only_this_program_expects(lab: Lab, process: str) -> None:
    """The line is a condition for 7z.exe itself, and for app.exe it is in the event that starts 7z.exe."""

    def app(log: Capture, *, password: str) -> None:
        parent = log.start()
        log.start(r"C:\Program Files\7-Zip\7z.exe", rf"x -p{password} C:\in\a.7z", by=parent).exit()
        parent.exit()

    good, bad = runs(app, password="hunter2"), play(app, 9, password="Tr0ub4dor")
    text = output(lab.compare(good, bad, process=process, redact=True))
    assert rf"x -p{HIDDEN} C:\in\a.7z" in text
    assert not re.search("hunter2|Tr0ub4dor", text)


@pytest.mark.parametrize(
    "marked",
    [
        "--password=«hunter2»",
        "--password «hunter2»",
        "/password:«hunter2»",
        '--password «"correct horse battery"»',
        "-p «hunter2»",
        "/p:«hunter2»",
        "PGPASSWORD=«hunter2»",
        "Server=db;User Id=sa;Password=«hunter2»;",
        "https://«kim:hunter2»@example.org/x",
        "--api-key «hunter2»",
        "--client-secret=«hunter2»",
        "Authorization: «Bearer hunter2»",
        "--authorization «Basic» «aHVudGVyMg==»",
        "?access_token=«hunter2»&x=1",
        'Password=«"token=hunter2 x"»',
        '{"token": «"hunter2"»}',
        "--pass «'hunter2'»",
        "-pw «hunter2»",
        r"7z.exe x -p«hunter2» C:\in\backup.7z -oC:\out",
        r'"C:\Program Files\WinRAR\Rar.exe"  a  -hp«hunter2»  "C:\My Files\x.rar"',
        "mysql.exe -u root -p«hunter2» shop",
        "curl.exe -u «kim:hunter2» https://api.example.com/v1",
        "curl.exe --user «kim:hunter2» https://api.example.com/v1",
        'curl.exe -H "X-Api-Key: «hunter2»" -H "Accept: text/html" https://api.example.com/v1',
        r"schtasks.exe /create /tn Job /tr C:\a.exe /sc daily /ru kim /rp «hunter2»",
        r"net.exe use Z: \\srv\share «hunter2» /user:CORP\kim",
        r"C:\Windows\System32\net.exe user kim «hunter2» /add",
        "powershell.exe -Command \"$p = ConvertTo-SecureString «'hunter2'» -AsPlainText -Force\"",
        'powershell.exe New-LocalUser kim -Password «(ConvertTo-SecureString» «"hunter2"» -AsPlainText -Force)',
        'app.exe "--password=«correct horse battery»" --go',
        "app.exe --password=«Xk9&hunter2;zz,q7» --go",
        'app.exe "--Smtp:Password=«correct horse battery»" --go',
        "app.exe --Smtp:Password «Xk9&hunter2» --go",
        "app.exe --no-password --token «hunter2»",
        "app.exe --password «-hunter2» --go",
        "app.exe --password «key:hunter2» --go",
        "app.exe --password=«Xk9'hunter2» --go",
        r'app.exe {"password": «"Xk9\"hunter2"»}',
        "app.exe DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=«hunter2hunter2==»;EndpointSuffix=x.net",
        "msiexec.exe /i office.msi PIDKEY=«ABCDE-FGHIJ-KLMNO-PQRST-UVWXY»",
        "cscript.exe slmgr.vbs /ipk «ABCDE-FGHIJ-KLMNO-PQRST-UVWXY»",
        "app.exe --pw «hunter2»",
        "app.exe --pw=«hunter2»",
        "app.exe --pin «4711» /otp:«123456»",
        "app.exe -Credential «kim:hunter2»",
        r"psexec.exe \\srv -u kim -p «hunter2» cmd",
        "sqlcmd.exe -S srv -U sa -P «hunter2»",
        "sqlcmd.exe -S srv -U sa -P«hunter2»",
        "wmic.exe /node:srv /user:kim /password:«hunter2» os get name",
        "cmdkey.exe /add:srv /user:kim /pass:«hunter2»",
        r"sc.exe config Svc obj= .\kim password= «hunter2»",
        "git.exe clone https://«kim:hun@ter2»@example.org/x.git",
        "git.exe clone https://«a1b2c3d4e5f6a7b8c9d0»@example.org/x.git",
        f"git.exe -c http.extraHeader «glpat-{'x1' * 10}»",  # not in one piece, or scanners take it for a leak
        f"app.exe «sk_live_{'x1' * 12}»",
        r'cmd.exe /d /s /c ""C:\Program Files\MySQL\mysql.exe" -u root -p«hunter2»"',
        r'cmd.exe /c "app.exe --token «\"correct horse\"» --mode \"a b\"" --go',
        "C:/xampp/mysql/bin/mysqldump.exe -uroot -p«hunter2» shop",
        "mariadb-dump.exe -uroot -p«hunter2» shop",
        "net.exe use Z: https://dav.example.com/x «hunter2» /user:kim",
        "net1.exe users guest1 «hunter2» /add",
        "curl.exe --cert «client.pem:hunter2» -x «kim:hunter2@proxy:8080» https://example.com/x",
        "powershell.exe -NoProfile -EncodedCommand «aAB1AG4AdABlAHIAMgA=» -Wait",
        "pwsh.exe -e «aAB1AG4AdABlAHIAMgA=»",
        "tailscale.exe up --authkey=«hunter2»",
        "msiexec.exe /i a.msi TS_AUTHKEY=«hunter2» SKEY=«hunter2» ADMINPW=«hunter2» /qn",
        "app.exe --encryptionkey «hunter2»",
        "app.exe Driver={SQL Server};Server=db;Uid=sa;Pwd=«{hunt;er}}2}»;Encrypt=yes",
        "MSBuild.exe app.sln -p:PublishDir=out -p:CertificatePassword=«hunter2»",
        "app.exe -p:«aHVudGVyMg==»",
        'app.exe --db "Server=x;User Id=sa;Password=«ab,hunter3 hunter4»;Database=y"',
        "app.exe Server=x;Password=«ab&hunter2» --mode fast",
        "app.exe Password=«ab&hunter2;Server=x» --mode fast",
        "app.exe --authorization «token» «hunter2» --mode fast",
    ],
)
def test_secret_in_a_command_line(marked: str) -> None:
    """What stands in «» is hidden. The rest keeps its spelling, quotes and blanks included."""
    line = re.sub("[«»]", "", marked)
    assert Redactor([]).command_line(line) == re.sub("«.*?»", HIDDEN, marked)


@pytest.mark.parametrize(
    "token",
    [
        f"gho_{'x1' * 10}", f"github_pat_{'x1' * 10}", f"sk-{'x1' * 10}", f"rk_live_{'x1' * 10}", f"xoxb-{'x1' * 5}",
        f"AKIA{'X1' * 8}", f"ASIA{'X1' * 8}", f"AIza{'x1' * 15}", f"eyJ{'x1' * 5}.{'x1' * 5}.{'x1' * 5}",
        f"npm_{'x1' * 18}", f"hf_{'xY' * 17}", "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY",
    ],
)  # fmt: skip
def test_token_of_a_known_form(token: str) -> None:
    """Nothing announces it, for example in a path."""
    assert Redactor([]).text(rf"C:\Acme\{token}\x") == rf"C:\Acme\{HIDDEN}\x"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Server=x;User Id=sa;Password=ab&hunter2;Database=y", "Server=x;User Id=sa;Password=<redacted>;Database=y"),
        ("Server=x; Pwd=ab, hunter2 ; Database=y", "Server=x; Pwd=<redacted>; Database=y"),
        ("Password=ab&hunter2;Server=x", "Password=<redacted>;Server=x"),
        ("?token=hunter2&page=2", "?token=<redacted>&page=2"),
        ("Authorization: ApiKey hunter2", "Authorization: <redacted>"),
    ],
)
def test_where_the_value_of_a_secret_ends(text: str, expected: str) -> None:
    assert Redactor([]).text(text) == expected


@pytest.mark.parametrize(
    "name",
    [
        "PassPhrase", "passcode", "PASSWD", "DB_PWD", "SessionCookie", "sessionid", "X-Signature", "sig", "proxyAuth",
        "SerialNumber", "privatekey", "licensekey", "productkey", "pidkey", "ApiKey2",
    ],
)  # fmt: skip
def test_names_of_secrets(name: str) -> None:
    assert Redactor([]).text(f"{name}=hunter2") == f"{name}={HIDDEN}"


@pytest.mark.parametrize(
    "marked",
    [
        "7za.exe x -p«hunter2» a.7z",
        "7zg.exe x -p«hunter2» a.7z",
        "7zr.exe x -p«hunter2» a.7z",
        "unrar.exe x -p«hunter2» a.rar",
        "rar.exe a -p«hunter2» a.rar",
        "winrar.exe a -hp«hunter2» a.rar",
        "mysqladmin.exe -p«hunter2» status",
        "mysqldump.exe -p«hunter2» shop",
        "osql.exe -U sa -P«hunter2»",
        "bcp.exe shop out a.txt -U sa -P«hunter2»",
        "curl.exe -U «kim:hunter2» https://api.example.com/v1",
        "curl.exe --proxy-user «kim:hunter2» https://api.example.com/v1",
        "curl.exe -su «kim:hunter2» https://api.example.com/v1",
        "app.exe --authorization «Digest» «hunter2»",
        "app.exe --authorization «Negotiate» «hunter2»",
        "Authorization: «Digest hunter2»",
        "net1.exe user kim «hunter2» /add",
        "net user kim «hunter2» /add",
        r"net.exe use \\srv\share «hunter2»",
    ],
)
def test_password_that_the_program_takes_without_a_name(marked: str) -> None:
    test_secret_in_a_command_line(marked)


@pytest.mark.parametrize(
    "line",
    [
        "app.exe --port 8080 --keyboard us --monkey 3 --author kim --bypass 1 --spin 2 --pin-to-taskbar no",
        "app.exe --sort=key --at:12:30 /from:C:/token out.txt",
        r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Themes",
        r'"C:\Program Files\App\app.exe"  --home "C:\My Files" --mode fast',
        r"7z.exe x C:\in\a.7z -oC:\out -y",
        r"net.exe use Z: \\srv\share /delete",
        "net.exe user kim /active:yes",
        "curl.exe -o x -L https://example.org/x?y=1&z=2 --user-agent 'a b'",
        "System.Core, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089",
        'git.exe commit -m "do not print the --password"',
        "dotnet.exe publish -c Release -p:PublishSingleFile=true /p:Platform=x64",
        "powershell.exe -ExecutionPolicy Bypass -ep Bypass -File a.ps1",
        "app.exe --hotkey F9 --monkey=1 --turkey 2",
    ],
)
def test_ordinary_command_line_stays(line: str) -> None:
    assert Redactor([]).command_line(line) == line


@pytest.mark.parametrize(
    "text",
    [
        r"C:\Windows\System32\passwordless.dll", r"HKLM\Software\Microsoft\Cryptography", "--port 8080 --verbose",
        "C:\\Program Files\\App\\token_ring.dll", r"C:\Users\Public\Documents\a.txt",
        r"C:\dev\node_modules\react@18.2.0\index.js", r"C:\Acme\icon@2x.png",
        r"C:\go\pkg\mod\golang.org\x\sys@v0.15.0\windows", r"C:\dev\.pnpm\x@npm.1\index.js",
    ],
)  # fmt: skip
def test_ordinary_text_stays(text: str) -> None:
    assert Redactor([]).text(text) == text


def test_user_name_inside_another_word_stays(lab: Lab) -> None:
    good = script(*reads(3), ("CreateFile", r"C:\Acme\kimono.txt"))
    bad = script(*reads(3), ("CreateFile", r"C:\Acme\kimono.txt", "ACCESS DENIED"))
    report = lab.compare(runs(good, on=PC), play(bad, 9, on=PC), redact=True)
    assert report.items[0].path == r"C:\Acme\kimono.txt"


def test_events_are_a_list_with_and_without_redaction(lab: Lab) -> None:
    """A report may ask for several at once."""
    app = script(("CreateFile", r"C:\Users\kim\a"), ("CreateFile", r"C:\Users\kim\b"))
    lab.compare(runs(app), play(app, 9), redact=True)
    assert lab.comparison
    events = lab.comparison.analysis.lens.good[0].run.events
    first = next(number for number, event in enumerate(events) if event.path.endswith("a"))
    assert [event.path for event in events[first : first + 2]] == [r"C:\Users\<user>\a", r"C:\Users\<user>\b"]


def test_only_what_is_shown_costs_time(lab: Lab) -> None:
    """A log can have a million events, and a report shows a few of them. Without thread IDs it looks at more."""

    class Counting(Redactor):
        texts = 0

        def text(self, text: str) -> str:
            self.texts += 1
            return super().text(text)

    logs = [*runs(script(*reads(1000))), play(script(*reads(500), status=5), 9)]
    *good, bad = lab.save(logs, csv=True, without=("TID",))
    lab.compare(good, bad)
    assert lab.comparison
    lens = lab.comparison.analysis.lens
    counting = Counting([view.run for view in (*lens.good, *lens.bad)])
    build_report(lab.comparison, top=20, redactor=counting)
    assert counting.texts < 500


def test_texts_that_want_to_be_in_the_way() -> None:
    """A program chooses the names it asks for. Windows allows 32,767 characters, and malware may use them all."""
    pieces = (
        "1pass", "auth", "a.", "a@", "a@a.", "://", "a:", "key=", "-p ", '"', "'", '\\"', '"\\" \\"', "= '", "a ", "\\",
        "-1", "ABCDE-", "eyJaaaaaaaaaa.", "S-1-5-21-1", "C:\\Users\\a ", "\\Users/", "\\\\a.", "\\\\\\\\", "a_",
        "key={", "key={}}", "-p:a.", "/a:\\\\a", "/a ", "/a/AppData/", "\\UNC\\", "\\Device\\Mup\\;", "file://a",
        "\\##a", "i\u0307",
    )  # fmt: skip
    crafted = [f"C:\\Users\\{'a_' * 40}{number}" for number in range(50_000)]
    with quickly(100):
        known = redactor(f"C:\\Users\\{'a_' * 16_000}", *crafted)
        for piece in pieces:
            text = (piece * 32_767)[:32_767]
            redactor(text)
            known.text(text)
            known.command_line(text)
