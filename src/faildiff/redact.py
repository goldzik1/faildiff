"""Replace names and secrets in everything that a report is built from.

This is pattern matching. It finds what the logs name as user, computer or account ID and what looks
like a secret. A document title in a path stays: read a report before sharing it.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from copy import copy
from dataclasses import replace
from itertools import chain
from typing import overload

from .compare import Analysis, Comparison
from .conditions import Condition
from .details import ENTRIES, ENTRY_SEPARATOR, is_network
from .differences import STEPS, Difference, Kind
from .identity import Key
from .model import Event, Process, Run
from .normalize import COMMON_WORDS, account_name
from .passwords import HIDDEN, hide_arguments, hide_secrets, names_secret, split_arguments
from .scope import wildcards
from .views import Lens, View

_SID = re.compile(r"S-1-(?:5-21|12-1)(?:-\d+)++", re.IGNORECASE)
# "react@18.2.0" and "sys@v0.15.0" are versions and "icon@2x.png" a size.
_MAIL = re.compile(r"(?<![\w.+-])[\w.+-]++(?:@|%40)(?!v?\d+\.\d|\dx\.)(?=[\w.-]*?\.[A-Za-z]{2})[\w-]++(?:\.[\w-]++)++")

_ACCOUNT = r"""[^\\/"\[\]:;|=,+*?<>@\s]++"""  # a name as Windows allows it, up to the first blank
_PROFILE = rf"""(?P<name>{_ACCOUNT}(?:[ ](?!-){_ACCOUNT})*+(?=[\\/"';,|]|$)|{_ACCOUNT})"""  # with blanks, if it ends
_PROFILES = [
    re.compile(form, re.IGNORECASE)
    for form in (
        # At the root of a volume. HKLM\SAM\...\Users\Names and src\users\index.ts are something else.
        r"""(?:^|[:$%}\]\s"'=,;|(]|[\\/][a-z]|(?:volume|copy)\d++)[\\/]++(?:users|documents and settings)[\\/]++"""
        rf"{_PROFILE}",
        # On a server: \\server\users\, \\?\UNC\server\users\ and \Device\Mup\server\users\.
        rf"(?:\\\\|\\unc\\|\\device\\(?:mup|lanmanredirector)(?:\\;[^\\]*+)*+\\)[\w.-]++\\users\$?\\{_PROFILE}",
        # Only a profile has these, wherever it is: in Windows.old or on the server for roaming profiles.
        rf"[\\/](?P<name>{_ACCOUNT}(?:[ ]{_ACCOUNT})*+)[\\/]++"
        r"(?:appdata[\\/]++(?:local|locallow|roaming)|ntuser\.dat)(?![\w-])",
    )
]
_PROFILE_VERSION = re.compile(r"\.v\d$", re.IGNORECASE)  # of a roaming profile: kim.V6

_SERVER = r"(?P<name>[\w-][\w.-]*+)"
_SERVERS = [
    re.compile(form, re.IGNORECASE)
    for form in (
        # JSON doubles every backslash: "\\\\server\\share" names a computer, "\\Microsoft\\Windows" does not.
        rf"""(?<![^\s"'=,;(|])(?P<slash>\\{{1,2}})(?P=slash){_SERVER}(?:(?P=slash)(?!\\)|[@*]|$)""",
        rf"\\(?:unc|device\\(?:mup|lanmanredirector)(?:\\;[^\\]*+)*+)\\{_SERVER}(?=\\|$)",  # \\?\UNC\server\share
        rf"[/-]\w++:\\\\{_SERVER}\\",  # /LOG:\\server\share
        rf"(?:\b(?:file|smb):|(?<![^\s\"'=]))//{_SERVER}/",
        rf"\\##{_SERVER}#",  # Explorer remembers \\server\share as ##server#share
    )
]
# An address, or what Docker, WSL, multicast and reverse lookups call this computer or a group.
_NO_COMPUTER = re.compile(r"[\d.]*+|.*:.*|.*\.(?:docker\.internal|localhost|mcast\.net|arpa)", re.IGNORECASE)
_HOST_VARIABLES = ("COMPUTERNAME", "USERDOMAIN", "USERDNSDOMAIN", "CLIENTNAME")
_HOST_VALUES = ("\\tcpip\\parameters\\hostname", "\\tcpip\\parameters\\nv hostname")

# These tell nothing about anybody, and most are ordinary words in paths: HKLM\System must not become HKLM\<user>.
_ORDINARY = COMMON_WORDS | {
    "..", "all users", "azuread", "console", "current", "default user", "desktop", "desktop.ini", "files", "hp",
    "localhost", "localservice", "microsoft", "microsoftaccount", "network", "networkservice", "office", "owner",
    "server", "software", "systemprofile", "workgroup",
}  # fmt: skip
_MOST_NAMES, _LONGEST_NAME = 5000, 100  # a log with more or longer ones wants to be in the way
_SYSTEM_PID = 4

_VARIABLE = "Environment variable "
_NO_VALUE = ("(not set)", "(empty)", "(none)")


class _Names:
    """Names of people, or of computers. Those that mean the same one share a number."""

    def __init__(self, word: str):
        self._word = word
        self._numbers: dict[str, int] = {}

    def add(self, *names: str) -> None:
        """Learn names of one person. If one of them is known already, the others are of the same person."""
        if len(self._numbers) >= _MOST_NAMES:
            return
        new = [name for name in map(_lower, names) if _is_personal(name)]
        known = (self._numbers[owner] for owner in map(self._owner, new) if owner in self._numbers)
        number = next(known, max(self._numbers.values(), default=0) + 1)
        self._numbers = dict.fromkeys(new, number) | self._numbers

    def _owner(self, name: str) -> str:
        """The known name behind a DOS name such as annako~1 or anna~1.kow. Other names stand for themselves."""
        start, is_short, _ = name.partition("~")
        if not is_short:
            return name
        return next((known for known in self._numbers if re.sub("[ .]", "", known).startswith(start)), name)

    def marks(self) -> dict[str, str]:
        """What to write in place of each name. A number is needed only to tell several people apart."""
        is_one = len(set(self._numbers.values())) == 1
        return {name: f"<{self._word}{'' if is_one else number}>" for name, number in self._numbers.items()}


class Redactor:
    """Learns the names in some runs and writes marks in their place.

    `folders` are those that the user has named. A warning can quote them, and they can lead through a profile.
    """

    def __init__(self, runs: Sequence[Run], folders: Iterable[str] = ()):
        users, hosts = _Names("user"), _Names("host")
        for run in runs:
            _learn_accounts(run, users, hosts)
        servers: dict[str, None] = {}
        profiles: dict[str, None] = {}
        for text in dict.fromkeys(chain(folders, *map(_texts, runs))):
            servers |= dict.fromkeys(share["name"] for form in _SERVERS for share in form.finditer(text))
            profiles |= dict.fromkeys(profile["name"] for form in _PROFILES for profile in form.finditer(text))
        for name in servers:
            hosts.add(*_names_of(name))
        for name in sorted(profiles, key=lambda name: "~" in name):  # DOS names last, when all others are known
            users.add(_PROFILE_VERSION.sub("", name))
        self._marks = hosts.marks() | users.marks()
        self._numbered: dict[str, dict[str, str]] = {"sid": {}, "mail": {}}
        # Patterns of noise are in lower case, and there a Turkish capital "i" has become two characters.
        names = _any_of(self._marks).replace("i", "i\u0307?") if self._marks else "(?!)"
        self._names = re.compile(rf"(?<![^\W_]){names}(?![^\W_])", re.IGNORECASE)

    def names(self, text: str) -> str:
        """For names and for sentences that faildiff has written. Nothing is replaced for its form alone."""
        # The expression takes U+017F for an "s", lower() does not: such a spelling has no mark of its own.
        text = self._names.sub(lambda match: self._marks.get(_lower(match.group()), HIDDEN), text)
        return self._number(_SID, "sid", text)

    def text(self, text: str) -> str:
        """For a recorded path or value."""
        return self.names(self._number(_MAIL, "mail", hide_secrets(text)))

    def sought(self, text: str, found: Sequence[str]) -> str:
        """For a text that the user looks for. `found` are the paths with it, as the report shows them.

        A part of a name tells as much as the whole one, and a report cannot know what is a part of a name. So the
        text is shown only if each of these paths has it, too.
        """
        shown = self.text(text)
        return shown if found and all(map(wildcards(f"*{shown}*").match, found)) else HIDDEN

    def command_line(self, line: str, program: str = "") -> str:
        """`program` is the first word, if it is not part of `line`."""
        return self.names(self._number(_MAIL, "mail", hide_arguments(line, program)))

    def _number(self, form: re.Pattern[str], word: str, text: str) -> str:
        """<mail> for the first address that the report shows, <mail2> for the second, and so on."""
        known = self._numbered[word]

        def mark(match: re.Match[str]) -> str:
            return known.setdefault(match.group().lower(), f"<{word}{len(known) + 1 if known else ''}>")

        return form.sub(mark, text)

    def apply(self, comparison: Comparison) -> None:
        """Replace all recorded text in place. The runs are compared, so from here on it is only shown."""
        analyses = (comparison.analysis, *comparison.alone)
        for analysis in analyses:
            self._analysis(analysis)
        views = (view for analysis in analyses for view in (*analysis.lens.good, *analysis.lens.bad))
        for run in {id(view.run): view.run for view in views}.values():
            self.apply_to_run(run)
        comparison.folds = [replace(fold, label=self.names(fold.label)) for fold in comparison.folds]
        comparison.warnings = [self.names(warning) for warning in comparison.warnings]

    def _analysis(self, analysis: Analysis) -> None:
        lens = analysis.lens
        for difference in (*analysis.differences, *analysis.bookkeeping):
            self._difference(difference, lens)
        program = lens.reference.run.processes[lens.reference.run.targets[0]].name
        analysis.conditions = [self._condition(condition, program) for condition in analysis.conditions]
        analysis.noise.patterns = [self.text(pattern) for pattern in analysis.noise.patterns]
        analysis.hidden = [self.text(path) for path in analysis.hidden]
        # A copy, because the noise still tells habits by the recorded names of the processes.
        analysis.lens = copy(lens)
        analysis.lens.table = copy(lens.table)
        analysis.lens.table.roles = [replace(role, name=self.names(role.name)) for role in lens.roles]

    def _difference(self, difference: Difference, lens: Lens) -> None:
        difference.searched = [self.text(folder) for folder in difference.searched]
        if difference.kind is Kind.RESULT_CHANGED or any(change.field == STEPS for change in difference.changes):
            return  # results are never touched, and numbers of steps are no names
        difference.changes = [
            replace(
                change,
                good=self._values(change.good, change.field, lens.good, difference.key),
                bad=self._values(change.bad, change.field, lens.bad, difference.key),
                same=self._values(change.same, change.field, lens.bad, difference.key),
            )
            for change in difference.changes
        ]

    def _values(self, values: list[str], field: str, views: Sequence[View], key: Key) -> list[str]:
        """Values of a Detail field, each redacted like the event it comes from: only the event says what it is."""
        shown: dict[str, str] = {}
        for view in (view for view in views if key in view.facts):
            facts = view.facts[key]
            for position in facts.fields.get(field, {}).values():
                event = view.run.events[position]
                shown[(event.detail or {}).get(field, "")] = self._field(event, field)
            if field == "Result":  # of a request that is not repeated
                shown |= {result: result for result in facts.results}
        return [shown[value] if value in shown else self.text(value) for value in values]

    def _condition(self, condition: Condition, program: str) -> Condition:
        name = condition.name

        def shown(value: str) -> str:
            if value in _NO_VALUE:
                return value
            if name == "Arguments":
                return self.command_line(value, program)
            if name.startswith(_VARIABLE):
                return self._variable(name.removeprefix(_VARIABLE), value)
            return self.text(value)

        return Condition(self.text(name), list(map(shown, condition.good)), list(map(shown, condition.bad)))

    def apply_to_run(self, run: Run) -> None:
        run.label = self.names(run.label)
        run.host = replace(run.host, computer=self.names(run.host.computer))
        run.processes = [self._process(process) for process in run.processes]
        run.events = _ShownEvents(run.events, self._event)

    def _process(self, process: Process) -> Process:
        return replace(
            process,
            name=self.names(process.name),
            image_path=self.text(process.image_path),
            command_line=self.command_line(process.command_line),
            user=self.names(process.user),
            current_directory=self.text(process.current_directory),
            environment={name: self._variable(name, value) for name, value in process.environment.items()},
            modules={self.text(path): build for path, build in process.modules.items()},
        )

    def _event(self, event: Event) -> Event:
        frames = tuple(replace(frame, module=self.names(frame.module)) for frame in event.caller.frames)
        return replace(
            event,
            path=self.names(event.path) if is_network(event.operation) else self.text(event.path),
            detail=event.detail and {field: self._field(event, field) for field in event.detail},
            caller=replace(event.caller, frames=frames),
        )

    def _field(self, event: Event, field: str) -> str:
        detail = event.detail or {}
        value = detail.get(field, "")
        if field == "Data" and detail.get("Type") not in ("REG_DWORD", "REG_QWORD"):  # a setting, not a password
            # The value without a name is that of the key. RegEnumValue has the name of the value in Detail.
            key = event.path.removesuffix("\\(Default)")
            return self._stored(value, key.rpartition("\\")[2], detail.get("Name", ""))
        if field.startswith("%"):
            return self._variable(field.strip("%"), value)
        return self.command_line(value) if field == "Command line" else self.text(value)

    def _variable(self, name: str, value: str) -> str:
        """PWD is the folder in which a Unix shell works. Everywhere else it is a password."""
        return self._stored(value, *[name] * (name not in ("PWD", "OLDPWD")))

    def _stored(self, value: str, *names: str) -> str:
        """What the registry or the environment holds. The name can tell that it is a secret, the data does not."""
        return HIDDEN if value and any(map(names_secret, names)) else self.command_line(value)


class _ShownEvents(Sequence[Event]):
    """Stands in for the events of a run. A report shows a few of maybe a million, and only those cost time."""

    def __init__(self, events: Sequence[Event], redacted: Callable[[Event], Event]):
        self._events = events
        self._redacted = redacted
        self._shown: dict[int, Event] = {}

    def __len__(self) -> int:
        return len(self._events)

    @overload
    def __getitem__(self, position: int) -> Event: ...
    @overload
    def __getitem__(self, position: slice) -> list[Event]: ...
    def __getitem__(self, position: int | slice) -> Event | list[Event]:
        if isinstance(position, slice):
            return [self[number] for number in range(len(self))[position]]
        if position not in self._shown:
            self._shown[position] = self._redacted(self._events[position])
        return self._shown[position]


def _lower(name: str) -> str:
    """lower() makes two characters of U+0130, a capital "i" with a dot. An expression takes it for an "i"."""
    return name.lower().replace("i\u0307", "i")


def _names_of(computer: str) -> tuple[str, ...]:
    """The whole name and the short one."""
    return () if _NO_COMPUTER.fullmatch(computer) else (computer, computer.partition(".")[0])


def _is_personal(name: str) -> bool:
    """False for ordinary words, for accounts of computers such as pc-1$ and for what cannot be a name."""
    return 1 < len(name) <= _LONGEST_NAME and name[-1] != "$" and name not in _ORDINARY


def _any_of(names: Iterable[str]) -> str:
    """An expression for all names that writes their common beginnings once.

    So a word of a text is read once, and not again for each of 5000 names that a program has made up.
    """
    rests: dict[str, list[str]] = {}
    for name in names:
        rests.setdefault(name[:1], []).append(name[1:])
    longer = [re.escape(letter) + _any_of(rest) for letter, rest in rests.items() if letter]
    return f"(?:{'|'.join(longer + [''] * ('' in rests))})"


def _learn_accounts(run: Run, users: _Names, hosts: _Names) -> None:
    hosts.add(run.host.computer)
    # The local end of a connection has the whole name. All others are cut after 15 characters, and a CSV may lack them.
    ends = {event.path.partition(" -> ")[0].rpartition(":")[0] for event in run.events if is_network(event.operation)}
    # Before a program uses the network, it asks the registry for the whole name.
    ends |= {(event.detail or {}).get("Data", "") for event in run.events if event.path.lower().endswith(_HOST_VALUES)}
    for name in sorted(ends):
        if names := _names_of(name):
            hosts.add(run.host.computer, *names)
    # Process 4 is Windows itself. That tells what the domain of its accounts is called in the language of this Windows.
    of_windows = {process.user.rpartition("\\")[0] for process in run.processes if process.pid == _SYSTEM_PID}
    for process in run.processes:
        name, domain, block = account_name(process.user), process.user.rpartition("\\")[0], process.environment
        for host in (block.get(variable, "") for variable in _HOST_VARIABLES):
            hosts.add(*_names_of(host))
        if not process.user or _SID.fullmatch(process.user) or (name and domain not in of_windows):
            hosts.add(domain)
            folder = block.get("USERPROFILE", "").rstrip("\\").rpartition("\\")[2]
            users.add(name, block.get("USERNAME", ""), folder)


def _texts(run: Run) -> Iterator[str]:
    """All recorded text that can name a profile or a share. Arguments come one by one, because a blank ends them."""
    for process in run.processes:
        yield from (process.image_path, process.current_directory, *process.environment.values())
        yield from split_arguments(process.command_line)
    for event in run.events:
        yield event.path
        for field, value in (event.detail or {}).items():
            if field == "Command line":
                yield from split_arguments(value)
            elif field != ENTRIES:
                yield value
            elif (folder := event.path.rstrip("\\*")).lower().endswith("\\users"):  # the profiles of a whole computer
                yield from (f"{folder}\\{name}" for name in value.split(ENTRY_SEPARATOR))
