"""Replace names and secrets in everything that a report is built from.

This is pattern matching. It finds what the logs name as user, computer or account ID and what looks
like a secret. A document title in a path stays: read a report before sharing it.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from copy import copy
from dataclasses import replace
from typing import overload

from .compare import Analysis, Comparison
from .conditions import Condition
from .details import ENTRIES, ENTRY_SEPARATOR
from .differences import STEPS, Difference, Kind
from .identity import Key
from .model import Event, Process, Run
from .normalize import COMMON_WORDS, account_name
from .passwords import HIDDEN, hide_arguments, hide_secrets, names_secret, split_arguments
from .views import Lens, View

_SID = re.compile(r"S-1-(?:5-21|12-1)(?:-\d+)++", re.IGNORECASE)
# "react@18.2.0" is a version and "icon@2x.png" a size.
_MAIL = re.compile(r"(?<![\w.+-])[\w.+-]++(?:@|%40)(?!\d+\.\d|\dx\.)[\w-]++(?:\.[\w-]++)++")

_ACCOUNT = r"""[^\\/"\[\]:;|=,+*?<>@\s]++"""  # a name as Windows allows it, up to the first blank
# Profiles are at the root of a volume or share. HKLM\SAM\...\Users\Names and src\users\index.ts are something else.
_PROFILE = re.compile(
    r"""(?:^|[:$%}\]\s"'=,;|(]|[\\/][a-z]|(?:volume|copy)\d++)[\\/]++(?:users|documents and settings)[\\/]++"""
    rf"""(?P<name>{_ACCOUNT}(?:[ ](?!-){_ACCOUNT})*+(?=[\\/"';,|]|$)|{_ACCOUNT})""",
    re.IGNORECASE,
)
# JSON doubles every backslash: "\\\\server\\share" names a computer, "\\Microsoft\\Windows" does not.
# Nor does an IP address.
_SHARE = re.compile(
    r"""(?<![^\s"'=,;(|])(?P<slash>\\{1,2})(?P=slash)(?![\d.]++(?:[\\@]|$))(?P<name>[\w-][\w.-]*+)"""
    r"""(?:(?P=slash)(?!\\)|[@*]|$)"""
)
_HOST_VARIABLES = ("COMPUTERNAME", "USERDOMAIN", "USERDNSDOMAIN", "CLIENTNAME")

# These tell nothing about anybody, and most are ordinary words in paths: HKLM\System must not become HKLM\<user>.
_ORDINARY = COMMON_WORDS | {
    "..", "all users", "azuread", "console", "default user", "desktop", "desktop.ini", "files", "localhost",
    "localservice", "microsoft", "microsoftaccount", "network", "networkservice", "server", "software",
    "systemprofile", "workgroup",
}  # fmt: skip
_MOST_NAMES, _LONGEST_NAME = 500, 100  # a log with more or longer ones wants to be in the way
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
        new = [name for name in map(str.lower, names) if _is_personal(name)]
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
    """Learns the names in some runs and writes marks in their place."""

    def __init__(self, runs: Sequence[Run]):
        users, hosts = _Names("user"), _Names("host")
        for run in runs:
            _learn_accounts(run, users, hosts)
        servers: dict[str, None] = {}
        folders: dict[str, None] = {}
        for text in dict.fromkeys(text for run in runs for text in _texts(run)):
            servers |= dict.fromkeys(share["name"] for share in _SHARE.finditer(text))
            folders |= dict.fromkeys(profile["name"] for profile in _PROFILE.finditer(text))
        for name in servers:
            hosts.add(name, name.partition(".")[0])
        for name in sorted(folders, key=lambda name: "~" in name):  # DOS names last, when all others are known
            users.add(name)
        self._marks = hosts.marks() | users.marks()
        names = _any_of(self._marks) if self._marks else "(?!)"
        self._names = re.compile(rf"(?<![^\W_]){names}(?![^\W_])", re.IGNORECASE)

    def names(self, text: str) -> str:
        """For names and for sentences that rundiff has written. Nothing is replaced for its form alone."""
        # The expression takes U+017F for an "s", lower() does not: such a spelling has no mark of its own.
        text = self._names.sub(lambda match: self._marks.get(match.group().lower(), HIDDEN), text)
        return _SID.sub("<sid>", text)

    def text(self, text: str) -> str:
        """For a recorded path or value."""
        return self.names(_MAIL.sub("<mail>", hide_secrets(text)))

    def command_line(self, line: str, program: str = "") -> str:
        """`program` is the first word, if it is not part of `line`."""
        return self.names(_MAIL.sub("<mail>", hide_arguments(line, program)))

    def apply(self, comparison: Comparison) -> None:
        """Replace all recorded text in place. The runs are compared, so from here on it is only shown."""
        analyses = (comparison.analysis, *comparison.alone)
        for analysis in analyses:
            self._analysis(analysis)
        views = (view for analysis in analyses for view in (*analysis.lens.good, *analysis.lens.bad))
        for run in {id(view.run): view.run for view in views}.values():
            self._run(run)
        comparison.folds = [replace(fold, label=self.names(fold.label)) for fold in comparison.folds]
        comparison.warnings = [self.names(warning) for warning in comparison.warnings]

    def _analysis(self, analysis: Analysis) -> None:
        lens = analysis.lens
        for difference in (*analysis.differences, *analysis.bookkeeping):
            self._difference(difference, lens)
        program = lens.reference.run.processes[lens.reference.run.targets[0]].name
        analysis.conditions = [self._condition(condition, program) for condition in analysis.conditions]
        analysis.noise.patterns = [self.text(pattern) for pattern in analysis.noise.patterns]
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
                same=self._values(change.same, change.field, lens.good, difference.key),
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
                return self._stored(value, name.removeprefix(_VARIABLE))
            return self.text(value)

        return Condition(self.text(name), list(map(shown, condition.good)), list(map(shown, condition.bad)))

    def _run(self, run: Run) -> None:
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
            environment={name: self._stored(value, name) for name, value in process.environment.items()},
            modules={self.text(path): build for path, build in process.modules.items()},
        )

    def _event(self, event: Event) -> Event:
        frames = tuple(replace(frame, module=self.names(frame.module)) for frame in event.caller.frames)
        return replace(
            event,
            path=self.text(event.path),
            detail=event.detail and {field: self._field(event, field) for field in event.detail},
            caller=replace(event.caller, frames=frames),
        )

    def _field(self, event: Event, field: str) -> str:
        detail = event.detail or {}
        value = detail.get(field, "")
        if field == "Data":
            # The value without a name is that of the key. RegEnumValue has the name of the value in Detail.
            key = event.path.removesuffix("\\(Default)")
            return self._stored(value, key.rpartition("\\")[2], detail.get("Name", ""))
        if field == "Command line" or field.startswith("%"):  # %...% is a variable of the environment
            return self._stored(value, field)
        return self.text(value)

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


def _is_personal(name: str) -> bool:
    """False for ordinary words, for accounts of computers such as pc-1$ and for what cannot be a name."""
    return 1 < len(name) <= _LONGEST_NAME and name[-1] != "$" and name not in _ORDINARY


def _any_of(names: Iterable[str]) -> str:
    """An expression for all names that writes their common beginnings once.

    So a word of a text is read once, and not again for each of 500 names that a program has made up.
    """
    rests: dict[str, list[str]] = {}
    for name in names:
        rests.setdefault(name[:1], []).append(name[1:])
    longer = [re.escape(letter) + _any_of(rest) for letter, rest in rests.items() if letter]
    return f"(?:{'|'.join(longer + [''] * ('' in rests))})"


def _learn_accounts(run: Run, users: _Names, hosts: _Names) -> None:
    hosts.add(run.host.computer)
    # Process 4 is Windows itself. That tells what the domain of its accounts is called in the language of this Windows.
    of_windows = {process.user.rpartition("\\")[0] for process in run.processes if process.pid == _SYSTEM_PID}
    for process in run.processes:
        name, domain, block = account_name(process.user), process.user.rpartition("\\")[0], process.environment
        for host in (block.get(variable, "") for variable in _HOST_VARIABLES):
            hosts.add(host, host.partition(".")[0])
        if not process.user or (name and domain not in of_windows):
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
