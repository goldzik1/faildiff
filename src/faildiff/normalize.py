"""Fixed rewriting rules for paths, command lines and Detail values.

They only support noise learning. Two groups:

* Names of the environment: profile, TEMP, computer, user, account SID. These stand for
  the same thing in every run, so they are always replaced.
* Volatile tokens: GUIDs, dates, hex strings, long numbers. They are replaced only when
  the good runs do not agree on the literal. A CLSID that every good run opens is a
  constant; masking it would merge all COM lookups and hide a missing registration.
  Numbers below 1000 are never replaced, because small numbers tend to mean something.
  NumberedForms accepts them where good runs have ever other numbers.

Raw strings are never changed. Everything here produces keys for matching.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from typing import NamedTuple

from .model import Run, whole_number


class Token(NamedTuple):
    kind: str
    text: str
    literal: str  # what the good runs must agree on for the text to stay


Masked = tuple[str | Token, ...]
Texts = tuple[str, ...]

TEMPORARY = "tmp"
VOLATILE = r"<(?:guid|package|date|tmp|hex|id|volume|n)>"  # what a token looks like after rendering

_TOKENS = re.compile(
    r"""
    (?P<guid>(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f]))
  | (?P<package>s-1-15-[23](?:-[0-9]+)+)
  | (?P<date>(?<![0-9])
        (?:(?:19|20)[0-9]{2}(?P<sep>[-_.]?)(?:0[1-9]|1[0-2])(?P=sep)(?:0[1-9]|[12][0-9]|3[01])
          |(?:0[1-9]|[12][0-9]|3[01])(?P<mark>[-_.])(?:0[1-9]|[12][0-9]|3[01])(?P=mark)(?:19|20)[0-9]{2})
        # Digits behind a separator are a number of their own. They could be a process ID as well as a time.
        (?:t?[0-2][0-9][0-5][0-9](?:[0-5][0-9])?|[-_ t.]?[0-2][0-9][-_.:][0-5][0-9](?:[-_.:][0-5][0-9])?)?(?![0-9]))
  | (?P<tmp>(?<![^\\])(?:~df|[a-z]{1,3})(?=[0-9a-f]*[0-9])[0-9a-f]{1,16}(?=\.tmp(?![^\\])))
  | (?P<hex>(?<![0-9a-z])0x[0-9a-f]+(?![0-9a-z]))
  | (?P<n>(?<![0-9a-z])-?[0-9]{4,}(?![0-9a-z]))
  | (?P<id>(?<![0-9a-z])(?=[a-f]*[0-9])[0-9a-f]{8,}(?![0-9a-z]))
  | (?P<volume>(?<=\\harddiskvolume)[0-9]+)
    """,
    re.VERBOSE,
)
_BEHIND_DATE = re.compile(r"[-_. ]?[0-9]+")
_NUMBERS = re.compile(r"(<n>|<id>|(?<![0-9a-z])(?:(?:(?<!>)-)?[0-9]+|(?=[a-f]*[0-9])[0-9a-f]{4,7})(?![0-9a-z]))")
_EXAMPLES = {
    "<n>": re.compile("<n>|-?0*[1-9][0-9]*"),
    "<id>": re.compile("<id>|<n>|[0-9a-f]{4,7}"),  # by accident it has no letter, or zeros at the start are left out
}
_ACCOUNT_SID = re.compile(r"s-1-(?:5-21|5-5|12-1)(?:-[0-9]+)+")
_FIRST_USER_RID = 1000  # smaller numbers are built-in accounts and groups with a fixed meaning
_CONTROL_SET = re.compile(r"^(hklm\\system\\)controlset\d{3}(?=\\|$)")
_USER_CLASSES = re.compile(r"^hku\\<sid>_classes(?=\\|$)")
_USER_HIVE = re.compile(r"^hku\\<sid>(?=\\|$)")
_EPHEMERAL_PORT = 49152
_BUILT_IN_DOMAINS = frozenset(
    {"nt authority", "nt service", "nt virtual machine", "window manager", "font driver host", "builtin", "iis apppool"}
)

# Account names that also occur as ordinary words in paths. The profile folder is replaced anyway.
COMMON_WORDS = frozenset(
    {
        "admin", "administrator", "app", "apps", "data", "default", "demo", "dev", "developer", "guest", "home", "host",
        "local", "machine", "profile", "program", "public", "root", "sandbox", "service", "setup", "sys", "system",
        "temp", "test", "tester", "user", "users", "win", "windows", "work",
    }
)  # fmt: skip

# Windows Sandbox reads the files of Windows from the computer around it. Its DLLs are listed under the name of that
# share, although every program finds them in C:\Windows.
_SHARED_WINDOWS = re.compile(r"^\\device\\vmsmb\\vsmb-\{[0-9a-f-]{36}\}\\os(?=\\windows\\)", re.IGNORECASE)

# Applied when 32-bit and 64-bit builds are compared, see Condition "Architecture".
_BITNESS = (
    (re.compile(r"\\(?:syswow64|sysnative)(?=\\|$)"), r"\\system32"),
    (re.compile(r"\\wow6432node(?=\\|$)"), ""),
    (re.compile(r"\\program files \(x86\)(?=\\|$)"), r"\\program files"),
)


def usual_path(path: str, system_root: str) -> str:
    """Where a program would look for a DLL that Windows Sandbox shares with the computer around it."""
    return _SHARED_WINDOWS.sub(system_root[:2], path)


def render(masked: Masked, constants: frozenset[str]) -> str:
    """Build the key. Tokens listed in `constants` keep their text."""
    texts = (p if isinstance(p, str) else p.text if p.literal in constants else f"<{p.kind}>" for p in masked)
    return "".join(texts)


def shape(masked: Masked) -> str:
    """The key with every volatile token replaced, whether the good runs agree on it or not."""
    return render(masked, frozenset())


def constants(literal_sets: Iterable[AbstractSet[str]]) -> frozenset[str]:
    """Literals that every one of the given runs contains."""
    sets = list(map(frozenset, literal_sets))
    return frozenset.intersection(*sets) if sets else frozenset()


class NumberedForms:
    """Finds the form that a name or value is one more example of: `job-<n>` for `job-812`.

    `<n>` in a form says that the good runs have ever other numbers there. Then the count of digits
    means nothing. Only 0 is no example, because it often says that there is nothing.
    """

    def __init__(self, forms: Iterable[str]):
        self._forms = {form for form in forms if "<n>" in form or "<id>" in form}
        self._varying: dict[Texts, list[Texts]] = {}  # text around the numbers -> marks, "" for one that stays
        for form in sorted(self._forms):
            parts = _NUMBERS.split(form)
            marks = tuple(number if number in _EXAMPLES else "" for number in parts[1::2])
            known = self._varying.setdefault(tuple(parts[::2]), [])
            if marks not in known:
                known.append(marks)

    def __bool__(self) -> bool:
        return bool(self._forms)

    def find(self, text: str) -> str | None:
        parts = _NUMBERS.split(text)
        for marks in self._varying.get(tuple(parts[::2]), ()):
            if all(not mark or _EXAMPLES[mark].fullmatch(number) for number, mark in zip(parts[1::2], marks)):
                general = list(parts)
                general[1::2] = [mark or number for number, mark in zip(parts[1::2], marks)]
                if (form := "".join(general)) in self._forms:
                    return form
        return None


def with_examples(expression: str) -> str:
    """A regular expression for a form with `<n>` or `<id>`, changed to fit the examples as well."""
    for mark, examples in _EXAMPLES.items():
        expression = expression.replace(mark, f"(?>{examples.pattern})")
    return expression


def forms_of(values: Collection[str], known: AbstractSet[str]) -> dict[str, str]:
    """The form of each value: a known one that it is another example of, or else the value itself."""
    forms = NumberedForms(() if all(value in known for value in values) else known)
    return {value: value if value in known else forms.find(value) or value for value in values}


def common_form(values: Iterable[str]) -> str:
    """`job-<n>` for `job-812`, `job-7` and `job-95`. Empty when the values differ in anything but such numbers."""
    first, *others = [_NUMBERS.split(value) for value in values]
    if any(parts[::2] != first[::2] for parts in others):
        return ""
    form = list(first)
    for place in range(1, len(first), 2):
        numbers = {parts[place] for parts in (first, *others)}
        if len(numbers) > 1:
            if not all(map(_EXAMPLES["<n>"].fullmatch, numbers)):
                return ""
            form[place] = "<n>"
    return "".join(form)


def arguments(command_line: str) -> str:
    """The command line without its first word: how the program was found is not part of its identity."""
    text = command_line.strip()
    if text.startswith('"'):
        return text[1:].partition('"')[2].strip()
    return text.partition(" ")[2].strip()


@dataclass(frozen=True, slots=True)
class Surroundings:
    """What a log says about the computer and the account, in lower case."""

    folders: Mapping[str, str] = field(default_factory=dict)  # directory -> placeholder
    users: frozenset[str] = frozenset()
    computer: str = ""

    @classmethod
    def of(cls, run: Run) -> Surroundings:
        folders: dict[str, str] = {}
        for folder, mark in _own_folders(run):
            folders.setdefault(folder, mark)
        return cls(folders, frozenset(_users(run)), run.host.computer.lower())

    @classmethod
    def of_all(cls, known: Sequence[Surroundings]) -> Surroundings:
        folders = {folder: mark for each in reversed(known) for folder, mark in each.folders.items()}
        users = frozenset().union(*(each.users for each in known))
        return cls(folders, users, next((each.computer for each in known if each.computer), ""))


@dataclass(frozen=True, slots=True)
class Places:
    """Differences between the runs that are known before their events are read."""

    folders: Mapping[str, str] = field(default_factory=dict)  # directory -> placeholder
    program: str = ""  # file name of the program, when it is not the same in every run
    words: frozenset[str] = frozenset()  # names of accounts and computers that mean something else, too
    mixes_bitness: bool = False
    elsewhere: Surroundings = field(default_factory=Surroundings)  # from all logs, for what this one does not show


Replacement = tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]


@dataclass(slots=True)
class Normalizer:
    """Rules for one run, built from what its log says about its own environment."""

    replacements: list[Replacement]
    literals: set[str] = field(default_factory=set)
    temporary: set[str] = field(default_factory=set)  # literals of *.tmp names
    _cache: dict[tuple[str, bool, bool], Masked] = field(default_factory=dict)

    @classmethod
    def for_run(cls, run: Run, places: Places | None = None) -> Normalizer:
        places = places or Places()
        own, elsewhere = Surroundings.of(run), places.elsewhere
        # A log that begins after the start of the program does not show the environment.
        is_shown = any(run.processes[index].environment for index in run.targets)
        folders = {**({} if is_shown else elsewhere.folders), **own.folders}
        folders |= {folder.rstrip("\\").lower(): mark for folder, mark in places.folders.items()}
        folders = {folder: mark for folder, mark in folders.items() if len(folder) > 3}
        rules: list[Replacement] = [(_SHARED_WINDOWS, run.host.system_root[:2].lower())]
        if folders:
            rules.append((_whole(*folders), lambda match: folders[match.group()]))
        if len(computer := own.computer or elsewhere.computer) > 2 and computer not in places.words:
            rules.append((_whole(computer), "<host>"))
        if users := (own.users or elsewhere.users) - places.words:
            rules.append((_whole(*users), "<user>"))
        if places.program:
            name = places.program.lower()
            stem = name.rpartition(".")[0]
            rules.append((_whole(name), "<program>"))
            if len(stem) > 3 and stem not in COMMON_WORDS:
                rules.append((_whole(stem), "<program>"))
        if places.mixes_bitness:
            rules += _BITNESS
        return cls(rules)

    def mask(self, text: str, *, network: bool = False, is_value: bool = False) -> Masked:
        key = (text, network, is_value)
        found = self._cache.get(key)
        if found is None:
            text = _endpoints(text) if network else text
            if text.endswith("\\") and len(text) > 3 and not is_value:
                text = text[:-1]
            found = self._cache[key] = self._mask(text)
            for part in found:
                if isinstance(part, Token):
                    self.literals.add(part.literal)
                    if part.kind == TEMPORARY:
                        self.temporary.add(part.literal)
        return found

    def _mask(self, text: str) -> Masked:
        text = text.lower()
        if text.startswith(("\\\\?\\", "\\??\\")):
            text = text[4:]
        for pattern, mark in self.replacements:
            text = pattern.sub(mark, text)
        text = _ACCOUNT_SID.sub(_account, text)
        text = _CONTROL_SET.sub(r"\1currentcontrolset", text)
        text = _USER_CLASSES.sub(r"hkcu\\software\\classes", text)
        text = _USER_HIVE.sub("hkcu", text)
        parts: list[str | Token] = []
        end = 0
        for match in _TOKENS.finditer(text):
            kind, found = match.lastgroup or "", match.group()
            # A time or a process ID behind a date makes it the day of this run. Tomorrow it will be another one.
            behind = _BEHIND_DATE.match(text, match.end()) if kind == "date" else None
            parts += [text[end : match.start()], Token(kind, found, found + behind.group() if behind else found)]
            end = match.end()
        parts.append(text[end:])
        return tuple(part for part in parts if part)


def _account(match: re.Match[str]) -> str:
    sid = match.group()
    rid = whole_number(sid.rpartition("-")[2])
    is_built_in = sid.startswith("s-1-5-21") and rid is not None and rid < _FIRST_USER_RID
    return f"<machine>-{rid}" if is_built_in else "<sid>"


def _own_folders(run: Run) -> Iterable[tuple[str, str]]:
    """Directories that belong to the environment: Windows, the user's profile and TEMP."""
    yield run.host.system_root.rstrip("\\").lower(), "<windir>"
    profiles = []
    for index in run.targets:
        process = run.processes[index]
        for variable in ("TEMP", "TMP"):
            if folder := process.environment.get(variable, "").rstrip("\\").lower():
                yield folder, "<temp>"
        if folder := process.environment.get("USERPROFILE", "").rstrip("\\").lower():
            profiles.append(folder)
        if name := account_name(process.user):
            profiles.append(f"c:\\users\\{name}")
    for profile in profiles:
        parent, _, name = profile.rpartition("\\")
        short = re.sub(r"[^0-9a-z_-]", "", name)[:6]
        for folder in (profile, f"{parent}\\{short}~1"):  # TEMP often uses the DOS name
            yield f"{folder}\\appdata\\local\\temp", "<temp>"
            yield folder, "<profile>"


def _users(run: Run) -> set[str]:
    names = {account_name(process.user) for process in run.processes}
    names |= {run.processes[index].environment.get("USERNAME", "").lower() for index in run.targets}
    return {name for name in names if len(name) > 2 and name not in COMMON_WORDS}


def account_name(user: str) -> str:
    """Name of a real account in lower case, "" for service accounts and for one whose name is not known."""
    domain, _, name = user.lower().rpartition("\\")
    return "" if domain in _BUILT_IN_DOMAINS or is_sid(name) else name


def is_sid(user: str) -> bool:
    """Procmon writes the ID of an account when it cannot find the name."""
    return user.lower().startswith("s-1-")


def words_among_names(runs: Sequence[Run], known: Sequence[Surroundings]) -> frozenset[str]:
    """Names of accounts and computers that a run without them has in its paths, too.

    An account can have the same name as the folder of the program. The profile of another account does not count.
    """
    every = Surroundings.of_all(known)  # for a log that does not show its own names, as in Normalizer.for_run()
    names = [(each.users or every.users) | {each.computer or every.computer} - {""} for each in known]
    everyone: frozenset[str] = frozenset().union(*names)
    found: set[str] = set()
    for run, own in zip(runs, names):
        if others := everyone - own:
            search = re.compile(rf"(?<!\\users\\){_whole(*others).pattern}")
            paths = {event.path for event in run.events} | {process.image_path for process in run.processes}
            found.update(name for path in paths for name in search.findall(path.lower()))
    # The search finds only the longest name in a place: the computer "kim-pc", but not the account "kim" in it.
    return frozenset(found | {name for name in everyone if any(map(_whole(name).search, found))})


def _whole(*texts: str) -> re.Pattern[str]:
    """Finds each of the texts, unless it is part of a longer word. One search for thousands of names is fast."""
    longest_first = sorted(texts, key=lambda text: (-len(text), text))
    return re.compile(rf"(?<![0-9a-z])(?:{'|'.join(map(re.escape, longest_first))})(?![0-9a-z])")


def _endpoints(text: str) -> str:
    """Procmon writes "local:port -> remote:port". The local address is this machine, on both sides."""
    local, arrow, remote = text.partition(" -> ")
    if not arrow:
        return text
    own = local.rpartition(":")[0]
    ends = []
    for address in (local, remote):
        host, _, port = address.rpartition(":")
        if host == own:
            host = "<host>"
        if (whole_number(port) or 0) >= _EPHEMERAL_PORT:
            port = "<port>"
        ends.append(f"{host}:{port}")
    return " -> ".join(ends)
