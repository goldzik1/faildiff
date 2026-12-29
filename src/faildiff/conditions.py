"""Find what else differs between the good and the bad runs, apart from what the program did.

Noise is learned from good runs only. If the bad run comes from another machine, account
or build, everything that depends on it looks significant and no number of good runs can
filter it. faildiff cannot repair that, but it can say so.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from .details import LAST_CHANGE
from .model import Build, Process, Run, counted, whole_number
from .normalize import (
    Masked,
    Normalizer,
    Places,
    Surroundings,
    Token,
    arguments,
    constants,
    is_sid,
    render,
    shape,
    words_among_names,
)
from .prepare import Prepared
from .views import Lens

_NAMED_FILES = 5
_BROAD = frozenset({"Computer", "Windows", "User", "Integrity", "Program version", "Program build", "Architecture"})
_UNSET = "\0"
_OF_WINDOWS = "<windir>\\"
_END_OF_CALENDAR = 2_650_000_000_000_000_000  # ticks from 1601 to the year 9998


@dataclass(slots=True)
class Condition:
    name: str
    good: list[str]
    bad: list[str]

    @property
    def is_broad(self) -> bool:
        """So much depends on it that differences long before the failure are to be expected."""
        return self.name in _BROAD


def places_of(runs: Sequence[Run]) -> list[Places]:
    """What each run needs translated so that the program is recognised in all of them."""
    targets = [_target(run) for run in runs]
    folders = [target.image_path.rpartition("\\")[0] for target in targets]
    known = [Surroundings.of(run) for run in runs]
    unchanged = Places(words=words_among_names(runs, known), elsewhere=Surroundings.of_all(known))
    forms = {shape(Normalizer.for_run(run, unchanged).mask(folder)) for run, folder in zip(runs, folders)}
    is_moved = all(folders) and len(forms) > 1
    is_renamed = len({target.name.lower() for target in targets}) > 1
    mixes_bitness = {target.is_64bit for target in targets} >= {True, False}
    return [
        replace(
            unchanged,
            folders={folder: "<appdir>"} if is_moved and _is_own_folder(run, folder) else {},
            program=target.name if is_renamed else "",
            mixes_bitness=mixes_bitness,
        )
        for run, target, folder in zip(runs, targets, folders)
    ]


def find_conditions(lens: Lens, *, named: int | None = _NAMED_FILES) -> list[Condition]:
    """`named` is how many files to name, of those with another build and of the others. None is for all of them."""
    good, bad = ([view.prepared for view in views] for views in (lens.good, lens.bad))
    found = [_differs(name, [read(p.run) for p in good], [read(p.run) for p in bad]) for name, read in _ATTRIBUTES]
    found.append(_differs_in_text("Program path", list(map(_program_path, good)), list(map(_program_path, bad))))
    found += [
        _differs_in_text(name, [_text(p, read) for p in good], [_text(p, read) for p in bad]) for name, read in _TEXTS
    ]
    known = [condition for condition in found if condition]
    if any(condition.name == "Program build" for condition in known):  # a PML log has more than the version
        known = [condition for condition in known if condition.name != "Program version"]
    known += [Condition(f"Name in {counted(alias.names, 'path')}", [alias.good], [alias.bad]) for alias in lens.aliases]
    formats = {prepared.run.format for prepared in (*good, *bad)}  # PML and CSV do not write a time alike
    if len(good) > 1 and len(formats) == 1 and not any(condition.is_broad for condition in known):
        known += _changed_files(lens, good, bad, named)
    return known + _environment(good, bad) + _modules(good, bad, named)


def _target(run: Run) -> Process:
    return run.processes[run.targets[0]]


def _is_own_folder(run: Run, folder: str) -> bool:
    """False for a drive and for Windows itself, where most of the files belong to others."""
    return "\\" in folder and not f"{folder}\\".lower().startswith(run.host.system_root.rstrip("\\").lower() + "\\")


def _build_name(run: Run) -> str:
    build = _target(run).build
    return _describe(build) if build else ""


def _describe(build: Build) -> str:
    parts = [f"version {build.version}" if build.version else "", f"size 0x{build.size:x}"]
    parts.append(f"PE timestamp 0x{build.timestamp:08x}" if build.timestamp else "")
    return ", ".join(part for part in parts if part)


def _architecture(run: Run) -> str:
    is_64bit = _target(run).is_64bit
    return "" if is_64bit is None else "64-bit" if is_64bit else "32-bit"


def _date(run: Run) -> str:
    return _calendar(run.events[0].time, "%Y-%m-%d") if run.has_date and run.events else ""


def _calendar(ticks: int, form: str) -> str:
    if not 0 < ticks < _END_OF_CALENDAR:
        return ""
    return f"{datetime(1601, 1, 1) + timedelta(microseconds=ticks // 10):{form}} UTC"


def _user(run: Run) -> str:
    user = _target(run).user
    return "" if is_sid(user) else user  # an ID instead of the name is no other account


def _arguments(process: Process) -> str:
    """No arguments are something else than no command line in the log."""
    return arguments(process.command_line) or ("(none)" if process.command_line else "")


_ATTRIBUTES: tuple[tuple[str, Callable[[Run], str]], ...] = (
    ("Computer", lambda run: run.host.computer),
    ("Windows", lambda run: run.host.system),
    ("Processors", lambda run: str(run.host.processors or "")),
    ("Memory", lambda run: f"{run.host.memory / 2**30:.0f} GiB" if run.host.memory else ""),
    ("User", _user),
    ("Integrity", lambda run: _target(run).integrity),
    ("Program version", lambda run: _target(run).version),
    ("Program build", _build_name),
    ("Architecture", _architecture),
    ("Date", _date),
    ("Copies already running", lambda run: str(len(run.copies)) if _target(run).environment else ""),
)
_TEXTS: tuple[tuple[str, Callable[[Process], str]], ...] = (
    ("Arguments", _arguments),
    ("Current directory", lambda process: process.current_directory.rstrip("\\")),
)


def _program_path(run: Prepared) -> tuple[Masked, str]:
    """Normalized without the rules that make a moved or renamed program look the same everywhere."""
    raw = _target(run.run).image_path
    places = replace(run.places, folders={}, program="", mixes_bitness=False)
    return Normalizer.for_run(run.run, places).mask(raw), raw


def _text(run: Prepared, read: Callable[[Process], str]) -> tuple[Masked, str]:
    raw = read(_target(run.run))
    return run.normalizer.mask(raw), raw


def _differs_in_text(
    name: str, good: Sequence[tuple[Masked, str]], bad: Sequence[tuple[Masked, str]]
) -> Condition | None:
    """A random number in a text is not another condition. A number that all good runs agree on is not random."""
    known = good if len(good) > 1 else [*good, *bad]  # one good run cannot tell
    fixed = constants({part.literal for part in masked if isinstance(part, Token)} for masked, _ in known)
    return _differs(name, *([(render(masked, fixed), raw) for masked, raw in group] for group in (good, bad)))


def _differs(
    name: str, good: Sequence[str | tuple[str, str]], bad: Sequence[str | tuple[str, str]]
) -> Condition | None:
    """A condition counts when no bad run shares it with a good one.

    The good runs have to agree on it, except on a broad one: two computers do not teach what a third one changes.
    """
    pairs = [[(v, v) if isinstance(v, str) else v for v in group] for group in (good, bad)]
    keys = [{key for key, _ in group} for group in pairs]
    varies = len(keys[0]) > 1 and name not in _BROAD
    if varies or keys[0] & keys[1] or not all(raw for group in pairs for _, raw in group):
        return None
    return Condition(name, *(list(dict.fromkeys(raw for _, raw in group)) for group in pairs))


def _environment(good: Sequence[Prepared], bad: Sequence[Prepared]) -> list[Condition]:
    blocks = [[_target(p.run).environment for p in group] for group in (good, bad)]
    if not all(block for group in blocks for block in group):
        return []  # the start of the program is not in every log
    names = {name for group in blocks for block in group for name in block}
    found = []
    for name in sorted(names):
        values = [
            [_value(run, block.get(name)) for run, block in zip(runs, group)]
            for runs, group in zip((good, bad), blocks)
        ]
        if condition := _differs_in_text(f"Environment variable {name}", *values):
            found.append(condition)
    return found


def _value(run: Prepared, value: str | None) -> tuple[Masked, str]:
    if value is None:
        return (_UNSET,), "(not set)"
    return run.normalizer.mask(value), value or "(empty)"


def _changed_files(lens: Lens, good: Sequence[Prepared], bad: Sequence[Prepared], named: int | None) -> list[Condition]:
    """Files that were the same in all good runs and had been written again before the bad run."""
    groups = [[_dated(lens, run) for run in runs] for runs in (good, bad)]
    common = set.intersection(*(set(block) for group in groups for block in group))
    found = []
    for path in sorted(common, key=lambda path: (path.startswith(_OF_WINDOWS), path)):
        times = [[_last_change(run, block[path]) for run, block in zip(*each)] for each in zip((good, bad), groups)]
        name = good[0].run.events[groups[0][0][path]].path
        if condition := _differs(f"Last change of {name}", *times):
            found.append(condition)
    if named and (rest := len(found) - named) > 0:
        found[named:] = [Condition("Last change of other files", [counted(rest, "more file")], ["at another time"])]
    return found


def file_states(lens: Lens, run: Prepared) -> Iterator[tuple[str, str, str]]:
    """What a log tells about files: the path, what it is about, and the value."""
    for event in _dated(lens, run).values():
        yield run.run.events[event].path, "last change", _last_change(run, event)
    for path, build in _loaded(run).values():
        if build.identity:
            yield path, "build", build.identity


def _dated(lens: Lens, run: Prepared) -> dict[str, int]:
    """The event that tells when a file was last changed. Invented names of several files are left out."""
    names = [lens.general_form(path) for path in run.dated]
    count = Counter(names)
    return {name: event for name, event in zip(names, run.dated.values()) if count[name] == 1}


def _last_change(run: Prepared, event: int) -> str:
    text = (run.run.events[event].detail or {}).get(LAST_CHANGE, "")
    ticks = whole_number(text)  # PML has a number here, CSV a date
    return (_calendar(ticks, "%Y-%m-%d %H:%M:%S") if ticks else "") or text


def _modules(good: Sequence[Prepared], bad: Sequence[Prepared], named: int | None) -> list[Condition]:
    """DLLs that both groups load, but in another build. The program itself is a condition of its own."""
    groups = [[_loaded(run) for run in runs] for runs in (good, bad)]
    if not all(block for group in groups for block in group):
        return []
    common = set.intersection(*(set(block) for group in groups for block in group))
    own: list[tuple[tuple[str, Build], tuple[str, Build]]] = []
    of_windows = 0
    if named:
        common -= {shape(good[0].images[good[0].run.targets[0]])}
    for path in sorted(common):
        first, second = ({block[path][1].identity for block in group} for group in groups)
        if len(first) != 1 or first & second or "" in first | second:
            continue
        if named and path.startswith(_OF_WINDOWS):
            of_windows += 1
        else:
            own.append((groups[0][0][path], groups[1][0][path]))
    found = [Condition(f"Build of {path}", [_describe(a)], [_describe(b)]) for (path, a), (_, b) in own[:named]]
    if named and (rest := len(own) - named) > 0:
        found.append(Condition("Builds of other DLLs", [counted(rest, "more file")], ["in another build"]))
    if of_windows:
        found.append(Condition("Windows DLLs", [counted(of_windows, "file")], ["in another build"]))
    return found


def _loaded(run: Prepared) -> dict[str, tuple[str, Build]]:
    """Path as recorded and build of each DLL, by its normalized path."""
    return {shape(run.normalizer.mask(path)): (path, build) for path, build in _target(run.run).modules.items()}
