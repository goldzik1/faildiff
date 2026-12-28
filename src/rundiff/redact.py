"""Remove names and secrets from a report before it is shown to anybody else.

This is pattern matching. It finds what the logs name as user, computer or account ID and
what looks like a secret. A document title in a path stays: read a report before sharing it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from .model import Run
from .normalize import account_name

HIDDEN = "<redacted>"

_SID = re.compile(r"S-1-(?:5-21|12-1)(?:-\d+)+", re.IGNORECASE)
_SECRET_WORD = (
    r"(?:pass(?:word|wd|phrase|code)?|pwd|secret|token|(?:api|access|private|license)[-_]?key|auth\w*|credentials?|cookie"
    r"|session[-_]?id|bearer|sig(?:nature)?|serial)"
)
_NAMED_SECRET = re.compile(
    rf"""(?P<name>(?<![a-z])[\w.-]*{_SECRET_WORD}[\w.-]*)(?P<gap>["']?\s*[=:]\s*|\s+)"""
    r"""(?P<value>(?:(?:basic|bearer|digest|negotiate)\s+)?(?:"[^"]*"|'[^']*'|[^\s,;&"']+))""",
    re.IGNORECASE,
)
_SHORT_PASSWORD = re.compile(
    r"(?P<name>(?<!\S)[-/]p(?:w|ass)?)(?P<gap>[:=\s]\s*)(?P<value>\"[^\"]*\"|\S+)", re.IGNORECASE
)
_URL_LOGIN = re.compile(r"(?P<name>\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@", re.IGNORECASE)
_KNOWN_FORMATS = re.compile(
    r"\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|sk-[\w-]{20,}|xox[abprs]-[\w-]{10,}|AKIA[0-9A-Z]{16}"
    r"|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*|AIza[\w-]{30,})"
)
_MAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_SECRET_NAME = re.compile(_SECRET_WORD, re.IGNORECASE)


class Redactor:
    def __init__(self, runs: Iterable[Run]):
        users: set[str] = set()
        hosts: set[str] = set()
        for run in runs:
            hosts.add(run.host.computer)
            for process in run.processes:
                if name := account_name(process.user):
                    users.add(name)
                    hosts.add(process.user.rpartition("\\")[0])
                profile = process.environment.get("USERPROFILE", "").rstrip("\\").rpartition("\\")[2]
                users |= {profile, process.environment.get("USERNAME", "")}
                hosts |= {process.environment.get(name, "") for name in ("COMPUTERNAME", "USERDOMAIN", "LOGONSERVER")}
        users |= {re.sub(r"[^\w-]", "", name)[:6] + "~1" for name in users if len(name) > 8 or " " in name}
        self._names = _any_of(users, "<user>") + _any_of({host.strip("\\") for host in hosts}, "<host>")
        # A profile directory may belong to somebody whose processes are not in the log.
        self._profile = re.compile(
            r"(?P<name>[a-z]:\\users\\)(?!public\\|default\\|all users\\)[^\\\"|]+", re.IGNORECASE
        )

    @staticmethod
    def names_secret(name: str) -> bool:
        """True for names such as ApiKey or DB_PASSWORD."""
        return _SECRET_NAME.search(name) is not None

    def text(self, value: str) -> str:
        value = self._profile.sub(lambda m: m["name"] + "<user>", value)
        for pattern, mark in self._names:
            value = pattern.sub(mark, value)
        value = _SID.sub("<sid>", value)
        value = _URL_LOGIN.sub(lambda m: f"{m['name']}{HIDDEN}@", value)
        value = _KNOWN_FORMATS.sub(HIDDEN, value)
        value = _NAMED_SECRET.sub(_hide_value, value)
        value = _SHORT_PASSWORD.sub(_hide_value, value)
        return _MAIL.sub("<mail>", value)


def _hide_value(match: re.Match[str]) -> str:
    return f"{match['name']}{match['gap']}{HIDDEN}"


def _any_of(names: set[str], mark: str) -> list[tuple[re.Pattern[str], str]]:
    wanted = sorted((name for name in names if len(name) > 1), key=lambda name: (-len(name), name))
    return [(re.compile(rf"(?<!\w){re.escape(name)}(?!\w)", re.IGNORECASE), mark) for name in wanted]
