"""Find passwords, keys and tokens by their form and by the names next to them.

Programs choose what a log contains, and malware may choose it to be in the way. So every expression
starts at the left edge of a word and keeps what it matched: the time grows with the text, not faster.
"""

from __future__ import annotations

import re
from collections import deque

HIDDEN = "<redacted>"

# Names are split into words first: "DB_PASSWORD" becomes "db password", "AccountKey" becomes "account key".
_WORD_BREAK = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|[\W_]+")
_SECRET_NAME = re.compile(
    r"pass ?(?:word|wd|phrase|code)|pwd|secret|token|credential|cookie|bearer|authorization|sess(?:ion)? ?id"
    # The others count only at the end: "ssh key" but not "keyboard" or "monkey", "db pass" but not "bypass".
    r"|(?:\b(?:rp|pin|otp|auth|sig|signature)|pw|(?<!by)(?<!com)pass|serial(?: ?(?:number|no))?"
    r"|(?<!\bmon)(?<!\bdon)(?<!\btur)(?<!\bhoc)(?<!\bjoc)(?<!\bhot)key)[0-9 ]*$"
)

_URL_LOGIN = re.compile(r"(?<![a-z0-9+.-])(?P<scheme>[a-z][a-z0-9+.-]*+://)[^/?#\s]+@", re.IGNORECASE)
_KNOWN_FORMATS = re.compile(
    r"(?<![\w-])(?:gh[pousr]_\w{20,}+|github_pat_\w{20,}+|glpat-[\w-]{20,}+|sk-[\w-]{20,}+|[sr]k_live_\w{20,}+"
    r"|xox[abprs]-[\w-]{10,}+|A[KS]IA[0-9A-Z]{16}|AIza[\w-]{30,}+|eyJ[\w-]{10,}+\.[\w-]{10,}+\.[\w-]*+"
    r"|npm_[0-9A-Za-z]{36}|hf_[A-Za-z]{34}"
    r"|(?:[0-9A-Z]{5}-){4}[0-9A-Z]{5})(?![\w-])"  # the last one is a product key
)
_NAME = re.compile(r"""(?<![\w.-])(?P<name>[\w.-]++)\\*+["']?+\s*+[=:]\s*+""")
_VALUE = re.compile(
    r"""(?:(?:basic|bearer|digest|negotiate|token|apikey)\s++)?+(?:
        \{(?:[^{}]|\}\})*+\}  # ODBC
      | (?P<quote>\\*["'])(?:(?P=quote){2}|(?!(?P=quote))\\?.)*+(?P=quote)?
      | (?:[^\s,;&"']|["'](?=\w))++  # a quote inside a word belongs to it, one at the end was opened before the name
    )""",
    re.IGNORECASE | re.DOTALL | re.VERBOSE,
)
# In "Server=x;Password=y;Database=z" only the ";" ends a value. If none follows, a blank can end the argument.
_REST = re.compile(r"""[^\s;"']*+(?:[^;"'\r\n]*+(?=;))?""")
_FIRST_REST = re.compile(r"""[^\s;"']*+(?=;\s*+\w[\w .-]*+=)""")  # "Password=y;Server=x": there is no ";" before it

# Blanks inside quotes belong to the argument, and \" does not end them. PowerShell also takes single quotes.
_ARGUMENT = re.compile(
    r"""(?:(?<![^\s=:(])'[^']*+'|\\"[^"]*+(?<=\\)"|\\[\\"]|"(?:\\[\\"]|[^"])*+"?|[^\s"])++""", re.ASCII
)
_QUOTE = re.compile(r"""(?<!\\)\\*+["']""")
_OPTION = re.compile(r"(?P<name>(?:^[-/]{1,2})?+[\w.-]++)(?P<sign>[=:]\s*+|$)")
_PROPERTY = re.compile(r"[\w.]++=(?!=|$)")  # msbuild /p:Configuration=Release, but not the end of base64
_SCHEMES = frozenset({"basic", "bearer", "digest", "negotiate", "token", "apikey"})  # Authorization: Bearer ...
_MAX_DEPTH = 4  # quotes inside quotes

# Options that hold a password only in these programs. It may follow without a blank.
_OWN_OPTIONS = {
    program: re.compile(option)
    for programs, option in (
        ("7z 7za 7zg 7zr unrar", "-p"),
        ("mysql mysqladmin mysqlcheck mysqldump mysqlimport mysqlpump mysqlshow mysqlslap", "-p"),
        ("mariadb mariadb-admin mariadb-check mariadb-dump mariadb-import mariadb-show", "-p"),
        ("rar winrar", "-h?p"),
        ("sqlcmd osql bcp", "-P"),
        ("curl", r"-[A-Za-z]*?u|-[UEx]|--(?:proxy-)?(?:user|cert)$|--proxy$"),
        ("powershell pwsh", r"[-/][eE](?:[cC]|[nN](?:[cC]\w*+)?)?$"),  # a script in base64, with all it contains
    )
    for program in programs.split()
}
# Commands whose password has no name. It is the first argument after these that is no option.
_UNNAMED = re.compile(
    r"\b(?:net1?(?:\.exe)? (?:use (?:\S+ )?(?:\\\\|https?://)\S+|users? \S+)|convertto-securestring)$"
)
_LONGEST_COMMAND = 4  # words


def names_secret(name: str) -> bool:
    """True for names such as ApiKey, DB_PASSWORD or /rp: what they name should not be shown."""
    words = _WORD_BREAK.sub(" ", name).lower()
    return "public" not in words and _SECRET_NAME.search(words) is not None


def hide_secrets(text: str) -> str:
    """Logins in URLs, tokens of a known form, and whatever follows the name of a secret and "=" or ":"."""
    text = _URL_LOGIN.sub(rf"\g<scheme>{HIDDEN}@", text)
    text = _KNOWN_FORMATS.sub(HIDDEN, text)
    parts, end = [], 0
    for named in _NAME.finditer(text):
        if named.start() >= end and names_secret(named["name"]) and (value := _VALUE.match(text, named.end())):
            parts += [text[end : named.end()], HIDDEN]
            follows = text[max(0, named.start() - 2) : named.start()].rstrip().endswith(";")
            rest = (_REST if follows else _FIRST_REST).match(text, value.end())
            end = rest.end() if rest else value.end()
    return "".join(parts) + text[end:]


def split_arguments(line: str) -> list[str]:
    return _ARGUMENT.findall(line)


def hide_arguments(line: str, program: str = "") -> str:
    """Hide the secret arguments of a command line. `program` is its first word, if that is not part of `line`."""
    return _CommandLine(program).hide(hide_secrets(line))


class _CommandLine:
    """Goes through the arguments from left to right. What is no secret keeps its spelling."""

    def __init__(self, program: str, depth: int = 0):
        self._depth = depth
        self._words: deque[str] = deque(maxlen=_LONGEST_COMMAND)
        self._own_option: re.Pattern[str] | None = None
        self._option = ""  # the argument before, when it says that this one is a secret
        self._read(program)

    def hide(self, line: str) -> str:
        return _ARGUMENT.sub(lambda match: self._shown(match.group()), line)

    def _shown(self, argument: str) -> str:
        plain = _QUOTE.sub("", argument)
        is_secret = self._is_secret(plain)
        option = self._secret_option(plain)
        # In "--no-password --token x" the first one is a switch, and the second is no password.
        if is_secret and not (option and plain.startswith(("-", "/"))):
            return HIDDEN
        if option and option != plain:
            opened = _QUOTE.match(argument)
            quote = opened.group() if opened else ""
            return f"{quote}{option}{HIDDEN}{quote}"
        if option:
            self._option = plain
        elif " " in argument:
            return self._look_inside(argument)
        return argument

    def _is_secret(self, argument: str) -> bool:
        """True when the arguments before this one say so."""
        option, self._option = self._option, ""
        is_option = argument.startswith(("-", "/"))
        # One letter can mean anything. In "svchost.exe -k netsvcs -p -s Themes" it is a switch.
        is_secret = len(option) > 2 or (bool(option) and not is_option)
        if not is_option:
            is_secret = is_secret or _UNNAMED.search(" ".join(self._words)) is not None
            self._read(argument)
        if is_secret and argument.lower() in _SCHEMES:
            self._option = option
        return is_secret

    def _read(self, word: str) -> None:
        """Remember what decides the meaning of the arguments that follow, such as `7z` or `net use`."""
        word = "".join(word.lower().split())
        self._words.append(word)
        program = word.replace("/", "\\").rpartition("\\")[2].removesuffix(".exe")
        self._own_option = _OWN_OPTIONS.get(program, self._own_option)

    def _secret_option(self, argument: str) -> str:
        """The part of an argument that says that the rest of it, or the next one, is a secret."""
        if self._own_option and (own := self._own_option.match(argument)):
            return own.group()
        end, takes_next = 0, argument.startswith(("-", "/"))
        # A .NET program can expect "--Smtp:Password=...". But in "--sort=key" the last word is a value.
        while (named := _OPTION.match(argument, end)) and (named["sign"] or takes_next):
            end = named.end()
            is_password = named["name"].lower() in ("-p", "/p") and not _PROPERTY.match(argument, end)
            if is_password or names_secret(named["name"]):
                return argument[:end]
            takes_next = takes_next and "=" not in named["sign"]
        return ""

    def _look_inside(self, argument: str) -> str:
        """An argument with blanks can be a command line of its own, as after `cmd /c`."""
        quote = _QUOTE.search(argument)
        assert quote
        if self._depth == _MAX_DEPTH:
            return HIDDEN
        before, mark, inside = argument.partition(quote.group())
        closing = mark if inside.endswith(mark) else ""
        inner = _CommandLine(before, self._depth + 1)
        return before + mark + inner.hide(inside.removesuffix(closing)) + closing
