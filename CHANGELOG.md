# Changelog

## 0.2.1 (not released yet)

faildiff is on [PyPI](https://pypi.org/project/faildiff/) now:

```console
pipx install faildiff
```

Without Python, download `faildiff-0.2.1-windows.zip` below, unpack it, open a console in its folder and type
`.\faildiff demo`.

Repaired:

- The page on PyPI shows the picture, and its links to the documentation work.

## 0.2.0 (2026-12-29)

You suspect a file, but the report does not show it? Now you can ask what became of it.

With Python 3.11 or newer, install it with [pipx](https://pipx.pypa.io). `--force` replaces an older version:

```console
pipx install --force https://github.com/goldzik1/faildiff/releases/download/v0.2.0/faildiff-0.2.0-py3-none-any.whl
```

Without Python, download `faildiff-0.2.0-windows.zip` below, unpack it, open a console in its folder and type
`.\faildiff demo`.

New:

- `faildiff compare --find TEXT` says what became of each operation with this text in its path, also if the report
  does not show it: its place in the ranking, or the reason why it has none.
- Ctrl+C ends `faildiff catch`, and what was caught until then is compared.
- `--process` and `--include-process` take paths with `/` as well.

Repaired:

- An account whose name is also a value of the program, or a part of the name of a computer, no longer looks like a
  difference.
- A folder that has another name in the bad runs is named right, also if the program writes a backslash after it.
- While `faildiff record` waits for the end of the log, it no longer keeps Process Monitor from writing to it for a
  moment. With Procmon64.exe that could spoil a recording. So far, it has been seen in the tests only.

## 0.1.0 (2026-12-29)

The first release. faildiff compares Process Monitor logs of runs that work with at least one of a run that fails, and
prints the first significant difference without the noise.

With Python 3.11 or newer, install it with [pipx](https://pipx.pypa.io):

```console
pipx install https://github.com/goldzik1/faildiff/releases/download/v0.1.0/faildiff-0.1.0-py3-none-any.whl
faildiff demo
```

Without Python, download `faildiff-0.1.0-windows.zip` below, unpack it, open a console in its folder and type
`.\faildiff demo`.

- `faildiff compare` learns the noise from the good runs, compares sets of operations and the order inside each thread,
  and rates the differences. It names the place in the code that asked for the operation, and with `--symbols` the
  function and the source line. The report comes as text, HTML, Markdown or JSON, and `--redact` hides names and secrets.
- `faildiff record` records one run with Process Monitor.
- `faildiff catch` records one run after the other until one fails, or up to three with `--failures`, and compares
  them with the good ones.
- `faildiff processes` lists the processes in a log.
- `faildiff demo` compares four small invented logs that come with the package.

The [validation](https://github.com/goldzik1/faildiff/blob/v0.1.0/validation/README.md) has the results with real
recordings and the scripts to repeat them. The
[limits](https://github.com/goldzik1/faildiff/blob/v0.1.0/docs/limits.md) are written down as well.
