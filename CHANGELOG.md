# Changelog

## Unreleased

- `faildiff compare --find TEXT` says what became of each operation with this text in its path, also if the report
  does not show it: its place in the ranking, or the reason why it has none.
- Ctrl+C ends `faildiff catch`, and what was caught until then is compared.
- An account whose name is also a value of the program, or a part of the name of a computer, no longer looks like a
  difference.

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
