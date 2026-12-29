# Contributing

The most useful contribution is a case where faildiff points at the wrong place: you know what broke the bad run, and
the report names something else first. [Open an issue](https://github.com/goldzik1/faildiff/issues) for it. Describe
the difference it should have found and paste the report that you get with `--redact`, after reading it.

**Never attach or commit a real log.** It contains names, paths and command lines of your computer. Git ignores `*.pml`
and `*.csv` here for that reason.

## Set up

You need Python 3.11 or newer.

```console
git clone https://github.com/goldzik1/faildiff
cd faildiff
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install --editable . --group dev
```

These four have to pass, and they are what CI runs:

```console
pytest -n auto
mypy
ruff check
ruff format --check
```

## What to know before you change something

- **The points and rules of the ranking are fixed for a reason.** They were chosen before the first real recording, so
  that the [validation](validation/README.md) means something. A change that makes one log look better proves nothing.
  It needs recordings that nobody has looked at, with the expected result written down first.
- **Tests use synthetic logs only.** `tests/synth.py` plays the role of Process Monitor: a test describes what an
  imaginary program does, and the log goes through a real PML file and the real parser.
- **Logs are untrusted input.** Whatever comes out of one is escaped before it is shown, see `safe()` in
  `src/faildiff/report/terminal.py`. A crafted file must not crash faildiff or keep it busy for minutes.
- **faildiff shows a correlation.** Texts say "first significant difference" and never "the cause".
- [docs/scoring.md](docs/scoring.md) describes what the code does, with all numbers. Tests compare it with the code.

## Where things are

| Folder | |
| --- | --- |
| `src/faildiff/loading` | Reads PML and CSV logs into the plain data of `model.py`. |
| `src/faildiff` | Compares: names and noise (`normalize.py`, `names.py`, `noise.py`), sets of operations (`setdiff.py`), threads (`seqdiff.py`), points (`ranking.py`). `compare.py` puts it together. `symbols.py` names the functions for the report. |
| `src/faildiff/report` | `content.py` turns a comparison into sentences and fields, and one module for each format shows them. |
| `tests` | One file for each topic, named after what a user would notice. |
| `validation` | Failures with a known cause, recorded with Process Monitor, and the scripts to repeat that. |
| `scripts` | `measure.py` measures time and memory, `portable.py` makes the ZIP file with Python, `notes.py` takes the notes of a release from `CHANGELOG.md`. |

## Releases

1. Set the version in `src/faildiff/__init__.py` and in the names of the files in the README, and write its section in
   `CHANGELOG.md`.
2. Push a tag with the same number, such as `v0.1.0`. The workflow *Release* builds the package and the ZIP file with
   Python, and makes the release on GitHub.
3. Start the workflow *Publish on PyPI* by hand with this tag. It uploads the files of the release.

From time to time, give `scripts/portable.py` a newer Python: its version and the SHA-256 of the file on python.org.

Before the first upload, PyPI has to know this repository. Log in there, open *Publishing* in the account settings and
add a pending publisher: project `faildiff`, owner `goldzik1`, repository `faildiff`, workflow `publish.yml`,
environment `pypi`. No password or token is stored anywhere.
