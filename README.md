# rundiff

**`git diff` for runs of the same program on Windows.**

A program works here and fails there. You record both runs with
[Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon) and get two logs with a
hundred thousand events each. Comparing them line by line is hopeless: every PID, time stamp and
temporary name differs, and the threads run in another order each time.

rundiff takes a few logs of runs that work and at least one of a run that does not. It learns from
the good runs what varies anyway, and prints the first significant difference that is left:

```text
First significant difference: RegQueryValue HKCU\Software\Acme\LicenseServer returns NAME NOT FOUND instead of SUCCESS.

All good runs: exit code 0
Bad run bad1.pml: exit code 3

RESULT_CHANGED  score 98/100, confidence high
  Process      app.exe
  Operation    RegQueryValue
  Path         HKCU\Software\Acme\LicenseServer
  Good         SUCCESS  [3 of 3 runs; good1.pml row 16, PID 67944]
  Bad          NAME NOT FOUND  [1 of 1 runs; bad1.pml row 16, PID 83420]
  Called from  app.exe+0x1340 <- app.exe+0x1010

--- good1.pml  PID 67944, TID 7712
+++ bad1.pml  PID 83420, TID 31812
  Load Image     C:\Windows\System32\kernel32.dll  SUCCESS
  CreateFile     C:\ProgramData\Acme\lock-67944  SUCCESS
  CreateFile     C:\Acme\settings.json  SUCCESS
  ReadFile       C:\Acme\settings.json  SUCCESS
  RegOpenKey     HKCU\Software\Acme  SUCCESS
! RegQueryValue  HKCU\Software\Acme\LicenseServer  SUCCESS -> NAME NOT FOUND   <<<
- CreateFile     C:\Acme\engine.dll  SUCCESS
- Load Image     C:\Acme\engine.dll  SUCCESS
```

*This example is synthetic: an imaginary program with four worker threads and random file names, made
for the tests. The logs are in this repository, so you can [try it](#try-it) without recording anything.*

It is meant for questions like these:

- **Malware analysis:** the sample runs on a real PC and does nothing in a VM. What did it look at
  before it stopped?
- **Bug bounty:** user against administrator, old version against new. Where does the behaviour change?
- **Development and support:** it works on my machine.

`Called from` is module+RVA, so you can go straight to the place in IDA or Ghidra, whatever ASLR did.

## State of the project

This is an early version. The engine works and is covered by tests on synthetic logs. It has not yet
been measured on real programs with known failures, so there are no success rates to quote here. If
it points at the wrong place in your logs, please open an issue and describe what it should have
found. An HTML report is planned.

## Try it

You need Python 3.11 or newer. The package is not on PyPI yet.

```console
git clone <this repository>
cd rundiff
pipx install .
rundiff compare --good tests/data/synthetic/good*.pml --bad tests/data/synthetic/bad1.pml --process app.exe
```

rundiff is developed on Windows. It is plain Python and only reads files, so it may well run
elsewhere, but nobody has tested that.

## Record your own runs

1. Start Process Monitor as administrator. It captures at once.
2. Run the program until it works or fails.
3. Stop the capture (Ctrl+E) and save it: *File > Save*, "All events", format PML. A CSV export works
   too, but has no call stacks. Add the columns TID, Parent PID and Command Line before you export
   (*Options > Select Columns*).
4. Clear the list (Ctrl+X) before you record the next run.

From a script: `Procmon.exe /AcceptEula /Quiet /Minimized /BackingFile g1.pml` starts a capture and
`Procmon.exe /Terminate` ends it. Always end it this way. A backing file that was not closed cannot be
read.

**Record at least three good runs and, if you can, two bad ones, alternating: good, bad, good, bad,
good.** Start each of them from the same state. The good runs teach rundiff what is noise, and the
second bad run removes what merely happened by chance in the first.

```console
rundiff compare --good g1.pml g2.pml g3.pml --bad b1.pml b2.pml --process app.exe
```

| Option | |
| --- | --- |
| `--good`, `--bad` | Logs, PML or CSV. `*` and `?` are allowed. |
| `--process` | The program: name, full path or command line, with `*` and `?`. Child processes are included. |
| `--include-process` | Another process to take in, such as a service that works for the program. |
| `--json` | Also write the report as JSON, with all recorded fields of the events it names. |
| `--top` | How many differences to list. The default is 20. |
| `--redact` | Hide user names, computer names, account IDs and secrets. |

The exit code is 0 without a significant difference, 1 with one and 2 after an error.

## How it works

1. It takes the named process and its descendants and pairs them between the logs without using PIDs.
2. It replaces what belongs to the environment (profile, TEMP, computer, SIDs) and learns the form of
   random names from the good runs. Results are never touched, and the report shows the recorded text.
3. It compares the runs twice: as sets of operations, which thread scheduling cannot disturb, and as
   sequences inside each thread.
4. It scores each difference. A changed result right before the runs part ranks highest. What the
   program does differently after that is grouped as a possible consequence.
5. It checks itself: each good run is compared with the others as if it were bad. A difference that
   does not beat this false alarm level is not called significant.

[docs/scoring.md](docs/scoring.md) has all rules and points.

## Limits

- It shows a correlation. The first significant difference is a good place to start looking, not a
  proven reason.
- It sees only what Process Monitor records. A check of the CPU, the clock or its own memory leaves no
  event. Then rundiff can only show where the runs part and which code ran last.
- When good and bad runs come from different computers, accounts or builds, everything that depends on
  these differs too, and no number of good runs can filter it. rundiff lists such conditions and trusts
  early differences less, but it cannot tell them from the one you are looking for.
- With fewer than three good runs nothing is rated.
- Work that a service or a scheduled task does for the program is invisible without
  `--include-process`. Threads created in other processes are reported.
- Process Monitor keeps only the first 16 bytes of binary registry data, and its network events have no
  result.
- Logs of 4 GB and more cannot be read. Speed and memory have not been measured on very large logs.
- A CSV log has no call sites, and without the TID column threads are not compared.

## Privacy

Logs and reports contain user names, paths and command lines. `--redact` replaces what it recognises by
its form. It cannot know that a file name is confidential, so read a report before you share it, and do
not attach real logs to an issue.

## Development

```console
python -m venv .venv
.venv\Scripts\activate
pip install -e . pytest mypy ruff
pytest
mypy
ruff check src tests
```

Tests use only synthetic logs, which `tests/synth.py` writes. Please never commit a real one.

rundiff reads PML files with [procmon-parser](https://github.com/eronnen/procmon-parser). It is not
affiliated with Microsoft, and Process Monitor is not included. License: [MIT](LICENSE).

Built with [Claude Code](https://claude.com/claude-code).
