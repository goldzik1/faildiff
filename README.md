# faildiff

[![CI](https://github.com/goldzik1/faildiff/actions/workflows/ci.yml/badge.svg)](https://github.com/goldzik1/faildiff/actions/workflows/ci.yml)

**`git diff` for runs of the same program on Windows.** It works in one run and fails in the next. What is different?

![Python cannot import ssl and does not say which DLL is missing. faildiff compares four recordings and names libcrypto-3.dll.](docs/demo.gif)

*Real output: Python lacks one of its DLLs and does not say which. The four recordings are from the
[validation](validation/README.md), made with Process Monitor in Windows Sandbox.*

[Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon) (Procmon) records everything that a
program asks Windows for. Two recordings of the same program have a hundred thousand events each, and comparing them
line by line is hopeless: every PID, time stamp and temporary name differs, and the threads run in another order each
time.

faildiff takes a few recordings of runs that work and at least one of a run that does not. It learns from the good runs
what varies anyway, and prints the first significant difference that is left, with the place in the code that asked for
it.

## Try it

**Without Python:** download `faildiff-0.1.0-windows.zip` from the
[latest release](https://github.com/goldzik1/faildiff/releases/latest), unpack it, open a console in its folder and type
`.\faildiff demo`. Nothing gets installed, so this is also the way for a virtual machine or a server. The examples below
say `faildiff`: write `.\faildiff` instead, or add the folder to PATH.

**With Python 3.11 or newer** and [pipx](https://pipx.pypa.io):

```console
pipx install https://github.com/goldzik1/faildiff/releases/download/v0.1.0/faildiff-0.1.0-py3-none-any.whl
faildiff demo
```

With [uv](https://docs.astral.sh/uv/) it runs without being installed: `uvx --from`, the same address, `faildiff demo`.

`faildiff demo` needs no recording and no administrator rights. It compares four small logs that come with faildiff:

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
- CreateFile     C:\Users\kim\AppData\Local\Temp\{380208a9-ad45-f23d-3b1a-11df587fd280}  SUCCESS
+ CreateFile     C:\Acme\error.log  SUCCESS
+ WriteFile      C:\Acme\error.log  SUCCESS
```

*This example is synthetic: an imaginary program with four worker threads and random file names. The rest of the report has
the reasons for the score, weaker differences and a noise check.*

## Use it

**1. Record** at least three good runs and, if you can, two bad ones, alternating. Unpack
[Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon) and open a console as administrator:

```console
faildiff record good1.pml --procmon C:\Tools\ProcessMonitor -- C:\Acme\app.exe --fast
```

**2. Compare** them. `--html` writes the whole report into one file that you can pass on:

```console
faildiff compare --good good*.pml --bad bad*.pml --process app.exe --html report.html
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/report-dark.png">
  <img alt="The first part of the HTML report: the headline, what was compared, and the main difference with both runs side by side" src="docs/report-light.png">
</picture>

**It fails only now and then?** Let faildiff wait for it. This records one run after the other until one fails, or two
with `--failures 2`, keeps the logs around the failure and compares them:

```console
faildiff catch flaky --procmon C:\Tools\ProcessMonitor -- C:\Acme\app.exe --fast
```

[docs/recording.md](docs/recording.md) has the options of these commands, how to record by hand, and what makes a good
set of runs. `faildiff processes good1.pml` lists the processes in a log, if you do not know the name for `--process`.

| Option of `faildiff compare` | |
| --- | --- |
| `--good`, `--bad` | Logs, PML or CSV. `*` and `?` are allowed. |
| `--process` | The program: name, full path or command line, with `*` and `?`. Child processes are included. Give it more than once when several programs belong together. |
| `--include-process` | Another process to take in, such as a service that works for the program. |
| `--find` | A part of a path, such as `settings.ini`, with `*` and `?`. The report then also says what became of each operation there, and why it is ranked or not. It can be given more than once. New since 0.1.0. |
| `--symbols` | A folder with the program files and their PDB files, for example `build\Release`. The report then names the function and the line of each call, see [Called from](#how-to-read-the-report). It can be given more than once. |
| `--html`, `--markdown`, `--json` | Also write the report as a page for a browser, as text for an issue or a chat, or [for a script](docs/json.md). |
| `--top` | How many differences to list. The default is 20. |
| `--redact` | Hide user names, computer names, account IDs, mail addresses and secrets, see [Privacy](#privacy). |

The exit code is 0 without a significant difference, 1 with one and 2 after an error. Another exit code of the program
is a significant difference, too, and with fewer than three good runs any difference counts as one. To keep a report,
use `--html` or `--markdown`: with `>` letters such as é can get lost.

## What it is good for

- **Development and support:** it fails only now and then, it breaks after a change that you can undo, or it works on
  my machine and not on yours. What is different when it fails?
- **Malware analysis:** the sample runs on a real PC and does nothing in a VM. What did it look at before it stopped?
- **Bug bounty:** user against administrator, old version against new. Where does the behaviour change? This is the
  hardest of the three, and [the test](#does-it-work) shows it.

The more the runs have in common, the better this works. The best case is the same computer, the same account and the
same build. Between two computers, accounts or builds many other things differ as well, and faildiff cannot tell them
from the one you are looking for, see [Limits](#limits).

## Does it work?

Often, but not always. In the [validation](validation/README.md) programs failed on purpose and were recorded with
Process Monitor on a fresh Windows. The expected causes and the criteria were written down before the recordings.
**The first round met all criteria. The [second one](validation/more/README.md), with harder cases, failed.**

| What is different in the bad run | Known cause: place in the ranking | Lines of the report | Lines of a line diff, at least |
| --- | ---: | ---: | ---: |
| **First round** | | | |
| Test program: a registry value is missing | 1 | 77 | 3,134 |
| Test program: access to the settings file is denied | 1 | 63 | 3,129 |
| Test program: a DLL is missing | 1 | 78 | 3,265 |
| Python: a DLL of OpenSSL is missing | 4 | 59 | 672 |
| Git: a lock file is left over, as from a killed Git | 2 | 52 | 1,571 |
| **Second round** | | | |
| robocopy: one of 16,000 files may not be read | 1 | 64 | 36,122 |
| cscript: a COM object is not registered any more | 1 | 67 | 1,255 |
| Git: another program has a file open | 1 | 52 | 111 |
| Python: a stand-in for malware sees a virtual machine and stops | 1 | 57 | 391 |
| curl: the server does not run | 1, low confidence | 50 | 37 |
| Python: two threads create the same folder at the same time | 3 | 66 | 775 |
| PowerShell: the script has the mark of a downloaded file | not listed | 82 | 3,254 |
| Python: the user is no administrator | not listed | 90 | 1,179 |
| Test program: a new version looks for its settings elsewhere | not listed | 83 | 3,177 |

In 10 of the 14 cases the first sentence of the report names what is broken. PowerShell is one of them, but its sentence
is about another request for the mark than the expected one, so it does not count. For the user without administrator
rights a mistake in faildiff was to blame. It has been repaired, and now this cause is in place 1. The new version is a
real weak spot: a request that no good run knows gets lost among everything that the program no longer does. The line
diff has only the events of the program, without time and PID.

**It raises false alarms, too.** 244 times a good run was compared with three others as if it were bad, most of them in
combinations of the same 12 recordings. faildiff called a difference significant 34 times: 33 times with medium
confidence and once with high.

## How to read the report

- **First** means first in the ranking: the difference with the most points among those that stand out from the noise of
  your good runs. An earlier difference with fewer points can matter too. It is listed further down.
- **Score** is a sum of points, not a probability. **Confidence** (high, medium or low) compares it with the false
  differences that faildiff finds between your good runs.
- **Called from** is the code that asked for the operation, as module+RVA, innermost call first. Add the image base and
  you are at the place in IDA or Ghidra, whatever ASLR did. It is a return address, so the call is the instruction
  before it. With `--symbols build\Release` the function and the source line follow:
  `app.exe+0x1340 LoadLicense license.cpp:57`. This works only on Windows, and that folder needs the same build of the
  program as in the log, together with its PDB file. `LoadLicense+0x40` means that the PDB file does not tell where
  this function ends: the call can also be in a later one that has no name.
- `-` marks a step that the bad run never makes, `+` one that no good run makes, and `!` one that has another result or
  other data in the bad run.
- **Row** is the position in the log, counted without a filter.
- **You suspect a file or registry key that the report does not show?** Run it again with `--find settings.ini`. At the
  end the report then says for each operation with that text in its path whether it has a place, belongs to another
  difference or was left out, and why.

## How it works

1. It takes the named process and its descendants and pairs them between the logs without using PIDs.
2. To match events, it replaces what belongs to the environment (profile, TEMP, computer, SIDs) and learns the form of
   random names from the good runs. Results are never touched, and the report shows the recorded text.
3. It compares the runs twice: as sets of operations, where the order of the threads does not count, and as sequences
   inside each thread.
4. It scores each difference. A changed result after which the runs diverge ranks highest. What the program does
   differently after that is listed as a possible consequence.
5. It checks itself: each good run is compared with the others as if it were bad. A difference that does not beat this
   false alarm level is not called significant, unless the bad run loses or adds far more operations than any good run
   does.

[docs/scoring.md](docs/scoring.md) explains the rules and lists all points.

## Limits

- **It shows a correlation.** The first significant difference is a good place to start looking, not a proven reason.
- **It sees only what Process Monitor records.** When a program checks the CPU, the clock or its own memory, no event is
  written. Then faildiff can only show where the runs diverge and which code ran last in that thread.
- **Different conditions look like differences.** When good and bad runs come from different computers, accounts or
  builds, no number of good runs can filter that. faildiff lists such conditions, but it cannot tell them from the one
  you are looking for.
- **With fewer than three good runs nothing is rated**, because there is nothing to rate it by.
- **PML files of 4 GB and more cannot be read.** A CSV export works, but it says less: it has no call stacks.

[docs/limits.md](docs/limits.md) has the details, and how much time and memory large logs need.

## Privacy

Logs and reports contain user names, paths and command lines. `--redact` replaces names and secrets in a report with
marks such as `<user>` and `<redacted>`. This is pattern matching, and it [has limits](docs/privacy.md), so read a report
before you share it, and do not attach real logs to an issue. faildiff never sends anything anywhere.

## Related tools

- [LogDiff](https://github.com/harjoc/LogDiff) (2013) splits two logs into threads, pairs the similar ones and shows them
  side by side in KDiff3.
- [procmon-diff](https://github.com/digitalsleuth/procmon-diff) writes the differences between two CSV exports into an
  Excel sheet.
- [Noriben](https://github.com/Rurik/Noriben) runs Process Monitor and reports what a single malware sample did.
- [procmon-parser](https://github.com/eronnen/procmon-parser) reads PML files in Python. faildiff is built on it.

faildiff differs in what it compares: several good runs, to learn the noise from them, and the order inside each thread.

## Development

```console
git clone https://github.com/goldzik1/faildiff
cd faildiff
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -e . --group dev
pytest
```

If faildiff points at the wrong place in your logs, please [open an issue](https://github.com/goldzik1/faildiff/issues)
and describe what it should have found. [CONTRIBUTING.md](CONTRIBUTING.md) says more. Tests use only synthetic logs, so
please never commit a real one.

faildiff is not affiliated with Microsoft, and Process Monitor is not included. License: [MIT](LICENSE).

Built with help of [Claude Code](https://claude.com/claude-code).
