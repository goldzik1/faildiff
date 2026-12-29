# faildiff

**`git diff` for runs of the same program on Windows.**

A program works in one run and fails in the next. You record both with
[Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon) and get two logs with a
hundred thousand events each. Comparing them line by line is hopeless: every PID, time stamp and
temporary name differs, and the threads run in another order each time.

faildiff takes a few logs of runs that work and at least one of a run that does not. It learns from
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
- CreateFile     C:\Users\kim\AppData\Local\Temp\{380208a9-ad45-f23d-3b1a-11df587fd280}  SUCCESS
+ CreateFile     C:\Acme\error.log  SUCCESS
+ WriteFile      C:\Acme\error.log  SUCCESS
```

*This example is synthetic: an imaginary program with four worker threads and random file names, made
for the tests. The logs come with faildiff, so you can [try it](#try-it) without recording anything.*

It is meant for questions like these:

- **Development and support:** it fails only now and then, it breaks after a change that you can undo, or
  it works on my machine and not on yours. What is different when it fails?
- **Bug bounty:** user against administrator, old version against new. Where does the behaviour change?
- **Malware analysis:** the sample runs on a real PC and does nothing in a VM. What did it look at
  before it stopped?

The more the runs have in common, the better this works. The best case is the same computer, the same
account and the same build. Between two computers, accounts or builds many other things differ as well,
and faildiff cannot tell them from the one you are looking for, see [Limits](#limits).

## How to read the report

The example shows only the first part of the output. The reasons for the score, weaker differences and
a noise check follow.

- **First** means first in the ranking: the difference with the most points among those that stand out
  from the noise of your good runs. An earlier difference with fewer points can matter too. It is
  listed further down.
- **Score** is a sum of points, not a probability. **Confidence** (high, medium or low) compares it
  with the false differences that faildiff finds between your good runs.
- **Called from** is the code that asked for the operation, as module+RVA, innermost call first. Add
  the image base and you are at the place in IDA or Ghidra, whatever ASLR did. It is a return address,
  so the call is the instruction before it.
- `-` marks a step that the bad run never makes, `+` one that no good run makes, and `!` one that has
  another result or other data in the bad run.
- **Row** is the position in the log, counted without a filter.

## State of the project

This is an early version. It has passed its first [validation](validation/README.md) on real logs: five
failures with a known cause, recorded with Process Monitor on a fresh Windows. The criteria were fixed
before the first recording.

| What is broken | Known cause: place in the ranking | Lines of the report | Lines of a line diff |
| --- | ---: | ---: | ---: |
| Test program: a registry value is missing | 1 | 77 | 4,698 |
| Test program: access to the settings file is denied | 1 | 63 | 3,704 |
| Test program: a DLL is missing | 1 | 78 | 5,328 |
| Python: a DLL of OpenSSL is missing | 4 | 59 | 768 |
| Git: a lock file is left over, as from a killed Git | 2 | 52 | 1,872 |

In all five cases the first sentence of the report names what is broken. For Python and Git this sentence is
about an earlier request for the same file, so the expected request comes only in place 4 and in place 2. The
line diff is already a short one: it has only the events of the program, without time and PID.

Five failures of small programs that fail every time are not enough for a success rate. False alarms happen,
too: 12 good runs of the test program were compared in 200 random combinations, one with three others, and
faildiff called a difference significant 33 times, always with medium confidence and never with high. If it
points at the wrong place in your logs, please [open an issue](https://github.com/goldzik1/faildiff/issues)
and describe what it should have found.

## Try it

You need Git, Python 3.11 or newer and [pipx](https://pipx.pypa.io). The package is not on PyPI yet.

```console
git clone https://github.com/goldzik1/faildiff
cd faildiff
pipx install .
faildiff demo
```

`faildiff demo` compares the four synthetic logs of the example above and prints the whole report. The first
lines show the `faildiff compare` command that does the same. The options `--json`, `--top` and `--redact`
work here as well, see the table [below](#record-your-own-runs). The exit code is always 0, unless there is
an error.

Process Monitor itself cannot open these synthetic logs, because they have only the parts that faildiff
reads. faildiff is developed on Windows. Other systems are not tested.

## Record your own runs

`faildiff record` records one run. It starts Process Monitor, runs the program, waits for its end and
closes the log properly. [Download Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
first, unpack it and read its licence, because faildiff accepts it for you. Then open a console as
administrator:

```console
faildiff record good1.pml --procmon C:\Tools\ProcessMonitor -- C:\Acme\app.exe --fast
```

After `--` comes the program with its arguments. It gets administrator rights, too. If it should not have
them, leave it out and start it yourself while faildiff waits.

| Option | |
| --- | --- |
| `--procmon` | The folder where you have unpacked Process Monitor. If you set the environment variable `FAILDIFF_PROCMON`, you can leave this option out. |
| `--directory` | The current directory of the program. The default is the one of the console. |
| `--timeout` | Seconds to wait for the end of the program, 120 if you do not say otherwise and at most 3000. Then the recording ends and the program goes on, so you can also record a run that hangs. |
| `--settle` | Seconds to go on recording after the end of the program, because some events arrive late. The default is 2. |

The exit code is 0 when there is a good log and 2 when not, for example because events were lost. Only Process
Monitor 4.2 and newer tell that. Ctrl+C ends the recording early, and the log is closed properly then, too.

This command is new and was tested only with a stand-in for Process Monitor. It runs the script
[record.ps1](src/faildiff/record.ps1), which also works alone, for example on a computer without Python. An
earlier version of this script has recorded the runs of the [validation](validation/README.md) in Windows
Sandbox, with Process Monitor 4.21.

When a program fails only now and then, let faildiff wait for the failure. `faildiff catch` records one run after
the other until one fails. It keeps the logs around the failure and compares them at once:

```console
faildiff catch flaky --procmon C:\Tools\ProcessMonitor -- C:\Acme\app.exe --fast
```

It gives up after 100 runs, or after the number that you give to `--runs`. The options of `faildiff record` and
the ones for reports, such as `--html`, work here as well.

By hand, recording goes like this:

1. Start Process Monitor as administrator. It captures at once.
2. Run the program until it works or fails.
3. Stop the capture (Ctrl+E) and save it, with a new file name for each run: *File > Save*,
   "All events", format PML. Until then the events are only in memory. If you exit without saving,
   they are gone.
4. Clear the list (Ctrl+X) and start the capture again (Ctrl+E) for the next run.

The name for `--process` is the one in the column *Process Name*, see also
[Look into a log](#look-into-a-log).

Process Monitor leaves its driver in memory, and some games refuse to start until it is gone. *Restart*
Windows for that: after shutting down, Fast Startup can bring the driver back.

A CSV export works too, but it has no call stacks. It needs the columns Process Name, PID, Operation,
Path and Result, and should also have Detail, TID, Parent PID, Command Line and Version
(*Options > Select Columns*). Do not sort it: the order of the rows counts.

**Record at least three good runs and, if you can, two bad ones, alternating: good, bad, good, bad,
good.** Start each of them from the same state. The good runs teach faildiff what is noise, and the
second bad run removes what merely happened by chance in the first.

```console
faildiff compare --good good*.pml --bad bad*.pml --process app.exe
```

| Option | |
| --- | --- |
| `--good`, `--bad` | Logs, PML or CSV. `*` and `?` are allowed. |
| `--process` | The program: name, full path or command line, with `*` and `?`. Child processes are included. Give it more than once when several programs belong together. `faildiff record` itself and the console where you typed it are in the log as well, but they count only when nothing else has the name. |
| `--include-process` | Another process to take in, such as a service that works for the program. |
| `--html` | Also write the report as a web page. It is one file that loads nothing from a network. Every listed difference opens to its details: both runs side by side, the call path, the steps around it and the points. |
| `--markdown` | Also write the report as Markdown, for an issue or a pull request: the difference and the steps around it, and the rest folded up. |
| `--json` | Also write the report as [JSON](docs/json.md), with time, TID, command line and all Detail fields of each listed difference. |
| `--top` | How many differences to list in each report. The default is 20. |
| `--redact` | Hide user names, computer names, account IDs, mail addresses and secrets, see [Privacy](#privacy). |

A name that matches no process in any log is an error, so a typo does not end in "No difference
found". If an included process is missing in only some of the logs, the report names them.

The exit code is 0 without a significant difference, 1 with one and 2 after an error. A bad run that
ends in another way than the good ones counts as a difference, too. With fewer than three good runs
every difference gives 1, because there is nothing to rate it by.

## Look into a log

`faildiff processes` lists the processes in one or more logs, PML or CSV. It shows which name `--process`
needs, and whether a recording has the program from its start to its end:

```console
faildiff processes g1.pml
```

The first line has the format, the number of events and the time from the first event to the last one. Then
comes one line for each process, below the process that started it: PID, number of events, state, name and
command line.

| State | |
| --- | --- |
| `exit code 0` | The process ended within the log. |
| `still running` | It started within the log and did not end there. |
| `already running` | It started before the log began and did not end in it. |
| `exit code 0, no start` | It started before the log began, so the log lacks what it did first. |

| Option | |
| --- | --- |
| `--process` | List only this program with its child processes. The name works like above. |
| `--all` | Also list the processes without events. Without this option they are only counted. |
| `--redact` | Hide names and secrets, see [Privacy](#privacy). Here faildiff learns the names only from the list of processes, not from the events. |

Records that Process Monitor makes of every process from time to time, such as *Process Profiling*, do not
count as events of a process. Long command lines are shortened on the screen, but not in a file or a pipe.
The exit code is 0, or 2 if one of the logs cannot be read or has no process of this name.

## How it works

1. It takes the named process and its descendants and pairs them between the logs without using PIDs.
2. To match events, it replaces what belongs to the environment (profile, TEMP, computer, SIDs) and
   learns the form of random names from the good runs. Results are never touched, and the report shows
   the recorded text.
3. It compares the runs twice: as sets of operations, where the order of the threads does not count, and
   as sequences inside each thread.
4. It scores each difference. A changed result after which the runs diverge ranks highest. What the
   program does differently after that is listed as a possible consequence.
5. It checks itself: each good run is compared with the others as if it were bad. A difference that
   does not beat this false alarm level is not called significant, unless the bad run loses or adds
   far more operations than any good run does.

[docs/scoring.md](docs/scoring.md) explains the rules and lists all points.

## Limits

- It shows a correlation. The first significant difference is a good place to start looking, not a
  proven reason.
- It sees only what Process Monitor records. When a program checks the CPU, the clock or its own
  memory, no event is written, and what DNS answers is not in the log either. Then faildiff can only
  show where the runs diverge and which code ran last in that thread.
- When good and bad runs come from different computers, accounts or builds, everything that depends on
  these differs too, and no number of good runs can filter it. faildiff lists such conditions and trusts
  early differences less, but it cannot tell them from the one you are looking for.
- A file, folder or registry key counts as the same place when only a date, a GUID or a number of four
  or more digits in its name is another one in the bad run, unless two folders have nothing in common. So
  does a folder or key with a shorter number, such as a version folder, when at least half of its content
  is the same. Such a pair is listed as a condition and not ranked.
- With fewer than three good runs nothing is rated. With only one, changed GUIDs, dates, hex strings
  and numbers with four or more digits are not seen at all.
- Work that a service or a scheduled task does for the program is invisible without
  `--include-process`. The same goes for threads that the program starts in another process. In PML
  logs faildiff reports that they were started.
- A CSV log says less than a PML log. It has no call sites, and without the TID column threads are not
  compared. It holds only the first names of a directory listing and no 64-bit registry numbers
  (REG_QWORD). Servers sometimes appear by name and sometimes by address, so one can look like two. PML
  logs are compared by address.
- Process Monitor keeps only the first 16 bytes of binary registry data. It writes SUCCESS for every
  network event. Only the operation TCP Reconnect tells that an attempt to connect failed, so faildiff
  takes it as another result of TCP Connect.
- PML files of 4 GB and more cannot be read. Speed and memory have not been measured on very large
  logs.

## Privacy

Logs and reports contain user names, paths and command lines. `--redact` replaces the names and
secrets in them with marks. This happens after the comparison, so the findings and their points stay
the same.

| Mark | Stands for |
| --- | --- |
| `<user>`, `<host>` | People and computers that the logs name: accounts, environment variables, profile folders, shares and this end of network connections. If there are several, they are numbered, and each keeps its number in the whole report. |
| `<sid>`, `<mail>` | Account IDs and mail addresses, numbered in the same way. |
| `<redacted>` | Passwords, keys and tokens: registry values, environment variables and options whose name says so, logins in URLs, tokens of a known form, the passwords that 7-Zip, RAR, MySQL, sqlcmd, curl, `net use` and `net user` take without such a name, and scripts that PowerShell gets in base64. |

This is pattern matching, and it has limits. IP addresses, file names, names of companies and the
servers at the other end of a connection stay. So does a user name that only an argument contains, as
in `/user:bob`, and a password that nothing announces, as in `app.exe -psecret` or
`reg add ... /v Password /d secret`. People and computers that are called like an ordinary word
(`admin`, `desktop`) are not replaced. So read a report before you share it, and do not attach real
logs to an issue.

## Development

```console
python -m venv .venv
.venv\Scripts\activate
pip install -e . pytest mypy ruff
pytest
mypy
ruff check
```

Tests use only synthetic logs, which `tests/synth.py` writes. Please never commit a real one.

faildiff reads PML files with [procmon-parser](https://github.com/eronnen/procmon-parser). It is not
affiliated with Microsoft, and Process Monitor is not included. License: [MIT](LICENSE).

Built with help of [Claude Code](https://claude.com/claude-code).
