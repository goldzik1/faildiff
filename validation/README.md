# Validation on real recordings

The automated tests of faildiff use invented logs. They show that the code does what the documentation
says, not that the method works. This folder has everything for the real question: does faildiff find
a known cause in logs that Process Monitor has recorded? You can repeat it on your own computer.

There were two rounds. This page is about the first one: five failures, three of a test program and one each
of Python and Git. It has met all criteria. The [second round](more/README.md) has nine harder and more different
failures, and **it has failed by the same criteria**: the known cause was among the first five differences in six
of the nine cases.

## Result

**All [criteria](#criteria) are met in all five cases, with the first recordings.** They were made on
29 December 2026 in Windows Sandbox (Windows 11, build 26100) with Process Monitor 4.21, Python 3.14.6 and
Git 2.54.0. No case had to be recorded twice.

*Place* is the position in the ranking of the differences. The control run is one more good run that is compared
as if it were bad, so everything found there is false.

| Case | Known cause | Control run | Report | Line diff, only events of the program | Line diff of the whole logs |
| --- | --- | --- | --- | --- | --- |
| `registry` | place 1, high confidence | 2 differences, low confidence | 77 lines | 4,698 lines | 167,270 lines |
| `config` | place 1, high confidence | 1 difference, low confidence | 63 lines | 3,704 lines | 170,415 lines |
| `dll` | place 1, high confidence | 3 differences, low confidence | 78 lines | 5,328 lines | 338,041 lines |
| `python` | place 4, medium confidence | no difference | 59 lines | 768 lines | 155,560 lines |
| `git` | place 2, high confidence | 6 differences, low confidence | 52 lines | 1,872 lines | 154,881 lines |

The line diffs were made with `git diff` from `good1` and `bad1`, exported to CSV by Process Monitor. The one of
the whole logs is what you get without any preparation. Every row has another time, so it is simply both logs
from the first row to the last. For the other one, the rows of other programs and the columns for time and PID
were removed first.

The third criterion was judged by a smaller number, because evaluate.py has no CSV export. It counts the lines
that such a diff has at least: 3,134, 3,129, 3,265, 672 and 1,571. It was closest for `python`, with 11 times
the length of the report, where 10 times are required.

In every case the first sentence of the report already names what is broken. For Python and Git it is the
earlier answer that is explained [below](#what-is-recorded):

- `registry`: RegQueryValue HKCU\Software\FaildiffTestApp\Report\RowFormat returns NAME NOT FOUND instead of
  SUCCESS.
- `config`: CreateFile …\FaildiffTestApp\settings.ini returns ACCESS DENIED instead of SUCCESS.
- `dll`: QueryOpen …\program\build\testcodec.dll returns NAME NOT FOUND instead of SUCCESS, and it is not in 7
  other folders either.
- `python`: QueryDirectory …\python\DLLs: the listing lacks libcrypto-3.dll.
- `git`: QueryOpen …\FaildiffTestRepository\.git\index.lock returns SUCCESS instead of NAME NOT FOUND.

In `python` two consequences are ranked above the known cause. Places 2 and 3 are files that Python looks for
only after the failure, and they have high confidence, while the known cause has medium.

For the test program the addresses under *Called from* were looked up in its source code. They lead to the
line that reads `RowFormat`, to the one that opens `settings.ini` and to the one that loads `testcodec.dll`.

**What this does not show.** These are five failures of small programs on one fresh Windows, and good and bad
runs were recorded within minutes. A large program has more noise, and between two computers much more
differs. All five are of one kind, too: a file or a registry value is missing, forbidden or left over, and the
program fails every time. A failure that comes only now and then, one of the network, another version of the
program and another account were not tested. A failure whose cause never reaches Process Monitor, such as a
wrong calculation, cannot be found this way at all.

The [second round](more/README.md) has failures of the kinds that were not tested here: one that comes only now and
then, one of the network, a new version of the program and another account. One of its programs has more to do,
too: it copies 16,000 files.

### What came before and after

Only a trial came before, with a harmless command (`cmd.exe /c type input.txt`) and none of the five cases. It
showed a mistake: logs from Windows Sandbox list the DLLs of Windows under another name, and faildiff took
them for a part of the program. That was repaired before the recording. The scripts, the criteria and the
expected causes in [cases.toml](cases.toml) were written before it, too.

The recordings showed two more mistakes, which were repaired afterwards. Neither has to do with points or
rules, and the table above is the result before the repair. Since then, and since another repair after the second
round, the reports for `dll` and `python` have become shorter, 77 and 56 lines. No place and no confidence has
changed.

- Process Monitor writes some network events late, at the end of a log. faildiff took them for damaged and left
  them out. Here it was ten events of other programs. A program that uses the network could have lost
  important ones.
- faildiff warned that some logs have no network events, although the program does not use the network.

After that, all 769,637 events that faildiff takes from ten of the logs were compared with Process Monitor's own
CSV export of them. Operation, path, result, process and PID agree. There is one exception, on purpose: when a
process starts a thread in another one, faildiff calls the operation `Thread Create (remote)`.

Windows itself changed something while the runs were recorded. From the third good run of `dll` on there was a
registry key for software restriction policies that had not existed before. That run differs from the first two
in 25 places. faildiff took them for noise and warned of this run.

### The same logs in other combinations

Three good runs and one bad one could be a lucky choice. [resample.py](resample.py) compares the same logs in
other combinations, which it chooses at random. The good runs of all three cases of the test program belong
together there, because nothing is broken in any of them. This was done when the result was already known, so
it is a measurement and not a test that was passed:

| What was compared | How often | What faildiff said |
| --- | --- | --- |
| Test program: a bad run with three good ones | 198 | The known cause was in place 1 with high confidence every time. |
| Test program: a good run with three others | 200 | High confidence never, but 33 false alarms with medium confidence. |
| Python: the bad run with three good ones | 4 | The known cause was in place 2 with high confidence twice, and in place 4 with medium confidence twice. |
| Git: the bad run with three good ones | 4 | The known cause was in place 2 with high confidence every time. |
| Python and Git: a good run with three others | 8 | No false alarm. |

These are not independent tests. Behind them are only 12 good recordings of the test program and one bad
recording of each failure, so 198 of 198 is no success rate.

27 of the 33 false alarms are the registry key that Windows had created, so they come from only two of the 12
recordings. In the other 6 a thread had read a note close to its end and got fewer bytes than in the good runs.
So a difference with medium confidence is worth a look, but it can be mere chance.

## What is recorded

[program](program) contains a small native program. It does what small applications do: it reads
settings, lets eight threads work through a folder of notes, asks a helper process to pack the text and
writes a report. Two runs never look the same, because it uses random file names, GUIDs and process IDs,
and its threads take turns in another order each time. It can fail in three ways:

| Case | What is broken | What Process Monitor should show in the bad run |
| --- | --- | --- |
| `registry` | A value in the registry is missing. | One of the eight threads: `RegQueryValue` of `HKCU\Software\FaildiffTestApp\Report\RowFormat` with NAME NOT FOUND |
| `config` | Access to the settings file is denied. | The main thread, right after the start: `CreateFile` of `%LOCALAPPDATA%\FaildiffTestApp\settings.ini` with ACCESS DENIED |
| `dll` | A DLL is missing. | The helper process: `CreateFile` or `QueryOpen` of `testcodec.dll` in the folder of the program with NAME NOT FOUND |

Such a result alone does not give a cause away. Every good run asks for things that are not there, too:
an optional value in the same registry key, a second settings file, tags for 45 of its 48 notes. The
program was written without a look at how faildiff rates differences, because a test that is made to fit
proves nothing.

Then there are two real programs. [apps/build.ps1](apps/build.ps1) copies the installed Python and Git,
and only the copies get broken:

| Case | What is broken | What Process Monitor should show in the bad run |
| --- | --- | --- |
| `python` | A DLL of OpenSSL is missing. `python -c "import ssl"` fails and does not say which one. | `CreateFile` or `QueryOpen` of `libcrypto-3*.dll` in the folder `DLLs` of Python with NAME NOT FOUND |
| `git` | A lock file is left over, as from a Git that was killed, so `git commit` fails. The script creates this file. | `CreateFile` of `.git\index.lock` in the repository with NAME COLLISION |

In both cases an earlier answer already points to the same file: Git asks whether `index.lock` exists before
it creates it, and Python lists the folder `DLLs`. Only the operations in the table count as the known cause.

For each case [run.ps1](run.ps1) records five runs in this order: good, good, bad, good, good. The last
one is the control run. All five have the same command line, and the program does not know what is broken.
Whenever something is broken or repaired, the program runs once without a recording first. Its first run is
not typical, and a failure is usually recorded after somebody has seen it.

A recording is only valid if Process Monitor has lost no events, the program has ended as it should, and
the log shows its start and its end. run.ps1 looks at the first two. If something goes wrong with a
recording, it records the whole case once more. [evaluate.py](evaluate.py) looks for the start and the end
in all logs before it compares any of them.

## Criteria

They were fixed before the first recording. The validation has passed only if all of them are met in
every case:

1. **The known cause is among the first five differences** of the report, which compares the first
   three good runs with the bad one. Its confidence does not matter for this, but it is reported.
2. **The control run shows nothing with high confidence** when it is compared with the same three good
   runs. A difference with medium confidence is allowed, although faildiff calls it significant. It is
   reported, too.
3. **The report is much shorter than a line diff**: at most a tenth of the lines that a diff of the two
   CSV exports has at least, even if they show only the events of the program and no columns for time,
   PID and TID.

If a criterion is not met, that is the result. The points and rules of faildiff will not be fitted to
these cases, because then they would prove nothing. For the same reason the first valid set of recordings
counts. It will not be recorded again because of what it shows.

## Repeat it

You need Windows 11, Python 3.11 or newer, Git, the C++ compiler of Visual Studio or of its free Build
Tools, and [Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon) 4.2 or newer. An
older one does not say whether it has lost events. The scripts accept its licence for you, so read it first.

The runs are recorded in
[Windows Sandbox](https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/),
a fresh Windows that forgets everything when it ends. So your computer stays as it is, and the logs say
nothing about you. Only `validation.wsb` beside them names folders of your computer. Open Windows PowerShell
in the folder of this repository. The first lines install faildiff into a folder of its own, because
evaluate.py needs it as a package:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
python -m venv .venv
.venv\Scripts\activate
pip install .
.\validation\sandbox.ps1 -Procmon C:\Tools\ProcessMonitor
python validation\evaluate.py
```

This takes a few minutes. `python validation\resample.py` then compares the same logs in other combinations, which
takes a few minutes more. The test program and the copies of Python and Git stay in the `build` folders of
[program](program) and [apps](apps). Delete them when you no longer need them.

The Home edition of Windows has no sandbox. There you can record directly. Close everything else that uses
Python or Git, because its events would count as well. Then open Windows PowerShell as administrator, go to
the folder of this repository and use the same lines, but with `run.ps1` instead of `sandbox.ps1`.

These logs contain names, paths and command lines of everything that was running on your computer. Git
ignores them. Do not publish them. Process Monitor also leaves its driver in memory, and some games refuse
to start until it is gone. *Restart* Windows for that: after shutting down, Fast Startup can bring the
driver back.
