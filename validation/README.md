# Validation on real recordings

The automated tests of faildiff use invented logs. They show that the code does what the documentation
says, not that the method works. This folder has everything for the real question: does faildiff find
a known cause in logs that Process Monitor has recorded? You can repeat it on your own computer.

## Status

**Nothing has been recorded yet, so there is no result.** This page, the test program and the expected
causes in [cases.toml](cases.toml) were written first. The results will be added here, whatever they are.

## What is recorded

[program](program) contains a small native program. It does what small applications do: it reads
settings, lets eight threads work through a folder of notes, asks a helper process to pack the text and
writes a report. Two runs never look the same, because it uses random file names, GUIDs and process IDs,
and its threads take turns in another order each time. It can fail in three ways:

| Case | What is broken | What Process Monitor should show in the bad run |
| --- | --- | --- |
| `registry` | A value in the registry is missing. | One of the eight threads: `RegQueryValue` of `HKCU\Software\FaildiffTestApp\Report\RowFormat` with NAME NOT FOUND |
| `config` | The user may not read the settings file. | The main thread, right after the start: `CreateFile` of `%LOCALAPPDATA%\FaildiffTestApp\settings.ini` with ACCESS DENIED |
| `dll` | A DLL is missing. | The helper process: `CreateFile` or `QueryOpen` of `testcodec.dll` in the folder of the program with NAME NOT FOUND |

Such a result alone does not give a cause away. Every good run asks for things that are not there, too:
an optional value in the same registry key, a second settings file, tags for 45 of its 48 notes. The
program was written without a look at how faildiff rates differences, because a test that is made to fit
proves nothing.

For each case [run.ps1](run.ps1) records five runs in this order: good, good, bad, good, good. The last
one is the control run. The command line is always the same, and the program does not know what is broken.

The same is then done with one real application.

## Criteria

They were fixed before the first recording. The validation has passed only if all of them are met in
every case:

1. **The known cause is among the first five differences** of the report, which compares the first
   three good runs with the bad one.
2. **The control run does not look like a failure.** Compared with the same three good runs, it shows no
   difference with high confidence.
3. **The report is much shorter than a line diff**: at most a tenth of the lines that a diff of the two
   CSV exports has at least, even without the columns for time, PID and TID.

If a criterion is not met, that is the result. The points and rules of faildiff will not be fitted to
these cases, because then they would prove nothing. For the same reason the first complete set of
recordings counts. It will not be recorded again because of what it shows.

## Repeat it

You need Windows 11, [Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon),
Python with faildiff, and the C++ compiler of Visual Studio or of its free Build Tools. The scripts accept
the licence of Process Monitor for you, so read it first.

The runs are recorded in
[Windows Sandbox](https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/),
a fresh Windows that forgets everything when it ends. So your computer stays as it is, and the logs say
nothing about you. Open PowerShell in the folder of this repository:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\validation\sandbox.ps1 -Procmon C:\Tools\ProcessMonitor
python validation\evaluate.py
```

This takes a few minutes. The Home edition of Windows has no sandbox. There you can record directly, in a
PowerShell window with administrator rights:

```powershell
.\validation\run.ps1 -Procmon C:\Tools\ProcessMonitor
```

Then the logs in `validation\logs` contain names, paths and command lines of everything that was running
on your computer. Git ignores them. Do not publish them. The test program is removed again, but Process
Monitor leaves its driver in memory, and some games refuse to start until it is gone. *Restart* Windows
for that: after shutting down, Fast Startup can bring the driver back.
