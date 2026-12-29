# Recording

faildiff compares recordings of [Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon), a free
tool of Microsoft that is not included. Download it, unpack it, and read its licence, because faildiff accepts it for
you when it records.

## What makes a good set

**Record at least three good runs and, if you can, two bad ones, alternating: good, bad, good, bad, good.**

- The good runs teach faildiff what is noise. With fewer than three nothing can be rated.
- The second bad run removes what merely happened by chance in the first.
- Alternating makes it unlikely that something else has changed in between, for example through an update.
- Start each run from the same state. If the program leaves something behind that the next run finds, remove it before.
- Run the program once before the first recording. The first run after an installation or a restart fills caches, and so
  it is seldom like the next ones.
- The more the runs have in common, the better. The best case is the same computer, the same account and the same
  build.

## faildiff record

Open a console as administrator:

```console
faildiff record good1.pml --procmon C:\Tools\ProcessMonitor -- C:\Acme\app.exe --fast
```

This starts Process Monitor, runs the program, waits for its end and closes the log properly. After `--` comes the
program with its arguments. It gets administrator rights, too. If it should not have them, leave it out and start it
yourself while faildiff waits.

| Option | |
| --- | --- |
| `--procmon` | The folder where you have unpacked Process Monitor. If you set the environment variable `FAILDIFF_PROCMON`, you can leave this option out. |
| `--directory` | The current directory of the program. The default is the one of the console. |
| `--timeout` | Seconds to wait for the end of the program, 120 if you do not say otherwise and at most 3000. Then the recording ends and the program goes on, so you can also record a run that hangs. |
| `--settle` | Seconds to go on recording after the end of the program, because some events arrive late. The default is 2. |

The exit code is 0 when there is a good log and 2 when not, for example because events were lost. Only Process Monitor
4.2 and newer tell that. Ctrl+C ends the recording early, and the log is closed properly then, too. This was tested
with Process Monitor 4.21 on Windows 11.

The script behind it, [record.ps1](../src/faildiff/record.ps1), also works alone, for example on a computer without
Python.

## faildiff catch

For a failure that comes only now and then, such as a test that fails once in a hundred runs:

```console
faildiff catch flaky --procmon C:\Tools\ProcessMonitor -- C:\Acme\app.exe --fast
```

This records one run after the other into the new folder `flaky` until one fails, which means until the program ends with
another exit code than 0. If your program says it in another way, put a script around it. Then faildiff goes on until
there are three good runs and one of them came after the failure, and compares them. The options are those of
`faildiff record`, those of the report, `--symbols`, and these two:

| Option | |
| --- | --- |
| `--failures` | Go on until the program has failed this number of times, 1 to 3. The default is 1. A second failure removes what merely happened by chance in the first. If the failure is rare, raise `--runs` as well. |
| `--runs` | Give up after this number of runs. The default is 100. If there are fewer failures than you want, but at least one, faildiff compares what there is. |

Of many good runs in a row only the last five are kept, and the first one after a failure, so a long hunt does not fill
the disk. The log of the very first run is deleted at the end if there are three other good ones: it fills caches, and
so it is seldom like the rest. The other logs stay in the folder, and above the report is the `faildiff compare` command
that gives the same one. With `--redact` this command is left out, because nothing in it can be hidden.

Two failures can have different reasons, so the report also compares each bad run by itself and says when they fail in
different ways.

A run that takes longer than `--timeout` counts as a failure and is the last one, because the program is still there.
If you have waited long enough, press Ctrl+C: faildiff compares what it has caught until then.

The exit code is 1 when there is a significant difference and 0 when there is none or no run has failed.

## By hand

1. Start Process Monitor as administrator. It captures at once.
2. Run the program until it works or fails.
3. Stop the capture (Ctrl+E) and save it, with a new file name for each run: *File > Save*, "All events", format PML.
   Until then the events are only in memory. If you exit without saving, they are gone.
4. Clear the list (Ctrl+X) and start the capture again (Ctrl+E) for the next run.

A CSV export works too, but it has no call stacks. It needs the columns Process Name, PID, Operation, Path and Result,
and should also have Detail, TID, Parent PID, Command Line and Version (*Options > Select Columns*). Do not sort it: the
order of the rows counts.

## The name for --process

It is the one in the column *Process Name*, a full path, or a command line. `*` and `?` stand for other characters. Child
processes are included.

- For a script, name its command line: `--process "*nightly.cmd*"`, because the process itself is `cmd.exe`.
- If other programs with the same name are running, name the command line as well: `--process "*python.exe* sync.py*"`.
- `faildiff record` itself and the console where you typed it are in the log, too. They count only when nothing else has
  the name.
- A name that matches no process in any log is an error, so a typo does not end in "No difference found".

`faildiff processes` lists the processes in one or more logs. It shows which name to use, and whether a recording has the
program from its start to its end:

```console
faildiff processes good1.pml
```

| State | |
| --- | --- |
| `exit code 0` | The process ended within the log. |
| `still running` | It started within the log and did not end there. |
| `already running` | It started before the log began and did not end in it. |
| `exit code 0, no start` | It started before the log began, so the log lacks what it did first. |

| Option | |
| --- | --- |
| `--process` | List only this program with its child processes. |
| `--all` | Also list the processes without events. Without this option they are only counted. |
| `--redact` | Hide names and secrets, see [privacy.md](privacy.md). Here faildiff learns the names only from the list of processes, not from the events. |

Records that Process Monitor makes of every process from time to time, such as *Process Profiling*, do not count as
events of a process. Long command lines are shortened on the screen, but not in a file or a pipe. The exit code is 0, or 2
if one of the logs cannot be read or has no process of this name.

## Afterwards

Process Monitor leaves its driver in memory, and some games refuse to start until it is gone. *Restart* Windows for
that: after shutting down, Fast Startup can bring the driver back.

A log has the names, paths and command lines of everything that was running. [Do not publish it](privacy.md).
