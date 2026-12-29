# Second round of the validation

The [first round](../README.md) had five failures of one kind: something is missing, forbidden or left over, and
the program fails every time. This round asks the same question about failures that are more different from each
other. Some come from the network, from another program or from another account, one comes only now and then, one
from a new version of the program, one makes no error at all, and one is hidden in a large log.

## Result

**Not recorded yet.** The scripts, the [criteria](../README.md#criteria) and the expected rows in
[cases.toml](cases.toml) are here before the recording that counts. The result will be in this place, whatever it is.
The first valid recording of all cases counts, and the points and rules of faildiff will not be fitted to it.

Two things came before it. The rehearsal, which records nothing, showed that Windows Sandbox has no VBScript, so the
script of `com` was written anew in JScript. Then a trial recording of all nine cases showed that Process Monitor writes
the expected rows. These logs were only searched for the rows, see [below](#repeat-it). faildiff has not compared them.

A check with invented logs raised two questions, and both were answered before the recording. The criteria are read as
strictly as in the first round:

- faildiff joins requests that stand next to each other into one difference and names it after the strongest of them.
  Only this one has a place. If the expected row is just shown next to it, which can happen in `upgrade`, the first
  criterion is not met.
- The third criterion asks for a tenth of a line diff, and curl in `offline` may not do enough for a long one. Then this
  criterion is not met there, although it says nothing about the cause.

<!-- The result goes here: date, versions of Windows and Process Monitor, one row for each case, what went wrong. -->

## The cases

| Case | Program | What is different in the bad run | What Process Monitor should show there |
| --- | --- | --- | --- |
| `blocked` | Windows PowerShell | The script `report.ps1` has the mark of a file from the internet, so PowerShell refuses to run it. | `CreateFile` of `report.ps1:Zone.Identifier` with SUCCESS |
| `com` | cscript | A script creates a COM object by its name, and this name is not registered any more. | `RegOpenKey` of `FaildiffTest.Files` below `Software\Classes` with NAME NOT FOUND |
| `busy` | Git | Another program has `report.xlsx` open and shares it with nobody, as Excel does. So `git add` fails. | `CreateFile` of `report.xlsx` with SHARING VIOLATION |
| `offline` | curl | The server that curl asks does not run. | `TCP Reconnect` to port 8417. The result of every network event is SUCCESS. |
| `race` | Python, `sort_letters.py` | Nothing. Two of the threads sometimes create the same folder at the same time. | `CreateFile` of a folder in `sorted` with NAME COLLISION |
| `account` | Python, `backup.py` | The user is no administrator. The program writes its log into its own folder below `C:\Program Files`. | `CreateFile` of `backup.log` with ACCESS DENIED |
| `upgrade` | testapp of the first round | A new version of the program looks for its settings in another place, where nobody has put them. | `RegOpenKey` of `HKCU\Software\FaildiffTestApp\2.0\Report` with NAME NOT FOUND |
| `silent` | Python, `stand_in.py` | There is a trace of a virtual machine. The program notices it, says nothing and ends with exit code 0. | `RegOpenKey` of `HKLM\SOFTWARE\Oracle\VirtualBox Guest Additions` with SUCCESS |
| `large` | robocopy | One of 16,000 files may not be read. The program copies them with 16 threads. | `CreateFile` of `source\customer-200\letter-020.txt` with ACCESS DENIED |

Windows PowerShell, cscript, Git, curl and robocopy are real programs, but the scripts that the first two run were
written for this round. So were the four other programs: three small ones in Python and the new version of testapp.
They are simple on purpose, and they do not prove anything about large programs.

- `sort_letters.py` has a common mistake. It asks whether a folder exists and then creates it, and in between another
  thread can be faster. On the computer where it was written it failed in 64 of 200 runs. Under Process Monitor
  the rate can be another one.
- `stand_in.py` is a harmless stand-in for malware that does not want to be watched. It looks for 13 traces of
  VMware, VirtualBox, Parallels and QEMU. If there is none, it counts the words of some letters. Real samples use
  many more ways to notice a virtual machine, and some of them leave no event.
- The new version of testapp is the same source code with one other line. A real update changes much more.
- The server of `offline` has the address 127.0.0.2, which is this computer as well. If nobody listens at 127.0.0.1,
  the curl of Windows gives up at once, so there would probably be no `TCP Reconnect`. At 127.0.0.2 it gives up after
  two seconds, as with a server elsewhere.

In `large` every file has events of its own, and the threads take the files in another order each time. The one
request that fails is somewhere among them.

## How it is recorded

[run.ps1](run.ps1) records five runs of each case, in the same order as in the first round: good, good, bad, good,
good. The last one is the control run. All five have the same command line. Before each run the script deletes what the
last one has made. Only `account` and `upgrade` find their old files, and they replace them or add to them. Whenever
something is broken or repaired, the program runs once without a recording first.
[cases.ps1](cases.ps1) says for each case what is created, broken, repaired and removed.

- In `race` nobody can say which run will fail. It is recorded until there are four good runs and a bad one, at most
  40 times. The first three good ones and the first bad one count, and the fourth good one is the control run.
- In `account` a small script, `start.ps1`, starts the program for both accounts, so this makes no difference. The
  good runs use the account of the sandbox, which is an administrator. The bad one uses a new account.
- In `busy` the recording script itself is the other program.
- In `offline` the script starts and stops the server between the recordings, never during one.

These helpers do not match the name after `process` in cases.toml, which is what a user would give to `--process`.
A recording is valid under the same conditions as in the first round, and each case gets one second attempt.

## Repeat it

You need the same as for the first round. Its [README](../README.md#repeat-it) says how to install faildiff and what
to know about the logs. Use Windows Sandbox: this round creates a user account, a folder below `C:\Program Files` and a
key in `HKEY_LOCAL_MACHINE`. It removes them, but it is not made for a computer that somebody works with. There,
`com` would fail as well, because COM ignores names that only one user has registered when an administrator runs
the program and UAC is on.

```powershell
.\validation\sandbox.ps1 -Procmon C:\Tools\ProcessMonitor -Round more -Rehearse
.\validation\sandbox.ps1 -Procmon C:\Tools\ProcessMonitor -Round more
python validation\evaluate.py validation\more\logs validation\more\cases.toml
```

The first line is a rehearsal. It goes through all steps without recording and writes a table with the exit code of each
run into `more\rehearsal\transcript.txt`. A trial recording shows whether Process Monitor writes what is expected, before
the real recording and without a comparison:

```powershell
.\validation\sandbox.ps1 -Procmon C:\Tools\ProcessMonitor -Round more -Case busy, offline -Logs C:\trial
python validation\more\look.py C:\trial
```

[look.py](look.py) only searches for the expected rows. It does not run the comparison, so nobody sees a ranking
before the real recording. [resample.py](../resample.py) takes the same two arguments as evaluate.py. It mixes only
runs that have the same command line, so here each case stays alone.
