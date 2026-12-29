# Second round of the validation

The [first round](../README.md) had five failures of one kind: something is missing, forbidden or left over, and
the program fails every time. This round asks the same question about failures that are more different from each
other. Some come from the network, from another program or from another account, one comes only now and then, one
from a new version of the program, one makes no error at all, and one is hidden in a large log.

## Result

**This round has failed by its own [criteria](../README.md#criteria).** Only three of the nine cases meet all of them.
The known cause is among the first five differences in six cases. No control run has a difference with high confidence.

All cases were recorded at the first attempt, on 29 December 2026 in Windows Sandbox (Windows 11, build 26100) with
Process Monitor 4.21. The programs were Windows PowerShell 5.1, cscript 10.0, Git 2.54.0, curl 8.22.0, Python 3.14.6 and
the robocopy of this Windows. *Place* and *control run* mean the same as in the [first round](../README.md#result), and
the line diff is the number of lines that it has at least.

| Case | Known cause | Control run | Report | Line diff | Criteria met |
| --- | --- | --- | --- | --- | --- |
| `blocked` | **not listed**, only shown next to place 1 | 6 differences, low confidence | 82 lines | 3,254 lines | 2 of 3 |
| `com` | place 1, high confidence | no difference | 67 lines | 1,255 lines | all |
| `busy` | place 1, high confidence | no difference | 52 lines | **111 lines** | 2 of 3 |
| `offline` | place 1, low confidence | no difference | 50 lines | **37 lines** | 2 of 3 |
| `race` | place 3, medium confidence | no difference | 66 lines | 775 lines | all |
| `account` | **not listed** | no difference | 90 lines | 1,179 lines | 2 of 3 |
| `upgrade` | **not listed** | 2 differences, low confidence | 83 lines | 3,177 lines | 2 of 3 |
| `silent` | place 1, high confidence | no difference | 57 lines | **391 lines** | 2 of 3 |
| `large` | place 1, medium confidence | no difference | 64 lines | 36,122 lines | all |

The first sentence of the report names what is broken in `blocked`, `com`, `busy`, `silent` and `large`. In the other
four it does not.

### What went wrong

- **`account`: a mistake in faildiff.** The new account is called `FaildiffTest`, and so is the folder of the program.
  faildiff replaces the name of the account in paths, so that runs of two accounts can be compared. The bad run was the
  only one of this account, so only there the name of the folder was replaced as well. All its paths looked different,
  and the real difference was lost among them.
- **`upgrade`: a weak spot of the method.** The new version asks for a key that no good run knows, and gives up. The
  first five places are about the work that it no longer does, and the first sentence is about a temporary file. The
  request for the new key is one of 22 differences that are joined with place 5, and the text report only counts it.
- **`blocked`: the right file, but not the expected request.** The first sentence is: QueryOpen
  …\report.ps1:Zone.Identifier returns SUCCESS instead of NAME NOT FOUND. That is the mark of a file from the internet.
  The expected `CreateFile` stands next to it, and that does not count.
- **`busy`, `offline` and `silent`: the report is too long.** The known cause is in place 1, but these programs do so
  little that a line diff is short as well. There it would do the job, too.
- **`offline`: named, but not called significant.** The first sentence is only: No significant difference found before
  the end, but the runs end differently: exit code 7 instead of exit code 0. Process Monitor has recorded no network
  event at all in the third good run, and it did not say that it had lost any. faildiff warns of that, and a difference
  that only two of three good runs confirm gets few points.
- **`race`: consequences come first.** Python reads the script once more to show the failed line in its error message.
  This is in place 1, and the folder that two threads have created is in place 3.

### After the repair

The mistake with the names of accounts was repaired when the result was known. It had a second half: Process Monitor
sometimes writes the SID of an account because it cannot find the name, and faildiff took the SID for a name. That had
added false differences in `blocked`. No points and no rules of the ranking were changed.

With the repaired faildiff the known cause of `account` is in place 1 with high confidence. All other places are the
same, in the first round as well. So the known cause is among the first five in seven of nine cases, and four cases
meet all criteria. The table above stays the result, because these logs were at hand when the repair was made, and so
they do not test it.

### The same logs in other combinations

[resample.py](../resample.py) compared each case in all combinations of three good runs, with the same faildiff as
in the table:

| What was compared | How often | What faildiff said |
| --- | --- | --- |
| A good run with three others | 36 | Nothing significant 35 times, and **one false alarm with high confidence** |
| `com`, `busy`, `silent`: the bad run with three good ones | 12 | The known cause was in place 1 with high confidence every time. |
| `large`: the same | 4 | Place 1 with medium confidence every time |
| `race`: the same | 4 | Place 3 with medium confidence every time |
| `offline`: the same | 4 | Place 1, three times with low confidence and once with medium |
| `blocked`, `account`: the same | 8 | Never listed |
| `upgrade`: the same | 4 | Not listed three times, and once in place 11 with medium confidence |

The false alarm is the first good run of `blocked`. PowerShell keeps a list of its modules in a file, and in this run
the file did not exist yet, although PowerShell had run once before the recording. It is the only false alarm with high
confidence in both rounds. So high confidence is no proof either.

### What this does not show

These are nine failures on one fresh Windows. They were made up for this test, and good and bad runs were recorded
within minutes. Failures from somebody's daily work would say more. If you have tried faildiff on one, please
[tell how it went](https://github.com/goldzik1/faildiff/issues), above all when it was wrong.

### Before the recording

The scripts, the criteria and the expected rows in [cases.toml](cases.toml) were in this repository before the recording
that counts, in commit 32b0d0d. The first valid recording of all cases counts, and the points and rules of faildiff are
not fitted to it.

Two things had come before it. The rehearsal, which records nothing, showed that Windows Sandbox has no VBScript, so the
script of `com` was written anew in JScript. Then a trial recording of all nine cases showed that Process Monitor writes
the expected rows. These logs were only searched for the rows, see [below](#repeat-it). faildiff has not compared them.

A check with invented logs raised two questions, and both were answered before the recording. The criteria are read as
strictly as in the first round:

- faildiff joins requests that stand next to each other into one difference and names it after the strongest of them.
  Only this one has a place. If the expected row is just shown next to it, the first criterion is not met. That was
  expected for `upgrade`, and it happened in `blocked` as well.
- The third criterion asks for a tenth of a line diff, and curl in `offline` may not do enough for a long one. Then this
  criterion is not met there, although it says nothing about the cause.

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
