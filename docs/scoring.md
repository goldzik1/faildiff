# How faildiff finds and scores differences

This page describes what the code does, including the numbers. The points were chosen by
judgement. They are not fitted to data, and a score is not a probability.

## From logs to differences

1. **Scope.** The process named with `--process` and all its descendants. In a PML log the parents
   come from the process table, never from the parent PID, because PIDs are used again. A CSV log has
   only the PID of the parent, so there the parent is the process that had this PID when the child
   started. A second copy of the program that was already running when the log began and does nothing
   in it is left out.
2. **Pairing processes.** By image name, arguments, role of the parent and order of start. When
   several processes look the same, the work they did decides before the order does. If they share
   work like the members of a pool, and jobs move between them from run to run, they are compared as
   one: *worker.exe (any of them)*. Only what each of them does in every good run stays separate.
   Numbers in their arguments, such as `--id 3`, do not keep them apart, and the processes that they
   start belong to the pool as well.
3. **Names.** Profile, TEMP, Windows folder and account SID are always replaced, computer name and
   account name nearly always. An account name of one or two characters, or one that is also a common
   word such as `admin` or `user`, is replaced only in the path of the profile. The same holds for an
   account that is called like something else, such as the folder of the program. faildiff notices that
   when a log without this account has the name in its paths, too. A computer name is left alone for the
   same two reasons, when it is that short or when a log of another computer has it in its paths. A log
   that begins after the program was started does not show its profile and TEMP, so there the names from
   the other logs count. GUIDs, dates, hex strings and numbers with four or more digits are replaced
   only when the good runs do not agree on them, so a CLSID that every good run opens stays a CLSID. A
   date and the number behind it, such as a time or a process ID, must be the same together, because
   good runs are often all from one day and the bad one from the next. Where the good runs have ever
   other numbers, the bad run may have any number except 0. Random names such as `is-K3F9A.tmp` become a
   pattern when good runs invent different ones. Servers are compared by address and port, because
   Process Monitor finds their names only sometimes. All requests of one directory listing count as one
   operation. All of this only decides what belongs together. The Result column is never changed, a
   value with the same text in the good and in the bad runs is no difference, and the report shows the
   recorded text.
4. **Noise.** Whatever differs between the good runs is noise. An operation is *stable* when every
   good run performs it. A file that has another size in every good run may have any size in the bad
   run, except 0 and less than a tenth of what it has in each good run. Where the code makes up another
   name in every good run, a new name in the bad run is noise too, as long as the request ends as it
   usually does there. If the names of the good runs have a pattern, the new one counts as another name
   of this pattern, even when it is longer or has a hyphen in it, and also where it occurs in a
   directory listing, a registry value or a command line. A name without digits is taken for a word and
   stays a name of its own if it is shorter than the others, or longer when all of those have digits.
   This needs call sites, so it works in PML logs only. The report lists what it took for noise in this
   way under *Left out*.
5. **Two comparisons.** The first one compares sets of operations and ignores order, so it does not
   matter which thread comes first. A race that changes a result is still a difference. The second one
   pairs threads by the operations that both runs have in common and aligns their steps on those that
   occur only once. It needs thread IDs. It also finds threads that repeat their work less often: at
   least 10 steps and a tenth of all steps are missing, and the whole process performs these operations
   less often than in any good run.
6. **Several bad runs.** A difference has to occur in all of them. Each bad run is also compared by
   itself, because two runs can fail for different reasons. The events that the report shows come from
   the first bad run and from the most typical good run.

Some things are left out on purpose:

- Events that only repeat an earlier one (`CloseFile`, `RegCloseKey`), and details that change by
  nature, such as times, offsets and process IDs.
- Events that Process Monitor hides by default (profiling samples, `IRP_MJ_*`, `FASTIO_*`, `FAST IO`,
  NTFS metadata, the page file), and paging I/O, which is how Windows reads a file that is mapped into
  memory. The JSON report counts them.
- Records that Windows keeps for itself around every program start (Prefetch, application
  compatibility). They are counted but not ranked.
- Whatever one of the logs cannot tell: file, registry or process events that a capture filter kept
  out of it, processes that the program started there and that have no event in the log, operations
  whose details could not be decoded, and all details when PML and CSV logs are mixed. The report has a
  warning for each of them.

To see what became of one file or registry key, give a part of its path to `--find`. For each operation
there the report says whether it is ranked, belongs to another difference or was left out, and why. This
only repeats what the steps above have decided. Nothing is judged a second time.

## Points

A score is the sum of the following, at most 100. The *first significant difference* is the one with
the most points among those that stand out from the noise of the good runs (see *Calibration and
confidence*), not always the earliest one. Of two with equal points the earlier comes first.

### What changed

| Points | Name | Meaning |
| ---: | --- | --- |
| 45 | outcome | An operation that every good run performs ends differently: an error instead of success, success instead of an error, or another error. |
| 40 | not_found | A file is looked for in several folders and found in none of them. If one of the next folders has it, nothing has failed, and the requests before count as *new*. |
| 40 | pending | A request that is answered in good runs is still open when the bad log ends. |
| 35 | partial | One outcome appeared or disappeared, the others stayed. |
| 35 | answer | Windows returned other data: a registry value, a file size, fewer bytes than usual, the names in a folder. |
| 30 | failed | No good run makes this request, and it fails. Errors that working programs meet all the time, such as a registry key that is not there, count as *new*. So do requests that only ask for information (`Query...` except `QueryOpen`, `RegQuery...`, `RegEnum...`) and control requests, whatever the error is. |
| 25 | order | The same outcomes, but at other moments. |
| 25 | missing | Every good run does this and no bad run does, or good runs do it again and bad runs do not. |
| 20 | unstable | A new result, but not every good run performs the operation. |
| 15 | new | No good run does this. |
| 15 | request | The program asked for something else, for example it wrote other data. |
| 5 | status | Only an intermediate status such as `BUFFER OVERFLOW` or `REPARSE` changed. |

Process Monitor writes SUCCESS for every network event. When an attempt to connect fails and Windows
tries again, the event is called TCP Reconnect instead of TCP Connect. faildiff takes it as another
result of TCP Connect, unless a later attempt of the same connection succeeds. If the log has no
attempt at all, the connection counts as missing.

A program that stops early also stops asking. If every good run had to ask more often than the bad run
did before it got the answer in question, nothing shows that Windows would have answered differently.
Such a request *is not repeated*: it counts as missing, not as a changed answer.

### What follows from it: 0 to 25

The most important question about a difference is whether the runs diverge after it. Walk on from the
difference through the operations of the good runs: every one that the bad run never performs
counts +1, every common one counts -1. The highest sum on the way is what gets lost from there on.
It is divided by the highest such value in the whole run plus 10, so a handful of lost operations
never gives many points. The same is done for operations that are new in the bad run and for the
steps of the thread in which the difference occurred. The largest of the three counts.

A change long before the runs diverge gets as many points as one right before it, unless the bad runs
have a computer, Windows version, account, integrity level (administrator rights), architecture or
program build that no good run has. Then such changes are expected, and the common operations in
between count against them. The same holds for a kind of change that good runs show among themselves.

### Other points

| Points | Reason |
| ---: | --- |
| 10 | Both comparisons agree: the difference shows in the sets, and it sits in a thread that did at least half of its last 8 steps in both runs. |
| 15 | Code outside Windows asked for it directly, and the answer changed. |
| 5 | Code outside Windows is on the call stack, but it did not ask directly, or the difference is something the program did. |
| 0 to 5 | Early among the differences. |
| -10 to 0 | Names in this folder come and go between good runs. A new request that fails is exempt. -10 also applies to a kind of change that good runs show among themselves, see below. |

*Code outside Windows* is every module that is not in a Windows folder and not a C runtime: the program,
its DLLs, and also a DLL that a virus scanner or an overlay loads into it. *Directly* means that only
basic system DLLs such as `ntdll.dll` and `kernel32.dll` lie between.

## Groups

What a program does differently is mostly a reaction. A missing or new operation joins the
difference before it when at most three unchanged operations of the same thread lie between them,
like the hunks of a unified diff. A changed answer from Windows always stays an entry of its own. In a
group without one, the difference with the most points stands for all of them. The report lists the
others under *Next to it*, and some of them can come before it.

A kind of change that good runs show among themselves is followed only by more of the same kind. The
good runs went on as usual after it, so it does not explain anything else.

## Calibration and confidence

Each good run is compared with the other good runs as if it were bad. Everything this finds is
false, and the report shows how many differences that were and the strongest score among them.

It also shows what kinds of change are normal for this program: the same operation, changed in the
same way, in the same folder or from the same place in the code. A kind of change that more than half
of the good runs show is noise and is rated low. One that fewer of them show may still be the one that
matters, because a program may read its window position and its licence from the same key. It loses 10
points and is never rated high. Servers are looked at one by one: if a good run could not reach one
server, the failure of another one still counts.

Between good runs nothing gets lost for good, so their scores lack the points for that. Take the most
operations that any good run loses or adds in one go, and add 10. A bad run that loses or adds more
than 2 times that number stands out by this alone. Steps that are missing or new in it are no longer
taken for noise because of their kind.

Differences with low confidence are listed after all others, however many points they have.

| Confidence | Meaning |
| --- | --- |
| unrated | Fewer than three good runs, so there is no usable calibration. |
| low | One of these: more than half of the good runs differ from the others in the same way. The score is not above the strongest false one, and the run does not stand out as described above. Something is only missing, new or requested differently, and gets fewer than 10 points for what follows from it. At most 6 lost or new operations never get 10 points, not even at the end of a run. Harmless variation looks like that. |
| medium | Above all false differences, or in a run that stands out as described above. |
| high | At least 80 points, above all false differences, and not a kind of change that good runs show among themselves. Without a visible effect on the rest of the run a difference reaches at most 75. |

A CSV log without thread IDs and call sites lacks the evidence for 25 of the points, so its
differences are never rated high. The same holds for network events in every log, because Process
Monitor records them without a thread, and most of them without the code that asked for them.

A calibration with zero false differences does not mean that there are no false differences in
the result. It only says that these good runs agree with each other. Good runs from one computer,
recorded one after another, cannot show what another computer, another day or a full cache changes.

## How the runs end

If all good runs end in the same way and no bad run ends like one of them, this is a significant
difference of its own, without a score: another exit code, or no exit in the log. It is named in the
first sentence only when nothing else stands out, because an exit code says that something went wrong
but not where. A good log that stops before the program does, or that has no process events, cannot
tell how the program ends, so the other good runs decide. A copy of the program that ran before the
log began and goes on after its end does not count here.

## Conditions

The report also lists what is the same in all good runs and different in every bad run: computer,
processors, memory, Windows version, account, integrity level, architecture, program build and path,
arguments, current directory, environment variables, date, the builds of the loaded DLLs and the
number of copies of the program that were already running. Nothing can be learned about these from
good runs that share them, so they are named and not ranked. Computer, Windows version, account,
integrity level, architecture and program build are listed even when the good runs differ in them,
because two computers do not teach what a third one changes. Two more things belong to this list:

- **Names of the same form.** The name of a file, folder or registry key can be the same in all good
  runs and have another date, GUID, hex string or number of four or more digits in the bad run:
  `report-2024.xlsx` and `report-2025.xlsx`. If exactly one name of this form is gone from a folder and
  exactly one is new there, both count as the same place, except for folders and keys that have no
  content in common. With a shorter number, as in `1.2.0` and `1.3.0`, this holds only for folders and
  keys that have at least half of their content in common. A file `setup-1.3.0.msi` is another file than
  `setup-1.2.0.msi`. If there are more than about 500 such folders on each side, only those with equal
  content are paired. Servers and COM objects (`CLSID`, `Interface`, `TypeLib`, `AppID`) are not paired:
  another address, port or GUID is a difference.
- **Files changed before the bad run.** The size of a file can stay the same when somebody edits it.
  If it had one time of last change in all good runs and has another in the bad run, it is listed.
  This needs two good runs and only PML or only CSV logs. The bad runs must not have a computer, Windows
  version, account, integrity level, architecture or program build that no good run has. The program
  must also ask for the time itself, because only then is it in the log.

With only one good run, a GUID, date, hex string or long number that differs between the two runs is
taken for noise and appears nowhere.

## What is known so far

- All automated tests use synthetic logs. They show that the code does what this page says, not
  that the method works on real programs.
- One public log contains 30 starts of notepad.exe within 44 seconds on one PC. It has process events
  only, 54 to 63 for each start, and no file, registry or network operation. So the following test
  compares only which DLLs were loaded. Taking three starts as good runs and a fourth as the bad one,
  1000 times at random, gave no difference in 878 cases and only differences with low confidence in
  the other 122. This says nothing about noise in files and in the registry. The rule for low
  confidence was written with this log at hand, so it is no independent test either. The log is
  `LogFileUTC64Process` from the test files of
  [procmon-parser](https://github.com/eronnen/procmon-parser).
- Five failures with a known cause were recorded with Process Monitor on a fresh Windows, three of a test
  program and one each of Python and Git: [validation](../validation/README.md). The known cause was in
  place 1 three times, in place 2 with Git and in place 4 with Python. It had high confidence except with
  Python, where it had medium. The points and the rules of the ranking were fixed before the first recording
  and have not been changed since. How the names of accounts and computers are replaced was repaired after
  the second round.
- The logs of this first round in other combinations, chosen at random, show how often there is a false
  alarm. In 200 comparisons of a good run of the test program with three others, all from the same 12
  recordings, no difference had high confidence, and in 33 the strongest one had medium. 27 of these were a
  registry key that Windows had created in between.
- Nine more failures of other kinds were recorded in the same way. This [second
  round](../validation/more/README.md) has failed by the same criteria. The known cause was in place 1 five
  times, once of these with low confidence, and in place 3 once. Three times it was not listed. One of these
  three was a mistake in faildiff, which has been repaired. The other two show a weak spot of the rules. **A
  request that no good run makes** gets few points when it succeeds or only does not find something, and it
  is often joined with a stronger difference next to it. So when a new version of the program looks for
  something else and does not find it, everything that the program no longer does ranks higher.
- The logs of the second round gave one false alarm in 36 comparisons of a good run with three others, and it
  had high confidence.
- Not measured yet: large programs with a window, logs from different computers, and good and bad runs that
  are more than a few minutes apart.
