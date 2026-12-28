# How rundiff finds and scores differences

This page describes what the code does, including the numbers. The points were chosen by
judgement. They are not fitted to data, and a score is not a probability.

## From logs to differences

1. **Scope.** The process named with `--process` and all its descendants. Parents come from the
   process table of the log, never from the parent PID, because PIDs are used again.
2. **Pairing processes.** By image name, arguments, role of the parent and order of start. When
   several processes look the same, the work they did decides before the order does.
3. **Names.** Profile, TEMP, computer name, account name and account SID are always replaced.
   GUIDs, dates, hex strings and long numbers are replaced only when the good runs do not agree on
   them, so a CLSID that every good run opens stays a CLSID. Random names such as `is-K3F9A.tmp`
   become a pattern when good runs invent different ones. The Result column is never changed, and
   the report always shows the recorded text.
4. **Noise.** Whatever differs between the good runs is noise. An operation is *stable* when every
   good run performs it.
5. **Two comparisons.** The first one compares sets of operations and ignores order, so thread
   scheduling cannot disturb it. The second one pairs threads by the work they do and aligns their
   steps on operations that occur only once. It needs thread IDs.
6. **Several bad runs.** A difference has to occur in all of them. Each bad run is also compared by
   itself, because two runs can fail for different reasons.

## Points

A score is the sum of the following, at most 100.

### What changed

| Points | Name | Meaning |
| ---: | --- | --- |
| 45 | outcome | An operation that every good run performs ends differently: an error instead of success, success instead of an error, or another error. |
| 40 | not_found | A file is looked for in several folders and found in none of them. |
| 40 | pending | A request that is answered in good runs is still open when the bad log ends. |
| 35 | partial | One outcome appeared or disappeared, the others stayed. |
| 35 | answer | Windows returned other data: a registry value, a file size, the names in a folder. |
| 30 | failed | No good run makes this request, and it fails. |
| 25 | order | The same outcomes, but at other moments. |
| 25 | missing | Every good run does this and no bad run does. |
| 20 | unstable | A new result, but not every good run performs the operation. |
| 15 | new | No good run does this. |
| 15 | request | The program asked for something else, for example it wrote other data. |
| 5 | status | Only an intermediate status such as `BUFFER OVERFLOW` or `REPARSE` changed. |

### What follows from it: 0 to 25

The most important question about a difference is whether the runs part after it. Walk on from the
difference through the operations of the good runs: every one that the bad run never performs
counts +1, every common one counts -1. The highest sum on the way is what gets lost from there on.
It is divided by the highest such value in the whole run plus 10, so a handful of lost operations
never gives many points. The same is done for operations that are new in the bad run and for the
steps of the thread in which the difference occurred. The largest of the three counts.

When computer, Windows version, account, privileges and program build are the same in all runs, a
change long before the runs part gets as many points as one right before it. When they are not, such
changes are expected, and the common operations in between count against them.

### Other points

| Points | Reason |
| ---: | --- |
| 10 | Both comparisons agree: the difference shows in the sets, and it sits in a thread whose previous steps are the same in both runs. |
| 15 | The program's own code asked for it directly, and the answer changed. |
| 5 | The program's own code is on the call stack, but it did not ask directly, or the difference is something the program did. |
| 0 to 5 | Early among the differences. |
| -10 to 0 | Names in this folder come and go between good runs. -10 also applies when calibration found good runs that differ in the same way: the same operation and result in the same folder or from the same place in the code. |

Records that Windows keeps for itself around every program start (Prefetch, application
compatibility) are counted but not ranked.

## Groups

What a program does differently is mostly a reaction. A missing or new operation joins the
difference before it when at most three unchanged operations of the same thread lie between them,
like the hunks of a unified diff. A changed answer from Windows always stays an entry of its own.

## Calibration and confidence

Each good run is compared with the other good runs as if it were bad. Everything this finds is
false, and the report shows how many differences that were and the strongest score among them.

| Confidence | Meaning |
| --- | --- |
| unrated | Fewer than three good runs, so there is no usable calibration. |
| low | The score is not above the strongest false one, or something is only missing or new and everything goes on as before. Harmless variation looks like that. |
| medium | Above all false differences. |
| high | At least 80 points, and not a kind of change that good runs show among themselves. Without a visible effect on the rest of the run a difference reaches at most 75. |

A CSV log without thread IDs and call sites lacks the evidence for 25 of the points, so its
differences are never rated high.

A calibration with zero false differences does not mean that there are no false differences in
the result. It only says that these good runs agree with each other. Good runs from one computer,
recorded one after another, cannot show what another computer, another day or a full cache changes.

## What is known so far

- All automated tests use synthetic logs. They show that the code does what this page says, not
  that the method works on real programs.
- One public log contains 30 starts of notepad.exe. Taking three of them as good runs and a fourth
  as the bad one, 1000 times at random, gave no difference in 881 cases and only differences with
  low confidence in the other 119. The rule for low confidence was written with this log at hand,
  so this is no independent test. The log is `LogFileUTC64Process` from the test files of
  [procmon-parser](https://github.com/eronnen/procmon-parser).
- Runs with known failures of real programs have not been measured yet.
