# Limits

What faildiff cannot do, and what it leaves out on purpose.

## What no log can show

- faildiff shows a correlation. The first significant difference is a good place to start looking, not a proven
  reason.
- It sees only what Process Monitor records. When a program checks the CPU, the clock or its own memory, no event is
  written, and what DNS answers is not in the log either. Then faildiff can only show where the runs diverge and which
  code ran last in that thread.
- Work that a service or a scheduled task does for the program is invisible without `--include-process`. The same
  goes for threads that the program starts in another process. In PML logs faildiff reports that they were started.
- Process Monitor keeps only the first 16 bytes of binary registry data. It writes SUCCESS for every network event.
  Only the operation TCP Reconnect tells that an attempt to connect failed, so faildiff takes it as another result of
  TCP Connect.
- A recording can lack all network events, although Process Monitor does not say that it has lost any. This happened in
  one of the five recordings of curl in the [validation](../validation/more/README.md). faildiff warns when the program
  uses the network in some of the logs and others have no network events at all.

## Runs under different conditions

- When good and bad runs come from different computers, accounts or builds, everything that depends on these differs
  too, and no number of good runs can filter it. faildiff lists such conditions and trusts early differences less, but
  it cannot tell them from the one you are looking for.
- A file, folder or registry key counts as the same place when only a date, a GUID or a number of four or more digits
  in its name is another one in the bad run, unless two folders have nothing in common. So does a folder or key with a
  shorter number, such as a version folder, when at least half of its content is the same. Such a pair is listed as a
  condition and not ranked.

## Few good runs

- With fewer than three good runs nothing is rated.
- With only one, changed GUIDs, dates, hex strings and numbers with four or more digits are not seen at all.

## Large logs

Time and memory depend mostly on the events of the program, less on those of all others. So give `--process` the program
and not `*`. These are four logs each, three good and one bad, from the [validation](../validation/README.md), compared
with Python 3.12 on a Core i9-12900KF:

| Program | Size of the logs | Events | Events of the program | Time | Memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| Python, `import ssl` | 116 MB | 304,403 | 3,908 | 1 s | 90 MB |
| Test program | 203 MB | 504,379 | 12,951 | 1 s | 160 MB |
| Windows PowerShell with a small script | 143 MB | 363,766 | 238,248 | 7 s | 240 MB |
| robocopy with 16,000 files | 1,400 MB | 2,585,098 | 1,404,608 | 80 s | 2,400 MB |

[scripts/measure.py](../scripts/measure.py) measures the same for your logs.

## Formats

- A CSV log says less than a PML log. It has no call sites, and without the TID column threads are not compared. It
  holds only the first names of a directory listing and no 64-bit registry numbers (REG_QWORD). Servers sometimes
  appear by name and sometimes by address, so one can look like two. PML logs are compared by address.
- PML files of 4 GB and more cannot be read.

## Names of functions

- With `--symbols`, a function that the compiler has built into another one appears under the name of that one.
- When the linker keeps only one copy of several equal functions, as it does in release builds, the name can be that
  of another one of them.
