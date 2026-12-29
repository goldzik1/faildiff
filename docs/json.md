# The JSON report

`faildiff compare ... --json report.json` writes everything that the other reports show, and more details of each
event. The texts are as they were recorded. Nothing is escaped or shortened, so do that yourself before you show them
to somebody. With `--redact` names and secrets are already replaced.

```powershell
$report = Get-Content report.json -Raw | ConvertFrom-Json
$report.headline
$report.items | Where-Object confidence -eq high | Format-Table number, kind, operation, path
```

`format` is the version of this description, now 1. It gets a new number when a field disappears or changes its
meaning. New fields can come at any time, so ignore the ones that you do not know.

## Report

| Field | |
| --- | --- |
| `format`, `faildiff` | Version of the format and of faildiff. |
| `headline` | The first sentence of the report. |
| `is_significant` | Whether there is a significant difference. It decides about the exit code, 0 or 1. |
| `program` | Name of the compared program. |
| `good`, `bad` | Names of the logs. |
| `reference` | The most typical good run. Its events are shown for all of them. |
| `endings` | How the program ended in each run: `run`, `process`, `is_good`, `text`. |
| `other_ending` | How the bad runs end in another way than the good ones. Empty if they do not. |
| `differences` | Number of all differences, also of those that are only counted. |
| `items` | The ranked [differences](#difference). |
| `not_shown` | How many more there are. `--top` raises the limit. |
| `split` | The [place](#where-the-runs-diverge) where the bad run leaves the way of the good ones, or `null`. |
| `bad_runs` | With several bad runs: each one compared by itself, with `run`, `is_same` (its first difference is the one that all share), `is_significant`, `other_ending` and `item`. |
| `bad_runs_differ` | `true` if each bad run fails in a way of its own. |
| `conditions` | What was not the same for the good and the bad runs, such as the computer, the account or the build of a file: `name`, `good`, `bad`. |
| `calibration` | The noise check. For each good run: `label`, the number of false `differences`, the score of the `strongest` one, how many operations came or went in one go (`parted`), and `kinds`. |
| `noise` | What was left out: `varying_operations`, `learned_names`, `hidden_new_names`, `only_in_some_bad_runs`, `bookkeeping`, `dropped_events`. |
| `warnings` | Reasons to trust the result less. |
| `find` | Only with `--find`: for each `text` the `operations` with [what became of them](#what-became-of-a-path), at most 20, and how many more there are (`not_shown`). |

## Difference

| Field | |
| --- | --- |
| `number` | Place in the ranking, from 1. |
| `kind` | `RESULT_CHANGED`, `MISSING`, `NEW` or `DETAIL_CHANGED`. |
| `summary` | The difference in one sentence. |
| `score`, `points`, `reasons` | The sum, its parts, and what each part stands for. [scoring.md](scoring.md) has the rules. |
| `confidence` | `high`, `medium` or `low`, or `unrated` with fewer than three good runs. |
| `process`, `started_as` | The process, and its command line if it has arguments. There are two of them if good and bad runs start it in different ways. |
| `operation`, `path` | As in Process Monitor. |
| `changes` | Columns and Detail fields with another value: `field`, `good`, `bad`, `same`. |
| `searched` | Other folders in which the program looks for the same file without success. |
| `good`, `bad` | The [event](#event) in the reference run and in the first bad run, or `null`. |
| `seen_in_good` | Number of good runs with this operation. |
| `shown_by` | Number of good runs that differ from the others in the same way. |
| `is_later` | `true` if it comes after the first difference, so it may be a consequence. |
| `nearby`, `nearby_summaries` | Number of differences right next to it, and the first of them. |
| `context` | The steps before and after it: `mark` (`-`, `+`, `!` or a blank, as in the listing), `operation`, `path`, `good_result`, `bad_result`, `is_main`. |

## Event

| Field | |
| --- | --- |
| `run`, `row` | The log and the position in it, counted from 1 without a filter. |
| `time` | Time of day. PML logs have UTC, CSV logs the time of the computer that wrote them. |
| `pid`, `tid`, `command_line` | `tid` is `null` if the log does not have it. |
| `operation`, `path`, `result`, `detail` | The columns of Process Monitor. `detail` is split into its fields. |
| `compared_as` | Operation and result as faildiff compares them. They differ only for a connection that failed, because Process Monitor writes SUCCESS for it. |
| `called_from` | The call path in the program, innermost call first. Return addresses as module+RVA. With `--symbols` the function and the source line follow. |
| `through` | DLLs of Windows that made the request for the program. |

## Where the runs diverge

| Field | |
| --- | --- |
| `process` | Where it happens. |
| `last_common`, `last_common_bad` | The last step that good and bad runs have in common, as [events](#event) of the reference run and of the first bad run. |
| `only_in_good`, `instead` | What the good runs do next, and what the bad one does. |
| `never_happen`, `of_later` | How many of the later operations of the good runs never happen in the bad one. |
| `is_explained` | `false` if no answer of Windows explains why. |
| `is_shown_above` | `true` if the first difference already shows the same place. |
| `context` | The steps around it, as for a difference. |

## What became of a path

| Field | |
| --- | --- |
| `process`, `operation` | Who does what. |
| `path` | The first recorded path with the text. |
| `compared_as` | The form of the path that all runs share, such as `<temp>\acm*.tmp`. Empty if they all recorded the same path, and with `--redact`. |
| `good`, `bad` | Each result with the number of runs that got it. Empty if none of them performs the operation. |
| `verdict` | What faildiff made of it, one of the [verdicts](#verdicts). |
| `place` | Its place in the ranking, or that of the difference to which it belongs, or `null`. It can be a place that `items` does not list. |
| `summary` | The verdict in one or two sentences, and what differs if `good` and `bad` do not show it. |

## Verdicts

From strong to weak. If several apply, the first one counts, and the operations are listed in this order.

| Verdict | |
| --- | --- |
| `ranked` | It has a place of its own. |
| `nearby` | It is a difference right next to another one and is counted there. |
| `covered` | Another difference stands for it: a search in several folders, a process that is missing or new, or a thread that repeats its work less often. |
| `bookkeeping` | A difference in records that Windows keeps for itself around every program start. |
| `partial` | The bad runs differ from each other there. |
| `condition` | The file has another build or another last change, or a name in the path is another one. The `conditions` have it, so it is not ranked. |
| `invented` | A new name that was taken for noise, because the same code makes up another one in every good run. |
| `varies` | The good runs differ from each other there. |
| `no_difference` | faildiff has found none between the runs. |
| `not_compared` | It says nothing by itself, such as closing a file, or one of the logs has no events of the process. |
