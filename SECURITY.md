# Security

faildiff reads logs that may come from somebody else: a customer, a forum or a malware sample. So it treats every log
as untrusted input. These are security problems, and a report is welcome:

- A crafted log makes faildiff run code, write a file that it was not asked to write, or send something somewhere.
- Text from a log gets into the terminal or into the HTML report in a way that does more than show it.
- A small crafted log keeps faildiff busy for minutes or uses up the memory.
- `--redact` leaves something that the README says it hides.
- `--symbols` opens a file outside the folders that you gave it, or makes Windows connect to a server.

Please [report them privately](https://github.com/goldzik1/faildiff/security/advisories/new) and do not attach real
logs. A synthetic one from `tests/synth.py` is the best way to show a problem. Only the latest release gets fixes.

Known limits of `--redact` are in the [README](README.md#privacy).
