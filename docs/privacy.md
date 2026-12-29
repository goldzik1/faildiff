# Privacy

Logs and reports contain user names, paths and command lines. `--redact` replaces the names and secrets in a
report with marks. This happens after the comparison, so the findings and their points stay the same.

| Mark | Stands for |
| --- | --- |
| `<user>`, `<host>` | People and computers that the logs name: accounts, environment variables, profile folders, shares and this end of network connections. If there are several, they are numbered, and each keeps its number in the whole report. |
| `<sid>`, `<mail>` | Account IDs and mail addresses, numbered in the same way. |
| `<redacted>` | Passwords, keys and tokens: registry values, environment variables and options whose name says so, logins in URLs, tokens of a known form, the passwords that 7-Zip, RAR, MySQL, sqlcmd, curl, `net use` and `net user` take without such a name, and scripts that PowerShell gets in base64. |

## What stays

This is pattern matching, and it has limits. **Read a report before you share it.**

- IP addresses, file names, names of companies and the servers at the other end of a connection stay.
- A user name that only an argument contains stays, as in `/user:bob`.
- A name is only replaced as a whole word and as the log spells it. When the account is `Anna Kowalska`, the name
  stays in `anna.kowalska`, `AnnaKowalska2` and `Anna%20Kowalska`. A name with one letter always stays.
- Home folders in other places than `C:\Users` or `\\server\users` do not tell faildiff a name, for example
  `/home/bob` and `\\server\home$\bob`.
- So does a password that nothing announces, as in `app.exe -psecret` or `reg add ... /v Password /d secret`.
- People and computers that are called like an ordinary word (`admin`, `desktop`) are not replaced.
- `faildiff catch` and `faildiff demo` print a command above the report. It has to work when somebody pastes it, so
  nothing in it is hidden, not even a password that is an argument of the program. Do not copy it with the report.

The logs themselves are never changed. A PML file has the events of all programs that were running, so do not attach
a real one to a public issue.
