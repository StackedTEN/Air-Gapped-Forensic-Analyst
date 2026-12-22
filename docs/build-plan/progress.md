# Progress

Newest entry first.

## 2026-12-22: v2.9 and v2.10 done, v2.11 begun, the lab check ready

- **v2.9, the ransomware back half** (pull requests 17, 18 and 19): Amcache, SRUM and Shimcache on servers, refused and locked sources, privilege escalation and Kerberos, attacker tools, exfiltration, the encryption window and the host order. The Windows workflow passed on `main` after the last merge.
- **v2.10, frequency stacking**: services, drivers, tasks, autoruns and processes compared across a fleet, with a command, a case tool, an HTML report and a console screen. The collector lists drivers (380 on the Windows runner). `examples/sample-fleet` has eight hosts and one planted outlier.
- **v2.11 item 4**: `afa memory` reads an existing Volatility 3 run (malfind, ldrmodules, netscan) beside a package. Tested on rows built from the plugins' published columns, never on a real run. It is in the command line and the question planner, not yet in the console, the case view or the HTML report.
- **The lab check is written, not run.** Guide, activity script and checker: `docs/lab-check.md`. The activity script has only run under PowerShell on Linux with stand-ins, so its first real run is the owner's.
- **Fixed on the way:** a case pointed at the collector's output folder counted every host twice (folder and zip). A console case with no compromised host no longer names an entry host.
- **Tests:** 538 pass on Python 3.13 with PowerShell, and on 3.10. Fresh reviewers found 82 points across the six parts, and all were fixed.

Known limits:

- Some older, broad rules still fire on a clean server: every service install maps to T1543.003, and Windows' own scripts can match T1059.001, T1140 and T1027. Worth narrowing before v3.1's reports.
- SRUM's network table, a domain controller's log, rclone and MEGAsync files and an encrypted server were only tested with synthetic files. The Windows runner's own SRUM database has no per-program network table.
- Stacking has been run on synthetic fleets and on copies of one real Windows host, never on a real fleet.

Next: v2.11 items 1 to 3, the live memory tier in the collector (off unless asked for), then the memory output in the console and report. Before that, consider the broad rules above.

## 2026-12-21: plan written, v2.8 merged

- v2.8 (pull request 15) is on `main`: 287 tests pass and 1 is skipped on Linux without PowerShell; both Windows workflow jobs passed.
- Already done from the earlier roadmap: parallel fan-out, and collection of a domain controller's 4768 and 4769. What remains of each is in the plan.
- Next: v2.9 item 1, then in plan order.
