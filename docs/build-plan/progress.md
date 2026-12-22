# Progress

Newest entry first.

## 2026-12-22, third run: v2.13 and v2.14 done, Linux hosts read

- **v2.13, reading process memory** (pull request 30): with its own switch, the collector compares the code of every loaded program file with the file on disk and looks at what unexplained executable memory starts like. Read-only, no contents kept. On the Windows runner: 118 processes in 31 seconds, a harmless program that changes its own memory is found, and nothing else on the clean host stands out. The packages set up for LSASS are always listed with their signers.
- **LSASS itself is not read yet.** This run was started with instructions that forbid any read of it, so it was left out. During the run the plan was updated: the owner confirmed the check of its code pages. A run whose own instructions allow it builds it.
- **v2.14, the change journal in our own collector** (pull request 31): about 318,000 records on the Windows runner, loaded in 3 seconds, with paths put together for folders that were renamed or are gone. The encryption that the collector's unit tests imitate is found and dated from it. Velociraptor is optional now.
- **v3.0 item 3, Linux hosts from UAC collections** (this pull request): logins, commands, cron and units, keys and accounts, as leads beside the attack path. The vCenter appliance part of the item is not done.
- **Fixed on the way:** the VPN reader did not load on Python 3.10 and 3.11, which the project supports. Zone names such as `America/Chicago` did not work on Windows, which has no list of them: `tzdata` is now installed there. **Update an existing installation with `pip install -r requirements.txt`.**
- **Tests:** 1427 pass on Python 3.13 and 3.10, with PowerShell. Fresh reviewers went over each part twice. The points that were defects were fixed, or their limit is stated.

Known limits:

- The process memory reader ran with Defender's real-time protection off, and never beside an EDR. No 32-bit process was on the runner, so that path has only seen made-up data.
- Content mapped under a file's name can be missed when it is unchanged where the file starts. The output says so.
- The journal reader reads the newest 128 MB of a drive, and not the `$MFT` records of deleted files.
- The Linux reader has never seen a real UAC collection. It does not read the systemd journal, the audit log, `sudoers` or UAC's live response folder, and names them when they are there.

Next, in the plan's order: LSASS's code pages (v2.13 item 3), then v2.15 (was LSASS dumped, and what a reboot would erase), then the vCenter appliance (rest of v3.0 item 3), item 4 (vCenter events) and v3.1. The lab check still waits for the owner.

## 2026-12-22, second run: v2.11 and v2.12 done, a clean host reads as one, v3.0 items 1 and 2 done

- **v2.11, the live memory tier** (pull request 23): mapped program files, executable memory no file explains, threads that start in it and handles to LSASS, through Windows' own query calls. Off unless asked for. It never reads process memory. The Windows workflow ran it over WinRM: 118 of 132 processes in 2.1 seconds. The Volatility output is now in the console and the report too.
- **A clean host reads as one** (pull request 24): the broad rules named in the last entry are narrowed. On the clean Windows runner the mapped techniques went from 13 to 2 (both from the runner's own agent), and no root cause is named. One function now says what a host's evidence amounts to, and every report reads it.
- **v2.12, file system journals** (pull request 25): AFA reads a Velociraptor collection the operator ran. Renames date the encryption window; deleted, renamed and new programs are facts with their row.
- **v3.0 item 1, VPN logs** (pull request 26): Cisco ASA, FortiGate, GlobalProtect, NetScaler and SonicWall, joined to Windows logons by the inside address and the session's time.
- **v3.0 item 2, ESXi host logs** (pull request 27): logins, typed commands, servers stopped and snapshots removed, from single logs, folders or support bundles, and which case host the login came from. `examples/sample-esxi` goes with the sample case.
- **Timestomping calibrated** (this pull request): the tool called a creation time before the file's own record "impossible naturally". Installers, updates, archives and moves between drives all cause it. Those are now shown with the reason and not counted, and the times are compared as instants instead of as text.
- **Tests:** 1199 pass on Python 3.13 with PowerShell. The Windows workflow passed for 23, 24 and 25. The VPN and ESXi parts change nothing it covers.
- Fresh reviewers went over every part, the VPN and ESXi parts more than once. All their points were fixed.

Known limits:

- The Velociraptor, VPN and ESXi readers were tested on made-up data in the documented or published forms, never on a real export. The Volatility reader has not seen a real run either.
- The live memory tier has not run beside an EDR, and only with Defender's real-time protection off.
- The timestomping rule counts a lone program file with both marks. A single driver or tool that keeps an old whole-second time can still be counted, and an attacker's own set of four or more programs is listed as ordinary, with the reason.
- Windows' own desktop programs (explorer.exe, dwm.exe) show small executable regions as leads in the live memory tier.
- VPN sessions and ESXi logins stand beside the attack path. They never move its entry.

Next, since the owner's decisions of 2026-12-22: v2.13 (reading process memory), v2.14 (our own journal collection), then v3.0 item 3 (Linux and the vCenter appliance through UAC collections), item 4 (vCenter events), then v3.1. The lab check still waits for the owner.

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
