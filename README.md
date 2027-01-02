# Air-Gapped Forensic Analyst

**Name one machine and say where it may go. AFA collects that machine, analyzes it, follows what it finds from machine to machine, and writes the report. It runs on your own computer, sends nothing to a cloud, and every statement traces to a record.**

**[Try the live demo](https://air-gapped-forensic-analyst-demo.vercel.app/)**: the real console over a made-up intrusion. Nothing to install.

![An investigation that ran by itself: each round, which machines were collected, and the record that led to each one](examples/gui_investigate.png)

*Every picture on this page shows made-up sample machines. In this one a stand-in took the place of the network.*

## What it does

- **[Investigates by itself](#investigate-one-machine-in-the-whole-timeline-out).** It starts from one machine or a list of indicators, looks for what it finds on every machine in the authorized scope, collects the ones that hit, and goes round again with the old and the new indicators until nothing new comes.
- **[Hunts the enterprise](#enterprise-threat-hunt-no-indicator-needed).** It needs no indicator. It collects every machine in the authorized scope lightly, compares them with [fourteen statistical tests](#hunt-without-intel-timing-amounts-and-one-off-commands), and can follow the strong leads by itself.
- **[Says what is still missing](#investigation-status-is-it-complete).** Eight fixed questions decide whether a timeline may be called complete.
- **[Finds the root cause](#root-cause-analysis) and the [attack path](#cross-host-correlation-one-case-many-hosts)**, on one clock, with every step cited to its record.
- **[Reads memory](#memory-the-live-tier-and-a-volatility-run-you-already-have)** for injected and changed code when you switch it on, and answers [whether LSASS was dumped](#was-lsass-dumped).
- **[Collects from Linux servers, Macs and ESXi hosts](#linux-macos-and-vmware-at-the-press-of-a-button)** over SSH, goes on by itself to the Linux servers they lead to, and reads them alone or beside the Windows machines. A [vCenter Server](#vcenter-server-through-its-own-interface) is read through its own interface.
- **Reads what other systems recorded:** [VPN](#vpn-logs-who-was-behind-the-inside-address) logs and vCenter exports that you bring.
- **[Carries the engagement](#the-engagement-from-the-first-call-to-the-report)** from the first call to the signed report, as Word and PDF.
- **[Answers questions](#ask-questions-across-the-whole-case)** in plain words, by fixed rules or with a local model, always with the source shown.

**Where it stops today.** It collects by itself from Windows machines, Linux servers, Macs, ESXi hosts and vCenter Servers. VPN logs come from files that you bring. The root cause and the attack path are worked out from Windows records only: servers and Macs stand beside the path, with what they recorded on the same timeline. The hunt compares machines of one kind with each other, and on Macs and Linux servers its tests of traffic are not possible, because these systems keep no record of it. Macs were tested on GitHub's own, the ESXi part against a stand-in and the vCenter part against a simulator. No customer's Mac, no real ESXi host and no real vCenter Server was collected yet. It only reads: disconnecting a machine or blocking an address stays a person's decision. It has not yet run on a real network of several machines, so try it in a [lab](docs/lab-check.md) first.

## Start

You need Python 3.10 or newer. To collect from Windows machines you also need Windows on your own computer, WinRM on theirs, and an account that is an administrator there. Linux servers, Macs and ESXi hosts need `ssh` on your computer, which Windows 10 and 11, macOS and Linux have, SSH switched on over there (a Mac calls it Remote Login), and an account.

1. Download or clone this repository.
2. Double-click `Start-AFA.cmd` on Windows, `Start-AFA.command` on a Mac, or run `start-afa.sh` on Linux. It finds Python, says in plain words what is missing, asks before it downloads anything, and opens the start page in the browser.
3. Press **Investigate from one host**, **Enterprise threat hunt**, or **Look at the sample case**.

If a lab machine does not have WinRM yet, open PowerShell there as administrator and run `Enable-PSRemoting -Force`. AFA never switches it on. For a machine that cannot have it, the page **USB collection kit** writes a drive that collects with one double click, from Macs and Linux servers too.

## Why it is built this way

Forensics teams want to point an LLM at their artifacts: "how did the attacker persist?", "build me a timeline", "is there evidence of this IP?". Two things stop them. First, forensic data is among the most sensitive data an organization holds — it cannot be pasted into a third-party API. Second, language models *hallucinate*, and a confident-but-wrong answer in an investigation is worse than no answer.

This tool answers both objections directly:

1. **The evidence stays with you.** A package goes from the machine to your own workstation and nowhere else, and the console, the analysis and the reports all run there. The intended mode for a model runs against a **local** model (via [Ollama](https://ollama.com)) on `localhost`. Egress to any remote API is blocked by default and enforced structurally — the cloud provider literally cannot be constructed unless you opt in with an environment variable and accept a printed warning.

2. **The model can't hallucinate the facts.** It doesn't read raw bytes and guess. It investigates by calling a belt of **deterministic forensic tools** (registry queries, event-log search, USB history, anti-forensics detection, cross-artifact indicator lookup). Every claim in an answer is traceable to a tool result, shown as provenance. The model orchestrates; the evidence decides.

That second point is the same spine as the rest of this portfolio: keep human-checkable ground truth under the AI, so machine speed never costs you trust.

## The interface

The whole product runs as a local web app — `afa gui` binds to `127.0.0.1`, serves a single-page console, and exposes the same deterministic engine over JSON. No build step, no external assets, no font CDN: it works on an isolated host with zero egress, which is the point. Open it and the root cause, the attack chain, the ATT&CK matrix, every artifact table, and a grounded question box are one click apart. It opens in a light theme, and the button at the top right turns it dark.

```bash
pip install -r requirements.txt
python -m afa.cli gui                                        # the start page: open a case, a package or an engagement, or begin one
python -m afa.cli gui --package examples/sample-collection   # one host, then open http://127.0.0.1:8420
python -m afa.cli gui --packages examples/sample-case        # a whole case (see below)
```

The menu has a group for each kind of work, named in the words of incident response: **Case** (overview, investigation status, findings and response, attack path, timeline), **Hosts**, **Hunting and triage** (leads, shared IOCs, the IOC sweep, frequency analysis, threat hunt results, pending collection), **Other sources**, **Evidence**, **Collect and hunt** (Automated investigation, Enterprise threat hunt), **Engagement** and **Console**. A group folds at a press on its name and stays that way, so the whole menu fits on a laptop screen. With more than six hosts the Hosts group shows the first six in triage order, a search box, and a button for all of them. Only the console's own page on the same computer can open something, and `--view-only` switches that off.

![The start page: open a case, a package or an engagement, or begin one](examples/gui_start.png)

![The local analyst console — root cause, attack chain, IOCs, custody](examples/gui_overview.png)

You can ask it questions and it answers from the tools, showing exactly which ones — provenance, not vibes:

![Asking the analyst, with grounding shown](examples/gui_ask.png)

Point it at a case and the console opens on the campaign: the host graph with how each hop was made, the attack path with the evidence from both ends of every logon, the leads that are not pivots, one timeline for every host on one clock, shared indicators, the ATT&CK rollup, host clocks, custody, and questions across the case. Each host keeps its own pages, one click away from the case and from the other hosts, and every view has its own address (`#c_path`, `#host/DB-02/overview`).

![The campaign view of a three-host case](examples/gui_campaign.png)

There is also a **Network graph** screen that draws the whole campaign as one connected picture: the hosts on the attack-path backbone, and around them the indicators the analysis surfaced, each wired to every host it was found on. A shared C2, hash or reused account lands in the middle, tying the hosts together, which is the fastest way to see a foothold span the fleet. Every line is a grounded hit (a host-to-host pivot, or an indicator traced to the artifact it hit in); hover a node to trace its links, click one for its evidence, drag to rearrange. It draws with no external library, so it runs on the isolated host like everything else.

![The campaign network graph — hosts and the indicators that connect them](examples/gui_graph.png)

## Investigate: one machine in, the whole timeline out

On the page **Automated investigation** you answer three things and press once:

1. **Where it begins:** a machine, this computer, the case that is open, or indicators only.
2. **The authorized scope:** the domain, or names, addresses, networks and OUs. It is what the customer allows AFA to contact, and nothing outside it is ever contacted. Which machines the attacker reached is what the investigation then finds out.
3. **Exclusions: what must never be touched.** They always win over the authorized scope, and nothing starts until this is answered.

Windows asks for the account in a window of its own, and the console never sees the password. Then AFA works alone:

| Step | What happens |
| --- | --- |
| First machine | It is collected in full, sealed and checked. Its event logs are read 365 days back, or as far as they go: the beginning of the intrusion is looked for there, and the day something was noticed is only the latest day it can have begun. |
| Analyze | Everything collected so far is read as one case. That gives the indicators and the machines that the records name. |
| Look | Every machine in the authorized scope is asked whether these indicators show on it. Only matching rows come back. |
| Collect | Machines that hit, and machines that the evidence names, are collected in full. |
| Further back | A compromised machine whose logs were read only from a point after the attack there is collected once more, without memory, file scan and journal, with more days and more events. If its own log begins later, that is said instead. Patient zero and a domain controller are also collected once more, 365 days back, when fewer than 30 days of complete records lie before the first record of the attack there. |
| Again | With the old and the new indicators, until a round brings no new machine. |
| Finish | Everything becomes one case with its own evidence register. The report, the readout and the IOC blocklist are written, and the page **Investigation status** opens. |

The page shows every round, with the record that led to each machine. You can stop it at any time: what is on its way ends first, so nothing stays behind on a machine. From the page it collects at most 100 machines and reads 30 days back, unless you change it under **Advanced options**. With an engagement open, the lookback period starts from its answer: to the day the customer noticed it and 30 days before it.

**It goes by what the attack left, not by what every machine has.** An address, a domain or a hash that the analysis ties to the attack always counts. A file counts only when it was written on a compromised machine around the attack and can run or carry something, or a command there names it. A file, a path or an account that then shows on a quarter of the machines, and on five or more, is taken as ordinary: machines with nothing else are listed and not collected.

### Investigation status: is it complete?

A case that stopped growing is not yet a case that is understood. This page asks eight fixed questions, such as whether the logs reach back to before the attack on every compromised host, whether every machine answered, and whether something was erased. Each answer gives its reason and what would settle it. Only when all eight are a yes is the timeline called complete.

The first record of an attack is not its beginning when too little was read before it. When fewer than 30 days of complete log coverage lie before the first record on patient zero, the question of where it began is answered with "unsure", and the Case overview says so under **Coverage gaps and caveats**, with how many days there are and whether a longer lookback period can help or only a backup or the central log store can.

![Eight questions about the timeline, each with its reason and what would settle it](examples/gui_complete.png)

### Enterprise threat hunt: no indicator needed

The page **Enterprise threat hunt** starts from nothing. Every machine in the authorized scope, up to 200 unless you change it, is collected once and lightly: event logs, services, drivers, tasks, autoruns, processes and network use, without memory, a file scan or the raw log files. The machines are then compared by [fourteen statistical tests](#hunt-without-intel-timing-amounts-and-one-off-commands). With **Follow the strong leads by itself**, a lead that has a second sign starts an investigation of its own.

### Collect hosts: only the ones you choose

The page **Collect hosts** collects a list, all in one go, and stops there. The list is typed, read from a file, taken from **Pending collection** with one press, or simply every machine in the authorized scope. The authorized scope and the exclusions count as everywhere: a name that is not in the authorized scope is refused with its reason, and names out of the evidence never become one by themselves. With an engagement open, what comes back joins its case.

### The same from the command line

```powershell
.\collector\Invoke-AfaSweep.ps1 -Packages .\case -StartWith web-01 -Domain corp.example -Exclude 'hmi-*' -Credential (Get-Credential)
.\collector\Invoke-AfaSweep.ps1 -Packages .\case -Hunt -FollowLeads -Domain corp.example -Exclude 'hmi-*' -Credential (Get-Credential)
.\collector\Invoke-AfaSweep.ps1 -Packages .\case -OnlyCollect -StartWith db-02,dc-01 -Domain corp.example -Exclude 'hmi-*' -Credential (Get-Credential)
```

```bash
python -m afa.cli complete --packages <folder> --run <sweep-run.json>      # the eight questions
```

`-Days` says how far back the event logs are read (7 from the command line). The first machines of an investigation are read `-FirstDays` back (365, the most a collection reads), and `-FurtherTimes` says how often a machine may be collected once more (2; patient zero and a domain controller up to five times, while each collection brings a package).

Tell the customer's SOC before you press: an account that signs in on many machines and reads logs looks like an attacker. The [field guide](docs/field-guides/v3.3-investigate.md) has the steps, the rules and the limits.

## How it collects: live triage, not disk imaging

A tool that only analyzes evidence you already exported is dead-box forensics — it doesn't scale to an incident across dozens of live hosts. So collection is a first-class stage. The product is three separable parts:

```
COLLECT                      PACKAGE                         ANALYZE
read-only live triage   ->   normalized artifacts +     ->   tools · ATT&CK · brief
(PowerShell, on host)        manifest w/ SHA-256 +           (this Python package)
fleet via WinRM              chain-of-custody
```

`collector/Invoke-AfaCollect.ps1` runs on a live Windows host (from USB, PsExec, or WinRM) and gathers the high-value triage artifacts in minutes: processes with command lines, network connections joined to owning processes, autoruns/services/scheduled-tasks, local users and admins, USB history, security/system/PowerShell events over a time window, **WMI event-subscription persistence, prefetch execution evidence, a file-system timeline of user-writable locations, and browser downloads** — and, when the host runs Sysmon, that channel too (image loads, thread injection, process tampering, per-process DNS and network). Since v2.9 it also copies `Amcache.hve` and `SRUDB.dat` whole, takes the Shimcache value, and scans the fixed drives by file name, size and time for archives, attacker tools and encryption marks, for at most `-FileScanSeconds` per host (default 120; 0 turns it off). Since v2.10 it lists drivers. Since v2.14 it reads each NTFS drive's change journal, the newest 128 MB, for at most `-JournalSeconds` per host (default 120; 0 turns it off). Since v2.11, and only with `-LiveMemorySeconds`, it asks Windows what each running process has mapped (see [Memory](#memory-the-live-tier-and-a-volatility-run-you-already-have)). It is **read-only toward the evidence** (it never changes a log, registry value or file the investigation relies on) and **never images the disk**: this is the KAPE-targets / Velociraptor model that actually scales. It writes a **collection package**: normalized artifact files, the **raw `.evtx` of every event log it read** (v2.8, see [Evidence that holds up](#evidence-that-holds-up-every-finding-traces-to-its-record)), and a `manifest.json` carrying chain-of-custody (case id, operator, host, collector version and its own SHA-256, the settings it ran with, time) and a SHA-256 for every file. For a fleet, `-ComputerName host1,host2` fans the same collection out over WinRM, up to `-ThrottleLimit` hosts at once (default 16); `-Credential` opens the sessions as an IR account.

```powershell
# one host, fast triage profile
.\collector\Invoke-AfaCollect.ps1 -Profile quick -Operator "T.Nelson" -CaseId IR-2026-014
# a fleet, over WinRM, 14 days of logs, as a named IR account
.\collector\Invoke-AfaCollect.ps1 -ComputerName web-01,db-02 -CaseId IR-2026-014 -Days 14 -Credential (Get-Credential CORP\ir-collector)
```

**The events that carry a lateral move, from both ends.** **4648** (a logon with explicit credentials) is written on the machine that *used* the credentials, so it records the source side of a move: which account, against which server, from which program. **4624** on the destination records the other end, and now carries the account's **domain** and **authentication package** (NTLM vs Kerberos) alongside the logon type and source, so a reused account can be named as a local or a domain account. **4697** is the Security-log record of a service install, and unlike 7045 it names who installed it. **4698** records a scheduled task created on a host, with the fields (`RpcCallClientLocality`, `ClientProcessId`) that tell a task created locally from one pushed in from another machine over RPC. And the RDP client's own log (`TerminalServices-RDPClient/Operational`) records the *source* side of a Remote Desktop session: the server a host connected out to, its address, and a hash of the user name typed.

**Busy hosts.** The collector reads each event ID on its own over a window (`-Days`, default 7), newest first, keeping the newest `-MaxEvents` (default 2,000) per ID in full. A domain controller can write thousands of 4624s an hour, so past the cap it keeps the first event of each combination (the account, its domain, the logon type, the source, the auth package) and counts the repeats. Built-in accounts (SYSTEM, the service accounts, ANONYMOUS LOGON) are filtered at the source and computer accounts are counted rather than kept, so the window reaches the first logon of every real account from every source instead of drowning in machine noise. Every package records a `coverage.json`: for each event ID, whether the whole window was read or where full coverage stopped, so a quiet result reads as a stated fact ("4624 complete back to 06:10") rather than a silent gap.

Each package also records the host's clock. A host whose clock is off misorders a timeline across hosts even after every time is converted to UTC, so the collector measures it. Fanning out over WinRM, it reads each host's clock through the same session, keeps the best of five round trips, and writes the offset from the collecting workstation into the manifest. A local run can measure against an NTP server you name with `-TimeReference` (one SNTP query; the clock is never changed). The manifest also records who collected, from which workstation, and the host's own name and domain membership, so the collector's own logon is set aside and a reused account can be placed against the host's own name.

```powershell
# a local run, with its clock measured against the domain controller
.\collector\Invoke-AfaCollect.ps1 -Profile quick -CaseId IR-2026-014 -TimeReference dc01.corp.example
```

The collector is **agentless** — nothing is installed on the target. `-ComputerName` runs the same read-only scriptblock on each host over WinRM (`Invoke-Command`) and writes a separate sealed package per host (`IR-..._<host>_<stamp>.zip`). Remote collection needs WinRM / PowerShell Remoting enabled on the targets and an account with **local administrator** there (elevation is required to read the Security log); it runs in your current Kerberos/NTLM context, and WinRM over HTTPS keeps artifacts encrypted in transit. Each host's package is verified on its own, then analyzed on its own or together with the others as one case (see [Cross-host correlation](#cross-host-correlation-one-case-many-hosts)).

Then verify custody and analyze — the analyzer refuses to touch a package whose hashes don't match the manifest:

```bash
python -m afa.cli verify  examples/sample-collection      # chain-of-custody + integrity
python -m afa.cli attack  --package examples/sample-collection
python -m afa.cli brief   --package examples/sample-collection
python -m afa.cli report  --package examples/sample-collection --out case.html
```

## Evidence that holds up: every finding traces to its record

A finding in a customer report has to survive another examiner checking it. v2.8 makes that a property of the package rather than a promise in the write-up.

**Every event carries its record number.** The collector keeps each event's `EventRecordID`, its own number in its log. Every finding built on an event cites it: an ATT&CK evidence line, a hop on the attack path or a timeline row ends in `[Security.evtx #51213]`, and `event_source` (or `case_event_source` across a case) returns the record, the file it sits in, that file's SHA-256 and the one command that shows it again:

```powershell
Get-WinEvent -Path '.\evtx\Security.evtx' -FilterXPath '*[System[EventRecordID=51213]]'
```

**The raw logs come with the package.** Every event log the collector reads is also exported whole with `wevtutil epl` into the package's `evtx\` folder (the file names Windows itself uses, such as `Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx`). Each export is a custody-checked file like any other: hashed in the manifest, verified before analysis, and refused if it changed. On a local run the export goes straight into the package. On a remote host it is staged in one folder, `%SystemRoot%\Temp\AFA-<12 hex>`, copied back over the same WinRM session, hashed on both ends, compared, and the folder deleted; the manifest records every step, and the cleanup only ever touches a folder of exactly that shape. The same folder holds the copies of `Amcache.hve` and `SRUDB.dat`. `-NoRawLogs` turns all of it off when nothing at all may be written on a target; those two files are then not collected. `-NoEventLogFiles` leaves only the event log files on the host, which is how the enterprise hunt collects. Without a raw log, a record number still names the row in the host's live log, and the reference says so rather than pointing at a file that does not exist.

**The method is recorded.** The manifest carries the collector's own SHA-256 and every setting it ran with (window, cap, raw logs, throttle, time reference), and the HTML report ends with an *Evidence sources and method* section built from it: the collector, who ran it from where and when, each raw log with its hash and whether it matched the target's, and how to reproduce a cited record.

**More of what a ransomware case turns on.** The collector now also reads: privileged group changes (4728 global, 4756 universal) and account changes (4738, 4724 password reset); a domain controller's authentication (4768 TGT, 4769 service ticket with its encryption type, 4771 pre-authentication failure, 4776 NTLM validation); directory access and changes (4662 with the replication rights a DCSync asks for, 5136); share and file-share access (5140, 5145, with counts per account, source and share past the cap); Microsoft Defender's own log (1116 detected, 1117 action, 5001 real-time protection off, 5007 configuration changed, exclusions called out); the destination side of Remote Desktop, which survives a cleared Security log (RemoteConnectionManager 1149 with the source address, LocalSessionManager 21/24/25); and the classic Windows PowerShell log (400, the engine's full command line even when script block logging is off). Each comes with a grounded tool (below), and a log that was never collected is reported as not collected, never as clean. A Defender exclusion or real-time protection turned off now maps to T1562.001 from Defender's own log.

**One fix that matters in a report.** The RDP client log writes its own event 1102 (a multi-transport connection), the same number as the Security log's "audit log cleared". Earlier versions read every 1102 as a cleared log, so any host that ran `mstsc` could show a false T1070.001. A log is now cleared only by the Security log's 1102 or the System log's 104.

**Evidence the customer sends is registered on arrival.** Most remote evidence does not come from the collector: firewall and VPN exports, an ESXi support bundle, a folder of logs. `afa intake` hashes every file the moment it arrives and appends one entry per file to the case's register, with who sent it, how and when, and each entry carries the hash of the one before it, so editing, deleting or reordering any past entry breaks the chain. A collection package is custody-checked on intake and the result is recorded.

```bash
python -m afa.cli intake fortigate-vpn.csv esxi01-bundle.tgz --register case/evidence-register.jsonl \
    --case IR-2026-045 --from "J. Admin (customer IT)" --via SFTP --by "T.Nelson"
python -m afa.cli register-verify --register case/evidence-register.jsonl --rehash
```

A worked package (a live-triaged host, `WEB-03`) ships in `examples/sample-collection/`, so the whole collect → verify → analyze flow runs end-to-end with no endpoint. The ATT&CK mapper draws on the live process and network artifacts too — e.g. C2 is detected from an established connection to a public IP, and masquerading from a process running out of `C:\Users\Public`.

![A full investigation built from a live-collected package](examples/rootcause_report.png)

## Root-cause analysis

Collecting artifacts is table stakes; the job is figuring out *what happened*. Given a package, the analyst reconstructs the attack chain and **determines the most likely root cause** — with a stated confidence and an honest list of what's missing. The reasoning is rule-based correlation over the deterministic tools (process ancestry, timeline, ATT&CK, network, accounts), so every conclusion traces back to a collected artifact.

```bash
python -m afa.cli rootcause --package examples/sample-collection
```

It infers the initial-access vector from process ancestry and the artifacts around it. On the sample package (WEB-03), it traces the first malicious process to a file downloaded through the browser, which the file-system timeline shows landing on disk five seconds later, so it names that root cause with *high* confidence. On the bundled artifacts (host WIN-FIN-07, used when you give no `--package`), the trail ends at `powershell.exe` started by `explorer.exe`: an interactive session, likely phishing or hands-on-keyboard, and only *medium* confidence, because nothing in that collection (email, proxy or EDR telemetry) can confirm it. Either way it lays out the kill chain in the order things happened, extracts the IOCs an investigator pivots on (C2, download URLs, hashes, dropped binaries, attacker accounts), and lists what would raise confidence; for WIN-FIN-07 that includes an $MFT timeline, proxy logs, and the events lost when the Security log was cleared. It is deliberately not overconfident: naming a root cause it can't fully support would be the exact failure this project exists to prevent.

Each phase of the chain is dated by its earliest evidence. A time the attacker wrote, such as a file timestomped back to 2009, is labeled where it appears and never used to date or order anything. When the first malicious process was started by `PSEXESVC.exe`, `wsmprovhost.exe` or `WmiPrvSE.exe`, the root cause says the host was reached from another machine (PsExec, WinRM, WMI), which a case then traces back.

![Root cause, attack chain, IOCs, and honest gaps](examples/rootcause_section.png)

## Cross-host correlation: one case, many hosts

An intrusion rarely stays on one machine. Collect each host with the same collector, put the packages in one folder, and analyze them together as a case:

```bash
python -m afa.cli case --packages examples/sample-case --out campaign.html
```

Every package is custody-checked first. A package that fails is rejected and named, never silently analyzed. Then the case is correlated, entirely locally and with no model involved:

- **Attack path.** Successful logons (4624) whose source resolves to another host in the case become directed edges. The path is walked forward in time from the entry host, and a logon only counts as a pivot if its source host was already compromised when it happened.
- **How each hop was made.** Every pivot is explained from both ends. On the destination: a service installed seconds after the logon (7045, or 4697 naming the installer); a scheduled task created from another host over RPC (4698 with `RpcCallClientLocality` 0); the process that hosts a remote session (`PSEXESVC.exe` for PsExec, `wsmprovhost.exe` for WinRM, a child of `WmiPrvSE.exe` for WMI, a child of `mmc.exe` or `dllhost.exe` for DCOM); or a type 10 logon for RDP. On the source: the 4648 naming the destination, with its SPN (`cifs/`, `HTTP/`, `TERMSRV/`) and the program that used the credentials, and the RDP client log when the host connected out by Remote Desktop (even if no 4648 was written; the 1029 user-name hash resolves to a known account). And the admin-port session between the two (SMB 445, RPC 135, WinRM 5985/5986, RDP 3389) when it was still open at collection. The method and its ATT&CK technique (T1021.002, T1569.002, T1021.006, T1021.001, T1021.003, T1053.005, T1047) come from that evidence or are not stated.
- **Local or domain account.** The reused account is named from the logon's own account-domain field against the destination's own name and domain: a domain that matches the host's computer name is a local account (**T1078.003**), a domain that names the host's domain or any other is a domain account (**T1078.002**). The basis is shown, and it is left unstated when the host's own name was not collected.
- **Patient zero (the entry host).** The host with the earliest malicious activity, traced back through any earlier logon that explains how it was reached. The trace stops when a host's own evidence explains its compromise: a browser download that ran, a malicious document, web-app exploitation. Evidence that the first malicious process came from another machine (including a DCOM-hosted `mmc.exe`/`dllhost.exe`) never stops it.
- **One clock.** Each host's measured offset is subtracted from every time it recorded before hosts are compared. The logons recorded at both ends check the correction; without a measurement, they expose the skew themselves.
- **Collection coverage.** How far back each host's event-log reading reached. On a busy host the window can hold more logons than the per-ID cap, so "no logon from X" only holds back to where 4624 is complete; the case states that boundary instead of leaving a silent gap.
- **Shared IOCs.** The same corroborated C2 address, the same file hash in a user-writable path, or the same attacker-relevant account on two or more hosts. An address that belongs to a host in the case is never C2.
- **Unified timeline.** Every host's events in one time order on the case clock, each tagged with its host and package, with the host's own stamp kept beside any corrected time.
- **ATT&CK rollup.** Techniques across the case, de-duplicated and attributed to the hosts they were seen on, plus the lateral-movement technique of each pivot on the attack path and the valid-account technique (local or domain) of each reused account.

On the bundled three-host sample:

```
CROSS-HOST CORRELATION — case IR-2026-045  ·  3 host(s)

Campaign entry was WEB-01; the intrusion then pivoted WEB-01 -> DB-02 -> DC-01, reusing domain account 'svc_backup': WEB-01 -> DB-02 by remote service execution over SMB (PsExec), then DB-02 -> DC-01 by WinRM (PowerShell remoting). Most likely root cause: a malicious executable (svchost.exe) downloaded through the web browser (http://cdn.example-update.test/svchost.exe) at 2026-05-02T09:10:00Z, then executed on the host. The dropper was first written to disk at 2026-05-02T09:10:05Z.  [confidence: high]

Attack path:
  * entry: WEB-01  2026-05-02T09:10:00Z
  -> WEB-01 -> DB-02  2026-05-02T09:30:00Z  [Network logon as svc_backup]  by remote service execution over SMB (PsExec)
       · WEB-01 recorded explicit credentials for svc_backup against DB-02 (cifs/DB-02) 2s before the logon, from C:\Users\Public\PsExec.exe
       · DB-02 installed service PSEXESVC (%SystemRoot%\PSEXESVC.exe) 2s after the logon, installed by the account that logged on
       · DB-02 started PSEXESVC.exe (PsExec) 3s after the logon
       · DB-02 ran svchost.exe under PSEXESVC.exe (PsExec) 1m 00s after the logon
       · an SMB session WEB-01 -> DB-02:445 was open at collection (in both hosts' network.json)
       · the logon's account domain (CORP) is DB-02's own domain (corp.example), not its computer name, so 'svc_backup' is a domain account
  -> DB-02 -> DC-01  2026-05-02T09:50:00Z  [Network logon as svc_backup]  by WinRM (PowerShell remoting)
       · DB-02 recorded explicit credentials for svc_backup against DC-01 (HTTP/DC-01) 1s before the logon, from C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
       · DC-01 started wsmprovhost.exe (PowerShell remoting) 1s after the logon
       · DC-01 ran svchost.exe under wsmprovhost.exe (PowerShell remoting) 1m 00s after the logon
       · a WinRM session DB-02 -> DC-01:5985 was open at collection (in both hosts' network.json)
       · DC-01 issued svc_backup a Kerberos ticket for DC-01, asked for from DB-02 (192.0.2.12), 1s before the logon; the account's own ticket was issued there at 2026-05-02T09:48:10Z
       · the logon's account domain (CORP) is DC-01's own domain (corp.example), not its computer name, so 'svc_backup' is a domain account

Source-side leads (explicit credentials with no matching logon; not pivots):
  ? WEB-01 -> DC-01  2026-05-02T09:35:10Z  [svc_backup, cifs/DC-01, PsExec]

Shared-indicator links:
  DB-02 <-> DC-01  (account, c2, hash: 203.0.113.45, A94A8FE5CCB19BA61C4C0873D391E987982FBBD3, svc_backup)
  DB-02 <-> WEB-01  (account, c2, hash: 203.0.113.45, A94A8FE5CCB19BA61C4C0873D391E987982FBBD3, svc_backup)
  DC-01 <-> WEB-01  (account, c2, hash: 203.0.113.45, A94A8FE5CCB19BA61C4C0873D391E987982FBBD3, svc_backup)

Hosts by triage priority (by the most serious thing each host's records show; not a score):
  1. DC-01: domain credential theft (DCSync or NTDS.dit) is recorded here (2026-05-02T09:57:30Z)
       · svc_backup asked DC-01 to replicate the directory's secrets (DS-Replication-Get-Changes-All) 1 time(s), over a logon from DB-02. It is not a computer account
       · reached from DB-02 as svc_backup by WinRM (PowerShell remoting)
       · jdoe from 192.0.2.11 was given RC4 tickets for 6 service account(s) within 10 minutes: svc_backup, svc_print, svc_report, svc_scan, svc_sql, svc_web
       · CORP\svc_backup2 was added to Domain Admins by svc_backup, 1m 00s after the account was created
       ! not everything could be read here (amcache: denied), so more may have happened here than is shown
  2. DB-02: files were encrypted here (2026-05-02T10:20:04Z)
       · 3,204 files in 412 folders on DB-02 gained the extension .k7sample, and the same file 'HOW_TO_RESTORE_FILES.txt' was left in 412 folders. 3,204 of them were last written between 2026-05-02T10:20:04Z and 2026-05-02T10:24:31Z
       · a command to copy c:\programdata\sync to the remote 'store' (an SFTP server, 203.0.113.77, as drop01) was run on DB-02
       · reached from WEB-01 as svc_backup by remote service execution over SMB (PsExec)
  3. WEB-01: patient zero: the intrusion is traced back to here (2026-05-02T09:10:00Z)
       · Most likely root cause: a malicious executable (svchost.exe) downloaded through the web browser (http://cdn.example-update.test/svchost.exe) at 2026-05-02T09:10:00Z, then executed on the host. The dropper was first written to disk at 2026-05-02T09:10:05Z.

Clock skew:
  DB-02's clock was within half a second of OPS-WS-04 (collector workstation) when measured over WinRM at collection (0.004s ahead, ±0.011s); no correction needed.
  DC-01's clock was within half a second of OPS-WS-04 (collector workstation) when measured over WinRM at collection (0.002s behind, ±0.009s); no correction needed.
  WEB-01's clock was 1h 00m 07s ahead of OPS-WS-04 (collector workstation) when measured over WinRM at collection, ±0.018s; its times are corrected by 1h 00m 07s.

Notes:
  - DC-01: amcache (C:\Windows\appcompat\Programs\Amcache.hve): access was refused - Access to the path is denied. Nothing found there is not a clean result.
  - DC-01: logon collection (4624/4625) is complete only back to 2026-05-02T06:10:00Z; before that only the first logon of each account, source and type was kept, so a single earlier logon from another host would be counted, not shown in full. Collect a longer window or raise the per-ID cap to reach further back.
  - WEB-01 is patient zero, and the earliest attacker activity recorded there (2026-05-02T09:10:00Z) has 14 days of complete log coverage before it (started programs and installed services, complete from 2026-04-18T00:59:53Z). AFA looks for 30 days, so this may only be the first record that was collected, and the intrusion may be older. The host's own log begins there, so older records exist only in a backup of the host or in a central log store (SIEM).
  - WEB-01 used explicit credentials for svc_backup against DC-01 at 2026-05-02T09:35:10Z with PsExec (cifs/DC-01), after it was compromised. DC-01's Security log covers this time but records no logon (4624) or failed logon (4625) from WEB-01 near it: the attempt may have stopped before authentication (no logon event is written then), or logon auditing was off. This is a lead, not a pivot.
  - svc_backup asked DC-01 for a Kerberos ticket to fs-03$ from DB-02 at 2026-05-02T09:48:30Z, after DB-02 was compromised. FS-03 is not in this case: a host to collect. A ticket shows what was asked for, not that it was used: a lead, not a pivot.

ATT&CK rollup: 32 techniques across 11 tactics
Unified timeline: 37 events across 3 hosts
```

The two pivots use the **domain** account `CORP\svc_backup`, named a domain account (T1078.002) from its account-domain field against each host's own name; a reused local account would be named T1078.003 the same way. DC-01 is a domain controller, so its logon log is busy: the window reached full coverage only back to 06:10, well before the 09:50 pivot, and the case says so rather than implying the earlier log is empty. The three new movement methods not in this sample (a scheduled task created from another host over RPC, DCOM via `mmc.exe`/`dllhost.exe`, and the RDP source side from the client log) are each exercised in the test suite.

WEB-01 is a DMZ web server whose clock is set an hour wrong, the way a server with the wrong time zone and no time sync drifts. Its own log says the PsExec credential use happened at 10:30:05, an hour *after* DB-02 recorded the logon it caused at 09:30:00. The collector measured the offset, so the case moves WEB-01's times back by 1h 00m 07s and the two ends of that logon land two seconds apart. Strip the measurement from the manifests and the tool still catches it: it reports that WEB-01's credential use sits 1h 00m 05s after the logon it caused, so the two clocks disagreed by about that much, and cross-host order near that time is uncertain.

![The attack path in the console, every hop explained from both ends](examples/gui_attack_path.png)

`--out` writes a self-contained campaign report: the host graph, the attack path with each hop's evidence, the leads, shared indicators, host clocks, the unified timeline, the ATT&CK rollup and chain of custody, with no external assets.

**It never claims more than the evidence shows.** Cross-host correlation is where a confident tool goes wrong, so these rules are enforced in the code and covered by tests:

- A failed logon (4625) is an attempt, not a pivot. Failed attempts are listed separately and never enter the attack path.
- A fan-out (WEB-01 to DB-02, and WEB-01 to DC-01) is never written as a chain. "WEB-01 -> DB-02 -> DC-01" would assert a DB-02 to DC-01 pivot that never happened.
- Built-in and computer accounts (SYSTEM, ANONYMOUS LOGON, names ending in `$`) never become pivots or shared indicators. They authenticate between machines all day.
- A shared account on its own keeps confidence low. One admin account on two servers can be ordinary administration; it takes a shared C2 address or file hash to call it one campaign.
- A successful logon that happened before its source host was compromised is listed for review, not drawn as attacker movement.
- A compromised host that the attack path never reaches is flagged as a possible second entry point, and campaign confidence drops to medium. If a compromised host used explicit credentials against it first, the note names that as the likely route without asserting it.
- An explicit-credential logon (4648) on its own is never a pivot. When the target records no matching logon, it is listed as a lead with the reason, read from the target's own log: cleared after the attempt, not collected that far back, or covering the time with nothing recorded.
- A network session is a snapshot taken at collection. It names the protocol two hosts were using, never when they started, and every line built on one says so.
- On measured clocks, a 4648 and a 4624 count as one logon only when they are seconds apart. A logon and its source's compromise that fall inside the clocks' combined uncertainty stay on the path but are marked: which came first is not established.
- An account is named local or domain only from its own account-domain field against the host's own name and domain, both read from the manifest. A built-in authority, or a host whose own name was not collected, leaves it unstated rather than guessed.
- A scheduled task is a *remote* pivot only when 4698 says so (`RpcCallClientLocality` 0 / `ClientProcessId` 0). Without those fields it is a weaker signal and is labeled as one, not asserted as remote.
- A quiet logon result is qualified by coverage: on a host where the window did not reach the whole period, the case states how far back 4624 is complete instead of reporting an absence it cannot support.

### Ask questions across the whole case

The grounding contract holds across hosts. `case-ask` sends a question to 28 deterministic case tools and answers only from what they return, with the tool calls shown as provenance:

```bash
python -m afa.cli case-ask "Where else does A94A8FE5CCB19BA61C4C0873D391E987982FBBD3 appear?" --packages examples/sample-case
python -m afa.cli case-repl --packages examples/sample-case                                  # interactive
python -m afa.cli case-repl --packages examples/sample-case --mode local --model llama3.1   # local model
```

```
╭─ What happened on DC-01? ──────────────────────────────────────────────────────────────────────────╮
│ DC-01 on its own: Most likely root cause: PowerShell remoting (WinRM) from another host (lateral   │
│ movement). The earliest malicious activity was svchost.exe at 2026-05-02T09:51:00Z, launched by    │
│ wsmprovhost.exe. (confidence: high). Across the case, DC-01 was reached from DB-02 at              │
│ 2026-05-02T09:50:00Z (Network logon as svc_backup). ATT&CK phases seen: Credential access          │
│ (2026-05-02T09:22:04Z); Code execution (2026-05-02T09:51:00Z); Defense evasion                     │
│ (2026-05-02T09:51:00Z); Persistence established (2026-05-02T09:55:00Z); Command-and-control. IOCs: │
│ file_hashes: A94A8FE5CCB19BA61C4C0873D391E987982FBBD3; suspicious_paths:                           │
│ C:\Users\Public\svchost.exe; accounts: svc_backup2; c2: 203.0.113.45:443.                          │
╰────────────────────────────────────────────────────────────────────────────────────────────────────╯
  provenance — every fact above came from these tool calls:
   case_host_findings(host=DC-01) -> 5 result(s)
  provider: offline-planner   air-gapped (no egress)
```

On its own, DC-01's evidence shows the attacker arrived over WinRM from another machine, but not which one. The case shows it was DB-02, at 09:50, as svc_backup, and the answer says so.

The case tools are `case_overview`, `case_lateral_movement`, `case_clocks`, `case_shared_indicators`, `case_find_indicator`, `case_timeline`, `case_attack`, `case_coverage`, `case_sysmon`, `case_ioc_sweep`, `case_auto_sweep`, `case_host_findings`, `case_event_source`, `case_live_memory` (what the live memory tier showed on each host, and where the same program looks the same), `case_process_memory` (the same for code changed in memory), `case_lsass` (was LSASS dumped, on every host, and where the accounts at risk were used afterwards), `case_volatile` (what a reboot would erase, on every host), `case_containment` (what to do, tied to findings), `case_blocklist` (what can be blocked, and what a person has to look at first), `case_targets` (which hosts to collect next, with the record that names each), `case_name_records` (which machine held an address, and which clients asked for a name, from collected DHCP and DNS servers), `case_vcenter` (vCenter Server's sign-ins and changes), `case_hunt` (what stands out by timing, amounts or a one-off command), `case_host_ranking` (which host to work on first, with the reason and the record behind each place) and `case_rare_items` (what only one or two hosts have). `case_event_source` finds a record by its number on one host or across the case and returns the raw log it sits in, that file's hash and the command that shows it again. `case_sysmon` reports which hosts ran Sysmon and the injection, side-loading, C2 and persistence it caught on each, naming the hosts that ran no Sysmon rather than calling them clean. `case_auto_sweep` seeds a fleet sweep from the indicators the analysis itself surfaced, and `case_ioc_sweep` runs a whole intel list across every host at once (see below). `case_lateral_movement` returns each hop with its method, account scope and evidence, the failed attempts, the leads and the logons off the path; `case_clocks` returns each host's clock and the logon pairs that check it; `case_coverage` returns how far back each host's event log was read. `case_find_indicator` lists every host and artifact where an IP, hash, file name, account or URL appears, ordered by when it first appeared on each host. File-system times are shown per hit but never used for that ordering, because they can be timestomped. With `--mode local`, a local model gets the same 28 tools through the same agent loop. Cloud mode isn't offered for a case: cross-host questions stay on the host.

## MITRE ATT&CK mapping

The agent doesn't just answer questions — it maps the whole incident to MITRE ATT&CK, deterministically and with provenance. Each technique is detected by a rule that returns the concrete evidence supporting it, so nothing is asserted without a trail back to an event or registry row. This runs with no model at all:

```bash
python -m afa.cli attack                       # prints the technique table
python -m afa.cli attack --out attack.html      # ATT&CK matrix as HTML
```

On the bundled artifacts it surfaces 12 techniques across 5 tactics: PowerShell execution, Run-key, service and scheduled-task persistence, local-account creation, masquerading, rundll32 proxying, Defender tampering, log clearing, encoded and obfuscated commands, and web-protocol C2. The USB stick in it is shown beside the matrix, not counted: that one was attached does not show that anything was copied. On the live-triaged sample package (`--package examples/sample-collection`, host WEB-03) it surfaces 21 techniques across 6 tactics, adding nine: command-shell execution, ingress tool transfer, user execution of a downloaded file, WMI-subscription persistence, a web shell, shadow-copy deletion, a deleted USN journal, a deleted dropper, and timestomping. A service install that looks like remote execution (PsExec's own service, a command shell or PowerShell one-liner as the service binary, a binary run from a loopback admin share) maps to Service Execution (T1569.002) rather than persistence. Any other service install recorded in the collected events (7045 or 4697) maps to persistence (T1543.003) when its binary is outside the Windows and Program Files folders, sits directly in the Windows folder, or runs something from a place where users can write. The same goes for a plain PowerShell start, a task with an ordinary command, and rundll32: they are listed as recorded and not counted, with the reason, because a clean server has them too. Across the three-host case the rollup reaches 32 techniques across 11 tactics, including DCSync, Kerberoasting, exfiltration and encryption for impact, Lateral Movement (each pivot's method) and Valid Accounts (each reused account, named local or domain), and — because WEB-01 and DB-02 in the sample ran Sysmon — Credential Access (LSASS read), Process Injection, Process Hollowing, DLL Side-Loading and DNS C2 from the image-load and in-memory telemetry built-in auditing cannot record:

![MITRE ATT&CK coverage, every cell backed by evidence](examples/attack_matrix.png)

### Sysmon, when the host runs it

Windows built-in auditing cannot record which DLL loaded into which process, a thread created in another process, or a handle opened into LSASS. When a host runs Sysmon, the collector reads that channel into a custody-checked `sysmon.json` (and stays silent on hosts without it), and dedicated resolvers turn it into grounded findings, each mapped to ATT&CK with the exact Sysmon event behind it: thread injection, LSASS access, process hollowing, DLL side-loading, unsigned drivers, per-process C2, attributed timestomps, WMI persistence and more. A host that never ran Sysmon is reported as "not collected", never as clean.

![Sysmon findings on a host that ran it, each traceable to its event](examples/gui_sysmon.png)

### Fleet hunt: sweep the analysis's own indicators across every host

This is where the loop closes. The forensic analysis already extracts indicators from each host: the C2 address a beacon talked to, the dropper's hash, the path it ran from, the account the attacker reused, the URL it was pulled from. By default the sweep takes exactly those, plus the indicators two or more hosts already share, and hunts them across every package you collected. What the analysis found on one machine becomes what you look for on all of them, grounded in evidence, with no indicator ever invented:

```bash
python -m afa.cli sweep --packages examples/sample-case --out sweep.html            # seeded from the analysis
python -m afa.cli sweep --packages examples/sample-case --iocs examples/sample-iocs.txt   # + analyst intel
python -m afa.cli sweep --packages examples/sample-case --iocs intel.txt --manual-only    # only your intel
```

Every indicator carries its **origin** (which host's analysis surfaced it, and whether it is shared across hosts), and every hit names the host, the package, the artifact and the matching row. Each hit also gets an honest **corroboration** read: the independent sources that point at it, the hosts it spreads to, and how many artifact types it shows up in. It is a list of what converges, not a made-up score, so it is corroborated only when more than one source names it, it reaches two or more hosts, or it appears in two or more artifacts. A **correlation** view then shows which indicators cluster on each host, so a shared foothold reads as the same indicators recurring across machines. The sweep searches every artifact type, so an indicator that only shows up in Sysmon DNS or a scheduled task is still found. A clean result means the indicator was not present in what was collected, bounded by each host's collection coverage, never a blind "all clear".

![An IOC sweep across a three-host case, seeded from the analysis, every hit traced to its artifact with its origin and corroboration](examples/ioc_sweep.png)

### Memory: the live tier, and a Volatility run you already have

The live tier is off unless you ask for it:

```powershell
.\collector\Invoke-AfaCollect.ps1 -ComputerName web-01,db-02 -CaseId IR-2026-014 -LiveMemorySeconds 120
```

It asks Windows, for every running process: which program files are mapped, which executable memory no file explains, which threads start in such memory, and who holds a handle to LSASS. **It never reads any process's memory.** No handle it opens asks for that right, LSASS is opened for its name only, and there is no code to dump, inject or load a driver. A security product may report or block the queries. A block is recorded per process, and the collection carries on. The code is a separate file, `collector/AfaLiveMemory.ps1`, so keep the files together.

```bash
python -m afa.cli ask "What does the live memory show?" --package examples/sample-case/web-01
python -m afa.cli case-ask "Which hosts have executable memory that no file explains?" --packages examples/sample-case
```

Almost everything it shows is a lead, because programs that compile code as they run have such memory all day. It becomes a finding only when Sysmon recorded another process starting that very thread. On a clean Windows Server 2022 test machine it read 118 of 132 processes in about two seconds, and Windows refused the rest, which are named. The console, the HTML report and the case tools show the result.

![Leads from the live memory tier on one host, each with its record](examples/gui_memory.png)

To know whether code was really put into a process or changed there, the memory itself has to be read. That is a second switch, off by default:

```powershell
.\collector\Invoke-AfaCollect.ps1 -ComputerName web-01 -CaseId IR-2026-014 -LiveMemorySeconds 120 -ProcessMemorySeconds 300
```

It reads the start of executable memory that no file explains, and compares the code of every loaded program file with the file on disk. It only reads: there is no code to write, inject, suspend, dump or load a driver. In LSASS it reads only code and the first page of each loaded file, **never the data pages where credentials live**, and `-NoLsassRead` leaves LSASS out. No memory content is kept, only addresses, sizes, hashes and what each check found. A finding is a process whose own program was replaced in memory, or code of one of Windows' own files replaced right where a thread starts. Security products change Windows' functions too, so short jumps into an installed program are listed and not counted. On a clean Windows Server 2022 test machine it read 118 processes in about 31 seconds (37 MiB), and nothing there stood out. A security product may report it, the read of LSASS above all, so tell the customer's SOC first. Keep `collector/AfaProcessMemory.ps1` beside the other two files.

**Or press the button.** On each host's **Memory** page, the console has a "Collect memory" button. Tick what to check and press it. The console starts the collector, Windows asks for the account in its own window, and the page shows how far it is and opens the result by itself. The console never sees the password. The new package goes to `afa-collections` and is shown by itself. **Add it to the case** joins it to the host it is from, so that the case's pages, the reports and Ask rest on both.

- The console has to run on Windows, and the host needs WinRM. For a host that cannot be reached, the page has a line to run there by hand.
- When the host is the computer you sit at, no network is used, and Windows asks for administrator rights instead.
- With an engagement open, a machine the customer excluded is refused, and so is every machine until somebody asked what must never be touched.
- Only the console's own page on the same computer can press it. `afa gui --view-only` switches it off.
- One run can take several hosts of the case, with the days, budgets and lists you choose. Stop ends it and takes the collector's folder off the hosts first.

```bash
python -m afa.cli ask "Was code changed in memory?" --package examples/sample-case/web-01
```

The collector also lists the security packages and password filters Windows is told to load into LSASS, from the registry, with who signed each file. When LSASS is read, it also lists the files LSASS really has loaded.

**A memory image** is taken only when you ask, and before anything else is collected. On the host itself, `-CaptureMemory Windows` lets Windows write its own live kernel dump, and `-CaptureMemory Tool` runs a capture tool that you bring, checked by its hash. AFA bundles none. The image is hashed and named in the manifest and never put into the package. The [field guide](docs/field-guides/v2.17.md) has the steps and the risks.

AFA does not analyze an image itself. Run Volatility 3 on it, and AFA reads that output beside the host's package:

```bash
vol -r json -f host.raw windows.malware.malfind > vol/malfind.json      # your own run, on your own machine
python -m afa.cli memory --package examples/sample-case/db-02 --vol vol --register evidence.jsonl
```

It reads `malfind`, `ldrmodules` and `netscan`, hashes every file, and cites the file and row behind each statement. Executable private memory is ordinary in .NET, Java and browsers, so it is a lead. It becomes a finding only when the region starts like a program file and Sysmon recorded a thread started in that process from another one. A plugin you did not give is named, and never read as clean. The output does not say which host it came from, so AFA counts how many processes agree with the package and says that the match is your statement. `afa report` and `afa gui` take the same `--vol` beside `--package`.

### Was LSASS dumped?

LSASS holds the credentials of everyone who is logged on, so this is one of the first questions in a ransomware case. AFA answers it from every record at once:

```bash
python -m afa.cli ask "Was LSASS dumped?" --package examples/sample-case/web-01
python -m afa.cli case-ask "Was LSASS dumped anywhere?" --packages examples/sample-case
```

The answer is one of four: dumped, memory was read, signs only, or not visible. "Not visible" is never a no: it lists what this host did not record and what would have shown it. The collector finds memory dumps by their first bytes, whatever they are called, and says from the list of modules in them whose they are. It never copies a dump into the package. When LSASS was dumped or read, the accounts that were logged on are listed so they can be reset, with their later use on other hosts. The [field guide](docs/field-guides/v2.15.md) has every source and how to check it by hand.

### What a reboot erases

Hidden processes, drivers loaded by hand, open pipes and sessions are gone after a reboot. The collector reads them first, before anything slow. It asks for every process and thread number by itself and compares what answers with the lists Windows gives. It reads the kernel's own list of loaded drivers, with who signed each. What one list has and another lacks is a lead.

```bash
python -m afa.cli ask "Are there hidden processes or loaded drivers that stand out?" --package examples/sample-case/web-01
```

A program in the kernel can lie to every list. For that, take a memory image, with AFA ([v2.17](docs/field-guides/v2.17.md)) or [without it](docs/field-guides/memory-image.md), and run Volatility 3 on it. AFA reads the output.

### The change journal: when files were renamed and deleted

File times can be set by anyone. NTFS keeps its own record of every create, rename and delete, with a time Windows writes itself. Since v2.14 the collector reads that journal on every run, through Windows' own read-only queries, and saves the records with the names of the drive's folders. The package needs nothing else:

```bash
python -m afa.cli journal --package <package>
```

If you already have a [Velociraptor](https://docs.velociraptor.app/) collection (`Windows.Forensics.Usn`, `Windows.NTFS.MFT`), AFA reads it beside a package too. Nothing depends on it:

```bash
python -m afa.cli journal --package examples/sample-case/db-02 --velociraptor examples/sample-velociraptor/Collection-DB-02.zip
python -m afa.cli case    --packages examples/sample-case --velociraptor examples/sample-velociraptor      # each goes to the host it names
```

The encryption window then comes from the renames themselves. Deleted, renamed and new programs in places users can write are listed as facts, each with its row and journal number. The journal is short, so every answer says how far back it reaches. A collection from another host is refused. AFA does not run or ship Velociraptor. The [field guide](docs/field-guides/v2.14.md) says what the journal proves and how to check it by hand.

### VPN logs: who was behind the inside address

A VPN gives each client an inside address. Give a case the device's log and AFA joins that address to the Windows logons (4624) that came from it while the session held it, so the case can go back past the first server to the VPN login:

```bash
python -m afa.cli vpn  asa.log                                                       # sessions, addresses and rejected logins
python -m afa.cli case --packages <packages> --vpn asa.log --out campaign.html       # joined to the logons of every host
python -m afa.cli case --packages <packages> --vpn logs/ --vpn-zone -06:00 --vpn-year 2026   # when the lines give no zone or no year
```

It reads Cisco ASA, FortiGate, GlobalProtect, NetScaler and SonicWall. A logon that reached the entry host shortly before the first activity there, or that used an account which later moved between the hosts, is marked as a possible start, with the outside address, its rejected logins and its other sessions. It is a lead: it never changes the root cause or the attack path. A line without a zone or a year is shown as written and joined to nothing until you give them. SonicWall's log does not say which inside address a user got, and AFA says so. The [field guide](docs/field-guides/v3.0.md) lists the messages it reads and what they prove.

### Linux, macOS and VMware at the press of a button

The page **Collect Linux, macOS and VMware** has a field for each kind: Linux servers (`admin@web-01`), [Macs](#macs-one-script-that-needs-nothing-installed) (`admin@mac-01`), ESXi hosts (`root@esx-01`) and [vCenter Servers](#vcenter-server-through-its-own-interface). It collects the first three over SSH with your own `ssh`, one after the other. It runs from a Windows or Linux computer, and from a Mac.

- **Passwords stay with you.** `ssh` and `sudo` ask in a window of their own. AFA never sees them. A key file works too. An unknown server's key is shown and asked about, and a changed one ends the connection.
- **It follows the trail.** With **Go on by itself to the Linux servers they lead to**, AFA looks at accounts that did something telling, or whose password was guessed. It collects the servers they went to by SSH and the machines they came from, until nothing new comes. Only inside the names and networks you allow. The rest is named with its reason.
- **What must never be touched** is checked by name and by address, right before each server is contacted. What cannot be told apart is left alone.

![One name was typed: the trail led from web-9 to db-7 and app-5, an excluded machine was left alone, and one outside the authorized scope is named](examples/gui_servers.png)

- **It opens as a case**, with a timeline, a register and the reports. Every indicator is looked for in everything the servers recorded.

**Inside an investigation**, the same servers are fields on the page Automated investigation. They are collected first, while you are there to type. What stands out on them is then looked for on every Windows machine in the authorized scope, and what is found there is looked for on them, in every round. An investigation can also begin with the servers.

A test does this for real on every change: five Linux distributions, each leading to the next, are collected from one typed name, and the ESXi stand-in with them. The same page runs from a Windows machine with Windows' own `ssh`.

### vCenter Server through its own interface

Name it on the page **Collect Linux, macOS and VMware** or in **Automated investigation**, or run:

```bash
python -m afa.cli collect-vcenter reader@vsphere.local@vc-01 --out vc-01.json
```

- **An account that may only read is enough**: the role "Read-only" on the whole vCenter Server. AFA sends a short, fixed list of calls and changes nothing. Its own sign-in stands in vCenter's events.
- **The certificate is confirmed like an SSH key.** The first time AFA shows its fingerprint and waits for your yes. From then on it takes only that one, and a changed one ends the run before a password is asked for.
- **The password** is asked for in the window, goes to that server and is written nowhere.
- **What comes back:** the events of the days you ask for, with sign-ins, who has which role, the ESXi hosts and the virtual machines, and how far vCenter's clock was off, which is taken out of every time. A part that vCenter refuses is named. Global permissions may be missing in the list of roles.

It goes beside a case with Windows, Linux or ESXi hosts, and makes none by itself. It was tested against a simulator of vCenter and has not met a real one. More in the [field guide](docs/field-guides/v3.5-vcenter.md).

### Linux hosts: one script that needs nothing installed

`collector/afa-collect-linux.sh` is a single shell script. AFA can run it over SSH and writes no file on the host, or you copy it there:

```bash
python -m afa.cli collect-linux admin@web-01 --out web-01.afa   # over SSH, the last 30 days of the logs
sudo sh afa-collect-linux.sh 90 > /mnt/usb/web-01.afa           # or on the host itself, the last 90 days

python -m afa.cli linux web-01.afa --linux-year 2026
python -m afa.cli case --packages <packages> --linux <folder of collections> --linux-year 2026
```

Over SSH it uses your own `ssh` and one connection. The password, a key's passphrase and sudo's password are asked for in your terminal, and AFA does not see them. An unknown host key is shown and asked about, and a changed one ends the run. The host's own records show the visit: a login, and a line from sudo. The command does not read an engagement's list of machines that must not be touched, so check that yourself: the page does. The script only reads, and everything goes into the one output. It takes first what a restart erases: processes with their program, account and start, connections with their process, and loaded modules. Then come the logs and the systemd journal, what starts by itself, accounts, keys that open an account, shell histories and programs with their owner's rights. It does not read `/etc/shadow`, private keys, or the environment of a process beyond the three variables that load code. Command lines and histories are in the file as they were typed, so handle it as evidence. The [field guide](docs/field-guides/v3.4-linux.md) says what each part proves.

From the running host AFA lists what stands out: a program that runs from memory only, from a temporary or hidden folder, or with a library forced into it, a module that is in one list and not in the other, and a program in such a folder that runs with its owner's rights.

**The memory of the programs** is left alone unless you ask for it, with the choice on the page or `--memory`:

- `maps` reads the kernel's list of what each program has loaded as code. It shows code without a file, code from memory or a temporary folder, and files whose code was changed after it was loaded. No memory is read.
- `code` also compares changed code with its file and says where it differs: a jump to somewhere else, a breakpoint, or other code. And it says when a piece of memory without a file begins like a program. Nothing is stopped or changed, a program's data is not read, and only places, sizes and one word about each come back.

A whole **memory image** needs a tool that you bring, such as [AVML](https://github.com/microsoft/avml), and is taken on the server itself:

```bash
sudo sh afa-capture-linux.sh /mnt/usb/avml <its SHA-256> /mnt/usb/web-01.lime > /mnt/usb/web-01.afa
```

AFA checks the tool's hash before and after, refuses a disk of the server unless you add `on-host-disk`, writes down the image's place, size and hash, and then collects the server. It brings no tool, builds no kernel module and does not read the image. This was tested with a harmless stand-in only.

Java, .NET, Node, browsers and others make such code every day. AFA names them as not judged, never as clean. Everything else is a lead, because debuggers and monitoring tools change code too.

**Also read:** the audit log (logins, programs that ran, auditing or SELinux switched off), the login lines of `/var/log/messages` where a system writes them there, who is logged in, and containers by name, with those that were given the host's own rights. With a tick on the page or `--packages`, AFA also checks whether the programs of installed packages were changed. That is off by default, because it reads every program and can wipe the times at which they were last used.

A [UAC](https://github.com/tclahr/uac) archive, or its unpacked folder, is read too. There the running host and the journal are not read.

AFA reads logins and rejected logins (`auth.log` or `secure`, `wtmp`, `btmp`), shell histories and sudo commands, cron tables, systemd units and start files, keys and accounts. It lists what stands out: a shell connected to another machine, a download that is run at once, a stopped log, a changed key file, a login after many rejected ones. In a case it says which compromised Windows host a login came from. All of it is leads, because root can change these files and administrators do such things too. Older syslog lines have no year, so you give it. The zone comes from the host's own setting. Commands are shown without words that could be a secret. The [field guide](docs/field-guides/v3.0.md) has the details.

### Macs: one script that needs nothing installed

`collector/afa-collect-macos.sh` does for a Mac what the Linux script does for a server. Name the Mac on the page **Collect Linux, macOS and VMware** or in **Automated investigation**, or run:

```bash
python -m afa.cli collect-macos admin@mac-01 --out mac-01.afa   # over SSH, where Remote Login is already switched on
python -m afa.cli collect-macos admin@mac-01 --downloads --permissions --out mac-01.afa   # also the two lists that hold what a person did
sudo sh afa-collect-macos.sh 30 > /Volumes/USB/mac-01.afa       # or on the Mac itself

python -m afa.cli linux mac-01.afa
```

- **What it takes:** processes with their program and start, connections, kernel and system extensions, sessions, who signed the programs that run or start by themselves, launchd entries, login items, cron, accounts, keys, shell histories, and logins, screen sharing and sudo from the unified log.
- **What stands out:** a program from a temporary, shared or hidden folder, one whose file is gone, a start entry that calls itself Apple's and is not, a program that starts by itself and that no developer signed, a hidden account, protection that is switched off, and the commands and logins that stand out on Linux too. All of it is leads.
- **What macOS keeps back** is said. Some folders stay closed, even to root, until the Mac's owner gives remote users full disk access. AFA never switches that on, nor Remote Login.
- **No memory checks.** Apple protects the memory of programs.

A Mac is read beside the Linux hosts: searched for every indicator, dated on the timeline, and never a step of the attack path. The script runs on GitHub's Macs on every change. More in the [field guide](docs/field-guides/v3.6-macos.md).

### ESXi hosts: what was typed before the servers went down

When an intruder encrypts virtual machines from the ESXi host, the machines themselves record nothing. The host's own logs do. AFA collects them over SSH where SSH is already switched on, or you give it a folder of logs per host, or its support bundle:

```bash
python -m afa.cli collect-esxi root@esx-01 --out esx-01.afa                          # over SSH, it only reads
python -m afa.cli esxi examples/sample-esxi --commands                               # one host or several, on their own
python -m afa.cli case --packages examples/sample-case --esxi examples/sample-esxi   # beside the Windows hosts of a case
```

It reads auth.log, shell.log, hostd.log and vobd.log: logins with their source, rejected logins, typed commands, servers stopped, snapshots removed, and changes to SSH, the firewall, accounts and logging. In a case it names the login's source when that address belongs to another host or a VPN session, and says whether that host was already compromised. Stopping servers and removing snapshots is also ordinary maintenance, so those are leads. A finding needs many servers stopped, a foreign program started within the hour, and one more sign. Commands that may hold a password are shown only in part. The [field guide](docs/field-guides/v3.0.md) says how to collect the logs and what they prove.

Collected by AFA, the host's own lists come along: running programs and connections, virtual machines, packages with their signature, accounts, keys, start files and settings. Leads from these are a program that runs from a datastore, a virtual machine that is not registered, a package without a valid signature, a key that opens root. This was tested in the same shell over a real SSH server with stand-ins for ESXi's commands, and **not yet on a real host**. The [field guide](docs/field-guides/v3.5-esxi.md) lists every command.

### Hunt without intel: what only one or two hosts have

No indicator, no alert, only a list of machines. Most servers run the same services, drivers, scheduled tasks, autoruns and programs, so AFA counts each one across the fleet and shows what sits on only one or two hosts:

```bash
python -m afa.cli stack --packages examples/sample-fleet --out rare.html      # every kind
python -m afa.cli stack --packages examples/sample-fleet --kind service       # or one kind, or --host APP-15
```

It compares like with like. Domain controllers, servers and workstations are counted apart. User names, SIDs, version folders and other parts that differ on every machine are leveled first. A host whose list was refused or read only in part is left out of that count, by name. Each item says how many of how many hosts have it, what it runs, the file it was read from and the install record when the host logged one. **Rare is a lead, never a verdict**: the sample fleet's one planted service comes first, and its SQL server, backup server and print tool are listed below it, because those are rare too. With fewer than five hosts of one role, AFA says the fleet is too small and calls nothing rare. What is on every host is not listed, so an attacker who reached the whole fleet looks ordinary here.

![What only one or two hosts have, each a lead with its evidence](examples/gui_rare.png)

### Which hosts to collect next

A case's own records name machines that nobody has collected: where a logon came from, where stolen credentials were used, which server an account asked a ticket for. `afa targets` lists each one that has no package, in a fixed order, with the record that names it.

```bash
python -m afa.cli targets --packages examples/sample-case/web-01 --out next     # one host in, the next hosts out
```

Or let it run by itself, from the page [Automated investigation](#investigate-one-machine-in-the-whole-timeline-out), or from the operator's workstation with an authorized scope you set once:

```powershell
.\collector\Invoke-AfaSweep.ps1 -Packages .\afa-collections -Domain corp.example -Exclude 'hmi-*' -Credential (Get-Credential)
```

Each round asks the hosts of the authorized scope whether the case's indicators show on them (a light, read-only check that brings back only matching rows), collects the hosts that hit and the hosts the evidence names, and starts again. It stops when a round adds no host. No host outside the authorized scope is contacted, and a host that did not answer is never called clean.

`next/targets.txt` goes straight into the collector's `-ComputerName`. Servers that a Windows machine reached over SSH (OpenSSH, PuTTY, WinSCP or port 22) stand in a list of their own, and one press takes them to the page **Collect Linux, macOS and VMware**. A target is a place to look, never a compromised host by itself. Read the list first: a machine that connects chooses the name it gives, so names that no machine can have are left out, and addresses outside the network are listed apart. The [field guide](docs/field-guides/v2.16.md) has the sources and their limits.

### Hunt without intel: timing, amounts and one-off commands

Some things stand out only by how they behave. `afa hunt` looks for a program that calls out at a steady interval, a program that sends far more than usual, one account on many hosts within an hour, many failed logons from one address, and commands that only one or two hosts ever ran. It compares each host with its own history and with hosts of the same role.

Fourteen tests in four families stand behind it: **frequency** (rare commands, unusual parents), **time series** (steady connections, traffic in every hour, sudden bursts, logons at a new hour), **anomaly detection** (large transfers, direction of traffic, one account on many hosts, failed logons, random names by entropy, several numbers at once) and **clustering** (groups of commands, hosts that are alike). They are the methods of model-assisted threat hunting (M-ATH, PEAK) that need no training. The page and the reports list every test with the data it had and what came of it. Classification is an M-ATH method too. It is left out because it has to be trained on labeled data.

![The fourteen tests of the hunt, each with the data it had and what came of it](examples/gui_hunt.png)

```bash
python -m afa.cli hunt --packages examples/sample-fleet
python -m afa.cli hunt --package examples/sample-fleet/app-15      # one host, against its own history
```

**Macs and Linux servers** are hunted on too, each against its own kind: start entries, programs, ports, keys, accounts, packages and commands that only one or two have, logins at a new hour, one account on many machines, rejected logins from inside, random names, and machines unlike the others. They keep no history of their connections, so the tests of traffic are listed as not possible there. [Field guide](docs/field-guides/v3.8.md).

```bash
python -m afa.cli hunt --linux examples/sample-servers             # eight made-up servers and six Macs
```

There is no model and no training: fixed rules over the case's own records, so the same packages always give the same answer. Every lead shows the value, what is usual on that host and what its peers have. A lead never changes a conclusion. The sample fleet has one planted case of each kind and its everyday twin. The [field guide](docs/field-guides/v2.18.md) says what each rule needs and how to collect for a hunt.

## The engagement: from the first call to the report

`afa engage` carries what stands around the evidence. One folder holds the answers to the intake questionnaire, what was asked of the customer, what arrived, who reviewed which finding, and the documents that go out.

```bash
python -m afa.cli engage start   ir-045 --case IR-2026-045 --customer "Example Corp"
python -m afa.cli engage scope   ir-045 --ask            # 25 questions for the first call
python -m afa.cli engage plan    ir-045                  # what to collect first, and why in that order
python -m afa.cli engage use     ir-045 --packages examples/sample-case --esxi examples/sample-esxi
python -m afa.cli engage findings ir-045                 # every finding and lead, with its records and who reviewed it
python -m afa.cli engage advice  ir-045                  # containment steps, each tied to its findings
python -m afa.cli engage blocklist ir-045                # what to block, what to look at first and why
python -m afa.cli engage readout ir-045 --zone America/Chicago
python -m afa.cli engage report  ir-045 --zone America/Chicago
```

- **The first plan** puts first what is lost first, and says which answers it rests on. It comes with pages in plain English for the customer's staff, as Word and PDF: the first hour, ESXi hosts ("do not restart", and why), VPN and firewall logs, vCenter, Linux, and others.
- **Evidence requests** are tracked until the file is in the evidence register. "It was sent" does not close one.
- **The findings register** has each finding with its records, a confidence by fixed rules and its review. A review never changes the finding. The report stays a draft until everything is reviewed and a person has signed off.
- **Response actions and the IOC blocklist** rest on findings only. Private addresses, shared services, signed files and tools with ordinary uses are held back with the reason. No step touches a machine that the customer excluded.
- **The readout** is a few pages for the people who decide. **The report** starts with the same summary and goes down to each record, the gaps, the method and the evidence register.

![The first page of a readout](examples/engagement_readout.png)

**All of this works from the console too, without a command line**: the questions, the plan, the requests, evidence that arrives, the reviews, the sign-off and every report. What arrives is hashed into the register before it is read, and the case is read again with it. The field guides say what each part proves and what it does not: [the engagement](docs/field-guides/v3.1.md), [the console](docs/field-guides/v3.2.md).

![Findings and response actions in the console](examples/gui_findings.png)

## Quickstart (zero setup, no model, no network)

```bash
pip install -r requirements.txt
python -m afa.cli ask "How did the attacker establish persistence?"
python -m afa.cli report --out report.html        # full HTML investigation
```

![The report of one host, written without a model](examples/report_preview.png)

Out of the box it runs the **offline planner** — a deterministic intent router over the same tools. No model, no egress, fully reproducible. It's how you demo the architecture and the provenance without installing anything.

## Run it the real way — a local model

Install Ollama and pull a tool-capable model, then point the agent at it:

```bash
ollama pull llama3.1
python -m afa.cli repl --mode local --model llama3.1
```

Now a real model plans the investigation, calls the tools through Ollama's tool-calling API, and composes answers from what they return — all on `localhost`. Nothing about the case touches the network. The agent loop itself is unit-tested with a scripted model, so the orchestration (tool dispatch, multi-step reasoning, grounded assembly) is verified independently of any particular model's behavior.

It can also write the brief for you. `python -m afa.cli brief --mode local` hands the grounded findings to the local model and asks for an executive incident summary — prose, but built only from facts the tools produced.

## Run on your own evidence

The bundled artifacts use a tidy internal schema, but real analysts arrive with whatever their tooling produced. Point the analyst at your own exports and it normalizes them automatically:

```bash
# Windows events from PowerShell, plus a registry export
# events: Get-WinEvent | ConvertTo-Json, CSV, or JSONL. registry: reg export (.reg) or JSON
python -m afa.cli attack --events events.json --registry hive.reg
```

Supported on ingest: `Get-WinEvent ... | ConvertTo-Json` output, flexible CSV (Sysmon/SIEM column names), native JSON/JSONL for events; `.reg` text exports or JSON for the registry. The deeper sources ingest the exports analysts already have — `--prefetch` (PECmd), `--shimcache` (AppCompatCacheParser / Amcache), `--mft` (MFTECmd), `--browser` (BrowsingHistoryView), and `--wmi`, each auto-detecting JSON/JSONL/CSV by its columns. Sysmon rows are read from a collection package's `sysmon.json`. Worked examples live in `examples/sample-exports/`. The normalizer maps process names, command lines, timestamps (including PowerShell's `/Date(...)/`), and registry categories into the schema the tools expect.

## The three modes

| Mode | Driver | Egress | Use |
| --- | --- | --- | --- |
| `offline` (default) | deterministic planner | none | zero-setup demo; reproducible CI |
| `local` | local model via Ollama | none (loopback only) | the intended production mode |
| `cloud` | a remote API | **refused unless `AFA_ALLOW_EGRESS=1`** | only for data you're cleared to share |

The air-gap is not a README promise — it's a guard:

```python
# afa/egress.py — remote URLs raise unless egress is explicitly enabled
assert_local("https://api.anthropic.com/v1/messages")  # -> EgressBlocked
```

## How it works

```
collector/        Invoke-AfaCollect.ps1 — read-only live triage collector (Windows)
                  AfaLiveMemory.ps1 — the live memory tier, run only with -LiveMemorySeconds
                  AfaProcessMemory.ps1 — reads process memory, only with -ProcessMemorySeconds
                  AfaMemoryCapture.ps1 — captures memory, only with -CaptureMemory
                  AfaSweepCheck.ps1 — the light check of many hosts
                  Invoke-AfaSweep.ps1 — the loop: first machine or hunt, look, collect, analyze, again
                  Invoke-AfaInvestigateRun.ps1, Invoke-AfaConsoleRun.ps1 — run the loop and the collector for the console, in a window of their own
                  Invoke-AfaUsbRun.ps1 — collects from the USB drive that the console wrote
                  afa-usb-run.sh — the same on a Mac or a Linux server
                  afa-collect-linux.sh, afa-collect-macos.sh, afa-collect-esxi.sh — the collectors for those systems, sent over SSH
                  afa-capture-linux.sh — a memory image of a Linux host by a tool of your own, then the collection
afa/further.py    which hosts to collect once more because their logs do not reach back to the attack
afa/investigating.py  the pages Automated investigation and Enterprise threat hunt: starts the loop, follows it, makes the case
afa/complete.py   is the timeline complete: eight fixed questions with their reasons
afa/package.py    load collection packages + verify chain-of-custody (SHA-256)
afa/rootcause.py  attack-chain reconstruction + root-cause determination + IOCs
afa/correlate.py  cross-host correlation: a set of packages -> one campaign
afa/joined.py     several collections of one host, read as one host
afa/lateral.py    how each hop was made, from both ends; source-side leads
afa/clock.py      host clock offsets from the manifest, corrected before hosts are compared
afa/timeutil.py   timestamps parsed and ordered by instant, never compared as text
afa/case_tools.py the case-level tool belt for grounded questions across hosts (incl. the IOC sweep)
afa/execution.py  Amcache, SRUM and Shimcache: what ran and what was only present
afa/regf.py       registry hive reader · afa/ese.py  ESE database reader (SRUDB.dat), both read-only
afa/privesc.py    privilege escalation, DCSync, NTDS theft and Kerberoasting: findings and leads
afa/kerberos.py   the domain controller's tickets behind each hop
afa/toolkit.py    the usual attacker tools: present or run, never a verdict by name
afa/exfil.py      archives, transfer commands and bytes sent per program
afa/ransom.py     added extensions, ransom notes and the encryption window
afa/ranking.py    which host to work on first, and why
afa/coverage.py   how far back each log was read, and what happened to each source
afa/livemem.py    what each running process had mapped (the live memory tier)
afa/procmem.py    code put into a process or changed there, from reading its memory
afa/capture.py    a memory image the collector took first: where it is, its hash, what the tool did
afa/lsa.py        the packages Windows is told to load into LSASS, and who signed them
afa/lsass.py      was LSASS dumped: one answer from every source, with what was missing
afa/volatile.py   what a reboot erases: compared lists, loaded drivers, pipes, sessions
afa/memory.py     an existing Volatility 3 run, read offline beside a package
afa/journal.py    a Velociraptor collection's change journal and $MFT, read beside a package
afa/vpn.py        VPN logs, and the Windows logons that came from the addresses they gave out
afa/esxi.py       ESXi host logs: logins, typed commands, servers stopped, and where the login came from
afa/vcapi.py      vCenter Server collected through its own interface: a fixed list of reading calls, a confirmed certificate
afa/vcenter.py    vCenter Server: sign-ins, servers stopped, rights changed, from its sign-in log and an event export
afa/linux.py      Linux hosts, from our own script or UAC: logins, commands, what runs by itself, keys and accounts
afa/servers.py    Linux and ESXi hosts as hosts of a case: searched, on the timeline, and where they lead
afa/serverruns.py the page "Collect Linux, macOS and VMware": what may be contacted, one after the other, and on to the next
afa/overssh.py    runs our scripts on a Linux host, a Mac or an ESXi host over SSH, with your own ssh
afa/esxilive.py   what our own ESXi script brings: the host's lists, and its logs
afa/linuxlive.py  what our own Linux script brings: its stream, and the running host in it
afa/macdata.py    where a Mac's programs came from: profiles, marks of downloads, and the lists of downloads and permissions
afa/macos.py      what our own macOS script brings: the running Mac, launchd, the unified log
afa/linuxmem.py   the memory checks for Linux: code without a file, and code that differs from its file
afa/bothends.py   logins with a Linux server at one end, held against what the other end recorded
afa/linuxaudit.py the Linux audit log: logins, programs that ran, and watching switched off
afa/linuxhost.py  who is logged in, containers by name, and changed programs of packages
afa/stacking.py   frequency stacking: what only one or two hosts of a role have
afa/targets.py    which hosts to collect next, from the case's own records
afa/nameservers.py  DHCP and DNS server logs: who held an address, who asked for a name
afa/serverhunt.py the same on Macs and Linux servers, each against its own kind
afa/hunting.py    hunting without an indicator: steady connections, unusual amounts, one-off commands
afa/measures.py   the hunt's statistics, and the list of every test with what came of it
afa/findings.py   findings and leads: the shape in which every rule answers
afa/hostcheck.py  the light checks of many hosts (the collector's -Sweep): hit, clean in what was read, not reached
afa/intel.py      parse + classify an analyst's intel / IOC list for the fleet sweep
afa/sysmon.py     Sysmon resolvers (optional): injection, side-loading, C2, persistence
afa/sources.py    each event's record in its original log: the raw .evtx it sits in + how to see it again
afa/register.py   the evidence register: every file the customer sends, hashed into a chained record
afa/engagement.py intake answers, the first plan, the customer's pages (afa/runbooks) and what was asked of whom
afa/engage_cli.py the `afa engage` commands
afa/casebook.py   the findings register: each finding, its records, its confidence, who reviewed it
afa/advice.py     containment advice tied to findings · afa/blocklist.py  what to block, what to hold, what to search
afa/casereport.py the readout and the report · afa/document.py  one writer for Word, PDF, HTML and text
afa/memory_line.py what may be collected from one host, and the line to do it by hand
afa/collecting.py the console's Collect memory button: starts the collector and follows it
afa/usbkit.py     the USB drive for a computer without a way in, and what comes back on it
afa/start.py      what the start files run: finds what is missing, opens the console
afa/opening.py    the start page: what lies in a folder, and opening it
afa/adding.py     adding evidence to an open case: hashed first, then checked, then read
afa/results.py    results as files, the same bytes from the console and the command line
afa/work.py       what takes longer than a click, beside the page
afa/gate.py       who may press anything in the console
afa/gui.py        local FastAPI web console (127.0.0.1, no egress) + static/ SPA
artifacts/        synthetic Windows evidence: registry.json + events.jsonl
afa/tools.py      the forensic tool belt — the deterministic oracle the agent must use
afa/normalize.py  ingest real exports (Get-WinEvent JSON, CSV, .reg) into the schema
afa/providers.py  offline planner · local Ollama agent loop · gated cloud provider
afa/brief.py      a grounded executive incident brief (deterministic, or model-written)
afa/egress.py     the air-gap guard (loopback allowed; remote opt-in + warned)
afa/report.py     terminal output + a standalone HTML investigation report
afa/loader.py     loads the artifacts of one host · afa/models.py  what every mode answers in
afa/cli.py        ask · repl · report · attack · brief · rootcause · verify · gui · tools
                  case · case-ask · case-repl · case-tools · sweep · checks · stack · targets · hunt · complete · gui --packages
                  engage (start · scope · plan · runbook · requests · request · receive · use · targets · findings · review · advice · blocklist · readout · sign-off · report)
                  intake · register-verify · memory · journal · vpn · esxi · vcenter · linux · collect-linux · collect-macos · collect-esxi · collect-vcenter
```

The tools are the substance. They're plain functions over the parsed evidence, 59 of them: `list_autoruns`, `query_registry`, `usb_history`, `search_events`, `count_events`, `timeline`, `find_indicator`, `detect_antiforensics`, `process_tree`, `scheduled_tasks`, `account_changes`, `service_installs`, `explicit_credentials`, `logon_sessions`, `collection_coverage`, `running_processes`, `network_connections`, `local_users`, `program_execution`, `powershell_activity`, `prefetch_execution`, `shimcache_entries`, `filesystem_timeline`, `browser_history`, `wmi_persistence`, `sysmon_events`, `process_injection`, `image_loads`, `dns_queries`, `sysmon_network`, `detect_lolbins`, `analyze_command_intent`, `detect_lineage_anomalies`, `detect_timestomping`, `map_attack`, and (v2.8) `event_source`, `defender_detections`, `inbound_rdp`, `group_changes` (privileged groups recognized by well-known SID or RID first, since group names are localized), `dc_authentication` (RC4 service tickets and every failure with its status code's meaning), `directory_changes` (replication rights named from their GUIDs, Group Policy objects called out), `share_access` and `powershell_engine` (hidden or encoded launches decoded), and (v2.9) `amcache_entries`, `srum_usage` (bytes sent per program and account, with the period and the limits stated), `execution_evidence` (which programs ran and which were only present), `collection_sources` (what was denied, locked or off) and `privilege_escalation` (admin-group adds, DCSync, NTDS theft and Kerberoasting, each a finding or a lead with what it still needs), `attacker_toolkit`, `staging_exfiltration` and `encryption_activity`, and (v2.11) `memory_analysis` (an existing Volatility 3 run) and `live_memory` (what each running process had mapped), and (v2.13) `process_memory` (code that was put into a process or changed there) and `lsa_packages` (what Windows is told to load into LSASS, and who signed it), and (v2.12) `file_journal` (deleted, renamed and new files from the change journal). `logon_sessions` names each remote logon's account local or domain with its auth package; `collection_coverage` reports how far back the event log was read; the five Sysmon tools read `sysmon.json` when a host ran Sysmon and otherwise report `present: false` rather than a false all-clear. They're exposed to the model through the standard tool-calling schema (`afa tools` lists them). The 28 case tools in `afa/case_tools.py` follow the same contract across hosts (`afa case-tools` lists them).

## Extending it

Add a tool by writing one deterministic function in `afa/tools.py` and registering it. Add an ATT&CK rule by appending to `ATTACK_RULES` with a matcher that returns its evidence. If you can't write a deterministic resolver for a question, that's a signal it's an analyst judgment call — not something to let the model assert.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite proves the tools find the real persistence, USB, C2, scheduled-task, account, and anti-forensic artifacts (and stay quiet on absent indicators); that every mapped ATT&CK technique is backed by evidence; that the ingest layer normalizes Get-WinEvent JSON, CSV, and `.reg` exports correctly; that a collection package loads and that tampering with any file fails the custody check (and blocks analysis); that root-cause analysis reconstructs the kill-chain in order, extracts the right IOCs, and stays at the correct confidence (including dropping to low when no malicious activity is present); that the agent loop chains tools and assembles a grounded answer when driven by a scripted model; that the egress guard blocks remote URLs by default and allows them only on opt-in; and that a full offline investigation is grounded — every answer built from at least one tool call.

For an investigation, it proves with a stand-in for the network that nothing outside the authorized scope or on the exclusion list is ever contacted, that the rounds end when nothing new comes, that a silent machine is never called clean, that Stop ends a run, that one press leads from a name to the case, its answers and its report, and that everyday files and accounts do not pull in ordinary machines. For the hunt, each statistic finds its planted case and stays quiet on the everyday twin beside it.

Across hosts, it proves that a case is custody-checked package by package; that the attack path, shared indicators, unified timeline and ATT&CK rollup are rebuilt with per-host provenance; that each calibration rule above holds (failed logons, fan-outs, built-in accounts, shared-account-only cases, off-path logons, unreached footholds, a 4648 that never becomes a pivot, pairs that are too far apart on measured clocks); that each hop's method comes from its evidence (PsExec over SMB, WinRM, RDP, WMI) and that a bare logon stays unexplained; that clock offsets are applied in whole seconds without touching the digits the timestomp check reads, that a missing measurement is named, and that the logon pairs expose an hour of skew when the measurement is stripped; that the kill chain runs in activity order with a backdated time set aside; that the console serves the campaign and each host's pages offline; and that cross-host questions are answered only from the case tools, with no network calls. It also proves the v2.3 additions: that a reused account is named local (T1078.003) or domain (T1078.002) from its own domain field and left unstated when the host's name is unknown; that a remote scheduled task (4698 over RPC), DCOM, and the RDP source side are each read as a pivot from the evidence that shows them and quiet where it is absent; that the RDP user-name hash resolves to a known account; and that a busy host's coverage is reported back to the time it is complete to. It also proves the Sysmon layer: each resolver (thread injection, LSASS access, process tampering, DLL side-loading, unsigned drivers, per-process C2 network and DNS, attributed timestomp, WMI persistence, lateral named pipes, raw volume read, NTFS ADS, masquerade) fires on its real Sysmon event and stays silent on a host that ran no Sysmon; `sysmon.json` is custody-checked like every other file; the LSASS access mask discriminates a credential read from a benign query; and a host without Sysmon is reported as "not collected", never as a proven absence. It also proves the fleet IOC sweep: a list run across every host hits the planted indicators on the right hosts (including one that appears only in Sysmon) and marks the clean indicators as misses, each hit traced to its artifact; the analysis-seeded sweep gathers the analysis's own C2, hash and reused account with the origin of each, shows a single-host finding spreading across the fleet, and merges analyst intel without losing that origin; and the CLI is exercised both ways. It proves the console's Network graph is grounded: no edge dangles, the attack path is the host-to-host backbone, only indicators that actually hit a host become nodes, and a shared C2 connects all three. It proves the v2.8 evidence path: every row keeps its record number (native rows, Get-WinEvent JSON and EvtxECmd CSV alike); a finding cites the raw `.evtx` only when that export arrived intact and otherwise names the live log; a changed raw log fails custody and blocks analysis; a Windows PowerShell zip with backslash entry names extracts into folders and a `..` entry never escapes; the report documents the method; an RDP client 1102 is never a cleared log; each new tool finds its event and says "not collected" without it; and the evidence register catches an edited entry and a file changed after intake. The collector's own functions, including the Sysmon converter, every v2.8 event type and the package writer, are run under PowerShell against mock events (`tests/collector_functions.ps1`). It proves frequency stacking: the planted outlier comes first with its hosts and its count, harmless differences between servers stay quiet, an unread list leaves that host out, and a small fleet is never called clean. It proves the v2.9 back half: a program shown to have run is kept apart from one only present; a refused, locked or unread source is never a clean result; Kerberoasting, DCSync, exfiltration and encryption become findings only on the evidence each rule names and otherwise stay leads; and no stored secret from a transfer tool's settings reaches a package. It proves the Volatility reader: executable memory alone stays a lead, and a plugin that was not given or could not be read is named. It proves the sweep that runs by itself: no host outside the authorized scope or excluded is contacted, a host that did not answer is never called clean, and the run stops when a round adds no host. For Linux servers, Macs and VMware it proves that each script only reads, that a password is never seen, that a changed host key ends the run, and that what stands out is found and its everyday twin is not. GitHub's Linux machines and Macs run the scripts for real on every change. More than 3,000 tests in all.

## What this is and isn't

It **is** a working pattern for private, on-host AI-assisted DFIR with provenance, a structural air-gap, and a real collect → verify → analyze pipeline. It does **live triage collection** of high-value volatile and persistence artifacts — deliberately *not* full disk imaging, which is the slow dead-box approach that doesn't scale.

Two honesty notes. The collector (`Invoke-AfaCollect.ps1`) is validated two ways short of a full field deployment. Its event-parsing functions run under PowerShell against mock events in the suite (`tests/collector_functions.ps1`), and a GitHub Actions workflow (`.github/workflows/collector-live.yml`) runs it end to end on a real Windows Server runner under **Windows PowerShell 5.1**: it generates the artifacts the collector reads through ordinary administrative operations (a registered scheduled task, an installed service, the runner's own logons), runs the collector both locally and over a WinRM session to localhost so the fan-out and clock measurement execute, and then loads the package with the analyzer to confirm custody verifies and the 4624/4648/4697/4698 fields, the coverage record and the clock block land as the analyzer expects. (Actions is free for public repositories.) The same workflow presses **Start the investigation** in a real browser on that Windows machine: AFA collects it over WinRM, analyzes it, looks for what it found, writes the case and the report, never contacts an excluded machine, and leaves nothing behind when it is stopped. A hunt runs there too. What CI cannot do is a *fanned-out* run across two or three separate lab hosts producing real cross-host 4624s; that is the remaining field check. For the record, an earlier review found the logon-source parsing had been reading the switch value instead of the event (in a PowerShell `switch`, `$_` is the value being switched on); the parsing is now a named function with its own tests. The Python analysis pipeline (ingest, custody verification, the tools, ATT&CK mapping, the agent-loop orchestration, and the brief) is exercised end to end by the test suite (`pytest -q`), including against the sample collection package. And on coverage: the deeper sources the triage set used to omit ($MFT file-system timeline, Amcache/Shimcache, prefetch, browser, WMI persistence) are now first-class, each with its own normalizer, tool, and ATT&CK/root-cause integration. A few are collected in a deliberately read-only, no-heavy-parsing way and finished offline: prefetch and a user-writable-directory file-system timeline are captured live; Amcache, SRUM and Shimcache are copied whole and parsed by the analyzer (v2.9); full $MFT is parsed offline (MFTECmd) and ingested via `--mft`; live browser history DBs are locked by the running browser, so triage captures the Downloads folder and full history is ingested from a `--browser` export. The bundled artifacts remain synthetic (all addresses are RFC 5737 / RFC 2606 documentation ranges).

## Roadmap

Built for v3.8:

- **[The hunt on Macs and Linux servers](#hunt-without-intel-timing-amounts-and-one-off-commands)**, each compared with its own kind, on the pages "Threat hunt results" and "Frequency analysis (stacking)", in the reports, and in "Enterprise threat hunt", which takes them beside Windows machines.

Built for v3.7, Macs all the way ([field guide](docs/field-guides/v3.7.md)):

- **The USB drive collects from Macs and Linux servers too**, with the same check of what must never be touched. Remote Login is off on most Macs, so the drive is often the only way.
- **A trail goes on to a Mac.** A Mac among the Linux servers is recognized and collected as one, in the same run.
- **Where a Mac's programs came from:** the mark of a download with its time, program and site, and the configuration profiles that are installed. Of a profile only its name, origin and kinds of settings leave the Mac.
- **Two lists only when you ask for them**, because they hold what a person did: downloads, and which program may read files, watch the screen or steer others.
- **Commands that matter on a Mac:** start entries under Apple's name, files kept from Apple's check, windows that ask for a password.

Built for v3.6, macOS, and what comes from devices:

- **[Our own collector for Macs](#macs-one-script-that-needs-nothing-installed)**, over SSH or on the Mac itself, on the page, in Automated investigation and as `afa collect-macos`.
- **Pages for the customer's staff** on Macs and on storage systems, beside those on VPN gateways and firewalls. AFA does not collect from such devices: it takes their exports.

Built for v3.4 and v3.5, Linux and VMware servers:

- **vCenter Server through its own interface**, with an account that may only read and a certificate that is confirmed once.
- **A virtual machine's memory** from a snapshot that the customer makes: recorded by path, size and hash under Add evidence, marked as sensitive, never read by AFA. A `.vmem` file that is only vSAN's pointer is refused.
- **Pages of its own for each Linux server and ESXi host**, as a Windows host has them: what stands out, its timeline, logins, commands, what was running, accounts and keys, and what was read.
- **A page for the customer on SSH for ESXi**: open it for an hour, and close it again.
- **A page that collects them over SSH** and goes on by itself to the Linux servers they lead to. Also as fields of Automated investigation, so that Windows, Linux and ESXi machines are one investigation.
- **The memory checks for Linux**, off unless you ask: code that runs without a file, and code that was changed after it was loaded.
- **A memory image of a Linux server** by a tool that you bring, such as AVML, checked by its hash.
- **Logins that both ends recorded.** A login to a Linux server from a host of the case is held against what that host recorded: both ends, only named there, or one end. The same for logons on Windows that came from a Linux server. They stand beside the attack path.
- **The way from a Windows machine to a Linux server** is read from its SSH commands and connections, and those servers are named under **Pending collection**.
- **A Linux server's clock** is measured when AFA collects it over SSH, and its times are corrected.
- **More of a Linux server:** the audit log, the messages log, who is logged in, containers by name, and changed programs of packages.
- **Our own collectors** for both systems. They only read, need nothing installed and leave no file on the host.
- **A case of servers alone**, and servers beside Windows machines: searched for every indicator, dated on the timeline, and named among the machines to collect.

Built for v3.3, investigating and hunting by itself:

- **Collect hosts.** A page for a list of machines, without the loop, from the evidence, a file or the domain.
- **Further back by itself.** When a compromised machine's logs were read only from after the attack began there, the investigation collects them once more, further back. It stops asking when the machine's own log begins later.
- **The first record is not called the beginning.** The day something was noticed is only the latest day an intrusion can have begun. The first machine of an investigation is read 365 days back, patient zero and a domain controller are read once more when fewer than 30 days of complete records lie before the attack's first record there, and the case says when that much was not to be had.
- **Two collections of one host are one host.** Collect a machine again, with more days or with its memory, and put it in the same case. A record that both hold counts once, what changed in between is shown for each time, and every row says which collection it is from. Where neither read the logs, the gap is said. [Field guide](docs/field-guides/v3.3-two-collections.md).
- **Automated investigation.** One machine or a list of indicators in, one case with its report out. AFA picks, collects and analyzes the machines itself, round after round, inside an authorized scope you set once. [Field guide](docs/field-guides/v3.3-investigate.md).
- **Enterprise threat hunt.** Every machine in the authorized scope collected lightly and compared, with the strong leads followed by itself.
- **Investigation status.** Eight fixed questions about the timeline, each with its reason and what would settle it (`afa complete`).
- **Fourteen statistical tests** in four families: frequency, time series, anomaly detection and clustering. The page and the reports show every test, the data it had and what came of it.
- **A USB drive for computers without a way in.** A page of the engagement writes one drive for Windows, Macs and Linux servers. One double click on each computer collects (on a Linux server, one line in a terminal), and the same page takes what came back into the case. It stops on a computer that the customer excluded, or where that cannot be told. [Field guide](docs/field-guides/v3.3.md).

Shipped in v3.2, the console runs the whole tool:

- **No command line needed.** AFA starts with a double click, opens or begins a case, takes evidence into it, and goes through every step of an engagement up to the signed report. What each command does has its page, and the page and the command write the same files. `afa/console_map.py` lists them, with the few that only make sense in a terminal and the two where a model can write the text only from the command line.
- **What arrives is hashed first**, then checked, then the case is read again with it. What cannot be used stays in the register and changes nothing.
- **The collection button** takes several hosts, the window, budgets and lists you choose, and a memory image of this computer. Stop cleans up on the hosts.
- **A local model stays local.** Questions go through no proxy and follow no redirect, and the models that Ollama would hand on to its cloud are refused.

Shipped in v3.1, the engagement:

- **From the first call to the report.** An intake questionnaire and a first collection plan in the order in which evidence is lost, pages for the customer's staff, tracked requests, a findings register with reviews and a sign-off, response actions by phase (containment, eradication, recovery), an IOC blocklist that holds for review what could do harm, a readout for the people who decide, and the report as Word and PDF (`afa engage`, `case_containment`, `case_blocklist`, the console's Findings page).

Shipped in v3.0, beyond Windows:

- **vCenter Server.** Sign-ins and where they came from, many servers powered off at once, machines removed, SSH switched on, rights and accounts changed, from the appliance's sign-in log and an event export (`afa vcenter`, `case --vcenter`, `case_vcenter`, the console and the campaign report). Leads only.
- **Linux hosts from UAC collections.** Logins, rejected logins, commands that stand out, cron and systemd entries, new accounts and keys (`afa linux`, `case --linux`, `case_linux`, the console and the campaign report). Leads only.
- **VPN logs.** Cisco ASA, FortiGate, GlobalProtect, NetScaler and SonicWall. The address a VPN gave out is joined to the Windows logons from it, within the session's time (`afa vpn`, `case --vpn`, `case_vpn`, the console and the campaign report).
- **ESXi host logs.** Logins, typed commands, servers stopped and snapshots removed, from auth.log, shell.log, hostd.log and vobd.log or a support bundle (`afa esxi`, `case --esxi`, `case_esxi`, the console and the campaign report).

Shipped in v2.18, hunting without a model:

- **What stands out by itself:** steady connections, transfers far above the usual, one account on many hosts within an hour, failed logons, commands seen once. One host against its own history, and hosts of one role against each other (`afa hunt`, `hunt_host`, `case_hunt`, both reports and the console).

Shipped in v2.17, capturing memory:

- **Two ways, both only when you ask, and before anything else is collected:** Windows' own live kernel dump, or a capture tool you bring, checked by its hash and recorded with everything it did. The image is hashed and named in the manifest and never put into the package (`-CaptureMemory`, `afa verify --memory-image`).

Shipped in v2.16, a sweep that picks its own hosts:

- **DHCP and DNS server logs.** Which machine held an address at the time of a record, and which clients asked for an indicator's domain, from the servers you collected. Both feed the list of hosts to collect next (`afa targets`, `case_name_records`).
- **A sweep that runs by itself.** `Invoke-AfaSweep.ps1` checks the hosts of an authorized scope you set once for the case's indicators, collects the ones that hit and the ones the evidence names, and starts again with what they show, until a round adds no host. Each list is written, with its reasons, before a host is contacted. A host ends as hit, clean in what was read, or not reached.
- **Which hosts to collect next.** Every machine the case's records name that has no package, each with its record, written as a list for the collector (`afa targets`, `case_targets`, the campaign report and the console).

Shipped in v2.15, was LSASS dumped, and what a reboot erases:

- **Was LSASS dumped?** One answer per host from Sysmon, Windows' own auditing, Defender, crash reporting, dump files on disk and the change journal, with what was missing and the accounts to reset (`lsass_dump`, `case_lsass`, the console and the report).
- **LSASS's own code** is compared with its files, never its data.
- **What a reboot erases** is read first: hidden processes and threads, loaded drivers, programs running without their file, pipes, sessions and local network addresses (`volatile_state`, `case_volatile`).
- **More of an existing Volatility run:** hidden processes, drivers without a module, kernel callbacks and system calls.

Shipped in v2.14, the change journal in our own collector:

- **Creates, renames and deletes without another tool.** The collector reads the journal itself, and the analyzer puts every path together, also for folders that were renamed or are gone. The rules of v2.12 date the encryption window from it. On a real Windows Server it read 310,000 records.
- **The second set of times for listed program files**, from their own `$MFT` record, shown and never counted alone.

Shipped in v2.13, reading process memory:

- **Was code put there, or changed?** With its own switch, the collector compares the code of every loaded program file with the file on disk, and looks at what unexplained executable memory starts like. It only reads and keeps no memory content. In LSASS it reads code and file headers, never data (collector 2.15). The Windows workflow runs it over WinRM beside a harmless program that changes its own memory: that is found, and nothing else on the clean host is.
- **What is loaded into LSASS.** The security packages and password filters set up in the registry, and with collector 2.15 the files LSASS has loaded, with who signed each file.

Shipped in v2.12, file system journals:

- **The change journal and `$MFT` through Velociraptor.** AFA reads a collection you ran: renames date the encryption window to the second, and deleted, renamed and new programs are listed with their row. Per host, in a whole case, in the sweep, the report and the console.
- **A clean host reads as one.** On a clean Windows Server the ATT&CK rules used to map 13 techniques and name a root cause. What also fits everyday administration is now listed beside the matrix with the reason, and not counted. A program that only ran from a temporary folder is a possible compromise at most. The Windows workflow checks this on a real clean host.

Shipped in v2.11, memory-resident signals:

- **A live memory tier, off unless asked for.** Mapped program files, executable memory that no file explains, threads that start in it, and handles to LSASS, through Windows' own query calls. It never reads process memory. Leads, unless Sysmon recorded the very thread. It runs on a real Windows Server under PowerShell 5.1 in CI, over WinRM. The [field guide](docs/field-guides/v2.11.md) says what each signal proves.
- **Memory analysis you already have.** `afa memory` reads the JSON of an existing Volatility 3 run (malfind, ldrmodules, netscan) beside a host's package, hashed and cited by file and row. The report and the console show it with `--vol`.
- **Sysmon times on the case clock.** A case corrected every record for a host's clock error except the Sysmon events. It now corrects those too.

Shipped in v2.10, the outlier hunt:

- **Frequency stacking.** Services, drivers, scheduled tasks, autoruns and processes counted across every host of a role, with what only one or two have shown as leads (`afa stack`, `case_rare_items`, the console's Frequency analysis (stacking) page, an HTML report). The collector now lists drivers.
- **A folder and its zip are one host.** Pointing a case at the collector's own output folder used to count every host twice.
- **The lab check is ready to run.** A guide, a harmless activity script and a checker for a fanned-out run on real hosts are in [docs/lab-check.md](docs/lab-check.md). The run itself has not been done.

Shipped in v2.9, the ransomware back half on Windows and Active Directory:

- **Program execution and traffic on servers.** Prefetch is off by default on Windows Server, so the collector now copies Amcache.hve and SRUDB.dat whole, takes the Shimcache value, and the analyzer reads all three with its own standard-library parsers. `execution_evidence` keeps "ran" and "only present" apart, and says "Prefetch is off" instead of "no execution". SRUM bytes come with the period they cover and the statement that they are a program's network total, not proof of what was taken.
- **Locked and denied sources.** Every source ends in one stated condition (read, partial, off, absent, denied, locked, failed, skipped) in the manifest and coverage, and the collection continues. A file Windows keeps locked is read from the volume at the clusters the file system reports. A file whose access is refused is recorded as refused and never read another way. The one-page [field guide](docs/field-guides/v2.9.md) says what each artifact proves and how to check it by hand.
- **Privilege escalation in Active Directory.** An add to an admin group (by well-known SID or RID), DCSync from an account that is not a domain controller, theft of the NTDS database, and Kerberoasting. Each is a finding or a lead, and a lead names what it still needs. RC4 tickets alone are only ever a lead.
- **Kerberos on the attack path.** When a domain controller is in the case, its own record of the ticket (4769) confirms a Kerberos hop from a third machine. A reused account's tickets for servers nobody has collected are listed as leads. A ticket never creates a pivot.

- **The usual attacker toolkit.** AdFind, Advanced IP Scanner, rclone, MEGAsync, WinSCP, 7-Zip, WinRAR, AnyDesk and PsExec by name, path, command line and hash, renamed copies included. Reported as present or run, never as malicious by name.
- **Staging and exfiltration with numbers.** Archives and the commands that made them, transfer commands, where rclone and WinSCP were pointed (never their secrets), and SRUM's bytes sent per program with the period and the limits stated.
- **Ransom notes and the encryption window.** A time-limited scan of the fixed drives finds files that gained the same extension and the note repeated beside them, and says when they were last written.
- **A ranked host list.** Which host to work on first, placed by the most serious thing its own records show, with every reason and its record. An order, not a score.

![Findings and leads on one host, each with its record](examples/gui_ransomware.png)

Shipped in v2.8:

- **Evidence that holds up in a customer report.** Every event carries its `EventRecordID`, and every finding built on one cites it (`[Security.evtx #51213]`) with the command that shows it again. The raw `.evtx` of every log read is exported into the package and custody-checked like any other file, staged on a remote target in one temporary folder that is hash-checked on both ends and deleted. The manifest records the collector's own SHA-256 and its settings, and the report ends with the evidence sources and method.
- **What a ransomware case turns on.** Privileged group and account changes, a domain controller's Kerberos and NTLM authentication, DCSync-style replication requests and directory changes, share access with counts past the cap, Microsoft Defender's detections and tampering, the destination side of Remote Desktop, and the classic PowerShell engine log, each with a grounded tool.
- **Parallel fan-out.** `-ComputerName` collects up to `-ThrottleLimit` hosts at once, each with its own session, clock measurement and sealed package.
- **An evidence register.** `afa intake` hashes everything the customer sends into a chained register; `afa register-verify` proves it intact.
- **A false log-clear fixed.** The RDP client log's own 1102 no longer reads as a cleared Security log.

Shipped in v2.6 and v2.7:

- **The closed loop: sweep the analysis's own indicators.** The sweep now seeds itself, by default, from what the forensic analysis already found: each host's extracted IOCs (C2 and external addresses, file hashes, suspect paths, reused accounts, download cradles) plus the indicators two or more hosts share. What the analysis surfaced on one machine becomes what gets hunted on every machine, no indicator ever invented. Each indicator carries its origin (which host's analysis surfaced it, and whether it is shared), each hit gets an honest corroboration read (independent sources, fleet spread, distinct artifact types, never a made-up score), and a per-host correlation view shows which indicators cluster where. Analyst intel still merges on top (`--iocs`), or run `--manual-only` for just your list. Ships with `afa sweep` (analysis-seeded by default), a case tool (`case_auto_sweep`), and the updated HTML report.
- **The campaign as a graph.** A new Network graph screen in the console draws the whole campaign as one connected picture: hosts on the attack-path backbone, indicators wired to every host they were found on, shared ones landing in the middle to tie the fleet together. Every line is a grounded hit; hover to trace, click for the evidence, drag to rearrange. Dependency-free and deterministic, so it runs on the isolated host and screenshots cleanly (`/api/graph`, `build_case_graph`).

Shipped in v2.5:

- **Fleet IOC sweep.** Point AFA at every package you collected and hand it an intel list; it runs each indicator across every host at once and reports where each one hits, grounded in the artifact and the matching row, and which came back clean. It searches every artifact type, Sysmon and scheduled tasks included, so an indicator that shows up only in Sysmon DNS is still found. A clean result is bounded by each host's collection coverage, never a blind all-clear. Ships with a CLI (`afa sweep`), a case tool (`case_ioc_sweep`), and a standalone HTML report.

Shipped in v2.4:

- **Sysmon when present.** When a host ran Sysmon, the collector reads its channel (gated — silent on hosts without it) into a custody-checked `sysmon.json`, and deterministic resolvers surface the image-load and in-memory telemetry Windows built-in auditing cannot record: thread injection (event 8), LSASS and cross-process handle access (10), process hollowing/tampering (25), DLL side-loading (7), unsigned drivers (6), per-process C2 network (3) and DNS (22), timestomps attributed to the process that made them (2), WMI-subscription persistence (19/20/21), remote-execution named pipes (17/18), raw volume reads (9), NTFS alternate data streams (15) and renamed-binary masquerade (1). Each maps to ATT&CK with its supporting event, and a host without Sysmon is reported as "not collected", never as clean.

Shipped in v2.3:

- **A live run of the collector.** `Invoke-AfaCollect.ps1` runs end to end on a Windows PowerShell 5.1 runner in CI, locally and over WinRM, with the analyzer checking the package; its event-parsing functions have their own PowerShell unit tests.
- **Busy hosts.** The collector reads each event ID over a time window, newest first, with a per-ID cap and a fast path that keeps the first of each logon combination and counts the rest, so a week back still reaches the start of an intrusion. Every package records what the reading reached in `coverage.json`.
- **More ways to move.** Scheduled tasks created from another host (4698 over RPC), DCOM (`mmc.exe`/`dllhost.exe`), and the source side of RDP (the TerminalServices-RDPClient log, with the 1029 user-name hash resolved against known accounts), each under the same both-ends rule.
- **Local or domain account.** The logon's domain and authentication package are collected, and a reused account is named a local account (T1078.003) or a domain account (T1078.002) from its own domain field against the host's own name.

What's next (the build order is in [the build plan](docs/build-plan/plan.md)):

- **A fanned-out live run ([ready to run](docs/lab-check.md), not done).** The same collector against two or three real lab hosts over WinRM, producing genuine cross-host 4624s, to confirm the fields and clock offsets end to end in the field, not just in CI.

## License

MIT — see [LICENSE](LICENSE).
