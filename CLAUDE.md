# CLAUDE.md

Guidance for working in this repo. Read the `README.md` for the product pitch; this file is the engineering contract.

**The README changes with the code, in the same pull request.** `tests/test_readme.py` fails when a module, a command, a tool, a number of tools, a setting or a link in it is missing or wrong. It cannot see prose that is out of date, so read "What it does", "Where it stops today" and "Roadmap" when something ships. When a page of the console changed, take its pictures again: `python examples/make_pictures.py` (all) or with names.

Planned work and how unattended builds run: `docs/build-plan/plan.md`. Read it before starting a roadmap item.

## The core rule (non-negotiable)

**Every analytical claim must trace to a deterministic tool. No ungrounded assertions.**

This is the whole point of the project, not a style preference. The model orchestrates; the evidence decides. Concretely:

- The forensic facts come from the deterministic tool belt in `afa/tools.py` (plain functions over parsed evidence). The model — when one is used at all — only chooses which tools to call and composes prose from what they return. It never reads raw bytes and guesses.
- Every answer must be backed by at least one tool result, surfaced as provenance. A test (`tests/test_afa.py`) asserts that a full offline investigation is grounded — each answer built from ≥1 tool call. Don't break that invariant.
- ATT&CK techniques and root-cause conclusions are produced by **rules that return their supporting evidence** (`ATTACK_RULES` in `afa/tools.py`; correlation logic in `afa/rootcause.py`). A technique with no evidence row must not appear.
- **A clean host must read as one.** What also fits everyday administration goes in a rule's `ordinary` list (with `why`), shown and
  never counted: a plain PowerShell start, a service installed from Program Files, a USB stick, Windows' own WMI subscription. A mapped
  technique needs something in the record that says more. `tests/test_calibration.py` holds what a clean Windows Server really recorded,
  with an attacker's twin for each row, and the Windows workflow checks a real clean host. A new rule needs both.
  Ordinary means that **nothing** in the record stands out (`_telling` in `afa/tools.py`): never add a pattern for "ordinary", only for what
  stands out. Every row lands in one of the two lists. A command that names a place where users can write, another machine or a hidden,
  encoded or downloading PowerShell is telling, whatever program starts it. `_alarming` is the smaller part that can name a first malicious program.
- Older `$SI` times than `$FN` times are ordinary for installers, updates, archives and moved files. Only a lone program file with both marks counts (`detect_timestomping`); none of these times dates a phase.
- A program that only ran from a temporary folder is a `location` basis: possible, never confirmed, and only when it was connected to another machine.
- `rootcause.verdict()` is the one place that says what a host's evidence amounts to (confirmed, likely, possible, open, quiet). The summary,
  the brief, the case notes and the host order all read it, so they cannot disagree. A place alone never confirms anything.
- Patterns here read text an attacker wrote. Bound every repeat, and add the text to the stalling test.
- When you can't write a deterministic resolver for a question, that's the signal it's an analyst judgment call — surface it as a stated gap (see `rootcause`'s "what's missing" section), do **not** let the model assert it.
- Stay calibrated, not confident: root cause carries an explicit confidence and an honest list of missing telemetry. Naming an unsupported root cause is the exact failure this project exists to prevent.

If you add a feature that makes the model assert something a tool can't confirm, you've regressed the product even if every test passes.

### The same rule across hosts (`afa/correlate.py`, `afa/case_tools.py`)

Cross-host correlation is where overclaiming is easiest, so these are invariants, each with a test:

- Only a **successful** logon (4624) sourced at another case host is a pivot. A failed logon (4625) is an attempt and goes in `failed_logons`, never in the attack path.
- The attack path is walked **forward in time** from the entry host: a logon is a pivot only if its source host was already compromised when it happened. Logons that don't fit go in `off_path_logons`, listed for review.
- Never render hops as a chain unless each hop starts where the last ended (`_describe_path`). A fan-out written as A -> B -> C asserts a B -> C pivot that doesn't exist.
- Built-in and computer accounts (`is_pivot_account`: SYSTEM, LOCAL/NETWORK SERVICE, ANONYMOUS LOGON, DWM-/UMFD-, names ending in `$`) never become pivots or shared indicators.
- A shared **account** alone never raises campaign confidence; only a shared C2 address or file hash can. A compromised host the path never reaches caps confidence at medium and is named in `other_footholds`.
- Case tools follow the `tools.py` contract: deterministic, every result names the host and package it came from, an unknown host is an error rather than a guess. File-system ($SI) times are never used to order hosts, because they can be timestomped.

### Several collections of one host (`afa/joined.py`)

- One host, however often it was collected. `evidence[host]` holds the joined rows, `ev.parts` each collection by itself (its own pictures, the joined logs), and `ev.collections` says what they are. Both are empty on a host that was collected once.
- **Never look a process up by its number across `ev.processes`**: use `joined.parent_finder` or compare `joined.labels`. Numbers and names are given out again.
- A tool that reads one picture of the running host (`volatile`, `live_memory`, `process_memory`, `journal`, `file_scan`) gets `@each(...)` or goes through `ev.parts`. `ev.live_memory` of a joined host is only the newest one that has it. What one collection found is never taken away by a later one that found nothing.
- An event ID counts as whole over two collections only when their stretches touch. A gap, a log that rolled over, and a log that the newest collection could not read are said, and `hunting._from` starts behind the gap.
- A source that the newest collection was refused is `partial`, never read. One it did not ask for (`skipped`) is not.
- A row's package comes from `case.package_of(host, row)`, never from `case.packages`, which is the newest one only. Custody, `verify` and what is copied into a run go through `packages_of` / `every_package`.
- Two packages are never joined when their domains differ or when one does not name its host. When only the name says it, a note says so.
- An address that two hosts had ties a logon to neither. One that a host had only at an older collection counts up to that collection.
- A review survives a second collection when its records are log records. A setting or a file that is still there has to be looked at again (`unlabeled(e, False)`).

### How each hop was made (`afa/lateral.py`)

- `lateral.py` never adds a pivot. It explains the pivots `correlate.py` found, from both ends: service installs (7045/4697) within 120 s after the logon, a scheduled task created from another host over RPC (4698 with `RpcCallClientLocality` 0 / `ClientProcessId` 0) within 180 s, remote-session processes (PSEXESVC.exe, wsmprovhost.exe, children of WmiPrvSE.exe for WMI, children of mmc.exe/dllhost.exe for DCOM) within 300 s, a type 10 logon, the source's 4648 naming the destination, the source's RDP client log (1024/1102/1029), and admin-port sessions in `network.json`. A method and its techniques are stated only when one of these is present; a bare logon gets `method: ""` and no lateral technique.
- The reused account is named local (`T1078.003`) or domain (`T1078.002`) by `account_scope()` from the logon's own account-domain field against the destination host's own name and domain (from the manifest). A built-in authority, or a host whose own name was not collected, leaves it unstated. Never infer the scope from the account name alone.
- A scheduled task is the *remote* method only when 4698's RPC-locality fields say so; without them it is a weaker `scheduled task` signal, labeled as such, never asserted as remote.
- The RDP 1029 user-name hash is matched to a known account only by recomputing `Base64(SHA256(name, UTF-16LE))` and comparing (`match_rdp_hash`); never claim a name the hash doesn't deterministically produce.
- A 4648 with no matching 4624/4625 on its target is a **lead**, never a pivot. Its reason comes from the target's own log (cleared after it, not collected that far back, or covering the time with nothing recorded).
- Network rows are a snapshot at collection: they may name a protocol, never a time. Every statement built on one says "open at collection".
- A 4648 pairs with a 4624 as one logon only within 60 s (plus both clocks' tolerance) when both clocks were measured; with an unmeasured clock, the nearest within 2 h, and a gap over 60 s is reported as possible skew, never silently absorbed.
- Lateral-movement techniques (and the reused account's local/domain technique) enter the case ATT&CK rollup only from pivots on the attack path, each with the pivot and its corroboration as evidence.

### Busy hosts and coverage (`afa/coverage.py`, collector `Read-AfaEvents`)

- The collector reads each event ID on its own over a window (`-Days`), newest first, keeping the newest `-MaxEvents` in full; past the cap a second pass keeps the first event of each combination and counts the repeats. Built-in SIDs are filtered at the source; computer accounts are counted, not kept. It writes `coverage.json` per package.
- The analyzer treats coverage as a qualifier, never a finding: `coverage.py` turns a capped event ID into "complete back to <time>", and the case surfaces that as a note. A quiet logon result on a capped host is reported with its reach, not as a proven absence. Don't let any conclusion depend on an event the coverage says was not fully collected.

### Sysmon when present (`afa/sysmon.py`, collector `$EventTargets`)

Sysmon is optional and the whole feature is gated on it. The collector adds the Sysmon
event IDs to `$EventTargets` tagged `Sysmon=$true`, read ONLY from the
`Microsoft-Windows-Sysmon/Operational` channel; on a host without Sysmon every target reports
"log not found" and contributes nothing, so collection is silent. Sysmon rows are parsed by
`ConvertTo-AfaSysmonEvent` (its own flat schema, named EventData only) and written to a separate
`sysmon.json`, custody-checked like every file; they never mix into `events.json` or the
Security-event tools. The collector's own process activity is set aside by PID, the same way
4104 skips its own script blocks.

- Every technique `afa/sysmon.py` raises is backed by a concrete Sysmon event, same contract as
  `tools.py`: `remote_threads` (8) and cross-process `process_access` (10) → T1055; a handle into
  lsass with PROCESS_VM_READ (0x10) → T1003.001 when `lsass.judge()` calls it a finding; `process_tampering` (25) → T1055.012; an image
  (7) loaded from a user-writable path, or unsigned into a signed process, or a system DLL name
  from the wrong directory → T1574.002; an unsigned driver (6) → T1014; per-process network (3)
  and DNS (22) are flagged as C2 only when the process was seen launching from a user-writable
  path, or a lookup's answer is an address that already counts as C2 here, otherwise inventoried not asserted; attributed timestomp (2) →
  T1070.006; WMI subscription (19/20/21) → T1546.003; a known remote-exec named pipe (17/18) →
  T1021.002; raw volume read (9) → T1006; NTFS ADS (15) → T1564.004; a system-binary name from
  the wrong directory (1) → T1036.005.
- These extend the existing ATT&CK rules (T1055, T1003.001, T1071.001, T1070.006, T1546.003,
  T1036.005) rather than adding a duplicate id, and add new ids for the rest. Each resolver has a
  test that it fires on the real event AND stays quiet on a host without Sysmon (present=False,
  no finding, no error). `present()` reads the collector's `coverage.sysmon_present`, falling back
  to whether any rows loaded — so a quiet Sysmon result reads as "ran, found nothing", and a host
  that never ran Sysmon reads as "not collected", never as a proven absence.
- The named-pipe signal belongs on the pivot TARGET (PSEXESVC runs there), so T1021.002 stays
  attributed to the destination host, not the source — a test guards this.

### Fleet hunt: the IOC sweep (`afa/intel.py`, `afa/case_tools.py`)

The sweep runs an IOC list across every package in a case, one grounded search per IOC, and
reports which indicators hit, which came back clean, and the corroboration behind each. Two ways
to seed it: analyst intel ("I have intel, sweep the fleet"), or — by default — the indicators the
forensic analysis itself surfaced, which closes the DFIR loop: what the analysis found on one host
becomes what gets hunted on every host.

- `gather_case_indicators(case)` is the auto-seed: it pulls each host's own extracted IOCs
  (`rootcause.extract_iocs` — external/C2 addresses, file hashes, suspect paths, accounts, download
  cradles) plus the campaign's cross-host `shared_indicators`, dedupes by value, and tags each with
  its **origin** (which host's analysis surfaced it, and whether it is shared). `case_auto_sweep`
  seeds from this; `case_ioc_sweep(..., from_analysis=True)` does the same and merges analyst intel
  on top. No indicator is ever invented — the seed is only what a deterministic resolver already
  produced.
- It reuses the exact search `case_find_indicator` uses (`_scan_one` over `ARTIFACTS`), so a hit
  always names the host, the package, the artifact and the matching row; the sweep adds no new way
  to match, only orchestration over a list. `ARTIFACTS` includes `sysmon` and `tasks`, so an IOC
  that appears only in Sysmon (a C2 domain in event 22) or in a scheduled task is found.
- Corroboration is a list of what converges, never a fabricated score: each result carries its
  `origins` and a `corroboration` summary (`sources` = independent origins, `hosts` = fleet spread,
  `artifact_types` = distinct artifacts it appears in); `corroborated` is true only when more than
  one independent source points at it, it spreads to ≥2 hosts, or it shows in ≥2 artifact types.
  The result also carries a `by_host` correlation view — which indicators cluster on each host, so a
  shared foothold reads as the same indicators recurring across machines.
- A clean result means the indicator was NOT present in what was collected, bounded by each host's
  collection coverage — never a proven absence. The IOC type is classified for display only
  (`afa/intel.py`); matching never depends on it, so a wrong type guess cannot hide a real hit.
- Each case tool stays deterministic and custody-bound; tests prove the planted IOCs hit the right
  hosts AND the clean ones miss, that a Sysmon-only IOC is found, that the auto-seed gathers the
  analysis's own C2/hash/account with origin, that a single-host finding is shown spreading across
  the fleet, that analyst intel merges without losing the analysis origin, and that the CLI runs
  (analysis-seeded by default, `--manual-only` to sweep just the IOCs you pass).
- `build_case_graph(case)` turns the same data into the console's Network graph: host nodes +
  indicator nodes, `pivot` edges from the attack path and `seen` edges from grounded sweep hits
  (each carrying the artifacts it hit in). Only indicators that hit a host become nodes, so every
  edge is a real finding; it is a view over the engine, never a new source of claims. Served at
  `/api/graph` (case-only) and drawn client-side in `static/index.html` with a dependency-free,
  deterministic layout. A test proves no edge dangles, the attack path is the host-to-host backbone,
  and a shared C2 connects the whole fleet.

### Which hosts to collect next (`afa/targets.py`, `afa targets`)

- A target is a machine the records name that has no package. It is a place to look: **never a pivot**, never part of the path, no technique, no effect on any confidence.
- Fixed order, never a score: reached from a compromised host or by the path's account, then came to a compromised host, then asked DNS for an indicator's domain, then the rest. Each target carries its records.
- Names in logon records are typed by whoever connects, and the collector signs in where the list points. Only a name that `_NAME` accepts, or an address, is ever written to `targets.txt`. The rest is shown under `unusable`.
- A machine that only SSH names (`ssh_to`, port 22) goes into `servers`, never into `items` or `targets.txt`: the loop would knock there with WinRM. The exclusions hold for both lists. `ssh_to` gives a program and a machine and never the line, because PuTTY and WinSCP take a password in it.
- An address gets a name only when a record gives both, and only when all records agree. A machine that calls itself a host of the case from an address that host does not have stays a target.
- **DHCP and DNS server logs (`afa/nameservers.py`)** carry no zone. A time counts only when the collected zone and at least one file's last write agree (`_confirm`, which also settles day and month); otherwise nothing is joined.
  A lease names a machine only for the moment of a record, and the name was sent by the client: it goes through the same rules as a name in a logon. More than `MANY` clients of one name are an ordinary site, said and not listed. The collector never turns DNS logging on.
- An outside address is never a target. It is outside unless private or in the /24 of a case host.
- The analyzer contacts nothing.

### The sweep that picks its own hosts (`collector/AfaSweepCheck.ps1`, `collector/Invoke-AfaSweep.ps1`, `afa/hostcheck.py`, `afa checks`)

- A light check is **never a collection and never a verdict**. Its result has a manifest of its own (`kind: light check`), and `verify_package` refuses it. A host is hit, clean in what was read, or not reached.
  The state is worked out in `hostcheck.py` from the rows and the sources, never taken from the host. A host that answered with nothing readable, a broken result and a stopped run all end as not reached.
- The check writes nothing on the host, opens no process and contacts no other machine: a path is opened only on a fixed drive with no link on the way (`Get-NotLocal`). It answers twice, once before the event logs, so a slow log cannot take a hit with it. A test lists the words it may not hold.
- Every indicator is looked for in every field. Its type only sets where a match may begin and end. `Get-IndicatorType` and `Read-Indicators` in the collector equal `afa/intel.py` (a test compares them).
- **The scope is the fence.** `Resolve-Target` is the only way to a name that is contacted, for hosts of the scope and for targets alike. A name in a record is typed by an attacker: it counts only when the directory, the operator's list or the workstation's DNS servers tie it to the scope, and in a network scope the checked address is contacted, not the name. `-Exclude` wins, by name and by address; what cannot be told from an excluded host counts as excluded. Lookups go to DNS only (`-DnsOnly`): the ordinary Windows lookup can ask the host itself.
- Each round's lists are written before its hosts are contacted. The loop stops when a round adds no host. What was left out, not collected or outside the scope is named.
- The loop calls the collector and the analyzer and does nothing on a host itself. The analyzer still contacts nothing.

### Evidence that holds up (`afa/sources.py`, `afa/register.py`, the collector's raw logs)

v2.8 makes every finding traceable to its row in the original log, because a customer report has
to survive another examiner checking it. These are invariants, each with a test:

- Every event row carries `record_id`: the EventRecordID as an int, or `""` when the source had none
  (older packages, exports without it). `normalize.record_id()` is the only coercion.
- `sources.annotate()` cites `"<file> #<record>"` (with the file's SHA-256 and a `Get-WinEvent -Path`
  reproduce command) ONLY for a raw export that arrived intact (manifest `raw_logs` entry with a
  `sha256` and no `error`). Otherwise it names the live log (`"Security log #N"`, reproduce with
  `-LogName ... on <host>, while the record is still in its live log`). A row without a record number
  gets no reference. Never invent a file or a record.
- Raw `.evtx` exports are listed in the manifest `files` with `raw: true`, so `verify_package` checks
  them like every other file; a changed raw log fails custody and blocks analysis.
- The collector's ONLY write on a remote target is one staging folder,
  `%SystemRoot%\Temp\AFA-<12 hex>`, for the raw logs and the copies of Amcache.hve and SRUDB.dat:
  logs exported with `wevtutil epl`, everything hashed there, copied back with
  `Copy-Item -FromSession`, hashed here, compared (`match`), then removed. The removal is guarded by
  the regex `\\Temp\\AFA-[0-9a-f]{12}$` so nothing else can ever be deleted. A local run exports
  straight into the package's `evtx/` and `raw/` folders. `-NoRawLogs` turns it all off. Every step is recorded
  in the manifest (`raw_logs`, `raw_files`, `raw_logs_staging`).
- The manifest records the method: `collector_sha256` and `collection.parameters`. The HTML report's
  *Evidence sources and method* section is built from it (`report.render_sources_section`).
- Package zips are extracted by `package._safe_extract`: Windows PowerShell 5.1's Compress-Archive
  writes backslash entry names, so both separators are folders; absolute paths, drive letters and
  `..` are dropped, and nothing is written outside the destination.
- A log is cleared only by the Security log's 1102 or the System log's 104 (`normalize.is_log_clear`).
  The RDP client log has its own, unrelated 1102. Any new event ID that another channel also uses
  must be matched by channel, never by number alone.
- The v2.8 tools (`event_source`, `defender_detections`, `inbound_rdp`, `group_changes`,
  `dc_authentication`, `directory_changes`, `share_access`, `powershell_engine`, and
  `case_event_source`) state facts from their events. Each reads its log's state from coverage:
  `read`, `absent` (not on the host) or `unknown` (not collected), and a quiet result on an absent or
  unknown log is said to be exactly that, never a clean result. Privileged groups are recognized by
  well-known SID or domain RID first (group names are localized), then by name. Verdicts such as
  Kerberoasting or DCSync are NOT asserted by these tools; they belong to the rules in `afa/privesc.py`.
- The evidence register (`afa intake`, `afa register-verify`) is a hash chain: each entry carries the
  SHA-256 of the entry before it and of its own canonical JSON. It only reads evidence.

### Execution on servers, and refused sources (`afa/execution.py`, `afa/regf.py`, `afa/ese.py`)

- Amcache and Shimcache prove **presence**, never execution on their own. SRUM, 4688, Sysmon 1,
  Prefetch and a running process prove a program ran. `execution_evidence` keeps the two apart
  (`PROVES`); a new source must be put on one side there. It groups by file path, never by name: a
  namesake that ran proves nothing about another file, and a name-only source gets its own entry.
- A Shimcache row decoded from the host has `executed: None`. `None` never supports T1204 and never
  creates an IOC: it only corroborates one.
- Prefetch off is reported as off, never as "no execution". A SRUM database without the network table
  is "not recorded", never zero traffic. SRUM bytes always carry their period and `SRUM_LIMITS`.
- Both readers are standard library only and read-only. A fixed column's place depends on every column
  before it, so a damaged column list makes that table unusable, never shifted. Transaction log
  entries are applied to a hive only in sequence and only when both checksums hold. Known damage goes
  into `file_notes()` and beside every answer from that file. No file can stop a package from loading.
- Every source the collector reads ends in one state (`read`, `partial`, `off`, `absent`, `denied`,
  `locked`, `failed`, `skipped`) in `coverage.json` `sources` and the manifest. A new source calls
  `Add-Source` or `Add-ListSource`; a listing that hit its limit is `partial`. Read states through
  `coverage.source_rows()`, which also fails a source whose copy did not arrive or did not parse.
- The collector reads a file from the volume (`Copy-FromVolume`) only for the files in `$wanted`, and
  only after a sharing violation. **A refusal is recorded and never worked around.** No shadow copy,
  no service stop, no `Add-Type` (its compiler writes to the target): kernel32 calls are defined in memory.
- A sweep hit names the real file (`raw/Amcache.hve`), never a `.json` that is not in the package.
- Fixtures come from `examples/synthetic_files.py`. The live workflow runs the readers on the runner's
  real files, so a mistake shared by a writer and its reader is caught there.

### Privilege escalation and Kerberos (`afa/privesc.py`, `afa/kerberos.py`)

- Every item is a **finding** (the records show the thing itself) or a **lead** (they also fit ordinary
  use), and a lead lists what it `needs`. ATT&CK techniques come from findings only.
- RC4 tickets alone are never Kerberoasting. A finding needs `ROAST_SERVICES` service accounts inside
  `ROAST_WINDOW` from one account and address, plus a sign RC4 was asked for: most of those services
  were given AES tickets **before** the burst, or the same account's command within `TOOL_NEAR`.
- DCSync needs Get-Changes-All from an account that is not a computer account. Another computer account
  and Entra Connect's sync account are leads. The source is the logon that opened that very session.
- An admin-group add is a **lead** unless the member was created within `NEW_ACCOUNT` before it: a
  finding maps to ATT&CK, and a mapped technique is what the report calls evidence of an attack. Domain Admins
  joining a local Administrators group (a domain join) is not an item at all.
- These rules read script blocks from `cmdline` (the whole text), never from `detail` (a 400-character summary).
- `evidence` dates a finding; `support` (an ordinary ticket, the logon behind it) is shown and never dates it.
- `limits` names every log that was not read and what the rule cannot see (requests by computer
  accounts are counted, not kept; roasting with AES).
- A 4768/4769 **corroborates a pivot and never creates one**. The match needs the same account, the
  source host's address, the destination's computer account and a time within one ticket lifetime
  before the logon. An NTLM or local-account hop expects no ticket, and none seen is said as "not
  seen", never as doubt about the logon. Tickets for servers with no logon are leads (`tickets_beyond`).

### Toolkit, exfiltration, encryption, ranking (`afa/toolkit.py`, `exfil.py`, `ransom.py`, `ranking.py`)

- Shared shape: `afa/findings.py` (`item`, `commands`, `tokens`, `program`). Findings map to ATT&CK, leads never do.
- A tool is **present** or **run**, never malicious by name: `toolkit.py` maps to no technique. Its file
  list equals the collector's `$ToolNames` (a test checks). A path is read with `program()`, so a quoted
  path with spaces is one path; a renamed copy needs Windows' own record of its name or an rclone-shaped copy.
- A transfer is a finding when the tool runs under a false name, or on two signs together; one sign fits a
  backup job. A remote inside the network is a lead. An archive command is a finding only when a transfer
  finding followed within a day. SRUM is matched by **path**, never by file name. Archive sizes and SRUM
  bytes are never added into a figure for what was taken.
- **No secret ever leaves the host.** The collector keeps a setting's value only when the whole of it has
  the form of a host, port, account name or type (`Get-SafeSetting`); everything else is dropped and only
  known option names are listed in `secrets_present`. rclone's log yields numbers and a date, MEGAsync's
  only a count. Never add a "strip what looks secret" rule; add a "keep what provably is not" one.
- The file scan reads names, sizes and times within `-FileScanSeconds`, checks the clock inside big
  folders, caps its lists, follows no link, never opens a file kept in the cloud, and says what it did not reach.
- Encryption needs both marks (one added extension on many files, and a note beside them); one mark, or a
  note with an ordinary name, is a lead. The window is when files were **last written**, never "when the attacker acted".
- `ranking.py` orders hosts by a fixed list of places. No weights, no totals, no percentages.
- 4104 blocks up to `LONG_SCRIPT` characters are read whole; longer ones are libraries and only their start is read.
- The collector skips a script block as its own only when the block's whole text is part of the running code.

### Frequency stacking (`afa/stacking.py`, `case_rare_items`)

- Rare is a **lead**: no technique, no effect on a host's verdict, the campaign or the host order. Every item carries what it `needs`.
- Rare means one of N, or one or two from `WIDE` (8) hosts. Below `MIN_HOSTS` (5) of one role nothing is
  called rare, and the answer says that is not a clean result.
- N counts only hosts of that role whose listing was read in full. A `partial`, refused or uncollected
  listing leaves the host out by name. An older package without a driver list is "not collected".
- What only uncounted hosts have (a role with too few hosts, an incomplete listing) goes in `apart` with
  the reason, never in `items`, and is never dropped. An empty answer uses `quiet`, which says only what was compared.
- `level()` only makes two rows equal; what is shown is always the row as collected. Any new rule there
  can hide an outlier, so add one only for a part that differs on every ordinary machine. An address in a
  command line is never leveled (it once was, as a "version").

### Hunting without a model (`afa/hunting.py`, `afa hunt`)

- Leads only: no technique, no effect on a verdict, the path, the campaign or the host order. A lead goes into a sweep only when the operator chose to follow it (`follow()`), and stays a lead. No model, no training, nothing carried between cases. The same packages give the same answer.
- Each lead shows `value`, `own` and `peers`. Never a score, a percentage or a probability. "Far" is `FAR` times the median deviation above the median **and** `TIMES_MORE` times the median. Every threshold is a constant with its reason in `decisions.md`.
- Many failed logons and one account on many hosts are judged by their own number alone. What others show is beside it: an attacker who sprays from everywhere would set that measure himself.
- Folding is by program **and** command with only the numbers set aside; an address stays. Leads are cut per kind, after the filter for one host, and every cut is said.
- "Ran once" is never said about a command from before the log was kept in full.
- Timing uses only the part of a log that was kept in full (`_whole`): past the cap one record per combination is left, and its rhythm means nothing.
- Nearly hourly traffic needs a second sign. A steady rhythm with nothing beside it comes last. What happens again on other days comes after what happened once.
- Peers are hosts of one role, at least `MIN_HOSTS`, by stacking's rules. Everyone left out is named with the reason. The other accounts' numbers are shown and are never a condition: a backup account among them would hide an attacker's.
- A host without Sysmon's connections and without SRUM's network table is a **gap**. The quiet sentence covers only hosts that had enough records to judge.

### The statistics of the hunt (`afa/measures.py`)

- Four families: frequency, time series, anomaly detection, clustering. Classification stays out: it needs training. Standard library only, and the same answer every time.
- `tests()` lists every test with what it computed, on how much, and its state: `leads`, `quiet` or `thin`. **Thin is never quiet.** A new test needs a row there, a family in `FAMILY`, a constant with its reason in `decisions.md`, a plant and an everyday twin in `make_sample_fleet.py`, and a test that the twin ranks below.
- One record is one lead (`_one_story`). Two tests are each other's second sign only when they rest on different records (`BASIS`).
- `follow()` never looks for a program that most machines have: that would collect them all. An account is never followed.

### Hunting on Macs and Linux servers (`afa/serverhunt.py`)

- The methods, thresholds and rules of `stacking.py`, `hunting.py` and `measures.py`, on `Records.lists`, `.commands` and `.logins`. A Mac with Macs, a Linux server with its own family of distributions. Never mix them.
- **Nothing raw is kept**: `row()` makes the masked form and two hashes of the leveled line. Two lines that differ only in a hidden word stay two. A command whose program may not be shown is not compared.
- A list carries why it is not whole (`_listed` in `linux.py`: cut, refused, a link, without root), and such a machine counts for nobody in it. What only such machines have goes in `apart`, never away. A machine that was collected twice counts once.
- "Quiet" on a test of logins needs the login log of every machine of that kind, and on commands all of them as root. Otherwise "thin", with the names. A new kind of list needs that reason, a row in `KINDS`, a plant and a twin in `make_sample_servers.py`.
- What these systems do not record is in `_THIN` and stays "thin" with what is missing. **Never a quiet answer in its place.**
- An address outside with many rejected logins is counted and never a lead. `level()` leaves an address alone.
- What a strong lead leads to: an address inside is a place to go, and the loop's fence decides about it; one outside is an indicator. The server itself is not collected again.

### Investigating on its own (`afa/investigating.py`, `afa/complete.py`, `collector/Invoke-AfaInvestigateRun.ps1`, the pages Automated investigation, Enterprise threat hunt, Collect hosts and Investigation status)

- One press, then no question in between unless the operator asked for one. What fences it: a scope that has to be given, exclusions that always win, both checked in Python for a clear answer **and** in the script, which decides.
- With an engagement its answer about what must never be touched counts, read again at each start, never what the page sends. Without one the page has to say it.
- The password goes from Windows' own question to the collector. It is never in the job, a log or the browser.
- Each list of machines, with a reason for each, is written before any of them is contacted. The page shows the same files.
- What goes out as an indicator is narrower than what the analysis lists (`gather_case_indicators(pivot=True)`), and `hostcheck._ordinary` keeps common files, paths and accounts from collecting everybody. Never let an address, a domain, a hash or something a person gave become ordinary.
- **Collect hosts** is the same script with `-OnlyCollect`: the same fence, no light check, no round. "This list is the scope" is only for names a person typed; the page takes the choice away as soon as names come out of the evidence.
- The loop never contacts the workstation it runs on. "This computer" as the first machine is collected locally.
- The hunt's light packages (`run/hunt/packages`) and the case's own are never mixed: a light one lacks the raw logs.
- **Further back (`further.py`)**: the analyzer says since when and how many events, never a number of days, because it knows no clock. The script counts the days, holds the machine against the scope and the exclusions like any other, and goes at most `-FurtherTimes` times. A log that itself begins later is `gone` and never asked again. What is not done is in `not_again` with its reason.
- **The first record is not the beginning when too little was read before it.** The day something was noticed is only the latest day an intrusion can have begun. `further.near` says when fewer than `QUIET` (30) days of whole records lie before a host's first attacker record; `QUIET` equals `engagement.LOOK_BACK`, and a test holds them together. The case says it about **patient zero only** (`entry_coverage`, one note, "unsure" on where it began), as a caveat: patient zero, its time, the path and every confidence never change for it. For patient zero and a domain controller (`key_host`, the role from the host's own manifest) `again` then asks with `far`, and the script reads 365 days, up to five times, and never again after a collection that brought no package. The first hosts of an investigation are read `-FirstDays` (365) back; chosen hosts (`-OnlyCollect`) keep `-Days`. A new trigger there needs its stop: what ends it when the host's own log begins there, and when a year was read already.
- `complete.py`: a question is `yes` only when the records say so. A machine that was silent, a limit, a stop and a run that was cut off are never a yes. A test covers each.
- Stop is a file. The collector takes its staging folders away first.

### File system journals (`afa/journal.py`, `afa journal`)

- **AFA's own collector reads the journal** (`Read-DriveJournal`), with four read-only volume queries: 0x900F4, 0x900BB, 0x900B3 and, for file record times, 0x90068. A test lists every control code
  that is sent. Never add one that writes, creates or deletes a journal. The records are saved as Windows gives them and decoded only in `afa/journal.py` (`from_package`), and only when the custody list covers them.
- A path is the one the folder had **at that record's number** (`_Paths`): a folder moved out of `Users\Public` must not take its history along. An unknown folder is shown as `(folder not known)`, never guessed.
- A drive whose journal is off, refused, cut at the cap or not reached is said in `journal.json`, in the source state and in the answer.
- `$FILE_NAME` times from the live listing (`times_from: live`) are never counted as timestomping: the listing covers a few folders. The record is used only when the volume serial, the sequence number and the name all match.
- A Velociraptor collection is an optional extra: it replaces the package's journal only when it covers the same drives and has folders. AFA reads a collection the operator ran. It never runs, bundles or downloads Velociraptor. Results are known by their columns.
- Rows are added up as they stream past; a journal has hundreds of thousands. Lists are capped at `KEEP` and what is over is counted and said.
- Created, renamed and deleted programs are **facts** and map to no technique: installers do the same all day. Renames feed `ransom.py`, whose
  rules do not change; only the window's source does, and its wording says which one it was.
- What counts as a document, a note and an ordinary second extension is the collector's own rule, copied and compared by a test. Without it
  every Chrome start looks like ransomware (`LOG` to `LOG.old` in a hundred folders).
- A journal may add to what the disk shows and never take from it: its window is used only when its own records show the burst.
- `uploads/` is evidence from the host, never a result. One damaged row is counted and never costs the rest. Names are made printable on the way in.
- The reach (first and last record per drive) goes with every answer. A window that starts with the journal may have begun earlier.
- A collection that names another host is refused; one that names none is the operator's statement. In a case it goes to the host it names,
  before the clock correction, because its times are that host's.

### VPN logs (`afa/vpn.py`, `afa vpn`, `case --vpn`)

- Each parser follows the vendor's documented form, named at the top of the file. Only named messages are read; a new one needs its source there.
- A time without a zone or a year is **not a time**: the line is shown as written and joined to nothing until the operator gives `--vpn-zone` or
  `--vpn-year` (the year of each file's first line, or `2026,vpn-2027*=2027`; how each file was dated is said). A zone in the line always wins. NetScaler's day and month order comes from the file, or is said to be assumed.
- A join needs a 4624 from the inside address while a session held it. Each logon goes to **one** session, the latest holder
  on that device. When two VPN devices had given out the same address, both are named as one of two. Five minutes outside a session is shown and counted as that.
- An end goes to the session its duration points at, and to none when it fits none. Without a duration, when two open sessions fit, both are marked and neither is ended. An unended session is followed for a day at most.
- A VPN logon is a **lead** to the start: it never adds a pivot and never changes the root cause, the entry host or any confidence. One after the activity it would explain is never a start.
- "An account of the same name" is all the names show; VPN and Windows domains are written differently. Starts are listed first and never cut.
- User names are typed by whoever knocks. The first mark in a line decides its vendor (`_MARK`), so a typed name cannot pass for another device's line. The device's own address is the one the message puts last (ASA) or first (key=value), and every regex is bounded.

### ESXi host logs (`afa/esxi.py`, `afa esxi`, `case --esxi`)

- A typed command can hold text that looks like a log line. A line counts only when its time stands at its start (or behind one relay header) and only from the process that
  writes that log (`WRITERS`). Never search for a time inside a line, and match every message from its start.
- Stopping servers, removing snapshots, switching SSH on: **leads**. The finding (T1489) needs many virtual machines stopped, a typed start of a program that is not ESXi's, and one
  more sign (forced stop, snapshots of many removed, unsigned programs allowed, logs removed), all inside one window of an hour. Many is one command for all, or five different machines. The acceptance level and
  `--no-sig-check` are not such a sign: community drivers are installed that way. T1490 needs a typed removal for many. A graceful shutdown never anchors one.
- A pattern in `_DOES` stays inside one simple command (its `.{` cannot cross `;`, `&` or `|`) unless it starts with `_ACROSS`. Reading a setting is not changing it.
- Two hosts are never read as one: subfolders, name prefixes and the host names in the lines of a syslog server's copy each make a host of their own.
- `_safe()` shows a command that may hold a secret as its known words, options, paths and addresses only. Do not add patterns that try to find the secret.
- A login from a case host is shown beside the attack path and is **never a pivot**: the ESXi host has no package and its clock was not measured. Within five minutes the order is not established.
- What was left out (missing or empty logs, links, archives inside, lines without a time) is named. A log whose lines could not be read is never quiet.

### AFA's own Linux collector (`collector/afa-collect-linux.sh`, `afa/linuxlive.py`)

- One POSIX script that only reads and writes one stream to its output, nothing on the host. It attaches to no process, and reads memory only as the next lines say. A test lists every command it can run and every place a redirection leads to: a new command goes there with a thought.
- **The memory checks** (`afa/linuxmem.py`) are off unless the third word is `maps` or `code`. `/proc/<pid>/mem` is opened in two places only: the first 4 bytes of executable memory without a file, and pages of a file's code that can be executed and not written and that `pagemap` calls the program's own copy. Never add a third. What the kernel calls a heap or a stack, what lies against it, and everything in a program that may execute its stack is data and is left alone (`all`, `part`). Hold the mapping against the list again after a read. Only places, sizes and one word leave the host; a test reads every line of the section.
- **What comes from the host goes out by `printf '%s'`, never by `echo`:** dash turns the `\012` of a mapped name into a line break, and a name forged a login that way. A check that failed (`unread`, `late`, `limit`, `data`) is a line of its own and is said with the program's name; it never ends as "nothing changed".
- **`collector/afa-capture-linux.sh`** takes a memory image with the operator's own tool, on the host itself, before the collector runs. It downloads, bundles and builds nothing. The tool is held open, hashed, started through that same open file, and hashed again: a file that was changed in place is said, because it cannot be prevented. A place that cannot be told counts as the host's own disk and needs `on-host-disk`; one in memory is always refused. A refusal by the kernel is written down and never worked around. The image is in no stream: only its place, size and hash are. Never test it with a real tool.
- **Of the audit log and the messages log only picked lines leave the host** (`picks`), each behind its number: the rest holds what other programs say and what was typed at a terminal. A new record type goes into `picks` and `afa/linuxaudit.py` together. Of a container's settings only single fields leave (`field`), never the file: it holds passwords.
- **The check of packages** (`packages`) is off unless the fourth word asks for it: reading every program can wipe the times of last use. `rpm` with SQLite or Berkeley DB writes into its folder when it is asked, so it is never started there.
- sudo and the account tools write to `auth.log` and to the audit log. A row marked `twin` counts only when there is no `auth.log`, `secure` or journal.
- **No awk opens a file under `/proc` by itself.** Debian's awk ends altogether when a read fails, which happens when a process ends or refuses. `cat` and the shell's own `read` do it, and what was refused is counted.
- `timeout` is started through `waits()` only: an older BusyBox writes the seconds in another way, and every command line was lost.
- A program that compiles code is **not judged**, never clean, named with its process numbers, only when its library lies in a folder of installed programs, and never one of `GATES`. Of several processes the most telling one speaks. A new name in `ENGINES` needs its everyday case in `tests/live_linux_memory.py`, which has to stay quiet on GitHub's machines.
- `dd` only reads: no `of=` anywhere. From Windows the script goes packed with gzip, because a whole command may have 32,767 characters there. From elsewhere it goes as it is: a small system may have no gzip.
- Never `/etc/shadow`, a private key, or a process's environment beyond `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT`.
- Every line from the host stands behind a `|` or is encoded, so that no file name, command or log line can look like the stream's own. A name goes on a stream line only after the check for line breaks. The reader says when the last line is missing.
- **An account on the host prepares its own home folder.** Every list of files goes through `names()`, which leaves out names with a line break, and every file through `one_file`, which refuses `/proc`, `/sys`, `/dev` and `/etc/shadow`, follows no link and reads no second name of a file from a home. No here-documents: an older bash writes them to `/tmp`.
- The reader splits at line feeds only (`_rows`, never `splitlines`), takes each key of a process once, and drops the rest of a line that is too long.
- A source ends in a state (`read`, `partial`, `denied`, `absent`, `link`), and what is not `read` is said beside the answer.
- The journal and the text logs hold the same records: `_once()` in `linux.py` counts each once and keeps what only the journal has.
- **Leads and facts only.** A program whose file was replaced is a count, because every update does that. Lists are called different only when both were read.
- Everything it shows of a command goes through `linux._show`.

### Servers at the press of a button (`afa/serverruns.py`, the page "Collect Linux, macOS and VMware", the fields in Automated investigation)

- **What may be contacted:** what a person named, and with "go on by itself" what `servers.onward()` gives, inside the scope only. `Fence.why_not()` holds every server against the exclusions by name, by address, and by the name that the operator's ssh settings give it, right before it is contacted. "Cannot be told" counts as excluded. Never lead back to the workstation: AFA's own login is in every log (`_mine`).
- `servers.onward()` starts only from accounts that did something telling, or were guessed. An administrator's ssh commands lead nowhere. A test has both.
- The window is `python -m afa.serverruns <job.json>`, started by `launch()`, or by `Invoke-AfaInvestigateRun.ps1` with `--part`, before the loop: ssh asks while the person is there. The page reads `servers/run.json`.
- In an investigation the servers go to `Invoke-AfaSweep.ps1` as `-Linux` and `-Esxi`, and into every call of the analyzer. `-Servers` keeps WinRM away from them.
- `tests/lab/servers.sh` starts five real distributions and an ESXi stand-in as containers, and `tests/live_servers.py` presses the button against them. Run both after a change to a collector script: the first run found a system without `find`, on which almost nothing had been read.

### Linux and ESXi hosts in a case (`afa/servers.py`)

- A case can be made of servers alone (`opening.BASES`). Then there is no root cause, no attack path and no confidence, and the pages say so. Any new page has to work without a Windows host: `test_every_page_is_in_the_menu_and_opens_from_it[servers]`.
- `Records` is searched whole and shown masked. An indicator comes only from what stood out, and only from a command **as it is shown** (`named_in(_show(...))`), so that no secret becomes one. Sites that everybody uses are left out.
- `bothends.py` holds a login with a Linux server at one end against the other end's records: `both ends` only when the way out lies from two minutes before the login to ten seconds after it, names no other account and no other domain, and was not used for another login; else `named` or `one end`. The account of a command is compared and never shown. It is a fact beside the path and never a pivot, because a server has no time from which it was compromised. An address that two hosts had says nothing.
- **A server's own pages** (`v_...` in `static/index.html`, `SERVERVIEW`, the address `#server/<name>/<page>`) show parts of what the campaign holds already (`serverParts`), and ask the console for nothing. An empty part says why it is empty, and never that the server is clean. A new part goes into `serverParts`, so that the page of all servers has it too.
- A Linux server's clock is measured over SSH: `overssh._with_clock` writes it behind the host's stream, and only a whole last line right after `Z` counts (`linuxlive.clock_of`). `linux._corrected` takes it out of every time once. A new time in the reader has to go through it. An ESXi host's clock is not measured. Servers are on the timeline and never on the attack path.

### AFA's own ESXi collector (`collector/afa-collect-esxi.sh`, `afa/esxilive.py`)

- `esxcli ... list|get|verify`, `vim-cmd vmsvc/getallvms`, `ps -c`, five kinds of files and the logs. Nothing else: `tests/test_esxi_collector.py` has the list, and a new command needs its page in Broadcom's reference. ESXi's BusyBox has no `base64`, `tr` or `id`.
- It goes over as readable text and not encoded, because the host's `shell.log` keeps it. No terminal (`-T`), so the log archive comes back byte for byte.
- AFA never switches SSH on. **No real host was ever collected**: say so wherever it is described, until the owner reports a run.

### Over SSH (`afa/overssh.py`, `afa collect-linux`, `afa collect-esxi`)

- The workstation's own `ssh`, one connection, `-tt`. The script is inside the command, so nothing is copied to the host, and sudo gets it as its input and asks at the terminal. AFA reads only what comes back.
- **AFA never sees, takes or passes on a password**: no option, no `SSH_ASKPASS`, no `sshpass`. Host keys are always checked (`FIXED` comes before any setting of the workstation, `KnownHostsCommand` included). The terminal's echo goes off first of all: what is typed during the stream must never land in it, and a test types. A host whose terminal cannot be made silent is not collected. A new option that older versions of ssh do not know goes into `NEWER`, never behind `IgnoreUnknown`. A name goes through `_TARGET` and stands behind `--`.
- The host may be the attacker's. Its words come by stdout and stderr and both go through `_shown`. The stream begins at this run's own random mark, and is whole only when `linuxlive.sections` has nothing to say about it. A stream that broke off is kept as `-not-finished`, and nothing is written over.
- `tests/test_overssh.py` starts a real sshd for this account. Keep it that way: the terminal in between once looked like a risk for the bytes, and the test compares a file's hash.

### Linux hosts, ours or UAC's (`afa/linux.py`, `afa linux`, `case --linux`)

- AFA reads a UAC archive or its unpacked folder. It never runs UAC and unpacks nothing to disk. What was read before an archive breaks off is kept, and the break is said.
- **Leads and facts only, no technique**, and a login is never a pivot. The entry, the path and all confidence stay as they are.
- `_show()` prints known words, options, paths and addresses of **every** command, cron line, unit line and forced key command. Never print the raw text, and never add a word to `_KNOWN` that could be a password. The names of rejected logins are not kept.
- A name in an sshd line, a folder in a sudo line and an option in a key line are typed by someone else. The address is the last one in the line; a sudo field that is there twice settles nothing; key options are parsed as quoted text before the key is.
- A syslog time without a year counts only with `--linux-year`; its zone comes from the host's own `/etc/timezone` or `--linux-zone`. The hour that a clock change repeats is said.
- `auth.log` and `btmp` record the same rejected login: take the larger count, never the sum.
- A new pattern in `_DOES` needs its everyday twin in `test_everyday_commands_are_quiet`. Case matters there (`curl -F` sends, `curl -f` does not). Long commands are read in overlapping pieces, because padding hid them.
- What is in the collection and not read (UAC's journal, sudoers) is named, and so is every cap that was reached.

### macOS (`collector/afa-collect-macos.sh`, `afa/macos.py`)

- A Mac is a host among the Linux ones: `linux.read_host` reads its stream (`AFA-MACOS 1`), and `h["system"]` says macOS. Its file lies in the `linux` folder of a run. Never make a second kind of evidence of it.
- Only forms that ask: a test lists each of Apple's programs and the words it is called with. Many of them also change things. No `launchctl`, no `defaults`, no `spctl --assess` (it may ask Apple over the network), and never the account files in `/var/db/dslocal`, which hold password hashes.
- macOS has no `timeout`: `waits` lets perl set an alarm and become the program. Put it at the program itself, never around a shell function.
- The program of a process comes from `lsof`, never from its name, which it can choose. Of the unified log only entries count whose `processImagePath` is on Apple's sealed volume (`_APPLE`).
- "Signed by Apple" needs `codesign --verify` with `anchor apple`: a name in a certificate proves nothing, because anybody can make one. "Apple Mac OS Application Signing" is the App Store's and not Apple's own.
- A path is judged by `real()`: `/System/Volumes/Data` is the volume that everybody writes to. Never match `/System/` by hand.
- What an account can prepare is opened by `take` only: once, following no link, no pipe, no second name, with a budget for each home. Every cap says what it left out (`first`).
- Apple's `base64` writes one line, however long, and the reader cuts long lines. `coded` folds it.
- What macOS refuses (full disk access) is said and never worked around. AFA never switches on Remote Login or full disk access.
- **What a Mac says of its programs' origin** is in `macdata.py`. Of a configuration profile only the names in `PICK` leave the Mac, never `PayloadContent`: it holds passwords. A company puts such profiles on every Mac, so one is a lead only without a management or without a signature that holds.
- **The lists of downloads and permissions** go along only when somebody ticked them. An account can write its own, so `_table` reads a copy with an authorizer, fixed columns and limits, and refuses views, virtual tables and generated columns. Never open such a file in any other way.
- A Mac in the field for Linux servers answers that it is one (`overssh.OtherSystem`), behind this run's own mark, and is collected once more as a Mac. Only `serverruns.run` does that, once, and for the same machine.
- `tests/live_macos.py` runs on GitHub's Macs, where a clean one has to stay quiet. A new lead needs that and its everyday twin.

### vCenter Server (`afa/vcenter.py`, `afa vcenter`, `case --vcenter`)

- An event is known by its **type** only (`TYPES`), never by its text, which vCenter translates. A new type needs a page that names it, cited in the file.
- **Leads only, no technique**, and a sign-in is never a pivot. Many stopped machines means five different ones, by one account, within an hour.
- A time without a zone joins nothing. The names of rejected sign-ins are not kept.
- What could not be read, and an export without types, is named. A server with no readable file is never quiet.

### Collecting from vCenter (`afa/vcapi.py`, `afa collect-vcenter`)

- `CALLS` is all that is ever sent, and `call()` refuses the rest. Each reads, or makes and ends something of this session. A new call needs its page in Broadcom's reference and a thought: the test lists what a name may not hold.
- **The certificate is confirmed by a person and pinned.** The first look at it sends nothing. The password goes only over a connection that shows that very certificate. A changed one is refused; never add a switch for that.
- **The password** is typed at the terminal and is in no file, log, page or error text. A terminal that cannot hide it is refused. No proxy is used, and no redirect followed.
- Nothing of what the server says about a refused sign-in is quoted: it may repeat the password. No other part quotes the login's words either.
- **The server may be the attacker's.** Every answer has a limit in bytes and in seconds, a list that brings nothing new ends, and an odd answer costs that server only. What came before a break is kept and said.
- `disableFullMessage` has to be sent as false: a real vCenter leaves the texts away otherwise, and `vcsim` does not show that.
- The typed names of refused sign-ins are dropped **here**, before the file is written, and session keys never enter it.
- The clock is measured, and `vcenter.read` takes it out once, of that file only. A part that was refused (`missingSet` too), a limit and a stop are said.
- Each server has a folder of its own in a run, because `vcenter.load` takes one folder as one server. It makes no case by itself (`ALONE`).
- **No real vCenter Server was ever collected**: say so until the owner reports a run. `vcsim` in the workflow is a simulator.

### The live memory tier (`collector/AfaLiveMemory.ps1`, `afa/livemem.py`)

- **Off unless asked for** (`-LiveMemorySeconds`, 0 by default). The script is a file of its own: only its text travels with a run
  that did not ask, so that script blocks of an earlier run are recognized.
- **No process's memory is read in this tier**, LSASS's map included. Reading is `AfaProcessMemory.ps1`, with a switch of its own. The only rights any handle asks for here are 0x400 (query), 0x1000 (limited query) and 0x40 (thread
  query). Never add PROCESS_VM_READ, a read, write, allocate, duplicate, dump or suspend call, or a driver. A test lists the rights and the calls.
- Anything that may be LSASS (its name, with a path in System32 or not read) is opened with 0x1000 only and never mapped.
- The error code of a call is read in the very next statement: a PowerShell function call in between overwrites it.
- Everything is a **lead**. A finding (T1055) needs Sysmon 8 for that very thread: same process number and name, after the process
  started, and a start in the same region. The thread number alone counts only when Sysmon gave no address, because numbers are given out again.
- An engine that compiles code (`ENGINES`) counts only from a program folder. Such processes are listed as **not judged**, never as clean.
- A handle to LSASS shows the ability to reach its memory, never that it was used. The usual holders are known by name **and** folder.
- Refused, late and partly read processes, freed thread starts and unlisted threads go into the note, and the quiet sentence says what it covers.

### Reading process memory (`collector/AfaProcessMemory.ps1`, `afa/procmem.py`)

- **Off unless asked for** (`-ProcessMemorySeconds`, which needs `-LiveMemorySeconds`). The source row, the manifest and the report say that memory was read.
- **It only reads.** Rights: 0x410 (query and read), 0x1000, and 0x40 for threads. Never add a call that writes, allocates, protects, suspends, starts, duplicates,
  dumps or loads a driver. A test lists the rights and the calls. All reads go through `Read-Memory`, so all of them are counted. The one exception is `EnumProcessModulesEx`: Windows itself reads the
  process's list of loaded files for us. It is counted apart (`file_lists_asked`) and never called for LSASS.
- **In LSASS only code is read**: pages that can run, and the first page of each loaded file. Its data pages, where credentials live, are never read. `Test-CodePage` inside `Read-Memory` enforces it, so
  no caller can ask for more; never add a read beside it. It asks before and after the read and wipes what stopped being code in between. A file's page that can be written is not read either; executable memory of no file is (one page, 512 bytes at a thread start).
  LSASS is known by the number in `Lsa\LsaPid` as well as by its path, because its file can be renamed. Its process block is a data page too, so its own program is found by name. No part of LSASS is hashed, a section that is code and data in one is left alone,
  and it comes last. LsaIso is never opened for reading. LSASS is never dumped, not even in a test. Executable memory no file explains is always a lead there.
- **No memory content is kept**: addresses, sizes, hashes and the name of each check. `Read-Memory` asks Windows about every page first: a guard page is never read,
  because reading would use it up. A value read as an address is kept only when it is one.
- Changed code is found by asking Windows which code pages are no longer shared with the file, then comparing those with the file on disk after relocations and the
  import table. The process's own entry page and every file's header are compared in any case, because a file mapped from other content is shared too.
- Findings are two: another program where the process's own should be (T1055.012), and code replaced right where a thread starts (`LONG` of 512 bytes) in a file
  **signed as part of Windows** (T1055): the folder alone is not enough, printer drivers live there too. Everything else is a lead. A jump of at most `JUMP` bytes into a file under Program Files is a
  **patch**, listed and not counted, but never for a function in `WATCH`. .NET's changes to itself are not counted only when every process that uses it shows the same places and none is a jump.
- What was not looked at is counted and said (regions, unreadable pages, files, processes that ended), and any damaged row takes the quiet sentence away. These findings are never dated.
- `lsa_packages` (`afa/lsa.py`) reads the registry's lists and the files' signatures, always collected: what Windows is told to load. What LSASS **has** loaded comes only from `loaded_files`, when its memory was read, and is said apart.

### Was LSASS dumped (`afa/lsass.py`, collector `Read-DumpHeader`, `Find-MemoryDumps`)

- One of four answers, never a bare no: dumped, memory was read, signs only, not visible. `missing` names every source that was off, refused, capped or cleared. A new source needs its line there.
- **The dump is never copied, and nothing of its memory is read**: the header, the directory, the module list, a hash. It is LSASS's only with `lsasrv.dll`, or `lsass.exe` in System32, in its list. LSASS is never dumped to test this; `tests/lab/own_dump.py` dumps itself.
- `judge()` is the one place that says how a program that opened LSASS is taken, for Sysmon 10, 4656 and 4663 alike. **Ordinary needs name, folder and signature together.** An unknown signature is a lead, never a finding by itself. A handle open at collection is a lead.
- A dump file and a program that opened LSASS belong together only by LSASS's name in the file name, or when that program is a finding and wrote the file itself; never when the file's own list names another program. The crash reporter and its folders make a lead.
- File times never date it. The dump's own header does. The earliest record of a group comes first, because `evidence[0]` dates the technique.
- "Used afterwards" counts from the dump, else from a finding, else from the leads, and says whether the domain agrees or only the name.

### What a reboot erases (`afa/volatile.py`, collector `Compare-ProcessLists`, `Get-LoadedDrivers`)

- **Read before anything slow**, right after the process list, in the order it goes. A new volatile source goes there and gets its line in `read_order`. A test holds the order.
- Leads and facts only, no technique. A process or thread counts as hidden only when it answers, is still running afterwards (exit code **and** exit time, because 259 is a real code too), and is in none of three lists. "The lists agree" is said only when listed ones answered too (`control_*`), nothing was refused and no row is damaged. WMI is asked a second time, and a WMI that fails is "not compared", never a lead.
- Rights asked for: 0x1000 for processes and 0x800 for threads. Never more. A test lists them.
- Windows' `dump_*.sys` copies have no file. One is ordinary only in `System32\drivers` with its original loaded and on disk, or when it is in `_CRASH_OWN`; all are named. A path form that is not understood is "not known", never "not on disk".
- "A program in the kernel can lie to every list" is on every answer.
- LSASS is never asked for its own list of loaded files: Windows would read it from LSASS's data.

### Capturing memory (`collector/AfaMemoryCapture.ps1`, `afa/capture.py`)

- **Off unless asked for** (`-CaptureMemory Windows` or `Tool`), on the host itself, before anything else is collected. Its code is never sent to another host.
- **AFA writes, bundles and downloads no driver and no tool.** Windows' way is the documented `Get-StorageDiagnosticInfo -IncludeLiveDump`, kernel memory only. A tool is the operator's: its hash is checked, the file is held open while it runs, and exactly that is started. A test lists the words the script may not hold.
- Writing to the host's own disk needs `-MemoryOnHostDisk`. Windows' way always does, because it stages the dump on the system drive.
- A refusal is a state with its words, never worked around. Never turn on test signing, never touch a protection.
- **The image never goes into a package**, and nothing in it is read but a dump's first page. `captured` for a tool means exit code 0, not a whole image.
- A place counts as the host's own disk whenever that cannot be ruled out (`Get-PlaceKind`: a share of the host itself, a link, an unknown server).
- The tool's own driver is ordinary only when the collector saw that very file, and no other new driver, while the tool ran (`_is_captures_own`).

### An existing Volatility 3 run (`afa/memory.py`, `afa memory`)

- AFA never reads a memory image and never runs Volatility. It reads JSON or JSONL output the operator gives, hashed first.
- A plugin is recognized by its columns, never by the file name. The one exception is an empty list, which has no columns.
- malfind alone is a **lead**, because of JIT memory. A finding (T1055) needs a region that starts like a program file
  **and** a Sysmon 8 thread into the same process (number and name). An unlisted ldrmodules row is ordinary in .NET and never supports a finding.
- An empty file is an error and an empty list is "ran, found nothing". A plugin not given is named, and a quiet sentence names the plugin that ran.
- The output names no host, so `same_host` counts matching processes and says the rest is the operator's statement.

### The engagement (`afa/engagement.py`, `casebook.py`, `advice.py`, `blocklist.py`, `casereport.py`, `document.py`)

- **What a customer types ends up in PowerShell lines.** Only `check_answer()` lets a name, address, exclusion or case number in, and `_load()` checks a file edited by hand the same way. No quote, `%` or space ever passes.
- **An excluded machine is in no command and no `targets.txt`, and no step of the advice touches it.** Names are held against names and addresses against addresses (`off_limits`). What cannot be told apart counts as excluded and is named. Until the question is answered there is no line to copy.
- A plan step names the answers it rests on. No answer means "it may be there". The order is what is lost first.
- A request is closed by entries of the evidence register, never by a word.
- **A review never changes a finding.** Leads stay leads, whoever confirms them. A review holds for one digest, made from all records. A list that somebody changed sets nothing aside.
- One finding per machine, with its uncut records (`map_attack(ev, rows)`), so that setting one aside touches no other machine. A page that shows fewer records says how many are left.
- **A hop is a finding only when its source was hit** (verdict confirmed or likely, or reached from such a machine). When every finding on its source is set aside it is a lead again.
- On a machine that is only `possible`, what a folder is enough for (`_PLACE`) is a lead. A created account is the attack's only on a machine that was hit, after the start, or by an account of the attack.
- **Advice rests on findings that stand, never on leads.** One thing that stands out on a machine with nothing else is a question. Nothing in AFA acts.
- **The block list is for what a finding ties to a program with more against it than its folder** (`_ACTS`, a Windows name in the wrong place). Everything else that a finding names is held with a reason or is in the search list. Nothing is left out in silence, and a new rule needs its harmless twin.
- `draft()` is '' only when everything is reviewed, no list or file fails its check, and the sign-off covers the case as it is (findings, decisions, files, known good list).
- The summary says "the records do not establish a break-in" unless `_broken_in()`. No sentence says more than its finding: a command to send data is not data that left.
- `document.py` reads no markup in text, writes invisible characters as numbers, never cuts a table cell, and gives the same bytes for the same blocks. No dependency.
- The runbooks are instructions to other people: check every one against its vendor's page. Never tell anybody to restart, clean, or switch off a protection.

### Clocks and time (`afa/clock.py`, `afa/timeutil.py`)

- Timestamps are compared as instants (`timeutil.key/parse`), never as strings: real collections mix `…Z`, 7-digit fractions and local `-05:00` offsets. Don't reintroduce a string comparison of times anywhere that orders events.
- A case subtracts each host's measured offset (manifest `clock`) from every time that host recorded, Sysmon's included, in **whole seconds** (`timeutil.shift`): the sub-second digits stay as written because the timestomp check reads them, and the remainder goes into the stated tolerance. Events keep the original stamp in `ts_host`.
- A host without a measurement is used as recorded, and the case names it. Never estimate and apply an offset from evidence; the logon pairs only check the correction.
- A pivot whose time and its source's compromise sit inside the clocks' combined tolerance stays on the path with `order_uncertain`, and a note says the order is not established.
- Root-cause evidence that the first malicious process came from another machine (`root_cause_lateral`: PSEXESVC.exe, wsmprovhost.exe, WmiPrvSE.exe parents) never stops the entry walk-back.

### Kill-chain order (`afa/rootcause.py`)

- Phases are ordered by their earliest evidence time (`map_attack`'s `first_seen`), untimed phases last, ties in ATT&CK order. $SI times of files listed by `detect_timestomping`, counted or not, are labeled in `backdated` and never date a phase.

## Architecture

Pipeline: **COLLECT → PACKAGE → ANALYZE**.

```
collector/Invoke-AfaCollect.ps1   read-only live triage collector (Windows, PowerShell)
collector/afa-capture-linux.sh    a memory image of a Linux host by the operator's own tool, then the collection
collector/afa-usb-run.sh          collects from a USB drive on a Mac or a Linux server, beside Invoke-AfaUsbRun.ps1
collector/afa-collect-linux.sh, collector/afa-collect-macos.sh, collector/afa-collect-esxi.sh   the same for Linux, macOS and ESXi, sent over SSH
collector/Invoke-AfaConsoleRun.ps1 runs it for the console's button, in a window of its own
                                  → writes a collection package (artifacts + manifest)
collector/AfaLiveMemory.ps1       the live memory tier: queries only, off unless asked for
collector/AfaSweepCheck.ps1       the light check of -Sweep: are these indicators here? matching rows only
collector/Invoke-AfaSweep.ps1     the loop on the operator's workstation: scope, hunt or first machine, check, collect, analyze, again
collector/Invoke-AfaInvestigateRun.ps1   starts that loop for the console's pages and writes down how far it is
collector/AfaMemoryCapture.ps1    captures memory first, two ways, off unless asked for
collector/AfaProcessMemory.ps1    reads process memory to find injected or changed code, off unless asked for

afa/package.py    load a collection package + verify chain-of-custody (SHA-256) before analysis
afa/loader.py     Evidence dataclass; load bundled/own evidence into the schema the tools expect
afa/normalize.py  ingest real exports (Get-WinEvent JSON, CSV, .reg) into that schema
afa/tools.py      the deterministic forensic tool belt — the oracle the agent must use; ATTACK_RULES
afa/rootcause.py  attack-chain reconstruction + root-cause determination + IOC extraction
afa/joined.py     several collections of one host as one host: records once, state per collection, reach, clocks
afa/correlate.py  cross-host correlation: a SET of packages -> one campaign (attack path, shared
                  indicators, unified timeline, ATT&CK rollup, campaign root cause); open_case() -> Case
afa/lateral.py    each pivot's method from both ends (4648, 7045/4697, remote 4698, session
                  processes incl. DCOM, RDP client log, admin ports); local/domain account
                  (T1078.003/.002); source-side leads; never adds a pivot
afa/coverage.py   reads coverage.json: how far back each event ID was collected (busy hosts)
afa/sysmon.py     Sysmon resolvers (optional, read ONLY when a host ran Sysmon): thread injection
                  (8), LSASS/handle access (10), process tampering (25), DLL side-loading (7),
                  unsigned drivers (6), per-process DNS (22) and network (3), attributed timestomp
                  (2), WMI persistence (19/20/21), lateral named pipes (17/18), raw volume read
                  (9), NTFS ADS (15), masquerade (1) — the image-load / in-memory telemetry
                  built-in auditing cannot record; each grounded, each silent without Sysmon
afa/execution.py  Amcache, SRUM and Shimcache from the copied files: rows, tools, what each proves
afa/findings.py   the finding / lead shape, and command lines read once for every rule
afa/toolkit.py    the usual attacker tools: present or run, never a verdict by name
afa/exfil.py      archives, transfer commands, where tools were pointed, SRUM numbers
afa/ransom.py     added extensions, notes and the encryption window from the file scan
afa/ranking.py    which host first, and why
afa/privesc.py    admin-group adds, DCSync, NTDS theft, Kerberoasting: findings and leads
afa/kerberos.py   a domain controller's tickets behind each hop; tickets beyond the path as leads
afa/regf.py       registry hive reader (with transaction logs), standard library only
afa/ese.py        ESE database reader (SRUDB.dat), standard library only
afa/sources.py    each event's record in its original log (raw .evtx + SHA-256 + reproduce command)
afa/register.py   the evidence register: files the customer sends, hashed into a chained record
afa/clock.py      manifest clock -> per-host correction (whole seconds) + plain-English description
afa/timeutil.py   parse / order / shift timestamps by instant (mixed precision and zones)
afa/intel.py      parse + classify an analyst's intel / IOC list (file, block, or list) for the sweep
afa/case_tools.py the case-level tool belt (28 tools) for grounded questions across every host,
                  including the IOC sweep (analyst intel or, by default, the analysis's own
                  indicators) run across every package, with origin + corroboration + correlation
afa/livemem.py    the live memory tier read back: mapped files, unexplained code, LSASS handles; leads
afa/procmem.py    what reading process memory showed: replaced programs, changed code, hidden programs; two finding rules
afa/capture.py    a captured memory image as the manifest names it: place, hash, what the tool did; never read
afa/lsa.py        the packages Windows is told to load into LSASS, and who signed them
afa/lsass.py      was LSASS dumped: one of four answers, what was missing, the accounts at risk
afa/volatile.py   what a reboot erases: lists compared, loaded drivers, programs without a file, pipes, sessions
afa/memory.py     an existing Volatility 3 run (malfind, ldrmodules, netscan, psxview, drivermodule, callbacks, ssdt), read offline
afa/journal.py    the change journal our collector saved (or a Velociraptor collection's, with $MFT): renames, deletions, paths, reach
afa/vpn.py        VPN logs of five vendors: sessions, inside addresses, rejected logins, the 4624s behind them; leads
afa/esxi.py       ESXi host logs: logins, commands (secrets left out), servers stopped; one finding rule, leads
afa/vcapi.py      vCenter Server through its own interface: the calls, the certificate, the file
afa/vcenter.py    vCenter Server: sign-in log and event export; leads only
afa/linux.py      Linux hosts from our own script or UAC: logins, commands, cron, units, keys, accounts; leads only
afa/overssh.py    the `ssh` run of our own script: the fixed options, the one command, what comes back
afa/servers.py    Linux and ESXi hosts in a case: searched, dated, what they lead to
afa/serverruns.py servers over SSH for the console: the fence, one after the other, on to the next
afa/esxilive.py   our own ESXi script's stream read back: the host's lists, and its logs as one archive; leads only
afa/linuxlive.py  our own script's stream read back: processes, connections, modules, SUID programs; leads only
afa/linuxmem.py   the memory checks for Linux: code without a file, changed code, what is not judged; leads only
afa/macdata.py    where a Mac's programs came from: profiles, marks of downloads, and the two lists that are asked for
afa/macos.py      our own macOS script's stream read back: programs, signatures, launchd, the unified log; leads only
afa/bothends.py   logins with a Linux server at one end, held against the other end's records; never a pivot
afa/linuxaudit.py the Linux audit log: logins, programs that ran, watching switched off; leads only
afa/linuxhost.py  who is logged in, containers by name and their rights, changed programs of packages; leads and facts
afa/further.py    which hosts to collect once more, because their logs were read only from after the attack there
afa/targets.py    which hosts to collect next, from the case's own records; places to look, never pivots
afa/engagement.py intake answers, the first plan, evidence requests, exclusions; afa/runbooks/*.md are the customer's pages
afa/casebook.py   the findings register: findings and leads per machine, reviews, sign-off
afa/advice.py     containment steps tied to findings; afa/blocklist.py: block, hold with a reason, search
afa/casereport.py the readout and the report as blocks; afa/document.py writes Word, PDF, HTML and text, standard library only
afa/engage_cli.py the `afa engage` commands
afa/hostcheck.py  the light checks read back: hit, clean in what was read, or not reached
afa/nameservers.py  a DHCP server's leases and a DNS server's queries: who held an address then, who asked for a name
afa/hunting.py    hunting without an indicator: timing, amounts, spread, one-off commands; leads only
afa/serverhunt.py hunting on Macs and Linux servers, each against its own kind; leads only
afa/stacking.py   frequency stacking: what only one or two hosts of a role have, as leads
afa/brief.py      grounded executive incident brief (deterministic, or model-written from tool facts)
afa/providers.py  offline planner · case offline planner · local Ollama agent loop · gated cloud provider
afa/egress.py     the air-gap guard (loopback allowed; remote refused unless AFA_ALLOW_EGRESS=1)
afa/report.py     terminal output + standalone HTML investigation report
afa/gui.py        local FastAPI web console (binds 127.0.0.1, no egress) + static/index.html SPA;
                  one host (--package) or a case (--packages: campaign view, the Network graph
                  screen /api/graph, and each host's pages)
afa/memory_line.py what the console may collect from one host, and the line to do it by hand
afa/collecting.py the console's Collect memory button: guards, start, progress, result
afa/gate.py       who may press anything in the console; afa/work.py: what takes longer than a click
afa/opening.py    the start page: what lies in a folder, opening it, what was opened lately
afa/console_map.py  every command, its page, and what the page does not do yet
afa/adding.py     evidence joins an open case; afa/results.py: every result as files, for page and command alike
afa/usbkit.py     a USB drive for hosts without WinRM: written, and what comes back taken
afa/start.py      behind Start-AFA.cmd, Start-AFA.command and start-afa.sh: finds what is missing, starts the console
afa/cli.py        Typer CLI entrypoint (see commands below)

artifacts/                 synthetic Windows evidence (registry.json + events.jsonl); all IPs are RFC 5737
examples/sample-collection/ a worked live-triaged package (host WEB-03), Python-generated
examples/sample-case/      a three-host case (web-01 -PsExec-> db-02 -WinRM-> dc-01, reusing the CORP
                           domain account svc_backup, web-01's clock 1h 00m 07s ahead and read 365 days back as
                           a first host, with its own log beginning 14 days before the attack, dc-01 a busy
                           DC with capped 4624 coverage, one blocked attempt at dc-01; web-01 and db-02
                           ran Sysmon, dc-01 did not), from make_sample_case.py
examples/sample-fleet/     eight quiet hosts with one planted outlier for stacking, and nine plants with their twins for hunting, from make_sample_fleet.py
examples/sample-velociraptor/  a synthetic Velociraptor collection for the sample case's db-02, from make_sample_journal.py
examples/sample-esxi/      made-up logs of one ESXi host for the sample case, from make_sample_esxi.py
examples/sample-servers/   eight made-up Linux servers and six Macs for the hunt on them, from make_sample_servers.py
examples/synthetic_files.py  writers for synthetic hives and ESE databases (tests, sample data)
docs/field-guides/         one page per release: each artifact, what it proves, how to check it by hand
examples/sample-iocs.txt   a worked intel / IOC list for the sweep over examples/sample-case
tests/test_afa.py          the suite (test_execution.py: execution and source states; test_privesc.py: escalation, Kerberos; test_backhalf.py: toolkit, exfiltration, encryption, ranking; test_stacking.py: stacking; test_lab.py: the lab checker; test_memory.py: Volatility output; test_live_memory.py: the live memory tier; test_calibration.py: a clean host reads as one; test_journal.py: the change journal; test_vpn.py: VPN logs; test_esxi.py: ESXi host logs; test_process_memory.py: reading process memory, LSA packages; test_linux.py: Linux hosts; test_linux_collector.py: our own Linux script and its reader; test_linux_memory.py: the memory checks for Linux; test_linux_clock.py: a Linux server's clock; test_both_ends.py: logins that both ends recorded; test_linux_capture.py: a memory image of a Linux host; test_linux_sources.py: the audit log, the messages log, sessions, containers and packages of a Linux host; test_overssh.py: the same over a real SSH server; test_servers.py: servers in a case, alone and beside Windows; test_serverruns.py: the page for servers, its fence and its trail; test_macos.py: our own macOS script and its reader; test_macdata.py: profiles, downloads and permissions of a Mac; test_esxi_collector.py: our own ESXi script; test_lsass.py: was LSASS dumped; test_volatile.py: what a reboot erases; test_hunting.py: hunting without an indicator; test_serverhunt.py: hunting on Macs and Linux servers; test_targets.py: which hosts to collect next; test_sweep.py: the light check, the scope and the loop; test_nameservers.py: DHCP and DNS server logs; test_capture.py: capturing memory; test_vcenter.py: vCenter Server; test_vcapi.py: collecting from it, against a made-up server and vcsim; test_start_page.py: starting without a command, who may press; test_runs_and_answerer.py: what runs, stopping it, who answers; test_collecting_more.py: several hosts, every choice, a memory image, Stop; test_add_evidence.py: evidence into an open case; test_engage_pages.py: the engagement and the reports from the pages, a whole case with the mouse; test_usb_kit.py: the USB drive; test_joined.py: several collections of one host; test_further.py: which hosts are collected once more; test_engagement.py: scope, plan, requests, runbooks, documents; test_casebook.py: findings, reviews, advice, block list, report; test_console_menu.py: the menu's folds, many hosts, titles, keys and words)
tests/lab/                 the owner's lab check: harmless activity script and checker (docs/lab-check.md)
tests/collector_functions.ps1  the collector's event-parsing functions, run under PowerShell vs mock events
tests/live_memory_functions.ps1  the live memory tier against a stand-in for Windows (every access right it asks for is recorded)
tests/process_memory_functions.ps1  reading process memory against a stand-in with made-up program files
tests/memory_capture_functions.ps1  capturing memory, against a stand-in for Windows
tests/sweep_functions.ps1      the scope and the matching of the sweep, with a made-up name service
tests/validate_live_package.py the analyzer's check of a package from a real live run (CI)
.github/workflows/collector-live.yml  runs the collector on a Windows PS 5.1 runner, then validates it
```

### Data flow

A **collection package** = normalized artifact JSON files (`events.json`, `registry.json`,
`processes.json`, `network.json`, `users.json`, `services.json`, `drivers.json` (collector 2.10+), `programs.json`, plus
`prefetch/shimcache/filesystem/browser/wmi/tasks.json`, a `sysmon.json` when the host ran Sysmon
(collector 2.4+), and a `coverage.json`, and with collector 2.9+ `file_scan.json`, `transfer_tools.json`, with 2.14+ `journal.json`, and a `raw/`
folder of copied files, with 2.15+ `volatile.json`, and a `live_memory.json` and `process_memory.json` when those were asked for) plus a
`manifest.json` carrying chain-of-custody (case id, operator, host, collector version, time),
the host's measured `clock` offset (collector 2.2+), the host's domain membership and the
`collection` record of who collected from where (collector 2.3+), and a SHA-256 per file.
`afa/package.py` recomputes every hash and **refuses to analyze a package whose hashes
don't match the manifest** — verify is a gate, not a formality.

### The three modes (`afa/providers.py`)

| Mode | Driver | Egress |
| --- | --- | --- |
| `offline` (default) | deterministic intent router over the tools | none |
| `local` | local model via Ollama on loopback | none |
| `cloud` | remote API | **refused unless `AFA_ALLOW_EGRESS=1`** |

The air-gap is structural, not documentation: `afa/egress.py`'s `assert_local()` raises
`EgressBlocked` on any remote URL unless egress is explicitly enabled. Don't weaken this guard.

### CLI commands (`afa/cli.py`)

`ask` · `repl` · `report` · `attack` · `brief` · `rootcause` · `verify` · `gui` · `tools`, and for a
multi-host case: `case` · `case-ask` · `case-repl` · `case-tools` · `sweep` · `checks` · `stack` · `targets` · `hunt` (one host too) · `gui --packages`. The
evidence register: `intake` · `register-verify`. An existing Volatility 3 run: `memory`. The change journal (the package's own, or a Velociraptor collection): `journal`. VPN logs: `vpn`. ESXi host logs: `esxi`. Linux hosts: `linux`, and `collect-linux`, `collect-macos` and `collect-esxi` over SSH. vCenter Server: `vcenter`, and `collect-vcenter`. The engagement: `engage` and its own commands.
Most analysis commands accept `--package <dir|zip>`, or `--evidence` / `--events` / `--registry`
to point at your own exports. The case commands take `--packages <dir|glob>`; `case-ask`/`case-repl`
run `--mode offline` (default) or `--mode local`, and refuse cloud. `gui` binds `127.0.0.1:8420` by default.

```bash
python -m afa.cli verify    examples/sample-collection
python -m afa.cli rootcause --package examples/sample-collection
python -m afa.cli gui       --package examples/sample-collection   # http://127.0.0.1:8420
python -m afa.cli case      --packages examples/sample-case --out campaign.html
python -m afa.cli case-ask  "Where else does 203.0.113.45 appear?" --packages examples/sample-case
python -m afa.cli sweep     --packages examples/sample-case   # fleet sweep, seeded from the analysis's own IOCs
python -m afa.cli sweep     --packages examples/sample-case --iocs examples/sample-iocs.txt  # + analyst intel
python -m afa.cli stack     --packages examples/sample-fleet  # what only one or two hosts have
python -m afa.cli targets   --packages examples/sample-case   # machines the records name that have no package
python -m afa.cli hunt      --packages examples/sample-fleet  # what stands out by timing, amounts or a one-off command
python -m afa.cli gui       --packages examples/sample-case            # campaign view in the console
```

## Tests

Setup and run (Windows / PowerShell shown; adapt the activate path on other OSes):

```bash
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
```

Run the suite:

```bash
pytest -q
```

Current status: **3357 tests pass** with PowerShell and Playwright installed; without them the tests that need them are skipped. Across hosts, the suite proves the case is custody-checked per
package, the attack path / shared indicators / timeline / rollup carry per-host provenance, every
invariant in "The same rule across hosts", "How each hop was made", "Busy hosts and coverage",
"Sysmon when present" and "Clocks and time" holds (including a 4648 that never becomes a pivot and
the pairs exposing stripped clock skew; a remote 4698, DCOM and the RDP source side each read from
their evidence and quiet without it; an account named local or domain only from its own domain
field; a busy host's logon coverage reported back to the time it is complete to; every Sysmon
resolver firing on its real event and silent on a host without Sysmon, sysmon.json custody-checked,
and the PsExec pipe attributed to the pivot target), the console serves the campaign and each host's
pages offline, and case questions are answered only from the case tools with no network calls. The
IOC sweep runs across every host and proves the planted indicators hit the right hosts (including one
that appears only in Sysmon) while the clean indicators miss; and that the analysis-seeded sweep
gathers the analysis's own C2/hash/account with their origin, shows a single-host finding spreading
across the fleet, merges analyst intel without losing that origin, and runs from the CLI
(analysis-seeded by default). The console's Network graph (`/api/graph`) is proven grounded too: no
edge dangles, the attack path is the host-to-host backbone, and a shared C2 connects the whole fleet.
The collector's event-parsing functions are also run under PowerShell against mock events
(`tests/collector_functions.ps1`, skipped when no PowerShell is present). On a single host, it proves the tools find the real persistence/USB/C2/
scheduled-task/account/anti-forensic artifacts (and stay quiet on absent ones); that the
Detection-Depth detectors catch LOLBin abuse, base64-decoded/obfuscated commands, anomalous
process lineage, deepened anti-forensics (VSS/USN/timestomp) and deleted $MFT records — each
grounded, mapped to ATT&CK, and silent on a clean host; that every mapped
ATT&CK technique is evidence-backed; that ingest normalizes Get-WinEvent JSON, CSV, and `.reg`;
that a package loads and that tampering with any file fails the custody check and blocks analysis;
that root-cause reconstructs the kill-chain in order, extracts the right IOCs, and holds the
correct confidence (dropping to low when nothing malicious is present); that the agent loop chains
tools and assembles a grounded answer under a scripted model; that the egress guard blocks remote
URLs by default; and that every offline answer is grounded in ≥1 tool call.

If you change anything, `pytest -q` must stay green. If you add a tool, an ATT&CK rule, or a
normalizer, add the test that proves it finds the real artifact **and** stays quiet on its absence.

## Conventions & gotchas

- **Time zone names** need a database that Windows does not have, so `tzdata` (Apache-2.0, data only) is a dependency there. Without it a name is refused with a message, never guessed.
- **Python ≥ 3.10** (`pyproject.toml`). The same quote inside an f-string's braces needs 3.12: it broke `vpn.py` on 3.10 once, and the runner's 3.12 does not show it. Validated locally on 3.14.
- The collector is **read-only toward the evidence** and does **live triage, not disk imaging**. Keep it that way: it must only read OS-native facilities, write to its output folder, and on a remote target write nothing but the one guarded raw-log staging folder described above, unless `-CaptureMemory` was asked for (removed after a verified copy; `-NoRawLogs` for none at all). The clock measurement reads the target's clock (WinRM) or sends one SNTP query (`-TimeReference`); it never sets a clock.
- **PowerShell `switch` trap (fixed):** inside `switch ($eid) { ... }`, `$_` is the switch value (the event id), not the event. Event parsing now lives in the `ConvertTo-AfaEvent` function, which reads the event through `$evt` and its `Get-EventDataMap` table; `TestCollector.test_reads_the_event_not_the_switch_value` and `tests/collector_functions.ps1` guard it. The collector runs end to end on a Windows PowerShell 5.1 runner in CI (`.github/workflows/collector-live.yml`); a fanned-out run across separate lab hosts is the remaining field check.
- **Writing JSON arrays:** `ConvertTo-Json` of an empty list writes nothing and of a one-item list writes a bare object, so `Write-Package` always calls `ConvertTo-Json -InputObject @(...)` on a filtered array. A regression here makes `events.json` an object the loader can't read. `tests/collector_functions.ps1` guards the empty/one/many cases.
- **Encoding boundary (fixed):** Windows PowerShell 5.1's `Out-File -Encoding utf8` writes a UTF-8
  **BOM**, so the collector writes with `[System.IO.File]::WriteAllText` and a BOM-less `UTF8Encoding`.
  `afa/package.py`, `afa/normalize.py` and `afa/loader.py` all read with `utf-8-sig`, so BOM
  packages load and verify (`TestBomTolerance`) too. Don't regress any loader back to a plain `read_text()`.
- **Terminal output is literal text:** `report.render_terminal` prints answers as `rich.text.Text`,
  never as Rich markup. Answers quote attacker-controlled strings; markup parsing used to delete any
  `[lowercase ...]` span (the decoded-command intent labels) and would let a crafted string restyle
  the analyst's terminal.
- Synthetic artifacts only; all addresses are RFC 5737 documentation ranges. Don't introduce real IOCs.
- No build step, no external/CDN assets in the GUI or the HTML reports — they must run on an isolated host with zero egress.
- **Theme:** the console and both HTML reports default to a light, warm palette with dark text; the console keeps the original dark palette behind its theme switch. Every colour lives in the palette variables (`:root` / `[data-theme="dark"]` in `static/index.html`): add a variable, not a literal colour. The owner wants these colours kept (2026-12-23): `tests/test_console_look.py` pins them.
- **How a page of the console is built:** a real title (`<header class="vhead"><h1>`), the numbers that matter as tiles (`tileRow`), one conclusion set large at most (`callout lead`), everything else in normal text. Monospace is for times, IDs, paths and records. No em dash on a screen. A new page goes into `CAMP_NAV` or `NAV_GROUPS` under the group where a reader would look for it, and it has to work at the width of a phone. **Its title is its menu entry, word for word**: `tests/test_console_menu.py` opens every page and compares.
- **The menu** (owner's decision, 2026-12-31). Its groups fold (`navGroup`), and what a reader folded stays so (`afa-nav` in the browser's storage). The group of the open page is always unfolded, and that is never kept. At first only Case and Hosts are open in a case, and Analysis on a host: the whole menu has to be in view at 1366 by 768 with up to six hosts (a low screen sets it closer), and a test measures it. More than `HOSTCAP` hosts show the first ones in triage order, a search box and a button for all; never a longer list. The first key on a page reaches "Skip to page", and the open entry carries `aria-current`.
- **The words on a screen are those of incident response** (owner's decision, 2026-12-31): host (never machine, except a virtual machine), patient zero, compromised, IOC, IOC sweep, IOC blocklist, hold for review, hunt-only IOCs, response actions, containment, eradication, recovery, isolate (a host), block (an indicator), disable, reset and revoke (an account), true positive, false positive, triage, clock skew, limitations, authorized scope, scope of compromise, intake questionnaire, lookback period. **"Scope" never stands alone on a screen** (owner's question, 2027-01-01): the authorized scope is what the customer allows to be contacted and is known in the first call, the scope of compromise is what the investigation finds out. The engine's names stay (`scope.json`, `-Scope`, `afa engage scope`, `out_of_scope`). Contain, isolate and quarantine are three things: never one for another. The engine's own keys stay as they are (`entry`, `reached`, `hold`); `TAGWORD` and the headings translate them. Every step of `advice.py` names its `phase`, which never changes the order by timing. The customer's pages in `afa/runbooks` keep everyday words. A sentence that code matches (`complete._searched`) is read in its old form too. **That holds inside a page as well**: a chip, a column head and a state word say what an analyst would say (complete, truncated, lookback period, collected, access denied, IOC match, undetermined, insufficient data, true positive), never the tool's own shorthand. `SHORTHAND` in `tests/test_console_menu.py` lists labels that were replaced, and the test reads every page for them: a label that had to be explained goes on that list. The engine's state keys stay (`read`, `capped`, `thin`, `unsure`); `SRCWORD` and the pages translate them.
- **The console starts a collection only at the push of its button** (owner's decision, 2026-12-23). `gate.py` and `collecting.py` say what guards it, and every guard has a test: the request comes from the loopback address to a loopback name, with the token of this start; the machine and the case ID come from the package through `memory_line.py` and never from the request, and what else can be chosen is a number or a switch that `chosen()` checks; the engagement's exclusions are read again at each press; one run at a time; the machine that answers has to carry the name that was asked for. Values go to `Invoke-AfaConsoleRun.ps1` in a file and are splatted, so never build a command line from them. The password stays in the collector's window. Windows PowerShell is started without the caller's `PSModulePath`: from PowerShell 7 it would fail to load its own modules. Everything else the console will start (plan, v3.2 to v3.6) goes through the same guards in one module. No page has a field for a password, and no page ends in a line to copy.
- **What is open is one `View`** (`gui.py`) and it never changes: opening or adding something makes a new one. The page sends `X-AFA-Opened` with every question, and `_view()` gives no answer to a page of what was open before. A new route takes its view from `_view`, `_need_case` or `_press`, never from anywhere else.
- **Every request that starts, writes, opens or lists goes through `gate.py`** (`_press`). `tests/test_start_page.py` takes the POST routes from the app and tries each without the token, from another origin, name and computer, and under `--view-only`. What takes longer than a click goes through `work.py`.
- **A machine's memory (`image` in `adding.py`)** is looked at by name and size only, hashed into the register with `SECRET` in its note, and never opened, copied or put into the case.
- **Adding evidence (`adding.py`) goes in one order:** register, check, read, then `sources.json`. `sources.json` is written only from what is open and only when it still names the same (`_still`), because it is written whole. What cannot be used stays in the register, does not settle its request and changes nothing. A host that drops out on the way stops the addition.
- **A web report is measured, not only written.** `tests/test_report_layout.py` opens each one in a browser on a laptop and a phone and fails on text that is squeezed or runs out of its box. In a row, the record stands under the text and never beside it. Look at a new or changed report before you merge it.
- **Results are written by `results.py`** for the page and the command alike. Nothing is replaced without `replace`, and all files of one result move or none. A result is shown with `Content-Security-Policy: sandbox`, never with the console's rights.
- **A review carries the digest and a sign-off the `state` that was on the screen.** Both are compared under `register.LOCK`. Hash files outside that lock.
- **`afa/console_map.py` names every command and its page.** A new command without a row there fails a test. Change a row's state in the change that builds the page.
- **What the button may ask the collector for** is `NUMBERS` and `SWITCHES` in `collecting.py`, with the collector's own limits (a test compares them). Several hosts go in one run; each goes through `asked_host` and its exclusion by itself, and one without a package is named with the reason, never missing. A memory image is only of this computer and is never stopped half way.
- **The USB drive (`usbkit.py`, `collector/Invoke-AfaUsbRun.ps1`)** contacts nothing. The exclusions go with it and are held against the computer's own names and addresses there; what cannot be read or told stops the run. `collector/afa-usb-run.sh` is the same for Macs and Linux servers: its rules and those of `Invoke-AfaUsbRun.ps1` are held against one list of cases in `test_usb_kit.py`, so a new rule goes into both. A search domain can stop a run and never settles a doubt. The `.afa` files come with a `.sha256` and are taken only when `overssh._trouble` has nothing to say. A folder on a drive is never written over. What comes back is copied, hashed again and added through `adding.py`.
- **Stop asks and does not kill.** The console writes a `stop` file. The collector (`-StopFile`) then gives up the unfinished hosts and removes its staging folders there. Closing its window would leave them.
- **A local model is asked without the environment's proxy** (`providers._straight`). A proxy that is set for every address would get the evidence. Nor is a redirect followed, and a model that Ollama only passes on to its cloud is refused (`_tags`). The page can choose between the fixed rules and a model on this computer, and never the cloud.
- **Getting around the console:** the bar with the way back ("Case overview", "Host overview", "Engagement status" or "Start page") stands outside the sidebar and `#main`, so no scrolling and no redrawing can take the way back out of view. Every page opened goes through `show()`, which makes it a step the browser's Back button undoes; `openAddress()` is the one place that turns an address into a page. No page may be wider than a phone: a phone zooms out then, and taps land on the wrong thing. `tests/test_console_navigation.py` checks this in a real browser where Playwright is installed and skips it elsewhere, so run it with Playwright before changing the layout.
