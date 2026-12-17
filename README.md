# Air-Gapped Forensic Analyst

**A local-LLM DFIR analyst that triages a live host, reconstructs the attack chain, and determines a root cause — without the evidence ever leaving the box, and without the model being allowed to make things up.**

Forensics teams want to point an LLM at their artifacts: "how did the attacker persist?", "build me a timeline", "is there evidence of this IP?". Two things stop them. First, forensic data is among the most sensitive data an organization holds — it cannot be pasted into a third-party API. Second, language models *hallucinate*, and a confident-but-wrong answer in an investigation is worse than no answer.

This tool answers both objections directly:

1. **The evidence never leaves the host.** The intended mode runs against a **local** model (via [Ollama](https://ollama.com)) on `localhost`. Egress to any remote API is blocked by default and enforced structurally — the cloud provider literally cannot be constructed unless you opt in with an environment variable and accept a printed warning.

2. **The model can't hallucinate the facts.** It doesn't read raw bytes and guess. It investigates by calling a belt of **deterministic forensic tools** (registry queries, event-log search, USB history, anti-forensics detection, cross-artifact indicator lookup). Every claim in an answer is traceable to a tool result, shown as provenance. The model orchestrates; the evidence decides.

That second point is the same spine as the rest of this portfolio: keep human-checkable ground truth under the AI, so machine speed never costs you trust.

![An air-gapped investigation with full provenance](examples/report_preview.png)

## The interface

The whole product runs as a local web app — `afa gui` binds to `127.0.0.1`, serves a single-page console, and exposes the same deterministic engine over JSON. No build step, no external assets, no font CDN: it works on an isolated host with zero egress, which is the point. Open it and the root cause, the attack chain, the ATT&CK matrix, every artifact table, and a grounded question box are one click apart.

```bash
pip install -r requirements.txt
python -m afa.cli gui --package examples/sample-collection   # then open http://127.0.0.1:8420
```

![The local analyst console — root cause, attack chain, IOCs, custody](examples/gui_overview.png)

You can ask it questions and it answers from the tools, showing exactly which ones — provenance, not vibes:

![Asking the analyst, with grounding shown](examples/gui_ask.png)

## How it collects: live triage, not disk imaging

A tool that only analyzes evidence you already exported is dead-box forensics — it doesn't scale to an incident across dozens of live hosts. So collection is a first-class stage. The product is three separable parts:

```
COLLECT                      PACKAGE                         ANALYZE
read-only live triage   ->   normalized artifacts +     ->   tools · ATT&CK · brief
(PowerShell, on host)        manifest w/ SHA-256 +           (this Python package)
fleet via WinRM              chain-of-custody
```

`collector/Invoke-AfaCollect.ps1` runs on a live Windows host (from USB, PsExec, or WinRM) and gathers the high-value triage artifacts in minutes — processes with command lines, network connections joined to owning processes, autoruns/services/scheduled-tasks, local users and admins, USB history, recent security/system/PowerShell events, **WMI event-subscription persistence, prefetch execution evidence, a file-system timeline of user-writable locations, and browser downloads**. It is **strictly read-only** and **never images the disk** — this is the KAPE-targets / Velociraptor model that actually scales. It writes a **collection package**: normalized artifact files plus a `manifest.json` carrying chain-of-custody (case id, operator, host, collector version, time) and a SHA-256 for every file. For a fleet, `-ComputerName host1,host2` fans the same collection out over WinRM.

```powershell
# one host, fast triage profile
.\collector\Invoke-AfaCollect.ps1 -Profile quick -Operator "T.Nelson" -CaseId IR-2026-014
# a fleet, over WinRM
.\collector\Invoke-AfaCollect.ps1 -ComputerName web-01,db-02 -CaseId IR-2026-014
```

The collector is **agentless** — nothing is installed on the target. `-ComputerName` runs the same read-only scriptblock on each host over WinRM (`Invoke-Command`) and writes a separate sealed package per host (`IR-..._<host>_<stamp>.zip`). Remote collection needs WinRM / PowerShell Remoting enabled on the targets and an account with **local administrator** there (elevation is required to read the Security log); it runs in your current Kerberos/NTLM context, and WinRM over HTTPS keeps artifacts encrypted in transit. Each host's package is verified on its own, then analyzed on its own or together with the others as one case (see [Cross-host correlation](#cross-host-correlation-one-case-many-hosts)).

Then verify custody and analyze — the analyzer refuses to touch a package whose hashes don't match the manifest:

```bash
python -m afa.cli verify  examples/sample-collection      # chain-of-custody + integrity
python -m afa.cli attack  --package examples/sample-collection
python -m afa.cli brief   --package examples/sample-collection
python -m afa.cli report  --package examples/sample-collection --out case.html
```

A worked package (a live-triaged host, `WEB-03`) ships in `examples/sample-collection/`, so the whole collect → verify → analyze flow runs end-to-end with no endpoint. The ATT&CK mapper draws on the live process and network artifacts too — e.g. C2 is detected from an established connection to a public IP, and masquerading from a process running out of `C:\Users\Public`.

![A full investigation built from a live-collected package](examples/rootcause_report.png)

## Root-cause analysis

Collecting artifacts is table stakes; the job is figuring out *what happened*. Given a package, the analyst reconstructs the attack chain and **determines the most likely root cause** — with a stated confidence and an honest list of what's missing. The reasoning is rule-based correlation over the deterministic tools (process ancestry, timeline, ATT&CK, network, accounts), so every conclusion traces back to a collected artifact.

```bash
python -m afa.cli rootcause --package examples/sample-collection
```

It infers the initial-access vector from process ancestry (e.g. `powershell.exe` spawned by `explorer.exe` → interactive session, likely phishing or hands-on-keyboard — *medium* confidence, because no email/proxy telemetry was in the collection to confirm it), lays out the kill-chain phase by phase, extracts the IOCs an investigator pivots on (C2, hashes, dropped binaries, attacker accounts), and states the gaps that would raise confidence ($MFT timeline, proxy logs, the cleared event log). It is deliberately not overconfident — naming a root cause it can't fully support would be the exact failure this project exists to prevent.

![Root cause, attack chain, IOCs, and honest gaps](examples/rootcause_section.png)

## Cross-host correlation: one case, many hosts

An intrusion rarely stays on one machine. Collect each host with the same collector, put the packages in one folder, and analyze them together as a case:

```bash
python -m afa.cli case --packages examples/sample-case --out campaign.html
```

Every package is custody-checked first. A package that fails is rejected and named, never silently analyzed. Then the case is correlated, entirely locally and with no model involved:

- **Attack path.** Successful logons (4624) whose source resolves to another host in the case become directed edges. The path is walked forward in time from the entry host, and a logon only counts as a pivot if its source host was already compromised when it happened.
- **Entry host.** The host with the earliest malicious activity, traced back through any earlier logon that explains how it was reached. The trace stops when a host's own evidence already explains its compromise: a browser download that ran, a malicious document, web-app exploitation.
- **Shared indicators.** The same corroborated C2 address, the same file hash in a user-writable path, or the same attacker-relevant account on two or more hosts.
- **Unified timeline.** Every host's events in one time order, each tagged with its host and package.
- **ATT&CK rollup.** Techniques across the case, de-duplicated and attributed to the hosts they were seen on.

On the bundled three-host sample:

```
CROSS-HOST CORRELATION — case IR-2026-045  ·  3 host(s)

Campaign entry was WEB-01; the intrusion then pivoted WEB-01 -> DB-02 -> DC-01 via Network logons reusing account 'svc_backup'. Most likely root cause: a malicious executable (svchost.exe) downloaded through the web browser (http://cdn.example-update.test/svchost.exe) at 2026-05-02T09:10:00Z, then executed on the host. The dropper was first written to disk at 2026-05-02T09:10:05Z.  [confidence: high]

Attack path:
  * entry: WEB-01  2026-05-02T09:10:00Z
  -> WEB-01 -> DB-02  2026-05-02T09:30:00Z  [Network logon as svc_backup]
  -> DB-02 -> DC-01  2026-05-02T09:50:00Z  [Network logon as svc_backup]

Shared-indicator links:
  DB-02 <-> DC-01  (account, c2, hash: 203.0.113.45, A94A8FE5CCB19BA61C4C0873D391E987982FBBD3, svc_backup)
  DB-02 <-> WEB-01  (account, c2, hash: 203.0.113.45, A94A8FE5CCB19BA61C4C0873D391E987982FBBD3, svc_backup)
  DC-01 <-> WEB-01  (account, c2, hash: 203.0.113.45, A94A8FE5CCB19BA61C4C0873D391E987982FBBD3, svc_backup)

ATT&CK rollup: 13 techniques across 5 tactics
Unified timeline: 12 events across 3 hosts
```

`--out` writes a self-contained campaign report: the host graph, the attack path, shared indicators, the unified timeline, the ATT&CK rollup and chain of custody, with no external assets.

**It never claims more than the evidence shows.** Cross-host correlation is where a confident tool goes wrong, so these rules are enforced in the code and covered by tests:

- A failed logon (4625) is an attempt, not a pivot. Failed attempts are listed separately and never enter the attack path.
- A fan-out (WEB-01 to DB-02, and WEB-01 to DC-01) is never written as a chain. "WEB-01 -> DB-02 -> DC-01" would assert a DB-02 to DC-01 pivot that never happened.
- Built-in and computer accounts (SYSTEM, ANONYMOUS LOGON, names ending in `$`) never become pivots or shared indicators. They authenticate between machines all day.
- A shared account on its own keeps confidence low. One admin account on two servers can be ordinary administration; it takes a shared C2 address or file hash to call it one campaign.
- A successful logon that happened before its source host was compromised is listed for review, not drawn as attacker movement.
- A compromised host that the attack path never reaches is flagged as a possible second entry point, and campaign confidence drops to medium.

### Ask questions across the whole case

The grounding contract holds across hosts. `case-ask` sends a question to seven deterministic case tools and answers only from what they return, with the tool calls shown as provenance:

```bash
python -m afa.cli case-ask "Where else does A94A8FE5CCB19BA61C4C0873D391E987982FBBD3 appear?" --packages examples/sample-case
python -m afa.cli case-repl --packages examples/sample-case                                  # interactive
python -m afa.cli case-repl --packages examples/sample-case --mode local --model llama3.1   # local model
```

```
╭─ What happened on DC-01? ────────────────────────────────────────────────────────────────────────╮
│ DC-01 on its own: Most likely root cause: an unknown initial-access vector. The earliest         │
│ malicious activity was svchost.exe at 2026-05-02T09:51:00Z. (confidence: low). Across the case,  │
│ DC-01 was reached from DB-02 at 2026-05-02T09:50:00Z (Network logon as svc_backup). ATT&CK       │
│ phases seen: Code execution (2026-05-02T10:00:00Z); Persistence established                      │
│ (2026-05-02T09:55:00Z); Defense evasion (2026-05-02T09:51:00Z); Command-and-control. IOCs:       │
│ file_hashes: A94A8FE5CCB19BA61C4C0873D391E987982FBBD3; suspicious_paths:                         │
│ C:\Users\Public\svchost.exe; accounts: svc_backup2; c2: 203.0.113.45:443.                        │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
  provenance — every fact above came from these tool calls:
   case_host_findings(host=DC-01) -> 4 result(s)
  provider: offline-planner   air-gapped (no egress)
```

On its own, DC-01's evidence can't say how the attacker got in. The case can, and the answer says so.

The case tools are `case_overview`, `case_lateral_movement`, `case_shared_indicators`, `case_find_indicator`, `case_timeline`, `case_attack` and `case_host_findings`. `case_find_indicator` lists every host and artifact where an IP, hash, file name, account or URL appears, ordered by when it first appeared on each host. File-system times are shown per hit but never used for that ordering, because they can be timestomped. With `--mode local`, a local model gets the same seven tools through the same agent loop. Cloud mode isn't offered for a case: cross-host questions stay on the host.

## MITRE ATT&CK mapping

The agent doesn't just answer questions — it maps the whole incident to MITRE ATT&CK, deterministically and with provenance. Each technique is detected by a rule that returns the concrete evidence supporting it, so nothing is asserted without a trail back to an event or registry row. This runs with no model at all:

```bash
python -m afa.cli attack                       # prints the technique table
python -m afa.cli attack --out attack.html      # ATT&CK matrix as HTML
```

On the bundled artifacts it surfaces 13 techniques across 6 tactics: PowerShell execution, Run-key, service and scheduled-task persistence, local-account creation, masquerading, rundll32 proxying, Defender tampering, log clearing, encoded and obfuscated commands, web-protocol C2, and USB exfiltration. On the live-triaged sample package (`--package examples/sample-collection`, host WEB-03) it surfaces 22 techniques across 7 tactics, adding ingress tool transfer, user execution of a downloaded file, WMI-subscription persistence, a web shell, shadow-copy deletion and timestomping:

![MITRE ATT&CK coverage, every cell backed by evidence](examples/attack_matrix.png)

## Quickstart (zero setup, no model, no network)

```bash
pip install -r requirements.txt
python -m afa.cli ask "How did the attacker establish persistence?"
python -m afa.cli report --out report.html        # full HTML investigation
```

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
python -m afa.cli attack \
  --events  events.json   \   # Get-WinEvent | ConvertTo-Json, CSV, or JSONL
  --registry hive.reg          # reg export (.reg) or JSON
```

Supported on ingest: `Get-WinEvent ... | ConvertTo-Json` output, flexible CSV (Sysmon/SIEM column names), native JSON/JSONL for events; `.reg` text exports or JSON for the registry. The deeper sources ingest the exports analysts already have — `--prefetch` (PECmd), `--shimcache` (AppCompatCacheParser / Amcache), `--mft` (MFTECmd), `--browser` (BrowsingHistoryView), and `--wmi` — each auto-detecting JSON/JSONL/CSV by its columns. Worked examples live in `examples/sample-exports/`. The normalizer maps process names, command lines, timestamps (including PowerShell's `/Date(...)/`), and registry categories into the schema the tools expect.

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
afa/package.py    load collection packages + verify chain-of-custody (SHA-256)
afa/rootcause.py  attack-chain reconstruction + root-cause determination + IOCs
afa/correlate.py  cross-host correlation: a set of packages -> one campaign
afa/case_tools.py the case-level tool belt for grounded questions across hosts
afa/gui.py        local FastAPI web console (127.0.0.1, no egress) + static/ SPA
artifacts/        synthetic Windows evidence: registry.json + events.jsonl
afa/tools.py      the forensic tool belt — the deterministic oracle the agent must use
afa/normalize.py  ingest real exports (Get-WinEvent JSON, CSV, .reg) into the schema
afa/providers.py  offline planner · local Ollama agent loop · gated cloud provider
afa/brief.py      a grounded executive incident brief (deterministic, or model-written)
afa/egress.py     the air-gap guard (loopback allowed; remote opt-in + warned)
afa/report.py     terminal output + a standalone HTML investigation report
afa/cli.py        ask · repl · report · attack · brief · rootcause · verify · gui · tools
                  case · case-ask · case-repl · case-tools
```

The tools are the substance. They're plain functions over the parsed evidence, 26 of them: `list_autoruns`, `query_registry`, `usb_history`, `search_events`, `count_events`, `timeline`, `find_indicator`, `detect_antiforensics`, `process_tree`, `scheduled_tasks`, `account_changes`, `running_processes`, `network_connections`, `local_users`, `program_execution`, `powershell_activity`, `prefetch_execution`, `shimcache_entries`, `filesystem_timeline`, `browser_history`, `wmi_persistence`, `detect_lolbins`, `analyze_command_intent`, `detect_lineage_anomalies`, `detect_timestomping`, and `map_attack`. They're exposed to the model through the standard tool-calling schema (`afa tools` lists them). The seven case tools in `afa/case_tools.py` follow the same contract across hosts (`afa case-tools` lists them).

## Extending it

Add a tool by writing one deterministic function in `afa/tools.py` and registering it. Add an ATT&CK rule by appending to `ATTACK_RULES` with a matcher that returns its evidence. If you can't write a deterministic resolver for a question, that's a signal it's an analyst judgment call — not something to let the model assert.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite proves the tools find the real persistence, USB, C2, scheduled-task, account, and anti-forensic artifacts (and stay quiet on absent indicators); that every mapped ATT&CK technique is backed by evidence; that the ingest layer normalizes Get-WinEvent JSON, CSV, and `.reg` exports correctly; that a collection package loads and that tampering with any file fails the custody check (and blocks analysis); that root-cause analysis reconstructs the kill-chain in order, extracts the right IOCs, and stays at the correct confidence (including dropping to low when no malicious activity is present); that the agent loop chains tools and assembles a grounded answer when driven by a scripted model; that the egress guard blocks remote URLs by default and allows them only on opt-in; and that a full offline investigation is grounded — every answer built from at least one tool call.

Across hosts, it proves that a case is custody-checked package by package; that the attack path, shared indicators, unified timeline and ATT&CK rollup are rebuilt with per-host provenance; that each calibration rule above holds (failed logons, fan-outs, built-in accounts, shared-account-only cases, off-path logons, unreached footholds); and that cross-host questions are answered only from the case tools, with no network calls. 151 tests in all.

## What this is and isn't

It **is** a working pattern for private, on-host AI-assisted DFIR with provenance, a structural air-gap, and a real collect → verify → analyze pipeline. It does **live triage collection** of high-value volatile and persistence artifacts — deliberately *not* full disk imaging, which is the slow dead-box approach that doesn't scale.

Two honesty notes. The collector (`Invoke-AfaCollect.ps1`) is written to spec for a live Windows host and run there; the Python analysis pipeline — ingest, custody verification, the tools, ATT&CK mapping, the agent-loop orchestration, and the brief — is exercised end-to-end in CI, including against the sample collection package. And on coverage: the deeper sources the triage set used to omit — $MFT (file-system timeline), Amcache/Shimcache, prefetch, browser, and WMI persistence — are now first-class, each with its own normalizer, tool, and ATT&CK/root-cause integration. A few are collected in a deliberately read-only, no-heavy-parsing way and finished offline: prefetch and a user-writable-directory file-system timeline are captured live; full $MFT and Amcache/Shimcache are parsed offline (MFTECmd / AppCompatCacheParser) and ingested via `--mft` / `--shimcache`; live browser history DBs are locked by the running browser, so triage captures the Downloads folder and full history is ingested from a `--browser` export. The bundled artifacts remain synthetic (all addresses are RFC 5737 / RFC 2606 documentation ranges).

## Roadmap

Cross-host correlation shipped: the unified timeline, the host graph, the campaign root cause and ATT&CK rollup, and grounded questions across the whole case ([above](#cross-host-correlation-one-case-many-hosts)). The collector records the logon source (IP, workstation, logon type) on 4624/4625 events, which is what the directed attack path is built from. What's next:

- **Lateral movement beyond logons.** Corroborate each pivot with the admin-protocol connections between case hosts that the network artifacts already hold (SMB 445, RPC 135, WinRM 5985/5986, RDP 3389) and with service installs (7045). Add explicit-credential logons (4648) to the collector's Security event set, so the source side of a pivot is recorded too.
- **A campaign view in the local web console.** Today a case is a CLI summary, a question prompt and a self-contained HTML report; the console still opens one host at a time.
- **Clock skew across hosts.** Event timestamps are normalized to UTC at ingest, but a host whose clock drifted can still misorder the unified timeline. Record each host's clock offset at collection time and correct for it.
- **Kill-chain display order.** The single-host attack chain lists phases in ATT&CK order with each phase's earliest timestamp. Ordering them by real activity time, with backdated (timestomped) values labeled, is still open.

## License

MIT — see [LICENSE](LICENSE).
