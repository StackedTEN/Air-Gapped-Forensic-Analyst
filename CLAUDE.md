# CLAUDE.md

Guidance for working in this repo. Read the `README.md` for the product pitch; this file is the engineering contract.

## The core rule (non-negotiable)

**Every analytical claim must trace to a deterministic tool. No ungrounded assertions.**

This is the whole point of the project, not a style preference. The model orchestrates; the evidence decides. Concretely:

- The forensic facts come from the deterministic tool belt in `afa/tools.py` (plain functions over parsed evidence). The model — when one is used at all — only chooses which tools to call and composes prose from what they return. It never reads raw bytes and guesses.
- Every answer must be backed by at least one tool result, surfaced as provenance. A test (`tests/test_afa.py`) asserts that a full offline investigation is grounded — each answer built from ≥1 tool call. Don't break that invariant.
- ATT&CK techniques and root-cause conclusions are produced by **rules that return their supporting evidence** (`ATTACK_RULES` in `afa/tools.py`; correlation logic in `afa/rootcause.py`). A technique with no evidence row must not appear.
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

### Clocks and time (`afa/clock.py`, `afa/timeutil.py`)

- Timestamps are compared as instants (`timeutil.key/parse`), never as strings: real collections mix `…Z`, 7-digit fractions and local `-05:00` offsets. Don't reintroduce a string comparison of times anywhere that orders events.
- A case subtracts each host's measured offset (manifest `clock`) from every time that host recorded, in **whole seconds** (`timeutil.shift`): the sub-second digits stay as written because the timestomp check reads them, and the remainder goes into the stated tolerance. Events keep the original stamp in `ts_host`.
- A host without a measurement is used as recorded, and the case names it. Never estimate and apply an offset from evidence; the logon pairs only check the correction.
- A pivot whose time and its source's compromise sit inside the clocks' combined tolerance stays on the path with `order_uncertain`, and a note says the order is not established.
- Root-cause evidence that the first malicious process came from another machine (`root_cause_lateral`: PSEXESVC.exe, wsmprovhost.exe, WmiPrvSE.exe parents) never stops the entry walk-back.

### Kill-chain order (`afa/rootcause.py`)

- Phases are ordered by their earliest evidence time (`map_attack`'s `first_seen`), untimed phases last, ties in ATT&CK order. $SI times of files flagged by `detect_timestomping` are labeled in `backdated` and never date a phase.

## Architecture

Pipeline: **COLLECT → PACKAGE → ANALYZE**.

```
collector/Invoke-AfaCollect.ps1   read-only live triage collector (Windows, PowerShell)
                                  → writes a collection package (artifacts + manifest)

afa/package.py    load a collection package + verify chain-of-custody (SHA-256) before analysis
afa/loader.py     Evidence dataclass; load bundled/own evidence into the schema the tools expect
afa/normalize.py  ingest real exports (Get-WinEvent JSON, CSV, .reg) into that schema
afa/tools.py      the deterministic forensic tool belt — the oracle the agent must use; ATTACK_RULES
afa/rootcause.py  attack-chain reconstruction + root-cause determination + IOC extraction
afa/correlate.py  cross-host correlation: a SET of packages -> one campaign (attack path, shared
                  indicators, unified timeline, ATT&CK rollup, campaign root cause); open_case() -> Case
afa/lateral.py    each pivot's method from both ends (4648, 7045/4697, remote 4698, session
                  processes incl. DCOM, RDP client log, admin ports); local/domain account
                  (T1078.003/.002); source-side leads; never adds a pivot
afa/coverage.py   reads coverage.json: how far back each event ID was collected (busy hosts)
afa/clock.py      manifest clock -> per-host correction (whole seconds) + plain-English description
afa/timeutil.py   parse / order / shift timestamps by instant (mixed precision and zones)
afa/case_tools.py the case-level tool belt (9 tools) for grounded questions across every host
afa/brief.py      grounded executive incident brief (deterministic, or model-written from tool facts)
afa/providers.py  offline planner · case offline planner · local Ollama agent loop · gated cloud provider
afa/egress.py     the air-gap guard (loopback allowed; remote refused unless AFA_ALLOW_EGRESS=1)
afa/report.py     terminal output + standalone HTML investigation report
afa/gui.py        local FastAPI web console (binds 127.0.0.1, no egress) + static/index.html SPA;
                  one host (--package) or a case (--packages: campaign view + each host's pages)
afa/cli.py        Typer CLI entrypoint (see commands below)

artifacts/                 synthetic Windows evidence (registry.json + events.jsonl); all IPs are RFC 5737
examples/sample-collection/ a worked live-triaged package (host WEB-03), Python-generated
examples/sample-case/      a three-host case (web-01 -PsExec-> db-02 -WinRM-> dc-01, reusing the CORP
                           domain account svc_backup, web-01's clock 1h 00m 07s ahead, dc-01 a busy
                           DC with capped 4624 coverage, one blocked attempt at dc-01), from make_sample_case.py
tests/test_afa.py          the suite
tests/collector_functions.ps1  the collector's event-parsing functions, run under PowerShell vs mock events
tests/validate_live_package.py the analyzer's check of a package from a real live run (CI)
.github/workflows/collector-live.yml  runs the collector on a Windows PS 5.1 runner, then validates it
```

### Data flow

A **collection package** = normalized artifact JSON files (`events.json`, `registry.json`,
`processes.json`, `network.json`, `users.json`, `services.json`, `programs.json`, plus
`prefetch/shimcache/filesystem/browser/wmi/tasks.json` and a `coverage.json`) plus a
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
multi-host case: `case` · `case-ask` · `case-repl` · `case-tools` · `gui --packages`.
Most analysis commands accept `--package <dir|zip>`, or `--evidence` / `--events` / `--registry`
to point at your own exports. The case commands take `--packages <dir|glob>`; `case-ask`/`case-repl`
run `--mode offline` (default) or `--mode local`, and refuse cloud. `gui` binds `127.0.0.1:8420` by default.

```bash
python -m afa.cli verify    examples/sample-collection
python -m afa.cli rootcause --package examples/sample-collection
python -m afa.cli gui       --package examples/sample-collection   # http://127.0.0.1:8420
python -m afa.cli case      --packages examples/sample-case --out campaign.html
python -m afa.cli case-ask  "Where else does 203.0.113.45 appear?" --packages examples/sample-case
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

Current status: **218 tests pass**. Across hosts, the suite proves the case is custody-checked per
package, the attack path / shared indicators / timeline / rollup carry per-host provenance, every
invariant in "The same rule across hosts", "How each hop was made", "Busy hosts and coverage" and
"Clocks and time" holds (including a 4648 that never becomes a pivot and the pairs exposing stripped
clock skew; a remote 4698, DCOM and the RDP source side each read from their evidence and quiet
without it; an account named local or domain only from its own domain field; a busy host's logon
coverage reported back to the time it is complete to), the console serves the campaign and each host's
pages offline, and case questions are answered only from the case tools with no network calls. The
collector's event-parsing functions are also run under PowerShell against mock events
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

- **Python ≥ 3.10** (`pyproject.toml`). Validated locally on 3.14.
- The collector is **strictly read-only** and does **live triage, not disk imaging**. Keep it that way: it must only read OS-native facilities and write solely to its output folder. The clock measurement reads the target's clock (WinRM) or sends one SNTP query (`-TimeReference`); it never sets a clock.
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
- **Theme:** the console and both HTML reports default to a light, warm palette with dark text; the console keeps the original dark palette behind its theme switch. Every colour lives in the palette variables (`:root` / `[data-theme="dark"]` in `static/index.html`): add a variable, not a literal colour.
