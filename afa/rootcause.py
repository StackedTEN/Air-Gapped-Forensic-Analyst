"""Root-cause analysis: reconstruct the attack chain and name the root cause.

This is what makes the tool a forensic *analyst* rather than an artifact dump.
It correlates the deterministic tool outputs — process ancestry, timeline,
ATT&CK techniques, network, registry, accounts — into an ordered attack chain,
infers the most likely root cause with a stated confidence, extracts the IOCs an
investigator pivots on next, and is explicit about what's missing. Every element
traces back to a collected artifact; the reasoning is rule-based, not guessed.
"""

from __future__ import annotations

import re

from . import timeutil
from .loader import Evidence
from . import coverage as _coverage
from . import exfil as _exfil
from .joined import labels, parent_finder
from .journal import ARCHIVES, PROGRAMS
from .tools import (_is_external, SUSPICIOUS_PATHS, TACTIC_ORDER, _is_suspicious_path,
                    _alarming, _command_records, _remote_host, account_changes, analyze_command_intent,
                    browser_history, corroborated_c2, detect_antiforensics,
                    detect_lolbins, detect_timestomping,
                    filesystem_timeline, list_autoruns, map_attack, shimcache_entries, wmi_persistence)

_URL_RE = re.compile(r"(?:https?|ftp)://[^\s'\"\)\]]+", re.I)

# What a malicious process's parent tells us about the initial-access vector.
INITIATOR_VECTOR = {
    "winword.exe": ("a malicious Microsoft Word document (phishing)", "high"),
    "excel.exe": ("a malicious Microsoft Excel document (phishing)", "high"),
    "outlook.exe": ("a malicious email attachment (phishing)", "high"),
    "w3wp.exe": ("exploitation of an IIS web application", "high"),
    "httpd.exe": ("exploitation of a web server", "high"),
    "nginx.exe": ("exploitation of a web server", "high"),
    "sqlservr.exe": ("exploitation of the SQL Server service", "high"),
    "wmiprvse.exe": ("remote WMI execution (lateral movement)", "high"),
    "psexesvc.exe": ("remote service execution from another host (PsExec, lateral movement)", "high"),
    "wsmprovhost.exe": ("PowerShell remoting (WinRM) from another host (lateral movement)", "high"),
    "dllhost.exe": ("DCOM remote execution from another host (lateral movement)", "high"),
    "mmc.exe": ("DCOM remote execution from another host (MMC, lateral movement)", "high"),
    "services.exe": ("execution via a Windows service", "medium"),
    "taskeng.exe": ("execution via a scheduled task", "medium"),
    "svchost.exe": ("execution under a service-host process", "medium"),
    "explorer.exe": ("an interactive user session — phishing or hands-on-keyboard", "medium"),
}

# Parents that mean the code was started from ANOTHER machine. A host whose first
# malicious process came through one of these was reached by lateral movement, so a
# case keeps walking back to the host it came from instead of naming it the entry.
# (dllhost.exe/mmc.exe: a DCOM-activated COM server hosting the payload.)
LATERAL_PARENTS = {"wmiprvse.exe", "psexesvc.exe", "wsmprovhost.exe", "dllhost.exe", "mmc.exe"}

PHASE_TITLE = {
    "Initial Access": "Initial access",
    "Execution": "Code execution",
    "Persistence": "Persistence established",
    "Privilege Escalation": "Privilege escalation",
    "Defense Evasion": "Defense evasion",
    "Credential Access": "Credential access",
    "Discovery": "Discovery",
    "Lateral Movement": "Lateral movement",
    "Collection": "Collection",
    "Command and Control": "Command-and-control",
    "Exfiltration": "Exfiltration",
    "Impact": "Impact",
}


def _parent_map(ev: Evidence) -> dict[str, str]:
    """child process name -> parent process name, from live processes and 4688 events."""
    parent_of = parent_finder(ev)
    parents: dict[str, str] = {}
    for p in ev.processes:
        child, par = p.get("name", ""), (parent_of(p) or {}).get("name", "")
        if child and par:   # a parent that already exited is unknown here, not "none"
            parents.setdefault(child.lower(), par.lower())
    for e in ev.events:
        if e.get("event_id") == 4688 and e.get("process"):
            parents.setdefault(e["process"].lower(), (e.get("parent_process") or "").lower())
    return parents


def _malicious_origin(ev: Evidence):
    """Find the earliest malicious process and its parent (the chain's foothold).

    Returns (time, name, basis). `basis` is "location" when all there is against the process is that it
    ran from a temporary folder, as installers and updaters do every day, and that it was connected to
    another machine. Without even that connection it is not an origin at all."""
    from .sysmon import _SYSTEM_NAMES, sysmon_findings
    cands = []
    linked = {(at, (n.get("process") or "").lower()) for n in ev.network for at in labels(n)
              if (h := _remote_host(n.get("remote", ""))) and not h.startswith(("127.", "0.0.0.0", "::", "[::", "*"))}
    # what else on the host starts programs: a process named there, by its whole path or file name, is tied to it
    starts = [e.get("cmdline") or "" for e in ev.events if e.get("event_id") in (7045, 4697, 4698)] + [
        e.get("detail") or "" for e in ev.events if e.get("event_id") == 4698] + [
        r.get("value_data") or "" for r in ev.registry if r.get("category") in ("run", "service")] + [w.get("command") or "" for w in ev.wmi] + [
        str(i.get("provenance") or "") for i in sysmon_findings(ev)["items"]]
    starts = "\n".join(str(x) for x in starts).lower()

    def tied(name: str, path: str) -> bool:
        # by its whole path, or by its name where no path stands before it: the same name in another folder is another file
        return bool(path and path in starts) or bool(name and re.search(rf"(?<![\w.\-~\\/]){re.escape(name)}(?![\w.\-~])", starts))
    for p in ev.processes:
        nm, cmd, path = (p.get("name") or "").lower(), p.get("cmdline") or "", (p.get("path") or "").lower()
        if nm in ("powershell.exe", "pwsh.exe") and _alarming(cmd, nm):
            cands.append((p.get("created", ""), nm, "evidence"))
        elif any(s in path for s in SUSPICIOUS_PATHS):
            # its own folder is in its command line, so only the arguments are read
            args = re.sub(re.escape(path), "", cmd, flags=re.I)
            sure = "\\users\\public\\" in path or nm in _SYSTEM_NAMES or _alarming(args, nm) or tied(nm, path)
            if sure or any((at, nm) in linked for at in labels(p)):
                cands.append((p.get("created", ""), nm, "evidence" if sure else "location"))
    for e in ev.events:
        if e.get("event_id") == 4688 and e.get("process") == "powershell.exe" and _alarming(e.get("cmdline") or "", "powershell.exe"):
            cands.append((e.get("ts", ""), "powershell.exe", "evidence"))
    cands = [c for c in cands if c[0]] or cands
    if not cands:
        return None
    # what stands on evidence comes before what stands on a folder, then by time, whatever the zone/precision
    cands.sort(key=lambda c: (c[2] != "evidence", timeutil.key(c[0]), c[1]))
    return cands[0]  # (ts, name, basis)


def _downloaded_dropper(ev: Evidence, origin_name: str):
    """If a malicious binary was pulled down through the browser, that's the delivery.

    Returns (download_row, confidence, ran_as) when an executable download
    corroborates a suspicious-path binary or the malicious origin — the strongest
    initial-access signal the collection can offer without email-gateway telemetry.
    `ran_as` is the binary the download is shown to have become on disk.
    """
    bh = browser_history(ev)
    if not bh["executable_downloads"]:
        return None, "", ""
    susp_names = {(_basename(p.get("path", "")) or "").lower()
                  for p in ev.processes if _is_suspicious_path(p.get("path", ""))}
    susp_names |= {(_basename(f.get("path", "")) or "").lower()
                   for f in ev.filesystem if _is_suspicious_path(f.get("path", ""))}
    susp_names.discard("")
    for d in sorted(bh["executable_downloads"], key=lambda x: x.get("timestamp") or ""):
        tgt = (d.get("target_path") or d.get("url") or "")
        base = _basename(tgt)
        # high confidence when the downloaded file is the same one that later ran
        if base and (base.lower() in susp_names or base.lower() == (origin_name or "").lower()):
            return d, "high", base
        return d, "medium", base  # an exe was downloaded, but not provably the one that ran
    return None, "", ""


def _basename(p: str) -> str:
    return re.split(r"[\\/]", (p or "").strip())[-1] if p else ""


def _first_write(ev: Evidence, name: str) -> str:
    """Earliest file-system create time for a binary (the dropper's first write)."""
    nm = (name or "").lower()
    times = sorted(f.get("created", "") for f in ev.filesystem
                   if _basename(f.get("path", "")).lower() == nm and f.get("created"))
    return times[0] if times else ""


def _initial_access(ev: Evidence, origin=None):
    """(root cause sentence, confidence, when, reached from another host?)"""
    if not origin:
        return ("Root cause could not be determined from the collected artifacts — "
                "no clear malicious execution was observed.", "low", "", False)
    ts, name, basis = origin

    # A web download of the malicious file is the clearest delivery vector we can show.
    dl, dl_conf, ran_as = _downloaded_dropper(ev, name)
    if dl:
        ran_as = ran_as or name
        url = dl.get("url") or dl.get("target_path") or "an external URL"
        fw = _first_write(ev, ran_as)
        when_ts = dl.get("timestamp") or fw or ts
        when = f" at {when_ts}" if when_ts else ""
        firstrun = f" The dropper was first written to disk at {fw}." if fw else ""
        return (f"Most likely root cause: a malicious executable ({ran_as}) downloaded through the "
                f"web browser ({url}){when}, then executed on the host.{firstrun}", dl_conf, when_ts,
                False)

    # MFT can still pin the dropper's first write even without a download record
    fw = _first_write(ev, name)
    when_ts = fw or ts
    parent = _parent_map(ev).get(name, "")
    vector, conf = INITIATOR_VECTOR.get(parent, ("an unknown initial-access vector", "low"))
    when = f" at {when_ts}" if when_ts else ""
    via = f", launched by {parent}" if parent else ""
    firstrun = f" First written to disk at {fw}." if fw and fw != ts else ""
    if basis == "location":
        return (f"No root cause is established. The earliest activity that stands out is {name}{when}{via}: it ran from a temporary "
                f"folder and was connected to another host. Installers and updaters do the same, and nothing else in this "
                f"collection ties this program to an attack. Find out what it is first.{firstrun}", "low", when_ts, False)
    return (f"Most likely root cause: {vector}. The earliest malicious activity was "
            f"{name}{when}{via}.{firstrun}", conf, when_ts, parent in LATERAL_PARENTS)


# a file that runs, or that other files come in
_CARRIES = (*PROGRAMS, *ARCHIVES, ".vbe", ".py", ".jar", ".ocx", ".cpl", ".chm", ".one", ".vhd", ".vhdx", ".aspx", ".ashx", ".asmx", ".asp", ".jsp", ".php")


def extract_iocs(ev: Evidence, files_from: str | None = None) -> dict:
    """What on this host counts as an indicator. A file that was written into a folder where users can write is one only as evidence of an attack:
    every ordinary machine has hundreds. `files_from` takes only those written from that time on, and none when it is "". Of these it takes what can run or
    carry something, and what a command on this host names: a browser alone writes hundreds of others into such a folder while the machine is in use."""
    said = "\n".join(r["text"] for r in _command_records(ev)).lower() if files_from else ""

    def counts(f):
        if files_from is None:
            return True
        # either time will do: one of the two may have been set back to hide the file
        if not files_from or not any(timeutil.parse(f.get(k)) and timeutil.key(f[k]) >= timeutil.key(files_from) for k in ("created", "modified", "ts")):
            return False
        path = f["path"].lower()
        name = path.rpartition("\\")[2]
        return name.endswith(_CARRIES) or path in said or "." in name and len(name) > 4 and name in said
    paths, accounts, persistence = set(), set(), []
    hashes = set()
    c2_list = corroborated_c2(ev)
    c2 = sorted({c["endpoint"] for c in c2_list})
    ips = sorted({_remote_host(c["endpoint"]) for c in c2_list})
    for p in ev.processes:
        path = p.get("path") or ""
        if any(s in path.lower() for s in SUSPICIOUS_PATHS):
            paths.add(path)
            h = (p.get("hash") or "").strip()
            if h and "..." not in h and len(h) >= 16:
                hashes.add(h)
    for pr in getattr(ev, "programs", []):
        if pr.get("sha1") and any(s in (pr.get("path") or "").lower() for s in SUSPICIOUS_PATHS):
            hashes.add(pr["sha1"])
    # deeper sources: shimcache hashes + dropped-file paths from the MFT timeline. A
    # shimcache decoded from the host itself (executed is None) lists every program Windows
    # looked at, ordinary installers in Temp included: it corroborates, never creates, an IOC
    for s in shimcache_entries(ev)["suspicious"]:
        if s.get("executed") is None:
            continue
        if s.get("sha1"):
            hashes.add(s["sha1"])
        if s.get("path"):
            paths.add(s["path"])
    for f in filesystem_timeline(ev)["dropped_files"]:
        if f.get("path") and counts(f):
            paths.add(f["path"])
    autoruns = list_autoruns(ev)
    for s in autoruns["suspicious"]:
        persistence.append(f"{s['hive']}\\{s['key']} :: {s['value']} = {s['data']}")
        if any(x in (s.get("data") or "").lower() for x in SUSPICIOUS_PATHS):
            paths.add(s["data"])
    # WMI event-subscription persistence is its own mechanism
    for w in wmi_persistence(ev)["items"]:
        persistence.append(f"WMI: {w.get('filter_name','?')} -> {w.get('consumer_name','?')} "
                           f"({w.get('command') or w.get('query','')})")
    for a in account_changes(ev)["items"]:
        accounts.add((a.get("detail") or "").split(":")[-1].strip())
    # deleted dropper records ($MFT InUse=false) in user-writable paths are IOCs too
    for d in filesystem_timeline(ev).get("deleted_suspicious", []):
        if d.get("path") and counts(d):
            paths.add(d["path"])
    # download cradles (LOLBin + decoded PowerShell) carry their own URLs
    download_urls = {d.get("url", "") for d in browser_history(ev)["executable_downloads"] if d.get("url")}
    for i in detect_lolbins(ev)["items"]:
        download_urls.update(_URL_RE.findall(i.get("command") or ""))
    for i in analyze_command_intent(ev)["items"]:
        if "download_cradle" in i.get("intent", []):
            download_urls.update(_URL_RE.findall((i.get("command") or "") + " " + (i.get("decoded") or "")))
    # a transfer that stands as a finding names where the data went and the tool that sent it
    for i in _exfil.staging_exfiltration(ev)["findings"]:
        site = next((s for s in _exfil.remotes(ev) if s["name"].lower() == i.get("remote")), None)
        if site and _is_external(site["host"]) and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", site["host"]) and site["host"] not in ips:
            ips = sorted([*ips, site["host"]])
    return {"external_ips": ips, "file_hashes": sorted(hashes),
            "suspicious_paths": sorted(paths), "accounts": sorted(accounts),
            "persistence": persistence, "c2": c2,
            "download_urls": sorted(u for u in download_urls if u)}


def _gaps(ev: Evidence, iocs: dict, rc_conf: str) -> list[str]:
    gaps = []
    # collection-time warnings (e.g. Security log not collected) come first and loudest
    for w in getattr(ev, "collection_warnings", []):
        gaps.append(f"Collection warning: {w}")
    if rc_conf in ("medium", "low"):
        gaps.append("Initial-access vector was inferred from process ancestry; no email-gateway, "
                    "web-proxy, or EDR telemetry in this collection to confirm it.")
    if iocs["suspicious_paths"] and not iocs["file_hashes"]:
        gaps.append("Suspect binaries were not hashed — re-run the collector with -Profile full "
                    "to enable SHA-256 hashing for malware analysis and threat-intel pivoting.")
    anti = detect_antiforensics(ev)
    if anti["log_clear_count"]:
        # blind-spot quantification: name the clear time(s); events before are gone on-host
        for bs in anti["blind_spots"]:
            gaps.append(f"Visibility gap: {bs['note']}")
    if any("T1490" in i["techniques"] for i in anti["items"]):
        gaps.append("Volume Shadow Copies were deleted (T1490); on-host point-in-time recovery and "
                    "$MFT/$LogFile carving from snapshots are no longer available.")
    if any("T1070" == i["technique"] or "T1070" in i["techniques"] for i in anti["items"]
           if "usn" in (i.get("label", "").lower())):
        gaps.append("The USN change journal was deleted (T1070); recent file create/rename/delete "
                    "history is unrecoverable from the journal — rely on $MFT and forwarded telemetry.")
    ts_stomp = detect_timestomping(ev)
    if ts_stomp["count"]:
        names = ", ".join(t["path"] for t in ts_stomp["items"][:3])
        gaps.append(f"Timestomping detected (T1070.006) on: {names} — SI vs FN $MFT timestamps "
                    "disagree, so on-disk MAC times are unreliable; pivot on FN (0x30) times instead.")
    deleted = filesystem_timeline(ev).get("deleted_suspicious", [])
    if deleted:
        names = ", ".join(d.get("path", "") for d in deleted[:3])
        gaps.append(f"Deleted $MFT record(s) for suspect file(s) (T1070.004): {names} (InUse=false) — "
                    "the attacker deleted the dropper; carve resident data from $MFT/$LogFile.")
    if iocs["c2"]:
        gaps.append("C2 was observed as a live socket; pull proxy/DNS/firewall logs to scope the "
                    "connection's duration and any data transferred.")
    # the file-system timeline is now a collectable source: report it as present or absent
    fs = filesystem_timeline(ev)
    if not ev.filesystem:
        gaps.append("No file-system timeline ($MFT) was collected; the dropper's first-write time "
                    "is unconfirmed — re-run with -Profile full to capture it.")
    elif fs["earliest_drop"]:
        d = fs["earliest_drop"]
        gaps.append(f"File-system timeline confirms the dropper's first write: {d.get('path','')} "
                    f"at {d.get('created','')} (corroborate against $MFT $LogFile for resident-file recovery).")
    # sources that were refused or locked, and execution evidence this host cannot give
    gaps += [f"Not covered: {n}" for n in _coverage.source_notes(ev)]
    if _coverage.source_state(ev, "prefetch") == "off" and not ev.prefetch:
        gaps.append(_coverage.source_note(ev, "prefetch", "Prefetch") + " Use Amcache, Shimcache, SRUM "
                    "and process-creation events for execution on this host.")
    if not ev.browser:
        gaps.append("No browser history was collected; if delivery was web-based, the download URL "
                    "and referrer are unconfirmed.")
    if wmi_persistence(ev)["count"]:
        gaps.append("WMI event-subscription persistence (T1546.003) was found; enumerate the whole "
                    "root\\subscription namespace fleet-wide — it commonly survives reimaging of user data.")
    return gaps


def _pivots(ev: Evidence, iocs: dict) -> list[str]:
    pivots = []
    for ip in iocs["external_ips"]:
        pivots.append(f"Hunt the fleet for any other host communicating with {ip}.")
    for url in iocs.get("download_urls", []):
        pivots.append(f"Block {url} at the proxy and hunt other hosts that fetched it.")
    for path in iocs["suspicious_paths"][:3]:
        pivots.append(f"Acquire and analyze the binary at {path} (hash, sandbox detonation, YARA).")
    for acct in iocs["accounts"]:
        pivots.append(f"Audit logon history and group membership for account '{acct}' domain-wide.")
    if wmi_persistence(ev)["count"]:
        pivots.append("Remove the malicious WMI subscription (Remove-WmiObject on the filter, "
                      "consumer, and binding) and sweep the fleet for the same consumer name.")
    if iocs["file_hashes"]:
        pivots.append("Submit collected hashes to threat intel and block at EDR.")
    return pivots


def _order_chain(by_phase: dict) -> list[dict]:
    """Kill-chain phases in the order they happened.

    Each phase is dated by its earliest evidence time, leaving out timestomped values
    (the attacker wrote those; they are labeled instead). Phases whose evidence has no
    time at all (a registry value, a live socket) can't be placed in time: they follow
    the dated ones, in ATT&CK order. Ties keep ATT&CK order.
    """
    chain = []
    for phase, s in by_phase.items():
        ts = timeutil.earliest(s["times"])
        ordered = sorted(dict.fromkeys(s["evidence"]),
                         key=lambda e: timeutil.key(timeutil.earliest(
                             [t for t, d in timeutil.find_all(e) if d not in s["_stomped_dt"]])))
        chain.append({"phase": phase, "title": s["title"], "techniques": s["techniques"],
                      "evidence": ordered[:4], "ts": ts, "timed": bool(ts),
                      "backdated": s["backdated"],
                      "confidence": "high" if len(s["techniques"]) > 1 else "medium"})
    chain.sort(key=lambda c: (timeutil.key(c["ts"]), TACTIC_ORDER.index(c["phase"])
                              if c["phase"] in TACTIC_ORDER else len(TACTIC_ORDER)))
    return chain


def verdict(basis: str, attack: dict) -> tuple[str, list[str]]:
    """What the evidence on one host amounts to, for every text that says so, and the techniques behind it.

    confirmed  a first malicious program is known by evidence
    likely     three or more techniques have evidence, but how it began is open
    possible   a program in a temporary folder, connected to another machine, and little more
    open       one or two techniques have evidence
    quiet      nothing in what was collected"""
    # what such a program brings along by itself is no sign on its own
    firm = [t["id"] for t in attack["techniques"] if not (basis == "location" and t["id"] in ("T1036.005", "T1071.001"))]
    return ("confirmed" if basis == "evidence" else "likely" if len(firm) >= 3 else "possible" if basis else "open" if firm else "quiet"), firm


def build_reconstruction(ev: Evidence) -> dict:
    attack = map_attack(ev)
    origin = _malicious_origin(ev)
    root_cause, rc_conf, rc_ts, rc_lateral = _initial_access(ev, origin)
    iocs = extract_iocs(ev)
    stomped_dt = {timeutil.parse(t) for t in
                  (b for tech in attack["techniques"] for b in tech.get("backdated", []))}

    # group techniques into kill-chain phases, then order the phases by activity time
    by_phase: dict[str, dict] = {}
    for t in attack["techniques"]:
        phase = next((p for p in TACTIC_ORDER if p in t["tactics"]), t["tactics"][0])
        step = by_phase.setdefault(phase, {"phase": phase, "title": PHASE_TITLE.get(phase, phase),
                                           "techniques": [], "evidence": [], "times": [],
                                           "backdated": [], "_stomped_dt": stomped_dt})
        step["techniques"].append(t["id"])
        step["evidence"].extend(t["evidence"])
        if t.get("first_seen"):
            step["times"].append(t["first_seen"])
        step["backdated"] += [b for b in t.get("backdated", []) if b not in step["backdated"]]
    chain = _order_chain(by_phase)

    basis = origin[2] if origin else ""
    n = attack["technique_count"]
    word, firm = verdict(basis, attack)
    summary = {
        "confirmed": f"Confirmed compromise of {ev.host}" + (f": a {len(chain)}-phase intrusion spanning {n} ATT&CK techniques" if n else "") + f". {root_cause}",
        "likely": (f"Likely compromise of {ev.host}: {len(firm)} ATT&CK techniques have evidence ({', '.join(firm)}), but no first malicious program is "
                   f"established, so how it began is open." + (f" {root_cause}" if basis else "")),
        "possible": f"Possible compromise of {ev.host}, not confirmed. {n} ATT&CK technique(s) have evidence. {root_cause}",
        "open": (f"No first malicious program was found on {ev.host}, but {len(firm)} ATT&CK technique(s) have evidence and need a closer look: "
                 f"{', '.join(firm)}."),
        "quiet": (f"No malicious execution was found on {ev.host}, and no ATT&CK technique has evidence in what was collected. That does not prove the host clean."
                  + (" A program that ran from a temporary folder is not explained." if any(o["id"] == "T1036.005" for o in attack["ordinary"]) else "")),
    }[word]
    return {
        "host": ev.host, "root_cause": root_cause, "root_cause_confidence": rc_conf,
        # when the root-cause activity happened (download, or first malicious execution),
        # and whether any malicious execution was found at all. Cross-host correlation
        # uses both to pick the entry host and to order the attack path in time.
        "root_cause_ts": rc_ts, "malicious_activity": origin is not None,
        # "evidence", "location" (a program in a temporary folder, connected to another machine, nothing more) or ""
        "malicious_basis": basis, "verdict": word,
        # the first malicious process was started from another machine (PsExec, WinRM,
        # WMI): the host's own evidence says it was reached, not where the attack began
        "root_cause_lateral": rc_lateral,
        "summary": summary, "chain": chain, "chain_order": "activity time", "iocs": iocs,
        "gaps": _gaps(ev, iocs, rc_conf), "pivots": _pivots(ev, iocs),
        "attack": {"techniques": attack["technique_count"], "tactics": attack["tactics_covered"]},
    }


def phase_when(step: dict) -> str:
    """How a phase's time reads in a report: the time, or why there isn't a usable one."""
    if step.get("ts"):
        when = step["ts"]
    else:
        when = "no time recorded"
    if step.get("backdated"):
        when += f"; older file time {', '.join(step['backdated'])} set aside"
    return when


def render_rootcause(recon: dict) -> str:
    lines = [
        f"ROOT-CAUSE ANALYSIS — {recon['host']}",
        "",
        f"{recon['root_cause']}  [confidence: {recon['root_cause_confidence']}]",
        "",
        "Attack chain (in order of first activity):",
    ]
    for i, s in enumerate(recon["chain"], 1):
        lines.append(f"  {i}. {s['title']} ({phase_when(s)})  [{', '.join(s['techniques'])}]")
    io = recon["iocs"]
    lines += ["", "Indicators of compromise (IOCs):"]
    if io["c2"]:
        lines.append(f"  C2: {', '.join(io['c2'])}")
    if io.get("download_urls"):
        lines.append(f"  Download URLs: {', '.join(io['download_urls'])}")
    if io["file_hashes"]:
        lines.append(f"  Hashes: {', '.join(io['file_hashes'])}")
    if io["suspicious_paths"]:
        lines.append(f"  Files: {', '.join(io['suspicious_paths'])}")
    if io["accounts"]:
        lines.append(f"  Accounts: {', '.join(io['accounts'])}")
    lines += ["", "What's missing (raises confidence if collected):"]
    lines += [f"  - {g}" for g in recon["gaps"]]
    lines += ["", "Recommended next steps:"]
    lines += [f"  - {p}" for p in recon["pivots"]]
    return "\n".join(lines)
