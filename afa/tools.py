"""The forensic tool belt.

These are deterministic functions that parse the evidence. The agent does not
read raw artifacts and guess — it calls these tools, and every fact in an
answer is traceable to a tool result. That is the design's core safety property:
the model orchestrates the investigation; the tools supply the ground truth.

Each tool returns a JSON-serializable dict so it can be handed to a local LLM
through standard tool-calling and shown back to the analyst as provenance.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from bisect import bisect_left, bisect_right
from datetime import datetime, timedelta, timezone
from typing import Any

from . import execution, exfil, hunting, joined, journal, livemem, lsa, lsass, memory, privesc, procmem, ransom, sysmon, timeutil, toolkit, volatile
from .findings import LONG_SCRIPT
from .loader import Evidence
from .normalize import is_log_clear
from .sources import suffix as _source_suffix

# Indicators of attacker activity used by a couple of heuristic tools.
SUSPICIOUS_PATHS = ("\\users\\public\\", "\\windows\\temp\\", "\\appdata\\local\\temp\\")
ANTIFORENSIC_EVENT_IDS = {1102, 104}  # security log cleared / system log cleared
PERSISTENCE_EVENT_IDS = {7045, 4697}  # service installed
SERVICE_INSTALL_IDS = (7045, 4697)    # System log / Security log ("Audit Security System Extension")
EXPLICIT_CREDS_ID = 4648              # logged on the machine that USED the credentials


_NO_TIME = datetime.min.replace(tzinfo=timezone.utc)


def _ts(s: str) -> datetime:
    """Parse an ISO timestamp (any precision, Z or offset); ValueError if it isn't one."""
    d = timeutil.parse(s)
    if d is None:
        raise ValueError(f"not an ISO timestamp: {s!r}")
    return d


# --------------------------------------------------------------------------
# Registry tools
# --------------------------------------------------------------------------
def list_autoruns(ev: Evidence) -> dict:
    """List persistence mechanisms found in the registry (Run keys, services)."""
    items = [
        {"hive": r["hive"], "key": r["key"], "value": r["value_name"],
         "data": r["value_data"], "last_write": r["last_write"], "category": r["category"]}
        for r in ev.registry
        if r["category"] in ("run", "service")
    ]
    suspicious = [
        i for i in items
        if any(p in (i.get("data") or "").lower() for p in SUSPICIOUS_PATHS) or "-enc" in (i.get("data") or "").lower()
    ]
    return {"count": len(items), "suspicious_count": len(suspicious),
            "items": items, "suspicious": suspicious}


def query_registry(ev: Evidence, pattern: str) -> dict:
    """Search registry keys, value names, and data for a substring (case-insensitive)."""
    p = pattern.lower()
    items = [
        r for r in ev.registry
        if p in (r.get("key") or "").lower() or p in (r.get("value_name") or "").lower()
        or p in (r.get("value_data") or "").lower()
    ]
    return {"pattern": pattern, "count": len(items), "items": items}


def usb_history(ev: Evidence) -> dict:
    """List removable-storage devices recorded in USBSTOR."""
    items = [r for r in ev.registry if r["category"] == "usbstor"]
    return {"count": len(items), "items": items}


# --------------------------------------------------------------------------
# Event-log tools
# --------------------------------------------------------------------------
def search_events(
    ev: Evidence,
    event_id: int | None = None,
    user: str | None = None,
    process: str | None = None,
    contains: str | None = None,
) -> dict:
    """Filter the event log by event_id, user, process, or a free-text substring."""
    out = []
    for x in ev.events:
        if event_id is not None and x["event_id"] != event_id:
            continue
        if user and user.lower() not in (x.get("user") or "").lower():
            continue
        if process and process.lower() not in (x.get("process") or "").lower():
            continue
        if contains:
            blob = " ".join(str(v) for v in x.values()).lower()
            if contains.lower() not in blob:
                continue
        out.append(x)
    return {"count": len(out), "items": out}


def count_events(ev: Evidence, event_id: int | None = None) -> dict:
    """Count events, optionally filtered by event_id."""
    n = sum(1 for x in ev.events if event_id is None or x["event_id"] == event_id)
    return {"event_id": event_id, "count": n}


def timeline(ev: Evidence, around: str | None = None, minutes: int = 60) -> dict:
    """Return events sorted by time, optionally within +/- a window of a timestamp."""
    items = sorted(ev.events, key=lambda x: timeutil.key(x.get("ts")))
    if around:
        center = _ts(around)
        lo, hi = center - timedelta(minutes=minutes), center + timedelta(minutes=minutes)
        items = [x for x in items
                 if (d := timeutil.parse(x.get("ts"))) is not None and lo <= d <= hi]
    return {"count": len(items),
            "items": [{"ts": x["ts"], "event_id": x["event_id"], "process": x["process"],
                       "detail": x["detail"], "source": x.get("source", ""), **({"collection": x["collection"]} if x.get("collection") else {})} for x in items]}


# --------------------------------------------------------------------------
# Cross-artifact tools
# --------------------------------------------------------------------------
def find_indicator(ev: Evidence, value: str) -> dict:
    """Search every artifact for an indicator (IP, filename, hash, service name)."""
    v = value.lower()
    reg_hits = [r for r in ev.registry if v in " ".join(str(x) for x in r.values()).lower()]
    evt_hits = [x for x in ev.events if v in " ".join(str(x) for x in x.values()).lower()]
    from .case_tools import ARTIFACTS, _file_of, rows_of   # one list of what "every artifact" means
    others = [{"artifact": _file_of(art, ev), **r} for art in ARTIFACTS if art not in ("events", "registry")
              for r in rows_of(art, ev)
              if isinstance(r, dict) and v in " ".join(str(x) for x in r.values()).lower()]
    return {"indicator": value, "registry_hits": len(reg_hits), "event_hits": len(evt_hits),
            "other_hits": len(others), "registry": reg_hits, "events": evt_hits, "others": others[:200],
            "other_artifacts": sorted({o["artifact"] for o in others})}


# detect_antiforensics is defined below (Detection Depth section) — it keeps the
# original 1102/104 log-clear detection and adds the broader anti-forensic toolkit.


# --------------------------------------------------------------------------
# Deeper forensic tools
# --------------------------------------------------------------------------
def process_tree(ev: Evidence) -> dict:
    """Reconstruct the parent/child process tree from process-creation events."""
    procs = [e for e in ev.events if e["event_id"] == 4688 and e["process"]]
    edges = [{"parent": e["parent_process"] or "?", "child": e["process"],
              "ts": e["ts"], "cmdline": e["cmdline"]} for e in procs]
    children: dict[str, list[str]] = {}
    all_children = set()
    for e in edges:
        children.setdefault(e["parent"], []).append(e["child"])
        all_children.add(e["child"])
    roots = [p for p in children if p not in all_children]

    lines: list[str] = []

    def walk(node: str, depth: int) -> None:
        lines.append(("  " * depth) + ("└ " if depth else "") + node)
        for c in children.get(node, []):
            walk(c, depth + 1)

    for r in roots:
        walk(r, 0)
    return {"count": len(edges), "roots": roots, "edges": edges, "tree": "\n".join(lines)}


def scheduled_tasks(ev: Evidence) -> dict:
    """Scheduled tasks created on the host (4698), flagging any created from another host; plus the tasks present at collection."""
    items = []
    for e in ev.events:
        if e.get("event_id") != 4698:
            continue
        locality = str(e.get("rpc_locality") or "")
        cpid = str(e.get("client_process_id") or "")
        remote = locality == "0" and cpid in ("0", "")   # created by a remote RPC call
        items.append({**e, "remote_created": remote})
    remote = [c for c in items if c["remote_created"]]
    return {"count": len(items), "remote_created_count": len(remote), "items": items,
            "remote_created": remote, "inventory": ev.tasks, "inventory_count": len(ev.tasks)}


def logon_sessions(ev: Evidence) -> dict:
    """Remote logons to this host (4624 type 3/10): the account named local or domain, with its authentication package and source."""
    from .lateral import account_scope
    items = []
    for e in ev.events:
        if e.get("event_id") != 4624 or str(e.get("logon_type") or "") not in ("3", "10"):
            continue
        scope = account_scope(e.get("user", ""), e.get("target_domain", ""), ev.host_meta)
        items.append({
            "ts": e.get("ts") or "", "account": e.get("user") or "",
            "domain": e.get("target_domain") or "", "logon_type": str(e.get("logon_type") or ""),
            "auth_package": e.get("auth_package") or "", "logon_process": e.get("logon_process") or "",
            "src_ip": e.get("src_ip") or "", "src_host": e.get("src_host") or "",
            "scope": scope.get("scope", ""), "technique": scope.get("id", ""),
            "basis": scope.get("basis", ""),
            "provenance": f"{e.get('ts') or ''} {e.get('computer') or ev.host} event 4624: "
                          f"{e.get('detail', '')}{_source_suffix(e)}",
        })
    local = [i for i in items if i["scope"] == "local"]
    domain = [i for i in items if i["scope"] == "domain"]
    return {"count": len(items), "local_count": len(local), "domain_count": len(domain),
            "items": items}


def collection_coverage(ev: Evidence) -> dict:
    """How far back the event-log collection reached, per event ID — so a quiet result is read right (busy hosts)."""
    from . import coverage as _cov
    if not _cov.has_coverage(ev):
        return {"recorded": False, "count": 0, "items": [], "notes": [],
                "note": "coverage was not recorded for this package (collector < 2.3, or your own exports)"}
    rows = _cov.event_rows(ev)
    return {"recorded": True, "window": _cov.window(ev), "count": len(rows), "items": rows,
            "capped": [r for r in rows if r["capped"]], "logon": _cov.logon_summary(ev),
            "notes": _cov.notes(ev)}


def collection_sources(ev: Evidence) -> dict:
    """What happened to every source on this host: read, off, absent, denied, locked or failed, with the error. A refused or locked source is not a clean one."""
    from . import coverage as _cov
    rows = _cov.source_rows(ev)
    unread = _cov.unread_sources(ev)
    return {"recorded": bool(rows), "count": len(rows), "items": rows, "unread": unread,
            "off": [r for r in rows if r.get("state") == "off"],
            "skipped": [r for r in rows if r.get("state") == "skipped"], "notes": _cov.source_notes(ev),
            "note": "" if rows else ("the package does not say what happened to each source (a collector "
                                     "before 2.9, or your own exports)")}


def account_changes(ev: Evidence) -> dict:
    """List local account changes: created (4720), deleted (4726), group add (4732)."""
    ids = {4720: "created", 4726: "deleted", 4732: "added to group"}
    items = [{**e, "action": ids[e["event_id"]]} for e in ev.events if e["event_id"] in ids]
    return {"count": len(items), "items": items}


# Service installs that look like remote execution rather than software setup: the
# PsExec family's own services, a command shell or PowerShell one-liner as the
# service binary, and a binary run from a loopback admin share. Static, in-repo.
REMOTE_EXEC_SERVICE_RULES: list[dict] = [
    {"label": "PsExec", "name": r"^psexesvc$", "image": r"psexesvc\.exe"},
    {"label": "PAExec", "name": r"^paexe", "image": r"paexe"},
    {"label": "RemCom", "name": r"^remcom", "image": r"remcomsvc"},
    {"label": "CSExec", "name": r"^csexecsvc$", "image": r"csexec"},
    {"label": "winexe", "name": r"^winexesvc$", "image": r"winexesvc"},
    {"label": "command shell run as a service",
     "image": r"(?:^|[\\\s\"])(?:cmd(?:\.exe)?|%comspec%)\"?\s+(?:/[a-z]\s+)*/[ck]\b"},
    {"label": "PowerShell run as a service",
     # anchored, so that a long run of the same word is read once and not from every start
     "image": r"(?s)^(?=.*?\b(?:powershell|pwsh)\b).*?(?:\s-(?:e|ec|enc|encodedcommand)\s|-nop\b|"
              r"-w(?:indowstyle)?\s+hid|\biex\b|downloadstring)"},
    {"label": "binary run from a loopback admin share",
     "image": r"\\\\(?:127\.0\.0\.1|localhost|\.)\\(?:admin|c|ipc)\$\\"},
]


def _remote_exec_label(name: str, image: str) -> str:
    n, img = (name or "").lower(), (image or "").lower()
    for rule in REMOTE_EXEC_SERVICE_RULES:
        if (rule.get("name") and re.search(rule["name"], n)) or re.search(rule["image"], img):
            return rule["label"]
    return ""


def service_installs(ev: Evidence) -> dict:
    """Services installed on the host (7045/4697): image, account, installer, remote-execution signs."""
    items = []
    for e in ev.events:
        if e.get("event_id") not in SERVICE_INSTALL_IDS:
            continue
        name = e.get("service_name") or ""
        if not name:   # older rows carry the name only in the detail text
            m = re.search(r"installed[^:]*:\s*([^\s(]+)", e.get("detail") or "", re.I)
            name = m.group(1) if m else ""
        image = e.get("cmdline") or ""
        label = _remote_exec_label(name, image)
        items.append({
            "ts": e.get("ts") or "", "event_id": e.get("event_id"), "service": name,
            "image": image, "account": e.get("user") or "",
            "installed_by": e.get("subject_user") or "",
            "remote_execution": label, "suspicious_path": _is_suspicious_path(image),
            "provenance": f"{e.get('ts') or ''} {e.get('computer') or ev.host} event "
                          f"{e.get('event_id')}: service {name or '?'}"
                          f"{' -> ' + image if image else ''}".strip(),
        })
    flagged = [i for i in items if i["remote_execution"]]
    return {"count": len(items), "remote_execution_count": len(flagged),
            "items": items, "remote_execution": flagged}


def explicit_credentials(ev: Evidence) -> dict:
    """Explicit-credential logons (4648) made FROM this host: account, target server, process."""
    items = []
    for e in ev.events:
        if e.get("event_id") != EXPLICIT_CREDS_ID:
            continue
        target = e.get("target_host") or ""
        local = target.lower() in ("", "localhost", "127.0.0.1", "::1")
        items.append({
            "ts": e.get("ts") or "", "account": e.get("user") or "",
            "by": e.get("subject_user") or "", "target_host": target,
            "target_domain": e.get("target_domain") or "",
            "target_info": e.get("target_info") or "", "net_address": e.get("net_address") or "",
            "process": e.get("process") or "", "image": e.get("cmdline") or "",
            "remote": not local,
            "provenance": f"{e.get('ts') or ''} {e.get('computer') or ev.host} event 4648: "
                          f"{e.get('user') or '?'} -> {target or '?'} "
                          f"via {e.get('process') or '?'}".strip(),
        })
    remote = [i for i in items if i["remote"]]
    return {"count": len(items), "remote_count": len(remote), "items": items, "remote": remote}


# --- live-triage tools (populated by a collection package) ---
def _remote_host(remote: str) -> str:
    remote = remote or ""  # collected rows may carry a null remote
    return remote.rsplit(":", 1)[0] if remote.count(":") == 1 else remote


def _is_external(host: str) -> bool:
    h = (host or "").strip()
    if not h or h in ("0.0.0.0", "::", "127.0.0.1", "::1"):
        return False
    if h.startswith(("10.", "192.168.", "127.", "169.254.", "fe80", "::")):
        return False
    if h.startswith("172."):
        try:
            if 16 <= int(h.split(".")[1]) <= 31:
                return False
        except (IndexError, ValueError):
            pass
    return True


def running_processes(ev: Evidence) -> dict:
    """List processes captured at collection time (live triage)."""
    return {"count": len(ev.processes), "items": ev.processes}


def network_connections(ev: Evidence, external_only: bool = False) -> dict:
    """List network connections; set external_only to show outbound to public IPs."""
    items = ev.network
    if external_only:
        items = [n for n in items if _is_external(_remote_host(n.get("remote", "")))]
    return {"count": len(items), "items": items}


def local_users(ev: Evidence) -> dict:
    """List local user accounts captured at collection time."""
    return {"count": len(ev.users), "items": ev.users}


def _suspicious_proc_names(ev: Evidence) -> set:
    return {(at, (p.get("name") or "").lower()) for p in ev.processes for at in joined.labels(p)      # of one collection: the name can be another program's a week later
            if p.get("path") and any(s in p["path"].lower() for s in SUSPICIOUS_PATHS)}


def corroborated_c2(ev: Evidence) -> list[dict]:
    """External endpoints that actually look like C2 — not every :443 connection.

    Counted only when backed by a network/dst_ip event, or when the owning process
    is running from a suspicious location. This keeps benign outbound TLS from
    being mislabeled as command-and-control on a healthy host.
    """
    out, susp = [], _suspicious_proc_names(ev)
    for e in ev.events:
        if e.get("dst_ip") and _is_external(e["dst_ip"]):
            out.append({"endpoint": e["dst_ip"], "via": e.get("process") or "event"})
    for n in ev.network:
        if _is_external(_remote_host(n.get("remote", ""))) and any((at, (n.get("process") or "").lower()) in susp for at in joined.labels(n)):
            out.append({"endpoint": n.get("remote", ""), "via": n.get("process", "")})
    return out


def program_execution(ev: Evidence) -> dict:
    """Program-execution evidence (Amcache/Shimcache-style): what ran, when, hash."""
    return {"count": len(ev.programs), "items": ev.programs}


def powershell_activity(ev: Evidence) -> dict:
    """PowerShell execution: process-creation (4688) and ScriptBlock logs (4104)."""
    items = [e for e in ev.events
             if e.get("event_id") == 4104 or e.get("process") == "powershell.exe"]
    items += [{"ts": p.get("created", ""), "event_id": 0, "process": p.get("name"),
               "detail": p.get("cmdline", "")} for p in ev.processes
              if (p.get("name") or "").lower() == "powershell.exe"]
    return {"count": len(items), "items": items}


# --- deeper forensic tools (each backs one of the new sources) --------------
def _is_suspicious_path(p: str) -> bool:
    pl = (p or "").lower()
    return any(s in pl for s in SUSPICIOUS_PATHS) or "\\downloads\\" in pl or "\\programdata\\" in pl


_EXE_SUFFIXES = (".exe", ".dll", ".ps1", ".scr", ".js", ".hta", ".bat", ".vbs", ".zip", ".iso", ".lnk")


def prefetch_execution(ev: Evidence) -> dict:
    """Prefetch execution evidence: what ran, how many times, and when (first/last run)."""
    items = sorted(ev.prefetch, key=lambda p: p.get("last_run") or "", reverse=True)
    suspicious = [p for p in items if _is_suspicious_path(p.get("path", ""))]
    return {"count": len(items), "suspicious_count": len(suspicious),
            "items": items, "suspicious": suspicious}


def shimcache_entries(ev: Evidence) -> dict:
    """Amcache/Shimcache (AppCompatCache): programs present on the host — even if since deleted."""
    items = ev.shimcache
    suspicious = [s for s in items if _is_suspicious_path(s.get("path", ""))]
    return {"count": len(items), "suspicious_count": len(suspicious),
            "items": items, "suspicious": suspicious}


def filesystem_timeline(ev: Evidence, around: str | None = None, minutes: int = 60,
                        suspicious_only: bool = False) -> dict:
    """$MFT file-system timeline: file create/modify times — pins the dropper's first write."""
    def _key(r: dict) -> str:
        return r.get("created") or r.get("modified") or ""

    rows = ev.filesystem
    if suspicious_only:
        rows = [r for r in rows if _is_suspicious_path(r.get("path", ""))]
    rows = sorted(rows, key=_key)
    if around:
        center = _ts(around)
        lo, hi = center - timedelta(minutes=minutes), center + timedelta(minutes=minutes)
        kept = []
        for r in rows:
            try:
                if lo <= _ts(_key(r)) <= hi:
                    kept.append(r)
            except ValueError:
                pass
        rows = kept
    dropped = sorted((r for r in ev.filesystem if _is_suspicious_path(r.get("path", ""))), key=_key)
    deleted = sorted((r for r in rows if r.get("deleted")), key=_key)
    deleted_suspicious = [r for r in deleted if _is_suspicious_path(r.get("path", ""))]
    return {"count": len(rows), "items": rows, "dropped_files": dropped,
            "earliest_drop": dropped[0] if dropped else None,
            "deleted": deleted, "deleted_count": len(deleted),
            "deleted_suspicious": deleted_suspicious}


def browser_history(ev: Evidence, downloads_only: bool = False) -> dict:
    """Browser history and downloads — initial-access (download/drive-by) and web-exfil evidence."""
    rows = ev.browser
    if downloads_only:
        rows = [r for r in rows if r.get("type") == "download"]
    downloads = [r for r in ev.browser if r.get("type") == "download"]
    exe_downloads = [d for d in downloads
                     if (d.get("target_path") or d.get("url") or "").lower().endswith(_EXE_SUFFIXES)]
    return {"count": len(rows), "items": rows, "download_count": len(downloads),
            "downloads": downloads, "executable_downloads": exe_downloads}


def wmi_persistence(ev: Evidence) -> dict:
    """WMI event-subscription persistence: __EventFilter -> consumer bindings (T1546.003)."""
    items = ev.wmi
    cmd = [w for w in items
           if "commandline" in (w.get("consumer_type") or "").lower() or w.get("command")]
    return {"count": len(items), "command_consumers": len(cmd), "items": items}


# --------------------------------------------------------------------------
# Detection Depth — fileless / LOLBin / lineage / anti-forensics detectors.
#
# Each is a deterministic function over parsed evidence that returns its matches
# WITH provenance (which host, which event/artifact). They share one input
# surface — every place a command line can appear — so a finding always names
# the row it came from. No network, no model: decoding base64 is deterministic
# and the rulesets below are static and curated in-repo (no online LOLBAS fetch).
# --------------------------------------------------------------------------
def _command_records(ev: Evidence, include_scriptblocks: bool = True) -> list[dict]:
    """Every command line in the evidence, tagged with provenance.

    Covers 4688 process-creation command lines, 4104 PowerShell script blocks,
    and live-process command lines — so the detectors below run against both an
    events export and a live-triage package, degrading to whatever is present.
    """
    recs: list[dict] = []
    for e in ev.events:
        eid = e.get("event_id")
        host = e.get("computer") or ev.host
        if eid == 4688 and (e.get("cmdline") or ""):
            recs.append({"text": e.get("cmdline") or "", "process": (e.get("process") or ""),
                         "host": host, "ts": e.get("ts") or "", "source": "event 4688",
                         "parent": (e.get("parent_process") or ""), "event_id": 4688})
        if eid in SERVICE_INSTALL_IDS and (e.get("cmdline") or ""):
            # a service's ImagePath is the command line the SCM will run: remote-execution
            # tools put cmd/powershell one-liners here, so it is scanned like any other
            recs.append({"text": e.get("cmdline") or "", "process": (e.get("process") or ""),
                         "host": host, "ts": e.get("ts") or "", "source": f"event {eid}",
                         "parent": "services.exe", "event_id": eid})
        if include_scriptblocks and eid == 4104:
            # a command-sized block is read whole (`detail` is a 400-character summary). A
            # library-sized one is not: on a clean server Windows' own modules, read whole,
            # look obfuscated dozens of times over
            full = e.get("cmdline") or ""
            txt = full if 0 < len(full) <= LONG_SCRIPT else (e.get("detail") or full)
            if txt:
                recs.append({"text": txt, "process": "powershell.exe", "host": host,
                             "ts": e.get("ts") or "", "source": "event 4104",
                             "parent": "", "event_id": 4104})
    for p in ev.processes:
        if (p.get("cmdline") or ""):
            recs.append({"text": p.get("cmdline") or "", "process": (p.get("name") or ""),
                         "host": ev.host, "ts": p.get("created") or "", "source": "processes.json" + joined.seen_in(p),
                         "parent": "", "event_id": 0})
    return recs


def _prov(rec: dict) -> str:
    """A one-line provenance string for a command record: host · source · command."""
    host = rec.get("host") or "?"
    ts = (rec.get("ts") + " ") if rec.get("ts") else ""
    return f"{ts}{host} [{rec.get('source','?')}]: {rec.get('text','')[:200]}".strip()


# --- 3a. LOLBin abuse -------------------------------------------------------
# A curated static table of abused signed Windows binaries and the telltale
# argument patterns that distinguish abuse from benign use. Each rule is pure
# data: a binary token, a list of regex that must ALL be present (case-folded),
# the ATT&CK technique(s) it maps to, and a short label. Maintained in-repo —
# no online LOLBAS lookup, so it works on a zero-egress host.
LOLBIN_RULES: list[dict] = [
    {"bin": "certutil", "patterns": [r"certutil", r"(?:-|/)\s*urlcache", r"https?://|ftp://"],
     "techniques": ["T1105"], "label": "certutil URLCache download"},
    {"bin": "certutil", "patterns": [r"certutil", r"(?:-|/)\s*decode"],
     "techniques": ["T1140"], "label": "certutil decode (deobfuscation)"},
    {"bin": "bitsadmin", "patterns": [r"bitsadmin", r"/transfer"],
     "techniques": ["T1105"], "label": "bitsadmin /transfer download"},
    {"bin": "mshta", "patterns": [r"mshta", r"https?://|javascript:|vbscript:"],
     "techniques": ["T1218.005"], "label": "mshta remote/script execution"},
    {"bin": "rundll32", "patterns": [r"rundll32",
                                     r"javascript:|url\.dll|openurl|\\users\\public\\|\\windows\\temp\\|\\appdata\\|\\programdata\\"],
     "techniques": ["T1218.011"], "label": "rundll32 proxy execution"},
    {"bin": "regsvr32", "patterns": [r"regsvr32", r"scrobj\.dll"],
     "techniques": ["T1218.010"], "label": "regsvr32 scrobj.dll (squiblydoo)"},
    {"bin": "wmic", "patterns": [r"wmic", r"process\s+call\s+create|/node:"],
     "techniques": ["T1047"], "label": "wmic process call create / remote exec"},
    {"bin": "msiexec", "patterns": [r"msiexec", r"/i\b|/package", r"https?://"],
     "techniques": ["T1218.007", "T1105"], "label": "msiexec remote package install"},
    {"bin": "installutil", "patterns": [r"installutil", r"/logfile|/logtoconsole|/u\b|/installtype"],
     "techniques": ["T1218.004"], "label": "installutil uninstall-method execution"},
    {"bin": "regasm", "patterns": [r"regasm|regsvcs", r"/u\b|\.dll"],
     "techniques": ["T1218.009"], "label": "regasm/regsvcs proxy execution"},
    {"bin": "msbuild", "patterns": [r"msbuild", r"\.(?:xml|csproj|proj|targets)\b"],
     "techniques": ["T1127.001"], "label": "msbuild inline-task execution"},
    {"bin": "cmstp", "patterns": [r"cmstp", r"/s", r"\.inf"],
     "techniques": ["T1218.003"], "label": "cmstp /s .inf execution"},
    {"bin": "mavinject", "patterns": [r"mavinject", r"/injectrunning|\.dll"],
     "techniques": ["T1218.013", "T1055"], "label": "mavinject DLL injection"},
    {"bin": "esentutl", "patterns": [r"esentutl", r"/y", r"/vss|\\\\\.\\|\.dit\b"],
     "techniques": ["T1003"], "label": "esentutl /y VSS raw copy"},
    {"bin": "forfiles", "patterns": [r"forfiles", r"/c\b"],
     "techniques": ["T1218"], "label": "forfiles command proxy"},
    {"bin": "pcalua", "patterns": [r"pcalua", r"-a\b"],
     "techniques": ["T1218"], "label": "pcalua program-compat exec proxy"},
    {"bin": "control", "patterns": [r"control(?:\.exe)?", r"\.cpl",
                                    r"\\users\\public\\|\\windows\\temp\\|\\appdata\\|\\programdata\\"],
     "techniques": ["T1218.002"], "label": "control.exe .cpl from temp"},
]


def detect_lolbins(ev: Evidence) -> dict:
    """Living-off-the-land binary abuse: signed Windows tools run with attacker arguments.

    Matches a curated static ruleset over 4688 and live process command lines.
    Each hit names the binary, the offending command line, host + source, and the
    ATT&CK technique — so every finding is traceable, never asserted.
    """
    items: list[dict] = []
    for rec in _command_records(ev, include_scriptblocks=False):
        text = (rec["text"] or "")
        low = text.lower()
        for rule in LOLBIN_RULES:
            if all(re.search(p, low) for p in rule["patterns"]):
                techs = list(rule["techniques"])
                if rule["bin"] == "regsvr32" and "http" in low and "T1105" not in techs:
                    techs.append("T1105")
                items.append({
                    "binary": rule["bin"], "label": rule["label"], "techniques": techs,
                    "command": text, "host": rec["host"], "ts": rec["ts"],
                    "source": rec["source"], "provenance": _prov(rec),
                })
    binaries = sorted({i["binary"] for i in items})
    return {"count": len(items), "binaries": binaries, "items": items}


# --- 3b. Command-line / script-block deobfuscation + intent -----------------
_B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
# a call of PowerShell itself: the word as a program, not as part of a folder or another name
_PS_CALL_RE = re.compile(r"(?:^|[\s\"'\\/(&;|=])(?:powershell|pwsh)(?:\.exe)?[\"']?(?=\s|$)", re.I)
_PS_RE = re.compile(r"\b(?:powershell|pwsh)\b", re.I)
_WORD_RE = re.compile(r"\"([^\"]*)\"|'([^']*)'|(\S+)")
# PowerShell's own switches that take a value, so that the value is not read as the command
_PS_VALUED = ("executionpolicy", "ep", "windowstyle", "version", "inputformat", "if", "outputformat", "of", "configurationname", "psconsolefile",
              "workingdirectory", "wd", "settingsfile", "custompipename")


def _own_switches(text: str, process: str = "") -> list[tuple[str, str]]:
    """(switch, value) pairs that PowerShell reads itself in each call. PowerShell stops at -File, at
    -Command and at the first word that is no switch: what follows belongs to the script."""
    starts = [m.end() for m in _PS_CALL_RE.finditer(text)][:20]
    if not starts and (process or "").lower() in ("powershell.exe", "pwsh.exe"):
        starts = [0]
    out = []
    for a in starts:
        words = (next(g for g in (*m.groups(), "") if g is not None) for m in _WORD_RE.finditer(text, a))
        for _ in range(40):
            w = next(words, "")
            if w[:1] not in ("-", "/") or len(w) < 2:
                break
            name, colon, value = w[1:].lower().partition(":")
            if "file".startswith(name) or "command".startswith(name) or name == "commandwithargs":
                break
            coded = "encodedcommand".startswith(name) or name == "ec"
            if not colon and (coded or any(v.startswith(name) for v in _PS_VALUED)):
                value = next(words, "")
            out.append((name, value if not colon else w.partition(":")[2]))
    return out


def _encoded(text: str, process: str = "") -> bool:
    """A PowerShell command given in base64, or taken encoded from a variable."""
    for name, value in _own_switches(text, process):
        if not value or not ("encodedcommand".startswith(name) or name == "ec"):
            continue
        if len(name) > 2 or value[0] in "%$" or (re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value) and (len(value) >= 16 or _try_b64(value))):
            return True
    return False


def _hidden(text: str, process: str = "") -> bool:
    return any("windowstyle".startswith(n) and v and ("hidden".startswith(v.lower()) or v == "1") for n, v in _own_switches(text, process))


def _packed(token: str) -> bool:
    """A long blob of mixed characters: base64 of something that is not text. A path, a GUID, a hash
    or a long name lacks one of the three character kinds or is less mixed."""
    return (len(token) >= 40 and re.search(r"[a-z]", token) and re.search(r"[A-Z]", token) and len(re.findall(r"\d", token)) >= 3
            and _shannon_entropy(token) >= 4.0 and not (len(token) <= 200 and re.search(r"(?:^|/)[A-Za-z]{4,}(?:/[A-Za-z]{4,}){2,}", token)))

# intent -> (compiled patterns, technique ids). Pure data; matched against the
# raw command AND any base64 we decode out of it.
INTENT_RULES: list[dict] = [
    {"tag": "download_cradle",
     "patterns": [r"net\.webclient", r"downloadstring", r"downloadfile", r"downloaddata",
                  r"invoke-webrequest", r"\biwr\b", r"\bcurl\b", r"\bwget\b",
                  r"\b(?:irm|invoke-restmethod)\b[^|;\n]{0,80}https?://",
                  r"start-bitstransfer"], "together": [(r"certutil", r"https?://")],
     "techniques": ["T1105"], "label": "remote download cradle"},
    {"tag": "in_memory_exec",
     "patterns": [r"\biex\b", r"invoke-expression", r"\[scriptblock\]::create", r"icm\s+-script"],
     "techniques": ["T1059.001"], "label": "in-memory script execution (IEX)"},
    {"tag": "script_socket",
     "patterns": [], "together": [(r"net\.sockets\.tcpclient", r"getstream")],
     "techniques": ["T1059.001"], "label": "a script that talks over a raw socket"},
    {"tag": "reflective_load",
     # a load from bytes. LoadWithPartialName and LoadFrom name a file and are in countless admin scripts
     "patterns": [r"\[(?:system\.)?reflection\.assembly\]::load\s*\(", r"\[(?:system\.)?appdomain\]::currentdomain\s{0,5}\.\s{0,5}load\s*\(",
                  r"(?s)\$(\w{1,40})\s{0,5}=\s{0,5}\[(?:system\.)?appdomain\]::currentdomain\b.{0,600}?\$\1\.load\s*\("],
     "together": [(r"definedynamicassembly", r"getdelegateforfunctionpointer")],
     "techniques": ["T1055"], "label": "reflective assembly load"},
    {"tag": "amsi_etw_bypass",
     "patterns": [r"amsiutils", r"amsiinitfailed", r"\[ref\]\.assembly\.gettype",
                  r"etweventwrite", r"amsiscanbuffer"],
     "techniques": ["T1562.001"], "label": "AMSI / ETW bypass"},
    {"tag": "process_injection",
     # writing into another process, or allocating memory and running what is put there. DllImport or
     # VirtualAlloc on its own is how ordinary scripts reach Windows
     "patterns": [r"writeprocessmemory", r"createremotethread", r"ntcreatethreadex", r"queueuserapc", r"ntmapviewofsection"],
     "together": [(r"virtualalloc", r"createthread|getdelegateforfunctionpointer|enum\w{0,20}windows|enumsystemlocales|callwindowproc")],
     "techniques": ["T1055"], "label": "in-memory injection primitives"},
]

# stealth launch flags (PowerShell) — not malicious alone, but corroborating.
_STEALTH_RE = [
    (r"(?:-|/)w(?:indowstyle)?\s+hidden|-w\s+hidden", "hidden window"),
    (r"(?:-|/)nop(?:rofile)?\b", "no profile"),
    (r"(?:-|/)(?:ep|executionpolicy)\s+bypass|-ep\s+bypass", "execution-policy bypass"),
    (r"(?:-|/)noni|noninteractive", "non-interactive"),
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _try_b64(blob: str) -> str:
    """Best-effort base64 decode: UTF-16LE first (PowerShell -enc), then UTF-8.

    Returns "" when the blob is not valid base64 or decodes to mostly non-text.
    Deterministic and offline — decoding bytes already on the host, never fetching.
    """
    s = blob.strip()
    pad = (-len(s)) % 4
    try:
        raw = base64.b64decode(s + ("=" * pad), validate=False)
    except (binascii.Error, ValueError):
        return ""
    for enc in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
        # code is mostly ASCII, whatever language its strings are in. Any long name "decodes" as UTF-16
        # to a run of rare CJK characters
        printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
        ascii_ = sum(1 for c in text if " " <= c <= "~" or c in "\r\n\t")
        if text and printable / len(text) >= 0.85 and ascii_ / len(text) >= 0.6:
            return text.replace("\x00", "")
    return ""


def _decode_command(text: str) -> tuple[str, bool]:
    """Decode -EncodedCommand / FromBase64String blobs out of a command.

    Returns (decoded_concatenation, had_encoding). had_encoding is True whenever an
    encoding flag/primitive was present even if the blob itself didn't decode.
    """
    decoded: list[str] = []
    had_encoding = _encoded(text) or "frombase64string" in text.lower()
    # decode every long base64 token; that captures both -enc <blob> and
    # [Convert]::FromBase64String('<blob>') forms without parsing the syntax.
    for m in _B64_RE.finditer(text):
        dec = _try_b64(m.group(0))
        if dec:
            decoded.append(dec)
    return ("\n".join(decoded), had_encoding)


# "{2}{0}{1}" -f ...; the bounds and the look-behind keep a long run of placeholders linear
_FORMAT_RE = re.compile(r"(?<!\})((?:\{\d{1,3}\}){2,60})(?=[^'\"]{0,40}['\"]\s{0,5}\)?\s{0,5}-f\b)")
_REASSEMBLY = [re.compile(p) for p in (
    r"\[char\]\s{0,5}\(?\s{0,5}(?:0x)?\d(?:.{0,60}?\[char\]\s{0,5}\(?\s{0,5}(?:0x)?\d){2}",              # [char]73+[char]69+[char]88
    r"\(\s{0,5}(?:(['\"]).{1,4}?\1\s{0,5},\s{0,5}){1,60}(['\"]).{1,4}?\2\s{0,5}\)\s{0,5}-join\s{0,5}(?:''|\"\")",     # ('ie','x') -join ''
    r"&\s{0,5}\(\s{0,5}(['\"])[^'\"]{1,6}\1\s{0,5}\+",                                                    # & ('ie'+'x')
    r"\[char\[\]\]\s{0,5}\(?\s{0,5}\d{1,3}\s{0,5},",                                                    # [char[]](73,69,88)
    r"\d{1,3}\s{0,5},\s{0,5}\d{1,3}\s{0,5}\)?\s{0,5}\|\s{0,5}(?:%|foreach(?:-object)?)\s{0,5}\{[^}]{0,80}\[char\]",   # 73,69,88|%{[char]$_}
    r"-split\s{0,5}['\"][^'\"]{0,20}['\"]\s{0,5}\)?\s{0,5}\|\s{0,5}(?:%|foreach(?:-object)?)\s{0,5}\{[^}]{0,80}\[char\]",
    r"\$(?:env:)?\w{1,40}\[\s{0,5}\d{1,3}(?:\s{0,5},\s{0,5}\d{1,3}){2,40}\s{0,5}\]\s{0,5}\)?\s{0,5}-join\s{0,5}(?:''|\"\")",   # $env:comspec[4,24,25]-join''
    r"-join\s{0,5}\(?\s{0,5}\$\w{1,40}\[\s{0,5}-1\s{0,5}\.\.|\[\s{0,5}-1\s{0,5}\.\.[^\]]{0,40}\]\s{0,5}\)?\s{0,5}-join\s{0,5}(?:''|\"\")",       # a reversed string
)]


def _intent_matches(rule: dict, text: str) -> bool:
    """One of the rule's patterns, or both halves of one of its pairs, in any order."""
    return any(re.search(p, text) for p in rule["patterns"]) or any(
        re.search(a, text) and re.search(b, text) for a, b in rule.get("together", ()))


def _obfuscation(text: str, process: str, had_encoding: bool, script: bool) -> list[str]:
    """Why a command counts as obfuscated ([] when it does not)."""
    low, out = text.lower(), []
    if had_encoding:
        out.append("base64-encoded command")
    token = max((m.group(0) for m in _B64_RE.finditer(text) if _packed(m.group(0))), key=len, default="")
    if token:
        out.append(f"high-entropy blob ({_shannon_entropy(token):.1f} bits)")
    # a backtick inside a word that is not one of PowerShell's own escapes (`n, `r, `t ...)
    if len(re.findall(r"(?<=\w)`(?=[A-Zc-dg-mo-qsw-z])", text)) >= 3:
        out.append("backtick obfuscation")
    # -join / -split / [char] are PowerShell operators. Outside PowerShell the same text means something
    # else (certutil -urlcache -split is a certutil switch). Joining a list is everyday code; joining a
    # command's pieces, or numbers turned into letters, is not
    is_ps = process.lower() in ("powershell.exe", "pwsh.exe") or script or bool(_PS_RE.search(low))
    if is_ps and any(p.search(low) for p in _REASSEMBLY):
        out.append("char-array / join-split reassembly")
    # placeholders out of order, as in "{2}{0}{1}" -f 'x','y','z'. In order is ordinary formatting
    if any(sorted(n) != n for n in ([int(x) for x in re.findall(r"\d+", m.group(1))] for m in _FORMAT_RE.finditer(low))):
        out.append("format-string obfuscation")
    if len(token) >= 200:
        out.append("very long single-line base64")
    return out


def analyze_command_intent(ev: Evidence) -> dict:
    """Decode obfuscated commands and classify intent (download/exec/inject/bypass).

    Decodes PowerShell -EncodedCommand and FromBase64String blobs (deterministic,
    offline), re-scans the cleartext for intent patterns, and flags obfuscation by
    entropy / reassembly tells. Each result carries the matched intent tags, the
    obfuscation flag, the decoded text, and provenance.
    """
    items: list[dict] = []
    for rec in _command_records(ev, include_scriptblocks=True):
        text = rec["text"] or ""
        low = text.lower()
        decoded, had_encoding = _decode_command(text)
        had_encoding = had_encoding or _encoded(text, rec["process"])
        scan = (low + "\n" + decoded.lower()) if decoded else low

        tags: list[str] = []
        techniques: list[str] = []
        for rule in INTENT_RULES:
            if _intent_matches(rule, scan):
                tags.append(rule["tag"])
                for t in rule["techniques"]:
                    if t not in techniques:
                        techniques.append(t)

        obf_reasons = _obfuscation(text, rec["process"], had_encoding, rec["event_id"] == 4104)
        token = max((m.group(0) for m in _B64_RE.finditer(text) if _packed(m.group(0))), key=len, default="")
        stealth = [name for pat, name in _STEALTH_RE if re.search(pat, low)]

        if had_encoding or token or (decoded and len(decoded) >= 16):
            for t in ("T1027", "T1140"):
                if t not in techniques:
                    techniques.append(t)
        if obf_reasons and "T1027" not in techniques:
            techniques.append("T1027")

        if tags or obf_reasons or stealth:
            items.append({
                "command": text, "decoded": decoded, "intent": tags,
                "obfuscated": bool(obf_reasons), "obfuscation": obf_reasons,
                "stealth_flags": stealth, "techniques": techniques,
                "host": rec["host"], "ts": rec["ts"], "source": rec["source"],
                "provenance": _prov(rec),
            })
    decoded_count = sum(1 for i in items if i["decoded"])
    return {"count": len(items), "decoded_count": decoded_count, "items": items}


# --- 3c. Process-lineage anomalies ------------------------------------------
_OFFICE = ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe")
_WEB_SERVERS = ("w3wp.exe", "tomcat.exe", "tomcat9.exe", "nginx.exe", "httpd.exe", "apache.exe")
_SHELLS = ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
           "mshta.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe")
_SCRIPT_SHELLS = ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe")
_PROXY_PARENTS = ("mshta.exe", "regsvr32.exe", "rundll32.exe")
_LSASS_TOOLS = ("procdump.exe", "procdump64.exe", "comsvcs.dll", "rundll32.exe", "taskmgr.exe",
                "sqldumper.exe", "werfault.exe")


def _lineage_pairs(ev: Evidence) -> list[dict]:
    """(parent, child) pairs with provenance, from live processes (ppid) and 4688."""
    pairs: list[dict] = []
    parent_of = joined.parent_finder(ev)
    for p in ev.processes:
        parent = parent_of(p)
        child_name = (p.get("name") or "")
        if child_name:
            pairs.append({
                "parent": ((parent or {}).get("name") or "").lower(),
                "child": child_name.lower(),
                "child_cmdline": p.get("cmdline") or "", "parent_cmdline": (parent or {}).get("cmdline") or "",
                "host": ev.host, "ts": p.get("created") or "", "source": "processes.json" + joined.seen_in(p),
            })
    for e in ev.events:
        if e.get("event_id") == 4688 and (e.get("process") or ""):
            pairs.append({
                "parent": (e.get("parent_process") or "").lower(),
                "child": (e.get("process") or "").lower(),
                "child_cmdline": e.get("cmdline") or "", "parent_cmdline": "",
                "host": e.get("computer") or ev.host, "ts": e.get("ts") or "", "source": "event 4688",
            })
    return pairs


def detect_lineage_anomalies(ev: Evidence) -> dict:
    """Anomalous parent→child process lineage (e.g. Office or a web server spawning a shell).

    Reads the process tree (live ppid→pid) and 4688 parent/child. Flags the classic
    execution-lineage tells of fileless intrusion; each finding names both processes,
    their command lines, host + source, and the ATT&CK technique.
    """
    items: list[dict] = []
    for pr in _lineage_pairs(ev):
        parent, child = pr["parent"], pr["child"]
        low = (pr["child_cmdline"] or "").lower()
        reason = techniques = None
        # lsass access is a process-level tell that needs no known parent
        if "lsass" in low and (child in _LSASS_TOOLS or "comsvcs" in low or "minidump" in low):
            reason = f"{child or 'a process'} accessed lsass (credential dumping): {pr['child_cmdline'][:120]}"
            techniques = ["T1003.001"]
        elif not parent or not child:
            continue
        elif parent in _OFFICE and child in _SHELLS:
            reason = f"Office application {parent} spawned {child}"
            techniques = ["T1566.001", "T1059"]
        elif parent in _WEB_SERVERS and child in _SHELLS:
            reason = f"web server {parent} spawned {child} (web shell)"
            techniques = ["T1059.003" if child == "cmd.exe" else "T1059", "T1505.003"]
        elif parent == "wmiprvse.exe" and child in _SCRIPT_SHELLS:
            reason = f"WMI provider {parent} spawned {child} (remote WMI execution)"
            techniques = ["T1047", "T1059"]
        elif parent in _PROXY_PARENTS and child in _SCRIPT_SHELLS:
            reason = f"proxy binary {parent} spawned {child}"
            techniques = ["T1218", "T1059"]
        elif parent in ("services.exe", "svchost.exe") and child in _SCRIPT_SHELLS:
            reason = f"service host {parent} spawned interactive {child}"
            techniques = ["T1059", "T1543.003"]
        if reason and techniques:
            arrow = f"{parent or '?'} -> {child or '?'}"
            prov = (f"{(pr['ts'] + ' ') if pr['ts'] else ''}{pr['host']} [{pr['source']}]: "
                    f"{arrow}").strip()
            items.append({
                "parent": parent, "child": child, "reason": reason, "techniques": techniques,
                "parent_cmdline": pr["parent_cmdline"], "child_cmdline": pr["child_cmdline"],
                "host": pr["host"], "ts": pr["ts"], "source": pr["source"], "provenance": prov,
            })
    return {"count": len(items), "items": items}


# --- 3d. Anti-forensics, deepened + timestomp -------------------------------
# command-line tradecraft for covering tracks, as static regex + technique data.
ANTIFORENSIC_CMD_RULES: list[dict] = [
    {"patterns": [r"vssadmin", r"delete\s+shadows"], "techniques": ["T1490"],
     "label": "VSS shadow-copy deletion"},
    {"patterns": [r"wmic", r"shadowcopy", r"delete"], "techniques": ["T1490"],
     "label": "WMIC shadowcopy deletion"},
    {"patterns": [r"vssadmin", r"resize\s+shadowstorage"], "techniques": ["T1490"],
     "label": "VSS shadowstorage resize (recovery sabotage)"},
    {"patterns": [r"\bwbadmin\b", r"delete\s+(?:catalog|systemstatebackup|backup)"],
     "techniques": ["T1490"], "label": "wbadmin backup deletion"},
    {"patterns": [r"bcdedit", r"recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures"],
     "techniques": ["T1490"], "label": "bcdedit recovery disable"},
    {"patterns": [r"fsutil", r"usn", r"deletejournal"], "techniques": ["T1070"],
     "label": "USN change-journal deletion"},
    {"patterns": [r"wevtutil", r"\bcl\b|clear-log"], "techniques": ["T1070.001"],
     "label": "wevtutil event-log clear"},
    {"patterns": [r"clear-eventlog"], "techniques": ["T1070.001"], "label": "Clear-EventLog"},
    {"patterns": [r"remove-eventlog"], "techniques": ["T1070.001"], "label": "Remove-EventLog"},
    {"patterns": [r"(?:sc|net)\s+stop\s+eventlog|stop-service\s+.*eventlog"],
     "techniques": ["T1562.001"], "label": "EventLog service stop"},
    {"patterns": [r"cipher", r"/w"], "techniques": ["T1070.004"], "label": "cipher /w secure wipe"},
    {"patterns": [r"\bsdelete\b"], "techniques": ["T1070.004"], "label": "sdelete secure wipe"},
    {"patterns": [r"set-mppreference\b[^|;\n]{0,200}-disable\w{1,40}[\s:]{1,5}(?!\$?false|0\b)"], "techniques": ["T1562.001"],
     "label": "Defender tampering (Set-MpPreference -Disable...)"},
    {"patterns": [r"add-mppreference", r"exclusionpath|exclusionextension"],
     "techniques": ["T1562.001"], "label": "Defender exclusion added"},
    {"patterns": [r"clear-history"], "techniques": ["T1070"], "label": "PowerShell history clear"},
    {"patterns": [r"del\b.*consolehost_history|remove-item.*consolehost_history"],
     "techniques": ["T1070"], "label": "PSReadLine history file deletion"},
]

# service-control events that can signal EventLog tampering (best-effort).
_SVC_TAMPER_IDS = {7035, 7036, 7040}


def detect_antiforensics(ev: Evidence) -> dict:
    """Evidence the attacker tried to cover their tracks.

    Keeps the original log-clearing detection (events 1102 / 104) and adds, from
    command lines, the broader anti-forensic toolkit: VSS / shadow deletion,
    USN-journal deletion, event-log tampering, secure wipe, Defender tampering,
    and history clearing — each with its host, source, and ATT&CK technique. When
    a log was cleared, it also quantifies the resulting visibility blind spot.
    """
    log_clears = [x for x in ev.events if is_log_clear(x)]
    items: list[dict] = []
    for e in log_clears:
        eid = e.get("event_id")
        items.append({
            "technique": "T1070.001", "techniques": ["T1070.001"],
            "label": "Security audit log cleared" if eid == 1102 else "System event log cleared",
            "command": "", "host": e.get("computer") or ev.host, "ts": e.get("ts") or "",
            "source": f"event {eid}", "event_id": eid,
            "provenance": (f"{e.get('ts','')} {e.get('computer') or ev.host} event {eid}: "
                           f"{e.get('detail','')}".strip() + _source_suffix(e)),
        })
    for rec in _command_records(ev, include_scriptblocks=True):
        low = (rec["text"] or "").lower()
        for rule in ANTIFORENSIC_CMD_RULES:
            if all(re.search(p, low) for p in rule["patterns"]):
                items.append({
                    "technique": rule["techniques"][0], "techniques": list(rule["techniques"]),
                    "label": rule["label"], "command": rec["text"], "host": rec["host"],
                    "ts": rec["ts"], "source": rec["source"], "event_id": rec["event_id"],
                    "provenance": _prov(rec),
                })

    # blind-spot quantification: each cleared log opens a window before it during
    # which events are unavailable on this host.
    blind_spots = [{
        "host": c["host"], "cleared_at": c["ts"], "event_id": c["event_id"],
        "note": (f"{c['label']} at {c['ts'] or 'unknown time'} on {c['host']}; events before "
                 "this are unavailable on-host — recover from forwarded logs / SIEM."),
    } for c in items if c.get("event_id") in ANTIFORENSIC_EVENT_IDS]

    return {"count": len(items), "items": items, "blind_spots": blind_spots,
            "log_clear_count": len(log_clears),
            "note": "Event ID 1102 indicates the Security audit log was cleared."}


# --- 3d. Timestomp detection (SI 0x10 vs FN 0x30) ---------------------------
def _frac(ts: str) -> str:
    """Fractional-seconds component of an ISO timestamp ('' if none)."""
    m = re.search(r"\d{2}:\d{2}:\d{2}\.(\d+)", ts or "")
    return m.group(1).rstrip("0") if m else ""


_STOMP_TOGETHER = 600      # s: files that arrived this close to each other came as one set
_STOMP_SET = 3             # files: a set this large is an installer, an update or an archive
_PROGRAM_FILE = re.compile(r"\.(?:exe|dll|sys|scr|com|ocx|cpl|ps1|bat|cmd|vbs|js|hta|aspx?|jsp|php)$", re.I)


def detect_timestomping(ev: Evidence) -> dict:
    """Files whose $STANDARD_INFORMATION times (0x10) look older than their $FILE_NAME times (0x30).

    Windows writes the second set when the record is made, and programs can write the first. An installer, an
    update, an archive and a move from another drive do that too: they keep the times a file had before. So a
    difference alone is listed in `ordinary`. It is counted in `items` for a program file with both marks (created
    before its own record, and whole seconds where the record has fractions) that did not arrive with a set of
    others like it. Rows without $FILE_NAME times are skipped, never guessed. The collector's own listing (2.14+)
    covers a few folders only, so such a set would not show there and nothing from it is counted.
    """
    marked = []
    for f in ev.filesystem:
        si_c, fn_c = f.get("created") or "", f.get("fn_created") or ""
        if not fn_c:                       # no $FILE_NAME data: cannot compare
            continue
        reasons: list[str] = []
        si_c, fn_c = str(si_c), str(fn_c)
        lead = timeutil.seconds_between(fn_c, si_c) if si_c else None
        earlier = lead is not None and lead > 0
        if earlier:
            reasons.append(f"SI-created ({si_c}) precedes FN-created ({fn_c}): the file carries a time from before its record was made")
        si_m, fn_m = str(f.get("modified") or ""), str(f.get("fn_modified") or "")
        whole = bool(lead is not None and not _frac(si_c) and _frac(fn_c))
        if whole:
            reasons.append("SI timestamps have zeroed sub-seconds while FN does not")
        elif si_m and fn_m and not _frac(si_m) and _frac(fn_m):
            reasons.append("SI modified has zeroed sub-seconds while FN does not")
        if reasons:
            marked.append((f, reasons, earlier and whole, timeutil.parse(fn_c)))
    # the set a file came with: other program files with both marks. A different file's old time says nothing about this one
    arrived = sorted({(str(f.get("path") or "").lower(), at.timestamp()) for f, _, both, at in marked if both and at and _PROGRAM_FILE.search(str(f.get("path") or ""))}, key=lambda x: x[1])
    times = [t for _, t in arrived]
    items, ordinary = [], []
    for f, reasons, both, at in marked:
        path = str(f.get("path") or "")
        beside = bisect_right(times, at.timestamp() + _STOMP_TOGETHER) - bisect_left(times, at.timestamp() - _STOMP_TOGETHER) - 1 if at else 0
        why = ("only one of the two marks is there" + ("" if _frac(str(f.get("fn_created") or "")) else ", and this export has no fractions of a second to show the other") if not both
               else "it is not a program file" if not _PROGRAM_FILE.search(path)
               else "the live listing covers only a few folders, so whether it came with an installer or an archive is not known. A full $MFT would show it" if f.get("times_from") == "live"
               else f"{beside} other program files with such times arrived within ten minutes of it, as with an installer, an update or an archive" if beside >= _STOMP_SET else "")
        (ordinary if why else items).append({
            "path": path, "name": f.get("name") or "",
            "si_created": f.get("created") or "", "fn_created": f.get("fn_created") or "", "si_modified": f.get("modified") or "", "fn_modified": f.get("fn_modified") or "",
            "techniques": [] if why else ["T1070.006"], "reasons": reasons, "why": why, "host": ev.host,
            "source": "filesystem.json ($MFT SI/FN)", "times_from": f.get("times_from") or "",
            "provenance": f"{ev.host} [$MFT]: {path} \u2014 {'; '.join(reasons)}" + (f". {why}" if why else ""),
        })
    return {"count": len(items), "items": items, "ordinary": ordinary}


# --- evidence helpers for the ATT&CK rules (per-technique provenance pull) ---
def _lolbin_ev(ev: Evidence, *ids: str) -> list[str]:
    return [f"{i['provenance']} [{i['label']}]" for i in detect_lolbins(ev)["items"]
            if any(t in ids for t in i["techniques"])]


def _intent_ev(ev: Evidence, *ids: str) -> list[str]:
    # map_attack reads the commands once and keeps the answer on the evidence while its rules run
    return [i["provenance"] for i in (ev.__dict__.get("_intent") or analyze_command_intent(ev))["items"]
            if any(t in ids for t in i["techniques"])]


def _lineage_ev(ev: Evidence, *ids: str) -> list[str]:
    return [f"{i['provenance']} — {i['reason']}" for i in detect_lineage_anomalies(ev)["items"]
            if any(t in ids for t in i["techniques"])]


def _antiforensic_ev(ev: Evidence, *ids: str) -> list[str]:
    return [f"{i['provenance']} [{i['label']}]" for i in detect_antiforensics(ev)["items"]
            if any(t in ids for t in i["techniques"])]


def _stomps(ev: Evidence) -> dict:
    # map_attack compares the times once and keeps the answer on the evidence while its rules run
    return ev.__dict__.get("_stomped") or detect_timestomping(ev)


def _timestomp_ev(ev: Evidence, telling: bool = True) -> list[str]:
    return [i["provenance"] for i in _stomps(ev)["items" if telling else "ordinary"]]


def _deleted_dropper_ev(ev: Evidence) -> list[str]:
    out = []
    for r in ev.filesystem:
        if r.get("deleted") and _is_suspicious_path(r.get("path", "")):
            out.append(f"{ev.host} [$MFT]: deleted record {r.get('path','')} "
                       f"(InUse=false, created {r.get('created','')})")
    return out


# --- MITRE ATT&CK mapping ---------------------------------------------------
TACTIC_ORDER = [

    "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
]


def _e(e: dict) -> str:
    return (f"{e['ts']} {e['process'] or 'event ' + str(e['event_id'])} — {e['detail'] or e.get('cmdline', '')}"
            f"{_source_suffix(e)}")


def _r(r: dict) -> str:
    return f"{r['hive']}\\{r['key']} :: {r['value_name']}={r['value_data']}{joined.seen_in(r)}"


def _comes_with_windows(w: dict) -> bool:
    """The one permanent WMI subscription Windows sets up itself: it writes service events to a log.
    All of it has to match, because an attacker can take the name."""
    return (w.get("filter_name") == "SCM Event Log Filter" and w.get("consumer_name") == "SCM Event Log Consumer"
            and w.get("consumer_type") == "NTEventLogEventConsumer" and not w.get("command")
            and " ".join(str(w.get("query") or "").lower().split()) == "select * from msft_scmeventlogevent")


# where installed programs live; a path that leaves it again ("..") does not count
_PROGRAM_FOLDERS = re.compile(r'^\W*(?:(?:\\\?\?\\)?[a-z]:\\(?:windows|program files(?: \(x86\))?|progra~[12])\\|(?:\\systemroot|%systemroot%|%windir%|%programfiles(?:\(x86\))?%)\\|system32\\)', re.I)
_DEFENDER = re.compile(r"[a-z]:\\(?:programdata\\microsoft\\windows defender|program files\\windows defender)\\(?!.*\.\.)", re.I)
# places where ordinary users can write, also as variables and short names, other machines' shares, and
# folders where Windows never keeps a program. A domain's own logon scripts (NETLOGON, SYSVOL) are the
# one share every member runs from, and it is reached by name
_ODD_PLACE = re.compile(
    r"\\(?:users|perflogs|temp|tmp|downloads|appdata|\$recycle\.bin)\\|[a-z]:\\users~?\d?\\|\\programdata\\|\\progra~3\\|[a-z]:\\intel\\"
    r"|\\windows\\(?:tasks|debug|tracing|temp|fonts|help|media|cursors|inf|web)\\|\\spool\\drivers\\color\\|\.\.\\"
    r"|(?:^|[\s\"'])[a-z]:\\[^\\\s\"']{1,60}\.(?:exe|scr|com|dll|vbs|hta)\b"
    r"|%(?:temp|tmp|appdata|localappdata|public|programdata|allusersprofile|userprofile)%|\$\{?env:(?:temp|tmp|appdata|localappdata|public|programdata|userprofile)\b"
    r"|(?<![\w:\\])\\\\(?![?.]\\)(?!(?!\d{1,3}\.\d{1,3}\.)[\w.-]{1,255}\\(?:netlogon|sysvol)\\)[\w.$@-]{1,255}\\", re.I)
_URL = re.compile(r"\b(?:https?|ftp)://", re.I)
_SLASHED = re.compile(r"(?<![\w:/])(?:[a-z]:|/)/[\w.@$-][^\s\"'|;]{0,1000}", re.I)
_STEP_BACK = re.compile(r"\\[^\\\"\s:]{1,120}\\\.\.(?=\\)")
# commands that stand out whatever starts them: backups and recovery removed, an account made by hand, defenses stopped, a shell on a socket
_STANDS_OUT = re.compile(
    r"vssadmin(?:\.exe)?\s{1,5}(?:delete|resize)\s|shadowcopy\s{1,5}delete|wbadmin(?:\.exe)?\s{1,5}delete\s|recoveryenabled\s{1,5}no\b|bootstatuspolicy\s{1,5}ignore"
    r"|\bnet1?(?:\.exe)?\s{1,5}(?:user|localgroup|group)\s[^|&;\n]{1,200}/add\b|(?:stop-service|\bsc(?:\.exe)?\s{1,5}(?:stop|delete|config)|\bnet1?\s{1,5}stop)\s[^|&;\n]{0,80}(?:windefend|sense|wdnissvc|eventlog|sysmon)"
    r"|\bnc(?:at|64)?(?:\.exe)?\s[^|&;\n]{0,80}-e\s", re.I)
_DUMPING = re.compile(r"sekurlsa::|lsadump::|invoke-mimikatz|privilege::debug|comsvcs(?:\.dll)?[\s,\"']{1,5}(?:minidump|#\+?0*24)|minidump\s+\d|procdump\S*\s[^|;]{0,80}lsass", re.I)
_TAMPER = re.compile(r"(?:set|add)-mppreference\b[^|;\n]{0,200}-(?:disable\w{1,40}[\s:]{1,5}(?!\$?false|0\b)|exclusion)", re.I)
_CHOCOLATEY = re.compile(r"https://(?:community\.)?chocolatey\.org/install\.ps1", re.I)     # the package manager's own published install line

# programs that run what they are given: their own place says nothing, their arguments do
_HOST_PROGRAMS = re.compile(r"(?:^|[\\\s\"'/])(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msiexec|installutil|regasm|regsvcs|msbuild|forfiles|conhost)(?:\.exe)?(?=[\s\"']|$)|%comspec%", re.I)
_IN_WINDOWS_ITSELF = re.compile(r'^\W*(?:(?:\\\?\?\\)?[a-z]:\\windows|\\systemroot|%systemroot%|%windir%)\\(?!explorer\.exe|notepad\.exe|regedit\.exe|hh\.exe|splwow64\.exe)[^\\"\s]{1,80}(?=[\s"]|$)', re.I)


def _plain_path(command: str) -> str:
    """The command with forward slashes in its paths turned round and `x\\..` steps taken."""
    text = _SLASHED.sub(lambda m: m.group(0).replace("/", "\\"), command or "")
    for _ in range(10):
        text, n = _STEP_BACK.subn("", text)
        if not n:
            break
    return text


def _odd_place(command: str) -> bool:
    return bool(_ODD_PLACE.search(_DEFENDER.sub("", _plain_path(command))))


def _in_program_folder(command: str) -> bool:
    return bool(_DEFENDER.search(command or "") or _PROGRAM_FOLDERS.match(_plain_path(command))) and not _odd_place(command)


def _telling(command: str, process: str = "") -> bool:
    """A command that shows more than which program ran. Only a command with none of these marks is
    ordinary: encoded, hidden, downloading, an abused tool, credential dumping, Defender switched off,
    or anything in a place where users can write or on another machine."""
    if not command:
        return False
    if (_alarming(command, process) or _odd_place(command) or _STANDS_OUT.search(command) or _IN_WINDOWS_ITSELF.match(command)
            or (_URL.search(command) and _HOST_PROGRAMS.search(command))):
        return True
    low = command.lower()
    decoded, had = _decode_command(command)
    if _obfuscation(command, process, had, False):
        return True
    scan = low + "\n" + decoded.lower()
    return any(_intent_matches(r, scan) for r in INTENT_RULES) or any(
        all(re.search(p, low) for p in r["patterns"]) for r in LOLBIN_RULES)


def _alarming(command: str, process: str = "") -> bool:
    """The part of `_telling` that ordinary administration does not explain: enough to be the first
    malicious activity on a host. A place alone is never enough."""
    if not command:
        return False
    low = command.lower()
    if _encoded(command, process) or _hidden(command, process) or _DUMPING.search(command) or _TAMPER.search(command):
        return True
    # a script in the folder every user shares; a script in Temp is what installers and Ansible run
    if _PS_RE.search(command) and re.search(r"[-/]f(?:i(?:le?)?)?\s{1,5}[\"']?[a-z]:\\users\\public\\", _plain_path(command), re.I):
        return True
    scan = _CHOCOLATEY.sub("", low + "\n" + _decode_command(command)[0].lower())
    tags = {r["tag"] for r in INTENT_RULES if _intent_matches(r, scan)}
    if _CHOCOLATEY.search(command) and not _URL.search(scan):
        tags.discard("download_cradle")
    return bool(tags & {"amsi_etw_bypass", "process_injection"} or {"download_cradle", "in_memory_exec"} <= tags or {"script_socket", "in_memory_exec"} <= tags)


def _powershell_ev(ev: Evidence, telling: bool) -> list[str]:
    out = [_e(e) for e in ev.events if (e["process"] or "").lower() == "powershell.exe" and _telling(e.get("cmdline") or "", "powershell.exe") == telling]
    return out + [f"{p.get('name', '')} {p.get('cmdline') or ''}".strip() + joined.seen_in(p) for p in ev.processes
                  if (p.get("name") or "").lower() == "powershell.exe" and _telling(p.get("cmdline") or "", "powershell.exe") == telling]


def _odd_place_ev(ev: Evidence, windows_name: bool) -> list[str]:
    """Programs running from a user-writable folder, by whether they carry a Windows program's name."""
    return [f"{p.get('name', '')} {p.get('path', '')}".strip() + joined.seen_in(p) for p in ev.processes
            if p.get("path") and any(s in p["path"].lower() for s in SUSPICIOUS_PATHS)
            and ((p.get("name") or "").lower() in sysmon._SYSTEM_NAMES) == windows_name]


def _service_key_ev(ev: Evidence, telling: bool) -> list[str]:
    """Registered services that run something from a place where users can write. A program in ProgramData
    is not telling on its own: package managers run services from there. A script host given a file there is."""
    out = []
    for row in ev.registry:
        cmd = row.get("value_data") or ""
        if row["category"] != "service" or row["value_name"] != "ImagePath" or not (_odd_place(cmd) or _alarming(cmd)):
            continue
        own = re.match(r'^\W*[a-z]:\\programdata\\[^"]*?\.(?:exe|sys)\b', cmd, re.I)
        rest = cmd[own.end():] if own else cmd
        plain = bool(own) and ".." not in cmd and not _HOST_PROGRAMS.search(rest) and not _odd_place(rest) and not _alarming(cmd)
        if (plain or _is_captures_own(ev, cmd)) != telling:
            out.append(_r(row))
    return out


def _is_sysmons_own(ev: Evidence, e: dict, cmd: str) -> bool:
    """Sysmon installs itself straight into the Windows folder, on a host that has its log."""
    m = re.match(r'^\W*(?:[a-z]:\\windows|%systemroot%)\\(sysmon(?:64a?)?(?=\.exe)|sysmondrv(?=\.sys))\.\w{3}\W*$', cmd, re.I)
    return bool(m) and sysmon.present(ev) and (e.get("service_name") or "").lower() == m.group(1).lower()


def _is_captures_own(ev: Evidence, cmd: str, ts: str = "") -> bool:
    """The driver of the memory capture tool the operator started: the very file the collector saw running while the
    tool ran, and for an install record a time within that run. When more than one new driver ran, none can be told apart."""
    if len(ev.parts) > 1:                   # each collection could take an image of its own
        return any(_is_captures_own(p, cmd, ts) for p in ev.parts)
    c = getattr(ev, "memory_capture", None) or {}
    seen = {m.group(1).lower().removeprefix("\\??\\") for d in c.get("drivers_seen", []) if (m := re.search(r"\((.{4,400})\)$", d))}
    if len(seen) != 1 or cmd.strip().strip('"').lower().removeprefix("\\??\\") not in seen:
        return False
    if not ts:
        return True
    a, b = (timeutil.seconds_between(ts, c["tool"].get(k)) for k in ("started_at", "ended_at"))
    return a is not None and b is not None and a >= -5 and b <= 5


def _service_install_ev(ev: Evidence, telling: bool) -> list[str]:
    """Installs of services that are not a remote-execution tool's (those are T1569.002)."""
    out = []
    for e in ev.events:
        cmd = e.get("cmdline") or ""
        if e["event_id"] not in SERVICE_INSTALL_IDS or _remote_exec_label(e.get("service_name") or "", cmd):
            continue
        # with no command recorded there is nothing to call telling. A program put straight into the
        # Windows folder is what remote-execution tools do (Impacket, Metasploit)
        odd = bool(cmd) and (not _in_program_folder(cmd) or _telling(cmd) or bool(_IN_WINDOWS_ITSELF.match(cmd)))
        if (odd and not _is_sysmons_own(ev, e, cmd) and not _is_captures_own(ev, cmd, e.get("ts") or "-")) == telling:
            out.append(_e(e))
    return out


def _task_ev(ev: Evidence, telling: bool) -> list[str]:
    remote = {(i.get("ts"), i.get("task_name")) for i in scheduled_tasks(ev)["items"] if i.get("remote_created")}
    return [_e(e) for e in ev.events if e["event_id"] == 4698 and bool(
        (e.get("ts"), e.get("task_name")) in remote or _telling(f"{e.get('cmdline') or ''} {e.get('detail') or ''}")) == telling]


def _rundll32_ev(ev: Evidence, telling: bool) -> list[str]:
    return [_e(e) for e in ev.events if (e["process"] or "").lower() == "rundll32.exe" and _telling(e.get("cmdline") or "") == telling]


def _wmi_evidence(ev: Evidence, telling: bool = True) -> list[str]:
    out = []
    for w in ev.wmi:
        if _comes_with_windows(w) == telling:
            continue
        out.append(f"{w.get('filter_name','?')} -> {w.get('consumer_name','?')} "
                   f"({w.get('consumer_type','?')}): {w.get('command') or w.get('query','')}".strip() + joined.seen_in(w))
    return out


def _ingress_evidence(ev: Evidence) -> list[str]:
    bh = browser_history(ev)
    out = [(f"{d['timestamp'] + ' ' if d.get('timestamp') else ''}{d.get('browser') or 'browser'} "
            f"downloaded {d.get('url','')} -> {d.get('target_path','')}").strip() + joined.seen_in(d)
           for d in bh["executable_downloads"]]
    # LOLBin and decoded-cradle downloads are ingress too (certutil/bitsadmin/IWR/...)
    out += _lolbin_ev(ev, "T1105") + _intent_ev(ev, "T1105")
    return out


def _user_execution_evidence(ev: Evidence) -> list[str]:
    """A binary in a user-writable path with execution evidence (prefetch/shimcache)."""
    out = []
    for p in ev.prefetch:
        if _is_suspicious_path(p.get("path", "")):
            first = f"first {p['first_run']}, " if p.get("first_run") else ""
            out.append(f"prefetch: {p.get('name','')} ran {p.get('run_count','?')}x, "
                       f"{first}last {p.get('last_run','')} ({p.get('path','')}){joined.seen_in(p)}")
    for s in ev.shimcache:
        if _is_suspicious_path(s.get("path", "")) and s.get("executed") is True:
            out.append(f"shimcache: {s.get('path','')} (present + executed){joined.seen_in(s)}")
    return out


# Each rule: technique id/name, the tactics it serves, and a matcher returning
# the concrete evidence rows that support it. A technique is "detected" only if
# its matcher finds evidence — so every mapping is traceable, never asserted.
ATTACK_RULES = [
    {"id": "T1059.001", "name": "Command and Scripting Interpreter: PowerShell",
     "tactics": ["Execution"],
     "match": lambda ev: _powershell_ev(ev, True) + _intent_ev(ev, "T1059.001"),
     "ordinary": lambda ev: _powershell_ev(ev, False), "why": "PowerShell ran, and nothing recorded of its command stands out. Where command lines are not recorded, none could"},
    {"id": "T1547.001", "name": "Boot or Logon Autostart: Registry Run Keys",
     "tactics": ["Persistence", "Privilege Escalation"],
     "match": lambda ev: [_r(r) for r in ev.registry if r["category"] == "run"
                          and any(p in (r.get("value_data") or "").lower() for p in SUSPICIOUS_PATHS)]},
    {"id": "T1543.003", "name": "Create or Modify System Process: Windows Service",
     "tactics": ["Persistence", "Privilege Escalation"],
     # Every installed service is a registry row, so a row only counts when its binary
     # sits in a user-writable folder. A service a remote-execution tool creates to run
     # one command is Service Execution (T1569.002 below), not persistence.
     "match": lambda ev: _service_key_ev(ev, True)
                         + _service_install_ev(ev, True),
     "ordinary": lambda ev: _service_key_ev(ev, False) + _service_install_ev(ev, False),
     "why": "installed from a folder where programs belong, or with no path recorded, or already there and running from ProgramData, where many products live, or the driver of the capture tool the operator started"},
    {"id": "T1569.002", "name": "System Services: Service Execution",
     "tactics": ["Execution"],
     "match": lambda ev: [f"{i['provenance']} [{i['remote_execution']}]"
                          for i in service_installs(ev)["remote_execution"]]},
    {"id": "T1053.005", "name": "Scheduled Task/Job: Scheduled Task",
     "tactics": ["Execution", "Persistence", "Privilege Escalation"],
     "match": lambda ev: _task_ev(ev, True),
     "ordinary": lambda ev: _task_ev(ev, False), "why": "a task was created on the host itself, and its command is ordinary"},
    {"id": "T1136.001", "name": "Create Account: Local Account",
     "tactics": ["Persistence"],
     "match": lambda ev: [_e(e) for e in ev.events if e["event_id"] == 4720]},
    {"id": "T1036.005", "name": "Masquerading: Match Legitimate Name or Location",
     "tactics": ["Defense Evasion"],
     "match": lambda ev: [_e(e) for e in ev.events
                          if e["process"] == "svchost.exe" and "users\\public" in (e["cmdline"] or "").lower()]
                         + [_r(r) for r in ev.registry if "windefendsvc" in (r.get("key") or "").lower() and r.get("value_name") == "ImagePath"]
                         + _odd_place_ev(ev, True) + sysmon.masquerade_ev(ev),
     "ordinary": lambda ev: _odd_place_ev(ev, False),
     "why": "a program ran from a folder ordinary users can write to, under a name that is not a Windows program's. Installers and updaters do this"},
    {"id": "T1218.011", "name": "System Binary Proxy Execution: Rundll32",
     "tactics": ["Defense Evasion"],
     "match": lambda ev: _rundll32_ev(ev, True) + _lolbin_ev(ev, "T1218.011"),
     "ordinary": lambda ev: _rundll32_ev(ev, False), "why": "Windows itself runs rundll32 all day"},
    {"id": "T1562.001", "name": "Impair Defenses: Disable or Modify Tools",
     "tactics": ["Defense Evasion"],
     "match": lambda ev: [_r(r) for r in ev.registry if "defender" in (r.get("key") or "").lower() and "disable" in (r.get("value_name") or "").lower()]
                         + _intent_ev(ev, "T1562.001") + _antiforensic_ev(ev, "T1562.001")
                         + [_e(e) for e in ev.events if _in_channel(e, DEFENDER_LOG)
                            and (e["event_id"] == 5001 or (e["event_id"] == 5007 and
                                 "\\exclusions\\" in (e.get("target_info") or "").lower()))]},
    {"id": "T1070.001", "name": "Indicator Removal: Clear Windows Event Logs",
     "tactics": ["Defense Evasion"],
     "match": lambda ev: [_e(e) for e in ev.events if is_log_clear(e)]
                         + _antiforensic_ev(ev, "T1070.001")},
    {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols",
     "tactics": ["Command and Control"],
     "match": lambda ev: [f"{c['via']} -> {c['endpoint']}" for c in corroborated_c2(ev)]
                         + sysmon.web_c2_ev(ev)},
    {"id": "T1052.001", "name": "Exfiltration Over Physical Medium: USB",
     "tactics": ["Exfiltration"],
     "match": lambda ev: [],
     "ordinary": lambda ev: [_r(r) for r in ev.registry if r["category"] == "usbstor" and r["value_name"] == "FriendlyName"]
                            + [_e(e) for e in ev.events if e["event_id"] == 6416],
     "why": "a USB storage device was attached, which does not show that anything was copied to it"},
    {"id": "T1546.003", "name": "Event Triggered Execution: WMI Event Subscription",
     "tactics": ["Persistence", "Privilege Escalation"],
     "match": lambda ev: _wmi_evidence(ev, True) + sysmon.wmi_ev(ev),
     "ordinary": lambda ev: _wmi_evidence(ev, False), "why": "the subscription that comes with Windows"},
    {"id": "T1105", "name": "Ingress Tool Transfer",
     "tactics": ["Command and Control"],
     "match": _ingress_evidence},
    {"id": "T1204.002", "name": "User Execution: Malicious File",
     "tactics": ["Execution"],
     "match": _user_execution_evidence},

    # --- Detection Depth: LOLBin / fileless / lineage / anti-forensics ------
    {"id": "T1218", "name": "System Binary Proxy Execution",
     "tactics": ["Defense Evasion"],
     "match": lambda ev: _lolbin_ev(ev, "T1218") + _lineage_ev(ev, "T1218")},
    {"id": "T1218.002", "name": "System Binary Proxy Execution: Control Panel",
     "tactics": ["Defense Evasion"], "match": lambda ev: _lolbin_ev(ev, "T1218.002")},
    {"id": "T1218.003", "name": "System Binary Proxy Execution: CMSTP",
     "tactics": ["Defense Evasion"], "match": lambda ev: _lolbin_ev(ev, "T1218.003")},
    {"id": "T1218.004", "name": "System Binary Proxy Execution: InstallUtil",
     "tactics": ["Defense Evasion"], "match": lambda ev: _lolbin_ev(ev, "T1218.004")},
    {"id": "T1218.005", "name": "System Binary Proxy Execution: Mshta",
     "tactics": ["Defense Evasion"], "match": lambda ev: _lolbin_ev(ev, "T1218.005")},
    {"id": "T1218.007", "name": "System Binary Proxy Execution: Msiexec",
     "tactics": ["Defense Evasion"], "match": lambda ev: _lolbin_ev(ev, "T1218.007")},
    {"id": "T1218.009", "name": "System Binary Proxy Execution: Regsvcs/Regasm",
     "tactics": ["Defense Evasion"], "match": lambda ev: _lolbin_ev(ev, "T1218.009")},
    {"id": "T1218.010", "name": "System Binary Proxy Execution: Regsvr32",
     "tactics": ["Defense Evasion"], "match": lambda ev: _lolbin_ev(ev, "T1218.010")},
    {"id": "T1218.013", "name": "System Binary Proxy Execution: Mavinject",
     "tactics": ["Defense Evasion"], "match": lambda ev: _lolbin_ev(ev, "T1218.013")},
    {"id": "T1127.001", "name": "Trusted Developer Utilities Proxy Execution: MSBuild",
     "tactics": ["Defense Evasion"], "match": lambda ev: _lolbin_ev(ev, "T1127.001")},
    {"id": "T1047", "name": "Windows Management Instrumentation",
     "tactics": ["Execution"],
     "match": lambda ev: _lolbin_ev(ev, "T1047") + _lineage_ev(ev, "T1047")},
    {"id": "T1059.003", "name": "Command and Scripting Interpreter: Windows Command Shell",
     "tactics": ["Execution"], "match": lambda ev: _lineage_ev(ev, "T1059.003")},
    {"id": "T1505.003", "name": "Server Software Component: Web Shell",
     "tactics": ["Persistence"], "match": lambda ev: _lineage_ev(ev, "T1505.003")},
    {"id": "T1566.001", "name": "Phishing: Spearphishing Attachment",
     "tactics": ["Initial Access"], "match": lambda ev: _lineage_ev(ev, "T1566.001")},
    {"id": "T1003.001", "name": "OS Credential Dumping: LSASS Memory",
     "tactics": ["Credential Access"],
     "match": lambda ev: _lineage_ev(ev, "T1003.001") + lsass.evidence_for(ev)
                         + [_prov(c) for c in _command_records(ev) if _DUMPING.search(c["text"])],
     "ordinary": lambda ev: lsass.ordinary_evidence(ev), "why": "a program opened LSASS with the right to read it, and it is one of the programs of Windows or Defender that do so all day, in its own folder and signed by Microsoft"},
    # --- v2.9: privilege escalation in Active Directory (findings only, afa/privesc.py) ---
    {"id": "T1098.007", "name": "Account Manipulation: Additional Local or Domain Groups",
     "tactics": ["Persistence", "Privilege Escalation"],
     "match": lambda ev: privesc.evidence_for(ev, "T1098.007")},
    {"id": "T1003.006", "name": "OS Credential Dumping: DCSync",
     "tactics": ["Credential Access"], "match": lambda ev: privesc.evidence_for(ev, "T1003.006")},
    {"id": "T1003.003", "name": "OS Credential Dumping: NTDS",
     "tactics": ["Credential Access"], "match": lambda ev: privesc.evidence_for(ev, "T1003.003")},
    {"id": "T1560.001", "name": "Archive Collected Data: Archive via Utility",
     "tactics": ["Collection"], "match": lambda ev: exfil.evidence_for(ev, "T1560.001")},
    {"id": "T1567.002", "name": "Exfiltration Over Web Service: Exfiltration to Cloud Storage",
     "tactics": ["Exfiltration"], "match": lambda ev: exfil.evidence_for(ev, "T1567.002")},
    {"id": "T1567", "name": "Exfiltration Over Web Service",
     "tactics": ["Exfiltration"], "match": lambda ev: exfil.evidence_for(ev, "T1567")},
    {"id": "T1048", "name": "Exfiltration Over Alternative Protocol",
     "tactics": ["Exfiltration"], "match": lambda ev: exfil.evidence_for(ev, "T1048")},
    {"id": "T1486", "name": "Data Encrypted for Impact",
     "tactics": ["Impact"], "match": lambda ev: ransom.evidence_for(ev, "T1486")},
    {"id": "T1558.003", "name": "Steal or Forge Kerberos Tickets: Kerberoasting",
     "tactics": ["Credential Access"], "match": lambda ev: privesc.evidence_for(ev, "T1558.003")},
    {"id": "T1003", "name": "OS Credential Dumping",
     "tactics": ["Credential Access"], "match": lambda ev: _lolbin_ev(ev, "T1003")},
    {"id": "T1140", "name": "Deobfuscate/Decode Files or Information",
     "tactics": ["Defense Evasion"],
     "match": lambda ev: _lolbin_ev(ev, "T1140") + _intent_ev(ev, "T1140")},
    {"id": "T1027", "name": "Obfuscated Files or Information",
     "tactics": ["Defense Evasion"], "match": lambda ev: _intent_ev(ev, "T1027")},
    {"id": "T1055", "name": "Process Injection",
     "tactics": ["Defense Evasion", "Privilege Escalation"],
     "match": lambda ev: _intent_ev(ev, "T1055") + _lolbin_ev(ev, "T1055") + sysmon.injection_ev(ev)
                         + memory.injection_ev(ev) + livemem.injection_ev(ev) + procmem.evidence_for(ev, "T1055")},
    {"id": "T1490", "name": "Inhibit System Recovery",
     "tactics": ["Impact"], "match": lambda ev: _antiforensic_ev(ev, "T1490")},
    {"id": "T1070", "name": "Indicator Removal",
     "tactics": ["Defense Evasion"], "match": lambda ev: _antiforensic_ev(ev, "T1070")},
    {"id": "T1070.004", "name": "Indicator Removal: File Deletion",
     "tactics": ["Defense Evasion"],
     "match": lambda ev: _antiforensic_ev(ev, "T1070.004") + _deleted_dropper_ev(ev)},
    {"id": "T1070.006", "name": "Indicator Removal: Timestomp",
     "tactics": ["Defense Evasion"],
     "match": lambda ev: _timestomp_ev(ev) + sysmon.timestomp_ev(ev),
     "ordinary": lambda ev: _timestomp_ev(ev, False), "why": "the two sets of file times differ, as installers, updates, archives and moves between drives also leave them"},

    # --- Sysmon-only techniques (image-load / in-memory telemetry that Windows
    # built-in auditing cannot record). Each appears only when a Sysmon event
    # supports it, so all are silent on a host without Sysmon. ---------------
    {"id": "T1055.012", "name": "Process Injection: Process Hollowing",
     "tactics": ["Defense Evasion", "Privilege Escalation"], "match": lambda ev: sysmon.hollowing_ev(ev) + procmem.evidence_for(ev, "T1055.012")},
    {"id": "T1574.002", "name": "Hijack Execution Flow: DLL Side-Loading",
     "tactics": ["Persistence", "Privilege Escalation", "Defense Evasion"], "match": sysmon.sideload_ev},
    {"id": "T1014", "name": "Rootkit",
     "tactics": ["Defense Evasion"], "match": sysmon.driver_ev},
    {"id": "T1071.004", "name": "Application Layer Protocol: DNS",
     "tactics": ["Command and Control"], "match": sysmon.dns_c2_ev},
    {"id": "T1021.002", "name": "Remote Services: SMB/Windows Admin Shares",
     "tactics": ["Lateral Movement"], "match": sysmon.pipe_lateral_ev},
    {"id": "T1006", "name": "Direct Volume Access",
     "tactics": ["Defense Evasion"], "match": sysmon.rawaccess_ev},
    {"id": "T1564.004", "name": "Hide Artifacts: NTFS File Attributes",
     "tactics": ["Defense Evasion"], "match": sysmon.ads_ev},
]


def backdated_times(ev: Evidence) -> set:
    """$STANDARD_INFORMATION times that are older than the file's own record (UTC datetimes).

    Written by a program, an installer or an attacker, they do not say when something happened on this host.
    They are never used to date anything, and are labeled where they appear.
    """
    out = set()
    found = _stomps(ev)
    for i in found["items"] + found["ordinary"]:
        record = timeutil.parse(i["fn_created"])
        for k in ("si_created", "si_modified"):
            d = timeutil.parse(i.get(k))
            if d is not None and record is not None and d < record:
                out.add(d)
    return out


def _evidence_time(text: str, backdated: set) -> tuple:
    """(earliest usable (datetime, text) in an evidence string or None, backdated texts in it)."""
    found = timeutil.find_all(text)
    good = [(d, t) for t, d in found if d not in backdated]
    return (min(good) if good else None), [t for t, d in found if d in backdated]


def map_attack(ev: Evidence, rows: int = 5) -> dict:
    """Map observed forensic evidence to MITRE ATT&CK techniques (with provenance).

    Each technique also carries `first_seen`: the earliest time in its evidence,
    leaving out timestomped values (listed in `backdated` instead). Its evidence is
    listed earliest first, so the row that dates it is the first one shown.

    `rows` is how many lines are kept of each technique's evidence; `count` always has them all.

    `ordinary` lists what also fits everyday administration (a service installed from Program Files, a
    PowerShell start with a plain command, a USB stick). It is shown, never counted as a technique.
    """
    ev.__dict__["_intent"] = analyze_command_intent(ev)
    ev.__dict__["_stomped"] = detect_timestomping(ev)
    try:
        return _map_attack(ev, rows)
    finally:
        ev.__dict__.pop("_intent", None)
        ev.__dict__.pop("_stomped", None)


def _map_attack(ev: Evidence, rows: int) -> dict:
    backdated = backdated_times(ev)
    techniques = []
    for rule in ATTACK_RULES:
        evidence = rule["match"](ev)
        if evidence:
            dated, stomped = [], []
            for s in evidence:
                first, bad = _evidence_time(s, backdated)
                dated.append((first, s))
                stomped += [b for b in bad if b not in stomped]
            dated.sort(key=lambda x: (0, x[0][0]) if x[0] else (1, _NO_TIME))
            earliest = next((f for f, _ in dated if f), None)
            techniques.append({"id": rule["id"], "name": rule["name"], "tactics": rule["tactics"],
                               "count": len(evidence), "evidence": [s for _, s in dated][:rows],
                               "first_seen": earliest[1] if earliest else "",
                               "backdated": stomped})
    ordinary = []
    for rule in ATTACK_RULES:
        usual = rule["ordinary"](ev) if "ordinary" in rule else []
        if usual:
            ordinary.append({"id": rule["id"], "name": rule["name"], "count": len(usual), "why": rule["why"], "evidence": usual[:5]})
    tactics = [t for t in TACTIC_ORDER if any(t in tech["tactics"] for tech in techniques)]
    return {"technique_count": len(techniques), "tactics_covered": len(tactics),
            "tactics": tactics, "techniques": techniques, "ordinary": ordinary}


# --------------------------------------------------------------------------
# Tool registry: name -> (callable, spec) for both the LLM and the dispatcher
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# v2.8: where a finding came from, and the event types the collector now reads.
# Each tool states facts from its events and says plainly when a log was not
# collected, so "nothing found" is never read as "nothing happened".
# --------------------------------------------------------------------------
DEFENDER_LOG = "Microsoft-Windows-Windows Defender/Operational"
RCM_LOG = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
LSM_LOG = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
CLASSIC_PS_LOG = "Windows PowerShell"

REPLICATION_RIGHTS = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
    "89e95b76-444d-4c62-991a-0facbeda640c": "DS-Replication-Get-Changes-In-Filtered-Set",
}
# Privileged groups, by well-known SID first (names are localized), then by name.
PRIVILEGED_GROUP_SIDS = {"S-1-5-32-544": "Administrators", "S-1-5-32-548": "Account Operators",
                         "S-1-5-32-549": "Server Operators", "S-1-5-32-550": "Print Operators",
                         "S-1-5-32-551": "Backup Operators"}
PRIVILEGED_DOMAIN_RIDS = {"512": "Domain Admins", "518": "Schema Admins", "519": "Enterprise Admins",
                          "520": "Group Policy Creator Owners", "526": "Key Admins",
                          "527": "Enterprise Key Admins"}
PRIVILEGED_GROUP_NAMES = {"administrators", "domain admins", "enterprise admins", "schema admins",
                          "account operators", "backup operators", "server operators",
                          "print operators", "group policy creator owners", "dnsadmins",
                          "key admins", "enterprise key admins"}
KERBEROS_ENCRYPTION = {"0x1": "DES-CBC-CRC", "0x3": "DES-CBC-MD5", "0x11": "AES128", "0x12": "AES256",
                       "0x17": "RC4-HMAC", "0x18": "RC4-HMAC-EXP"}
KERBEROS_STATUS = {"0x0": "success", "0x6": "unknown account", "0x12": "account disabled, expired or locked out",
                   "0x17": "password expired", "0x18": "wrong password", "0x25": "clock skew too great"}
NTLM_STATUS = {"0x0": "success", "0xc000006a": "wrong password", "0xc0000064": "unknown account",
               "0xc0000234": "account locked out", "0xc0000072": "account disabled",
               "0xc000006f": "outside allowed logon hours", "0xc0000070": "workstation not allowed",
               "0xc0000193": "account expired", "0xc0000071": "password expired",
               "0xc0000224": "password must change"}


def _in_channel(e: dict, channel: str) -> bool:
    return str(e.get("channel") or "").strip().lower() == channel.lower()


def _channel_state(ev: Evidence, channel: str, ids: tuple = ()) -> str:
    """'read' (the collector read this log), 'absent' (not on the host) or 'unknown'
    (no coverage recorded: an older package or your own exports)."""
    rows = [r for r in ((ev.coverage or {}).get("events") or [])
            if str(r.get("log", "")).lower() == channel.lower()
            and (not ids or r.get("event_id") in ids)]
    if not rows:
        return "unknown"
    if all("not found" in str(r.get("error", "")) for r in rows):
        return "absent"
    # collector 2.9+ says why a log could not be read; a refused log is never a read one
    states = {str(r.get("state") or "") for r in rows}
    for s in ("denied", "locked", "failed", "partial"):
        if s in states:
            return s
    return "read"


_UNREAD = {"denied": "was refused to the collector", "locked": "was locked", "failed": "could not be read",
           "partial": "was read only in part"}


def _unread_note(state: str, what: str) -> str:
    """For a log the collector could not read: never let it pass for a quiet one."""
    return (f"{what} {_UNREAD[state]} (see the collection coverage): nothing found here is not a "
            "clean result") if state in _UNREAD else ""


def _ref(e: dict) -> str:
    return e.get("source", "") or ""


def _acct(e: dict) -> str:
    u, d = e.get("user") or "", e.get("target_domain") or ""
    return f"{d}\\{u}" if d and u and "\\" not in u and "@" not in u else u


def event_source(ev: Evidence, record_id: int, channel: str = "") -> dict:
    """Where one collected event came from: its record in the original log, the raw .evtx it sits in (with its SHA-256), and the command that shows it again."""
    from . import sources as _sources
    rows = _sources.locate(ev.events, record_id, channel)
    if not rows:
        where = f" in the {channel} log" if channel else ""
        return {"count": 0, "items": [],
                "note": (f"no collected event carries record number {record_id}{where}; packages from "
                         "collectors before 2.8 and some exports carry none")}
    items = [{"record_id": e.get("record_id"), "channel": e.get("channel", ""),
              "event_id": e.get("event_id"), "ts": e.get("ts", ""), "detail": e.get("detail", ""),
              "source": e.get("source", ""), "source_file": e.get("source_file", ""),
              "source_sha256": e.get("source_sha256", ""), "reproduce": e.get("reproduce", "")}
             for e in rows]
    note = ("record numbers are unique within one log, not across logs: name the log to pick one"
            if len(items) > 1 and not channel else "")
    return {"count": len(items), "items": items, "note": note}


def defender_detections(ev: Evidence) -> dict:
    """Microsoft Defender's own log: what it detected (1116), the action it took (1117), real-time protection turned off (5001) and configuration changes such as added exclusions (5007)."""
    rows = sorted((e for e in ev.events if _in_channel(e, DEFENDER_LOG)), key=lambda e: timeutil.key(e.get("ts")))
    det = [{"ts": e.get("ts", ""), "event_id": e["event_id"], "threat": e.get("target_info", ""),
            "path": e.get("cmdline", ""), "process": e.get("process", ""), "user": e.get("user", ""),
            "action": e.get("status", ""), "details": e.get("properties", ""), "detail": e.get("detail", ""),
            "ref": _ref(e)} for e in rows if e["event_id"] in (1116, 1117)]
    off = [{"ts": e.get("ts", ""), "detail": e.get("detail", ""), "ref": _ref(e)}
           for e in rows if e["event_id"] == 5001]
    changes = [{"ts": e.get("ts", ""), "setting": e.get("target_info", ""),
                "exclusion": "\\exclusions\\" in (e.get("target_info") or "").lower(),
                "detail": e.get("detail", ""), "ref": _ref(e)} for e in rows if e["event_id"] == 5007]
    state = _channel_state(ev, DEFENDER_LOG)
    note = ""
    if not rows and state == "absent":
        note = ("Defender's log is not on this host (another antivirus, or Defender removed): "
                "no detection here is not a clean result")
    elif not rows and state in _UNREAD:
        note = _unread_note(state, "Defender's log")
    elif not rows and state == "unknown":
        note = "Defender's log was not collected (collector before 2.8, or your own exports)"
    return {"present": bool(rows) or state == "read", "state": state, "count": len(det), "items": det,
            "protection_off": off, "config_changes": changes,
            "exclusions": [c for c in changes if c["exclusion"]], "note": note}


def inbound_rdp(ev: Evidence) -> dict:
    """Remote Desktop sessions INTO this host from the two Terminal Services logs that survive a cleared Security log: 1149 (authentication, with the source address) and 21 / 24 / 25 (session logon, disconnect, reconnect)."""
    kinds = {21: "session logon", 24: "disconnected", 25: "reconnected"}
    items = []
    for e in ev.events:
        if _in_channel(e, RCM_LOG) and e["event_id"] == 1149:
            kind = "authenticated"
        elif _in_channel(e, LSM_LOG) and e["event_id"] in kinds:
            kind = kinds[e["event_id"]]
        else:
            continue
        items.append({"ts": e.get("ts", ""), "event_id": e["event_id"], "kind": kind, "account": _acct(e),
                      "from": e.get("src_ip") or e.get("src_host") or "", "session": e.get("logon_id", ""),
                      "detail": e.get("detail", ""), "ref": _ref(e)})
    items.sort(key=lambda i: timeutil.key(i["ts"]))
    state = "read" if items else max((_channel_state(ev, RCM_LOG), _channel_state(ev, LSM_LOG)),
                                      key=("unknown", "absent", "read", "partial", "failed", "locked", "denied").index)
    note = "" if items else _unread_note(state, "a Terminal Services log") or (
        "no inbound Remote Desktop session recorded in the window" if state == "read"
        else "the Terminal Services logs were not collected (collector before 2.8, or your own exports)")
    return {"count": len(items), "items": items,
            "sources": sorted({i["from"] for i in items if i["from"]}),
            "accounts": sorted({i["account"] for i in items if i["account"]}),
            "state": state, "note": note}


def _group_sid(e: dict) -> str:
    m = re.search(r"TargetSid=(\S+)", e.get("properties") or "")
    return m.group(1).rstrip(";") if m else ""


def privileged_group(name: str, sid: str = "") -> str:
    """Why a group is privileged ('' when it is not): by well-known SID, then by name."""
    if sid in PRIVILEGED_GROUP_SIDS:
        return f"well-known SID {sid} ({PRIVILEGED_GROUP_SIDS[sid]})"
    m = re.match(r"^S-1-5-21-\d+-\d+-\d+-(\d+)$", sid or "")
    if m and m.group(1) in PRIVILEGED_DOMAIN_RIDS:
        return f"well-known RID {m.group(1)} ({PRIVILEGED_DOMAIN_RIDS[m.group(1)]})"
    if (name or "").strip().lower() in PRIVILEGED_GROUP_NAMES:
        return f"group name {name}"
    return ""


def group_changes(ev: Evidence) -> dict:
    """Group membership adds (4728 global, 4732 local, 4756 universal), flagged when the group is privileged by its well-known SID or name, plus account changes (4738) and password resets by another account (4724)."""
    scopes = {4728: "global", 4732: "local", 4756: "universal"}
    adds, changes, resets = [], [], []
    for e in sorted(ev.events, key=lambda x: timeutil.key(x.get("ts"))):
        eid = e.get("event_id")
        if eid in scopes and not _in_channel(e, DEFENDER_LOG):
            sid = _group_sid(e)
            why = privileged_group(e.get("target_info", ""), sid)
            adds.append({"ts": e.get("ts", ""), "event_id": eid, "member": e.get("user", ""),
                         "group": e.get("target_info", ""), "group_sid": sid, "scope": scopes[eid],
                         "privileged": bool(why), "basis": why, "by": e.get("subject_user", ""),
                         "detail": e.get("detail", ""), "ref": _ref(e)})
        elif eid == 4738:
            changes.append({"ts": e.get("ts", ""), "account": _acct(e), "by": e.get("subject_user", ""),
                            "changed": e.get("properties", ""), "ref": _ref(e)})
        elif eid == 4724:
            resets.append({"ts": e.get("ts", ""), "account": _acct(e), "by": e.get("subject_user", ""),
                           "ref": _ref(e)})
    return {"count": len(adds) + len(changes) + len(resets), "group_adds": adds,
            "privileged_adds": [a for a in adds if a["privileged"]],
            "account_changes": changes, "password_resets": resets}


def dc_authentication(ev: Evidence) -> dict:
    """Authentication a domain controller (or the local SAM) recorded: Kerberos TGTs (4768), service tickets (4769, with their encryption type), pre-authentication failures (4771) and NTLM validations (4776), grouped by account."""
    ids = (4768, 4769, 4771, 4776)
    rows = sorted((e for e in ev.events if e.get("event_id") in ids and _in_channel(e, "Security")
                   or (e.get("event_id") in ids and not e.get("channel"))),
                  key=lambda e: timeutil.key(e.get("ts")))
    per: dict[str, dict] = {}
    rc4, failures = [], []
    for e in rows:
        eid, acct = e["event_id"], (e.get("user") or "").strip()
        st = (e.get("status") or "").lower()
        a = per.setdefault(acct.lower(), {"account": acct, "tgt": 0, "service_tickets": 0,
                                          "rc4_service_tickets": 0, "services": set(),
                                          "preauth_failures": 0, "ntlm": 0, "ntlm_failures": 0,
                                          "sources": set(), "first": e.get("ts", ""), "last": ""})
        a["last"] = e.get("ts", "")
        if e.get("src_ip") or e.get("src_host"):
            a["sources"].add(e.get("src_ip") or e.get("src_host"))
        enc = (e.get("encryption_type") or "").lower()
        if eid == 4768:
            a["tgt"] += 1
        elif eid == 4769:
            a["service_tickets"] += 1
            if e.get("target_info"):
                a["services"].add(e["target_info"])
            if enc in ("0x17", "0x18") and st in ("", "0x0"):
                a["rc4_service_tickets"] += 1
                rc4.append({"ts": e.get("ts", ""), "account": acct, "service": e.get("target_info", ""),
                            "encryption": KERBEROS_ENCRYPTION.get(enc, enc), "from": e.get("src_ip", ""),
                            "ref": _ref(e)})
        elif eid == 4771:
            a["preauth_failures"] += 1
        elif eid == 4776:
            a["ntlm"] += 1
            if st not in ("", "0x0"):
                a["ntlm_failures"] += 1
        if (eid in (4768, 4769, 4771) and st not in ("", "0x0")) or (eid == 4776 and st not in ("", "0x0")):
            table = NTLM_STATUS if eid == 4776 else KERBEROS_STATUS
            failures.append({"ts": e.get("ts", ""), "event_id": eid, "account": acct, "status": st,
                             "meaning": table.get(st, "see Microsoft's status-code table"),
                             "from": e.get("src_ip") or e.get("src_host") or "", "ref": _ref(e)})
    accounts = [{**a, "services": sorted(a["services"])[:50], "sources": sorted(a["sources"])}
                for a in per.values()]
    accounts.sort(key=lambda a: -(a["tgt"] + a["service_tickets"] + a["preauth_failures"] + a["ntlm"]))
    state = _channel_state(ev, "Security", ids)
    note = "" if rows else _unread_note(state, "the Security log") or (
        "no Kerberos or NTLM validation events: domain controllers write these (4776 also for "
        "local accounts), so this host may not be a DC, or the auditing was off"
        if state == "read" else "these events were not collected (collector before 2.8, or your own exports)")
    return {"count": len(rows), "accounts": accounts, "rc4_service_tickets": rc4,
            "failures": failures, "state": state, "note": note}


def directory_changes(ev: Evidence) -> dict:
    """Active Directory access and changes: 4662 operations on directory objects (naming any replication rights a DCSync requests) and 5136 attribute changes (Group Policy objects called out)."""
    access, mods = [], []
    for e in sorted(ev.events, key=lambda x: timeutil.key(x.get("ts"))):
        if e.get("event_id") == 4662:
            props = (e.get("properties") or "").lower()
            rights = sorted(name for guid, name in REPLICATION_RIGHTS.items() if guid in props)
            access.append({"ts": e.get("ts", ""), "account": e.get("subject_user") or e.get("user", ""),
                           "object": e.get("target_info", ""), "replication_rights": rights, "ref": _ref(e)})
        elif e.get("event_id") == 5136:
            obj = e.get("target_info", "")
            gpo = "cn=policies,cn=system" in obj.lower() or "grouppolicycontainer" in (e.get("properties") or "").lower()
            mods.append({"ts": e.get("ts", ""), "by": e.get("subject_user", ""), "object": obj,
                         "change": e.get("properties", ""), "gpo": gpo, "ref": _ref(e)})
    state = _channel_state(ev, "Security", (4662, 5136))
    note = "" if (access or mods) else _unread_note(state, "the Security log") or (
        "no directory access or change events: they are written on domain controllers with "
        "Directory Service Access / Changes auditing on" if state == "read"
        else "these events were not collected (collector before 2.8, or your own exports)")
    return {"count": len(access) + len(mods), "object_access": access,
            "replication_requests": [a for a in access if a["replication_rights"]],
            "modifications": mods, "gpo_changes": [m for m in mods if m["gpo"]],
            "state": state, "note": note}


def share_access(ev: Evidence) -> dict:
    """Network share access (5140) and files touched on a share (5145), grouped by account, source and share, with the accesses the collector counted past its per-ID cap."""
    groups: dict[tuple, dict] = {}

    def _g(acct: str, src: str, share: str) -> dict:
        k = (acct.lower(), src, share.lower())
        return groups.setdefault(k, {"account": acct, "from": src, "share": share, "kept": 0,
                                     "counted_past_cap": 0, "files": set(), "first": "", "last": "",
                                     "refs": []})
    for e in sorted(ev.events, key=lambda x: timeutil.key(x.get("ts"))):
        if e.get("event_id") not in (5140, 5145):
            continue
        g = _g(e.get("user", ""), e.get("src_ip", ""), e.get("target_info", ""))
        g["kept"] += 1
        g["first"] = g["first"] or e.get("ts", "")
        g["last"] = e.get("ts", "")
        if e.get("target_file"):
            g["files"].add(e["target_file"])
        if len(g["refs"]) < 5 and _ref(e):
            g["refs"].append(_ref(e))
    for r in ((ev.coverage or {}).get("events") or []):
        if r.get("event_id") in (5140, 5145):
            for rep in r.get("repeats") or []:
                g = _g(str(rep.get("account", "")), str(rep.get("src_ip", "")), str(rep.get("share", "")))
                g["counted_past_cap"] += int(rep.get("count") or 0)
    items = [{**g, "files": sorted(g["files"])[:200], "file_count": len(g["files"]),
              "total": g["kept"] + g["counted_past_cap"]} for g in groups.values()]
    items.sort(key=lambda i: -i["total"])
    state = _channel_state(ev, "Security", (5140, 5145))
    note = "" if items else _unread_note(state, "the Security log") or (
        "no share access recorded: File Share / Detailed File Share auditing is off by default"
        if state == "read" else "share access was not collected (collector before 2.8, or your own exports)")
    return {"count": len(items), "items": items, "state": state, "note": note}


def powershell_engine(ev: Evidence) -> dict:
    """PowerShell engine starts from the Windows PowerShell log (400), each with the engine's full command line (HostApplication), which is written even when script block logging is off; hidden or encoded launches are called out and decoded."""
    items = []
    for e in sorted(ev.events, key=lambda x: timeutil.key(x.get("ts"))):
        if not (_in_channel(e, CLASSIC_PS_LOG) and e.get("event_id") == 400):
            continue
        cmd = e.get("cmdline", "") or ""
        low = cmd.lower()
        flags = [label for rx, label in _STEALTH_RE if re.search(rx, low)]
        decoded, was = _decode_command(cmd)
        items.append({"ts": e.get("ts", ""), "command": cmd, "host_process": e.get("process", ""),
                      "flags": flags, "encoded": was, "decoded": decoded if was else "", "ref": _ref(e)})
    return {"count": len(items), "items": items,
            "notable": [i for i in items if i["flags"] or i["encoded"]],
            "state": _channel_state(ev, CLASSIC_PS_LOG)}


_REGISTRY = {
    "list_autoruns": (list_autoruns, {}),
    "query_registry": (query_registry, {"pattern": {"type": "string", "description": "substring to search for"}}),
    "usb_history": (usb_history, {}),
    "search_events": (search_events, {
        "event_id": {"type": "integer", "description": "Windows event ID, e.g. 4688"},
        "user": {"type": "string"}, "process": {"type": "string"},
        "contains": {"type": "string", "description": "free-text substring"}}),
    "count_events": (count_events, {"event_id": {"type": "integer"}}),
    "timeline": (timeline, {
        "around": {"type": "string", "description": "ISO timestamp to center on"},
        "minutes": {"type": "integer", "description": "window half-width in minutes"}}),
    "find_indicator": (find_indicator, {"value": {"type": "string", "description": "IP, filename, or hash"}}),
    "detect_antiforensics": (detect_antiforensics, {}),
    "process_tree": (process_tree, {}),
    "scheduled_tasks": (scheduled_tasks, {}),
    "account_changes": (account_changes, {}),
    "service_installs": (service_installs, {}),
    "explicit_credentials": (explicit_credentials, {}),
    "logon_sessions": (logon_sessions, {}),
    "collection_coverage": (collection_coverage, {}),
    "running_processes": (running_processes, {}),
    "network_connections": (network_connections, {"external_only": {"type": "boolean"}}),
    "local_users": (local_users, {}),
    "program_execution": (program_execution, {}),
    "powershell_activity": (powershell_activity, {}),
    "prefetch_execution": (prefetch_execution, {}),
    "shimcache_entries": (shimcache_entries, {}),
    "filesystem_timeline": (filesystem_timeline, {
        "around": {"type": "string", "description": "ISO timestamp to center on"},
        "minutes": {"type": "integer", "description": "window half-width in minutes"},
        "suspicious_only": {"type": "boolean", "description": "only files in user-writable paths"}}),
    "browser_history": (browser_history, {"downloads_only": {"type": "boolean"}}),
    "wmi_persistence": (wmi_persistence, {}),
    "sysmon_events": (sysmon.sysmon_events, {"event_id": {"type": "integer", "description": "Sysmon event ID, e.g. 8"}}),
    "process_injection": (sysmon.process_injection, {}),
    "image_loads": (sysmon.image_loads, {}),
    "dns_queries": (sysmon.dns_queries, {}),
    "sysmon_network": (sysmon.sysmon_network, {}),
    "detect_lolbins": (detect_lolbins, {}),
    "analyze_command_intent": (analyze_command_intent, {}),
    "detect_lineage_anomalies": (detect_lineage_anomalies, {}),
    "detect_timestomping": (detect_timestomping, {}),
    "map_attack": (map_attack, {}),
    # v2.8
    "event_source": (event_source, {
        "record_id": {"type": "integer", "description": "the event's record number (EventRecordID)"},
        "channel": {"type": "string", "description": "the log it is in, e.g. Security (optional)"}}),
    "defender_detections": (defender_detections, {}),
    "inbound_rdp": (inbound_rdp, {}),
    "group_changes": (group_changes, {}),
    "dc_authentication": (dc_authentication, {}),
    "directory_changes": (directory_changes, {}),
    "share_access": (share_access, {}),
    "powershell_engine": (powershell_engine, {}),
    # v2.9
    "amcache_entries": (execution.amcache_entries, {
        "contains": {"type": "string", "description": "path, SHA-1, publisher or product to filter on"}}),
    "srum_usage": (execution.srum_usage, {
        "program": {"type": "string", "description": "program name or path to filter on"},
        "start": {"type": "string", "description": "ISO time; only records from then on"},
        "end": {"type": "string", "description": "ISO time; only records up to then"}}),
    "execution_evidence": (execution.execution_evidence, {
        "program": {"type": "string", "description": "program name or path to filter on"}}),
    "collection_sources": (collection_sources, {}),
    "privilege_escalation": (privesc.privilege_escalation, {}),
    "attacker_toolkit": (toolkit.attacker_toolkit, {
        "tool": {"type": "string", "description": "one tool, e.g. rclone (optional)"}}),
    "staging_exfiltration": (exfil.staging_exfiltration, {}),
    "encryption_activity": (ransom.encryption_activity, {}),
    "memory_analysis": (memory.memory_analysis, {}),
    "live_memory": (livemem.live_memory, {}),
    "process_memory": (procmem.process_memory, {}),
    "lsa_packages": (lsa.lsa_packages, {}),
    "lsass_dump": (lsass.lsass_dump, {}),
    "volatile_state": (volatile.volatile_state, {}),
    "hunt_host": (hunting.hunt_host, {}),
    "file_journal": (journal.file_journal, {}),
}

_REQUIRED = {"query_registry": ["pattern"], "find_indicator": ["value"], "event_source": ["record_id"]}


def tool_specs() -> list[dict]:
    """Tool definitions in the OpenAI/Ollama function-calling schema."""
    specs = []
    for name, (fn, props) in _REGISTRY.items():
        specs.append({
            "type": "function",
            "function": {
                "name": name,
                "description": (fn.__doc__ or "").strip().split("\n")[0],
                "parameters": {"type": "object", "properties": props,
                               "required": _REQUIRED.get(name, [])},
            },
        })
    return specs


def dispatch(name: str, args: dict[str, Any], ev: Evidence) -> dict:
    """Execute a tool call by name. Unknown tools and bad args fail loudly."""
    if name not in _REGISTRY:
        return {"error": f"unknown tool: {name}"}
    fn, _ = _REGISTRY[name]
    try:
        return fn(ev, **(args or {}))
    except TypeError as exc:
        return {"error": f"bad arguments for {name}: {exc}"}


def tool_names() -> list[str]:
    return list(_REGISTRY)
