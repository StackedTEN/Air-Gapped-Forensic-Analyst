"""Cross-host correlation: turn a SET of collection packages into one campaign.

A single package is one host. A *case* is several packages, correlated entirely
locally and deterministically:

  * custody is verified on every package before use (a failure rejects + names it);
  * entities are extracted per host with the SAME deterministic logic the single-host
    tools use (corroborated C2, IOC hashes, accounts, persistence) — nothing reinvented;
  * undirected edges link hosts that share an indicator (C2 IP / file hash / account);
  * directed edges come from SUCCESSFUL logons (4624) whose source resolves to another
    host in the case. Failed logons (4625) are kept as attempts, never as pivots, and
    logons by built-in or computer accounts are set aside, because neither shows an
    attacker moving with stolen credentials;
  * the attack path is walked forward in time from the entry host: a logon only counts
    as a pivot if its source host was already compromised when it happened. Logons
    that don't fit in time are listed for review, not asserted;
  * the entry host is where the earliest malicious activity is, walked back through
    any earlier pivot that explains it, unless the host's own evidence (a download,
    a malicious document, web-app exploitation) already explains how it was hit;
  * a unified, host-tagged timeline merges every host's events in time order;
  * the ATT&CK map is rolled up across hosts, de-duplicated and host-attributed.

Every edge, timeline entry, and finding carries provenance: which package and which
underlying event/artifact it came from. No model is involved — this is pure analysis
over already-collected evidence, so the air-gap is never touched.
"""

from __future__ import annotations

import glob as _glob
from dataclasses import dataclass, field
from pathlib import Path

from .package import load_package, verify_package
from .rootcause import build_reconstruction
from .tools import (TACTIC_ORDER, _is_external, _is_suspicious_path, _remote_host,
                    account_changes, corroborated_c2, map_attack)

SUCCESS_LOGON, FAILED_LOGON = 4624, 4625
LOGON_EVENT_IDS = (SUCCESS_LOGON, FAILED_LOGON)
LOGON_TYPE_NAME = {
    "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service",
    "7": "Unlock", "8": "NetworkCleartext", "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)", "11": "CachedInteractive",
}
# logon types that arrive from another machine (SMB/WinRM/WMI, cleartext network, RDP)
REMOTE_LOGON_TYPES = {"3", "8", "10"}

# Built-in and non-human principals. A logon by one of these says nothing about an
# attacker reusing credentials (computer accounts end in "$" and authenticate between
# domain machines all day), so it never becomes a pivot or a shared indicator.
NON_PIVOT_ACCOUNTS = {"system", "localsystem", "local service", "network service",
                      "anonymous logon", "-"}
_NON_PIVOT_PREFIXES = ("dwm-", "umfd-")


# --------------------------------------------------------------------------
# package resolution
# --------------------------------------------------------------------------
def resolve_packages(spec) -> list[Path]:
    """Resolve a glob / directory / list into a sorted list of package paths.

    A directory that itself contains a manifest.json is one package; otherwise its
    immediate children that look like packages (a folder with manifest.json, or a
    .zip) are used. A glob string is expanded. A list/tuple is resolved per element.
    """
    if isinstance(spec, (list, tuple)):
        out: list[Path] = []
        for s in spec:
            out.extend(resolve_packages(s))
        # de-dup preserving order
        seen, uniq = set(), []
        for p in out:
            if str(p) not in seen:
                seen.add(str(p)); uniq.append(p)
        return uniq

    s = str(spec)
    p = Path(s)
    if p.is_dir():
        if (p / "manifest.json").exists():
            return [p]
        kids = []
        for child in sorted(p.iterdir()):
            if child.is_dir() and (child / "manifest.json").exists():
                kids.append(child)
            elif child.is_file() and child.suffix.lower() == ".zip":
                kids.append(child)
        return kids
    if p.is_file() and p.suffix.lower() == ".zip":
        return [p]
    # treat as a glob
    matches = sorted(Path(m) for m in _glob.glob(s))
    resolved: list[Path] = []
    for m in matches:
        resolved.extend(resolve_packages(m))
    return resolved


# --------------------------------------------------------------------------
# per-host entity extraction (reusing the single-host deterministic logic)
# --------------------------------------------------------------------------
def _account_name(s: str) -> str:
    """Bare account name: strip a DOMAIN\\ prefix and lower-case."""
    return (s or "").split("\\")[-1].strip().lower()


def is_pivot_account(name: str) -> bool:
    """True for an account whose use across hosts can mean credential reuse.

    False for built-in principals (SYSTEM, LOCAL/NETWORK SERVICE, ANONYMOUS LOGON,
    DWM-/UMFD- session accounts) and computer accounts (names ending in "$").
    """
    n = _account_name(name)
    return (bool(n) and n not in NON_PIVOT_ACCOUNTS and not n.endswith("$")
            and not n.startswith(_NON_PIVOT_PREFIXES))


def _is_remote_logon(e: dict) -> bool:
    """A logon that arrived from another machine (has a source, or a remote type)."""
    return bool(e.get("src_ip") or e.get("src_host")) or \
        str(e.get("logon_type") or "") in REMOTE_LOGON_TYPES


def _host_ips(ev) -> set[str]:
    """A host's own IP addresses, from the local side of its connections."""
    ips = set()
    for n in ev.network:
        loc = n.get("local") or ""
        ip = loc.rsplit(":", 1)[0] if ":" in loc else loc
        if ip and ip not in ("0.0.0.0", "::"):
            ips.add(ip)
    return ips


def _c2_entities(ev) -> dict[str, str]:
    """external C2 IP -> provenance string (reuses corroborated_c2)."""
    out: dict[str, str] = {}
    for c in corroborated_c2(ev):
        ip = _remote_host(c["endpoint"])
        if _is_external(ip):
            out.setdefault(ip, f"{c['endpoint']} via {c.get('via') or 'event'} (network.json)")
    return out


def _hash_entities(ev) -> dict[str, str]:
    """file hash -> provenance string (suspicious-path binaries only)."""
    out: dict[str, str] = {}
    for p in ev.processes:
        h = (p.get("hash") or "").strip()
        if h and "..." not in h and len(h) >= 16 and _is_suspicious_path(p.get("path", "")):
            out.setdefault(h, f"processes.json: {p.get('name','?')} ({p.get('path','')})")
    for pr in ev.programs:
        if pr.get("sha1") and _is_suspicious_path(pr.get("path", "")):
            out.setdefault(pr["sha1"], f"programs.json: {pr.get('name','?')} ({pr.get('path','')})")
    for s in ev.shimcache:
        if s.get("sha1") and _is_suspicious_path(s.get("path", "")):
            out.setdefault(s["sha1"], f"shimcache.json: {s.get('path','')}")
    return out


def _account_entities(ev) -> dict[str, str]:
    """attacker-relevant account -> provenance string.

    Created/modified accounts, accounts used in SUCCESSFUL remote logons, and owners
    of suspicious-path processes — the accounts an investigator pivots on. Built-in and
    computer accounts are excluded, and so are failed logons: a failed attempt against
    an account is not use of that account.
    """
    out: dict[str, str] = {}
    for a in account_changes(ev)["items"]:
        nm = _account_name((a.get("detail") or "").split(":")[-1])
        if is_pivot_account(nm):
            out.setdefault(nm, f"event {a.get('event_id')}: {a.get('action','changed')}")
    for e in ev.events:
        if e.get("event_id") == SUCCESS_LOGON and e.get("user") and _is_remote_logon(e):
            nm = _account_name(e["user"])
            if is_pivot_account(nm):
                src = e.get("src_host") or e.get("src_ip") or "?"
                out.setdefault(nm, f"event {e['event_id']}: logon from {src}")
    for p in ev.processes:
        if p.get("user") and _is_suspicious_path(p.get("path", "")):
            nm = _account_name(p["user"])
            if is_pivot_account(nm):
                out.setdefault(nm, f"processes.json: owns {p.get('name','?')}")
    return out


def _earliest_event_ts(ev) -> str:
    times = sorted(e.get("ts", "") for e in ev.events if e.get("ts"))
    return times[0] if times else ""


def _host_model(path: Path, ev, manifest: dict, custody: dict) -> dict:
    recon = build_reconstruction(ev)
    attack = map_attack(ev)
    earliest = _earliest_event_ts(ev)
    return {
        "host": ev.host,
        "package": str(path),
        "manifest": {k: manifest.get(k) for k in ("case_id", "operator", "collector_version",
                                                   "profile", "collected_at")},
        "host_meta": manifest.get("host", {}) or {},
        "custody": {"ok": custody["ok"],
                    "files": [{"name": f["name"], "ok": f["ok"]} for f in custody["files"]]},
        "ips": sorted(_host_ips(ev)),
        "recon": recon,
        "attack": attack,
        "c2": _c2_entities(ev),
        "hashes": _hash_entities(ev),
        "accounts": _account_entities(ev),
        "earliest_ts": earliest,
        # whether any malicious execution was found on this host, and when the
        # attacker's activity here began: the root-cause time (download / first
        # malicious execution), not merely the first event of any kind
        "compromised": bool(recon.get("malicious_activity")),
        "attack_start": recon.get("root_cause_ts") or earliest,
        "_events": ev.events,   # kept for timeline + directed-edge reconstruction
        "_ev": ev,              # kept for case-level grounded Q&A (afa/case_tools.py)
    }


# --------------------------------------------------------------------------
# loading a case (with custody enforcement)
# --------------------------------------------------------------------------
def load_case(spec, verify: bool = True) -> tuple[list[dict], list[dict]]:
    """Load every package in the case, verifying custody. Returns (hosts, rejected).

    A package failing custody is rejected and named — never silently analyzed.
    """
    paths = resolve_packages(spec)
    hosts, rejected = [], []
    for p in paths:
        try:
            custody = verify_package(p)
        except Exception as exc:  # unreadable / not a package
            rejected.append({"package": str(p), "reason": f"could not read package: {exc}"})
            continue
        if verify and not custody["ok"]:
            bad = [f["name"] for f in custody["files"] if not f["ok"]]
            rejected.append({"package": str(p),
                             "reason": f"chain-of-custody check failed for: {', '.join(bad)}"})
            continue
        ev, manifest = load_package(p, verify=verify)
        hosts.append(_host_model(p, ev, manifest, custody))
    return hosts, rejected


# --------------------------------------------------------------------------
# edges
# --------------------------------------------------------------------------
def _shared_indicators(hosts: list[dict]) -> dict[str, list[dict]]:
    """value -> hosts sharing it, per indicator category, for values on 2+ hosts."""
    cats = {"c2": "c2", "hash": "hashes", "account": "accounts"}
    shared: dict[str, list[dict]] = {"c2": [], "hash": [], "account": []}
    for cat, attr in cats.items():
        index: dict[str, list[dict]] = {}
        for h in hosts:
            for value, prov in h[attr].items():
                index.setdefault(value, []).append({"host": h["host"], "evidence": prov})
        for value, members in sorted(index.items()):
            if len({m["host"] for m in members}) >= 2:
                shared[cat].append({"value": value, "hosts": members})
    return shared


def _undirected_edges(hosts: list[dict], shared: dict[str, list[dict]]) -> list[dict]:
    """Aggregate shared indicators into one undirected edge per host pair."""
    edges: dict[frozenset, dict] = {}
    for cat, items in shared.items():
        for item in items:
            members = item["hosts"]
            ev_by_host = {m["host"]: m["evidence"] for m in members}
            host_names = sorted(ev_by_host)
            for i in range(len(host_names)):
                for j in range(i + 1, len(host_names)):
                    a, b = host_names[i], host_names[j]
                    key = frozenset((a, b))
                    edge = edges.setdefault(key, {"hosts": [a, b], "shared": []})
                    edge["shared"].append({
                        "type": cat, "value": item["value"],
                        "evidence": {a: ev_by_host[a], b: ev_by_host[b]},
                    })
    return [edges[k] for k in sorted(edges, key=lambda s: sorted(s))]


def _logon_edges(hosts: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    """Host-to-host logons, split three ways: (pivots, failed attempts, set aside).

    * pivots   — successful logons (4624) whose source resolves to another case host;
    * failed   — failed logons (4625) between case hosts: attempts, not movement;
    * ignored  — logons by built-in or computer accounts, which authenticate between
                 machines routinely and don't show credential reuse.
    Each is time-sorted and cites the destination host's event and package.
    """
    ip_to_host: dict[str, str] = {}
    name_to_host: dict[str, str] = {}
    for h in hosts:
        name = h["host"].lower()
        name_to_host[name] = h["host"]
        name_to_host.setdefault(name.split(".")[0], h["host"])   # FQDN -> short name
        for ip in h["ips"]:
            ip_to_host[ip] = h["host"]

    pivots, failed, ignored = [], [], []
    for h in hosts:
        dest = h["host"]
        for e in h["_events"]:
            eid = e.get("event_id")
            if eid not in LOGON_EVENT_IDS:
                continue
            src_ip, src_host = e.get("src_ip") or "", e.get("src_host") or ""
            sh = src_host.lower()
            source = ip_to_host.get(src_ip) or name_to_host.get(sh) or name_to_host.get(sh.split(".")[0])
            if not source or source == dest:
                continue
            lt = str(e.get("logon_type") or "")
            raw_user = e.get("user", "")
            edge = {
                "source": source, "dest": dest, "ts": e.get("ts", ""),
                "account": _account_name(raw_user) or "?",
                "logon_type": lt, "logon_type_name": LOGON_TYPE_NAME.get(lt, lt or "?"),
                "src_ip": src_ip, "src_host": src_host,
                "outcome": "success" if eid == SUCCESS_LOGON else "failed",
                "evidence": f"{dest} {e.get('channel','Security')} event {eid}: "
                            f"{e.get('detail','')}",
                "package": h["package"],
            }
            if raw_user and not is_pivot_account(raw_user):
                ignored.append({**edge, "reason": "built-in or computer account"})
            elif eid == SUCCESS_LOGON:
                pivots.append(edge)
            else:
                failed.append(edge)
    for lst in (pivots, failed, ignored):
        lst.sort(key=lambda x: x["ts"])
    return pivots, failed, ignored


def _directed_edges(hosts: list[dict]) -> list[dict]:
    """Lateral-movement edges: successful logons sourced at another case host."""
    return _logon_edges(hosts)[0]


# --------------------------------------------------------------------------
# entry host + attack path
# --------------------------------------------------------------------------
def _find_entry(hosts: list[dict], pivots: list[dict]) -> tuple[str, str]:
    """Where the intrusion entered the case, and when. Returns (host, ts).

    Start from the host with the earliest malicious activity. If a successful logon
    from another case host reached it at or before that time, and the host's own
    evidence doesn't already explain its compromise with high confidence (a browser
    download that ran, a malicious document, web-app exploitation), walk back to the
    logon's source and repeat. The walk stops at the first host the evidence can't
    trace any further upstream.
    """
    if not hosts:
        return "", ""
    by = {h["host"]: h for h in hosts}
    compromised = sorted((h for h in hosts if h["compromised"]),
                         key=lambda h: h["attack_start"] or "9999")
    if not compromised:
        # nothing malicious anywhere: earliest host no logon reaches (or earliest host)
        dests = {e["dest"] for e in pivots}
        pool = [h for h in hosts if h["host"] not in dests] or list(hosts)
        pool.sort(key=lambda h: h["earliest_ts"] or "9999")
        return pool[0]["host"], pool[0]["earliest_ts"]

    host, t = compromised[0]["host"], compromised[0]["attack_start"]
    seen: set[str] = set()
    while host not in seen:
        seen.add(host)
        if by[host]["recon"]["root_cause_confidence"] == "high":
            break       # this host's own evidence explains how it was first compromised
        ins = [e for e in pivots if e["dest"] == host
               and (not t or not e["ts"] or e["ts"] <= t)]
        if not ins:
            break
        e = min(ins, key=lambda x: x["ts"] or "")
        host, t = e["source"], e["ts"]

    entry = by[host]
    starts = [s for s in ((entry["attack_start"] if entry["compromised"] else ""), t) if s]
    return host, (min(starts) if starts else entry["earliest_ts"])


def _attack_path(entry: str, entry_ts: str, pivots: list[dict]) -> tuple[list[dict], dict[str, str]]:
    """Walk the pivots forward in time from the entry host.

    A logon is a step on the attack path only if its source host had already been
    reached (compromised) when the logon happened. Returns (path_edges, reached),
    where `reached` maps each host on the path to the time it was reached.
    """
    reached: dict[str, str] = {entry: entry_ts or ""} if entry else {}
    path: list[dict] = []
    for e in pivots:                                   # already time-sorted
        src_t = reached.get(e["source"])
        if src_t is None:
            continue                                   # source never compromised (yet)
        if src_t and e["ts"] and e["ts"] < src_t:
            continue                                   # logon predates the source's compromise
        path.append(e)
        reached.setdefault(e["dest"], e["ts"])
    return path, reached


def _describe_path(path: list[dict]) -> str:
    """Render the hops honestly: a chain only when each hop starts where the last ended.

    A fan-out (A->B, A->C) must never read as A -> B -> C, which would assert a
    B -> C pivot the evidence doesn't contain.
    """
    hops = list(dict.fromkeys((e["source"], e["dest"]) for e in path))
    if not hops:
        return ""
    if all(hops[i][0] == hops[i - 1][1] for i in range(1, len(hops))):
        return " -> ".join([hops[0][0]] + [d for _, d in hops])
    return "; ".join(f"{s} -> {d}" for s, d in hops)


def _pairs(edges: list[dict]) -> str:
    return ", ".join(dict.fromkeys(f"{e['source']} -> {e['dest']}" for e in edges))


# --------------------------------------------------------------------------
# unified timeline
# --------------------------------------------------------------------------
def _timeline(hosts: list[dict]) -> list[dict]:
    rows = []
    for h in hosts:
        for e in h["_events"]:
            entry = {
                "ts": e.get("ts", ""), "host": h["host"], "package": h["package"],
                "event_id": e.get("event_id"), "process": e.get("process", ""),
                "detail": e.get("detail", ""),
            }
            if e.get("src_ip") or e.get("src_host"):
                entry["src"] = e.get("src_host") or e.get("src_ip")
            rows.append(entry)
    rows.sort(key=lambda r: (r["ts"] or "", r["host"]))
    return rows


# --------------------------------------------------------------------------
# ATT&CK rollup
# --------------------------------------------------------------------------
def _attack_rollup(hosts: list[dict]) -> dict:
    by_id: dict[str, dict] = {}
    for h in hosts:
        for t in h["attack"]["techniques"]:
            roll = by_id.setdefault(t["id"], {
                "id": t["id"], "name": t["name"], "tactics": t["tactics"],
                "hosts": [], "count": 0, "evidence": [],
            })
            if h["host"] not in roll["hosts"]:
                roll["hosts"].append(h["host"])
            roll["count"] += t["count"]
            for ev_str in t["evidence"]:
                tagged = f"[{h['host']}] {ev_str}"
                if tagged not in roll["evidence"]:
                    roll["evidence"].append(tagged)
    techniques = sorted(by_id.values(), key=lambda t: t["id"])
    for t in techniques:
        t["evidence"] = t["evidence"][:5]
        t["host_count"] = len(t["hosts"])
    tactics = [t for t in TACTIC_ORDER
               if any(t in tech["tactics"] for tech in techniques)]
    return {"technique_count": len(techniques), "tactics_covered": len(tactics),
            "tactics": tactics, "techniques": techniques}


# --------------------------------------------------------------------------
# campaign root cause
# --------------------------------------------------------------------------
def _campaign_rootcause(hosts: list[dict], pivots: list[dict], failed: list[dict],
                        ignored: list[dict], shared: dict[str, list[dict]]) -> dict:
    by_name = {h["host"]: h for h in hosts}
    entry, entry_ts = _find_entry(hosts, pivots)
    path, reached = _attack_path(entry, entry_ts, pivots)
    on_path = {id(e) for e in path}
    off_path = [e for e in pivots if id(e) not in on_path]
    for e in pivots:
        e["on_attack_path"] = id(e) in on_path

    entry_model = by_name.get(entry, {})
    entry_conf = entry_model.get("recon", {}).get("root_cause_confidence", "low")
    if entry_model.get("compromised", False):
        entry_rc = entry_model.get("recon", {}).get("root_cause", "")
    else:   # named as entry only because the earliest pivot came from it
        entry_rc = (f"{entry}'s own artifacts show no malicious execution, so how it was "
                    f"first compromised is not established.")

    chain = []
    if path:
        chain.append({"from": None, "to": entry, "ts": entry_ts, "evidence": entry_rc,
                      "kind": "entry"})
        for e in path:
            chain.append({"from": e["source"], "to": e["dest"], "ts": e["ts"],
                          "account": e["account"], "logon_type": e["logon_type_name"],
                          "evidence": e["evidence"], "package": e["package"], "kind": "pivot"})

    # compromised hosts the path never reaches: a second entry, or an unrecorded route
    other_footholds = [h["host"] for h in hosts
                       if h["compromised"] and h["host"] not in reached and h["host"] != entry]

    strong_shared = len(shared["c2"]) + len(shared["hash"])
    n = len(hosts)

    if path:
        accts = sorted({e["account"] for e in path if e["account"] != "?"})
        acct_txt = f" reusing account '{', '.join(accts)}'" if accts else ""
        kinds = sorted({e["logon_type_name"] for e in path if e["logon_type_name"] not in ("", "?")})
        via = f"{' / '.join(kinds)} logons" if kinds else "logons"
        root_cause = (f"Campaign entry was {entry}; the intrusion then pivoted "
                      f"{_describe_path(path)} via {via}{acct_txt}. {entry_rc}")
        confidence = "high" if (entry_conf in ("high", "medium") and strong_shared) else "medium"
    elif strong_shared:
        hosts_txt = ", ".join(h["host"] for h in hosts)
        root_cause = (f"No directed lateral movement could be reconstructed (logon-source data "
                      f"absent or unresolved), but {n} hosts ({hosts_txt}) share attacker "
                      f"indicators (C2 or file hash), so they are part of one campaign. "
                      f"Likely entry: {entry}, where the earliest malicious activity is.")
        confidence = "medium"
    elif shared["account"]:
        accts = ", ".join(s["value"] for s in shared["account"])
        root_cause = (f"No lateral movement and no shared C2 or file hash were found. The hosts "
                      f"share only the account(s) {accts}, which can be ordinary administration, "
                      f"so that alone does not show one campaign.")
        if any(h["compromised"] for h in hosts):
            root_cause += f" Earliest malicious activity: {entry}."
        confidence = "low"
    else:
        root_cause = (f"{n} package(s) analyzed; no cross-host indicators or lateral movement were "
                      f"found to link them into a single campaign.")
        confidence = "low"

    notes: list[str] = []
    if path and not entry_model.get("compromised", False):
        notes.append(f"No malicious execution was found on {entry} itself. It is named as the "
                     f"entry because the earliest pivot came from it. Collect deeper from {entry} "
                     f"(full event logs, $MFT, EDR telemetry) to establish how it was compromised.")
    if other_footholds:
        if confidence == "high":
            confidence = "medium"   # one entry no longer explains every compromised host
        notes.append(f"Malicious activity was also found on {', '.join(other_footholds)}, but no "
                     f"logon from another case host reaches it in time. It may be a second entry "
                     f"point, or it was reached in a way this collection does not record.")
    if off_path:
        notes.append(f"{len(off_path)} other host-to-host logon(s) ({_pairs(off_path)}) happened "
                     f"before their source host showed attacker activity, so they are not counted "
                     f"as attack-path pivots. Review them; they may be routine administration.")
    if failed:
        notes.append(f"{len(failed)} failed logon attempt(s) between case hosts ({_pairs(failed)}) "
                     f"are listed separately. A failed logon is an attempt, not a pivot.")
    if ignored:
        notes.append(f"{len(ignored)} logon(s) between case hosts by built-in or computer accounts "
                     f"were set aside; those accounts authenticate between machines routinely and "
                     f"do not show credential reuse.")

    return {"entry_host": entry, "entry_ts": entry_ts, "root_cause": root_cause,
            "confidence": confidence, "pivot_chain": chain, "off_path": off_path,
            "other_footholds": other_footholds, "notes": notes}


# --------------------------------------------------------------------------
# top-level
# --------------------------------------------------------------------------
def _build_campaign(hosts: list[dict], rejected: list[dict]) -> dict:
    shared = _shared_indicators(hosts)
    undirected = _undirected_edges(hosts, shared)
    pivots, failed, ignored = _logon_edges(hosts)
    timeline = _timeline(hosts)
    attack = _attack_rollup(hosts)
    rc = _campaign_rootcause(hosts, pivots, failed, ignored, shared)

    case_id = hosts[0]["manifest"].get("case_id", "?") if hosts else "?"
    host_views = [{
        "host": h["host"], "package": h["package"], "ips": h["ips"],
        "manifest": h["manifest"], "host_meta": h["host_meta"], "custody": h["custody"],
        "root_cause": h["recon"]["root_cause"],
        "root_cause_confidence": h["recon"]["root_cause_confidence"],
        "attack_techniques": h["attack"]["technique_count"],
        "c2": sorted(h["c2"]), "hashes": sorted(h["hashes"]), "accounts": sorted(h["accounts"]),
        "earliest_ts": h["earliest_ts"],
        "compromised": h["compromised"], "attack_start": h["attack_start"],
    } for h in hosts]

    return {
        "case_id": case_id,
        "host_count": len(hosts),
        "hosts": host_views,
        "rejected": rejected,
        "entry_host": rc["entry_host"],
        "entry_ts": rc["entry_ts"],
        "root_cause": rc["root_cause"],
        "confidence": rc["confidence"],
        "notes": rc["notes"],
        "pivot_chain": rc["pivot_chain"],
        "directed_edges": pivots,           # successful host-to-host logons (on_attack_path flag)
        "off_path_logons": rc["off_path"],  # successful logons that don't fit the path in time
        "failed_logons": failed,            # attempts, never pivots
        "ignored_logons": ignored,          # built-in / computer accounts
        "other_footholds": rc["other_footholds"],
        "undirected_edges": undirected,
        "shared_indicators": shared,
        "timeline": timeline,
        "attack": attack,
        "custody": [{"package": h["package"], "host": h["host"],
                     "ok": h["custody"]["ok"], "files": h["custody"]["files"]} for h in hosts],
    }


def correlate_case(spec, verify: bool = True) -> dict:
    """Build the full campaign model from a set of packages."""
    hosts, rejected = load_case(spec, verify=verify)
    return _build_campaign(hosts, rejected)


@dataclass
class Case:
    """A loaded case: the campaign model plus each host's evidence, for grounded Q&A."""

    campaign: dict
    evidence: dict = field(default_factory=dict)   # host -> Evidence
    packages: dict = field(default_factory=dict)   # host -> package path

    def resolve_host(self, name: str) -> str:
        """Match a host name case-insensitively (full or short name); '' if unknown."""
        n = (name or "").strip().lower()
        for h in self.evidence:
            if h.lower() == n or h.lower().split(".")[0] == n.split(".")[0]:
                return h
        return ""


def open_case(spec, verify: bool = True) -> Case:
    """Load + verify a case and keep each host's evidence for case-level questions."""
    hosts, rejected = load_case(spec, verify=verify)
    return Case(campaign=_build_campaign(hosts, rejected),
                evidence={h["host"]: h["_ev"] for h in hosts},
                packages={h["host"]: h["package"] for h in hosts})


def render_case_terminal(campaign: dict) -> str:
    """A concise text summary of the campaign for the CLI."""
    lines = [
        f"CROSS-HOST CORRELATION — case {campaign['case_id']}  ·  {campaign['host_count']} host(s)",
        "",
        f"{campaign['root_cause']}  [confidence: {campaign['confidence']}]",
        "",
    ]
    if campaign["pivot_chain"]:
        lines.append("Attack path:")
        for s in campaign["pivot_chain"]:
            if s["kind"] == "entry":
                lines.append(f"  * entry: {s['to']}  {s['ts']}")
            else:
                lines.append(f"  -> {s['from']} -> {s['to']}  {s['ts']}  "
                             f"[{s.get('logon_type','?')} logon as {s.get('account','?')}]")
        lines.append("")
    if campaign.get("failed_logons"):
        lines.append("Failed logon attempts (not pivots):")
        for e in campaign["failed_logons"]:
            lines.append(f"  x {e['source']} -> {e['dest']}  {e['ts']}  "
                         f"[{e['logon_type_name']} as {e['account']}]")
        lines.append("")
    if campaign.get("off_path_logons"):
        lines.append("Other host-to-host logons (not on the attack path):")
        for e in campaign["off_path_logons"]:
            lines.append(f"  ? {e['source']} -> {e['dest']}  {e['ts']}  "
                         f"[{e['logon_type_name']} as {e['account']}]")
        lines.append("")
    if campaign["undirected_edges"]:
        lines.append("Shared-indicator links:")
        for e in campaign["undirected_edges"]:
            kinds = ", ".join(sorted({s["type"] for s in e["shared"]}))
            vals = ", ".join(sorted({s["value"] for s in e["shared"]}))
            lines.append(f"  {e['hosts'][0]} <-> {e['hosts'][1]}  ({kinds}: {vals})")
        lines.append("")
    if campaign.get("notes"):
        lines.append("Notes:")
        lines += [f"  - {n}" for n in campaign["notes"]]
        lines.append("")
    a = campaign["attack"]
    lines.append(f"ATT&CK rollup: {a['technique_count']} techniques across {a['tactics_covered']} tactics")
    lines.append(f"Unified timeline: {len(campaign['timeline'])} events across {campaign['host_count']} hosts")
    if campaign["rejected"]:
        lines.append("")
        lines.append("REJECTED packages (custody failure):")
        for r in campaign["rejected"]:
            lines.append(f"  ! {r['package']}: {r['reason']}")
    return "\n".join(lines)
