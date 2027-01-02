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
  * each host's clock offset, measured by the collector against one reference, is
    subtracted from every time that host recorded before anything is compared
    across hosts (afa/clock.py); hosts without a measurement are used as recorded,
    and the case says so;
  * each pivot is explained from both ends: the protocol and tool behind it (SMB
    service execution, WinRM, RDP, WMI), from service installs, session processes,
    admin-port sessions and the source's explicit-credential logon (4648). A 4648 with
    no matching logon is listed as a lead, never as a pivot (afa/lateral.py);
  * a unified, host-tagged timeline merges every host's events in time order;
  * the ATT&CK map is rolled up across hosts, de-duplicated and host-attributed,
    including the lateral-movement techniques of the pivots on the attack path.

Every edge, timeline entry, and finding carries provenance: which package and which
underlying event/artifact it came from. No model is involved — this is pure analysis
over already-collected evidence, so the air-gap is never touched.
"""

from __future__ import annotations

import glob as _glob
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from . import coverage as _coverage
from . import further as _further
from . import kerberos as _kerberos
from . import joined, timeutil
from .clock import clock_info, corrected_evidence, describe
from .lateral import TECHNIQUES as LATERAL_TECHNIQUES
from .lateral import corroborate, is_local_address
from .package import load_package, verify_package
from .ranking import rank_hosts
from .sources import suffix as _source_suffix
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
def _same_package(folder: Path, zipped: Path) -> bool:
    """True when the .zip beside a folder carries the very same manifest."""
    try:
        with zipfile.ZipFile(zipped) as z:
            names = [n for n in z.namelist() if n.replace("\\", "/").split("/")[-1] == "manifest.json"]
            return len(names) == 1 and z.read(names[0]) == (folder / "manifest.json").read_bytes()
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return False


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
            # the collector leaves a package as a folder and as a .zip of it: one host, read once
            if child.suffix.lower() == ".zip" and _same_package(child.with_suffix(""), child):
                continue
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
    """A host's own IP addresses, from the local side of its connections.

    Loopback, link-local and wildcard addresses are left out: every host has them,
    so they say nothing about which host a logon came from.
    """
    ips = set()
    for n in ev.network:
        loc = n.get("local") or ""
        ip = loc.rsplit(":", 1)[0] if ":" in loc else loc
        if ip and not is_local_address(ip):
            ips.add(ip)
    return ips


def _ips_until(ev) -> dict[str, str]:
    """Addresses that the host had at an older collection and not at the newest, with the time of the last one that shows them."""
    if len(ev.parts) < 2:
        return {}
    now = _host_ips(ev.parts[-1])
    if not now:
        return {}
    at = {c["label"]: c["collected_at"] for c in ev.collections}
    return {ip: at[p.label] for p in ev.parts[:-1] for ip in _host_ips(p) if ip not in now}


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
    return timeutil.earliest(e.get("ts", "") for e in ev.events)


def _t(value):
    """Sort key for a timestamp in any written form."""
    return timeutil.key(value)


def _manifest_of(manifest: dict) -> dict:
    """What the case's pages, its report and its sign-off read of a manifest: who, when, how, the files' hashes and a memory image."""
    return {k: manifest.get(k) for k in ("case_id", "operator", "collector_version", "profile", "collected_at")} | {
        k: manifest[k] for k in ("collector_sha256", "collection", "files", "memory_capture", "memory_capture_sha256") if manifest.get(k)}


def _host_model(path: Path, ev, manifest: dict, custody: dict, clock: dict | None = None) -> dict:
    recon = build_reconstruction(ev)
    attack = map_attack(ev)
    earliest = _earliest_event_ts(ev)
    return {
        "host": ev.host,
        "package": str(path),
        "manifest": _manifest_of(manifest),
        "host_meta": manifest.get("host", {}) or {},
        "custody": {"ok": custody["ok"],
                    "files": [{"name": f["name"], "ok": f["ok"]} for f in custody["files"]]},
        # every collection of this host, newest last, each with its own custody
        "collections": [{"label": c["label"], "package": c["package"], "collected_at": c["collected_at"]} for c in ev.collections],
        "ips": sorted(_host_ips(ev)),
        "ips_until": _ips_until(ev),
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
        # "location": all there is against this host is a connected program in a temporary folder
        "malicious_basis": recon.get("malicious_basis", ""), "verdict": recon.get("verdict", ""),
        "attack_start": recon.get("root_cause_ts") or earliest,
        "clock": clock or {"measured": False, "note": "no clock measurement in the manifest"},
        "_events": ev.events,   # kept for timeline + directed-edge reconstruction
        "_ev": ev,              # kept for case-level grounded Q&A (afa/case_tools.py)
    }


# --------------------------------------------------------------------------
# loading a case (with custody enforcement)
# --------------------------------------------------------------------------
def load_case(spec, verify: bool = True, journals: list[dict] | None = None, memory: dict | None = None, notes: list | None = None) -> tuple[list[dict], list[dict]]:
    """Load every package in the case, verifying custody. Returns (hosts, rejected). Several collections of
    one host are one host (afa/joined.py); what has to be said about that is added to `notes`.

    A package failing custody is rejected and named — never silently analyzed.
    """
    paths = resolve_packages(spec)
    hosts, rejected, found = [], [], {}
    notes = notes if notes is not None else []
    for p in paths:
        try:
            custody = verify_package(p)
        except Exception as exc:  # unreadable / not a package
            rejected.append({"package": str(p), "reason": f"could not read package: {exc}"})
            continue
        if verify and not custody["ok"]:
            bad = [f["name"] for f in custody["files"] if not f["ok"]]
            twin = p.with_suffix(".zip")
            if p.is_dir() and twin not in paths and twin.is_file() and _same_package(p, twin):
                paths.append(twin)      # the folder was changed after collection; its zip may be intact
            rejected.append({"package": str(p),
                             "reason": f"chain-of-custody check failed for: {', '.join(bad)}"})
            continue
        ev, manifest = load_package(p, verify=verify)
        # a package that does not name its host is never joined with another
        same = found.setdefault(ev.host.lower() if ev.host_name else f"\0{p}", [])
        if any(x["manifest"] == manifest for x in same):
            notes.append(f"{p} is the same collection as {next(x['package'] for x in same if x['manifest'] == manifest)}, so it was read once.")
            continue
        if other := next(((x, why) for x in same if (why := joined.another_machine(x["manifest"], manifest))), None):
            rejected.append({"package": str(p), "reason": f"its host is called {ev.host} like the one of {other[0]['package']}, and it is another host: {other[1]}. Open it as a case of its own"})
            continue
        if same and any(joined.only_the_name(x["manifest"], manifest) for x in same):
            notes.append(f"{p}: only the name {ev.host} says that this is another collection of the same host, because the packages do not both name one domain. If these are two hosts, open them apart.")
        same.append({"ev": ev, "manifest": manifest, "custody": custody, "clock": clock_info(manifest), "package": p})
    for same in found.values():
        same.sort(key=lambda x: (_t(x["manifest"].get("collected_at")), str(x["package"])))
        ev = same[-1]["ev"]                 # what was given beside the packages goes to the newest collection
        # Volatility's output for this host, which the operator named
        ev.memory = next((m for h, m in (memory or {}).items() if h.lower().split(".")[0] == ev.host.lower().split(".")[0]), None) or ev.memory
        from .journal import attach, merge, names_host
        for j in journals or []:            # on the host's own clock, so it is corrected with everything else
            if not j["error"] and not j.get("beside") and names_host(j, ev.host):
                if not ev.journal or ev.journal.get("own"):
                    if attach(ev, {**j, "unread": list(j["unread"])}):
                        j["beside"] = ev.host
                elif merge(ev.journal, j):
                    j["beside"] = ev.host
        if len(same) == 1:
            one = same[0]
            hosts.append(_host_model(one["package"], corrected_evidence(ev, one["clock"]), one["manifest"], one["custody"], one["clock"]))
            continue
        try:
            ev, clock, said = joined.join(same)
        except Exception as exc:  # noqa: BLE001 - one odd package never stops the case: the newest stands alone, and the others are named
            one = same[-1]
            rejected += [{"package": str(x["package"]), "reason": f"it could not be read together with the newer collection of {ev.host}: {type(exc).__name__}"} for x in same[:-1]]
            hosts.append(_host_model(one["package"], corrected_evidence(ev, one["clock"]), one["manifest"], one["custody"], one["clock"]))
            continue
        notes += said
        host = _host_model(same[-1]["package"], ev, same[-1]["manifest"], same[-1]["custody"], clock)
        for c, x in zip(host["collections"], ev.collections):
            one = next(y for y in same if str(y["package"]) == x["package"])
            c.update(custody={"ok": one["custody"]["ok"], "files": [{"name": f["name"], "ok": f["ok"]} for f in one["custody"]["files"]]}, manifest=_manifest_of(one["manifest"]))
        hosts.append(host)
    # an address that belongs to a host in this case is that host, never C2
    case_ips = {ip for h in hosts for ip in h["ips"]}
    for h in hosts:
        h["c2"] = {ip: prov for ip, prov in h["c2"].items() if ip not in case_ips}
    # an address that two hosts of the case had says nothing about which of them a logon came from
    for ip in sorted(case_ips):
        on = [h for h in hosts if ip in h["ips"]]
        if len({h["host"].lower() for h in on}) > 1:
            notes.append(f"{ip} was an address of {' and of '.join(sorted({h['host'] for h in on}))}, so a logon from it is not tied to any of them by the address.")
            for h in on:
                h["ips_shared"] = [*h.get("ips_shared", []), ip]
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
    until: dict[str, str] = {}
    name_to_host: dict[str, str] = {}
    for h in hosts:
        name = h["host"].lower()
        name_to_host[name] = h["host"]
        name_to_host.setdefault(name.split(".")[0], h["host"])   # FQDN -> short name
        for ip in h["ips"]:
            if ip not in h.get("ips_shared", []):
                ip_to_host[ip] = h["host"]
        until |= {ip: t for ip, t in h["ips_until"].items() if ip in h["ips"]}

    pivots, failed, ignored = [], [], []
    for h in hosts:
        dest = h["host"]
        for e in h["_events"]:
            eid = e.get("event_id")
            if eid not in LOGON_EVENT_IDS:
                continue
            src_ip, src_host = e.get("src_ip") or "", e.get("src_host") or ""
            seen_ip = src_ip
            sh = src_host.lower()
            if src_ip in until and _t(e.get("ts")) > _t(until[src_ip]):
                src_ip = ""                             # by then the host may have had another address, and this one somebody else
            source = ip_to_host.get(src_ip) or name_to_host.get(sh) or name_to_host.get(sh.split(".")[0])
            if not source or source == dest:
                continue
            lt = str(e.get("logon_type") or "")
            raw_user = e.get("user", "")
            edge = {
                "source": source, "dest": dest, "ts": e.get("ts", ""),
                "ts_host": e.get("ts_host", ""),
                "account": _account_name(raw_user) or "?",
                "target_domain": e.get("target_domain", ""),
                "auth_package": e.get("auth_package", ""),
                "logon_type": lt, "logon_type_name": LOGON_TYPE_NAME.get(lt, lt or "?"),
                "src_ip": seen_ip, "src_host": src_host,
                "outcome": "success" if eid == SUCCESS_LOGON else "failed",
                "evidence": f"{dest} {e.get('channel','Security')} event {eid}: "
                            f"{e.get('detail','')}{_source_suffix(e)}",
                "package": joined.package_of(h["_ev"], e, h["package"]),
            }
            if raw_user and not is_pivot_account(raw_user):
                ignored.append({**edge, "reason": "built-in or computer account"})
            elif eid == SUCCESS_LOGON:
                pivots.append(edge)
            else:
                failed.append(edge)
    for lst in (pivots, failed, ignored):
        lst.sort(key=lambda x: _t(x["ts"]))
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
    logon's source and repeat. Evidence that the first malicious process was started
    from another machine (PsExec, WinRM, WMI) explains how the host was reached, not
    where the attack began, so it never stops the walk. The walk stops at the first
    host the evidence can't trace any further upstream.
    """
    if not hosts:
        return "", ""
    by = {h["host"]: h for h in hosts}
    compromised = sorted((h for h in hosts if h["compromised"]),
                         key=lambda h: _t(h["attack_start"]))
    if not compromised:
        # nothing malicious anywhere: earliest host no logon reaches (or earliest host)
        dests = {e["dest"] for e in pivots}
        pool = [h for h in hosts if h["host"] not in dests] or list(hosts)
        pool.sort(key=lambda h: _t(h["earliest_ts"]))
        return pool[0]["host"], pool[0]["earliest_ts"]

    host, t = compromised[0]["host"], compromised[0]["attack_start"]
    seen: set[str] = set()
    while host not in seen:
        seen.add(host)
        recon = by[host]["recon"]
        if recon["root_cause_confidence"] == "high" and not recon.get("root_cause_lateral"):
            break       # this host's own evidence explains how it was first compromised
        ins = [e for e in pivots if e["dest"] == host
               and (not t or not e["ts"] or _t(e["ts"]) <= _t(t))]
        if not ins:
            break
        e = min(ins, key=lambda x: _t(x["ts"]))
        host, t = e["source"], e["ts"]

    entry = by[host]
    starts = [s for s in ((entry["attack_start"] if entry["compromised"] else ""), t) if s]
    return host, (min(starts, key=_t) if starts else entry["earliest_ts"])


def _tolerance(by: dict, a: str, b: str) -> float | None:
    """How far apart two corrected times on hosts a and b can be and still be in either
    order: their clocks' combined uncertainty. 0 for the same host (one clock); None
    when a clock was not measured (its times are compared as recorded)."""
    if a == b:
        return 0.0
    ca, cb = by.get(a, {}).get("clock", {}), by.get(b, {}).get("clock", {})
    if not (ca.get("measured") and cb.get("measured")):
        return None
    return float(ca.get("tolerance_seconds") or 0) + float(cb.get("tolerance_seconds") or 0)


def _attack_path(entry: str, entry_ts: str, pivots: list[dict],
                 by: dict | None = None) -> tuple[list[dict], dict[str, str]]:
    """Walk the pivots forward in time from the entry host.

    A logon is a step on the attack path only if its source host had already been
    reached (compromised) when the logon happened. When the two times sit inside the
    clocks' combined uncertainty the step is kept but marked `order_uncertain`.
    Returns (path_edges, reached), where `reached` maps each host on the path to the
    time it was reached.
    """
    by = by or {}
    reached: dict[str, str] = {entry: entry_ts or ""} if entry else {}
    reached_on: dict[str, str] = {entry: entry} if entry else {}   # whose clock dated it
    path: list[dict] = []
    for e in pivots:                                   # already time-sorted
        src_t = reached.get(e["source"])
        if src_t is None:
            continue                                   # source never compromised (yet)
        e["order_uncertain"] = False
        if src_t and e["ts"]:
            margin = timeutil.seconds_between(e["ts"], src_t)
            if margin is not None and margin < 0:
                tol = _tolerance(by, e["dest"], reached_on.get(e["source"], e["source"]))
                if not tol or -margin > tol:
                    continue                           # logon predates the source's compromise
                e["order_uncertain"] = True
            elif margin is not None:
                tol = _tolerance(by, e["dest"], reached_on.get(e["source"], e["source"]))
                e["order_uncertain"] = bool(tol) and margin <= tol
        path.append(e)
        if e["dest"] not in reached:
            reached[e["dest"]] = e["ts"]
            reached_on[e["dest"]] = e["dest"]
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
                "ts": e.get("ts", ""), "host": h["host"], "package": joined.package_of(h["_ev"], e, h["package"]),
                "event_id": e.get("event_id"), "process": e.get("process", ""),
                "detail": e.get("detail", ""),
            }
            if e.get("source"):
                entry["source"] = e["source"]       # its record in the original log (v2.8)
            if e.get("collection"):
                entry["collection"] = e["collection"]
            if e.get("ts_host") and e.get("ts_host") != e.get("ts"):
                entry["ts_host"] = e["ts_host"]      # as the host's own clock wrote it
            if e.get("src_ip") or e.get("src_host"):
                entry["src"] = e.get("src_host") or e.get("src_ip")
            rows.append(entry)
    rows.sort(key=lambda r: (_t(r["ts"]), r["host"]))
    return rows


# --------------------------------------------------------------------------
# ATT&CK rollup
# --------------------------------------------------------------------------
def _attack_rollup(hosts: list[dict], path: list[dict] | None = None) -> dict:
    """Every host's techniques, merged; plus the lateral-movement techniques of the
    pivots on the attack path, each backed by the pivot and its corroboration."""
    by_id: dict[str, dict] = {}

    def add(tid, name, tactics, host, count, evidence, first_seen=""):
        roll = by_id.setdefault(tid, {"id": tid, "name": name, "tactics": tactics,
                                      "hosts": [], "count": 0, "evidence": [], "first_seen": ""})
        if host not in roll["hosts"]:
            roll["hosts"].append(host)
        roll["count"] += count
        for ev_str in evidence:
            tagged = f"[{host}] {ev_str}"
            if tagged not in roll["evidence"]:
                roll["evidence"].append(tagged)
        if first_seen and (not roll["first_seen"] or _t(first_seen) < _t(roll["first_seen"])):
            roll["first_seen"] = first_seen

    for h in hosts:
        for t in h["attack"]["techniques"]:
            add(t["id"], t["name"], t["tactics"], h["host"], t["count"], t["evidence"],
                t.get("first_seen", ""))
    for e in path or []:
        for tid in e.get("techniques", []):
            name, tactics = LATERAL_TECHNIQUES.get(tid, (tid, ["Lateral Movement"]))
            why = "; ".join(c["text"] for c in e.get("corroboration", [])[:3])
            add(tid, name, tactics, e["dest"], 1,
                [f"{e['ts']} {e['source']} -> {e['dest']} as {e['account']}: {e['method']}"
                 + (f" ({why})" if why else "")], e["ts"])
        # the reused account, named local (T1078.003) or domain (T1078.002)
        scope = e.get("account_scope") or {}
        if scope.get("id"):
            name, tactics = LATERAL_TECHNIQUES.get(scope["id"], (scope["id"], ["Defense Evasion"]))
            add(scope["id"], name, tactics, e["dest"], 1, [f"{e['ts']} {e['dest']}: {scope['basis']}"],
                e["ts"])
    techniques = sorted(by_id.values(), key=lambda t: t["id"])
    for t in techniques:
        t["evidence"] = t["evidence"][:5]
        t["hosts"].sort()
        t["host_count"] = len(t["hosts"])
    tactics = [t for t in TACTIC_ORDER
               if any(t in tech["tactics"] for tech in techniques)]
    return {"technique_count": len(techniques), "tactics_covered": len(tactics),
            "tactics": tactics, "techniques": techniques}


# --------------------------------------------------------------------------
# campaign root cause
# --------------------------------------------------------------------------
def _hop_methods(path: list[dict]) -> str:
    """How each hop was made, as one phrase for the root-cause sentence ('' if unknown)."""
    hops = list(dict.fromkeys((e["source"], e["dest"], e.get("method") or "") for e in path))
    if not any(m for _, _, m in hops):
        return ""
    if len({m for _, _, m in hops}) == 1:
        return f", by {hops[0][2]}"
    return ": " + ", then ".join(f"{s} -> {d} by {m or 'a network logon (protocol not recorded)'}"
                                 for s, d, m in hops)


def _clock_section(hosts: list[dict], pairs: list[dict]) -> tuple[dict, list[str]]:
    """Each host's clock, what was corrected, and what the logon pairs say about it."""
    by = {h["host"]: h for h in hosts}
    rows = [{"host": h["host"], **h["clock"], "text": describe(h["host"], h["clock"])} for h in hosts]
    measured = [r for r in rows if r.get("measured")]
    notes: list[str] = []
    if not measured:
        notes.append("No host clock offsets were recorded at collection (the collector records them "
                     "from version 2.2), so the order across hosts assumes their clocks agreed.")
    elif len(measured) < len(rows):
        names = ", ".join(r["host"] for r in rows if not r.get("measured"))
        notes.append(f"Clock offsets were not recorded for {names}; their times are used as recorded, "
                     f"so their order against the other hosts assumes their clocks agreed.")
    refs = sorted({r.get("reference") for r in measured if r.get("reference")})
    if len(refs) > 1:
        notes.append(f"Clock offsets were measured against different references ({', '.join(refs)}); "
                     f"the order across those groups of hosts assumes the references agreed.")
    notes += [r["text"] for r in measured if r.get("applied_seconds")]
    checks = []
    for p in pairs:
        src, dst = by.get(p["source"], {}), by.get(p["dest"], {})
        both = src.get("clock", {}).get("measured") and dst.get("clock", {}).get("measured")
        d = p["delta_seconds"]
        check = {**p, "clocks_measured": bool(both)}
        if not both and abs(d) > 60:
            check["finding"] = (f"{p['source']}'s explicit-credential use nearest to the {p['source']} -> "
                                f"{p['dest']} logon at {p['logon_ts']} is {timeutil.duration(d)} "
                                f"{'before' if d > 0 else 'after'} it. If they are the same logon, the two "
                                f"hosts' clocks disagreed by about that much, and cross-host order near "
                                f"that time is uncertain.")
            notes.append(check["finding"])
        checks.append(check)
    return {"hosts": rows, "pairs": checks,
            "corrected": [r["host"] for r in measured if r.get("applied_seconds")]}, notes


def _campaign_rootcause(hosts: list[dict], pivots: list[dict], failed: list[dict],
                        ignored: list[dict], shared: dict[str, list[dict]],
                        leads: list[dict] | None = None, tickets: list[dict] | None = None) -> dict:
    leads = leads or []
    by_name = {h["host"]: h for h in hosts}
    entry, entry_ts = _find_entry(hosts, pivots)
    path, reached = _attack_path(entry, entry_ts, pivots, by_name)
    on_path = {id(e) for e in path}
    off_path = [e for e in pivots if id(e) not in on_path]
    for e in pivots:
        e["on_attack_path"] = id(e) in on_path
        e.setdefault("order_uncertain", False)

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
                          "ts_host": e.get("ts_host", ""),
                          "account": e["account"], "logon_type": e["logon_type_name"],
                          "auth_package": e.get("auth_package", ""),
                          "account_scope": e.get("account_scope") or {},
                          "evidence": e["evidence"], "package": e["package"], "kind": "pivot",
                          "method": e.get("method", ""), "techniques": e.get("techniques", []),
                          "corroboration": e.get("corroboration", []),
                          "source_side": e.get("source_side"),
                          "kerberos": e.get("kerberos") or {},
                          "order_uncertain": e.get("order_uncertain", False)})

    # compromised hosts the path never reaches: a second entry, or an unrecorded route
    other_footholds = [h["host"] for h in hosts
                       if h["compromised"] and h["host"] not in reached and h["host"] != entry]

    # a lead matters when its source was already in the attacker's hands at the time
    for lead in leads:
        src = by_name.get(lead["source"], {})
        start = reached.get(lead["source"]) or (src.get("attack_start") if src.get("compromised") else "")
        lead["source_compromised"] = bool(start) and _t(start) <= _t(lead["ts"])

    strong_shared = len(shared["c2"]) + len(shared["hash"])
    n = len(hosts)

    if path:
        accts = sorted({e["account"] for e in path if e["account"] != "?"})
        scopes = {(e.get("account_scope") or {}).get("scope") for e in path
                  if e["account"] != "?" and (e.get("account_scope") or {}).get("scope")}
        kind = (scopes.pop() + " account") if len(scopes) == 1 else "account"
        if len(accts) > 1:
            kind += "s"
        acct_txt = f", reusing {kind} '{', '.join(accts)}'" if accts else ""
        how = _hop_methods(path)
        if not how:
            kinds = sorted({e["logon_type_name"] for e in path if e["logon_type_name"] not in ("", "?")})
            how = f" via {' / '.join(kinds)} logons" if kinds else " via logons"
        root_cause = (f"Campaign entry was {entry}; the intrusion then pivoted "
                      f"{_describe_path(path)}{acct_txt}{how}. {entry_rc}")
        confidence = "high" if (entry_conf in ("high", "medium") and strong_shared) else "medium"
    elif strong_shared:
        hosts_txt = ", ".join(h["host"] for h in hosts)
        root_cause = (f"No directed lateral movement could be reconstructed (logon-source data "
                      f"absent or unresolved), but {n} hosts ({hosts_txt}) share attacker "
                      f"indicators (C2 or file hash), so they are part of one campaign. "
                      f"Likely entry: {entry}, where the earliest malicious activity is.")
        confidence = "medium"
        if not any(h["verdict"] in ("confirmed", "likely") for h in hosts):
            root_cause = (f"{n} hosts ({hosts_txt}) share an address or a file hash, but on none of them does anything confirm "
                          f"malicious activity. A product installed on all of them looks the same. Find out what they share first.")
            confidence = "low"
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
    unsure_hosts = [h["host"] for h in hosts if h["verdict"] == "possible"]
    if unsure_hosts:
        notes.append(f"On {', '.join(unsure_hosts)} the only sign is a program that ran from a temporary folder and was connected to another "
                     "host, as installers and updaters are. It is counted as compromised until someone finds out what it is.")
    if path and not entry_model.get("compromised", False):
        notes.append(f"No malicious execution was found on {entry} itself. It is named as the "
                     f"entry because the earliest pivot came from it. Collect deeper from {entry} "
                     f"(full event logs, $MFT, EDR telemetry) to establish how it was compromised.")
    if other_footholds:
        if confidence == "high":
            confidence = "medium"   # one entry no longer explains every compromised host
        for host in other_footholds:
            start = by_name[host].get("attack_start") or ""
            cands = [lead for lead in leads if lead["dest"] == host and lead["source_compromised"]
                     and (not start or _t(lead["ts"]) <= _t(start))]
            hint = (f" {cands[0]['source']} used explicit credentials against it at {cands[0]['ts']} "
                    f"while already compromised, which fits a pivot whose logon record is missing on "
                    f"{host}: {cands[0]['reason']}." if cands else "")
            notes.append(f"Malicious activity was also found on {host}, but no logon from another case "
                         f"host reaches it in time. It may be a second entry point, or it was reached in "
                         f"a way this collection does not record.{hint}")
    unsure = [e for e in path if e.get("order_uncertain")]
    if unsure:
        notes.append(f"{_pairs(unsure)}: the logon and its source's compromise are within the clocks' "
                     f"combined uncertainty of each other, so which came first is not established.")
    if off_path:
        notes.append(f"{len(off_path)} other host-to-host logon(s) ({_pairs(off_path)}) happened "
                     f"before their source host showed attacker activity, so they are not counted "
                     f"as attack-path pivots. Review them; they may be routine administration.")
    if failed:
        notes.append(f"{len(failed)} failed logon attempt(s) between case hosts ({_pairs(failed)}) "
                     f"are listed separately. A failed logon is an attempt, not a pivot.")
    for lead in leads:
        if lead["source_compromised"]:
            tool = f" with {lead['tool']}" if lead.get("tool") else ""
            notes.append(f"{lead['source']} used explicit credentials for {lead['account']} against "
                         f"{lead['dest']} at {lead['ts']}{tool}"
                         f"{' (' + lead['spn'] + ')' if lead.get('spn') else ''}, after it was "
                         f"compromised. {lead['reason'][0].upper() + lead['reason'][1:]}. This is a "
                         f"lead, not a pivot.")
    beyond = _kerberos.tickets_beyond(tickets or [], path, reached)
    for t in beyond:
        notes.append(f"{t['account']} asked {t['dc']} for a Kerberos ticket to {t['service']} from {t['source']} at "
                     f"{t['ts']}{' (' + str(t['count']) + ' times)' if t['count'] > 1 else ''}, after {t['source']} was "
                     f"compromised. {t['reason'][0].upper() + t['reason'][1:]}. A ticket shows what was asked for, "
                     f"not that it was used: a lead, not a pivot.")
    quiet = [lead for lead in leads if not lead["source_compromised"]]
    if quiet:
        notes.append(f"{len(quiet)} other explicit-credential use(s) between case hosts happened before "
                     f"their source showed attacker activity; they are listed for review, not as leads.")
    if ignored:
        notes.append(f"{len(ignored)} logon(s) between case hosts by built-in or computer accounts "
                     f"were set aside; those accounts authenticate between hosts routinely and "
                     f"do not show credential reuse.")

    return {"entry_host": entry, "entry_ts": entry_ts, "root_cause": root_cause,
            "confidence": confidence, "pivot_chain": chain, "off_path": off_path, "path": path,
            "other_footholds": other_footholds, "notes": notes, "tickets_beyond": beyond}


# --------------------------------------------------------------------------
# top-level
# --------------------------------------------------------------------------
def _coverage_section(hosts: list[dict]) -> tuple[dict, list[str]]:
    """Per host, how far the event-log collection reached, and notes on any capped IDs.

    A logon ID that the window did not fully cover is the one that matters most across
    hosts: 'no logon from X' only holds back to where 4624 is complete.
    """
    rows, notes = [], []
    for h in hosts:
        ev = h["_ev"]
        notes += [f"{h['host']}: {n}" for n in _coverage.source_notes(ev)]
        if not _coverage.has_coverage(ev):
            rows.append({"host": h["host"], "recorded": False})
            continue
        logon = _coverage.logon_summary(ev)
        row = {"host": h["host"], "recorded": True, "window": _coverage.window(ev),
               "events": _coverage.event_rows(ev), "logon": logon,
               "capped": [r["event_id"] for r in _coverage.event_rows(ev) if r["capped"]]}
        rows.append(row)
        if not logon["complete"] and logon["partial_before"]:
            notes.append(f"{h['host']}: logon collection (4624/4625) is complete only back to "
                         f"{logon['partial_before']}; before that only the first logon of each "
                         f"account, source and type was kept, so a single earlier logon from "
                         f"another host would be counted, not shown in full. Collect a longer "
                         f"window or raise the per-ID cap to reach further back.")
    return {"hosts": rows}, notes


def _build_campaign(hosts: list[dict], rejected: list[dict], said: list[str] | None = None) -> dict:
    shared = _shared_indicators(hosts)
    undirected = _undirected_edges(hosts, shared)
    pivots, failed, ignored = _logon_edges(hosts)
    lateral = corroborate(hosts, pivots, failed)
    timeline = _timeline(hosts)
    rc = _campaign_rootcause(hosts, pivots, failed, ignored, shared, lateral["leads"], lateral["tickets"])
    attack = _attack_rollup(hosts, rc["path"])
    clock, clock_notes = _clock_section(hosts, lateral["pairs"])
    coverage, coverage_notes = _coverage_section(hosts)
    first = next((h for h in hosts if h["host"] == rc["entry_host"] and h["compromised"] and timeutil.parse(h["attack_start"])), None)
    entry_coverage = _further.before_the_beginning(first["_ev"], first["attack_start"], first["clock"]) if first else {}
    if entry_coverage:              # a caveat, never a finding: the entry, the path and every confidence stay as they are
        coverage_notes.append(_further.beginning_note(first["host"], first["attack_start"], entry_coverage))

    case_id = hosts[0]["manifest"].get("case_id", "?") if hosts else "?"
    host_views = [{
        "host": h["host"], "package": h["package"], "collections": h["collections"], "ips": h["ips"], **({"ips_shared": h["ips_shared"]} if h.get("ips_shared") else {}),
        "manifest": h["manifest"], "host_meta": h["host_meta"], "custody": h["custody"],
        "root_cause": h["recon"]["root_cause"],
        "root_cause_confidence": h["recon"]["root_cause_confidence"], "verdict": h["verdict"],
        "root_cause_lateral": bool(h["recon"].get("root_cause_lateral")),
        "attack_techniques": h["attack"]["technique_count"],
        "c2": sorted(h["c2"]), "hashes": sorted(h["hashes"]), "accounts": sorted(h["accounts"]),
        "earliest_ts": h["earliest_ts"],
        "compromised": h["compromised"], "attack_start": h["attack_start"],
        "clock": h["clock"], "clock_text": describe(h["host"], h["clock"]),
    } for h in hosts]

    campaign = {
        "case_id": case_id,
        "host_count": len(hosts),
        "hosts": host_views,
        "rejected": rejected,
        "entry_host": rc["entry_host"],
        "entry_ts": rc["entry_ts"],
        "entry_coverage": entry_coverage,   # {} or how little was read in full before the first record on patient zero
        "root_cause": rc["root_cause"],
        "confidence": rc["confidence"],
        "notes": clock_notes + (said or []) + coverage_notes + rc["notes"],
        "coverage": coverage,
        "pivot_chain": rc["pivot_chain"],
        "directed_edges": pivots,           # successful host-to-host logons (on_attack_path flag)
        "off_path_logons": rc["off_path"],  # successful logons that don't fit the path in time
        "failed_logons": failed,            # attempts, never pivots
        "ignored_logons": ignored,          # built-in / computer accounts
        "unconfirmed_lateral": lateral["leads"],   # 4648 with no matching logon: leads, never pivots
        # a reused account's Kerberos tickets for servers with no logon in the case: leads
        "tickets_beyond": rc["tickets_beyond"],
        "other_footholds": rc["other_footholds"],
        "undirected_edges": undirected,
        "shared_indicators": shared,
        "timeline": timeline,
        "attack": attack,
        "clock": clock,
        "custody": [{"package": c["package"], "host": h["host"], **({"collected_at": c["collected_at"]} if h["collections"] else {}),
                     "ok": c["custody"]["ok"], "files": c["custody"]["files"]} for h in hosts for c in h["collections"] or [h]],
    }
    # which host to work on first, and why (v2.9)
    campaign["host_ranking"] = rank_hosts(campaign, {h["host"]: h["_ev"] for h in hosts})
    return campaign


def correlate_case(spec, verify: bool = True) -> dict:
    """Build the full campaign model from a set of packages."""
    said: list[str] = []
    hosts, rejected = load_case(spec, verify=verify, notes=said)
    return _build_campaign(hosts, rejected, said)


@dataclass
class Case:
    """A loaded case: the campaign model plus each host's evidence, for grounded Q&A."""

    campaign: dict
    evidence: dict = field(default_factory=dict)   # host -> Evidence
    packages: dict = field(default_factory=dict)   # host -> package path (the newest, when it was collected more than once)
    servers: dict = field(default_factory=dict)    # Linux and ESXi host -> its records, to be searched (servers.py)

    def packages_of(self, host: str) -> list[str]:
        """Every package of a host, newest last."""
        ev = self.evidence.get(host)
        return [c["package"] for c in ev.collections] if ev and ev.collections else [self.packages[host]] if host in self.packages else []

    def every_package(self) -> list[str]:
        return [p for h in self.packages for p in self.packages_of(h)]

    def package_of(self, host: str, row: dict) -> str:
        """The package that one row was read from."""
        ev = self.evidence.get(host)
        return joined.package_of(ev, row, self.packages.get(host, "")) if ev else self.packages.get(host, "")

    def resolve_server(self, name: str) -> str:
        """The same for a Linux or ESXi host."""
        n = (name or "").strip().lower()
        return next((h for h in self.servers if n and (h.lower() == n or h.lower().split(".")[0] == n.split(".")[0])), "")

    def resolve_host(self, name: str) -> str:
        """Match a host name case-insensitively (full or short name); '' if unknown."""
        n = (name or "").strip().lower()
        for h in self.evidence:
            if h.lower() == n or h.lower().split(".")[0] == n.split(".")[0]:
                return h
        return ""


def open_case(spec, verify: bool = True, velociraptor=None, vpn: dict | None = None, esxi: list | None = None, linux: list | None = None, vcenter: list | None = None, memory: dict | None = None) -> Case:
    """Load + verify a case and keep each host's evidence for case-level questions. `velociraptor` is a
    collection or a folder of them; each goes beside the host it names itself. `vpn` is what vpn.load() read, `esxi` what
    esxi.load() read, `linux` what linux.load() read, `vcenter` what vcenter.load() read, and `memory` what memory.load() read, by host."""
    journals = []
    if velociraptor:
        from .journal import collections
        journals = collections(velociraptor)
    said: list[str] = []
    hosts, rejected = load_case(spec, verify=verify, journals=journals, memory=memory, notes=said)
    campaign = _build_campaign(hosts, rejected, said)
    for j in journals:
        if j["error"]:
            campaign["notes"].append(f"Velociraptor collection {j['file']} {j['error']}. It was not used.")
        elif not j.get("beside"):
            campaign["notes"].append(f"Velociraptor collection {j['file']} " + (f"is from {j['host']}, and no package in this case is, or another collection of that host was used"
                                     if j["host"] else "does not name its host") + ". It was not used.")
    if vpn:
        from .vpn import join, relate
        campaign["vpn"] = relate(vpn, campaign, join(vpn, [(h["host"], joined.package_of(h["_ev"], {}, h["package"]), h["_events"]) for h in hosts]))
    from . import servers
    looks, taken = {}, {h["host"].lower() for h in hosts}
    if esxi:
        from .esxi import relate as place, summary
        mine, rows = servers.take(esxi, "esxi", taken)
        campaign["esxi"] = summary(place(mine, campaign, vpn))
        looks |= rows
    if linux:
        from . import linux as lx
        mine, rows = servers.take(linux, "linux", taken)
        from .bothends import between
        steps = between(mine, [{"host": h["host"], "ips": h["ips"], "ips_until": h["ips_until"], "ev": h["_ev"]} for h in hosts])
        for h in mine:
            h.pop("trips", None)
        campaign["linux"] = lx.summary(lx.relate(mine, campaign, vpn), steps)
        looks |= rows
    if vcenter:
        from copy import deepcopy
        from . import vcenter as vc
        campaign["vcenter"] = vc.summary(vc.relate(deepcopy(vcenter), campaign, vpn))
    case = Case(campaign=campaign,
                evidence={h["host"]: h["_ev"] for h in hosts},
                packages={h["host"]: h["package"] for h in hosts}, servers=looks)
    if looks:
        from .case_tools import gather_case_indicators
        servers.join(campaign, looks, gather_case_indicators(case, pivot=True))
    return case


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
                how = f"  by {s['method']}" if s.get("method") else ""
                lines.append(f"  -> {s['from']} -> {s['to']}  {s['ts']}  "
                             f"[{s.get('logon_type','?')} logon as {s.get('account','?')}]{how}")
                for c in s.get("corroboration", [])[:6]:
                    lines.append(f"       · {c['text']}")
        lines.append("")
    leads = [x for x in campaign.get("unconfirmed_lateral", []) if x.get("source_compromised")]
    if leads:
        lines.append("Source-side leads (explicit credentials with no matching logon; not pivots):")
        for x in leads:
            lines.append(f"  ? {x['source']} -> {x['dest']}  {x['ts']}  [{x['account']}"
                         f"{', ' + x['spn'] if x.get('spn') else ''}{', ' + x['tool'] if x.get('tool') else ''}]")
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
    v = campaign.get("vpn")
    if v:
        from .vpn import sentence
        lines.append(f"VPN logs ({v['sessions']} session(s), {v['with_address']} with an inside address):")
        for r in v["starts"]:
            lines.append(f"  * may be how it began: {sentence(r)}")
            lines += [f"       · {w}" for w in r["why"]]
            lines += [f"       · the same outside address also logged in as {o['user']} at {o['start']} [{o['source']}]" for o in r["others"][:5]]
            if r["rejected"]:
                lines.append(f"       · that address had {r['rejected']} rejected login(s) in the log")
        rest = [r for r in v["items"] if not r["why"]]
        lines += [f"  - {sentence(r)}" for r in rest[:15]]
        if len(rest) > 15:
            lines.append(f"  ... and {len(rest) - 15} more joined logon(s)")
        if not v["items"]:
            lines.append("  No Windows logon in this case came from an address while a VPN session in these logs held it.")
        lines += [f"  ! {n}" for n in v["notes"] + v["limits"]]
        lines.append("")
    if campaign.get("esxi"):
        from .esxi import lines as said
        lines.append("ESXi hosts, from their own logs:")
        for h in campaign["esxi"]["hosts"]:
            head, *rest = said(h)
            lines += [f"  {head}"] + [f"    {x}" for x in rest]
        lines += [f"  ! {n}" for n in campaign["esxi"]["limits"]] + [""]
    if campaign.get("linux"):
        from .linux import lines as told
        lines.append(("Linux and macOS hosts" if any(h.get("system") == "macOS" for h in campaign["linux"]["hosts"]) else "Linux hosts") + ", from their collections:")
        for h in campaign["linux"]["hosts"]:
            head, *rest = told(h)
            lines += [f"  {head}"] + [f"    {x}" for x in rest]
        lines += [f"  ! {n}" for n in campaign["linux"]["limits"]] + [""]
    if campaign.get("vcenter"):
        from .vcenter import lines as told
        lines.append("vCenter Server, from its sign-in log and an event export:")
        for h in campaign["vcenter"]["hosts"]:
            head, *rest = told(h)
            lines += [f"  {head}"] + [f"    {x}" for x in rest]
        lines += [f"  ! {n}" for n in campaign["vcenter"]["limits"]] + [""]
    ranking = campaign.get("host_ranking") or {}
    if ranking.get("items"):
        lines.append("Hosts by triage priority (by the most serious thing each host's records show; not a score):")
        for r in ranking["items"]:
            top = r["reasons"][0]
            lines.append(f"  {r['rank']}. {r['host']}: {r['why']}" + (f" ({top['ts']})" if top["ts"] else ""))
            lines += [f"       · {x['text']}" for x in r["reasons"][:4] if x["kind"] != "nothing"]
            if r["unread"]:
                lines.append(f"       ! not everything could be read here ({', '.join(r['unread'])}), so more may have happened here than is shown")
        lines.append("")
    clock = campaign.get("clock") or {}
    if clock.get("hosts"):
        lines.append("Clock skew:")
        lines += [f"  {r['text']}" for r in clock["hosts"]]
        lines.append("")
    if many := [h for h in campaign["hosts"] if h.get("collections")]:
        lines += ["Collected more than once, and read as one host:"] + [f"  {h['host']}: {', '.join(c['label'] for c in h['collections'])}" for h in many] + [""]
    clock_lines = {r["text"] for r in clock.get("hosts", [])}
    notes = [n for n in campaign.get("notes", []) if n not in clock_lines]
    if notes:
        lines.append("Notes:")
        lines += [f"  - {n}" for n in notes]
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
