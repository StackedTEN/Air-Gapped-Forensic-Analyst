"""Case-level tool belt: grounded questions across EVERY host in a case.

The single-host tools in tools.py answer questions about one package. These answer
questions about the whole case: where an indicator shows up across hosts, how the
attacker moved, what the hosts share, the cross-host timeline, the ATT&CK rollup,
and any one host's findings. They follow the same contract as tools.py — plain
deterministic functions over custody-verified evidence, every result naming the
host and package it came from. A model, when one is used at all, only chooses which
of these to call; it never asserts a fact they didn't return.
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from . import coverage as _coverage
from . import stacking as _stacking
from . import sysmon as _sysmon
from . import timeutil
from .correlate import Case
from .intel import classify as _classify_ioc
from .intel import parse_intel
from .joined import _fold_rows, package_of
from .rootcause import build_reconstruction, phase_when
from .servers import Records
from .servers import indicators as server_indicators

# the artifact lists on Evidence that an indicator search covers
ARTIFACTS = ("events", "processes", "network", "registry", "services", "drivers", "programs",
             "prefetch", "shimcache", "filesystem", "browser", "wmi", "users",
             "sysmon", "tasks", "amcache", "srum", "file_scan", "transfer_tools", "volatile", "live_memory", "process_memory", "journal")

# per artifact: where its timestamp lives, and the fields worth quoting in an answer
_WHEN = {"events": ("ts",), "processes": ("created",), "programs": ("first_run",),
         "prefetch": ("first_run", "last_run"), "shimcache": ("last_modified",),
         "filesystem": ("created", "modified"), "browser": ("timestamp",),
         "registry": ("last_write",), "users": ("last_logon",), "sysmon": ("ts",),
         "amcache": ("recorded",), "srum": ("ts", "first"),
         "file_scan": ("created", "first_created"), "journal": ("ts", "created"), "transfer_tools": ("created",)}
_WHAT = {"events": ("event_id", "process", "cmdline", "detail"),
         "processes": ("name", "path", "user"),
         "network": ("process", "local", "remote", "state"),
         "registry": ("key", "value_name", "value_data"),
         "services": ("name", "path", "account"),
         "drivers": ("name", "path", "state"),
         "programs": ("name", "path", "sha1"),
         "prefetch": ("name", "path", "run_count"),
         "shimcache": ("path", "sha1", "executed"),
         "filesystem": ("path", "size"),
         "browser": ("type", "url", "target_path"),
         "wmi": ("filter_name", "consumer_name", "command"),
         "users": ("name", "groups"),
         "sysmon": ("event_id", "detail", "dest_ip", "query_results", "image_loaded", "target_filename", "sha256"),
         "amcache": ("kind", "path", "sha1", "publisher"),
         "srum": ("kind", "path", "account", "bytes_sent"),
         "file_scan": ("path", "name", "size", "sha256", "sample"),
         "transfer_tools": ("tool", "kind", "path", "remotes"),
         "volatile": ("what", "path", "name", "local", "ip", "mac", "client", "user"),
         "live_memory": ("path", "mapped_in"),
         "process_memory": ("path", "what", "jumps_to_file", "sha256"),
         "journal": ("path", "new_path", "what"),
         "tasks": ("task_name", "name", "path", "command", "action", "execute", "arguments", "author")}

# file-system times ($STANDARD_INFORMATION, and the Shimcache copy of it) can be
# timestomped, so they are reported per hit but never used to say when an indicator
# first appeared on a host
_ALTERABLE_TIMES = {"filesystem", "shimcache", "file_scan", "transfer_tools"}

_IP_ONLY = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _matcher(value: str):
    """Substring match, except an IP must match as a whole address (192.0.2.1 is
    not 192.0.2.11)."""
    v = value.strip().lower()
    if _IP_ONLY.match(v):
        pat = re.compile(rf"(?<![\d.]){re.escape(v)}(?!\d)")
        return lambda text: bool(pat.search(text))
    return lambda text: v in text


def _row_text(row: dict) -> str:
    return " ".join(str(v) for k, v in row.items() if v not in (None, "") and k != "collection").lower()


def _when(art: str, row: dict) -> str:
    for k in _WHEN.get(art, ()):
        if row.get(k):
            return str(row[k])
    return ""


def _what(art: str, row: dict) -> str:
    parts = [f"{k}={row[k]}" for k in _WHAT.get(art, ()) if row.get(k) not in (None, "", [])]
    return "; ".join(parts)[:240]


# --------------------------------------------------------------------------
# the case tools
# --------------------------------------------------------------------------
def case_overview(case: Case) -> dict:
    """The campaign: entry host, root cause and confidence, and each host's own verdict."""
    c = case.campaign
    return {
        "case_id": c["case_id"], "host_count": c["host_count"], "count": c["host_count"],
        "entry_host": c["entry_host"], "entry_ts": c.get("entry_ts", ""),
        "root_cause": c["root_cause"], "confidence": c["confidence"],
        "notes": c.get("notes", []),
        "hosts": [{"host": h["host"], "package": h["package"], **({"collections": h["collections"]} if h.get("collections") else {}),
                   "compromised": h.get("compromised", False),
                   "attack_start": h.get("attack_start", ""),
                   "root_cause": h["root_cause"],
                   "root_cause_confidence": h["root_cause_confidence"],
                   "attack_techniques": h["attack_techniques"],
                   "clock": h.get("clock_text", "")} for h in c["hosts"]],
        "clocks_corrected": (c.get("clock") or {}).get("corrected", []),
        "rejected": c["rejected"],
        **({"servers": [{k: s[k] for k in ("host", "system", "findings", "leads", "first", "indicators")} for s in c["servers"]]} if c.get("servers") else {}),
    }


def case_lateral_movement(case: Case) -> dict:
    """How the attacker moved between hosts: each hop's method and evidence, failed attempts, leads, logons off the path."""
    c = case.campaign
    hops = [s for s in c["pivot_chain"] if s["kind"] == "pivot"]
    leads = c.get("unconfirmed_lateral", [])
    return {"entry_host": c["entry_host"], "entry_ts": c.get("entry_ts", ""),
            "count": len(hops), "path": c["pivot_chain"],
            "failed": c.get("failed_logons", []), "off_path": c.get("off_path_logons", []),
            # explicit credentials used from a compromised host with no matching logon
            "leads": [x for x in leads if x.get("source_compromised")],
            # Kerberos tickets asked for from a compromised host, with no matching logon
            "tickets_beyond": c.get("tickets_beyond", []),
            "other_leads_count": sum(1 for x in leads if not x.get("source_compromised")),
            "ignored_count": len(c.get("ignored_logons", [])),
            "other_footholds": c.get("other_footholds", [])}


def case_host_ranking(case: Case) -> dict:
    """Which host to work on first: every host in order, placed by the most serious thing its own records show, with each reason and its evidence. An order, not a score."""
    return case.campaign.get("host_ranking") or {"count": 0, "items": [], "note": "", "order": []}


def case_rare_items(case: Case, kind: str | None = None, host: str | None = None) -> dict:
    """Frequency stacking: services, drivers, tasks, autoruns and processes that only one or two hosts of a role have. The same for Macs and Linux servers. Leads, never verdicts."""
    name, server = _one_of(case, host)
    if host and not name and not server:
        return {"error": f"unknown host: {host}", "count": 0, "items": [], "hosts": sorted([*case.evidence, *case.servers])}
    r = _stacking.stack({} if server else case.evidence, kind, name)
    r["servers"] = _on_servers(case, name, server, "rare item")
    for row in r["items"]:
        for e in row["evidence"]:
            e["package"] = case.package_of(e["host"], e)
    return r


def _one_of(case: Case, host: str | None) -> tuple[str | None, str]:
    """(a Windows host, a Linux server or Mac) for the name that was asked for."""
    name = case.resolve_host(host) if host else None
    return name, case.resolve_server(host) if host and not name else ""


def _on_servers(case: Case, name: str | None, server: str, only: str = "") -> dict:
    """What serverhunt.py says of the case's Macs and Linux servers. Nothing when one Windows host was asked for."""
    from .serverhunt import hunt
    r = hunt([] if name else (case.campaign.get("linux") or {}).get("hosts") or [], case.servers, server)
    if only:
        r = {**r, "items": [i for i in r["items"] if i["kind"] == only], "tests": [t for t in r["tests"] if t["name"] == "Rare items"]}
        r["count"] = len(r["items"])
        if r["present"] and not r["count"]:
            r["quiet"] = "Nothing compared is on only one or two of these machines." if any(t["state"] != "thin" for t in r["tests"]) else "Too few machines of one kind to compare, so nothing is called rare. That is not a clean result."
    return r


def case_vpn(case: Case) -> dict:
    """VPN logins and the Windows logons that came from the addresses they were given, which of them may be how the intrusion began, and rejected logins per outside address."""
    from .vpn import sentence
    v = case.campaign.get("vpn")
    if not v:
        return {"count": 0, "present": False, "items": [], "starts": [], "failed": [], "notes": [
            "No VPN log was given (afa case --packages <packages> --vpn <logs>), so whether the intrusion began at the VPN is not known. That is not a clean result."], "limits": []}
    return {**v, "present": True, "items": [{**r, "text": sentence(r)} for r in v["items"]]}


def case_esxi(case: Case) -> dict:
    """ESXi hosts from their own logs: logins and where they came from, typed commands, virtual machines stopped, snapshots removed, SSH and firewall changes."""
    v = case.campaign.get("esxi")
    if not v:
        return {"count": 0, "present": False, "hosts": [], "limits": [
            "No ESXi log was given (afa case --packages <packages> --esxi <logs>), so nothing is known about the ESXi hosts. That is not a clean result."]}
    return {**v, "present": True}


def case_vcenter(case: Case) -> dict:
    """vCenter Server from its sign-in log and an event export: logins and where they came from, many virtual machines stopped, machines removed, rights and accounts changed, SSH switched on. Leads only."""
    v = case.campaign.get("vcenter")
    if not v:
        return {"count": 0, "present": False, "hosts": [], "limits": [
            "No vCenter file was given (afa case --packages <packages> --vcenter <files>), so nothing is known about vCenter Server. That is not a clean result."]}
    return {**v, "present": True}


def case_linux(case: Case) -> dict:
    """The Linux hosts and Macs of the case, from AFA's own collectors or UAC: logins and where they came from, commands and scheduled entries that stand out, new accounts and keys. Leads only."""
    v = case.campaign.get("linux")
    if not v:
        return {"count": 0, "present": False, "hosts": [], "limits": [
            "No collection of a Linux host or a Mac was given (afa case --packages <packages> --linux <collections>), so nothing is known about Linux hosts and Macs. That is not a clean result."]}
    return {**v, "present": True}


def _memory_tier(case: Case, read) -> dict:
    results = {h: read(ev) for h, ev in case.evidence.items()}
    same: dict[tuple, set] = {}
    for h, r in results.items():
        for i in r["items"]:
            if i["path"]:           # the whole path: a namesake elsewhere is not the same program
                same.setdefault((i["kind"], i["path"].lower()), set()).add(h)
    items = [{"host": h, "package": case.package_of(h, i), **i,
              "also_on": sorted(same.get((i["kind"], i["path"].lower()), set()) - {h})}
             for h, r in results.items() for i in r["items"]]
    items.sort(key=lambda i: (i["level"] != "finding", not i.get("threads"), len(i["also_on"])))      # stable: each host's own order holds
    return {"count": len(items), "items": items, "read_on": sorted(h for h, r in results.items() if r["present"]),
            "engines": [{"host": h, **e} for h, r in results.items() for e in r["engines"]],
            "not_read_on": sorted(h for h, r in results.items() if not r["present"]),
            "notes": [f"{h}: {r['quiet']} {r['note']}".replace("  ", " ") for h, r in results.items() if r["present"]]
                     + [f"{h}: {r['note']}" for h, r in results.items() if not r["present"]]}


def case_live_memory(case: Case) -> dict:
    """What the live memory tier found on every host: code outside any program file, unusual mapped files and handles to LSASS, and where the same program looks the same."""
    from .livemem import live_memory
    return _memory_tier(case, live_memory)


def case_hunt(case: Case, host: str | None = None) -> dict:
    """Hunting without an indicator across the case, on Windows hosts and, by the records they keep, on Macs and Linux servers: steady connections, unusual transfers, accounts on many hosts within an hour, and commands only one or two hosts ran. Leads, never verdicts."""
    from .hunting import hunt_fleet
    name, server = _one_of(case, host)
    if host and not name and not server:
        return {"error": f"unknown host: {host}", "count": 0, "items": [], "hosts": sorted([*case.evidence, *case.servers])}
    r = hunt_fleet({} if server else case.evidence, name or "")
    return {**r, "items": [{**i, "package": case.package_of(i["host"], i)} for i in r["items"]], "servers": _on_servers(case, name, server)}


def case_targets(case: Case) -> dict:
    """Which hosts to collect next: every machine the case's records name that has no package, in a fixed order, each with the record that names it. Places to look, never pivots."""
    from .targets import find_targets
    return find_targets(case)


NO_REVIEWS = "Reviews, the customer's own domain and the list of known good things belong to an engagement and are not read here: afa engage advice and afa engage blocklist use them."


def case_containment(case: Case) -> dict:
    """What to do to contain the incident: steps in a fixed order, each tied to the findings it rests on, and the leads to settle first. Advice only; AFA never acts."""
    from .advice import advise
    from .casebook import register_of
    reg = register_of(case)
    return {**advise(case, reg), "reviews": NO_REVIEWS, "findings": {f["id"]: {"statement": f["statement"], "hosts": f["hosts"], "evidence": f["evidence"][:1]} for f in reg["items"]}}


def case_blocklist(case: Case) -> dict:
    """Which of the case's indicators can be blocked, which are held back for a person to look at and why, and which are only good to search for."""
    from .blocklist import build
    from .casebook import register_of
    return {**build(case, register_of(case)), "reviews": NO_REVIEWS}


def case_name_records(case: Case, address: str = "", name: str = "") -> dict:
    """Which machine held an address and when (DHCP server logs), and which clients asked for a name (DNS server logs), from the servers collected in this case."""
    from .nameservers import _address, records
    held = _address(str(address or "").strip())
    if address and not held:
        return {"error": f"{str(address)[:80]} is no address"}
    if not held and not str(name or "").strip(" ."):
        return {"error": "an address or a name is required"}
    r = records(case.evidence, held, str(name or "").strip(" ."))
    return {**r, "leases": [{**x, "package": case.package_of(x["server"], x)} for x in r["leases"]], "asked": [{**x, "package": case.package_of(x["server"], x)} for x in r["asked"]]}


def case_volatile(case: Case) -> dict:
    """What a reboot would erase, on every host: hidden processes, drivers that stand out, programs running without their file, and where the same shows on several hosts."""
    from .volatile import volatile_state
    return _memory_tier(case, volatile_state)


def case_process_memory(case: Case) -> dict:
    """What reading process memory showed on every host: programs replaced in memory, code that no longer matches its file, and where the same file looks the same."""
    from .procmem import process_memory
    return _memory_tier(case, process_memory)


def case_lsass(case: Case) -> dict:
    """Was LSASS dumped, on every host: one answer each, the accounts at risk, and where those accounts were used on other hosts afterwards."""
    from . import timeutil
    from .findings import bare
    from .lsass import DUMPED, READ, SIGNS, UNSEEN, lsass_dump
    hosts, later = [], []
    for name, ev in case.evidence.items():
        r = lsass_dump(ev)
        since = r["when"][0] if r["when"] else ""
        hosts.append({"host": name, "package": case.package_of(name, {}), "since": since, **{k: r[k] for k in ("answer", "text", "items", "missing", "protection", "accounts_at_risk", "reset", "note")}})
        names = {a["account"].lower(): a["domain"].lower() for a in r["accounts_at_risk"]}
        if not names or not since:
            continue
        for other, oe in case.evidence.items():
            if other == name:
                continue
            groups: dict = {}
            for e in oe.events:
                if e.get("event_id") != 4624 or bare(str(e.get("user") or "")).lower() not in names or timeutil.key(str(e.get("ts") or "")) <= timeutil.key(since):
                    continue
                g = groups.setdefault((bare(str(e.get("user"))).lower(), str(e.get("src_ip") or e.get("src_host") or "")), {
                    "account": bare(str(e.get("user"))), "dumped_on": name, "used_on": other, "package": case.package_of(other, e), "from": str(e.get("src_ip") or e.get("src_host") or "the host itself"),
                    "first": str(e.get("ts") or ""), "count": 0, "evidence": e.get("detail", ""), "source": e.get("source", ""),
                    "same": "the same name and domain" if names[bare(str(e.get("user"))).lower()] and names[bare(str(e.get("user"))).lower()] == str(e.get("target_domain") or "").lower() else "only the name is known to be the same"})
                g["count"] += 1
                if timeutil.key(str(e.get("ts") or "")) < timeutil.key(g["first"]):
                    g.update(first=str(e.get("ts") or ""), evidence=e.get("detail", ""), source=e.get("source", ""))
            later += groups.values()
    order = {DUMPED: 0, READ: 1, SIGNS: 2, UNSEEN: 3}
    hosts.sort(key=lambda h: (order[h["answer"]], h["host"]))
    later.sort(key=lambda u: timeutil.key(u["first"]))
    return {"count": sum(h["answer"] != UNSEEN for h in hosts), "hosts": hosts, "used_later": later,
            "note": "An account used later was used by someone who could log on with it. Its owner's ordinary work looks the same." if later else ""}


def case_clocks(case: Case) -> dict:
    """Each host's clock offset at collection, how its times were corrected, and what the logon pairs show."""
    clock = case.campaign.get("clock") or {}
    rows = clock.get("hosts", [])
    return {"count": len(rows), "hosts": rows, "corrected": clock.get("corrected", []),
            "pairs": clock.get("pairs", []),
            "measured": [r["host"] for r in rows if r.get("measured")],
            "unmeasured": [r["host"] for r in rows if not r.get("measured")]}


def case_shared_indicators(case: Case, kind: str | None = None) -> dict:
    """Indicators found on two or more hosts: C2 IPs, file hashes and accounts."""
    shared = case.campaign["shared_indicators"]
    kinds = [kind] if kind in shared else list(shared)
    items = [{"type": k, **s} for k in kinds for s in shared[k]]
    return {"count": len(items), "kind": kind if kind in shared else "all", "items": items}


# artifacts parsed from a copied file, not from a .json the collector wrote
_RAW_FILE = {"amcache": "raw/Amcache.hve", "srum": "raw/SRUDB.dat", "shimcache": "raw/AppCompatCache.bin"}


def _file_of(art: str, ev) -> str:
    """The package file a row came from, so a hit names a file that is really there."""
    if art == "shimcache" and not ((ev.parsed_files or {}).get("shimcache") or {}).get("parsed"):
        return "shimcache.json"
    if art == "journal":
        return str((ev.journal or {}).get("file") or "journal")
    return _RAW_FILE.get(art, f"{art}.json")


def rows_of(art: str, ev) -> list[dict]:
    """An artifact's rows, from every collection of the host."""
    if len(ev.parts) > 1 and art in ("volatile", "live_memory", "process_memory", "journal"):
        return _fold_rows([(p.label, _rows_of(art, p)) for p in ev.parts])
    return _rows_of(art, ev)


def _rows_of(art: str, ev) -> list[dict]:
    """The rows of one collection. The file scan is one object: its named files, archives and repeated
    files are the rows an indicator can match. Live memory gives its mapped files, with the processes."""
    if art == "journal":
        from .journal import file_journal
        f = file_journal(ev)
        return [{**r, "what": w} for w, k in (("deleted", "deletions"), ("renamed", "renames"), ("created", "creations"), ("$MFT", "mft_rows")) for r in f[k]] + [
            {**s, "what": "renamed"} for a in f["appended"] for s in a["samples"]]
    if art == "volatile":
        from .volatile import volatile_state
        v = volatile_state(ev)
        from .livemem import _rows
        raw = ev.volatile if isinstance(ev.volatile, dict) else {}
        lists = raw.get("lists") if isinstance(raw.get("lists"), dict) else {}
        return [{**r, "what": w} for w, k in (("UDP endpoint", v["udp"]), ("address on the local network", v["neighbors"]), ("file-share session", v["smb_sessions"]), ("file opened over the network", v["smb_open_files"]),
                                              ("logon session", v["logon_sessions"]), ("loaded driver", _rows(raw.get("drivers"))), ("process missing from the system's list", _rows(lists.get("processes"))),
                                              ("process missing from WMI's list", _rows(lists.get("not_in_wmi"))), ("running program whose file is gone or newer", _rows(raw.get("program_files")))) for r in k] + [{"what": "named pipe", "path": p} for p in v["pipes"]]
    if art == "live_memory":
        live = ev.live_memory or {}
        names = {p.get("pid"): p.get("name") for p in live.get("processes") or []}
        return [{"path": m.get("path"), "mapped_in": ", ".join(f"{names.get(i, 'process')} ({i})" for i in (m.get("pids") or [])[:20])}
                for m in live.get("modules") or []]
    if art == "process_memory":
        from .livemem import _rows
        out = []
        for p in _rows((ev.process_memory or {}).get("processes")):
            who = f"{p.get('name')} ({p.get('pid')})"
            for f in _rows(p.get("changed")):
                out += [{"path": f.get("path"), "what": f"changed in {who}", "jumps_to_file": r.get("jumps_to_file")} for r in _rows(f.get("runs")) or [{}]]
            out += [{"path": p.get("path"), "what": f"memory at {r.get('base')} in {who}, no file", "sha256": r.get("sha256")} for r in _rows(p.get("regions"))]
            out += [{"path": x.get("path"), "what": f"loaded into {who}"} for x in _rows(p.get("loaded_files"))]
        return out
    if art == "file_scan":
        scan = ev.file_scan or {}
        return [r for k in ("named", "archives", "repeated_files") for r in scan.get(k) or []]
    return getattr(ev, art, None) or []


def _case_items(case: Case) -> list[tuple]:
    return [(host, ev, case.package_of(host, {})) for host, ev in case.evidence.items()] + [(host, r, r.package) for host, r in case.servers.items()]


def _scan_one(items: list[tuple], value: str) -> list[dict]:
    """Every (host, artifact, row) across the given packages where `value` appears."""
    match = _matcher(value)
    hits: list[dict] = []
    for host, ev, package in items:
        if isinstance(ev, Records):                 # a Linux or ESXi host
            hits += ev.find(host, value, match)
            continue
        for art in ARTIFACTS:
            for row in rows_of(art, ev):
                if isinstance(row, dict) and match(_row_text(row)):
                    hits.append({"host": host, "artifact": _file_of(art, ev), "kind": art, "package": package_of(ev, row, package),
                                 "when": _when(art, row), "what": _what(art, row), **({"collection": row["collection"]} if row.get("collection") else {})})
    return hits


def _by_host(hits: list[dict]) -> list[dict]:
    """Collapse hits to one row per host, ordered by first_seen (timestompable arts excluded)."""
    by_host: dict[str, dict] = {}
    for hit in hits:
        b = by_host.setdefault(hit["host"], {"host": hit["host"], "package": hit["package"],
                                             "hits": 0, "artifacts": [], "first_seen": ""})
        b["hits"] += 1
        if hit["artifact"] not in b["artifacts"]:
            b["artifacts"].append(hit["artifact"])
        if hit["when"] and hit["kind"] not in _ALTERABLE_TIMES and timeutil.parse(hit["when"]) and \
                (not b["first_seen"] or timeutil.key(hit["when"]) < timeutil.key(b["first_seen"])):
            b["first_seen"] = hit["when"]
    return sorted(by_host.values(), key=lambda b: (timeutil.key(b["first_seen"]), b["host"]))


def case_find_indicator(case: Case, value: str) -> dict:
    """Find every host and artifact where an indicator appears (IP, hash, file name, account, URL)."""
    if not (value or "").strip():
        return {"error": "an indicator value is required"}
    hits = _scan_one(_case_items(case), value)
    hosts = _by_host(hits)
    return {"indicator": value, "count": len(hits), "host_count": len(hosts),
            "hosts_searched": sorted([*case.evidence, *case.servers]), "by_host": hosts, "items": hits[:60]}


def _resolve_iocs(iocs=None, intel_path=None) -> list[dict]:
    if intel_path:
        return parse_intel(intel_path)
    if iocs:
        if isinstance(iocs, (list, tuple)) and iocs and isinstance(iocs[0], dict):
            return list(iocs)  # already parsed (value/type/label)
        return parse_intel(iocs)
    return []


def sweep_indicators(items: list[tuple], iocs: list) -> dict:
    """Run every IOC across the given packages. `items`: [(host, Evidence, package)]; `iocs`:
    [{value,type,label,origins}] or raw strings. Each result carries where the indicator came
    from (`origins`) and a `corroboration` summary: the independent sources that point at it,
    the hosts it spreads to, and how many artifact types it shows up in."""
    norm = []
    for i in iocs:
        if isinstance(i, str):
            norm.append({"value": i.strip(), "type": _classify_ioc(i), "label": "", "origins": []})
        else:
            v = str(i.get("value", "")).strip()
            norm.append({"value": v, "type": i.get("type") or _classify_ioc(v),
                         "label": i.get("label", ""), "origins": list(i.get("origins", []))})
    norm = [i for i in norm if i["value"]]
    results, affected = [], set()
    for ioc in norm:
        hits = _scan_one(items, ioc["value"])
        hosts = _by_host(hits)
        for h in hosts:
            affected.add(h["host"])
        arts = sorted({h["artifact"] for h in hits})
        origins = ioc["origins"]
        corr = {"sources": len(origins), "hosts": len(hosts), "artifact_types": len(arts),
                "corroborated": bool(len(origins) > 1 or len(hosts) >= 2 or len(arts) >= 2)}
        results.append({"value": ioc["value"], "type": ioc["type"], "label": ioc["label"],
                        "origins": origins, "hit": bool(hits), "hit_count": len(hits),
                        "host_count": len(hosts), "artifact_types": arts, "corroboration": corr,
                        "hosts": hosts, "examples": hits[:8]})
    hit_n = sum(1 for r in results if r["hit"])
    corr_by_host: dict[str, list[str]] = {}
    for r in results:
        for h in r["hosts"]:
            corr_by_host.setdefault(h["host"], []).append(r["value"])
    return {"ioc_count": len(norm), "hits": hit_n, "clean": len(norm) - hit_n,
            "corroborated": sum(1 for r in results if r["corroboration"]["corroborated"]),
            "hosts_searched": sorted(h for h, _, _ in items),
            "hosts_affected": sorted(affected),
            "by_host": [{"host": k, "indicators": v} for k, v in sorted(corr_by_host.items())],
            "results": results}


def _attack_accounts(case: Case) -> set[str]:
    """Accounts that the attack used, by the path and by what was changed on a compromised host. The others are on many hosts because they do their job there."""
    from .correlate import _account_name
    c = case.campaign or {}
    return {_account_name(str(e.get("account") or "")).lower() for e in c.get("directed_edges", []) if e.get("on_attack_path")} | {_account_name(str(a)).lower() for h in c.get("hosts", []) if h.get("compromised") for a in h.get("accounts", [])}


def gather_case_indicators(case: Case, pivot: bool = False) -> list[dict]:
    """The indicators the forensic analysis itself surfaced, each tagged with its origin:
    per-host IOC extraction (rootcause.extract_iocs) plus the campaign's cross-host shared
    indicators. Deduped by value, origins merged, so an indicator two sources name is marked once
    with both. This is what seeds the auto-sweep, so analysis output becomes fleet-wide hunting.

    `pivot`: for a search that goes out to machines and collects where something shows. Then a file counts only on a
    compromised host, from an hour before the attack there, and when it can run or carry something or a command names it, and a shared account only when the attack used it."""
    from .rootcause import extract_iocs
    bag: dict[str, dict] = {}
    order: list[str] = []

    def add(value: str, typ, origin: str) -> None:
        v = (value or "").strip()
        if not v:
            return
        key = v.lower()
        slot = bag.get(key)
        if slot is None:
            slot = {"value": v, "type": typ or _classify_ioc(v), "origins": []}
            bag[key] = slot
            order.append(key)
        if origin not in slot["origins"]:
            slot["origins"].append(origin)

    began = {h["host"]: timeutil.shift(h["attack_start"], -3600) if h["compromised"] and timeutil.parse(h["attack_start"]) else "" for h in (case.campaign or {}).get("hosts", [])}
    for host, ev in sorted(case.evidence.items()):
        iocs = extract_iocs(ev, str(began.get(host, "") or "")) if pivot else extract_iocs(ev)
        for ip in iocs.get("external_ips", []):
            add(ip, "ipv4", f"analysis of {host}: C2 / external address")
        for h in iocs.get("file_hashes", []):
            add(h, None, f"analysis of {host}: suspect file hash")
        for p in iocs.get("suspicious_paths", []):
            add(p, "path", f"analysis of {host}: suspect path")
        for a in iocs.get("accounts", []):
            add(a, "account", f"analysis of {host}: account change")
        for u in iocs.get("download_urls", []):
            add(u, "url", f"analysis of {host}: download cradle")
    shared = (case.campaign or {}).get("shared_indicators", {})
    used = _attack_accounts(case) if pivot else set()
    for cat, lbl, typ in (("c2", "shared C2 / address", None), ("hash", "shared file hash", None), ("account", "shared account", "account")):
        for item in shared.get(cat, []):
            if pivot and cat == "account" and str(item.get("value", "")).lower() not in used:
                continue
            where = ", ".join(sorted({m["host"] for m in item.get("hosts", [])}))
            add(item.get("value", ""), typ, f"shared across {where}: {lbl}")
    for x in server_indicators(case.campaign or {}):
        add(x["value"], x["type"], x["origin"])
    return [bag[k] for k in order]


def seed_indicators(case: Case, iocs, from_analysis: bool, intel_path=None, pivot: bool = False) -> list[dict]:
    """What a sweep looks for: the analysis's own indicators, with the analyst's intel merged on top. `pivot`: for a sweep that goes out to other machines."""
    seed = gather_case_indicators(case, pivot) if from_analysis else []
    by_value = {s["value"].lower(): s for s in seed}
    for a in _resolve_iocs(iocs, intel_path):
        v = str(a.get("value", "")).strip()
        if not v:
            continue
        origin = "analyst intel" + (f": {a['label']}" if a.get("label") else "")
        slot = by_value.get(v.lower())
        if slot:
            if origin not in slot["origins"]:
                slot["origins"].append(origin)
        else:
            s = {"value": v, "type": a.get("type") or _classify_ioc(v), "origins": [origin]}
            by_value[v.lower()] = s
            seed.append(s)
    return seed


def case_ioc_sweep(case: Case, iocs=None, intel_path=None, from_analysis: bool = False) -> dict:
    """Sweep indicators across every host: where each hits (grounded), which are clean, and the
    corroboration behind each. With `from_analysis`, seed from what the analysis surfaced
    (`gather_case_indicators`); analyst intel from `iocs`/`intel_path` is merged on top."""
    seed = seed_indicators(case, iocs, from_analysis, intel_path)
    if not seed:
        return {"error": "no IOCs provided (use from_analysis=True, or pass iocs=[...] / intel_path=...)",
                "ioc_count": 0, "hits": 0, "clean": 0, "results": []}
    out = sweep_indicators(_case_items(case), seed)
    out["from_analysis"] = from_analysis
    return out


def case_auto_sweep(case: Case, iocs=None, intel_path=None) -> dict:
    """Seed the sweep from the indicators the forensic analysis itself surfaced (per-host IOC
    extraction + cross-host shared indicators), optionally merged with analyst intel, then sweep
    the whole fleet. Closes the loop: what the analysis found becomes what gets hunted everywhere."""
    return case_ioc_sweep(case, iocs=iocs, intel_path=intel_path, from_analysis=True)


def build_case_graph(case: Case) -> dict:
    """The campaign as one connected graph, every edge traced to evidence.

    Nodes are the case hosts and the indicators the forensic analysis surfaced (via the
    analysis-seeded sweep). Edges are of two kinds, and neither is ever invented:
      * `pivot`  — a host-to-host attack-path logon, from the campaign's directed edges, labeled
        with how the hop was made and flagged when it is off the path.
      * `seen`   — an indicator was found on a host, from a grounded sweep hit; it carries the
        artifacts it hit in and the count, so the edge traces straight to the row.
    Only indicators that hit at least one host become nodes, so every indicator node connects to
    something. This is a view over the deterministic engine, not a new source of claims."""
    from .report import method_short
    camp = case.campaign
    hostset = {h["host"] for h in camp.get("hosts", [])}
    reached = {s.get("to") for s in camp.get("pivot_chain", []) if s.get("kind") == "pivot"}
    footholds = set(camp.get("other_footholds", []))

    def role(h: dict) -> str:
        if h["host"] == camp.get("entry_host"):
            return "entry"
        if h["host"] in reached:
            return "reached"
        if h["host"] in footholds:
            return "foothold"
        return "compromised" if h.get("compromised") else "clean"

    nodes: list[dict] = []
    for h in camp.get("hosts", []):
        nodes.append({"id": f"host:{h['host']}", "kind": "host", "label": h["host"],
                      "ip": (h["ips"][0] if h.get("ips") else ""), "role": role(h),
                      "entry": h["host"] == camp.get("entry_host")})

    edges: list[dict] = []
    for e in camp.get("directed_edges", []):
        if e["source"] in hostset and e["dest"] in hostset:
            when = (e.get("ts") or "")[11:16]
            edges.append({"source": f"host:{e['source']}", "target": f"host:{e['dest']}",
                          "kind": "pivot", "on_path": e.get("on_attack_path", True),
                          "label": method_short(e), "ts": e.get("ts", ""),
                          "evidence": [f"{e['source']} \u2192 {e['dest']} \u00b7 {method_short(e)}"
                                       + (f" \u00b7 {when}" if when else "")
                                       + ("" if e.get("on_attack_path", True) else " \u00b7 off path")]})

    sweep = case_auto_sweep(case)
    for r in sweep["results"]:
        if not r["hit"]:
            continue
        nodes.append({"id": f"ioc:{r['value']}", "kind": "indicator", "label": r["value"],
                      "type": r["type"], "origins": r.get("origins", []),
                      "host_count": r["host_count"],
                      "corroborated": r.get("corroboration", {}).get("corroborated", False),
                      "corroboration": r.get("corroboration", {})})
        for b in r["hosts"]:
            arts = [a.rsplit(".", 1)[0] for a in b.get("artifacts", [])]
            edges.append({"source": f"ioc:{r['value']}", "target": f"host:{b['host']}",
                          "kind": "seen", "artifacts": arts, "hits": b.get("hits", 0),
                          "first_seen": b.get("first_seen", ""),
                          "evidence": [f"{b['host']} \u00b7 {a}" for a in b.get("artifacts", [])]})

    return {"case_id": camp.get("case_id", ""), "entry_host": camp.get("entry_host", ""),
            "from_analysis": True, "nodes": nodes, "edges": edges,
            "counts": {"hosts": len(hostset),
                       "indicators": sum(1 for n in nodes if n["kind"] == "indicator"),
                       "pivots": sum(1 for e in edges if e["kind"] == "pivot"),
                       "seen": sum(1 for e in edges if e["kind"] == "seen"),
                       "corroborated": sweep.get("corroborated", 0)}}


def case_timeline(case: Case, host: str | None = None, contains: str | None = None,
                  around: str | None = None, minutes: int = 60) -> dict:
    """The unified cross-host timeline, optionally narrowed to a host, a keyword or a time window."""
    rows = case.campaign["timeline"]
    if host:
        h = case.resolve_host(host) or case.resolve_server(host)
        if not h:
            return {"error": f"unknown host: {host}", "hosts": sorted([*case.evidence, *case.servers])}
        rows = [r for r in rows if r["host"] == h]
        host = h
    if contains:
        k = contains.lower()
        rows = [r for r in rows
                if k in f"{r.get('process','')} {r.get('detail','')} {r.get('event_id','')}".lower()]
    if around:
        center = timeutil.parse(around)
        if center is None:
            return {"error": f"not an ISO timestamp: {around}"}
        lo, hi = center - timedelta(minutes=minutes), center + timedelta(minutes=minutes)
        rows = [r for r in rows
                if (t := timeutil.parse(r.get("ts"))) is not None and lo <= t <= hi]
    return {"count": len(rows), "host": host or "all", "items": rows[:100]}


def case_attack(case: Case) -> dict:
    """MITRE ATT&CK techniques across the case, each attributed to the hosts it was seen on."""
    a = case.campaign["attack"]
    return {"count": a["technique_count"], **a}


def case_coverage(case: Case) -> dict:
    """How far back each host's event-log collection reached — whether a quiet logon result means 'none' or 'not collected that far back' (busy hosts)."""
    cov = case.campaign.get("coverage") or {}
    rows = cov.get("hosts", [])
    return {"count": len(rows), "hosts": rows,
            "unread_sources": [{"host": h, **r} for h in sorted(case.evidence)
                               for r in _coverage.unread_sources(case.evidence[h])],
            "recorded": [r["host"] for r in rows if r.get("recorded")],
            "not_recorded": [r["host"] for r in rows if not r.get("recorded")]}


def case_sysmon(case: Case) -> dict:
    """Sysmon findings across the case: which hosts ran Sysmon, and the injection / side-loading / C2 / persistence it caught, per host."""
    hosts, items = [], []
    for host in sorted(case.evidence):
        ev = case.evidence[host]
        f = _sysmon.sysmon_findings(ev)
        hosts.append({"host": host, "package": case.package_of(host, {}),
                      "present": _sysmon.present(ev), "finding_count": f["count"],
                      "groups": sorted(f["groups"])})
        for it in f["items"]:
            items.append({**it, "host": host, "package": case.package_of(host, it)})
    return {"hosts_with_sysmon": [h["host"] for h in hosts if h["present"]],
            "hosts_without_sysmon": [h["host"] for h in hosts if not h["present"]],
            "count": len(items), "by_host": hosts, "items": items[:60]}


def case_host_findings(case: Case, host: str) -> dict:
    """One host's own analysis inside the case: root cause, attack chain, IOCs and gaps."""
    h = case.resolve_host(host)
    if not h:
        return {"error": f"unknown host: {host}", "hosts": sorted(case.evidence)}
    recon = build_reconstruction(case.evidence[h])
    # what the case adds to the single-host view: the attack-path logons into this host
    reached_by = [s for s in case.campaign["pivot_chain"] if s["kind"] == "pivot" and s["to"] == h]
    view = next((x for x in case.campaign["hosts"] if x["host"] == h), {})
    return {"host": h, "package": case.package_of(h, {}), "count": len(recon["chain"]),
            "is_entry": h == case.campaign["entry_host"], "reached_by": reached_by,
            "root_cause": recon["root_cause"],
            "root_cause_confidence": recon["root_cause_confidence"],
            "root_cause_lateral": recon.get("root_cause_lateral", False),
            "clock": view.get("clock_text", ""),
            "chain": [{"phase": s["phase"], "title": s["title"], "ts": s["ts"],
                       "when": phase_when(s), "techniques": s["techniques"]} for s in recon["chain"]],
            "iocs": recon["iocs"], "gaps": recon["gaps"]}


def case_event_source(case: Case, record_id: int, host: str = "", channel: str = "") -> dict:
    """Where one collected event came from, on one host or across the case: its record in the original log, the raw .evtx it sits in (with its SHA-256) and the command that shows it again."""
    from .sources import locate
    if host:
        h = case.resolve_host(host)
        if not h:
            return {"error": f"unknown host: {host}", "hosts": sorted(case.evidence)}
        hosts = [h]
    else:
        hosts = sorted(case.evidence)
    items = []
    for h in hosts:
        for e in locate(case.evidence[h].events, record_id, channel):
            items.append({"host": h, "package": case.package_of(h, e), "record_id": e.get("record_id"),
                          "channel": e.get("channel", ""), "event_id": e.get("event_id"),
                          "ts": e.get("ts", ""), "ts_host": e.get("ts_host", ""), "detail": e.get("detail", ""),
                          "source": e.get("source", ""), "source_file": e.get("source_file", ""),
                          "source_sha256": e.get("source_sha256", ""), "reproduce": e.get("reproduce", "")})
    note = ""
    if not items:
        note = (f"no collected event carries record number {record_id}"
                + (f" on {hosts[0]}" if host else " on any host in the case"))
    elif len(items) > 1:
        note = "record numbers are unique within one log on one host, not across logs or hosts"
    return {"count": len(items), "items": items, "note": note}


# --------------------------------------------------------------------------
# registry: name -> (callable, spec), for the planner, the model and dispatch
# --------------------------------------------------------------------------
_CASE_REGISTRY = {
    "case_overview": (case_overview, {}),
    "case_lateral_movement": (case_lateral_movement, {}),
    "case_clocks": (case_clocks, {}),
    "case_host_ranking": (case_host_ranking, {}),
    "case_rare_items": (case_rare_items, {
        "kind": {"type": "string", "description": "service, driver, task, autorun or process (omit for all)"},
        "host": {"type": "string", "description": "limit to one host (optional)"}}),
    "case_live_memory": (case_live_memory, {}),
    "case_process_memory": (case_process_memory, {}),
    "case_lsass": (case_lsass, {}),
    "case_volatile": (case_volatile, {}),
    "case_hunt": (case_hunt, {
        "host": {"type": "string", "description": "limit to one host (optional)"}}),
    "case_targets": (case_targets, {}),
    "case_containment": (case_containment, {}),
    "case_blocklist": (case_blocklist, {}),
    "case_name_records": (case_name_records, {
        "address": {"type": "string", "description": "an IP address: which machine held it, and what it asked DNS for"},
        "name": {"type": "string", "description": "a domain: which clients asked for it; or a machine name: which addresses it held"}}),
    "case_vpn": (case_vpn, {}),
    "case_esxi": (case_esxi, {}),
    "case_linux": (case_linux, {}),
    "case_vcenter": (case_vcenter, {}),
    "case_shared_indicators": (case_shared_indicators, {
        "kind": {"type": "string", "description": "c2, hash or account (omit for all)"}}),
    "case_find_indicator": (case_find_indicator, {
        "value": {"type": "string", "description": "IP, file hash, file name, account or URL"}}),
    "case_timeline": (case_timeline, {
        "host": {"type": "string", "description": "limit to one host"},
        "contains": {"type": "string", "description": "free-text substring"},
        "around": {"type": "string", "description": "ISO timestamp to center on"},
        "minutes": {"type": "integer", "description": "window half-width in minutes"}}),
    "case_attack": (case_attack, {}),
    "case_coverage": (case_coverage, {}),
    "case_sysmon": (case_sysmon, {}),
    "case_ioc_sweep": (case_ioc_sweep, {
        "iocs": {"type": "array", "items": {"type": "string"},
                 "description": "IOC values to sweep (hashes, IPs, domains, file names, registry keys, accounts)"},
        "intel_path": {"type": "string", "description": "path to an intel list file (one IOC per line)"}}),
    "case_auto_sweep": (case_auto_sweep, {
        "iocs": {"type": "array", "items": {"type": "string"},
                 "description": "optional analyst IOCs to merge on top of the analysis-derived ones"},
        "intel_path": {"type": "string", "description": "optional intel list file to merge in"}}),
    "case_host_findings": (case_host_findings, {
        "host": {"type": "string", "description": "a host name in the case"}}),
    "case_event_source": (case_event_source, {
        "record_id": {"type": "integer", "description": "the event's record number (EventRecordID)"},
        "host": {"type": "string", "description": "the host it is on (optional)"},
        "channel": {"type": "string", "description": "the log it is in, e.g. Security (optional)"}}),
}
_CASE_REQUIRED = {"case_find_indicator": ["value"], "case_host_findings": ["host"],
                  "case_event_source": ["record_id"]}

CASE_SYSTEM = (
    "You are a digital-forensics analyst working an incident that spans several Windows "
    "hosts. You may ONLY answer using the provided case tools, which read custody-verified "
    "evidence from every host. Never invent facts. Name the host (and package) each fact "
    "came from. If the tools do not support a conclusion, say so."
)


def case_tool_specs() -> list[dict]:
    """Case tool definitions in the OpenAI/Ollama function-calling schema."""
    return [{
        "type": "function",
        "function": {
            "name": name,
            "description": (fn.__doc__ or "").strip().split("\n")[0],
            "parameters": {"type": "object", "properties": props,
                           "required": _CASE_REQUIRED.get(name, [])},
        },
    } for name, (fn, props) in _CASE_REGISTRY.items()]


def case_dispatch(name: str, args: dict[str, Any], case: Case) -> dict:
    """Execute a case tool call by name. Unknown tools and bad args fail loudly."""
    if name not in _CASE_REGISTRY:
        return {"error": f"unknown tool: {name}"}
    fn, _ = _CASE_REGISTRY[name]
    try:
        return fn(case, **(args or {}))
    except TypeError as exc:
        return {"error": f"bad arguments for {name}: {exc}"}


def case_tool_names() -> list[str]:
    return list(_CASE_REGISTRY)
