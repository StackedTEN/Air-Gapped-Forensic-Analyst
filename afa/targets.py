"""Which hosts to collect next: every machine that a case's records name and that has no package (v2.16).

The analyst no longer has to work that out. Each target carries the records that name it, and the list has a
fixed order with a reason for each place, never a score:

  1. machines reached from a compromised host after its compromise, or by an account the attack path used
  2. machines that reached a compromised host
  3. every other machine the records name

A target is a place to look, never a pivot and never a compromised host: nothing here changes the attack path.
Names and addresses in logon records are partly typed by whoever connects, so one that is not a valid machine
name is kept out of the list a program will read, and shown apart. This module reads; it contacts nothing.
"""

from __future__ import annotations

import ipaddress
import re

from . import coverage as _coverage
from . import timeutil
from .lateral import ADMIN_PORTS, RDP_CLIENT_LOG, is_local_address, norm_ip, split_endpoint

SHOWN = 8           # records shown per target
_NAME = re.compile(r"(?=.{1,253}\Z)(?=.*[a-z])[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}))*", re.I)
REACHED, CAME, NAMED = 1, 2, 3
WHY = {REACHED: "reached from a compromised host after its compromise, or by an account the attack path used",
       CAME: "it reached a compromised host",
       NAMED: "named in the records of a host in this case"}
LIMITS = [
    "A target is a machine to look at, not a compromised one.",
    "The name in a logon record is sent by the machine that connects and can be made up. Check that a name is yours before you collect from it: the collector signs in there with your account.",
    "An address can have belonged to another machine at the time of the record.",
    "Machines that only a full log dropped, a log that was not recorded, or a proxy's or firewall's own log would name are not here.",
]


def _address(v) -> str:
    """An address in one written form, '' for the host itself and for anything that is none."""
    a = norm_ip(str(v or "")).lower().split("%")[0]
    try:
        return "" if is_local_address(a) else str(ipaddress.ip_address(a))
    except ValueError:
        return ""


def _name(v) -> str:
    n = str(v or "").strip().strip("\\").rstrip(".")
    return "" if n.lower() in ("", "-", "localhost") else n


def _outside(address: str, near: set[str]) -> bool:
    """A public address, unless a host of this case has one in the same /24: some companies use public addresses inside."""
    from .tools import _is_external
    if ":" in address:
        return not address.startswith(("fc", "fd"))
    return _is_external(address) and address.rsplit(".", 1)[0] not in near


def _mentions(ev, accounts: set[str]) -> list[dict]:
    """Every record on this host that names another machine: {to, name, address, ts, account, what, ref, says}.

    `to` is True when the other machine was reached, False when it came here. `says` marks a record that gives
    a name and an address for one machine. `via` is the host the way started from, when that is not this one."""
    from .correlate import _account_name
    from .findings import cite
    out = []

    def add(to, name, address, e, what, account="", says=False, via=""):
        name, address = _name(name), str(address or "").strip().strip("-")
        if literal := _address(name):            # some records carry an address where a name belongs
            name, address = "", address or literal
        known, raw = _address(address), "" if is_local_address(address) else address
        if name or known or raw:
            out.append({"to": to, "name": name, "address": known, "raw": "" if known else raw, "ts": str(e.get("ts") or ""),
                        "account": _account_name(str(account or "")), "what": what, "ref": cite(e, ev.host), "says": says, "via": via})
    for e in ev.events:
        if not isinstance(e, dict):
            continue
        eid, user = e.get("event_id"), e.get("user")
        rdp = RDP_CLIENT_LOG in str(e.get("channel") or "").lower()
        if eid in (4624, 4625):
            add(False, e.get("src_host"), e.get("src_ip"), e, f"a logon to {ev.host} {'failed' if eid == 4625 else 'worked'}", user, True)
        elif eid in (5140, 5145):
            add(False, "", e.get("src_ip"), e, f"it opened a file share on {ev.host}", user)
        elif eid == 4648:
            # Windows gives the target's address here or the caller's own
            add(True, e.get("target_host"), e.get("net_address"), e, f"{ev.host} logged on there with other credentials", user, True)
        elif rdp and eid in (1024, 1102):
            add(True, e.get("target_host"), e.get("net_address"), e, f"{ev.host} opened Remote Desktop to it")
        elif eid == 4769 and str(e.get("status") or "0x0").lower() == "0x0":
            service, who = str(e.get("target_info") or "").split("@")[0].strip(), _account_name(str(user or "").split("@")[0])
            if service.endswith("$") and who in accounts:
                add(True, service[:-1], "", e, f"{who} asked for a ticket to it", who, via=_address(e.get("src_ip")) or ("" if e.get("src_ip") else ev.host))
    for n in ev.network:
        if not isinstance(n, dict):
            continue
        (_, lport), (rip, rport) = split_endpoint(str(n.get("local") or "")), split_endpoint(str(n.get("remote") or ""))
        port = rport if rport in ADMIN_PORTS else lport if lport in ADMIN_PORTS else None
        if port and rip:
            out.append({"to": port == rport, "name": "", "address": _address(rip), "raw": "", "ts": "", "account": "", "says": False, "via": "", "what": f"{ADMIN_PORTS[port][0]} session {'to it' if port == rport else 'from it'}, open at collection",
                        "ref": f"{ev.host} network.json: {n.get('local', '')} -> {n.get('remote', '')} {n.get('state', '')} ({n.get('process') or '?'}); open at collection, not timestamped"})
    for r in ev.sysmon:
        if isinstance(r, dict) and r.get("event_id") == 3 and str(r.get("dest_port") or "").isdigit() and int(r["dest_port"]) in ADMIN_PORTS:
            here = str(r.get("initiated") or "true").lower() != "false"
            add(here, "", r.get("dest_ip") if here else r.get("source_ip"), {"ts": r.get("ts"), "event_id": "3 (Sysmon)", "detail": f"{r.get('image') or '?'} {r.get('source_ip') or ''} -> {r.get('dest_ip') or ''}:{r['dest_port']}", "source": r.get("source")},
                f"{ADMIN_PORTS[int(r['dest_port'])][0]} connection {'to it' if here else 'from it'}", r.get("user"))
    return out


def find_targets(case) -> dict:
    """Machines that the case's records name and that have no package, in a fixed order, each with its records."""
    campaign, evidence = case.campaign, case.evidence
    names, addresses, domains = {}, {}, set()
    for h, ev in evidence.items():
        meta = ev.host_meta or {}
        names[h.lower()] = h
        names.setdefault(h.lower().split(".")[0], h)
        for a in list(meta.get("ips") or []):
            if _address(a):
                addresses[_address(a)] = h
        domains |= {str(meta.get(k) or "").lower() for k in ("domain", "netbios_domain")} - {""}
    for v in campaign["hosts"]:
        for a in v["ips"]:
            if _address(a):
                addresses.setdefault(_address(a), v["host"])
    near = {a.rsplit(".", 1)[0] for a in addresses if "." in a}
    c2 = {_address(a) for v in campaign["hosts"] for a in v["c2"]}
    path = [e for e in campaign["directed_edges"] if e.get("on_attack_path")]
    accounts = {e["account"] for e in path} - {"?", ""}
    since = {v["host"]: v["attack_start"] for v in campaign["hosts"] if v["compromised"]}
    for e in path:
        for h, ts in ((e["dest"], e["ts"]), (e["source"], e["ts"])):
            if h not in since or since[h] and ts and timeutil.key(ts) < timeutil.key(since[h]):
                since[h] = ts

    found = [(h, m) for h, ev in evidence.items() for m in _mentions(ev, accounts)]
    # a name for an address, only where a record gives both
    said: dict = {}
    for h, m in found:
        if m["says"] and m["name"] and m["address"] and _NAME.fullmatch(m["name"]) and addresses.get(m["address"]) != h:
            said.setdefault(m["address"], {}).setdefault(m["name"].lower().split(".")[0], m["name"])
    full: dict = {}
    for _, m in found:
        if "." in m["name"]:
            full.setdefault(m["name"].lower().split(".")[0], set()).add(m["name"].lower())
    targets: dict = {}
    outside: dict = {}
    unusable: dict = {}
    for h, m in found:
        name, address = m["name"], m["address"]
        if m["to"] and address and addresses.get(address) == h and name:
            address = ""                                    # the caller's own address
        known = names.get(name.lower()) or names.get(name.lower().split(".")[0]) if name else None
        if name.lower() in domains or addresses.get(address) or known and not address:
            continue
        note = ""
        if known:           # it calls itself a host of this case, from an address that host does not have
            if any(x == known for x in addresses.values()) and not (known == h):
                note, name = f" It called itself {known}, but {known}'s package does not have this address.", ""
            else:
                continue
        record = {"ts": m["ts"], "host": h, "package": case.packages.get(h, ""), "text": m["what"] + (f", as {m['account']}" if m["account"] and m["account"] not in m["what"] else "") + "." + note, "evidence": m["ref"]}
        if name and not _NAME.fullmatch(name) or m["raw"] and not name:
            bad = "".join(c if c.isprintable() else "?" for c in (name or m["raw"]))[:120]
            unusable.setdefault(bad, []).append(record)
            name = ""
            if not address:
                continue
        if address and (_outside(address, near) or address in c2):
            row = outside.setdefault(address, {"address": address, "names": set(), "records": []})
            row["names"] |= {name} - {""}
            row["records"].append(record)
            continue
        if not name and len(said.get(address, {})) == 1:
            name = next(iter(said[address].values()))
            if names.get(name.lower().split(".")[0]):
                name = ""
        if name:
            short = name.lower().split(".")[0]
            key = name.lower() if "." in name else next(iter(full[short])) if len(full.get(short, ())) == 1 else short
        else:
            key = address
        start, end = m["via"] and (addresses.get(m["via"]) or m["via"]) or h, h
        after = start in since and (not since[start] or not m["ts"] or (timeutil.seconds_between(m["ts"], since[start]) or 0) >= 0)
        tier = REACHED if m["to"] and (after or m["account"] and m["account"] in accounts) else CAME if not m["to"] and end in since else NAMED
        t = targets.setdefault(key, {"target": key if name else address, "is_address": not name, "addresses": set(), "tier": tier, "records": []})
        t["addresses"] |= {address} - {""}
        t["tier"] = min(t["tier"], tier)
        t["records"].append({**record, "tier": tier})
    items = []
    for t in targets.values():
        rows = sorted(t["records"], key=lambda r: (r["tier"], not r["ts"], timeutil.key(r["ts"]), r["host"], r["evidence"]))
        dated = [r["ts"] for r in rows if timeutil.parse(r["ts"])]
        items.append({"target": t["target"], "is_address": t["is_address"], "addresses": sorted(t["addresses"]), "tier": t["tier"], "why": WHY[t["tier"]], "count": len(rows), "first": min(dated, key=timeutil.key, default=""),
                      "last": max(dated, key=timeutil.key, default=""), "named_by": sorted({r["host"] for r in rows}), "records": [{k: v for k, v in r.items() if k != "tier"} for r in rows[:SHOWN]]})
    items.sort(key=lambda t: (t["tier"], not t["first"], timeutil.key(t["first"]), t["target"]))
    away = [{"address": a, "names": sorted(o["names"]), "count": len(o["records"]), "c2": a in c2, "records": sorted(o["records"], key=lambda r: (timeutil.key(r["ts"]), r["host"]))[:3]} for a, o in sorted(outside.items(), key=lambda x: (-len(x[1]["records"]), x[0]))]
    bad = [{"written": k, "count": len(v), "records": v[:3]} for k, v in sorted(unusable.items())]
    notes = []
    for h, ev in evidence.items():
        for r in _coverage.event_rows(ev):
            if r["event_id"] in (4624, 4625, 4648, 5140, 5145, 4769) and r["capped"]:
                notes.append(f"{h}: event {r['event_id']} was kept in full only back to {r['complete_back_to']}. Older records were kept once per combination.")
        if not any(isinstance(e, dict) and e.get("event_id") in (4624, 4625) for e in ev.events):
            notes.append(f"{h}: no logon was recorded in its package, so machines that reached it are not known from it.")
    for r in campaign["rejected"]:
        notes.append(f"The package {r['package']} was not used ({r['reason']}), so its host counts as one without a package.")
    if any(t["is_address"] for t in items):
        notes.append("No record gives a name for the targets shown as an address. PowerShell remoting to an address needs more setup than to a name, so look the name up first.")
    quiet = "" if items or not evidence else f"The records of {', '.join(sorted(evidence))} name no machine inside the network that has no package."
    return {"count": len(items), "items": items, "outside": away, "unusable": bad, "quiet": quiet, "notes": notes, "note": " ".join(notes), "limits": LIMITS, "hosts": sorted(evidence)}


def write_files(folder, result: dict, indicators: list[dict]) -> list[str]:
    """targets.txt (one host per line, as -ComputerName takes it), targets.json (each with its reason), indicators.txt (as afa sweep --iocs takes it)."""
    import json
    from pathlib import Path
    from .intel import parse_intel
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    lines, left = [], []
    for i in indicators:
        origin = re.sub(r"[^\x20-\x7e]+|\s+", " ", "; ".join(i["origins"]))
        line = f"{i['value']}  # {origin}"
        back = parse_intel([line]) if len(line.splitlines()) == 1 else []
        lines.append(line) if len(back) == 1 and back[0]["value"] == i["value"] else left.append(i["value"])
    for name, text in (("targets.txt", "".join(t["target"] + "\n" for t in result["items"])), ("targets.json", json.dumps({**result, "indicators_not_written": left}, indent=1, default=str) + "\n"),
                       ("indicators.txt", "".join(x + "\n" for x in lines))):
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
    return left
