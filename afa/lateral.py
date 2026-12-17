"""How the attacker moved: the protocol and tool behind each host-to-host logon.

A successful logon (4624) sourced at another case host is the only thing that makes a
pivot (afa/correlate.py). This module never adds a pivot. It explains the logons that
exist, from both ends, and lists the leads that the logons alone miss.

Destination side
  * the logon type: 10 is Remote Desktop;
  * a service installed just after the logon (7045 System, 4697 Security): how
    PsExec-style tools run code remotely. 4697 also names who installed it;
  * the process that hosts a remote session, started just after the logon:
    wsmprovhost.exe (WinRM), PSEXESVC.exe (PsExec), a child of WmiPrvSE.exe (WMI).
    Read from 4688 events and from the live process list, because process-creation
    auditing is often off;
  * a session on an admin port from the source (network.json).

Source side
  * an explicit-credential logon (4648) naming the destination, with the same account,
    logged when the tool used the credentials. Its SPN (cifs/, HTTP/, TERMSRV/) names
    the protocol and its process names the tool;
  * a session to the destination's admin port (network.json).

Network rows are a snapshot taken at collection: they show which protocol the two
hosts were using then, not when that began, and every statement built on them says so.

A 4648 that matches no logon on the destination is a lead, not a pivot. It shows an
attempt from the source, and the reason the destination does not record it is stated
from that host's own log (cleared, not collected that far back, or silent).

The pairs (4648 on the source, 4624 on the destination) are the same logon seen from
both machines, so they also check the clock correction: see afa/clock.py.
"""

from __future__ import annotations

import re

from . import timeutil
from .normalize import image_name
from .tools import _remote_exec_label

SUCCESS_LOGON, FAILED_LOGON, EXPLICIT_CREDS = 4624, 4625, 4648
SERVICE_INSTALLS = (7045, 4697)
LOG_CLEARED = (1102, 104)

# admin ports: protocol, and the ATT&CK technique a session on it supports
ADMIN_PORTS: dict[int, tuple[str, list[str]]] = {
    445: ("SMB", ["T1021.002"]), 139: ("SMB", ["T1021.002"]),
    135: ("RPC", []),
    5985: ("WinRM", ["T1021.006"]), 5986: ("WinRM", ["T1021.006"]),
    3389: ("RDP", ["T1021.001"]),
}
# the service class of the SPN in a 4648's TargetInfo
SPN_PROTOCOL = {"cifs": "SMB", "http": "WinRM", "wsman": "WinRM", "termsrv": "RDP",
                "rpcss": "RPC"}
# processes that host a remote session on the destination, and what they mean
SESSION_HOSTS = {"wsmprovhost.exe": ("WinRM", "PowerShell remoting"),
                 "psexesvc.exe": ("SMB", "PsExec"),
                 "paexec.exe": ("SMB", "PAExec"),
                 "remcomsvc.exe": ("SMB", "RemCom")}
SESSION_PARENTS = {"wmiprvse.exe": ("RPC", "WMI"), "wsmprovhost.exe": ("WinRM", "PowerShell remoting"),
                   "psexesvc.exe": ("SMB", "PsExec")}
# the tool a 4648's process names
TOOL_BY_PROCESS = {"psexec.exe": "PsExec", "psexec64.exe": "PsExec", "paexec.exe": "PAExec",
                   "wmic.exe": "WMI", "mstsc.exe": "Remote Desktop client",
                   "winrs.exe": "WinRM (winrs)"}

SERVICE_WINDOW = 120    # s: remote service creation follows the network logon within seconds
PROCESS_WINDOW = 300    # s: the session host process starts with the session
PAIR_SAME = 60          # s: on measured clocks, the two ends of one logon are this close
PAIR_WINDOW = 7200      # s: on unmeasured clocks, the nearest 4648 within 2 h may be the pair

# how a hop reads: what the source did, then what happened on the destination
_READING_ORDER = {"explicit_credentials": 0, "logon_type": 1, "service": 2, "process": 3,
                  "network": 4}

TECHNIQUES = {
    "T1021.001": ("Remote Services: Remote Desktop Protocol", ["Lateral Movement"]),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", ["Lateral Movement"]),
    "T1021.006": ("Remote Services: Windows Remote Management", ["Lateral Movement"]),
    "T1569.002": ("System Services: Service Execution", ["Execution"]),
    "T1047": ("Windows Management Instrumentation", ["Execution"]),
}


# --------------------------------------------------------------------------
# resolving names and addresses to case hosts
# --------------------------------------------------------------------------
def norm_ip(ip: str) -> str:
    ip = (ip or "").strip().strip("[]")
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


def split_endpoint(endpoint: str) -> tuple[str, int | None]:
    e = (endpoint or "").strip()
    if ":" not in e:
        return norm_ip(e), None
    ip, port = e.rsplit(":", 1)
    return norm_ip(ip), (int(port) if port.isdigit() else None)


def is_local_address(ip: str) -> bool:
    ip = norm_ip(ip).lower()
    return (not ip or ip in ("0.0.0.0", "::", "::1", "*") or ip.startswith("127.")
            or ip.startswith("169.254.") or ip.startswith("fe80"))


class Resolver:
    """Map host names (short or FQDN) and IP addresses to case hosts."""

    def __init__(self, hosts: list[dict]):
        self.by_ip: dict[str, str] = {}
        self.by_name: dict[str, str] = {}
        for h in hosts:
            n = h["host"]
            self.by_name[n.lower()] = n
            self.by_name.setdefault(n.lower().split(".")[0], n)
            for ip in h.get("ips", []):
                if not is_local_address(ip):
                    self.by_ip[norm_ip(ip)] = n

    def learn(self, ip: str, host: str) -> None:
        if ip and not is_local_address(ip):
            self.by_ip.setdefault(norm_ip(ip), host)

    def ip(self, ip: str) -> str | None:
        return None if is_local_address(ip) else self.by_ip.get(norm_ip(ip))

    def name(self, value: str) -> str | None:
        v = (value or "").strip().strip("\\").lower()
        if not v or v in ("localhost", "-", "127.0.0.1", "::1"):
            return None
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", v) or ":" in v:   # IPv4 / IPv6, not a name
            return self.ip(v)
        return self.by_name.get(v) or self.by_name.get(v.split(".")[0])


def _bare(account: str) -> str:
    return (account or "").split("\\")[-1].split("@")[0].strip().lower()


def _within(ts: str, start: str, seconds: float) -> float | None:
    """Seconds from start to ts when 0 <= that <= seconds, else None."""
    d = timeutil.seconds_between(ts, start)
    return d if d is not None and 0 <= d <= seconds else None


def _when(seconds: float) -> str:
    return "at the same second" if abs(seconds) < 1 else timeutil.duration(seconds)


# --------------------------------------------------------------------------
# signals
# --------------------------------------------------------------------------
def _a(word: str) -> str:
    return ("an " if word[:1].upper() in "AEFHILMNORSX" else "a ") + word


def admin_sessions(hosts: list[dict], res: Resolver) -> list[dict]:
    """Every admin-port session between two case hosts, from either host's network.json.

    The same session seen from both ends (the client's row and the server's row) is
    one session; it is reported once, citing both rows.
    """
    found: dict[tuple, dict] = {}
    for h in hosts:
        for n in h["_ev"].network:
            lip, lport = split_endpoint(n.get("local", ""))
            rip, rport = split_endpoint(n.get("remote", ""))
            peer = res.ip(rip)
            if not peer or peer == h["host"]:
                continue
            if rport in ADMIN_PORTS:            # this host is the client
                src, dst, port = h["host"], peer, rport
            elif lport in ADMIN_PORTS:          # this host is the server
                src, dst, port = peer, h["host"], lport
            else:
                continue
            proto, techs = ADMIN_PORTS[port]
            owner = n.get("process") or (f"pid {n.get('pid')}" if n.get("pid") not in (None, "") else "?")
            row = found.setdefault((src, dst, port), {
                "kind": "network", "side": "both", "source": src, "dest": dst, "port": port,
                "protocol": proto, "techniques": techs, "tool": "", "ts": "",
                "host": h["host"], "package": h["package"], "_seen": [], "_rows": []})
            if h["host"] not in row["_seen"]:
                row["_seen"].append(h["host"])
                row["_rows"].append(f"{h['host']} network.json: {n.get('local','')} -> "
                                    f"{n.get('remote','')} {n.get('state','')} ({owner})")
    out = []
    for row in found.values():
        seen = row.pop("_seen")
        rows = row.pop("_rows")
        where = ("in both hosts' network.json" if len(seen) > 1
                 else f"in {seen[0]}'s network.json")
        row["side"] = "both" if len(seen) > 1 else ("source" if seen[0] == row["source"] else "destination")
        row["evidence"] = "; ".join(rows) + "; open at collection, not timestamped"
        row["text"] = (f"{_a(row['protocol'])} session {row['source']} -> {row['dest']}:{row['port']} "
                       f"was open at collection ({where})")
        out.append(row)
    return out


def explicit_credential_uses(hosts: list[dict], res: Resolver) -> list[dict]:
    """Every 4648 on a case host whose target resolves to another case host."""
    out = []
    for h in hosts:
        for e in h["_ev"].events:
            if e.get("event_id") != EXPLICIT_CREDS:
                continue
            dest = res.name(e.get("target_host", ""))
            if not dest:   # the 'Network Address' only counts if it is the target's own IP
                peer = res.ip(e.get("net_address", ""))
                dest = peer if peer and peer != h["host"] else None
            if not dest or dest == h["host"]:
                continue
            spn = e.get("target_info") or ""
            proto = SPN_PROTOCOL.get(spn.split("/")[0].strip().lower(), "") if "/" in spn else ""
            proc = (e.get("process") or image_name(e.get("cmdline", "")) or "").lower()
            image = e.get("cmdline") or e.get("process") or ""
            out.append({
                "kind": "explicit_credentials", "side": "source", "source": h["host"], "dest": dest,
                "account": _bare(e.get("user", "")), "by": e.get("subject_user") or "",
                "ts": e.get("ts", ""), "ts_host": e.get("ts_host", ""),
                "spn": spn, "protocol": proto, "techniques": [],
                "tool": TOOL_BY_PROCESS.get(proc, ""), "process": e.get("process") or "",
                "image": image, "host": h["host"], "package": h["package"],
                "evidence": (f"{h['host']} Security event 4648 at {e.get('ts','')}: explicit credentials "
                             f"for {e.get('user') or '?'} against {e.get('target_host') or e.get('net_address') or '?'}"
                             f"{' (' + spn + ')' if spn else ''} by {image or '?'}"),
            })
    return out


def _service_signals(dest: dict, pivot: dict) -> list[dict]:
    """Services installed on the destination just after the logon.

    A 7045 (System log) and a 4697 (Security log) for the same service are one install
    seen twice: they are merged, keeping the installer named by either.
    """
    found: dict[tuple, dict] = {}
    for e in dest["_ev"].events:
        if e.get("event_id") not in SERVICE_INSTALLS:
            continue
        after = _within(e.get("ts", ""), pivot["ts"], SERVICE_WINDOW)
        if after is None:
            continue
        name = e.get("service_name") or ""
        if not name:
            m = re.search(r"installed[^:]*:\s*([^\s(]+)", e.get("detail") or "", re.I)
            name = m.group(1) if m else "?"
        image = e.get("cmdline") or ""
        key = (name.lower(), image.lower())
        row = found.setdefault(key, {"name": name, "image": image, "after": after, "by": "",
                                     "ids": [], "ts": e.get("ts", "")})
        row["ids"].append(str(e.get("event_id")))
        row["by"] = row["by"] or (e.get("subject_user") or "")
    out = []
    for row in found.values():
        by_pivot = bool(row["by"]) and _bare(row["by"]) == pivot["account"]
        text = (f"{dest['host']} installed service {row['name']}"
                f"{' (' + row['image'] + ')' if row['image'] else ''} "
                f"{_when(row['after'])} after the logon")
        if row["by"]:
            text += (", installed by the account that logged on" if by_pivot
                     else f", installed by {row['by']}")
        ids = " and ".join(sorted(set(row["ids"])))
        out.append({
            "kind": "service", "side": "destination", "protocol": "SMB",
            "techniques": ["T1021.002", "T1569.002"], "tool": _remote_exec_label(row["name"], row["image"]),
            "ts": row["ts"], "host": dest["host"], "package": dest["package"],
            "installed_by_account": by_pivot,
            "evidence": (f"{dest['host']} event {ids} at {row['ts']}: service {row['name']}"
                         f"{' -> ' + row['image'] if row['image'] else ''}"
                         f"{' installed by ' + row['by'] if row['by'] else ''}"),
            "text": text,
        })
    return out


def _process_signals(dest: dict, pivot: dict) -> list[dict]:
    """Remote-session host processes on the destination just after the logon."""
    out, seen = [], set()
    rows = []
    for e in dest["_ev"].events:
        if e.get("event_id") == 4688:
            rows.append((e.get("ts", ""), e.get("process") or "", e.get("parent_process") or "",
                         f"{dest['host']} event 4688 at {e.get('ts','')}: "
                         f"{e.get('parent_process') or '?'} -> {e.get('process') or '?'}"))
    by_pid = {p.get("pid"): p.get("name") or "" for p in dest["_ev"].processes}
    for p in dest["_ev"].processes:
        rows.append((p.get("created", ""), p.get("name") or "", by_pid.get(p.get("ppid"), ""),
                     f"{dest['host']} processes.json: {p.get('name','?')} (pid {p.get('pid')}, "
                     f"started {p.get('created','')})"))
    for ts, proc_name, parent_name, prov in rows:
        proc, parent = proc_name.lower(), parent_name.lower()
        after = _within(ts, pivot["ts"], PROCESS_WINDOW)
        if after is None:
            continue
        if proc in SESSION_HOSTS:
            proto, what = SESSION_HOSTS[proc]
            text = f"{dest['host']} started {proc_name} ({what}) {_when(after)} after the logon"
        elif parent in SESSION_PARENTS and proc:
            proto, what = SESSION_PARENTS[parent]
            text = (f"{dest['host']} ran {proc_name} under {parent_name} ({what}) "
                    f"{_when(after)} after the logon")
        else:
            continue
        key = (proc, parent, what)
        if key in seen:
            continue
        seen.add(key)
        techs = {"WMI": ["T1047"], "PowerShell remoting": ["T1021.006"]}.get(what, ["T1021.002"])
        out.append({"kind": "process", "side": "destination", "protocol": proto,
                    "techniques": techs, "tool": what if what in ("WMI", "PsExec", "PAExec", "RemCom") else "",
                    "ts": ts, "host": dest["host"], "package": dest["package"],
                    "evidence": prov, "text": text})
    return out


# --------------------------------------------------------------------------
# method
# --------------------------------------------------------------------------
def infer_method(signals: list[dict], logon_type: str) -> tuple[str, list[str]]:
    """The method the signals support, and its ATT&CK techniques ('' if none)."""
    protos = {s.get("protocol") for s in signals if s.get("protocol")}
    tools = [s["tool"] for s in signals if s.get("tool")]
    if logon_type == "10":
        protos.add("RDP")
    if any(s["kind"] == "service" for s in signals):
        tool = next((t for t in tools if t in ("PsExec", "PAExec", "RemCom", "CSExec", "winexe")), "")
        return (f"remote service execution over SMB{' (' + tool + ')' if tool else ''}",
                ["T1021.002", "T1569.002"])
    if "WMI" in tools:
        return "WMI remote execution", ["T1047"]
    if "WinRM" in protos:
        return "WinRM (PowerShell remoting)", ["T1021.006"]
    if "RDP" in protos:
        return "Remote Desktop (RDP)", ["T1021.001"]
    if "SMB" in protos:
        return "SMB", ["T1021.002"]
    if "RPC" in protos:
        return "RPC (service not identified)", []
    return "", []


def _logon_type_signal(pivot: dict) -> list[dict]:
    if str(pivot.get("logon_type")) != "10":
        return []
    return [{"kind": "logon_type", "side": "destination", "protocol": "RDP",
             "techniques": ["T1021.001"], "tool": "", "ts": pivot["ts"], "host": pivot["dest"],
             "package": pivot.get("package", ""), "evidence": pivot.get("evidence", ""),
             "text": "the logon is type 10 (Remote Desktop)"}]


def pair_window(by: dict, a: str, b: str) -> float:
    """How far apart a 4648 and a 4624 can be and still be one logon seen from both ends.

    With both clocks measured and corrected, the two ends are seconds apart, so a wide
    gap means two different logons. With a clock unmeasured, the gap can be clock skew,
    so the nearest candidate within two hours is taken and the gap is reported.
    """
    ca, cb = by.get(a, {}).get("clock", {}), by.get(b, {}).get("clock", {})
    if ca.get("measured") and cb.get("measured"):
        return PAIR_SAME + float(ca.get("tolerance_seconds") or 0) + float(cb.get("tolerance_seconds") or 0)
    return PAIR_WINDOW


def _pair(creds: list[dict], logon: dict, used: set, window: float = PAIR_WINDOW) -> dict | None:
    """The 4648 on the source that is this logon seen from the other end."""
    best = None
    for c in creds:
        if id(c) in used or c["source"] != logon["source"] or c["dest"] != logon["dest"]:
            continue
        if c["account"] and logon["account"] and c["account"] != logon["account"]:
            continue
        d = timeutil.seconds_between(logon["ts"], c["ts"])
        if d is None or abs(d) > window:
            continue
        if best is None or abs(d) < abs(best[1]):
            best = (c, d)
    if best is None:
        return None
    c, d = best
    used.add(id(c))
    return {**c, "delta_seconds": d,
            "text": (f"{c['source']} recorded explicit credentials for {c['account'] or '?'} against "
                     f"{c['dest']}{' (' + c['spn'] + ')' if c['spn'] else ''} "
                     + ("at the same second as the logon" if abs(d) < 1 else
                        f"{timeutil.duration(d)} {'before' if d > 0 else 'after'} the logon")
                     + f", from {c['image'] or c['process'] or '?'}")}


def corroborate(hosts: list[dict], pivots: list[dict], failed: list[dict]) -> dict:
    """Explain every host-to-host logon and collect the source-side leads.

    Adds to each pivot and failed logon: `method`, `techniques`, `corroboration`
    (each signal with its text, evidence and package) and, when the source recorded
    it, `source_side` (the matching 4648 with its time difference). Returns the
    unmatched 4648s between case hosts (`leads`) and every pair's time difference
    (`pairs`) for the clock check.
    """
    by = {h["host"]: h for h in hosts}
    res = Resolver(hosts)
    for e in pivots + failed:
        res.learn(e.get("src_ip", ""), e["source"])
    sessions = admin_sessions(hosts, res)
    creds = explicit_credential_uses(hosts, res)
    used: set = set()
    pairs = []
    for e in sorted(pivots + failed, key=lambda x: timeutil.key(x["ts"])):
        signals = _logon_type_signal(e)
        if e["outcome"] == "success" and e["dest"] in by:
            signals += _service_signals(by[e["dest"]], e) + _process_signals(by[e["dest"]], e)
        pair = _pair(creds, e, used, pair_window(by, e["source"], e["dest"]))
        if pair:
            signals.append(pair)
            pairs.append({"source": e["source"], "dest": e["dest"], "logon_ts": e["ts"],
                          "creds_ts": pair["ts"], "delta_seconds": pair["delta_seconds"],
                          "outcome": e["outcome"]})
        signals += [s for s in sessions if s["source"] == e["source"] and s["dest"] == e["dest"]]
        signals.sort(key=lambda s: _READING_ORDER.get(s["kind"], 9))   # source side first
        method, techniques = infer_method(signals, str(e.get("logon_type") or ""))
        e["method"] = method
        e["techniques"] = techniques
        e["corroboration"] = [{k: s.get(k, "") for k in ("kind", "side", "host", "protocol", "tool",
                                                           "ts", "text", "evidence", "package")}
                              for s in signals]
        e["source_side"] = ({"ts": pair["ts"], "delta_seconds": pair["delta_seconds"],
                             "evidence": pair["evidence"], "package": pair["package"]}
                            if pair else None)

    leads = []
    for c in creds:
        if id(c) in used or not c["account"]:
            continue
        lead = {k: c[k] for k in ("source", "dest", "account", "by", "ts", "spn", "protocol",
                                  "tool", "process", "image", "evidence", "package")}
        lead["reason"] = why_no_logon(by.get(c["dest"]), c)
        leads.append(lead)
    leads.sort(key=lambda x: timeutil.key(x["ts"]))
    return {"leads": leads, "pairs": pairs}


def why_no_logon(dest: dict | None, cred: dict) -> str:
    """Why the destination records no logon for a 4648 made against it, from its own log."""
    if not dest:
        return "the destination is not in this case"
    name, ts = dest["host"], cred["ts"]
    clears = [e for e in dest["_ev"].events if e.get("event_id") in LOG_CLEARED
              and (timeutil.seconds_between(e.get("ts"), ts) or -1) > 0]
    if clears:
        first = min(clears, key=lambda e: timeutil.key(e.get("ts")))
        return (f"{name}'s {'Security' if first.get('event_id') == 1102 else 'System'} log was cleared at "
                f"{first.get('ts')}, after this attempt, which erases any logon record of it")
    sec = [e.get("ts") for e in dest["_ev"].events if e.get("ts")
           and str(e.get("channel") or "Security").lower().startswith("security")]
    earliest = timeutil.earliest(sec)
    if not earliest or (timeutil.seconds_between(earliest, ts) or 0) > 0:
        where = f"begin at {earliest}" if earliest else "are empty"
        return (f"{name}'s collected Security events {where}, after this attempt, so this "
                f"collection may not reach back to it")
    return (f"{name}'s Security log covers this time but records no logon (4624) or failed logon "
            f"(4625) from {cred['source']} near it: the attempt may have stopped before "
            f"authentication (no logon event is written then), or logon auditing was off")
