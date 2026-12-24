"""How the attacker moved: the protocol and tool behind each host-to-host logon.

A successful logon (4624) sourced at another case host is the only thing that makes a
pivot (afa/correlate.py). This module never adds a pivot. It explains the logons that
exist, from both ends, and lists the leads that the logons alone miss.

Destination side
  * the logon type: 10 is Remote Desktop;
  * a service installed just after the logon (7045 System, 4697 Security): how
    PsExec-style tools run code remotely. 4697 also names who installed it;
  * a scheduled task created from another host just after the logon (4698 with
    RpcCallClientLocality 0 / ClientProcessId 0): remote task creation over RPC;
  * the process that hosts a remote session, started just after the logon:
    wsmprovhost.exe (WinRM), PSEXESVC.exe (PsExec), a child of WmiPrvSE.exe (WMI),
    a child of mmc.exe or dllhost.exe (DCOM). Read from 4688 events and from the
    live process list, because process-creation auditing is often off;
  * a session on an admin port from the source (network.json).

Source side
  * an explicit-credential logon (4648) naming the destination, with the same account,
    logged when the tool used the credentials. Its SPN (cifs/, HTTP/, TERMSRV/) names
    the protocol and its process names the tool;
  * the RDP client's own log (TerminalServices-RDPClient/Operational: 1024 names the
    server, 1102 its address, 1029 a hash of the user name) when the source connected
    out by Remote Desktop, even if no 4648 was written;
  * a session to the destination's admin port (network.json).

The account is named as local (T1078.003) or domain (T1078.002) from the logon's own
account-domain field against the destination's own name and domain (afa/clock.py carries
the manifest; the host's name and domain come from there).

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

from . import joined, kerberos, timeutil
from .normalize import image_name, is_log_clear
from .tools import _remote_exec_label

SUCCESS_LOGON, FAILED_LOGON, EXPLICIT_CREDS = 4624, 4625, 4648
SERVICE_INSTALLS = (7045, 4697)
TASK_CREATED = 4698
LOG_CLEARED = (1102, 104)
# the RDP client's own log, written on the machine the session was launched FROM
RDP_CLIENT_LOG = "terminalservices-rdpclient"
RDP_SERVER_EVENT, RDP_ADDR_EVENT, RDP_DOMAIN_EVENT, RDP_HASH_EVENT = 1024, 1102, 1027, 1029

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
# a process spawned BY one of these, just after a network logon from another case host,
# is that host reaching in: WMI, WinRM, PsExec, or DCOM (a COM server activated remotely
# hosts the payload — mmc.exe for MMC20.Application, dllhost.exe for a CLSID surrogate).
SESSION_PARENTS = {"wmiprvse.exe": ("RPC", "WMI"), "wsmprovhost.exe": ("WinRM", "PowerShell remoting"),
                   "psexesvc.exe": ("SMB", "PsExec"),
                   "mmc.exe": ("DCOM", "DCOM"), "dllhost.exe": ("DCOM", "DCOM")}
# the tool a 4648's process names
TOOL_BY_PROCESS = {"psexec.exe": "PsExec", "psexec64.exe": "PsExec", "paexec.exe": "PAExec",
                   "wmic.exe": "WMI", "mstsc.exe": "Remote Desktop client",
                   "winrs.exe": "WinRM (winrs)"}

SERVICE_WINDOW = 120    # s: remote service creation follows the network logon within seconds
TASK_WINDOW = 180       # s: a scheduled task created as the pivot lands
PROCESS_WINDOW = 300    # s: the session host process starts with the session
PAIR_SAME = 60          # s: on measured clocks, the two ends of one logon are this close
PAIR_WINDOW = 7200      # s: on unmeasured clocks, the nearest 4648 within 2 h may be the pair

# how a hop reads: what the source did, then what happened on the destination
_READING_ORDER = {"explicit_credentials": 0, "rdp_client": 0, "logon_type": 1, "service": 2,
                  "task": 2, "process": 3, "network": 4, "kerberos": 5, "valid_account": 6}

TECHNIQUES = {
    "T1021.001": ("Remote Services: Remote Desktop Protocol", ["Lateral Movement"]),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", ["Lateral Movement"]),
    "T1021.003": ("Remote Services: Distributed Component Object Model", ["Lateral Movement"]),
    "T1021.006": ("Remote Services: Windows Remote Management", ["Lateral Movement"]),
    "T1569.002": ("System Services: Service Execution", ["Execution"]),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", ["Execution", "Persistence", "Privilege Escalation"]),
    "T1047": ("Windows Management Instrumentation", ["Execution"]),
    "T1078.002": ("Valid Accounts: Domain Accounts",
                  ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"]),
    "T1078.003": ("Valid Accounts: Local Accounts",
                  ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"]),
}

# account domains that are built-in authorities, never a host or a real domain
_BUILTIN_DOMAINS = {"", "nt authority", "window manager", "font driver host", "nt service",
                    "nt virtual machine", "iis apppool", "-"}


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
    return norm_ip(ip), (int(port) if port.isascii() and port.isdigit() else None)


def is_local_address(ip: str) -> bool:
    ip = norm_ip(ip).lower()
    return (not ip or ip in ("0.0.0.0", "::", "::1", "*") or ip.startswith("127.")
            or ip.startswith("169.254.") or ip.startswith("fe80"))


class Resolver:
    """Map host names (short or FQDN) and IP addresses to case hosts."""

    def __init__(self, hosts: list[dict]):
        self.by_ip: dict[str, str] = {}
        self.by_name: dict[str, str] = {}
        self.shared = {norm_ip(ip) for h in hosts for ip in h.get("ips_shared", [])}       # two hosts had it
        for h in hosts:
            n = h["host"]
            self.by_name[n.lower()] = n
            self.by_name.setdefault(n.lower().split(".")[0], n)
            for ip in h.get("ips", []):
                if not is_local_address(ip) and norm_ip(ip) not in self.shared:
                    self.by_ip[norm_ip(ip)] = n

    def learn(self, ip: str, host: str) -> None:
        if ip and not is_local_address(ip) and norm_ip(ip) not in self.shared:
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


def account_scope(account: str, target_domain: str, host_meta: dict | None) -> dict:
    """Is the reused account local to the destination (T1078.003) or a domain account
    (T1078.002)? Decided from the logon's own account-domain field against the host's own
    name and domain, taken from the destination's manifest. Returns {} when the domain
    field is a built-in authority or missing, or the host's own name/domain was not
    collected and the domain can't be placed — never a guess.
    """
    host_meta = host_meta or {}
    dom = (target_domain or "").strip()
    doml = dom.lower()
    if doml in _BUILTIN_DOMAINS:
        return {}
    host = (host_meta.get("computer") or "").strip()
    nb = (host_meta.get("netbios_domain") or "").strip()
    dns = (host_meta.get("domain") or "").strip()
    acct = _bare(account) or (account or "?")
    if host and doml == host.lower():
        return {"id": "T1078.003", "scope": "local", "domain": dom, "technique": "local account",
                "basis": (f"the logon's account domain ({dom}) is {host}'s own computer name, "
                          f"so '{acct}' is a local account on {host}")}
    # a domain account: the account-domain names a domain, not the destination itself
    dns_label = dns.split(".")[0].lower() if dns else ""
    known = (nb and doml == nb.lower()) or (dns and (doml == dns.lower() or doml == dns_label))
    if known:
        which = dns or nb
        return {"id": "T1078.002", "scope": "domain", "domain": dom, "technique": "domain account",
                "basis": (f"the logon's account domain ({dom}) is {host or 'the destination'}'s own "
                          f"domain ({which}), not its computer name, so '{acct}' is a domain account")}
    if host and doml != host.lower():
        # a domain other than the destination's own (a trusted domain), or the host's own
        # name/domain was not recorded: still a domain-qualified account, not a local one
        extra = "" if (nb or dns) else " (the destination's own name was recorded; its domain was not)"
        return {"id": "T1078.002", "scope": "domain", "domain": dom, "technique": "domain account",
                "basis": (f"the logon's account domain ({dom}) is not {host}'s computer name, "
                          f"so '{acct}' is a domain account{extra}")}
    return {}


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
                "host": h["host"], "package": joined.package_of(h["_ev"], n, h["package"]), "_seen": [], "_rows": []})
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
                "target_domain": e.get("target_domain", ""),
                "ts": e.get("ts", ""), "ts_host": e.get("ts_host", ""),
                "spn": spn, "protocol": proto, "techniques": [],
                "tool": TOOL_BY_PROCESS.get(proc, ""), "process": e.get("process") or "",
                "image": image, "host": h["host"], "package": joined.package_of(h["_ev"], e, h["package"]),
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
                                     "ids": [], "ts": e.get("ts", ""), "package": joined.package_of(dest["_ev"], e, dest["package"])})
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
            "ts": row["ts"], "host": dest["host"], "package": row["package"],
            "installed_by_account": by_pivot,
            "evidence": (f"{dest['host']} event {ids} at {row['ts']}: service {row['name']}"
                         f"{' -> ' + row['image'] if row['image'] else ''}"
                         f"{' installed by ' + row['by'] if row['by'] else ''}"),
            "text": text,
        })
    return out


def _task_signals(dest: dict, pivot: dict) -> list[dict]:
    """A scheduled task created on the destination from another host, just after the logon.

    4698's RpcCallClientLocality 0 (with ClientProcessId 0) means the task was registered
    by a remote RPC call, not a local process — the remote-scheduled-task pivot. Without
    those fields (older Windows), a 4698 inside the window after a network logon from the
    source is a weaker signal and is labeled as such.
    """
    out = []
    for e in dest["_ev"].events:
        if e.get("event_id") != TASK_CREATED:
            continue
        after = _within(e.get("ts", ""), pivot["ts"], TASK_WINDOW)
        if after is None:
            continue
        name = e.get("task_name") or "?"
        locality = str(e.get("rpc_locality") or "")
        cpid = str(e.get("client_process_id") or "")
        remote = locality == "0" and cpid in ("0", "")
        by = e.get("subject_user") or ""
        by_pivot = bool(by) and _bare(by) == pivot["account"]
        run = e.get("cmdline") or ""
        if remote:
            text = (f"{dest['host']} registered scheduled task {name}"
                    f"{' -> ' + run if run else ''} {_when(after)} after the logon, "
                    f"created by a remote RPC call (RpcCallClientLocality 0)")
            tool = "remote scheduled task"
        else:
            text = (f"{dest['host']} registered scheduled task {name}"
                    f"{' -> ' + run if run else ''} {_when(after)} after the logon"
                    + (", created by the account that logged on" if by_pivot else ""))
            tool = ""
        out.append({
            "kind": "task", "side": "destination", "protocol": "RPC",
            "techniques": ["T1053.005"], "tool": tool, "ts": e.get("ts", ""),
            "host": dest["host"], "package": joined.package_of(dest["_ev"], e, dest["package"]), "remote_rpc": remote,
            "evidence": (f"{dest['host']} event 4698 at {e.get('ts','')}: task {name}"
                         f"{' -> ' + run if run else ''}"
                         f"{' (RpcCallClientLocality ' + locality + ', ClientProcessId ' + cpid + ')' if locality or cpid else ''}"),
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
    parent_of = joined.parent_finder(dest["_ev"])
    for p in dest["_ev"].processes:
        rows.append((p.get("created", ""), p.get("name") or "", (parent_of(p) or {}).get("name") or "",
                     f"{dest['host']} processes.json: {p.get('name','?')} (pid {p.get('pid')}, "
                     f"started {p.get('created','')}){joined.seen_in(p)}"))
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
        techs = {"WMI": ["T1047"], "PowerShell remoting": ["T1021.006"],
                 "DCOM": ["T1021.003"]}.get(what, ["T1021.002"])
        out.append({"kind": "process", "side": "destination", "protocol": proto,
                    "techniques": techs, "tool": what if what in ("WMI", "DCOM", "PsExec", "PAExec", "RemCom") else "",
                    "ts": ts, "host": dest["host"], "package": joined.package_of(dest["_ev"], {}, dest["package"]),
                    "evidence": prov, "text": text})
    return out


def rdp_client_connections(hosts: list[dict], res: Resolver) -> list[dict]:
    """Outbound RDP connections read from each source host's RDP client log.

    The TerminalServices-RDPClient/Operational log is written on the machine the session
    is launched FROM. A connection is a 1024/1102 (the server, by name or address) with
    the 1029 user-name hash and 1027 domain that follow it before the next 1024. Each
    resolves to a case host when the server name or address is one; it is source-side
    evidence of an RDP pivot even when no 4648 was written.
    """
    out = []
    for h in hosts:
        rdp = sorted((e for e in h["_ev"].events
                      if RDP_CLIENT_LOG in str(e.get("channel") or "").lower()),
                     key=lambda e: timeutil.key(e.get("ts", "")))
        cur = None
        for e in rdp:
            eid = e.get("event_id")
            if eid in (RDP_SERVER_EVENT, RDP_ADDR_EVENT):
                server = e.get("target_host") or ""
                addr = e.get("net_address") or ""
                dest = res.name(server) or res.ip(addr) if (server or addr) else None
                if cur and dest and cur["dest"] == dest:
                    continue   # same connection, second of the 1024/1102 pair
                cur = {"source": h["host"], "dest": dest, "server": server or addr,
                       "ts": e.get("ts", ""), "hash": "", "domain": ""}
                if dest and dest != h["host"]:
                    out.append(cur)
            elif cur is not None:
                if eid == RDP_HASH_EVENT and e.get("account_hash"):
                    cur["hash"] = e.get("account_hash")
                elif eid == RDP_DOMAIN_EVENT and e.get("target_info"):
                    cur["domain"] = e.get("target_info")
    return out


def match_rdp_hash(account_hash: str, names) -> str:
    """The user name among `names` whose Base64(SHA256(name, UTF-16LE)) matches the RDP
    1029 hash, or '' if none does. Deterministic; the collector records the hash because
    the name is not in the log in clear, and a case's known accounts resolve it."""
    import base64
    import hashlib
    h = (account_hash or "").rstrip("-").strip()
    if not h:
        return ""
    for n in names:
        for form in (n, _bare(n)):   # the name as given, and its bare form
            if not form:
                continue
            digest = base64.b64encode(hashlib.sha256(form.encode("utf-16-le")).digest()).decode()
            if digest == h:
                return n   # report the known account name, not whichever form matched
    return ""


# --------------------------------------------------------------------------
# method
# --------------------------------------------------------------------------
def infer_method(signals: list[dict], logon_type: str) -> tuple[str, list[str]]:
    """The method the signals support, and its ATT&CK techniques ('' if none)."""
    protos = {s.get("protocol") for s in signals if s.get("protocol")}
    tools = [s["tool"] for s in signals if s.get("tool")]
    kinds = {s["kind"] for s in signals}
    if logon_type == "10":
        protos.add("RDP")
    if "service" in kinds:
        tool = next((t for t in tools if t in ("PsExec", "PAExec", "RemCom", "CSExec", "winexe")), "")
        return (f"remote service execution over SMB{' (' + tool + ')' if tool else ''}",
                ["T1021.002", "T1569.002"])
    if any(s["kind"] == "task" and s.get("remote_rpc") for s in signals):
        return "remote scheduled task (RPC)", ["T1053.005"]
    if "WMI" in tools:
        return "WMI remote execution", ["T1047"]
    if "DCOM" in tools or "DCOM" in protos:
        return "DCOM remote execution", ["T1021.003"]
    if "WinRM" in protos:
        return "WinRM (PowerShell remoting)", ["T1021.006"]
    if "RDP" in protos:
        return "Remote Desktop (RDP)", ["T1021.001"]
    if "task" in kinds:
        return "scheduled task", ["T1053.005"]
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


def _rdp_client_signal(conn: dict, account: str) -> dict:
    """A source-side RDP connection, as a hop signal."""
    who = f" (user-name hash matches {account})" if account else ""
    return {"kind": "rdp_client", "side": "source", "protocol": "RDP", "techniques": ["T1021.001"],
            "tool": "Remote Desktop client", "ts": conn["ts"], "host": conn["source"],
            "package": "",
            "evidence": (f"{conn['source']} TerminalServices-RDPClient log at {conn['ts']}: "
                         f"connected to {conn['server']}"
                         f"{' (' + conn['domain'] + ')' if conn.get('domain') else ''}"
                         f"{', user-name hash ' + conn['hash'] if conn.get('hash') else ''}"),
            "text": (f"{conn['source']} connected out by Remote Desktop to {conn['server']} "
                     f"{_when_delta(conn.get('_delta'))}{who}")}


def _when_delta(delta) -> str:
    if delta is None:
        return "(RDP client log)"
    if abs(delta) < 1:
        return "at the same second as the logon"
    return f"{timeutil.duration(delta)} {'before' if delta > 0 else 'after'} the logon"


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
    rdp_conns = rdp_client_connections(hosts, res)
    # every real account name seen in the case, to resolve an RDP user-name hash
    case_names = sorted({a for h in hosts for a in h.get("accounts", {})}
                        | {_bare(e["account"]) for e in pivots + failed if e.get("account")})
    dc_tickets = kerberos.tickets(hosts, res)
    rdp_used: set = set()
    used: set = set()
    pairs = []
    for e in sorted(pivots + failed, key=lambda x: timeutil.key(x["ts"])):
        signals = _logon_type_signal(e)
        if e["outcome"] == "success" and e["dest"] in by:
            signals += (_service_signals(by[e["dest"]], e) + _task_signals(by[e["dest"]], e)
                        + _process_signals(by[e["dest"]], e))
        pair = _pair(creds, e, used, pair_window(by, e["source"], e["dest"]))
        if pair:
            signals.append(pair)
            pairs.append({"source": e["source"], "dest": e["dest"], "logon_ts": e["ts"],
                          "creds_ts": pair["ts"], "delta_seconds": pair["delta_seconds"],
                          "outcome": e["outcome"]})
        rc = _match_rdp(rdp_conns, e, rdp_used)
        if rc:
            who = match_rdp_hash(rc.get("hash", ""), case_names) if rc.get("hash") else ""
            signals.append(_rdp_client_signal(rc, who))
        signals += [s for s in sessions if s["source"] == e["source"] and s["dest"] == e["dest"]]
        signals.sort(key=lambda s: _READING_ORDER.get(s["kind"], 9))   # source side first
        method, techniques = infer_method(signals, str(e.get("logon_type") or ""))
        e["method"] = method
        e["techniques"] = techniques
        # local (T1078.003) vs domain (T1078.002) account, from the destination's manifest
        scope = (account_scope(e["account"], e.get("target_domain", ""),
                               by[e["dest"]].get("host_meta")) if e["dest"] in by else {})
        e["account_scope"] = scope
        # a domain controller's own record of the ticket behind this logon (4769 / 4768)
        if e["outcome"] == "success":
            ticket, e["kerberos"] = kerberos.corroborate_hop(e, dc_tickets, by)
            if ticket:
                signals.append(ticket)
        if scope:
            signals.append({"kind": "valid_account", "side": "destination", "protocol": "",
                            "techniques": [scope["id"]], "tool": "", "ts": e["ts"],
                            "host": e["dest"], "package": e.get("package", ""),
                            "evidence": e.get("evidence", ""), "text": scope["basis"]})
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
        lead["account_scope"] = account_scope(c["account"], c.get("target_domain", ""),
                                              by.get(c["dest"], {}).get("host_meta"))
        leads.append(lead)
    leads.sort(key=lambda x: timeutil.key(x["ts"]))
    return {"leads": leads, "pairs": pairs, "tickets": dc_tickets}


def _match_rdp(conns: list[dict], pivot: dict, used: set) -> dict | None:
    """The source host's RDP connection to this pivot's destination, nearest in time."""
    best = None
    for c in conns:
        if id(c) in used or c["source"] != pivot["source"] or c["dest"] != pivot["dest"]:
            continue
        d = timeutil.seconds_between(pivot["ts"], c["ts"])
        if d is None or abs(d) > PAIR_WINDOW:
            continue
        if best is None or abs(d) < abs(best[1]):
            best = (c, d)
    if best is None:
        return None
    c, d = best
    used.add(id(c))
    return {**c, "_delta": d}


def why_no_logon(dest: dict | None, cred: dict) -> str:
    """Why the destination records no logon for a 4648 made against it, from its own log."""
    if not dest:
        return "the destination is not in this case"
    name, ts = dest["host"], cred["ts"]
    clears = [e for e in dest["_ev"].events if is_log_clear(e)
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
