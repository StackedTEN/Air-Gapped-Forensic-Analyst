"""Which hosts to collect next: every machine that a case's records name and that has no package (v2.16).

The analyst no longer has to work that out. Each target carries the records that name it, and the list has a
fixed order with a reason for each place, never a score:

  1. machines reached from a compromised host after its compromise, or where an account the attack path used was used
  2. machines that reached a compromised host
  3. every other machine the records name

A machine that is named only by SSH (OpenSSH, PuTTY, WinSCP, port 22) is a server that no WinRM reaches. Those stand in a list of their own.

A target is a place to look, never a pivot and never a compromised host: nothing here changes the attack path.
Names and addresses in logon records are partly typed by whoever connects, so one that is not a valid machine
name is kept out of the list a program will read, and shown apart. This module reads; it contacts nothing.
"""

from __future__ import annotations

import ipaddress
import re

from . import coverage as _coverage
from . import servers, timeutil
from .nameservers import _problems, asked_for, holder
from .lateral import ADMIN_PORTS, RDP_CLIENT_LOG, is_local_address, norm_ip, split_endpoint

SHOWN = 8           # records shown per target
_NAME = re.compile(r"(?=.{1,253}\Z)(?=.*[a-z])[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}))*", re.I | re.A)
REACHED, CAME, ASKED, NAMED = 1, 2, 3, 4
MANY = 25           # clients asking for one name: more than that, and the name is most likely an ordinary site
WHY = {REACHED: "reached from a compromised host after its compromise, or an account the attack path used was used there",
       CAME: "it reached a compromised host",
       ASKED: "it asked a DNS server of this case for a name that counts as an indicator here",
       NAMED: "named in the records of a host in this case"}
LIMITS = [
    "A target is a machine to look at, not a compromised one.",
    "The name in a logon record is sent by the machine that connects and can be made up. Check that a name is yours before you collect from it: the collector signs in there with your account.",
    "An address can have belonged to another machine at the time of the record.",
    "Logons by computer accounts are counted at collection and not kept, so a machine that came as itself is not named by them.",
    "The workstation you collected from can be here too: it signed in on these hosts.",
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


def _valid(name: str) -> bool:
    """A name a machine can have. One whose last part is a number is read as an address by many programs (0xc0000207 is one)."""
    return bool(_NAME.fullmatch(name)) and not re.fullmatch(r"\d+|0x[0-9a-f]*", name.lower().rsplit(".", 1)[-1])


# options with a value behind them, and those without, per program (ssh(1), scp(1), sftp(1); PuTTY manual 3.11, 5.2, 6.1 and 7.2). One that is not here ends the reading of that line:
# its value could be a password, and a password must never pass for a machine
_VALUED = {"ssh": set("BbcDEeFIiJLlmOopPQRSWw"), "scp": set("cDFiJloPSX"), "sftp": set("BbcDFiJloPRSsX")}
_PUTTY_VALUED = {"-P", "-l", "-pw", "-pwfile", "-i", "-hostkey", "-proxycmd", "-sshlog", "-sshrawlog", "-loghost", "-cert"}
_PUTTY_FLAG = {"-ssh", "-ssh-connection", "-4", "-6", "-v", "-V", "-batch", "-noagent", "-agent", "-C", "-1", "-2", "-A", "-a", "-X", "-x", "-t", "-T", "-N", "-share", "-noshare", "-logoverwrite", "-logappend", "-sanitise-stderr",
               "-no-sanitise-stderr", "-sanitise-stdout", "-no-sanitise-stdout", "-no-antispoof", "-no-trivial-auth", "-legacy-stdio-prompts"}
_PUTTY = {"plink": ({"-m", "-D", "-L", "-R", "-nc", "-sercfg"}, {"-s"}), "putty": ({"-m", "-D", "-L", "-R", "-nc", "-sercfg"}, {"-s"}), "pscp": (set(), {"-p", "-q", "-r", "-unsafe", "-sftp", "-scp", "-ls"}),
          "psftp": ({"-b"}, {"-bc", "-be"}), "kitty": ({"-m", "-D", "-L", "-R", "-nc", "-pass", "-title"}, {"-s"}), "klink": ({"-m", "-D", "-L", "-R", "-nc", "-pass"}, {"-s"})}
_SSH_WORDS = re.compile(r"ssh|scp|sftp|plink|putty|kitty|klink|winscp")
SSH = {22: ("SSH", [])}


def _lines_of(command: str) -> list[list[str]]:
    """The commands of a line, each as its words. ; & | and a line break end a command only outside of quotes."""
    out, word, quote, begun = [[]], "", "", False
    for c in command[:20_000] + "\n":
        if quote:
            if c == quote:
                quote = ""
            else:
                word += c
        elif c in "\"'":
            quote, begun = c, True
        elif c.isspace() or c in ";&|":
            if word or begun:
                out[-1].append(word)
            word, begun = "", False
            if c in ";&|\n":
                out.append([])
        else:
            word += c
    return [x for x in out if x][:200]


def _host_of(v: str) -> str:
    """The machine in [user@]host, or in an ssh, scp or sftp address. '' when it cannot be told for sure: a password in an address may hold an @ of its own."""
    if m := re.match(r"(?:ssh|scp|sftp)://(.*)$", v, re.I):
        cut = {re.match(r"(\[[^\]]*\]|[^/:;]*)", m[1][at:])[1] for at in {m[1].find("@") + 1, m[1].rfind("@") + 1}}
        v = cut.pop() if len(cut) == 1 else ""
    return v.rpartition("@")[2].strip("[]").rstrip(".")


def ssh_to(command: str, deep: int = 0) -> list[tuple[str, str]]:
    """(program, machine) for what a command line of Windows reaches over SSH. Only the machine's name is taken: a password can stand anywhere else in it."""
    from .blocklist import _shared
    out = []
    whole = re.match(r"\s*([a-z]:\\[^\"|;&\n]{1,200}?\\(?:ssh|scp|sftp|plink|putty|pscp|psftp|winscp)\.(?:exe|com))(?=\s|$)", command, re.I)       # a path with spaces and no quotes
    if whole:
        command = f'"{whole[1]}"' + command[whole.end():]
    for words in _lines_of(command):
        name = re.sub(r"\.(?:exe|com)$", "", re.split(r"[\\/]", words[0])[-1].lower())
        rest, free, found = words[1:], [], []
        if name in ("cmd", "powershell", "pwsh") and deep < 3:
            at = next((n for n, w in enumerate(rest) if re.fullmatch(r"/[ck]|-c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?", w, re.I)), None)
            if at is not None:
                out += ssh_to(rest[at + 1] if len(rest) == at + 2 else " ".join(f'"{w}"' if re.search(r"[\s;&|]", w) and '"' not in w else w for w in rest[at + 1:]), deep + 1)
            continue
        if name in _VALUED:
            n = 0
            while n < len(rest):
                w = rest[n]
                if w.startswith("-") and len(w) > 1:
                    at = next((k for k, c in enumerate(w[1:], 1) if c in _VALUED[name]), 0)
                    n += at == len(w) - 1 and at > 0                # its value is the next word
                else:
                    free.append(w)
                    if name != "scp":
                        break
                n += 1
            after = " ".join(rest[n + 1:n + 2]) if name == "ssh" else ""
            if after.startswith("git-") or any(re.match(r"(?:ssh://)?git@", w) for w in free):         # a code store, not a place somebody logs in to
                continue
            if name == "scp":
                free = [w if "://" in w else w.rpartition(":")[0] if w.count(":") > 1 and "[" in w else w.partition(":")[0] for w in free if "://" in w or re.match(r"(?:[^\s@:/\\]{1,64}@)?(?:[\w.-]{2,253}|\[[0-9a-fA-F:]{2,45}\]):", w)]
            elif name == "sftp":
                free = [w if "://" in w or re.fullmatch(r"[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*", w) else re.match(r"((?:[^@:]*@)?(?:\[[^\]]*\]|[^:]*))", w)[1] for w in free]
            found = [_host_of(w) for w in free]
        elif name in _PUTTY:
            valued, flags = _PUTTY[name]
            n, sure = 0, True
            while n < len(rest) and sure:
                w = rest[n]
                if w.startswith("-") and len(w) > 1:
                    n += w in _PUTTY_VALUED or w in valued
                    sure = w in _PUTTY_VALUED or w in valued or w in _PUTTY_FLAG or w in flags
                else:
                    free.append(w)
                n += 1
            if not sure or free and free[0].startswith("@"):               # another kind of connection, a saved session, or an option that is not known
                continue
            if name == "pscp":
                free = [w.rpartition(":")[0] if "[" in w else w.partition(":")[0] for w in free if re.match(r"(?:[^\s@:/\\]{1,64}@)?(?:[\w.-]{2,253}|\[[0-9a-fA-F:]{2,45}\]):", w)]
            found = [_host_of(w) for w in (free if name == "pscp" else free[:1])]
        elif name.startswith("winscp"):
            found = [_host_of(u) for w in rest for u in re.findall(r"(?:sftp|scp|ssh)://[^\s\"']+", w, re.I)]
        out += [(name, h) for h in dict.fromkeys(found) if h and (_valid(h) or _address(h)) and not _shared(h)]
    return out


def _net(address: str) -> str:
    return str(ipaddress.ip_network(f"{address}/{64 if ':' in address else 24}", strict=False))


def _outside(address: str, near: set[str]) -> bool:
    """A public address, unless a host of this case has one in the same network (/24, or /64 for IPv6): some companies use public addresses inside."""
    from .tools import _is_external
    if ":" in address:
        return not address.startswith(("fc", "fd")) and _net(address) not in near
    return _is_external(address) and _net(address) not in near


def _short(name: str) -> str:
    return name.lower().split(".")[0]


class _Hosts:
    """The hosts that have a package, by every form a record may give."""

    def __init__(self, evidence: dict):
        self.hosts, self.domain, self.cut, self.known = {}, {}, set(), {}
        for h, ev in evidence.items():
            self.hosts.setdefault(_short(h), []).append(h)
            self.domain[h] = h.lower().split(".", 1)[1] if "." in h else str((ev.host_meta or {}).get("domain") or "").lower()

    def match(self, name: str) -> str:
        if name not in self.known:
            self.known[name] = self._match(name)
        return self.known[name]

    def _match(self, name: str) -> str:
        s, far = _short(name), name.lower().split(".", 1)[1] if "." in name else ""
        found, cut = self.hosts.get(s, []), False
        if not found:                   # Windows cuts a computer's own name to 15 characters in many records, never a full name
            fit = [h for x, hs in self.hosts.items() for h in hs if (len(s) > 15 and x == s[:15] and "." not in h) or (len(s) == 15 and not far and len(x) > 15 and x.startswith(s))]
            found, cut = fit if len(fit) == 1 else [], True
        # the same short name in another domain is another machine
        found = [h for h in found if not far or "." not in self.domain[h] or far == self.domain[h]]
        if found and cut:
            self.cut.add((name[:80], found[0]))
        return found[0] if found else ""


def _mentions(ev, accounts: set[str]) -> list[dict]:
    """Every record on this host that names another machine: {to, name, address, ts, account, what, ref, says}.

    `to` is True when the other machine was reached, False when it came here. `says` marks a record that gives
    a name and an address for one machine. `via` is the host the way started from, when that is not this one."""
    from .correlate import _account_name
    from .findings import cite, commands
    out = []

    def add(to, name, address, e, what, account="", says=False, via="", use=False, acct=False, given=""):
        name, address = _name(name), str(address or "").strip().strip("-")
        if literal := _address(name):            # some records carry an address where a name belongs
            name, address = "", address or literal
        known, raw = _address(address), "" if is_local_address(address) else address
        given = _address(given)
        if name or known or raw or given:
            out.append({"to": to, "name": name, "address": known, "raw": "" if known else raw, "ts": str(e.get("ts") or ""),
                        "account": _account_name(str(account or "")), "what": what, "ref": cite(e, ev.host), "says": says, "via": via, "use": use, "acct": acct, "given": given})
    for e in ev.events:
        if not isinstance(e, dict):
            continue
        eid, user = e.get("event_id"), e.get("user")
        rdp = RDP_CLIENT_LOG in str(e.get("channel") or "").lower()
        channel = str(e.get("channel") or "").lower()
        if eid == 1149 and "remoteconnectionmanager" in channel or eid in (21, 25) and "localsessionmanager" in channel:
            add(False, e.get("src_host"), e.get("src_ip"), e, f"a Remote Desktop session came to {ev.host}", user)
        elif eid == 4776:
            ok = str(e.get("status") or "").lower() in ("0x0", "0", "0x00000000")
            add(False, e.get("src_host"), e.get("src_ip"), e, f"{ev.host} checked a password for a logon at it" + ("" if ok else ", which was wrong or refused"), user, use=True, acct=ok)
        elif eid in (4624, 4625):
            add(False, e.get("src_host"), e.get("src_ip"), e, f"a logon to {ev.host} {'failed' if eid == 4625 else 'worked'}", user, True, acct=eid == 4624)
        elif eid in (5140, 5145):
            add(False, "", e.get("src_ip"), e, f"it opened a file share on {ev.host}", user)
        elif eid == 4648:
            # the address can be the target's or the one the caller came from, so it is kept apart
            add(True, e.get("target_host"), "", e, f"{ev.host} logged on there with other credentials", user, given=e.get("net_address"))
        elif rdp and eid in (1024, 1102):
            add(True, re.sub(r"^([^:]+):[0-9]{1,5}$", r"\1", str(e.get("target_host") or "")), e.get("net_address"), e, f"{ev.host} opened Remote Desktop to it")
        elif eid == 4769 and str(e.get("status") or "0x0").lower() == "0x0":
            service, who = str(e.get("target_info") or "").split("@")[0].strip(), _account_name(str(user or "").split("@")[0])
            if service.endswith("$") and who in accounts:
                add(True, service[:-1], "", e, f"{who} asked for a ticket to it (a managed service account's name looks the same)", who, via=_address(e.get("src_ip")) or ("" if e.get("src_ip") else ev.host))
            if who in accounts:
                add(False, "", e.get("src_ip"), e, f"{who} asked for a ticket from it", who, use=True, acct=True)
    for c in commands(ev):
        for name, host in ssh_to(c["text"]) if not c["script"] and _SSH_WORDS.search(c["low"]) else ():
            a = _address(host)
            if a or not is_local_address(host):
                out.append({"to": True, "name": "" if a else _name(host), "address": a, "raw": "", "ts": c["ts"], "account": _account_name(c["user"]), "says": False, "via": "", "use": False, "acct": False, "given": "", "ssh": True,
                            "what": f"{ev.host} went there by SSH", "ref": f"{c['ts']} {ev.host} [{c['where']}]: {name} was started for {host}".strip()})
    lists = [(p.label, p.volatile.get("smb_sessions")) for p in ev.parts or [ev] if isinstance(p.volatile, dict)]
    for label, r in [(at, r) for at, rows in lists if isinstance(rows, list) for r in rows]:
        if isinstance(r, dict):
            client = str(r.get("client") or "")
            add(False, "" if _address(client) else client, client if _address(client) else "", {"event_id": "volatile.json", "detail": f"file-share session of {r.get('user') or '?'} from {client}, open at collection" + (f" (collected {label})" if label else "")}, f"a file-share session from it was open on {ev.host} at collection", r.get("user"))
    for n in ev.network:
        if not isinstance(n, dict):
            continue
        (_, lport), (rip, rport) = split_endpoint(str(n.get("local") or "")), split_endpoint(str(n.get("remote") or ""))
        if rport in SSH and _address(rip) and str(n.get("state") or "").lower() not in ("listen", "bound"):
            out.append({"to": True, "name": "", "address": _address(rip), "raw": "", "ts": "", "account": "", "says": False, "via": "", "use": False, "acct": False, "given": "", "ssh": True, "what": "SSH session to it",
                        "ref": f"{ev.host} network.json: {n.get('local', '')} -> {n.get('remote', '')} {n.get('state', '')} ({n.get('process') or '?'}); open at collection, not timestamped"})
            continue
        port = rport if rport in ADMIN_PORTS else lport if lport in ADMIN_PORTS else None
        if port and _address(rip) and str(n.get("state") or "").lower() not in ("listen", "bound"):
            out.append({"to": port == rport, "name": "", "address": _address(rip), "raw": "", "ts": "", "account": "", "says": False, "via": "", "use": False, "acct": False, "given": "", "what": f"{ADMIN_PORTS[port][0]} session {'to it' if port == rport else 'from it'}, open at collection",
                        "ref": f"{ev.host} network.json: {n.get('local', '')} -> {n.get('remote', '')} {n.get('state', '')} ({n.get('process') or '?'}); open at collection, not timestamped"})
    for r in ev.sysmon:
        if isinstance(r, dict) and r.get("event_id") == 3 and str(r.get("dest_port") or "") == "22" and str(r.get("initiated") or "true").lower() != "false" and _address(r.get("dest_ip")):
            add(True, "", r.get("dest_ip"), {"ts": r.get("ts"), "event_id": "3 (Sysmon)", "detail": f"{r.get('image') or '?'} {r.get('source_ip') or ''} -> {r.get('dest_ip') or ''}:22", "source": r.get("source")}, "SSH connection to it", r.get("user"))
            out[-1]["ssh"] = True
        if isinstance(r, dict) and r.get("event_id") == 3 and re.fullmatch(r"[0-9]{1,5}", str(r.get("dest_port") or "")) and int(r["dest_port"]) in ADMIN_PORTS:
            here = str(r.get("initiated") or "true").lower() != "false"
            add(here, "", r.get("dest_ip") if here else r.get("source_ip"), {"ts": r.get("ts"), "event_id": "3 (Sysmon)", "detail": f"{r.get('image') or '?'} {r.get('source_ip') or ''} -> {r.get('dest_ip') or ''}:{r['dest_port']}", "source": r.get("source")},
                f"{ADMIN_PORTS[int(r['dest_port'])][0]} connection {'to it' if here else 'from it'}", r.get("user"))
    return out


def _names(case, more) -> set[str]:
    """Domains that are indicators here: looked up by a program this case flags, the host of a download address, or given by the analyst."""
    if not any(ev.dns_server for ev in case.evidence.values()):
        return set()
    from urllib.parse import urlsplit
    from .case_tools import gather_case_indicators
    from .sysmon import dns_queries
    out = {str(n) for n in more} | {str(i["query_name"]) for ev in case.evidence.values() for i in dns_queries(ev)["flagged"]}
    for i in gather_case_indicators(case):
        if i["type"] in ("url", "domain"):
            try:
                out.add((urlsplit(i["value"]).hostname or "") if "//" in i["value"] else i["value"])
            except ValueError:
                pass
    return {n.lower().strip(".") for n in out if "." in n.strip(".") and not _address(n)}


def find_targets(case, names=()) -> dict:
    """Machines that the case's records name and that have no package, in a fixed order, each with its records. `names` are more domains to look for in DNS server logs."""
    campaign, evidence = case.campaign, case.evidence
    hosts, addresses, domains = _Hosts(evidence), {}, set()
    for h, ev in evidence.items():
        meta = ev.host_meta or {}
        for a in meta.get("ips") if isinstance(meta.get("ips"), list) else []:
            if _address(a):
                addresses[_address(a)] = h
        domains |= {str(meta.get(k) or "").lower() for k in ("domain", "netbios_domain")} - {""}
    for v in campaign["hosts"]:
        for a in v["ips"]:
            if _address(a):
                addresses.setdefault(_address(a), v["host"])
    beyond = [h for _, h in servers.every(campaign)]              # the Linux and ESXi hosts that are in the case too
    theirs = {_short(n) for h in beyond for n in (h["host"], *h["names"])}
    for h in beyond:
        for a in h.get("addresses") or []:
            if _address(a):
                addresses.setdefault(_address(a), h["as"])
    near = {_net(a) for a in addresses}
    c2 = {_address(a) for v in campaign["hosts"] for a in v["c2"]}
    path = [e for e in campaign["directed_edges"] if e.get("on_attack_path")]
    accounts = {e["account"] for e in path} - {"?", ""}
    since = {v["host"]: v["attack_start"] for v in campaign["hosts"] if v["compromised"]}
    for e in path:
        for h, ts in ((e["dest"], e["ts"]), (e["source"], e["ts"])):
            if h not in since or since[h] and ts and timeutil.key(ts) < timeutil.key(since[h]):
                since[h] = ts

    found = [(h, m) for h, ev in evidence.items() for m in _mentions(ev, accounts)]
    for h in beyond:
        for x in h.get("onward") or []:
            since[h["as"]] = ""                             # something telling was done there, and it says when only sometimes
            a = _address(x["host"])
            found.append((h["as"], {"to": not x["came"], "name": "" if a else _name(x["host"]), "address": a, "raw": "", "ts": x["ts"], "account": x["user"], "says": False, "via": "", "use": False, "acct": False, "given": "",
                                    "what": x["what"], "ref": f"{h['as']} {x['source']}"}))
    asked, many = {}, []
    for r in asked_for(evidence, _names(case, names)):
        asked.setdefault(r["wanted"], []).append(r)
    for name, rows in sorted(asked.items()):
        if len({r["client"] for r in rows}) > MANY:
            many.append(f"{len({r['client'] for r in rows})} clients asked for {name}. So many fit an ordinary site, so they are not listed as targets.")
            continue
        for r in rows:
            if a := _address(r["client"]):
                found.append((r["server"], {"to": False, "name": "", "address": a, "raw": "", "ts": r["last"], "account": "", "says": False, "via": "", "use": True, "acct": False, "given": "", "dns": True, "until": r["first"],
                                            "what": f"it asked {r['server']} for {r['name']}, {r['count']} time(s)", "ref": r["ref"]}))
    went = {(h, m["address"]) for h, m in found if m["to"] and m["address"]}
    for h, m in found:
        given = m["given"]
        if not given or addresses.get(given) == h:
            continue
        if not m["name"] or m["name"].lower() in domains or hosts.match(m["name"]):      # a logon on this host or to a collected one: only the address is new
            m.update(name="", address=given, to=False, use=True, what=f"the address {h} recorded with a logon with other credentials")
        elif (h, given) in went:                # this host has a session to that address, so it is the target's
            m.update(address=given, says=True)
        else:
            m["what"] += f" (the record also gives the address {given}, the target's or the one the caller came from)"
    held: dict = {}
    for h, m in found:                      # the lease that held the address at that moment names the machine
        lease = holder(evidence, m["address"], m["ts"]) if m["address"] and not m["name"] else {}
        if not _name(lease.get("name")):
            continue
        if owner := addresses.get(m["address"]):       # an address of a collected host: the client chose the name, so it makes no target
            if _short(_name(lease["name"])) != _short(owner):
                held.setdefault((m["address"], owner, lease["mac"]), []).append((timeutil.key(m["ts"]), m["ts"], lease))
        elif not m.get("until") or holder(evidence, m["address"], m["until"]).get("mac") == lease["mac"]:
            m["name"], m["says"] = _name(lease["name"]), False      # for this moment only
            m["what"] += f" (the address was held by {''.join(c if c.isprintable() else '?' for c in lease['name'])[:80]} then: {lease['ref']})"
    # a name for an address, only where a record gives both
    said: dict = {}
    for h, m in found:
        if m["says"] and m["name"] and m["address"] and _valid(m["name"]) and addresses.get(m["address"]) != h:
            said.setdefault(m["address"], {}).setdefault(_short(m["name"]), m["name"])
    full: dict = {}
    longer: dict = {}
    seen_at: dict = {}
    for _, m in found:
        if _valid(m["name"]):
            if "." in m["name"]:
                full.setdefault(_short(m["name"]), set()).add(m["name"].lower())
            if len(_short(m["name"])) > 15:
                longer.setdefault(_short(m["name"])[:15], set()).add(_short(m["name"]))
            seen_at.setdefault(_short(m["name"]), set()).update({m["address"]} - {""})
    # a bare name of 15 characters may be a longer one that Windows cut, unless something speaks against it
    cut = {s: next(iter(long)) for s, long in longer.items() if len(long) == 1 and s in seen_at and s not in full and not hosts.match(s)
           and not (seen_at[s] and seen_at[next(iter(long))] and not seen_at[s] & seen_at[next(iter(long))])}
    targets: dict = {}
    outside: dict = {}
    unusable: dict = {}
    for h, m in found:
        name, address = m["name"], m["address"]
        if m["to"] and address and addresses.get(address) == h and name:
            address = ""                                    # the caller's own address
        owner, note, own_domain = addresses.get(address, ""), "", name.lower() in domains
        known = hosts.match(name) if name and not own_domain else ""
        if own_domain or known:
            # it gives the domain's name, or calls itself a host of this case, from an address that is not that host's
            if not address or owner or known and known not in addresses.values():
                continue
            note = f" It called itself {name}, but " + (f"{known}'s package does not have this address." if known else "that is the domain's name.")
            name = ""
        elif owner and not name:
            continue
        elif owner:
            note = f" The record gives an address of {owner}: another name of {owner}, or a machine behind it."
            address = ""
        record = {"ts": m["ts"], "host": h, "package": case.package_of(h, m), "text": m["what"] + (f", as {m['account']}" if m["account"] and m["account"] not in m["what"] else "") + "." + note, "evidence": m["ref"]}
        if name and not _valid(name) or m["raw"] and not name:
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
            if hosts.match(name) or name.lower() in domains:
                name = ""
        if name:
            short = _short(name)
            short = cut.get(short, short) if "." not in name else short
            key = name.lower() if "." in name else next(iter(full[short])) if len(full.get(short, ())) == 1 else short
        else:
            key = address
        start, end = m["via"] and (addresses.get(m["via"]) or m["via"]) or h, h
        after = start in since and (not since[start] or not m["ts"] or (timeutil.seconds_between(m["ts"], since[start]) or 0) >= 0)
        tier = REACHED if m["to"] and (after or m["account"] and m["account"] in accounts) or m["acct"] and m["account"] in accounts else ASKED if m.get("dns") else CAME if not m["to"] and not m["use"] and end in since else NAMED
        t = targets.setdefault(key, {"target": key if name else address, "is_address": not name, "addresses": set(), "tier": tier, "records": [], "ssh": True})
        t["ssh"] = t["ssh"] and bool(m.get("ssh"))
        t["addresses"] |= {address} - {""}
        t["tier"] = min(t["tier"], tier)
        t["records"].append({**record, "tier": tier})
    items = []
    for t in targets.values():
        if not t["is_address"] and _short(t["target"]) in theirs:           # it is here already, as a Linux or ESXi host
            continue
        rows = sorted(t["records"], key=lambda r: (r["tier"], not r["ts"], timeutil.key(r["ts"]), r["host"], r["evidence"]))
        dated = [r["ts"] for r in rows if timeutil.parse(r["ts"])]
        items.append({"ssh": t["ssh"], "target": t["target"], "is_address": t["is_address"], "addresses": sorted(t["addresses"]), "tier": t["tier"], "why": WHY[t["tier"]], "count": len(rows), "first": min(dated, key=timeutil.key, default=""),
                      "last": max(dated, key=timeutil.key, default=""), "named_by": sorted({r["host"] for r in rows}), "records": [{k: v for k, v in r.items() if k != "tier"} for r in rows[:SHOWN]]})
    items.sort(key=lambda t: (t["tier"], not t["first"], timeutil.key(t["first"]), t["target"]))
    linux = [{k: v for k, v in t.items() if k != "ssh"} for t in items if t["ssh"]]
    # a dotted name under no domain of the case can be the attacker's own machine, and whoever collects types a password there
    ours = {d.strip(".") for d in domains if "." in d} | {h.lower().partition(".")[2] for h in evidence if "." in h}
    far = [t for t in linux if not t["is_address"] and "." in t["target"] and not t["addresses"] and not any(t["target"].endswith("." + d) for d in ours if d)]
    linux = [t for t in linux if t not in far]
    items = [{k: v for k, v in t.items() if k != "ssh"} for t in items if not t["ssh"]]
    away = [{"address": a, "names": sorted(o["names"]), "count": len(o["records"]), "c2": a in c2, "records": sorted(o["records"], key=lambda r: (timeutil.key(r["ts"]), r["host"]))[:3]} for a, o in sorted(outside.items(), key=lambda x: (-len(x[1]["records"]), x[0]))]
    bad = [{"written": k, "count": len(v), "records": v[:3]} for k, v in sorted(unusable.items())]
    notes = []
    for h, ev in evidence.items():
        for r in _coverage.event_rows(ev):
            if r["event_id"] in (4624, 4625, 4648, 5140, 5145, 4769) and r["capped"]:
                notes.append(f"{h}: event {r['event_id']} was kept in full only back to {r['complete_back_to']}. Older records were kept once per combination.")
        if not any(isinstance(e, dict) and e.get("event_id") in (4624, 4625) for e in ev.events):
            notes.append(f"{h}: no logon was recorded in its package, so machines that reached it are not known from it.")
        if n := sum(r["computer_accounts_counted"] for r in _coverage.event_rows(ev) if r["event_id"] in (4624, 4625)):
            notes.append(f"{h}: {n:,} logon(s) by computer accounts were counted and not kept, so the machines behind them are not known.")
    for (address, owner, _), seen in sorted(held.items(), key=lambda x: (-len(x[1]), x[0]))[:10]:
        lease, times = seen[0][2], sorted(seen, key=lambda x: x[0])
        notes.append(f"{address}, now an address of {owner}, was held by {''.join(c if c.isprintable() else '?' for c in lease['name'])[:80]} at the time of {len(seen)} record(s), {times[0][1]} to {times[-1][1]} ({lease['ref']}).")
    if len(held) > 10:
        notes.append(f"{len(held) - 10} more such address and machine pair(s) are not shown.")
    notes += many + [n for h, ev in sorted(evidence.items()) for n in _problems(h, ev)]
    for name, h in sorted(hosts.cut):
        notes.append(f"{name} was taken as {h}, because Windows cuts a computer's name to 15 characters.")
    for name, long in sorted(cut.items()):
        notes.append(f"{name} was taken as {long}, because Windows cuts a computer's name to 15 characters.")
    for r in campaign["rejected"]:
        notes.append(f"The package {r['package']} was not used ({r['reason']}), so its host counts as one without a package.")
    if any(t["is_address"] for t in items):
        notes.append("No record gives a name for the targets shown as an address. PowerShell remoting to an address needs more setup than to a name, so look the name up first.")
    quiet = "" if items or linux or far or not evidence else f"The records of {', '.join(sorted(evidence))} name no machine inside the network that has no package. Read were logons, file shares, logons with other credentials, Remote Desktop, tickets, and sessions open at collection."
    return {"count": len(items), "items": items, "servers": linux, "servers_far": far, "outside": away, "unusable": bad, "quiet": quiet, "notes": notes, "note": " ".join(notes), "limits": LIMITS, "hosts": sorted(evidence),
            "collected": [{"host": h, "collections": max(1, len(ev.collections)), "domain": str((ev.host_meta or {}).get("domain") or ""), "ips": [a for a in (ev.host_meta or {}).get("ips") or [] if isinstance(a, str)] if isinstance((ev.host_meta or {}).get("ips"), list) else [],
                           "target": str((ev.collection or {}).get("target") or "")} for h, ev in sorted(evidence.items())]}


def write_files(folder, result: dict, indicators: list[dict]) -> list[str]:
    """servers.txt (reached over SSH only, for the page "Linux and VMware servers"), targets.txt (one host per line, as -ComputerName takes it), targets.json (each with its reason), indicators.txt (as afa sweep --iocs takes it)."""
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
    for name, text in (("servers.txt", "".join(t["target"] + "\n" for t in result.get("servers") or []) or "# No server was reached over SSH only.\n"), ("targets.txt", "".join(t["target"] + "\n" for t in result["items"])), ("targets.json", json.dumps({**result, "indicators_not_written": left}, indent=1, default=str) + "\n"),
                       ("indicators.txt", "".join(x + "\n" for x in lines))):
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
    return left
