"""Linux and ESXi hosts as hosts of a case, beside the Windows ones (plan, v3.4 item 8).

Three things a case needs of every host, whatever system it runs:

  to be searched      every indicator of the case is looked for in what the server recorded: logins, rejected logins, every
                      typed command, what runs by itself, running programs and their connections.
  to be on the clock  its dated leads, logins and changes stand in the case's timeline.
  to lead on          an address or a file that stands out there is looked for on all the others.

The clock of a Linux server is measured when AFA collects it over SSH, and its times are corrected (afa/linux.py). Nothing here moves the attack path or the root cause. A command
is searched whole and shown without what may be a secret (linux._show, esxi._safe).
"""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network

from . import timeutil

SYSTEMS = {"linux": ("Linux", "c_linux"), "esxi": ("ESXi", "c_esxi")}
MOST = 200_000                  # records of one server that can be searched
SHOWN = 300                     # rows of one server on the timeline
INSIDE = [ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/127", "fc00::/7", "fe80::/10", "ff00::/8")]
_SAMPLES = [ip_network("192.0.2.0/24"), ip_network("2001:db8::/32")]             # never on the internet (RFC 5737, 3849). The samples use them as the company's own network
# public name servers that whole companies depend on
RESOLVERS = {"1.0.0.1", "1.1.1.1", "8.8.4.4", "8.8.8.8", "9.9.9.9", "149.112.112.112", "208.67.220.220", "208.67.222.222", "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe"}
_SITE = re.compile(r"\b(?:https?|ftp)://([\w.-]{1,253})(?=[:/\s\"'|;]|$)", re.I)
_BAD = re.compile(r"/(?:(?:private/)?(?:tmp|var/tmp)|private/var/folders|Users/Shared|dev/shm|vmfs/volumes)/", re.I)
_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_DEV = re.compile(r"/dev/(?:tcp|udp)/([\w.-]{3,253})/\d")


@dataclass
class Records:
    """What one server recorded, to be searched. A row is (time or "", its text, where it stands, is it a command)."""
    system: str
    package: str
    rows: list = field(default_factory=list)
    lists: dict = field(default_factory=dict)           # what the hunt compares: {kind: (why it is not whole, [(name, what, source)])}
    commands: tuple = ((), 0)                           # what was typed or run, masked (linux._seen), and how much of it was left out
    logins: dict = field(default_factory=dict)          # {"logins": [...], "rejected": [...]} with every time, which the page does not get

    def __post_init__(self):
        self._all = "\n".join(r[1] for r in self.rows).lower()          # one look at the whole tells quickly that a value is in none of them

    def find(self, host: str, value: str, match) -> list[dict]:
        if value.strip().lower() not in self._all:
            return []
        if self.system == "linux":
            from .linux import _show as show
        else:
            from .esxi import _safe as show
        return [{"host": host, "artifact": source.split(" line ")[0].split(" record ")[0], "kind": "server", "package": self.package, "when": ts, "what": (show(text) if command else text)[:240]}
                for ts, text, source, command in self.rows if match(text.lower())]


def add(rows: list, ts: str, text: str, source: str, command: bool = False) -> None:
    if len(rows) < MOST and text:
        rows.append((ts, text, source, command))


def point(points: list, value: str, kind: str, why: str) -> None:
    """Something to look for on the other hosts. The first reason counts."""
    if value and len(points) < 500 and not any(p["value"] == value for p in points):
        points.append({"value": value, "type": kind, "why": why})


def outside(ip: str) -> bool:
    try:
        a = ip_address(ip)
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return not any(a in n for n in (*INSIDE, *_SAMPLES))


def named_in(shown: str) -> list[tuple[str, str]]:
    """(value, type) of the addresses and sites outside that a command names. It gets the command as it is shown, so no secret can be in
    one. A site that everybody uses (a public code store, a cloud drive) is left out: it leads to nobody."""
    from .blocklist import _shared
    out = [(ip, "ipv4") for ip in _IP.findall(shown) if outside(ip) and ip not in RESOLVERS]
    out += [(h.lower().rstrip("."), "domain") for h in (*_SITE.findall(shown), *_DEV.findall(shown)) if not _IP.fullmatch(h) and "." in h.strip(".") and not _shared(h)]
    return list(dict.fromkeys(out))


_GOES = re.compile(r"(?:^|[;&|(]|&&|\b(?:sudo|exec|nohup|then|do)\s)\s{0,3}(?:/usr/bin/)?(ssh|scp|sftp|rsync|ssh-copy-id)\s+([^;&|\n]{1,600})")
_TAKES = set("bcDEeFIiJLlmOopQRSWwBPX")        # options of ssh and scp that have a value behind them


def reaches(command: str) -> list[str]:
    """The machines that a typed command goes to over SSH. Read from its form only: an alias of that user's own settings stays an alias."""
    out = []
    for program, rest in _GOES.findall(command):
        words = rest.split()
        if program in ("ssh", "ssh-copy-id"):
            while words and words[0].startswith("-") and len(words[0]) > 1:
                w = words.pop(0)
                if len(w) == 2 and w[1] in _TAKES and words:
                    words.pop(0)
            words = words[:1]
        else:
            words = [w for w in words if not w.startswith("-") and "://" not in w and re.match(r"(?:[^\s@:/]{1,64}@)?(?:[\w.-]{1,253}|\[[0-9a-fA-F:]{2,45}\]):", w) or program == "sftp" and not w.startswith("-") and w == words[-1]]
            words = [re.match(r"(?:[^\s@:/]{1,64}@)?(\[[0-9a-fA-F:]+\]|[\w.-]+)", w)[1] for w in words if re.match(r"(?:[^\s@:/]{1,64}@)?(\[[0-9a-fA-F:]+\]|[\w.-]+)", w)]
        for w in words:
            host = w.rpartition("@")[2].strip("\"'[]").removeprefix("ssh://").rstrip(".")
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}|[0-9a-fA-F:]*:[0-9a-fA-F:]*", host) and host.lower() not in ("localhost", "127.0.0.1", "::1"):
                out.append(host)
    return list(dict.fromkeys(out))


def onward(went: list[dict], logins: list[dict], users: set[str], live: dict) -> list[dict]:
    """Where a trail goes on from one server: [{host, came, user, ts, what, source}]. Only from accounts that did something telling there,
    whose program runs from a place where that is unusual, or that were guessed: where they went by SSH, and which machine inside the network they came from. On an ordinary server that is nobody."""
    if not users:
        return []
    users, out = {*users, "root"}, {}                # with one account in other hands, root's own steps count too

    def put(host, came, **more):
        if host not in ("", "127.0.0.1", "::1"):
            out.setdefault((host.lower(), came), {"host": host, "came": came, **more})
    for x in went:
        if x["user"] in users:
            for host in reaches(x["text"]):
                put(host, False, user=x["user"], ts=x["ts"], what=f"{x['user']} went there by SSH", source=x["source"])
    for x in logins:
        if x["user"] in users and x["ip"] and not outside(x["ip"]):
            put(x["ip"], True, user=x["user"], ts=x["first"] if _dated(x["first"]) else "", what=f"{x['user']} logged in from it", source=x["source"])
    for x in live.get("connections") or []:
        address, _, port = x["remote"].rpartition(":")
        if port in ("22", "445", "3389", "5985") and x["program"] and not x["outside"] and _BAD.match(x["program"]):
            put(address, False, user="", ts=live.get("at") or "", what=f"{x['process']} had a connection to it", source="the list of connections")
    return list(out.values())[:200]


def own_addresses(live: dict) -> list[str]:
    """The addresses a server used itself, as far as its connections show them."""
    return list(dict.fromkeys(a for x in live.get("connections") or [] if x["remote"] and (a := x["local"].rpartition(":")[0]) not in ("", "0.0.0.0", "::", "127.0.0.1", "::1")))[:20]


def take(given: list[dict], system: str, taken: set[str]) -> tuple[list[dict], dict[str, Records]]:
    """A copy of these hosts for one case, and beside it their records, which are only searched: there can be many. A server that is called like another host of the case is told apart."""
    out, looks = [], {}
    for h in given:
        c = deepcopy({k: v for k, v in h.items() if k not in ("records", "lists", "commands_seen", "login_log")})
        name = c["host"] if c["host"].lower() not in taken else f"{c['host']} ({c.get('system') or SYSTEMS[system][0]})"
        taken.add(name.lower())
        c["as"] = name
        looks[name] = Records(system, c.get("collection") or "", h.get("records") or [], h.get("lists") or {}, h.get("commands_seen") or ((), 0), {"read": h.get("login_log") is True} | {k: [{x: g.get(x) for x in ("user", "ip", "count", "source", "times")} for g in h.get(k) or [] if "times" in g] for k in ("logins", "rejected")})
        out.append(c)
    return out, looks


def every(campaign: dict):
    """(system, host) for each server of the case."""
    for system in SYSTEMS:
        for h in (campaign.get(system) or {}).get("hosts") or []:
            yield system, h


def _dated(ts: str) -> bool:
    return bool(ts and timeutil.parse(ts))


def timeline(campaign: dict) -> list[dict]:
    """The dated rows of the servers, in the form of the case's timeline."""
    out = []
    for system, h in every(campaign):
        own = []

        def row(ts, detail, source, what):
            if _dated(ts):
                own.append({"ts": ts, "host": h["as"], "package": h.get("collection") or "", "event_id": None, "process": what, "detail": detail, "file": source, "system": system})
        for x in (*h["findings"], *h["leads"]):
            row(x["ts"], x["statement"], "", x["level"])
        for x in h["commands"]:
            if x["does"]:
                row(x["ts"], f"{x['user']}: {x['text']} ({x['does']})", x["source"], "command")
        for x in h.get("changes") or []:
            row(x["ts"], x["text"], x["source"], "account")
        for x in h["logins"]:
            row(x["first"], f"{x['user'] or 'an account not named'} logged in by {x['how']} from {x['ip'] or 'an address not recorded'}" + (f", the first of {x['count']} times" if x["count"] > 1 else ""), x["source"], "login")
        # what stands out goes first when it is too much
        own.sort(key=lambda r: {"finding": 0, "lead": 1, "command": 2, "account": 3}.get(r["process"], 4))
        h["timeline_cut"] = max(0, len(own) - SHOWN)
        out += own[:SHOWN]
    return out


def indicators(campaign: dict) -> list[dict]:
    """What a server gives to look for on the others: {value, type, origin}. Only what stood out there, never an everyday address."""
    out = []
    for system, h in every(campaign):
        for x in h.get("points") or []:
            out.append({"value": x["value"], "type": x["type"], "origin": f"analysis of {h['as']}: {x['why']}"})
    return out


def join(campaign: dict, looks: dict[str, Records], seeds: list[dict]) -> None:
    """Put the servers onto the case's timeline, and say for each what of the case's own indicators is on it. Changes `campaign`."""
    from .case_tools import _matcher
    if not looks:
        return
    rows = timeline(campaign)
    if rows:
        campaign["timeline"] = sorted([*campaign["timeline"], *rows], key=lambda r: (timeutil.key(r["ts"]), r["host"]))
    out = []
    for system, h in every(campaign):
        found = []
        for s in seeds:
            if any(f"analysis of {h['as']}:" in o for o in s["origins"]) and len(s["origins"]) == 1:
                continue                        # it is where it came from
            hits = looks[h["as"]].find(h["as"], s["value"], _matcher(s["value"]))
            if hits:
                first = min((x["when"] for x in hits if _dated(x["when"])), key=timeutil.key, default="")
                found.append({"value": s["value"], "type": s["type"], "from": s["origins"], "hits": len(hits), "first": first, "what": hits[0]["what"], "source": hits[0]["artifact"]})
        after = sum(x.get("after_compromise") or 0 for x in h["logins"])
        out.append({"host": h["as"], "system": h.get("system") or SYSTEMS[system][0], "page": SYSTEMS[system][1], "findings": len(h["findings"]), "leads": len(h["leads"]), "clock_measured": bool((h.get("clock") or {}).get("measured")), "indicators": found[:50], "indicators_cut": max(0, len(found) - 50), "after_compromise": after,
                    "first": next((x["statement"] for x in (*h["findings"], *h["leads"])), ""), "reached": bool(found or after or h["findings"])})
    campaign["servers"] = sorted(out, key=lambda x: (not x["reached"], -x["findings"], -x["leads"], x["host"]))
    if not campaign["hosts"]:
        campaign["case_id"] = ""
        leads, findings = sum(x["leads"] for x in out), sum(x["findings"] for x in out)
        many = lambda n, w: f"{n or 'no'} {w}{'' if n == 1 else 's'}"           # noqa: E731
        campaign["root_cause"] = (f"This case has {many(len(out), 'server')} and no Windows host. AFA works out a root cause and an attack path from Windows records only. "
                                  f"What the servers recorded gives {many(findings, 'finding')} and {many(leads, 'lead')}, and the timeline has the dated ones in their order.")
        campaign["notes"] = [n for n in campaign["notes"] if not n.startswith("No host clock offsets")] + ([f"The clock of {', '.join(lost[:10])} was not measured, so its place in the order can be off by its clock error."] if (lost := [x["host"] for x in campaign["servers"] if not x["clock_measured"]]) else [])
