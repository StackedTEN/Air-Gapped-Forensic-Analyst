"""The block list for the SOC (v3.1): what can be blocked, and what a person has to look at first.

Blocking the wrong thing stops a customer's work, so an indicator goes on the list only when a finding of this
case names it. Everything else is held back with the reason, and nothing is left out in silence. File paths, names
and accounts cannot be blocked without harm: they are a list to search with.

What this cannot know offline: who owns an outside address today, and whether others share it. Both files say so.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

from .case_tools import seed_indicators
from .intel import classify, parse_intel
from .sysmon import _SYSTEM_NAMES
from .targets import _net
from .tools import SUSPICIOUS_PATHS
from .toolkit import attacker_toolkit, tool_of

_NOT_OUTSIDE = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/127", "fc00::/7", "fe80::/10", "ff00::/8")]
# public name servers that whole companies depend on
_RESOLVERS = {"1.0.0.1", "1.1.1.1", "8.8.4.4", "8.8.8.8", "9.9.9.9", "149.112.112.112", "208.67.220.220", "208.67.222.222", "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe"}
# sites under which everyone can put something: the site itself is not the attacker's
SHARED = ("1drv.ms", "akamaiedge.net", "akamaihd.net", "amazonaws.com", "azure.com", "azureedge.net", "azurefd.net", "azurewebsites.net", "backblazeb2.com", "bitbucket.org", "bit.ly", "blogspot.com", "box.com", "cloudapp.net", "cloudflare.com", "cloudfront.net",
          "digitaloceanspaces.com", "discord.com", "discordapp.com", "discordapp.net", "dropbox.com", "dropboxusercontent.com", "fastly.net", "firebaseapp.com", "github.com", "github.io", "githubusercontent.com", "gitlab.com", "google.com", "googleapis.com",
          "googleusercontent.com", "gstatic.com", "herokuapp.com", "live.com", "mega.co.nz", "mega.io", "mega.nz", "microsoft.com", "microsoftonline.com", "msedge.net", "ngrok-free.app", "ngrok.app", "ngrok.io", "office.com", "office365.com", "office.net", "onedrive.com",
          "pages.dev", "pastebin.com", "r2.dev", "sharepoint.com", "t.me", "telegram.org", "tinyurl.com", "transfer.sh", "trafficmanager.net", "trycloudflare.com", "vercel.app", "wasabisys.com", "web.app", "windows.com", "windows.net", "windowsupdate.com", "workers.dev")
# the hash of a file with nothing in it
_EMPTY = {"d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
# techniques that a program's folder, or a connection of such a program, is enough for
_PLACE = {"T1204.002", "T1036.005", "T1071.001", "T1105"}
_HASH = ("md5", "sha1", "sha256")
LIMIT = "Whose an address is, and whether others share it, cannot be seen offline. Look it up before you block it, and take it off the list when the case is over: addresses change hands."


def _shared(host: str) -> str:
    h = host.lower().rstrip(".")
    return next((s for s in SHARED if h == s or h.endswith("." + s)), "")


def _base(path: str) -> str:
    return re.split(r"[\\/]", path.lower())[-1]


def _paths(ev):
    """Every program file the host's records name."""
    if ev is None:
        return
    for rows in (ev.processes, ev.programs, ev.shimcache, ev.amcache, ev.prefetch, ev.filesystem):
        yield from (r.get("path") or "" for r in rows)
    for r in ev.sysmon:
        yield from (r.get(k) or "" for k in ("image", "image_loaded", "source_image"))


def _files(case) -> dict[str, list[dict]]:
    """hash -> every file of the case that has it: host, path, who signed or published it."""
    out: dict[str, list[dict]] = {}

    def add(h, host, path, who="", valid=False) -> None:
        h = str(h or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", h):
            out.setdefault(h, []).append({"host": host, "path": str(path or ""), "who": str(who or ""), "valid": valid})
    for host, ev in case.evidence.items():
        for p in ev.processes:
            add(p.get("hash"), host, p.get("path"))
        for r in ev.programs:
            add(r.get("sha1"), host, r.get("path"))
        for r in ev.shimcache:
            add(r.get("sha1"), host, r.get("path"))
        for r in ev.amcache:
            add(r.get("sha1"), host, r.get("path"), r.get("publisher"))
        for r in ev.sysmon:
            ok = str(r.get("signed")).lower() == "true" and str(r.get("signature_status")).lower() == "valid"
            add(r.get("sha256"), host, r.get("image_loaded") or r.get("image"), r.get("signature") if r.get("event_id") in (6, 7) else r.get("company"), ok)
    return out


def _names(text: str, value: str) -> bool:
    """Is the value in the text as a whole word: 10.0.0.1 is not in 10.0.0.11."""
    return bool(re.search(rf"(?<![\w.\-]){re.escape(value.lower())}(?![\w\-]|\.\w)", text))


def build(case, register: dict, known_good=None, own_domain: str = "") -> dict:
    """What to block, what to hold for review and why, and what to search for."""
    good = {i["value"].lower() for i in (parse_intel(str(known_good)) if known_good else [])}
    live = [f for f in register["items"] if not f["set_aside"] and f["level"] == "finding"]
    views = {h["host"]: h for h in case.campaign["hosts"]}
    # a machine whose only sign is a program in a temporary folder does not make its connections the attacker's
    firm = [f for f in live if any(views.get(h, {}).get("verdict", "confirmed") != "possible" for h in f["hosts"])]
    said = {f["id"]: "\n".join([f["statement"], *f["evidence"]]).lower() for f in firm}
    ours = {ip for h in case.campaign["hosts"] for ip in h["ips"]}
    near = {_net(ip) for ip in ours if ":" not in ip or not ip.startswith("fe80")}
    domains = {d.lower() for d in [own_domain, *[str((ev.host_meta or {}).get("domain") or "") for ev in case.evidence.values()]] if d and "." in d}
    files = _files(case)
    tools = {str(t.get("path") or "").lower() for ev in case.evidence.values() for t in attacker_toolkit(ev)["items"]}
    seeds = seed_indicators(case, None, True)
    have = {s["value"].lower() for s in seeds}
    # a site that a finding names: the record has the name, the finding cites the record
    for host, ev in sorted(case.evidence.items()):
        for r in ev.sysmon:
            q = str(r.get("query_name") or "").strip(".")
            if r.get("event_id") == 22 and q and q.lower() not in have and any("T1071.004" in f["techniques"] and host in f["hosts"] and _names(said[f["id"]], q) for f in firm):
                have.add(q.lower())
                seeds.append({"value": q, "type": "domain", "origins": [f"analysis of {host}: name lookup of a suspect program"]})
    # names that led to an address, from the lookups that were recorded
    led = [(str(r.get("query_name") or ""), str(r.get("query_results") or "")) for ev in case.evidence.values() for r in ev.sysmon if r.get("event_id") == 22]
    # programs with more against them than a folder where installers and updaters work too
    told = "\n".join(t for f in firm for t in [said[f["id"]]] if f["kind"] not in ("entry", "foothold") and not set(f["techniques"]) <= _PLACE)
    places = {str(p).lower() for h in {x for f in firm for x in f["hosts"]} for p in _paths(case.evidence.get(h)) if any(x in str(p).lower() for x in SUSPICIOUS_PATHS)}
    sure = {p for p in places if p in told or "\\users\\public\\" in p or _base(p) in _SYSTEM_NAMES}
    suspect = {_base(p) for p in sure}

    block, hold, search = [], [], []
    for s in seeds:
        v, low, kind = s["value"], s["value"].lower(), s["type"] if s["type"] in ("domain", "path", "account", "url") else classify(s["value"])
        tied = [f for f in firm if _names(said[f["id"]], v)]
        why: list[str] = []
        if kind not in ("ipv4", "ipv6", "domain", "url", *_HASH):
            search.append({"value": v, "type": kind, "origins": s["origins"], "findings": [f["id"] for f in tied]})
            continue
        if low in good:
            why.append("it is on your list of known good things")
        if kind in ("ipv4", "ipv6"):
            try:
                a = ipaddress.ip_address(v)
                tied = [f for f in tied if set(f["techniques"]) & {"T1071.001", "T1071.004", "T1105"} or f["kind"] == "transfer"]
                if any(a in n for n in _NOT_OUTSIDE if n.version == a.version):
                    why.append("it is not an address on the internet")
                elif v in ours or _net(str(a)) in near:
                    why.append("a machine of this case has an address in the same network")
                if str(a) in _RESOLVERS:
                    why.append("it is a public name server that many depend on")
                if sites := sorted({q for q, r in led if _names(r.lower(), v) and _shared(q)}):
                    why.append(f"it was the answer for {', '.join(sites[:3])}, a service that many share")
            except ValueError:
                why.append("it is not a valid address")
            if not tied:
                why.append("no finding names it as the attacker's address")
            elif not any(f["kind"] == "transfer" or "T1105" in f["techniques"] for f in tied) and not any(_names(e.lower(), v) and any(_names(e.lower(), n) for n in suspect) for f in tied for e in f["evidence"]):
                why.append("the only thing against the program that was connected to it is its folder")
        elif kind in ("domain", "url"):
            try:
                host = (urlsplit(v).hostname or "") if kind == "url" else low
            except ValueError:
                host = ""
            if not host or re.search(r"[\s\"'<>`,;|\\]", v) or not v.isascii() or not v.isprintable():
                why.append("it is not written in a form that a block list can take")
            elif _shared(host):
                why.append(f"{_shared(host)} is a service that many share. Block this exact address at the proxy at most, never the site")
            elif any(host == d or host.endswith("." + d) for d in domains):
                why.append("it is a name of the customer's own domain")
            elif host in good:
                why.append("its site is on your list of known good things")
            if not tied:
                why.append("no finding names it")
            elif kind == "url":
                # a program that somebody downloaded is the attacker's only when it is one of the suspect files
                rows = [b for ev in case.evidence.values() for b in ev.browser if b.get("url") == v]
                if rows and not any(_base(str(b.get("target_path") or "")) in suspect for b in rows):
                    why.append("the file that came from it is not one of the suspect programs")
        else:
            at = files.get(low, [])
            paths = {f["path"].lower() for f in at if f["path"]}
            if low in _EMPTY:
                why.append("it is the hash of an empty file")
            if any("microsoft" in f["who"].lower() for f in at):
                why.append("a record names Microsoft as its maker")
            elif any(f["valid"] for f in at):
                why.append("the file has a valid signature: " + next(f["who"] for f in at if f["valid"]))
            if any(tool_of(p) or p in tools for p in paths):
                why.append("it is a tool with ordinary uses. Blocking it stops everyone who uses it")
            if odd := sorted(p for p in paths if not any(x in p for x in SUSPICIOUS_PATHS)):
                why.append(f"the same file also lies in an ordinary place: {odd[0]}")
            tied = tied or [f for f in firm if any(p in said[f["id"]] for p in paths)]
            if not tied or not paths & sure:
                why.append("the only thing against the file is its folder")
        row = {"value": v, "type": kind, "origins": s["origins"], "findings": [f["id"] for f in tied], "hosts": sorted({h for f in tied for h in f["hosts"]}), "first": min((f["ts"] for f in tied if f["ts"]), default="")}
        (hold if why else block).append({**row, **({"held": why} if why else {})})
    return {"case_id": case.campaign["case_id"], "block": block, "hold": hold, "search": search, "limit": LIMIT}


def _cell(v) -> str:
    """A cell a spreadsheet will not run as a formula, whatever an attacker named his file."""
    t = re.sub(r"[\x00-\x1f\x7f]", " ", str(v))
    return "'" + t if t[:1] in ("=", "+", "-", "@") else t


def write(folder, r: dict) -> list[str]:
    """block.csv with one plain list per kind for a firewall or a security product, held-for-review.csv and search.csv."""
    out = Path(folder)
    out.mkdir(parents=True, exist_ok=True)
    made = []

    def table(name: str, head: list[str], rows: list[list]) -> None:
        f = io.StringIO()
        csv.writer(f, lineterminator="\r\n").writerows([head, *[[_cell(c) for c in row] for row in rows]])
        (out / name).write_text(f.getvalue(), encoding="utf-8-sig", newline="")
        made.append(name)
    join = "; ".join
    table("block.csv", ["type", "value", "machines", "first seen (UTC)", "findings", "from"], [[x["type"], x["value"], join(x["hosts"]), x["first"], join(x["findings"]), join(x["origins"])] for x in r["block"]])
    table("held-for-review.csv", ["type", "value", "held because", "machines", "findings", "from"], [[x["type"], x["value"], join(x["held"]), join(x["hosts"]), join(x["findings"]), join(x["origins"])] for x in r["hold"]])
    table("search.csv", ["type", "value", "findings", "from"], [[x["type"], x["value"], join(x["findings"]), join(x["origins"])] for x in r["search"]])
    for name, kinds in (("block-addresses.txt", ("ipv4", "ipv6")), ("block-domains.txt", ("domain",)), ("block-urls.txt", ("url",)), ("block-hashes.txt", _HASH)):
        (out / name).write_text("".join(x["value"] + "\n" for x in r["block"] if x["type"] in kinds), encoding="utf-8", newline="")     # an empty file replaces an older one
        made.append(name)
    return made
