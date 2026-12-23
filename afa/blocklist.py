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
from .casebook import _PLACE
from .toolkit import attacker_toolkit, tool_of

_NOT_OUTSIDE = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/127", "fc00::/7", "fe80::/10", "ff00::/8")]
# public name servers that whole companies depend on
_RESOLVERS = {"1.0.0.1", "1.1.1.1", "8.8.4.4", "8.8.8.8", "9.9.9.9", "149.112.112.112", "208.67.220.220", "208.67.222.222", "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe"}
# sites under which everyone can put something: the site itself is not the attacker's
SHARED = ("1drv.ms", "adobe.com", "aka.ms", "amazontrust.com", "apple.com", "broadcom.com", "chocolatey.org", "comodoca.com", "debian.org", "digicert.com", "entrust.net", "globalsign.com", "godaddy.com", "icanhazip.com", "icloud.com", "ifconfig.me", "ipify.org", "ipinfo.io",
          "lencr.org", "letsencrypt.org", "mozilla.com", "mozilla.net", "mozilla.org", "npmjs.org", "ntp.org", "nuget.org", "oracle.com", "pki.goog", "powershellgallery.com", "pypi.org", "python.org", "pythonhosted.org", "redhat.com", "sectigo.com", "sourceforge.net", "symcb.com",
          "ubuntu.com", "usertrust.com", "verisign.com", "vmware.com", "akamaiedge.net", "akamaihd.net", "amazonaws.com", "azure.com", "azureedge.net", "azurefd.net", "azurewebsites.net", "backblazeb2.com", "bitbucket.org", "bit.ly", "blogspot.com", "box.com", "cloudapp.net", "cloudflare.com", "cloudfront.net",
          "digitaloceanspaces.com", "discord.com", "discordapp.com", "discordapp.net", "dropbox.com", "dropboxusercontent.com", "fastly.net", "firebaseapp.com", "github.com", "github.io", "githubusercontent.com", "gitlab.com", "google.com", "googleapis.com",
          "googleusercontent.com", "gstatic.com", "herokuapp.com", "live.com", "mega.co.nz", "mega.io", "mega.nz", "microsoft.com", "microsoftonline.com", "msedge.net", "ngrok-free.app", "ngrok.app", "ngrok.io", "office.com", "office365.com", "office.net", "onedrive.com",
          "pages.dev", "pastebin.com", "r2.dev", "sharepoint.com", "t.me", "telegram.org", "tinyurl.com", "transfer.sh", "trafficmanager.net", "trycloudflare.com", "vercel.app", "wasabisys.com", "web.app", "windows.com", "windows.net", "windowsupdate.com", "workers.dev")
# the hash of a file with nothing in it
_EMPTY = {"d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
# what an installer does not do: a program that did one of these has more against it than its folder
_ACTS = {"T1003", "T1003.001", "T1003.003", "T1055", "T1055.012", "T1070", "T1070.001", "T1070.004", "T1070.006", "T1486", "T1490", "T1562.001", "T1048", "T1567", "T1567.002"}
_FILE = re.compile(r"[A-Za-z]:\\[^\"<>|*?:\r\n]{1,240}?\.(?:exe|dll|sys|ps1|bat|cmd|vbs|js|hta|msi|scr|com|cpl|ocx)(?![\w.])", re.I)
_NAMED = re.compile(r"(?:[A-Za-z]:|\\\\\w[\w.$-]{0,63})\\[^\"<>|*?:\r\n]{1,240}?\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|scr|com|cpl|ocx|aspx?|ashx|asmx|jspx?|php|py|lnk|dat|bin|tmp|zip|7z|rar|iso|img|xll|dmp|docm|xlsm)(?![\w.])", re.I)
_IP = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\.\d|\w)")
_WEB = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>)\]]{3,2000}", re.I)
_SITE = re.compile(r"(?<![\w@\\./:-])(?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24}(?=/\w|:\d{2,5}\b)", re.I)
_ORDINARY = re.compile(r"^[a-z]:\\(?:program files(?: \(x86\))?|windows\\(?:system32|syswow64|winsxs|microsoft\.net|servicing))\\", re.I)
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
            if r.get("event_id") in (1, 6, 7):          # a program that started, a driver and a library: the hash is that file's own
                add(r.get("sha256"), host, r.get("image") if r["event_id"] == 1 else r.get("image_loaded"), r.get("company") if r["event_id"] == 1 else r.get("signature"), ok and r["event_id"] != 1)
    return out


def _names(text: str, value: str) -> bool:
    """Is the value in the text as a whole word: 10.0.0.1 is not in 10.0.0.11."""
    return bool(re.search(rf"(?<![\w.\-]){re.escape(value.lower())}(?![\w\-]|\.\w)", text))


def _good_list(path) -> tuple[set, list]:
    """The operator's own list: values and sites (with everything under them), and networks."""
    values, nets = set(), []
    for i in parse_intel(str(path)) if path else []:
        v = i["value"].lower().rstrip(".")
        try:
            nets.append(ipaddress.ip_network(v, strict=False))
        except ValueError:
            values.add(v)
    return values, nets


def _under(host: str, sites) -> str:
    return next((d for d in sites if host == d or host.endswith("." + d)), "")


def build(case, register: dict, known_good=None, own_domain: str = "") -> dict:
    """What to block, what to hold for review and why, and what to search for."""
    good, good_nets = _good_list(known_good)
    live = [f for f in register["items"] if not f["set_aside"] and f["level"] == "finding"]
    said = {f["id"]: "\n".join([f["statement"], *f["evidence"]]).lower() for f in live}
    ours = {ip for h in case.campaign["hosts"] for ip in h["ips"]}
    near = {_net(ip) for ip in ours if ":" not in ip or not ip.startswith("fe80")}
    domains = {d.lower() for d in [own_domain, *[str((ev.host_meta or {}).get("domain") or "") for ev in case.evidence.values()]] if d and "." in d}
    files = _files(case)
    tools = {str(t.get("path") or "").lower() for ev in case.evidence.values() for t in attacker_toolkit(ev)["items"]}

    # programs with more against them than a folder where installers work too: the first path of a line is the one that acted
    acted = {m.group(0).lower() for f in live if set(f["techniques"]) & _ACTS for e in f["evidence"] if (m := _FILE.search(e))} | {str(f.get("path") or "").lower() for f in live if f.get("group") in ("lsass", "memory") and f.get("path")}
    here = {h: {str(p).lower() for p in _paths(ev) if any(x in str(p).lower() for x in SUSPICIOUS_PATHS)} for h, ev in case.evidence.items()}
    # C:\Users\Public is a place too. A program there counts when a record of another kind names it as well
    more_said = "\n".join(said[f["id"]] for f in live if f["kind"] not in ("entry", "foothold") and not set(f["techniques"]) <= _PLACE | {"T1071.004", "T1105"})
    bad = lambda p: p in acted and not _ORDINARY.match(p) or "\\users\\public\\" in p and p in more_said or _base(p) in _SYSTEM_NAMES and any(x in p for x in SUSPICIOUS_PATHS)
    sure = {p for ps in here.values() for p in ps if bad(p)} | {p for p in acted if bad(p)}
    # a line that gives a name without its folder counts only where no other program of that name ran from such a folder
    names = {h: {_base(p) for p in ps if p in sure} - {_base(p) for p in ps if p not in sure} for h, ps in here.items()}

    def by_it(f: dict, v: str) -> bool:
        """Did a program with more against it than its folder have to do with this value, in one and the same record?"""
        for e in f["evidence"]:
            low = e.lower()
            if _names(low, v):
                whole = {m.group(0) for m in _FILE.finditer(low)}
                if whole & sure or not whole and any(_names(low, n) for h in f["hosts"] for n in names.get(h, ())):
                    return True
        return False

    seeds = [dict(s) for s in seed_indicators(case, None, True)]
    have = {s["value"].lower() for s in seeds}

    def seed(value: str, kind: str, origin: str) -> None:
        if value and value.lower() not in have:
            have.add(value.lower())
            seeds.append({"value": value, "type": kind, "origins": [origin]})
    for host, ev in sorted(case.evidence.items()):          # a site that a finding names: the record has the name, the finding cites the record
        for r in ev.sysmon:
            q = str(r.get("query_name") or "").strip(".")
            if r.get("event_id") == 22 and any("T1071.004" in f["techniques"] and host in f["hosts"] and _names(said[f["id"]], q) for f in live):
                seed(q, "domain", f"analysis of {host}: name lookup of a suspect program")
    named = {}                                              # every program file that a finding names, outside Windows' and the programs' own folders
    for f in live:
        for m in _NAMED.finditer("\n".join([f["statement"], *f["evidence"]])):
            if not _ORDINARY.match(m.group(0)):
                named.setdefault(m.group(0).lower(), (m.group(0), f["id"]))
    for low, (p, fid) in sorted(named.items()):
        seed(p, "path", f"named in {fid}")
    for h, rows in sorted(files.items()):
        if any(r["path"].lower() in named for r in rows):
            seed(h.upper(), classify(h), "hash of " + next(r["path"] for r in rows if r["path"].lower() in named))
    # an address or a site that stands only in the text of a record: never blocked for that, and never left out
    quoted = set()
    for f in live:
        for e in [f["statement"], *f["evidence"]]:
            for v, kind in [*((x, "ipv4") for x in _IP.findall(e)), *((x.rstrip(".,;"), "url") for x in _WEB.findall(e)), *((x, "domain") for x in _SITE.findall(e) if classify(x) == "domain")]:
                if v.lower() not in have and v not in ours and (kind != "ipv4" or _valid_ip(v) and not v.startswith(("0.", "127."))):
                    seed(v, kind, f"named in {f['id']}")
                    quoted.add(v.lower())
    # names that led to an address, from the lookups that were recorded
    led = [(str(r.get("query_name") or ""), str(r.get("query_results") or "")) for ev in case.evidence.values() for r in ev.sysmon if r.get("event_id") == 22]

    def address(v: str, tied: list[dict]) -> tuple[list[str], list[dict]]:
        try:
            a = ipaddress.ip_address(v)
        except ValueError:
            return ["it is not a valid address"], []
        why = []
        tied = [f for f in tied if set(f["techniques"]) & {"T1071.001", "T1071.004", "T1105", "T1059.001"} or f["kind"] == "transfer"]
        if any(a in n for n in _NOT_OUTSIDE if n.version == a.version):
            why.append("it is not an address on the internet")
        elif v in ours or _net(str(a)) in near:
            why.append("a machine of this case has an address in the same network")
        if any(a in n for n in good_nets if n.version == a.version):
            why.append("it is on your list of known good things")
        if str(a) in _RESOLVERS:
            why.append("it is a public name server that many depend on")
        if sites := sorted({q for q, r in led if _names(r.lower(), v) and _shared(q)}):
            why.append(f"it was the answer for {', '.join(sites[:3])}, a service that many share")
        if not tied:
            why.append("no finding names it as the attacker's address")
        elif not any(f["kind"] == "transfer" or by_it(f, v) for f in tied):
            why.append("the only thing against the program that was connected to it is its folder")
        return why, tied

    block, hold, search, fetched = [], [], [], []

    def put(s: dict, kind: str, why: list[str], tied: list[dict]) -> None:
        row = {"value": s["value"], "type": kind, "origins": s["origins"], "findings": [f["id"] for f in tied], "hosts": sorted({h for f in tied for h in f["hosts"]}), "first": min((f["ts"] for f in tied if f["ts"]), default="")}
        (hold if why else block).append({**row, **({"held": why} if why else {})})
    for s in seeds:
        v, low, kind = s["value"], s["value"].lower(), s["type"] if s["type"] in ("domain", "path", "account", "url") else classify(s["value"])
        tied = [f for f in live if _names(said[f["id"]], v)]
        why: list[str] = ["it only stands in the text of a record: look at what it is"] if low in quoted else []
        if kind not in ("ipv4", "ipv6", "domain", "url", *_HASH):
            search.append({"value": v, "type": kind, "origins": s["origins"], "findings": [f["id"] for f in tied]})
            continue
        if low in good:
            why.append("it is on your list of known good things")
        if kind in ("ipv4", "ipv6"):
            more, tied = address(v, tied)
            why += more
        elif kind in ("domain", "url"):
            try:
                host = (urlsplit(v).hostname or "") if kind == "url" else low
            except ValueError:
                host = ""
            if not host or re.search(r"[\s\"'<>`,;|\\]", v) or not v.isascii() or not v.isprintable():
                why.append("it is not written in a form that a block list can take")
            elif classify(host) in ("ipv4", "ipv6"):
                a = ipaddress.ip_address(host) if _valid_ip(host) else None
                if a is None or any(a in n for n in [*_NOT_OUTSIDE, *good_nets] if n.version == a.version) or _net(host) in near:
                    why.append("its address is inside a network, known to be good, or not valid")
            elif "." not in host:
                why.append("it is a name inside a network, not one on the internet")
            elif _shared(host):
                why.append(f"{_shared(host)} is a service that many share. Block this exact address at the proxy at most, never the site")
            elif _under(host, domains):
                why.append("it is a name of the customer's own domain")
            elif _under(host, good) and not why:
                why.append("its site is on your list of known good things")
            if not tied:
                why.append("no finding names it")
            elif kind == "domain" and not any(by_it(f, v) for f in tied):
                why.append("the only thing against the program that asked for it is its folder")
            elif kind == "url":
                # what was downloaded in a browser is the attacker's only when it is one of the suspect programs
                rows = [b for ev in case.evidence.values() for b in ev.browser if b.get("url") == v]
                if rows and not any(_base(str(b.get("target_path") or "")) in {_base(p) for p in sure} for b in rows):
                    why.append("the file that came from it is not one of the suspect programs")
                elif not rows and not why:
                    fetched.append((s, host, tied))         # settled below, when it is known what else came from that site
                    continue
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
            if odd := sorted(p for p in paths if _ORDINARY.match(p)):
                why.append(f"the same file also lies in an ordinary place: {odd[0]}")
            tied = tied or [f for f in live if any(p in said[f["id"]] for p in paths)]
            if not tied or not paths & sure:
                why.append("nothing but its folder, or how it is started, speaks against the file")
        put(s, kind, why, tied)
    sites = {(urlsplit(x["value"]).hostname or "") if x["type"] == "url" else x["value"].lower() for x in block if x["type"] in ("url", "domain", "ipv4", "ipv6")}
    for s, host, tied in fetched:
        put(s, "url", [] if host in sites else ["only the command that fetched it names it. Administrators fetch scripts this way too: look at what it is"], tied)
    return {"case_id": case.campaign["case_id"], "block": block, "hold": hold, "search": search, "limit": LIMIT}


def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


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
