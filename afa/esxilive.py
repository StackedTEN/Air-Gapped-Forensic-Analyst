"""What AFA's own ESXi collector brings (collector/afa-collect-esxi.sh, plan v3.5): the host's own lists, and its logs as one archive.

The lists are esxcli's and vim-cmd's answers (Broadcom, ESXCLI reference). The logs behind them go through afa/esxi.py like any
other copy of them. Everything here is a LEAD or a plain fact: a community driver has no signature either, and a virtual
machine that was just registered can be in one list only. Whoever has root on the host can make these commands answer
what he wants.
"""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path

from . import linuxlive, servers
from .findings import item

MAGIC = b"AFA-ESXI 1 "
MAX_HEAD = 64 << 20                                 # bytes of all the lists together
SHOWN = 500
END = re.compile(rb"\nAFA-END ([01])\r?\n?$")
LIMIT = "Whoever has root on an ESXi host can change what its commands answer. A program that hides from them is not seen here."
OWN = {"root", "dcui", "vpxuser"}                   # accounts that ESXi or vCenter Server makes itself
_ODD = re.compile(r"^(?:/bin/|/usr/bin/)?(?:sh |python\S{0,8} |nohup |busybox )?\s{0,3}/(?:tmp|var/tmp|vmfs/volumes|scratch|store|locker|productLocker)/")
_SAID = {"process": "The programs that run", "connections": "The connections", "running": "The running virtual machines", "machines": "The registered virtual machines", "signatures": "The check of the packages' signatures",
         "accounts": "The accounts", "firewall": "The firewall's state", "syslog": "Where the logs are kept"}


def is_stream(path) -> bool:
    try:
        with Path(path).open("rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def parts(path) -> tuple[bytes, int, int, str]:
    """(the lists, where the archive begins, where it ends, what is wrong with it)."""
    p, head = Path(path), bytearray()
    size = p.stat().st_size
    with p.open("rb") as f:
        while line := f.readline(1 << 20):
            if line.rstrip(b"\r\n") == b"T":
                begin = f.tell()
                break
            head += line
            if len(head) > MAX_HEAD:
                return bytes(head), size, size, "The host's lists are larger than what is read here."
        else:
            return bytes(head), size, size, "The collection ends before the logs, so it was cut off. No log is in it."
        f.seek(max(begin, size - 64))
        tail = f.read()
    m = END.search(tail)
    if not m:
        return bytes(head), begin, size, "The collection ends before its last line, so it was cut off or changed. What is missing after that is not known."
    return bytes(head), begin, size - (len(tail) - m.start()), "The host said that it could not read every log to its end." if m[1] == b"1" else ""


class Part(io.RawIOBase):
    """The archive inside the file, as a file of its own."""

    def __init__(self, path):
        _, self.a, self.b, self.wrong = parts(path)
        self.f = Path(path).open("rb")
        self.f.seek(self.a)

    def readable(self):
        return True

    def readinto(self, b):
        n = self.f.readinto(memoryview(b)[:max(0, min(len(b), self.b - self.f.tell()))])
        return n or 0

    def close(self):
        self.f.close()
        super().close()

    @property
    def empty(self) -> bool:
        return self.b - self.a < 512


def _table(text: str) -> list[dict]:
    """esxcli's CSV. Its headings differ a little between releases, so they are compared without spaces and case."""
    rows = [r for r in csv.reader(io.StringIO(text)) if r]
    keys = [re.sub(r"\W", "", k).lower() for k in rows[0]] if rows else []
    return [dict(zip(keys, (linuxlive._plain(v, 1000) for v in r))) for r in rows[1:20_000]]


def _fields(text: str) -> dict:
    """esxcli's "Name: value" lines."""
    return {re.sub(r"\W", "", k).lower(): linuxlive._plain(v.strip()) for k, _, v in (x.partition(":") for x in text.splitlines()) if v}


def _pick(row: dict, *names: str) -> str:
    return next((row[n] for n in names if row.get(n)), "")


def _address(v: str) -> tuple[str, str]:
    ip, _, port = v.strip().rpartition(":")
    return ip.strip("[]"), port


def read(path) -> dict:
    """{name, live, leads, keys, notes, records, points}: what the host said about itself."""
    from .esxi import _safe
    from .esxi import signs
    notes: list[str] = []
    head, _, _, wrong = parts(path)
    given = {name: (state, detail, data.decode("utf-8", "replace")) for name, state, detail, data in linuxlive.sections_of(head, notes)}
    if wrong:
        notes.append(wrong)
    text = lambda k: given.get(f"live:{k}", ("", "", ""))[2]          # noqa: E731
    leads, facts, records, points, keys = [], [], [], [], []
    at, version, host = text("at").strip()[:40], _fields(text("version")), _fields(text("hostname"))

    def lead(kind, says, evidence, caveat, needs):
        leads.append(item(kind, "", "lead", "", says, evidence, caveat, needs))
    # what runs, by ps and by esxcli: (its name, its command) for each world
    odd: dict[str, str] = {}
    programs = {_pick(p, "worldid", "wid", "id", "processid"): (_pick(p, "name", "processname", "worldname"), next((v for k, v in p.items() if "command" in k or "cmd" in k), "")) for p in _table(text("process"))}
    for m in re.finditer(r"^\s{0,8}(\d{1,12})\s+\d{1,12}\s+(\S{1,200})(?:\s+(\S.{0,4000}))?$", text("ps"), re.M):
        if m[1] not in programs or not programs[m[1]][1]:
            programs[m[1]] = (linuxlive._plain(m[2], 200), linuxlive._plain(m[3] or "", 4000).strip())
    programs.pop("", None)
    if programs and not any(c for _, c in programs.values()):
        notes.append("The host listed its programs without their command lines, so where they run from is not known.")
    for pid, (name, line) in programs.items():
        servers.add(records, at, f"{name} {line}".strip(), f"process {pid}", True)
        if _ODD.search(line):
            odd[pid] = _safe(line)
            lead("esxi_odd_place", f"{name or 'a program'} ({pid}) runs from a folder that is not ESXi's own: {_safe(line)}", [f"{_safe(line)} [process {pid}]"], "Tools of a storage or backup vendor run from a datastore too.", ["the file itself and its hash", "who put it there"])
    # connections
    links = []
    for c in _table(text("connections")):
        (a, ap), (b, bp) = _address(_pick(c, "localaddress")), _address(_pick(c, "foreignaddress"))
        state, world, who = _pick(c, "state").lower(), _pick(c, "worldid"), _pick(c, "worldname")
        remote = f"{b}:{bp}" if b and bp not in ("0", "*", "") else ""
        out = bool(remote) and servers.outside(b)
        links.append({"kind": _pick(c, "proto")[:4], "local": f"{a}:{ap}", "remote": remote, "state": "listening" if "listen" in state else "open" if remote else state, "process": who, "pid": world, "uid": "", "outside": out, "program": odd.get(world, "")})
        if remote:
            servers.add(records, at, f"{who or 'a program not known'} ({world or '?'}) had a connection from {a}:{ap} to {remote}", "the list of connections")
        if out and world in odd:
            servers.point(points, b, "ipv4" if ":" not in b else "ipv6", "a program there that runs from an unusual folder had a connection to it")
    links.sort(key=lambda x: (x["state"] != "open", not x["outside"], x["process"], x["local"]))
    # virtual machines: those that run against those that are registered
    running = [m for m in _table(text("running")) if _pick(m, "configfile")]
    known = text("machines")
    if running and given.get("live:machines", ("",))[0] == "read" and "Vmid" in known:
        folder = lambda f: re.sub(r"^/vmfs/volumes/[^/]+/", "", f)          # noqa: E731
        for m in running:
            if folder(_pick(m, "configfile")) not in known:
                name = _pick(m, "displayname", "name")
                lead("esxi_hidden_machine", f"the virtual machine {name or 'without a name'} runs and is not in the host's list of registered machines", [f"{_pick(m, 'configfile')} [running]"],
                     "One that was unregistered or registered at that moment looks the same.", ["who started it", "a copy of its files before it is stopped"])
        facts.append(f"{len(running)} virtual machine(s) run.")
    # packages
    signed = _table(text("signatures"))
    for v in signed:
        result, level = next((x for k, x in v.items() if "verif" in k), ""), _pick(v, "acceptancelevel")
        name = " ".join(x for x in (_pick(v, "name"), _pick(v, "version")) if x)
        servers.add(records, "", f"package {name} of {_pick(v, 'vendor')}, {level}", "the list of packages")
        if result and not re.search(r"succe", result, re.I):
            lead("esxi_package", f"the package {name} of {_pick(v, 'vendor') or 'no vendor'} does not pass the check of its signature: {result}", [f"{name}, {level or 'no level'} [software vib signature verify]"],
                 "Community drivers have none, and an expired certificate of a vendor fails too.", ["when it was installed, and by whom", "the vendor's own hash of it"])
    if signed:
        facts.append(f"{len(signed)} package(s) are installed.")
    if "communitysupported" in re.sub(r"\W", "", text("acceptance")).lower():
        lead("esxi_acceptance", "this host accepts packages without a trusted signature", ["CommunitySupported [software acceptance get]"], "Some drivers need it.", ["when it was set, and by whom"])
    only = next((r for r in _table(text("kernel")) if _pick(r, "name").lower() == "execinstalledonly"), {})
    if only:
        facts.append(f"Programs that were not installed as a package may {'not ' if _pick(only, 'runtime', 'configured').upper() == 'TRUE' else ''}run (execInstalledOnly is {_pick(only, 'runtime', 'configured') or 'not known'}).")
    # accounts and keys
    for a in _table(text("accounts")):
        if (name := _pick(a, "userid", "name")) and name.lower() not in OWN:
            facts.append(f"The local account {name} is not one of ESXi's own.")
            servers.add(records, "", f"local account {name} {_pick(a, 'description')}", "the list of accounts")
    for name, (_, _, body) in given.items():
        if not name.startswith("file:"):
            continue
        src = name[5:]
        for n, line in enumerate(body.splitlines(), 1):
            t = line.strip()
            if not t or t.startswith("#"):
                continue
            if src.endswith("authorized_keys"):
                from .linux import _key_line
                fp, options, _ = _key_line(t)
                if fp:
                    user = m[1] if (m := re.search(r"/keys-([^/]+)/", src)) else ""
                    keys.append({"user": user, "key": fp, "options": options, "source": f"{src} line {n}"})
                    servers.add(records, "", f"the key {fp} opens {user}", f"{src} line {n}")
                    lead("esxi_key", f"a key opens the account {user or 'not named'} over SSH without a password", [f"{fp} [{src} line {n}]"], "Backup and management tools set one too.", ["whose key it is, and when it was put there"])
            elif src == "/etc/passwd":
                f = t.split(":")
                if len(f) >= 7 and f[2] == "0" and f[0] != "root":
                    lead("esxi_full_rights", f"the account {linuxlive._plain(f[0], 64)} has UID 0, the same rights as root", [f"{linuxlive._plain(f[0], 64)} [{src} line {n}]"], "", ["who made it, and when"])
            else:
                command = re.sub(r"^(?:\S+\s+){5}", "", t) if "/cron/" in src else t
                servers.add(records, "", command, f"{src} line {n}", True)
                does = [w for s, w in signs(command) if s not in ("look",)]
                if does or _ODD.search(command):
                    lead("esxi_starts", f"{src} runs by itself and {'; '.join(does) or 'starts something from a folder that is not ESXi’s own'}", [f"{_safe(command)} [{src} line {n}]"], "Vendors put their own lines there too.", ["when the line was written, and by which account"])
                    for value, kind in servers.named_in(_safe(command)):
                        servers.point(points, value, kind, f"named by {src}, which runs by itself")
    wall = _fields(text("firewall"))
    if wall.get("enabled", "").lower() == "false":
        lead("esxi_firewall", "the host's firewall is switched off", ["Enabled: false [network firewall get]"], "Some administrators switch it off on purpose.", ["when, and by whom"])
    kept = _fields(text("syslog"))
    if kept.get("locallogoutputispersistent", "").lower() == "false":
        notes.append("This host keeps its logs in memory only. A restart erases them, so collect before anybody restarts it.")
    if kept.get("remotehost") and kept["remotehost"].lower() not in ("<none>", "none", ""):
        facts.append(f"The host also sends its logs to {kept['remotehost']}. That copy is stronger than its own.")
    for k, what in _SAID.items():
        state = given.get(f"live:{k}", ("", "", ""))[0]
        if state != "read" and not (k == "process" and programs):
            notes.append(f"{what}: {'read only in part' if state else 'not in the collection'}. Nothing found there is not a clean result.")
    addresses = [a for x in _table(text("addresses")) if (a := _pick(x, "ipv4address", "address"))]
    live = {"at": at, "system": "VMware ESXi", "release": " ".join(x for x in (version.get("version"), version.get("build"), version.get("update") and f"update {version['update']}") if x), "processes": len(programs), "leads": [], "facts": facts, "notes": [],
            "connections": links[:SHOWN], "connection_count": len(links), "running": []}
    return {"name": host.get("fullyqualifieddomainname") or host.get("hostname") or "", "live": live, "leads": leads, "keys": keys, "notes": [*notes, LIMIT], "records": records, "points": points, "addresses": addresses}
