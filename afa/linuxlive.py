"""What AFA's own Linux collector brings (collector/afa-collect-linux.sh, plan v3.4): its stream, and the running host in it.

The stream is text. A section begins with "S <encoding> <name>", each of its lines stands behind a "|", and "E <state> <detail>"
ends it. So nothing that was read from the host can look like the stream's own lines. "Z <number>" is the last line: a stream
without it was cut off, and that is said. The files in it go through afa/linux.py like those of a UAC collection.

From the running host (proc(5)): processes with their program, parent, account and start; sockets with their process; loaded
modules, from two lists. Everything is a LEAD or a plain fact. An update replaces the file of a running service every week, and
a container's own programs run from memory, so what is ordinary is counted and said, and never called clean.

A module in the kernel, or a library that is loaded into every program, can hide what it wants from all of this.
"""

from __future__ import annotations

import base64
import binascii
import io
import re
import struct
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path

from .findings import item

MAGIC = b"AFA-LINUX 1 "
MAX_LINE, MAX_SECTIONS, SHOWN = 1 << 20, 200_000, 500
LIMIT = "What the kernel itself hides, or a library that is loaded into every program, cannot be seen from the running host."
_ODD = re.compile(r"/(?:tmp|var/tmp|dev/shm)/|/\.[^/]{1,200}/[^/]*$")
_STATES = {"01": "open", "02": "being opened", "0A": "listening"}


def is_stream(path) -> bool:
    try:
        with Path(path).open("rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def sections(path, notes: list[str]):
    with Path(path).open("rb") as f:
        yield from sections_of(f, notes)


def sections_of(f, notes: list[str]):
    """(name, state, detail, bytes) of every section. What was read before a stream breaks off is kept, and the break is said."""
    name = code = ""
    held: list[bytes] = []
    seen, odd, ended = 0, 0, False

    def data() -> bytes:
        if code == "base64":
            return base64.b64decode(b"".join(held), validate=True)
        if code == "hex":
            return binascii.unhexlify(b"".join(b"".join(x.split()) for x in held))
        return b"".join(x + b"\n" for x in held)
    f = io.BytesIO(f) if isinstance(f, bytes) else f
    f.readline(200)
    while raw := f.readline(MAX_LINE):
        line = raw.rstrip(b"\r\n")
        if line[:1] == b"|" and name:
            held.append(line[1:])
        elif line[:2] == b"S " and not name and seen < MAX_SECTIONS:
            code, _, name = line[2:].decode("utf-8", "replace").partition(" ")
            held, seen = [], seen + 1
        elif line[:2] == b"E " and name:
            state, _, detail = line[2:].decode("utf-8", "replace").partition(" ")
            try:
                yield name, state, detail, data()
            except (binascii.Error, ValueError):
                notes.append(f"{_plain(name)} is damaged in the collection and was not used.")
            name = ""
        elif m := re.fullmatch(rb"Z (\d{1,9})", line):
            ended = int(m[1]) == seen and not name
        elif line:
            odd += 1
    if odd:
        notes.append(f"{odd:,} line(s) of the collection are in no form that is read here.")
    if not ended:
        notes.append("The collection ends before its last line, so it was cut off or changed. What is missing after that is not known.")


def _plain(v: str, most: int = 300) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(v)[:most])


def _socket(text: str) -> tuple[str, int]:
    """An address of /proc/net/tcp or tcp6: hexadecimal, each 32-bit word in the machine's byte order (little on x86-64 and arm64)."""
    a, _, p = text.partition(":")
    raw = binascii.unhexlify(a)
    if len(raw) == 4:
        ip = IPv4Address(raw[::-1])
    else:
        ip = IPv6Address(b"".join(struct.pack("<I", x) for x in struct.unpack(">4I", raw)))
        ip = ip.ipv4_mapped or ip
    return str(ip), int(p, 16)


def _number(v: str) -> bool:
    return bool(re.fullmatch(r"[0-9]{1,14}", v))


def _processes(text: str) -> list[dict]:
    out, p = [], None
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        if key == "P" and _number(value):
            p = {"pid": int(value), "ppid": 0, "name": "", "exe": "", "cmd": "", "uid": "", "env": [], "sockets": [], "ticks": 0}
            out.append(p)
        elif p is None:
            continue
        elif key == "stat":             # the name may hold a bracket: it ends at the last one
            head, _, tail = value.rpartition(")")
            rest = tail.split()
            p["name"] = _plain(head.partition("(")[2], 64)
            if len(rest) > 19 and _number(rest[1]) and _number(rest[19]):
                p["ppid"], p["ticks"] = int(rest[1]), int(rest[19])
        elif key in ("exe", "cmd", "uid"):
            p[key] = value.strip()
        elif key == "env" and len(p["env"]) < 5:
            p["env"].append(value)
        elif key == "sockets":
            p["sockets"] = value.split()[:20000]
    return out


def _own(procs: list[dict], me: int) -> set[int]:
    """The collector itself, and what it had started."""
    own, more = {me}, True
    while more:
        new = {p["pid"] for p in procs if p["ppid"] in own} - own
        own, more = own | new, bool(new)
    return own if me else set()


def read(given: dict[str, tuple[str, str, bytes]], show) -> dict:
    """`given`: the live sections by name, each (state, detail, bytes). `show` prints a command without what may be a secret (linux._show)."""
    text = {k: v[2].decode("utf-8", "replace") for k, v in given.items() if k != "utmp"}
    about = dict(x.partition(" ")[::2] for x in text.get("host", "").splitlines())
    num = lambda k: int(v) if (v := about.get(k, "").split(".")[0].split(" ")[0]) and _number(v) else 0     # noqa: E731
    procs = _processes(text.get("processes", ""))
    own = _own(procs, num("self"))
    procs = [p for p in procs if p["pid"] not in own]
    begun = num("now") - num("uptime") if num("now") and num("uptime") else 0
    from .linux import _epoch
    for p in procs:
        p["started"] = _epoch(begun + p["ticks"] // (num("ticks") or 100)) if begun and p["ticks"] else ""
    leads, facts, notes = [], [], []

    def who(p):
        return f"{p['name'] or 'a process without a name'} ({p['pid']}), account {p['uid'] or '?'}" + (f", started {p['started']}" if p["started"] else "")

    def lead(kind, p, statement, caveat, needs):
        leads.append(item(kind, "", "lead", p["started"], statement, [f"{who(p)}: {show(p['cmd']) or 'no command line'} [/proc/{p['pid']}]"], caveat, needs))
    replaced = 0
    for p in procs:
        exe, gone = p["exe"].removesuffix(" (deleted)"), p["exe"].endswith(" (deleted)")
        if exe.startswith("/memfd:"):
            lead("runs from memory", p, f"{who(p)} runs from memory only: its program has no file ({_plain(exe[7:], 60) or 'no name'})", "Container runtimes and some installers do this too.", ["what started it", "the program itself, while it still runs"])
        elif _ODD.search(exe):
            lead("odd place", p, f"{who(p)} runs from {show(exe)}" + (", and that file was deleted" if gone else ""), "Installers and build tools run from such folders too.", ["what the program is, and who put it there"])
        elif gone:
            replaced += 1
        for e in p["env"]:
            name, _, value = e.partition("=")
            if value and (_ODD.search(value) or name in ("LD_PRELOAD", "LD_AUDIT")):
                lead("library forced into a program", p, f"{who(p)} was started with {name}={show(value)}", "Monitoring tools, sandboxes and some language runtimes set it too.", ["what the library is, and who set it"])
    if replaced:
        facts.append(f"{replaced} program(s) run from a file that was replaced or removed since they started, as after an update without a restart.")
    # connections, with the process that holds them
    holder = {s: p for p in procs for s in p["sockets"]}
    links, bad = [], 0
    for t in ("tcp", "tcp6", "udp", "udp6"):
        for line in text.get(t, "").splitlines()[1:]:
            f = line.split()
            try:
                (a, ap), (b, bp) = _socket(f[1]), _socket(f[2])
                state, inode = f[3], f[9]
            except (IndexError, ValueError, binascii.Error, struct.error):
                bad += 1
                continue
            p = holder.get(inode)
            if t.startswith("udp") and not bp or state not in _STATES and t.startswith("tcp"):
                continue
            links.append({"kind": t[:3], "local": f"{a}:{ap}", "remote": f"{b}:{bp}" if bp else "", "state": _STATES.get(state, "open"), "process": p["name"] if p else "", "pid": p["pid"] if p else 0, "uid": f[7],
                          "outside": bool(bp) and ip_address(b).is_global, "program": show(p["exe"].removesuffix(" (deleted)")) if p else ""})
    links.sort(key=lambda x: (x["state"] != "open", not x["outside"], x["process"], x["local"]))
    if bad:
        notes.append(f"{bad} line(s) about connections could not be read.")
    if lost := sum(not x["pid"] for x in links):
        notes.append(f"The process of {lost} connection(s) is not known: it ended, belongs to the kernel, or did not show its files.")
    # two lists of the loaded modules
    first, second = ({x.split()[0] for x in text.get(k, "").splitlines() if x.split()} for k in ("modules", "sysmodules"))
    if given.get("modules", ("",))[0] == given.get("sysmodules", ("",))[0] == "read" and first and second:
        for m, where, other in [(m, "/proc/modules", "/sys/module") for m in sorted(first - second)] + [(m, "/sys/module", "/proc/modules") for m in sorted(second - first)]:
            leads.append(item("lists disagree", "", "lead", "", f"The kernel module {_plain(m, 80)} is in {where} and not in {other}", [f"{_plain(m, 80)} [{where}]"], "A module that is loaded or removed at that moment is in one of them only.", ["the same two lists once more"]))
        facts.append(f"{len(first)} kernel module(s), read from two lists.")
    for k, (state, detail, _) in given.items():
        if state in ("denied", "partial"):
            notes.append(f"{_plain(k)} was read only in part: {_plain(detail) or state}. Nothing found there is not a clean result.")
    if num("odd_names"):
        notes.append(f"{num('odd_names')} file(s) with a line break in their name were left out.")
    end = dict(x.partition(" ")[::2] for x in text.get("end", "").splitlines())
    if end.get("odd_names", "0") not in ("0", ""):
        notes.append(f"{_plain(end['odd_names'], 9)} file(s) with a line break in their name were not read. Nobody names a file like that by accident.")
    if end.get("older_logs", "0").strip() not in ("0", ""):
        notes.append(f"{_plain(end['older_logs'].strip(), 9)} older log file(s) lie on the host and were not collected, because they are from before the {_plain(about.get('days', '?'), 5)} days that were asked for.")
    suid = [x for x in text.get("suid", "").splitlines() if _ODD.search(x)]
    for x in suid[:20]:
        leads.append(item("runs as its owner", "", "lead", "", f"{show(x)} runs with its owner's rights, whoever starts it", [f"{show(x)} [SUID]"], "Few programs need that, and none in such a folder.", ["who set it, and when"]))
    return {"at": _plain(about.get("at", ""), 40), "system": _plain(about.get("system", ""), 200), "release": _plain(about.get("release", "").strip('"'), 200), "processes": len(procs), "leads": leads, "facts": facts, "notes": [*notes, LIMIT],
            "connections": links[:SHOWN], "connection_count": len(links), "running": [{"pid": p["pid"], "ppid": p["ppid"], "name": p["name"], "uid": p["uid"], "started": p["started"], "program": show(p["exe"].removesuffix(" (deleted)")), "command": show(p["cmd"])} for p in procs[:SHOWN * 4]]}


def lines(v: dict) -> list[str]:
    """The running host in plain lines, for the terminal and the planner."""
    out = [f"running at {v['at'] or 'a time not recorded'}: {v['processes']} process(es), {v['connection_count']} connection(s) and open ports" + (f"; {v['release']}, {v['system']}" if v["release"] or v["system"] else "")]
    out += [f"connection: {x['process'] or 'a process not known'} ({x['pid'] or '?'}) {x['program']} {x['local']} to {x['remote']}".replace("  ", " ") for x in v["connections"] if x["state"] == "open" and x["outside"]][:20]
    out += [f"listening: {x['process'] or 'a process not known'} ({x['pid'] or '?'}) on {x['local']}" for x in v["connections"] if x["state"] == "listening"][:20]
    return out + v["facts"]
