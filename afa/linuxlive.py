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
from collections import defaultdict
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path

from . import linuxhost, linuxmem, timeutil
from .findings import item

MAGIC = b"AFA-LINUX 1 "
MAC = b"AFA-MACOS 1 "                     # the same form, from afa-collect-macos.sh (afa/macos.py)
MAX_LINE, MAX_SECTIONS, SHOWN = 1 << 20, 20_000, 500
MAX_SECTION, MAX_ALL = 400 << 20, 2 << 30          # bytes of the text of one section, and of all together
LIMIT = "What the kernel itself hides, or a library that is loaded into every program, cannot be seen from the running host."
_ODD = re.compile(r"(?:^|[:\s])/(?:tmp|var/tmp|dev/shm)/|/\.[^/:]{1,200}/[^/:]*(?:$|:)")
_STATES = {"01": "open", "02": "being opened", "0A": "listening"}


def is_stream(path) -> bool:
    try:
        with Path(path).open("rb") as f:
            return f.read(len(MAGIC)) in (MAGIC, MAC)
    except OSError:
        return False


def from_a_mac(path) -> bool:
    try:
        with Path(path).open("rb") as f:
            return f.read(len(MAC)) == MAC
    except OSError:
        return False


def sections(path, notes: list[str]):
    with Path(path).open("rb") as f:
        yield from sections_of(f, notes)


def sections_of(f, notes: list[str]):
    """(name, state, detail, bytes) of every section. What was read before a stream breaks off is kept, and the break is said."""
    name = code = ""
    held, full = bytearray(), False
    seen, odd, ended, size, long = 0, 0, False, 0, 0

    def data() -> bytes:
        if code == "base64":
            return base64.b64decode(bytes(held), validate=True)
        if code == "hex":
            return bytes.fromhex(held.decode("ascii"))
        return bytes(held)
    f = io.BytesIO(f) if isinstance(f, bytes) else f
    f.readline(200)
    while raw := f.readline(MAX_LINE):
        if len(raw) == MAX_LINE and not raw.endswith(b"\n"):      # the rest of a long line is no line of its own: it stands behind no "|"
            long += 1
            while (more := f.readline(MAX_LINE)) and not more.endswith(b"\n"):
                pass
        line = raw.rstrip(b"\r\n")
        if line[:1] == b"|" and name:
            if len(held) < MAX_SECTION:
                held += line[1:] + (b"\n" if code == "text" else b"")
            else:
                full = True
        elif line[:2] == b"S " and not name:
            if seen == MAX_SECTIONS:
                notes.append(f"The collection has more than {MAX_SECTIONS:,} parts. What comes after that was not read.")
                return
            code, _, name = line[2:].decode("utf-8", "replace").partition(" ")
            held, full, seen = bytearray(), False, seen + 1
        elif line[:2] == b"E " and name:
            state, _, detail = line[2:].decode("utf-8", "replace").partition(" ")
            if full:
                state, detail = "partial", "it is larger than what is read here"
            size += len(held)
            if size > MAX_ALL:
                notes.append(f"The collection holds more than {MAX_ALL >> 20:,} MB. What comes after {_plain(name)} was not read.")
                return
            try:
                yield name, state, detail, data()
            except (binascii.Error, ValueError):
                notes.append(f"{_plain(name)} is damaged in the collection and was not used.")
            name = ""
        elif m := re.fullmatch(rb"Z ([0-9]{1,9})", line):
            ended = int(m[1]) == seen and not name
        elif line[:2] == b"W " and ended:                # written by AFA on the workstation, behind the host's last line. See clock_of
            pass
        elif line:
            odd += 1
    if long:
        notes.append(f"{long:,} line(s) of the collection are longer than {MAX_LINE:,} characters. Only the start of those was read.")
    if odd:
        notes.append(f"{odd:,} line(s) of the collection are in no form that is read here.")
    if not ended:
        notes.append("The collection ends before its last line, so it was cut off or changed. What is missing after that is not known.")


def clock_of(path) -> dict:
    """How far the host's clock was from the workstation's, when AFA collected it over SSH: {measured, offset, tolerance, at}. It is the file's last line, and nothing else counts."""
    try:
        with Path(path).open("rb") as f:
            f.seek(max(0, Path(path).stat().st_size - 200))
            m = re.search(rb"\nZ [0-9]{1,9}\r?\nW clock (-?[0-9]{1,10}) ([0-9]{1,3}) (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\n$", f.read())
    except OSError:
        m = None
    return {"measured": True, "offset": int(m[1]), "tolerance": int(m[2]), "at": m[3].decode()} if m else {"measured": False, "offset": 0, "tolerance": 0, "at": ""}


def _rows(text: str) -> list[str]:
    """Lines that end in a line feed and nowhere else: str.splitlines() also breaks at characters that a program can put into its own name."""
    return text.split("\n")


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
    out, p, had = [], None, set()
    for line in _rows(text):
        key, _, value = line.partition(" ")
        if key == "P" and _number(value):
            p, had = {"pid": int(value), "ppid": 0, "name": "", "exe": "", "there": "", "cmd": "", "uid": "", "box": "", "env": [], "sockets": [], "ticks": 0}, set()
            out.append(p)
        elif p is None:
            continue
        elif key == "env" and len(p["env"]) < 5:
            p["env"].append(value)
        elif key == "sockets" and len(p["sockets"]) < 50_000:
            p["sockets"] += value.split()
        elif key in had:
            continue
        elif key == "stat":             # the name may hold a bracket: it ends at the last one
            head, _, tail = value.rpartition(")")
            rest = tail.split()
            p["name"] = _plain(head.partition("(")[2], 64)
            if len(rest) > 19 and _number(rest[1]) and _number(rest[19]):
                p["ppid"], p["ticks"] = int(rest[1]), int(rest[19])
        elif key in ("exe", "cmd", "uid", "there", "box"):
            p[key] = value.strip()
        had.add(key)
    return out


def _own(procs: list[dict], me: int) -> set[int]:
    """The collector itself, and what it had started."""
    below, own, todo = defaultdict(list), set(), [me] if me else []
    for p in procs:
        below[p["ppid"]].append(p["pid"])
    while todo:
        if (n := todo.pop()) not in own:
            own.add(n)
            todo += below[n]
    return own


def read(given: dict[str, tuple[str, str, bytes]], show, ahead: int = 0) -> dict:
    """`given`: the live sections by name, each (state, detail, bytes). `ahead`: by how many seconds the host's times are corrected. `show` prints a command without what may be a secret (linux._show)."""
    text = {k: v[2].decode("utf-8", "replace") for k, v in given.items()}
    about = dict(x.partition(" ")[::2] for x in _rows(text.get("host", "")))
    num = lambda k: int(v) if (v := about.get(k, "").split(".")[0].split(" ")[0]) and _number(v) else 0     # noqa: E731
    procs = _processes(text.get("processes", ""))
    own = _own(procs, num("self"))
    procs = [p for p in procs if p["pid"] not in own]
    begun = num("now") - num("uptime") - ahead if num("now") and num("uptime") else 0
    from .linux import _epoch
    for p in procs:
        p["started"] = _epoch(begun + p["ticks"] // (num("ticks") or 100)) if begun and p["ticks"] else ""
    leads, facts, notes, records, points = [], [], [], [], []
    at = timeutil.shift(v, -ahead) if ahead and timeutil.parse(v := _plain(about.get("at", ""), 40)) else _plain(about.get("at", ""), 40)
    from . import servers

    known = linuxhost.containers(text.get("containers", ""), _plain)
    for c in known.values():
        c["started"] = timeutil.shift(c["started"], -ahead)
    for p in procs:
        p["box"] = _plain(linuxhost.called(p["box"], known), 200)

    def who(p):
        return f"{p['name'] or 'a process without a name'} ({p['pid']}), account {p['uid'] or '?'}" + (f", in the container {p['box']}" if p["box"] else "") + (f", started {p['started']}" if p["started"] else "")

    for p in procs:
        servers.add(records, p["started"], f"{p['exe'].removesuffix(' (deleted)')} {p['cmd']}".strip(), f"/proc/{p['pid']}", True)
    found: dict[tuple, list] = {}             # one lead for a program, however many of its processes run

    def lead(kind, p, what, value, caveat, needs):
        found.setdefault((kind, what, value, p["uid"]), []).append((p, caveat, needs))        # by what it really is; masked only when it is shown
    replaced = 0
    for p in procs:
        exe, gone = p["exe"].removesuffix(" (deleted)"), p["exe"].endswith(" (deleted)")
        if exe.startswith("/memfd:"):
            lead("runs from memory", p, "from memory only, without a file", _plain(exe[7:], 60) or "no name", "Container runtimes and some installers do this too.", ["what started it", "the program itself, while it still runs"])
        elif _ODD.search(exe):
            lead("odd place", p, "from a folder where that is unusual" + (", and that file was deleted" if gone else ""), exe, "Installers and build tools run from such folders too.", ["what the program is, and who put it there"])
        elif gone and p["there"] == "no":
            lead("program removed", p, "from a file that is no longer there", exe, "An update that moved to a new folder, or a container that was replaced, leaves this too.", ["whether a package was updated or removed since it started"])
        elif gone:
            replaced += 1
        for e in p["env"]:
            name, _, value = e.partition("=")
            if value and (_ODD.search(value) or name in ("LD_PRELOAD", "LD_AUDIT")):
                lead("library forced into a program", p, f"with {name} set to", value, "Monitoring tools, memory libraries such as jemalloc, sandboxes and some language runtimes set it too.", ["what the library is, and who set it"])
    for (kind, what, value, uid), same in found.items():
        value = value if kind == "runs from memory" else show(value)
        p, caveat, needs = min(same, key=lambda x: (x[0]["started"] or "9", x[0]["pid"]))
        says = f"{who(p)} runs {what}: {value}" if len(same) == 1 else f"{len(same)} processes of account {uid or '?'} run {what}: {value}. The first is {who(p)}"
        leads.append(item(kind, "", "lead", p["started"], says, [f"{who(q)}: {show(q['cmd']) or 'no command line'} [/proc/{q['pid']}]" for q, _, _ in same[:5]], caveat, needs))
    if replaced:
        facts.append(f"{replaced} program(s) run from a file that was replaced since they started, as after an update without a restart.")
    # connections, with the process that holds them
    holder = {s: p for p in procs for s in p["sockets"]}
    links, bad, ports = [], 0, {}
    for t in ("tcp", "tcp6", "udp", "udp6"):
        for line in _rows(text.get(t, ""))[1:]:
            if not (f := line.split()):
                continue
            try:
                (a, ap), (b, bp) = _socket(f[1]), _socket(f[2])
                state, inode = f[3], f[9]
            except (IndexError, ValueError, binascii.Error, struct.error):
                bad += 1
                continue
            p = holder.get(inode)
            if state == "0A" and t.startswith("tcp") or t.startswith("udp") and not bp:
                ports.setdefault((p["name"] if p else "", t[:3], ap, a in ("127.0.0.1", "::1") or a.startswith("127.")), show(p["exe"].removesuffix(" (deleted)")) if p else "")
            if t.startswith("udp") and not bp or state not in _STATES and t.startswith("tcp"):
                continue
            links.append({"kind": t[:3], "local": f"{a}:{ap}", "remote": f"{b}:{bp}" if bp else "", "state": _STATES.get(state, "open"), "process": p["name"] if p else "", "pid": p["pid"] if p else 0, "uid": f[7],
                          "outside": bool(bp) and servers.outside(b), "program": show(p["exe"].removesuffix(" (deleted)")) if p else ""})
    odd = {p["pid"]: kind for (kind, *_), same in found.items() for p, *_ in same if kind != "library forced into a program"}
    for x in links:
        if x["remote"]:
            servers.add(records, at, f"{x['process'] or 'a process not known'} ({x['pid'] or '?'}) had a connection from {x['local']} to {x['remote']}", f"/proc/net/{x['kind']}")
        if x["outside"] and x["pid"] in odd:
            servers.point(points, x["remote"].rpartition(":")[0], "ipv4" if x["remote"].count(":") == 1 else "ipv6", f"a program there had a connection to it, and that program stood out ({odd[x['pid']]})")
    links.sort(key=lambda x: (x["state"] != "open", not x["outside"], x["process"], x["local"]))
    if bad:
        notes.append(f"{bad} line(s) about connections could not be read.")
    if lost := sum(not x["pid"] for x in links):
        notes.append(f"The process of {lost} connection(s) is not known: it ended, belongs to the kernel, or did not show its files.")
    # two lists of the loaded modules
    first, second = ({x.split()[0] for x in _rows(text.get(k, "")) if x.split()} for k in ("modules", "sysmodules"))
    if given.get("modules", ("",))[0] == given.get("sysmodules", ("",))[0] == "read" and first and second:
        for m, where, other in [(m, "/proc/modules", "/sys/module") for m in sorted(first - second)] + [(m, "/sys/module", "/proc/modules") for m in sorted(second - first)]:
            leads.append(item("lists disagree", "", "lead", "", f"The kernel module {_plain(m, 80)} is in {where} and not in {other}", [f"{_plain(m, 80)} [{where}]"], "A module that is loaded or removed at that moment is in one of them only.", ["the same two lists once more"]))
        facts.append(f"{len(first)} kernel module(s), read from two lists.")
    leads += linuxhost.rights(known)
    facts += linuxhost.seen(known)[0]
    notes += linuxhost.seen(known)[1]
    boxes = sorted({p["box"] for p in procs if p["box"]})
    if boxes:
        facts.append(f"Containers with a running program: {', '.join(boxes[:30])}{f' and {len(boxes) - 30} more' if len(boxes) > 30 else ''}.")
    from .linux import _wtmp
    here, more = linuxhost.sessions(given, _plain, lambda data, notes: _wtmp(data, "/run/utmp", False, notes)) if "sessions" in given else ([], [])          # an older collection has none
    notes += more
    here = [{**x, "since": _epoch(x["since"] - ahead) if isinstance(x["since"], int) else timeutil.shift(x["since"], -ahead) if ahead and x["since"] else x["since"]} for x in here]
    if here:
        facts.append("Logged in at that moment: " + "; ".join(f"{x['user']}{' on ' + x['where'] if x['where'] else ''}{' from ' + x['from'] if x['from'] else ''}{' since ' + x['since'] if x['since'] else ''}" for x in here[:30]) + (f" and {len(here) - 30} more" if len(here) > 30 else "") + ".")
        for x in here:
            servers.add(records, x["since"] or at, f"{x['user']} was logged in on {x['where'] or 'a place not named'} from {x['from'] or 'this host'}", "/run/utmp or systemd's sessions")
    elif "sessions" in given and not more:
        facts.append("No login session was recorded at that moment.")
    if "capture" in given:
        taken = linuxhost.capture(text["capture"], show, _plain)
        facts, notes = [*taken[0], *facts], [*taken[1], *notes]
    held = linuxhost.packages(*(given["packages"][:2] if "packages" in given else ("", "")), text.get("packages", ""), show, _plain)
    leads, facts, notes = [*leads, *held[0]], [*facts, *held[1]], [*notes, *held[2]]
    memory = linuxmem.read(*(given["memory"][:2] if "memory" in given else ("", "")), text.get("memory", ""), procs, own, show, _plain)
    leads += memory["leads"]
    facts += memory["facts"]
    notes += memory["notes"]
    said = {"processes": "The processes", "journal": "The systemd journal", "modules": "The list of kernel modules", "sysmodules": "The second list of kernel modules", "suid": "The search for programs with their owner's rights",
            "tcp": "The TCP connections", "tcp6": "The TCP connections over IPv6", "udp": "The UDP connections", "udp6": "The UDP connections over IPv6", "host": "The host"}
    for k, (state, detail, _) in given.items():
        if k in said and state != "read" and not (k in ("tcp6", "udp6") and state == "absent"):         # a host without IPv6 has no such list
            notes.append(f"{said[k]}: {'not there' if state == 'absent' else 'not read' if state == 'denied' else 'read only in part'}{', ' + _plain(detail) if detail else ''}. Nothing found there is not a clean result.")
        elif k == "suid" and detail:
            notes.append(f"{said[k]} covered {_plain(detail)}.")
    if lost := [v for k, v in said.items() if k not in given and k not in ("tcp6", "udp6")]:
        notes.append(f"Not in the collection: {'; '.join(lost)}. Nothing is said about what they would show.")
    if given.get("journal", ("",))[0] in ("read", "partial") and "journal" in about:
        notes.append("This host keeps its journal in memory only, so it begins at the last start of the machine.")
    if "find" in about:
        notes.append("This host has no program called find. The script went through the folders itself" + (", and took the login logs whatever their age." if "ages" not in about["find"] else "."))
    if about.get("logins") == "messages":           # from collector 1.2 and older
        notes.append("This host writes its logins to /var/log/messages, which that version of the collector did not bring. Only the journal, wtmp and btmp say who logged in here.")
    if odd := sum(int(x.removeprefix("//odd ")) for k in ("odd", "suid") for x in _rows(text.get(k, "")) if _number(x.removeprefix("//odd "))):
        notes.append(f"{odd} file(s) with a line break in their name were not read. Nobody names a file like that by accident.")
    if more := [x for x in _rows(text.get("more", "")) if x]:
        notes.append(f"More than 100 unit files lie in a home folder, and only the first 100 were read: {_plain(', '.join(more))}. No ordinary account has that many.")
    end = dict(x.partition(" ")[::2] for x in _rows(text.get("end", "")))
    if end.get("older_logs", "0").strip() not in ("0", ""):
        notes.append(f"{_plain(end['older_logs'].strip(), 9)} older log file(s) lie on the host and were not collected, because they are from before the {_plain(about.get('days', '?'), 5)} days that were asked for.")
    suid = [x for x in _rows(text.get("suid", "")) if _ODD.search(x)]
    for x in suid[:20]:
        leads.append(item("runs as its owner", "", "lead", "", f"{show(x)} runs with its owner's rights, whoever starts it", [f"{show(x)} [SUID]"], "Few programs need that, and none in such a folder.", ["who set it, and when"]))
    outside = [p for p in procs if not p["box"] and p["exe"]]          # what runs in a container belongs to that container
    root = about.get("uid", "0") == "0"
    state = lambda *k: next((f"{given[x][1] or given[x][0]}" if x in given else "that collection does not hold it" for x in k if x not in given or given[x][0] != "read"), "" if root else "it was collected without root")          # noqa: E731
    lists = {"program": (state("processes"), sorted({(p["exe"].removesuffix(" (deleted)"), "", f"/proc/{p['pid']}") for p in outside})),
             "port": (state("processes", "tcp", "udp"), [(f"{n or 'a process not known'} on {k} {port}", "for this machine only" if own_ else "open to other machines", exe) for (n, k, port, own_), exe in ports.items()]),
             "package": (state("installed"), [(x, "", "the list of packages") for x in sorted(set(_rows(text.get("installed", "")))) if x])}
    return {"lists": lists, "records": records, "points": points, "at": at, "memory": memory["asked"], "sessions": here, "containers": [{"id": n[:12], **c} for n, c in known.items()][:SHOWN], "system": _plain(about.get("system", ""), 200), "release": _plain(about.get("release", "").strip('"'), 200), "stood_out": sorted({p["uid"] for (kind, *_), same in found.items() if kind in ("odd place", "runs from memory") for p, *_ in same if p["uid"] and not p["box"]}), "processes": len(procs), "leads": leads, "facts": facts, "notes": [*notes, LIMIT],
            "connections": links[:SHOWN], "connection_count": len(links), "running": [{"pid": p["pid"], "ppid": p["ppid"], "name": p["name"], "uid": p["uid"], "box": p["box"], "started": p["started"], "program": show(p["exe"].removesuffix(" (deleted)")), "command": show(p["cmd"])} for p in procs[:SHOWN * 4]]}


def lines(v: dict) -> list[str]:
    """The running host in plain lines, for the terminal and the planner."""
    out = [f"running at {v['at'] or 'a time not recorded'}: {v['processes']} process(es), {v['connection_count']} connection(s) and open ports" + (f"; {v['release']}, {v['system']}" if v["release"] or v["system"] else "")]
    out += [f"connection: {x['process'] or 'a process not known'} ({x['pid'] or '?'}) {x['program']} {x['local']} to {x['remote']}".replace("  ", " ") for x in v["connections"] if x["state"] == "open" and x["outside"]][:20]
    out += [f"listening: {x['process'] or 'a process not known'} ({x['pid'] or '?'}) on {x['local']}" for x in v["connections"] if x["state"] == "listening"][:20]
    return out + v["facts"]
