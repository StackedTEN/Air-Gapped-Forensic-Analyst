"""What AFA's own macOS collector brings (collector/afa-collect-macos.sh, plan v3.6): the running Mac, and its files in the form that afa/linux.py reads.

A Mac is read beside the Linux hosts: logins over SSH, sudo, typed commands, cron and keys have the same form on both. This
file holds what is Apple's own:

  ps, lsof            processes with their account and start; the program of each by the kernel's own list of mapped files, because
                      a process can write anything into its name (ps(1), lsof(8)); connections with the process that holds them
  codesign            who signed a program that runs or starts by itself, and whether the signature holds and leads to Apple
                      (codesign(1)): anybody can write "Software Signing" into a certificate of his own
  launchd             /Library/LaunchDaemons, /Library/LaunchAgents, ~/Library/LaunchAgents (launchd.plist(5)); Apple's own lie on
                      the sealed system volume and are left out
  sfltool dumpbtm     what macOS 13 and later lists under Login Items, programs that apps bring for themselves included
  log show            the unified log (log(1)): logins over SSH, sudo, screen sharing. macOS itself writes down which program sent
                      a line, so only Apple's own programs count
  last                sessions, on the Mac's own clock. An older macOS gives no year; the weekday settles it
  profiles, xattr     configuration profiles, and the mark on downloaded programs. Those, and the two lists that are collected only when
                      they are asked for, are read in macdata.py
  dscl                accounts, when each was made, and who is an administrator (dscl(1))

Everything is a LEAD or a plain fact, and nothing maps to a technique. Whoever has root on a Mac can give a program any name.
"""

from __future__ import annotations

import json
import plistlib
import posixpath
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from xml.parsers.expat import ExpatError

from . import linuxhost, macdata, servers, timeutil
from .findings import item

UNIFIED = "the unified log"
SESSIONS = "the list of sessions (last)"
DIRECTORY = "the directory of this Mac (dscl)"
LIMITS = ["What a program in the kernel, or one with root's rights, hides from Apple's own tools cannot be seen on the running Mac.",
          "Not read on a Mac: the memory of programs, which Apple protects, mail, messages and browsers."]
_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_DAYS = {d: i for i, d in enumerate("Mon Tue Wed Thu Fri Sat Sun".split())}
_PS = re.compile(r"\s{0,12}(\d{1,10})\s{1,12}(\d{1,10})\s{1,12}(-?\d{1,10})\s{1,12}([A-Z][a-z]{2})\s{1,3}([A-Z][a-z]{2})\s{1,3}(\d{1,2})\s(\d\d):(\d\d):(\d\d)\s(\d{4})\s{0,8}(.*)$", re.S)
_LAST = re.compile(r"(\S{1,64})\s{1,60}(\S{1,40})\s{1,60}(?:(\S{1,256})\s{1,60})?([A-Z][a-z]{2}) ([A-Z][a-z]{2}) ([ \d]\d) (?:(\d{4}) )?(\d\d):(\d\d)(?:\s.{0,60})?$")
# the sealed volume, which not even root can write to, without the folders in it that lead to the other volume (/usr/share/firmlinks)
_APPLE = re.compile(r"/(?:System/(?!Volumes/|Library/(?:Caches|Speech|(?:Preinstalled)?Assets(?:V2)?|CoreServices/CoreTypes\.bundle/Contents/Library)/)|usr/(?:bin|sbin|libexec(?!/cups/)|lib)/|bin/|sbin/)", re.I)
_ODD = re.compile(r"^/(?:private/)?(?:tmp|var/tmp|var/folders)/|^/Users/Shared/|/\.[^/]{1,200}/[^/]*$", re.I)          # most Macs do not tell large letters from small ones
_RUNS_SCRIPTS = re.compile(r"/(?:env|osascript|(?:ba|z|da|k|tc|c)?sh|perl|ruby|python|node|php|awk|curl|tclsh|expect)[\d.]{0,6}$", re.I)
_LIBRARY = re.compile(r"\.(?:dylib|so|bundle)$|/[^/]{1,200}\.framework/")
_SERVICE = {("_mbsetupuser", "248"), ("_uucp", "4")}                # accounts of macOS itself that have a shell
_START_FILES = r"\.(?:zshenv|zprofile|zshrc|zlogin|bashrc|bash_profile|bash_login|profile)"
KINDS = [(k, re.compile(p, re.S)) for k, p in (
    ("cron", r"/etc/crontab|/var/at/tabs/[^/\n]{1,128}"), ("script", r"/var/at/jobs/[^/\n]{1,128}|/etc/periodic/[^/\n]{1,40}/[^/\n]{1,128}"),
    ("startup", r"/etc/(?:profile|zshenv|zprofile|zshrc|zlogin|bashrc|rc\.local)|/[^\n]{1,1000}/" + _START_FILES),
    ("history", r"/[^\n]{1,1000}/\.(?:(?:bash|zsh|sh)_)?history|/[^\n]{1,1000}/\.(?:zsh|bash)_sessions/[^/\n]{1,200}\.(?:history|historynew)"),
    ("keys", r"/[^\n]{1,1000}/\.ssh/authorized_keys2?"), ("launchd", r"/(?:[^\n]{1,1000}/)?Library/Launch(?:Daemons|Agents)/[^/\n]{1,250}\.plist"),
    ("downloads", r"/[^\n]{1,1000}/Library/Preferences/com\.apple\.LaunchServices\.QuarantineEventsV2(?:-wal)?"), ("permissions", r"/(?:[^\n]{1,1000}/)?Library/Application Support/com\.apple\.TCC/TCC\.db(?:-wal)?"),
    ("hostname", r"/etc/hostname"), ("timezone", r"/etc/timezone"))]


def place(path: str) -> str:
    """/etc, /var and /tmp are links to folders of the same names in /private on every Mac."""
    return re.sub(r"^/private(?=/(?:etc|var|tmp)/)", "", path)


def kind_of(path: str) -> str:
    return "" if ".." in path.split("/") else next((k for k, rx in KINDS if rx.fullmatch(path)), "")


def real(path: str) -> str:
    """The path without detours: /System/Volumes/Data is the volume that everybody writes to, under its other name."""
    p = posixpath.normpath(path) if path[:1] == "/" else path
    return re.sub(r"^/System/Volumes/Data(?=/)", "", re.sub(r"^/{2,}", "/", p), flags=re.I)


def apples(path: str) -> bool:
    """Does it lie on the sealed volume?"""
    return bool(_APPLE.match(posixpath.normpath(path))) if path[:1] == "/" else False


def odd(path: str) -> bool:
    return bool(_ODD.search(real(path)))


def _utc(local: datetime, zone) -> str:
    try:
        return local.replace(tzinfo=zone).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if zone and 2000 <= local.year < 2100 else ""
    except (OverflowError, ValueError):
        return ""


# ---- the unified log ----

def log_lines(data: bytes, host: str, notes: list[str], most: int = 1 << 28) -> bytes:
    """The entries of `log show --style ndjson` as lines of the older form, one for one, so that line 7 there is entry 7 here."""
    out, bad, finished, broken = [], 0, False, False
    host = re.sub(r"[^\w.:-]", "-", host)[:200] or "mac"
    for raw in data.split(b"\n"):
        if not raw.strip():
            continue
        if raw.strip() == b"//failed":
            broken = True
            continue
        try:
            e = json.loads(raw.decode("utf-8", "replace"))
        except (ValueError, RecursionError):
            e = None
        if isinstance(e, dict) and "finished" in e:
            finished = e["finished"] in (1, True)
            continue
        said, who, when = (str(e.get(k) or "") for k in ("eventMessage", "processImagePath", "timestamp")) if isinstance(e, dict) else ("", "", "")
        m = re.fullmatch(r"(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d(?:\.\d{1,9})?)([+-]\d\d:?\d\d)", when)
        # sshd runs as root, or as its own account 75 before a login. Anybody can start Apple's sshd too, but then as himself
        if not m or not apples(who) or "/sshd" in who and e.get("userID", 0) not in (0, 75):
            bad += 1
            out.append("")
            continue
        out.append(f"{m[1]}T{m[2]}{m[3]} {host} {re.sub(r'[^A-Za-z0-9_.-]', '-', who.rpartition('/')[2])[:40]}: {' '.join(said.splitlines())}")
    if bad:
        notes.append(f"{UNIFIED}: {bad:,} entries are in no form that is read here, or not from one of Apple's own programs as macOS runs them.")
    if len(data) >= most - (1 << 16):
        notes.append(f"Only the newest {most >> 20} MB of the unified log's entries about logins were read.")
    if broken or out and not finished:
        notes.append("The unified log was not read to its end. Nothing found in it is not a clean result.")
    return "\n".join(out).encode("utf-8")


def sessions(text: str, at: datetime | None, zone, notes: list[str]) -> list[dict]:
    """Logins out of `last`. An older one gives no year: going back from the day of the collection, the first year in which the day has that weekday."""
    rows, other = [], 0
    here = at.astimezone(zone).replace(tzinfo=None) if at and zone else None
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip() or line.startswith("wtmp"):
            continue
        m = _LAST.match(line.rstrip())
        if not m:
            other += 1
            continue
        user, tty, host, day, month, date, year, hh, mm = m.groups()
        if user in ("reboot", "shutdown") or month not in _MONTHS or day not in _DAYS:
            continue
        ts = ""
        for y in (int(year),) if year else range(here.year, here.year - 8, -1) if here else ():
            try:
                when = datetime(y, _MONTHS[month], int(date), int(hh), int(mm))
            except ValueError:
                continue
            if (year or when <= here + timedelta(days=1)) and when.weekday() == _DAYS[day]:
                ts = _utc(when, zone)
                break
        from .esxi import _ip
        ip = _ip(host or "")
        rows.append({"ts": ts, "stated": "" if ts else f"{day} {month} {date.strip()} {hh}:{mm}", "source": f"{SESSIONS} line {n}", "named": "", "user": user, "ip": ip, "text": "", "n": 1, "what": "login",
                     "how": ("a session at the Mac itself" if tty == "console" else "a session in a terminal") + (f", host name {host}" if host and not ip else "")})
    if other:
        notes.append(f"{SESSIONS}: {other:,} line(s) are in no form that is read here.")
    return rows


# ---- what starts by itself ----

def job(data: bytes) -> dict | None:
    """What a launchd file starts: {label, program, command, env: {name: value} of the variables that load code}. None when it is no such file."""
    try:
        d = plistlib.loads(data)
    except (ValueError, TypeError, OverflowError, RecursionError, KeyError, IndexError, AttributeError, ExpatError, plistlib.InvalidFileException):
        return None
    if not isinstance(d, dict):
        return None
    text = lambda v: v if isinstance(v, str) else ""             # anything else can be made to grow without end when it is printed        # noqa: E731
    words = [x for x in d["ProgramArguments"] if isinstance(x, str)] if isinstance(d.get("ProgramArguments"), list) else []
    program = text(d.get("Program")) or (words[0] if words else "")
    env = d.get("EnvironmentVariables")
    env = {k: text(v) for k, v in env.items() if isinstance(k, str) and k.startswith("DYLD_")} if isinstance(env, dict) else {}
    line = " ".join(" ".join([program, *words[1:]] if text(d.get("Program")) else words).splitlines())
    return {"label": text(d.get("Label")), "words": [program, *words[1:]], "program": program, "command": line[:1 << 16], "env": env}


def _signatures(text: str) -> dict[str, dict]:
    """By path: {by, how} with how one of apple, developer, itself, nobody, broken, unchecked, gone."""
    out = {}
    for b in linuxhost._blocks(text, "program"):
        f = defaultdict(list)
        for x in b["more"]:
            k, _, v = x.partition("=")
            f[k].append(v)
        # leaf, its issuer, Apple's root. A signer can write what he likes into the identifier, which comes before them, a line break too
        by = f["Authority"][0] if len(f["Authority"]) == 3 else ""
        how = ("gone" if "gone" in f else "nobody" if "code object is not signed" in f else "itself" if "adhoc" in f["Signature"] else "apple" if "holds apple" in f else "developer" if "holds developer" in f and by
               else "broken" if "holds no" in f and (f["Authority"] or f["Identifier"]) else "unchecked")
        out[b["id"]] = {"by": by, "how": how, "id": f["Identifier"][0] if f["Identifier"] else "", "mark": {k: f[k] for k in ("mark", "from") if f[k]}}
    return out


_SAID = {"apple": "signed by Apple", "itself": "signed by nobody in particular (ad hoc)", "nobody": "not signed", "gone": "no longer there"}


def read(given: dict, show, ahead: int, zone, jobs: list[tuple[str, bytes]], r: dict, lists: dict[str, dict[str, bytes]] | None = None) -> dict:
    """The running Mac, in the form of linuxlive.read. `jobs`: the launchd files. `lists`: the files of "downloads" and "permissions". Puts logins, accounts and what starts by itself into `r` as linux.read_host does."""
    from .linux import _TELLING, _clean, _epoch, signs
    from .linuxlive import _number, _own, _plain, _rows
    text = {k: v[2].decode("utf-8", "replace") for k, v in given.items()}
    about = dict(x.partition(" ")[::2] for x in _rows(text.get("host", "")))
    at = timeutil.shift(v, -ahead) if timeutil.parse(v := _plain(about.get("at", ""), 40)) else ""
    leads, facts, notes, records, points = [], [], [], [], []
    back = lambda ts: timeutil.shift(ts, -ahead) if ts and ahead else ts          # noqa: E731

    # ---- processes ----
    files: dict[int, list[str]] = {}
    pid = None
    for line in _rows(text.get("files", "")):
        if line[:1] == "p" and _number(line[1:]):
            pid = files.setdefault(int(line[1:]), [])
        elif line[:1] == "n" and line[1:2] == "/" and pid is not None:
            pid.append(re.sub(r"(?:\\x[89a-f][0-9a-f])+", lambda m: bytes.fromhex(m[0].replace("\\x", "")).decode("utf-8", "replace"), line[1:]))         # lsof writes é as \xc3\xa9
    procs, strange = [], 0
    for line in _rows(text.get("programs", "")):
        if not line.strip():
            continue
        if not (m := _PS.match(line)) or m[5] not in _MONTHS:
            strange += 1
            continue
        try:
            started = back(_utc(datetime(int(m[10]), _MONTHS[m[5]], int(m[6]), int(m[7]), int(m[8]), int(m[9])), zone))
        except (ValueError, OverflowError):
            started = ""
        mine = files.get(int(m[1])) or []
        cmd = m[11]
        procs.append({"pid": int(m[1]), "ppid": int(m[2]), "uid": m[3], "started": started, "cmd": cmd, "exe": mine[0] if mine else "", "files": mine[1:], "name": _plain((mine[0] if mine else cmd.split(" ")[0]).rpartition("/")[2], 64)})
    own = _own(procs, int(v) if _number(v := about.get("self", "")) else 0)
    procs = [p for p in procs if p["pid"] not in own]
    if strange:
        notes.append(f"{strange} line(s) about processes could not be read.")
    if blank := sum(not p["exe"] for p in procs):
        notes.append(f"The program of {blank} process(es) is not known: they ended, belong to the kernel, or did not show their files.")
    signed = _signatures(text.get("signatures", ""))
    marks = {p: m for p, s in signed.items() if (m := macdata.mark(s["mark"], lambda n: back(_epoch(n))))}

    def came(path):
        m = marks.get(path)
        return "" if not m else "downloaded" + (f" with {m['by']}" if m["by"] else "") + (f" at {m['ts']}" if m["ts"] else "") + (f" from {show(m['urls'][0])}" if m["urls"] else "")

    def by(path):
        return ", ".join(x for x in (_by(path), came(path)) if x)

    def _by(path):
        s = signed.get(path)
        name = _plain(s["by"], 120) if s else ""
        return "" if s is None else f"signed by {name}" if s["how"] == "developer" else _SAID.get(s["how"]) or (f"with a signature that names {name or 'nobody'} and does not hold" if s["how"] == "broken" else f"with a signature that names {name or 'nobody'} and could not be checked")

    def who(p):
        return f"{p['name'] or 'a process without a name'} ({p['pid']}), account {p['uid']}" + (f", started {p['started']}" if p["started"] else "")

    def said(p):                    # a path may hold a space, and the file's own name is no secret
        return f"{_plain(p['exe'], 400)} {show(p['cmd'][len(p['exe']):])}".strip() if p["exe"] and p["cmd"].startswith(p["exe"]) else show(p["cmd"])
    found: dict[tuple, list] = {}
    for p in procs:
        servers.add(records, p["started"], f"{p['exe']} {p['cmd']}".strip(), f"process {p['pid']}", True)
        if p["exe"] and signed.get(p["exe"], {}).get("how") == "gone":
            found.setdefault(("program removed", "from a file that is no longer there", p["exe"], p["uid"]), []).append(p)
        elif odd(p["exe"]):
            found.setdefault(("odd place", "from a folder where that is unusual", p["exe"], p["uid"]), []).append(p)
        for f in p["files"]:
            if _LIBRARY.search(f) and odd(f) and not odd(p["exe"]):
                found.setdefault(("library from an odd place", "with a library from a folder where that is unusual", f, p["uid"]), []).append(p)
    caveat = {"odd place": "Installers, updaters and apps that were started right out of a download run from such folders too.", "program removed": "An app that was updated or deleted while it ran leaves this too.", "library from an odd place": "Developer tools and language runtimes do this too."}
    for (kind, what, path, uid), same in found.items():
        p = min(same, key=lambda x: (x["started"] or "9", x["pid"]))
        says = (f"{who(p)} runs" if len(same) == 1 else f"{len(same)} processes of account {uid} run") + f" {what}: {_plain(path, 400)}" + (f", {by(path)}" if by(path) and kind != "program removed" else "") + ("" if len(same) == 1 else f". The first is {who(p)}")
        leads.append(item(kind, "", "lead", p["started"], says, [f"{who(q)}: {said(q) or 'no command line'} [process {q['pid']}]" for q in same[:5]], caveat[kind], ["what the program is, and who put it there"]))
    unusual = {p["pid"]: kind for (kind, *_), same in found.items() for p in same if kind != "library from an odd place"}

    # ---- where the programs came from ----
    for path, m in marks.items():
        servers.add(records, m["ts"], f"{path} was downloaded with {m['by'] or 'a program not named'}" + (f" from {' and '.join(m['urls'][:2])}" if m["urls"] else ""), "the mark of a download (com.apple.quarantine)", True)
        if ip := next((ip for u in m["urls"] if (ip := macdata.bare(u))), ""):
            servers.point(points, ip, "ipv6" if ":" in ip else "ipv4", f"{_plain(path, 200)} was downloaded from it")
        if signed[path]["how"] in ("itself", "nobody", "broken") and not odd(path):
            leads.append(item("downloaded and not signed", "", "lead", m["ts"], f"{_plain(path, 400)} runs or starts by itself, was {came(path)}, and is {_by(path)}", [f"{_plain(path, 400)} [com.apple.quarantine]"], "Many free programs are given away without a signature.", ["who downloaded it, and what for"]))
    if marks:
        facts.append(f"{len(marks)} of the programs that run or start by themselves were downloaded: " + "; ".join(f"{_plain(p, 300)}, {came(p)}" for p in list(marks)[:20]) + (" and more" if len(marks) > 20 else "") + ".")
    held, told = macdata.profiles(text.get("profiles", ""))
    macdata.about_profiles(held, back, facts, leads, records)
    if "profiles" in given and not told:
        notes.append("The configuration profiles came in no form that is read here, so nothing is said about them. That is not a clean result.")

    # ---- the two lists that were asked for ----
    owner = lambda src: "root" if src.startswith(("/private/var/root/", "/var/root/")) else m[1] if (m := re.match(r"/Users/([^/]{1,64})/", src)) else "everybody"         # noqa: E731
    wanted, lists = _rows(text.get("also", "")), lists or {}
    was = {k: getattr(macdata, k)(lists.get(k) or {}, owner, lambda n: back(_epoch(n)), notes) for k in ("downloads", "permissions")}
    macdata.about_downloads(was["downloads"], show, facts, leads, records, points)
    called = defaultdict(list)
    for path, s in signed.items():
        called[s["id"]].append(path)

    def stranger(client):
        """macOS names an app by its identifier. The program behind it is known when it runs or starts by itself."""
        for path in [client] if client[:1] == "/" else called.get(client, []) if client else []:
            if odd(path) or signed.get(path, {}).get("how") in ("itself", "nobody", "broken"):
                return ("" if path == client else f"is {_plain(path, 300)}, which ") + ("lies in a folder where that is unusual" if odd(path) else f"is {_by(path)}")
        return ""
    macdata.about_permissions(was["permissions"], stranger, facts, leads, records)
    for k, w in (("downloads", macdata.DOWNLOADS), ("permissions", macdata.PERMISSIONS)):
        if k not in wanted:
            notes.append(f"{w} was not asked for, so nothing is said about it.")
        elif not lists.get(k) and not any(n.startswith(f"{w} in ") for n in r["notes"]):
            notes.append(f"{w} was asked for and did not come. macOS keeps it from everybody without full disk access, or there is none." if k == "permissions" else f"{w} was asked for, and no account has one.")

    # ---- connections ----
    holder = {p["pid"]: p for p in procs}
    links, pid, name, f = [], 0, "", {}
    ports: dict = {}

    def end():
        if f.get("P") in ("TCP", "UDP") and "n" in f and pid not in own:
            local, _, remote = f["n"].partition("->")
            local, remote = (x.replace("[", "").replace("]", "") for x in (local, remote))
            state = {"ESTABLISHED": "open", "LISTEN": "listening", "SYN_SENT": "being opened"}.get(f.get("S", ""), "")
            p, ip = holder.get(pid), remote.rpartition(":")[0].split("%")[0]
            if state == "listening" or f["P"] == "UDP" and not remote and not local.endswith("*"):
                at_, _, port = local.rpartition(":")
                ports.setdefault((p["name"] if p else _plain(name, 64), f["P"].lower(), port, at_ in ("127.0.0.1", "::1")), _plain(p["exe"], 400) if p else "")
            if f["P"] == "TCP" and state or f["P"] == "UDP" and remote:
                links.append({"kind": f["P"].lower(), "local": _plain(local, 100), "remote": _plain(remote, 100), "state": state or "open", "process": p["name"] if p else _plain(name, 64), "pid": pid, "uid": p["uid"] if p else "",
                              "outside": servers.outside(ip), "program": _plain(p["exe"], 400) if p else ""})
    for line in _rows(text.get("sockets", "")):
        key, value = line[:1], line[1:]
        if key in ("p", "f"):
            end()
            f = {}
            if key == "p":
                pid, name = int(value) if _number(value) else 0, ""
        elif key == "c":
            name = value
        elif key == "T" and value.startswith("ST="):
            f["S"] = value[3:]
        elif key in ("P", "n", "t"):
            f[key] = value
    end()
    for x in links:
        if x["remote"]:
            servers.add(records, at, f"{x['process'] or 'a process not known'} ({x['pid'] or '?'}) had a connection from {x['local']} to {x['remote']}", "the list of connections")
        if x["outside"] and x["pid"] in unusual:
            ip = x["remote"].rpartition(":")[0]
            servers.point(points, ip, "ipv6" if ":" in ip else "ipv4", f"a program there had a connection to it, and that program stood out ({unusual[x['pid']]})")
    links.sort(key=lambda x: (x["state"] != "open", not x["outside"], x["process"], x["local"]))

    # ---- what starts by itself ----
    lone: dict[str, list[str]] = {}
    theirs: list[str] = []
    r["lists"]["start"] = ("" if about.get("uid", "0") == "0" else "it was collected without root", starts_ := [])
    for path, data in jobs:
        j = job(data)
        if j is None:
            notes.append(f"{path} is no launchd file that can be read, so what it starts is not known.")
            continue
        servers.add(records, "", j["command"], path, True)
        starts_.append((path, j["command"], path))
        named = _plain(j["program"], 400) if j["program"] in signed and signed[j["program"]]["how"] != "gone" else show(j["program"])          # a file that is there is no secret; a whole command written into that field may hold one
        shown = f"{named} {show(' '.join(j['words'][1:]))}".strip()
        start = lambda words, line=shown: r["starts"].append({"path": path, "source": path, "text": line, "words": words})         # noqa: E731
        words = [w for s, w in signs(j["command"]) if s in _TELLING]
        if odd(j["program"]) and "runs a file from a folder everyone can write to" not in words:
            words.append("runs a program from a folder where that is unusual")
        s = signed.get(j["program"], {})
        elsewhere = [w for w in j["words"][1:] if w[:1] == "/" and not apples(w)]
        if j["label"].lower().startswith("com.apple.") or path.rpartition("/")[2].lower().startswith("com.apple."):
            theirs.append(f"{path} ({named or 'nothing'})")
            if j["program"][:1] == "/" and not apples(j["program"]) and s.get("how") != "apple":
                words.append(f"calls itself Apple's, and its program is {by(j['program']) or 'not on the system volume'}")
            elif elsewhere or _RUNS_SCRIPTS.search(real(j["program"])) or j["program"][:1] != "/":
                words.append("calls itself Apple's, and runs a script or a file that is not on the system volume")
        if s.get("how") in ("itself", "nobody", "broken") and not any("calls itself" in w for w in words):
            lone.setdefault(j["program"], []).append(path)
        if words:
            start(words)
            for value, kind in servers.named_in(show(j["command"])):
                servers.point(r["points"], value, kind, f"named by {path}, which runs by itself")
        for k, v in j["env"].items():
            if k == "DYLD_INSERT_LIBRARIES":
                r["starts"].append({"path": path, "source": path, "text": show(v), "words": ["loads a library into the program that it starts"]})
        r["files_started"] = r.get("files_started", 0) + 1
    if theirs:
        facts.append(f"{len(theirs)} start entries outside the system volume carry a name of Apple's: {', '.join(theirs[:20])}{' and more' if len(theirs) > 20 else ''}.")
    for program, paths in lone.items():
        leads.append(item("starts without a developer's signature", "", "lead", "", f"{_plain(program, 400)} starts by itself and is {by(program)}", [f"{_plain(program, 400)} [{x}]" for x in paths[:5]], "Homebrew's programs and those that a company builds for itself are like that too.", ["who put it there, and when"]))
    for line in _rows(text.get("hooks", "")):
        k, _, v = line.partition(" ")
        if k in ("LoginHook", "LogoutHook") and v:
            servers.add(records, "", v, k, True)
            r["starts"].append({"path": f"the {k} of the login window", "source": k, "text": show(v), "words": [f"runs a program at each {'login' if k == 'LoginHook' else 'logout'}, in a way that Apple gave up long ago"]})
    items = _background(text.get("background", ""))
    for x in items:
        servers.add(records, "", f"{x['program']} {x['url']}".strip(), "the list of login items", True)
        if x["program"] and odd(x["program"]) and x["program"] not in {q["exe"] for q in procs}:
            leads.append(item("odd place", "", "lead", "", f"{_plain(x['program'], 400)} is on the list of login items and lies in a folder where that is unusual", [f"{_plain(x['name'], 80)}: {_plain(x['program'], 400)} [the list of login items]"], "", ["what the program is, and who put it there"]))
    if items:
        facts.append(f"{len(items)} entries on macOS's own list of what starts by itself.")

    # ---- accounts, protection, extensions ----
    _accounts(text.get("accounts", ""), about, r, facts, leads, _plain, _epoch, back)
    if (v := about.get("sip", "")) and "enabled" not in v.lower():
        leads.append(item("protection switched off", "", "lead", "", "System Integrity Protection is not fully on, so root can change what Apple otherwise protects", [f"{_plain(v)} [csrutil status]"], "Developers and test machines are set up this way.", ["who switched it off: that takes a restart into recovery"]))
    if "disabled" in (v := about.get("gatekeeper", "")).lower():
        leads.append(item("protection switched off", "", "lead", "", "Gatekeeper is off, so programs start whoever signed them", [f"{_plain(v)} [spctl --status]"], "Some companies steer it in another way.", ["who switched it off, and when"]))
    kexts = [m[1] for line in _rows(text.get("kexts", "")) if (m := re.search(r"\s([A-Za-z0-9_-]{1,60}(?:\.[A-Za-z0-9_-]{1,80}){1,12}) \(", line))]
    if kexts:
        strangers = sorted({k for k in kexts if not k.startswith("com.apple.")})
        facts.append(f"{len(kexts)} kernel extension(s) loaded, " + (f"and not Apple's by their name: {', '.join(strangers[:20])}." if strangers else "all Apple's by their names."))
    more = sorted({_plain(m[1], 200) for line in _rows(text.get("sysext", "")) if (m := re.search(r"([\w.-]{1,200} \([^)]{1,60}\)).{0,300}\[activated enabled\]", line))})
    if more:
        facts.append(f"System extensions that are switched on: {', '.join(more[:20])}.")
    rights = [x for x in _rows(text.get("suid", "")) if x[:1] == "/"]
    for x in rights:
        if odd(x):
            leads.append(item("runs as its owner", "", "lead", "", f"{_plain(x, 400)} runs with its owner's rights, whoever starts it", [f"{_plain(x, 400)} [SUID]"], "Few programs need that, and none in such a folder.", ["who set it, and when"]))
    if others := [_plain(x, 200) for x in rights if not odd(x)]:
        facts.append(f"{len(others)} program(s) outside the system volume run with their owner's rights, whoever starts them: {', '.join(others[:20])}{' and more' if len(others) > 20 else ''}.")

    # ---- sessions ----
    r["rows"] += sessions(text.get("last", ""), timeutil.parse(about.get("at", "")), zone, notes)
    here = []
    for line in _rows(text.get("who", "")):
        if m := re.match(r"(\S{1,64}) +(\S{1,40}) +([A-Z][a-z]{2}) +(\d{1,2}) +(\d\d):(\d\d)(?: +\((.{1,256})\))?\s*$", line):
            here.append({"user": _clean(m[1]), "where": _clean(m[2]), "from": _clean(m[7] or ""), "since": ""})
    if here:
        facts.append("Logged in at that moment: " + "; ".join(f"{x['user']} on {x['where']}{' from ' + x['from'] if x['from'] else ''}" for x in here[:30]) + ".")
        for x in here:
            servers.add(records, at, f"{x['user']} was logged in on {x['where']} from {x['from'] or 'this Mac'}", "who")

    # ---- what was not read ----
    sources = {"programs": "The processes", "files": "The programs of the processes", "sockets": "The connections", "unified": "The unified log", "last": "The sessions", "accounts": "The accounts", "background": "The list of login items", "signatures": "The signatures of programs", "host": "The host", "kexts": "The kernel extensions", "sysext": "The system extensions", "hooks": "The login hooks", "who": "Who was logged in", "suid": "The search for programs with their owner's rights", "profiles": "The configuration profiles"}
    for k, w in sources.items():
        state, detail, _ = given.get(k) or ("missing", "", b"")
        if state == "missing":
            notes.append(f"{w}: not in the collection. Nothing is said about what they would show.")
        elif state == "read" and k in ("programs", "files", "accounts") and not text[k].removeprefix("admins ").strip():
            notes.append(f"{w}: the program that was asked said nothing. That is not a clean result.")
        elif state != "read" and not (k == "host"):
            notes.append(f"{w}: read only in part{', ' + _plain(detail) if detail else ''}. Nothing found there is not a clean result.")
    if about.get("uid", "0") != "0":
        notes.append("The collector did not run as root, so other accounts and most of the logs are missing.")
    if about.get("fulldisk") == "no":
        notes.append("macOS kept some folders from the collector, because its login has no full disk access (System Settings, General, Sharing, Remote Login). What lies there is not known.")
    if "//late" in _rows(text.get("signatures", "")):
        notes.append("There was not enough time to look at the signature of every program.")
    for line in (*_rows(text.get("more", "")), *(x.removeprefix("//more ") for x in _rows(text.get("signatures", "")) if x.startswith("//more "))):
        if m := re.match(r"([0-9]{1,9}) (.{1,1000})$", line):
            notes.append(f"Left out because there are too many: {int(m[1]):,} more of {_plain(m[2]).strip()}. Nobody needs that many.")
    if "//failed" in _rows(text.get("suid", "")):
        notes.append("The search for programs with their owner's rights could not look into every folder.")
    oldest, days = text.get("kept", "").strip(), about.get("days", "")
    if _number(oldest) and _number(days) and _number(about.get("now", "")) and int(oldest) > int(about["now"]) - int(days) * 86400:
        notes.append(f"The unified log on this Mac begins about {back(_epoch(int(oldest)))}, later than the {days} days that were asked for. macOS removes the older part by itself.")
    if strange := sum(int(x.removeprefix("//odd ")) for k in ("odd", "suid") for x in _rows(text.get(k, "")) if _number(x.removeprefix("//odd "))):
        notes.append(f"{strange} file(s) with a line break in their name were not read. Nobody names a file like that by accident.")
    root = about.get("uid", "0") == "0"
    state = lambda *k: next((given[x][1] or given[x][0] if x in given else "that collection does not hold it" for x in k if x not in given or given[x][0] != "read"), "" if root else "it was collected without root")          # noqa: E731
    r["lists"] |= {"program": (state("programs", "files"), sorted({(p["exe"], "", f"process {p['pid']}") for p in procs if p["exe"]})),
                   "port": (state("sockets"), [(f"{n or 'a process not known'} on {k} {port}", "for this machine only" if own_ else "open to other machines", exe) for (n, k, port, own_), exe in ports.items()]),
                   "signer": (state("signatures"), sorted({(_plain(s["by"], 150), "", path) for path, s in signed.items() if s["how"] == "developer"})),
                   "profile": (state("profiles") or ("" if told else "it came in no form that is read"), [(p["id"] or p["name"], ", ".join(sorted(p["kinds"])), "profiles show") for p in held]),
                   "package": (state("receipts"), [(x, "", "pkgutil --pkgs") for x in sorted(set(_rows(text.get("receipts", "")))) if x]),
                   "account": (state("accounts"), r["lists"].get("account", ("", []))[1]), "administrator": (state("accounts"), r["lists"].get("administrator", ("", []))[1])}
    return {"records": records, "points": points, "at": at, "memory": "", "sessions": here, "containers": [], "system": _plain(about.get("system", ""), 200), "release": _plain(about.get("release", ""), 200), "profiles": held, "downloads": was["downloads"][:500], "download_count": len(was["downloads"]), "permissions": was["permissions"][:500], "permission_count": len(was["permissions"]), "stood_out": sorted({uid for (kind, _, _, uid) in found if kind == "odd place"}), "processes": len(procs), "leads": leads, "facts": facts, "notes": [*notes, *LIMITS],
            "connections": links[:500], "connection_count": len(links), "running": [{"pid": p["pid"], "ppid": p["ppid"], "name": p["name"], "uid": p["uid"], "box": "", "started": p["started"], "program": _plain(p["exe"], 400), "command": said(p)} for p in procs[:2000]]}


def _background(text: str) -> list[dict]:
    """The entries of `sfltool dumpbtm`: {name, program, url}."""
    out: list[dict] = []
    for line in text.split("\n"):
        if re.match(r"\s{0,8}#\d{1,6}:", line):
            out.append({"name": "", "program": "", "url": ""})
        elif out and (m := re.match(r"\s{0,40}(Name|Executable Path|URL):\s{0,40}(.{1,2000})$", line)) and m[2].strip() != "(null)":
            out[-1][{"Name": "name", "Executable Path": "program", "URL": "url"}[m[1]]] = m[2].strip()
    return out


def _accounts(text: str, about: dict, r: dict, facts: list, leads: list, plain, epoch, back) -> None:
    people = []
    admins = ""
    for line in text.split("\n"):
        k, _, v = line.partition(" ")
        if k == "account":
            people.append({"name": plain(v, 64)})
        elif k == "admins":
            admins = plain(v, 500)
        elif people and v:
            people[-1].setdefault(k, plain(v, 300))
    number = lambda v: int(v) if re.fullmatch(r"-?[0-9]{1,12}", v) else None         # noqa: E731
    begin = number(about.get("now", "")) or 0
    begin = begin and begin - (number(about.get("days", "")) or 0) * 86400
    for p in people:
        r["uids"].setdefault(p.get("uid", ""), []).extend(x for x in (p["name"], p.get("home", "").rpartition("/")[2]) if x)
    for p in people:
        made, uid = number(p.get("creationTime", "")), p.get("uid", "")
        where = f"{p['name']}: UID {uid}, home {p.get('home', '?')}, shell {p.get('shell', '?')}"
        if (p["name"], uid) == ("Guest", "201"):
            facts.append("Guests may log in: the account Guest of macOS is switched on.")
            continue
        if (p["name"], uid) in _SERVICE:
            facts.append(f"Apple's own service account {p['name']} has a shell, as on every Mac.")
            continue
        if made is not None and epoch(made):
            r["rows"].append({"ts": epoch(made), "stated": "", "source": DIRECTORY, "named": "", "user": "", "ip": "", "how": "", "n": 1, "what": "account", "text": f"account {p['name']} was created (UID {uid})", "much": bool(begin and made >= begin)})
        if uid == "0" and p["name"] != "root":
            r["facts"].append(("full rights", f"The account {p['name']} has UID 0, the same rights as root", f"{where} [{DIRECTORY}]"))
        elif p["name"] not in ("root", "daemon", "nobody") and not re.search(r"/(?:false|nologin)$", p.get("shell", "")) and (p.get("hidden", "") in ("1", "YES", "true") or p["name"][:1] == "_" or (number(uid) or 500) < 500):
            leads.append(item("hidden account", "", "lead", back(epoch(made)) if made is not None else "", f"The account {p['name']} can log in and is not shown in the login window", [f"{where} [{DIRECTORY}]"], "Companies hide the account of their own support this way.", ["who made it, and when"]))
    able = [p["name"] for p in people if not re.search(r"/(?:false|nologin)$", p.get("shell", "")) and (p["name"], p.get("uid", "")) not in _SERVICE]
    r["lists"] |= {"account": ("", [(n, "", DIRECTORY) for n in able]), "administrator": ("", [(n, "", DIRECTORY) for n in admins.split()])}
    if people:
        facts.append(f"{len(people)} account(s) of people and of root: {', '.join(p['name'] for p in people[:30])}." + (f" Administrators: {admins}." if admins else ""))
