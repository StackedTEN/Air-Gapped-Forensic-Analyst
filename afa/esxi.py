"""ESXi host logs: who logged in, what was typed, what was changed, and what that adds up to.

An intruder who reaches an ESXi host can stop and encrypt every server on it, and none of those servers
records anything. The host's own logs do. Read, line by line, from copies of the files or a support bundle:

  auth.log    SSH logins, rejected logins, and commands sent with the login (OpenSSH's own messages)
  shell.log   every command typed into the ESXi Shell or an SSH session
  hostd.log   host client and API logins, tasks and the host's events (SSH enabled, firewall, accounts)
  vobd.log    the same kind of events, as the host's observer saw them
  vpxa.log    only its reach: it shows whether vCenter Server managed the host, and tasks are read from hostd.log

File names and what each holds: Broadcom, "ESXi Log File Locations". Line forms: the examples in Broadcom's
knowledge base and in published ESXi investigations (see docs/field-guides/v3.0.md). ESXi writes UTC with a Z.
A time without one is shown as written and never compared.

Stopping servers, removing snapshots and switching SSH on are also what an administrator does on a patch
night. Those are leads. A finding needs a program of the intruder's own beside them.
"""

from __future__ import annotations

import gzip
import hashlib
import re
import tarfile
import zlib
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

from . import timeutil
from .findings import item

LOGS = ("auth", "shell", "hostd", "vobd", "vpxa")
_NAME = re.compile(r"(?:^|[/_.-])(auth|shell|hostd|vobd|vpxa)(?:\.\d{1,3})?(?:\.log)?(?:\.\d{1,3})?(?:\.gz)?$", re.I)
MAX_LINE, KEEP = 1 << 16, 500
NIGHT = 3600                        # s: how close together the parts of one act lie
MANY = 5                            # servers stopped one by one that count as "many"
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# "2024-12-12T04:45:59.543Z In(38) sshd[71874]: message"; a relay writes its own header, and a host name, before it
_LINE = re.compile(r"(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?)(?P<z>Z?):?\s{1,3}(?:(?:[A-Z][a-z]\(\d{1,3}\)|info|warning|error|verbose|trivia|panic)\s{1,3})?"
                   r"(?:(?P<host>[\w.-]{1,255})\s{1,3}(?:(?:[A-Z][a-z]\(\d{1,3}\)|info|warning|error|verbose|trivia|panic)\s{1,3})?)?(?:(?P<proc>[A-Za-z][\w.-]{0,60})\[\w{1,20}\]:?\s{0,3})?(?P<msg>.*)$")
_BLOCK = re.compile(r"^\[(?:Originator@|[A-Z0-9]{6,16}\s)[^\]]{0,600}\]\s?")
_VOB = re.compile(r"^\[\w{1,60}\]\s\d{1,20}us:\s\[([\w.]{1,120})\]\s?(.*)")
_EVENT = re.compile(r"^Event \d{1,12} : (.*)")
_FROM = re.compile(r" from ([0-9A-Fa-f.:]{2,45}) port \d{1,5}(?: ssh2)?(?:: .{0,200})?$")
_SECRET = (re.compile(r"(?i)((?:^|\s)(?:--?(?:p|c|pass|password|password-confirmation|pwd|token|key|secret))(?:\s+|=))(\"[^\"]{0,400}\"|'[^']{0,400}'|\S{1,400})"),
           re.compile(r"(?i)(\b(?:password|passwd|pwd|pass|token|secret)=)(\"[^\"]{0,400}\"|'[^']{0,400}'|\S{1,400})"), re.compile(r"(://[^\s:/@]{1,100}:)([^\s@]{1,200})(?=@)"))


def _safe(command: str) -> str:
    """A command without the values that may be secrets. They stay in the customer's log."""
    for p in _SECRET:
        command = p.sub(r"\1[not shown]", command)
    if re.search(r"\bpasswd\b|\bopenssl\b|\bchpasswd\b", command):
        command = re.sub(r"((?:echo|printf)\s+(?:-\w+\s+)?)(\"[^\"]{0,400}\"|'[^']{0,400}'|[^|;&]{1,400})", r"\1[not shown] ", command)
        command = re.sub(r"(\bopenssl\s+passwd\s)[^|;&]{1,400}", r"\1[not shown] ", command)
    return command[:400]


def _ip(v: str) -> str:
    try:
        a = ip_address((v or "").strip("[]"))
        return str(getattr(a, "ipv4_mapped", None) or a)
    except ValueError:
        return ""


# --------------------------------------------------------------------------
# what a typed command does. The first pattern that fits names it; `sign` is what the rules below count
# --------------------------------------------------------------------------
_PLACE = r"(?:/tmp|/var/tmp|/scratch|/vmfs/volumes|/var/run|/dev/shm|/store|/locker|\.)/"
_DOES = [(sign, re.compile(p, re.I), what) for sign, p, what in (
    ("stop", r"\besxcli\b.{0,80}\bvm\s+process\s+kill\b", "stops a virtual machine by force"),
    ("stop", r"\bvim-cmd\s+vmsvc/power\.(?:off|shutdown)\b", "powers a virtual machine off"),
    ("stop", r"\b(?:pkill|killall)\b.{0,40}\bvmx", "stops every virtual machine process"),
    ("stop", r"\bvmx\b.{0,200}\bkill\b|\bkill\b.{0,60}\bvmx\b", "stops virtual machine processes"),
    ("snapshots", r"\bvim-cmd\s+vmsvc/snapshot\.remove(?:all)?\b", "removes snapshots"),
    ("unsigned", r"\bexecInstalledOnly\b.{0,60}(?:\s|=)(?:0|false|off|no)\b", "lets programs run that were not installed as a signed package"),
    ("unsigned", r"\brequire-exec-installed-only[=\s]+(?:false|0|f|no)\b", "lets programs run that were not installed as a signed package"),
    ("unsigned", r"\bsoftware\s+acceptance\s+set\b.{0,40}\bCommunitySupported\b", "accepts packages without a trusted signature"),
    ("unsigned", r"\bsoftware\s+(?:vib|profile|component)\s+(?:install|update)\b.{0,300}--(?:no-sig-check|force)\b|\besxcli\b.{0,200}\bvib\b.{0,200}\s-f\b", "installs a package without checking its signature"),
    ("logs", r"\b(?:rm|truncate|shred)\b.{0,200}(?:/var/log|/var/run/log|/scratch/log|\.ash_history)", "removes logs or the shell's history"),
    ("logs", r">\s{0,3}/(?:var/(?:run/)?|scratch/)log/|\bsyslog\s+config\s+set\b|\bvmsyslogd?\b.{0,40}\bstop\b", "empties a log or changes where logs go"),
    ("firewall", r"\bnetwork\s+firewall\s+(?:unload|set\b.{0,80}(?:enabled|default-action)[=\s]+(?:false|f|0|true)\b)|\bfirewall\s+ruleset\b.{0,200}enabled", "changes the firewall"),
    ("tunnel", r"\bssh\b(?=.{0,300}\s-\w{0,6}[RDL](?:\s|\d))", "opens an SSH tunnel through the host"),
    ("account", r"\bsystem\s+account\s+(?:add|set|remove)\b|\bsystem\s+permission\s+set\b|(?:^|[;&|]\s{0,3})(?:ch)?passwd\b|authorized_keys", "changes an account, a password or a login key"),
    ("ssh", r"\bvim-cmd\s+hostsvc/(?:enable|start)_(?:ssh|esx_shell)\b|\bSSH\s+start\b", "switches remote access on"),
    ("run", rf"\bchmod\s+(?:\S{{1,20}}\s+){{0,3}}(?:[ugoa]*\+\w*x\w*|0?(?=[0-7]{{0,2}}[1357])[0-7]{{3}})\s+\S", "makes a file runnable"),
    ("run", rf"(?:^|[;&|(]\s{{0,3}}|\b(?:nohup|sh|python3?|busybox|exec|do)\s{{1,3}}){_PLACE}\S", "starts a program from a data folder"),
    ("fetch", r"\b(?:wget|curl)\b.{0,200}://", "downloads a file"),
    ("look", r"\bvm\s+process\s+list\b|\bvmsvc/getallvms\b|\bstorage\s+filesystem\s+list\b|\bvm-support\b", "lists the virtual machines or the storage"),
)]
MEANS = {"stop": "virtual machines were stopped", "snapshots": "snapshots were removed", "unsigned": "the check for signed programs was switched off", "logs": "logs were removed or redirected",
         "firewall": "the firewall was changed", "tunnel": "an SSH tunnel was opened", "account": "an account, a password or a login key was changed", "ssh": "remote access was switched on",
         "run": "a program outside ESXi's own was made runnable or started", "fetch": "a file was downloaded"}
_LOOP = re.compile(r"\bfor\s+\w+\s+in\b|\bwhile\s+read\b|\bxargs\b|\bvmx-?\*|\b(?:pkill|killall)\b", re.I)


def signs(command: str) -> list[tuple[str, str]]:
    out = {}
    for sign, p, what in _DOES:
        if sign not in out and p.search(command[:8000]):
            out[sign] = what
    return list(out.items())


# --------------------------------------------------------------------------
# lines
# --------------------------------------------------------------------------
_HOSTD_EVENTS = [(kind, re.compile(p, re.I)) for kind, p in (
    ("ssh", r"^(?:SSH access has been enabled|SSH for the host \S{1,255} has been enabled|The ESXi (?:command line|Shell) .{0,120}enabled|ESXi Shell for the host \S{1,255} has been enabled)"),
    ("firewall", r"^Firewall (?:has been disabled|configuration has changed)"),
    ("account", r"^Account .{1,200} was (?:created|updated|removed) on host|^(?:The )?password (?:was changed|for)\b|^Permission (?:created|changed) for"),
    ("unsigned", r"acceptance level .{0,120}(?:changed|CommunitySupported)"),
    ("logs", r"^(?:The )?(?:syslog|log) .{0,80}(?:changed|stopped)"),
)]
_TASK = re.compile(r"^Task Created : haTask-(?:ha-host-|ha-folder-root-)?([\w-]{0,40})-?vim\.(VirtualMachine\.(?:powerOff|terminate|shutdownGuest|removeAllSnapshots)|vm\.Snapshot\.remove|host\.LocalAccountManager\.(?:createUser|updateUser|changePassword))-\d{1,12}")
_TASKS = {"poweroff": "stop", "terminate": "stop", "shutdownguest": "stop", "removeallsnapshots": "snapshots", "remove": "snapshots", "createuser": "account", "updateuser": "account", "changepassword": "account"}


def _parse(log: str, m: re.Match) -> dict | None:
    """One line -> {"what": login | rejected | command | event | task, ...}, or None. Every form is matched from the start of the
    message, because what follows can be text that somebody typed."""
    proc, msg = (m["proc"] or log).lower(), _BLOCK.sub("", m["msg"].strip())
    if proc == "sshd":
        x = re.match(r"Accepted (\S{1,60}) for (.{1,200}?) from ([0-9A-Fa-f.:]{2,45}) port \d", msg)
        if x:
            return {"what": "login", "how": f"SSH ({x[1]})", "user": x[2], "ip": _ip(x[3])}
        x = re.match(r"(?:Failed \S{1,60} for (?:invalid user )?|error: PAM: .{1,80}? for (?:illegal user |invalid user )?)(.{0,200})$", msg)
        if x:
            end = _FROM.search(msg) or re.search(r" from ([0-9A-Fa-f.:]{2,45})$", msg)
            return {"what": "rejected", "how": "SSH", "user": x[1][:max(0, end.start() - x.start(1))] if end else x[1], "ip": _ip(end[1]) if end else ""}
        x = re.match(r"User '(.{1,100}?)' running command '(.*)'$", msg)
        return {"what": "command", "how": "sent with an SSH login", "user": x[1], "text": x[2]} if x else None
    if proc in ("shell", "esxshell", "esxishell", "sh", "ash"):
        x = re.match(r"\[(.{1,100}?)\]:\s(.*)", msg)
        return {"what": "command", "how": "typed in a shell", "user": x[1], "text": x[2]} if x else None
    if proc == "ssh" and re.match(r"SSH login enabled", msg):
        return {"what": "event", "sign": "ssh", "text": msg[:200]}
    if proc == "vobd":
        x = _VOB.match(msg)
        text = x[2] if x else msg
    elif proc == "hostd":
        x = re.match(r"(Accepted|Rejected) password for user (.{1,200}?) from ([0-9A-Fa-f.:]{2,45})(?:\s|$)", msg)
        if x:
            return {"what": "login" if x[1] == "Accepted" else "rejected", "how": "host client or API", "user": x[2], "ip": _ip(x[3])}
        x = _TASK.match(msg)
        if x:
            sign = _TASKS[x[2].rsplit(".", 1)[1].lower()]
            return {"what": "task", "sign": sign, "text": f"task {x[2]}" + (f" on virtual machine {x[1]}" if x[1] else "")}
        x = _EVENT.match(msg)
        text = x[1] if x else ""
    else:
        return None
    for kind, p in _HOSTD_EVENTS:
        if p.search(text):
            return {"what": "event", "sign": kind, "text": text[:300]}
    return None


def _hash(f) -> str:
    h = hashlib.sha256()
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
    f.seek(0)
    return h.hexdigest().upper()


def _files(p: Path):
    """(name, its lines as a stream, the SHA-256 of the file as given) for every ESXi log in a file, a folder or a support bundle. Nothing is unpacked to disk."""
    if p.is_file() and re.search(r"\.(?:tgz|tar\.gz|tar)$", p.name, re.I):
        with tarfile.open(p, "r:*") as t:
            for member in t:
                if member.isfile() and _NAME.search(member.name.rsplit("/", 1)[-1]):
                    f = t.extractfile(member)
                    yield f"{p.name}/{member.name}", _hash(f), (gzip.GzipFile(fileobj=f) if member.name.lower().endswith(".gz") else f)
        return
    for x in sorted(p.rglob("*")) if p.is_dir() else [p]:
        if x.is_file() and _NAME.search(x.name):
            with x.open("rb") as f:
                yield (x.relative_to(p.parent).as_posix() if p.is_dir() else x.name), _hash(f), (gzip.GzipFile(fileobj=f) if x.suffix.lower() == ".gz" else f)


def read_host(path, name: str = "") -> dict:
    """One ESXi host's logs. The host is called what the operator's folder or file is called: a local log does not name it."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"no such file or folder: {p}")
    r = {"host": name or (p.name if p.is_dir() else re.sub(r"\.(?:tgz|tar\.gz|tar|log|gz)$", "", p.name, flags=re.I)), "files": [], "reach": {}, "rows": [], "notes": [], "names": []}
    seen, names, undated, unread, known, repeated = {}, Counter(), 0, Counter(), set(), 0
    try:
        for label, digest, f in _files(p):
            log = _NAME.search(label.rsplit("/", 1)[-1])[1].lower()
            entry = {"name": _CONTROL.sub(" ", label), "log": log, "sha256": digest, "lines": 0, "used": 0}
            rows, mine, first, last = [], set(), "", ""
            try:
                while raw := f.readline(MAX_LINE):
                    entry["lines"] += 1
                    m = _LINE.search(_CONTROL.sub(" ", raw.decode("utf-8", "replace")).rstrip())
                    if m and (again := _LINE.match(m["msg"])):                  # a relay's own header stood before the host's line
                        m = again
                    if not m:
                        unread[log] += 1
                        continue
                    ts = m["ts"] + "Z" if m["z"] else ""
                    undated += not ts
                    if ts:
                        first, last = min(first or ts, ts, key=timeutil.key), max(last or ts, ts, key=timeutil.key)
                    if m["host"] and m["proc"]:
                        names[m["host"]] += 1
                    e = _parse(log, m)
                    if e:
                        entry["used"] += 1
                        mark = hashlib.sha256(raw.strip()).digest()
                        mine.add(mark)
                        if mark in known:                                     # copies of rotated logs overlap; within one file equal lines are separate events
                            repeated += 1
                            continue
                        rows.append({**e, "ts": ts, "stated": m["ts"], "source": f"{entry['name']} line {entry['lines']}"})
            except (OSError, EOFError, zlib.error) as exc:
                r["notes"].append(f"{entry['name']} could not be read to its end: {exc}.")
            r["files"].append(entry)
            if entry["lines"] and entry["sha256"] in seen:
                r["notes"].append(f"{entry['name']} is the same file as {seen[entry['sha256']]} and was counted once.")
                continue
            seen[entry["sha256"]] = entry["name"]
            r["rows"] += rows
            known |= mine
            if first:
                a, b = r["reach"].get(log, (first, last))
                r["reach"][log] = (min(a, first, key=timeutil.key), max(b, last, key=timeutil.key))
    except (OSError, EOFError, zlib.error, tarfile.TarError) as exc:
        r["notes"].append(f"{p.name} could not be read to its end: {exc}.")
    r["rows"].sort(key=lambda e: timeutil.key(e["ts"]))
    r["names"] = [n for n, _ in names.most_common(3)]
    if not r["files"]:
        r["notes"].append("No ESXi log was found here (auth.log, shell.log, hostd.log, vobd.log or vpxa.log). That is not a clean result.")
    missing = [f"{x}.log" for x in ("auth", "shell", "hostd") if x not in {f["log"] for f in r["files"]}]
    if r["files"] and missing:
        r["notes"].append(f"{', '.join(missing)} was not given, so " + "; ".join({"auth.log": "SSH logins", "shell.log": "typed commands", "hostd.log": "host client logins, tasks and events"}[x] for x in missing) + " are not known.")
    if repeated:
        r["notes"].append(f"{repeated:,} line(s) are in more than one file and were counted once.")
    if undated:
        r["notes"].append(f"{undated:,} line(s) give a time without a zone. They are shown as written and compared with nothing.")
    if unread["shell"]:
        r["notes"].append(f"{unread['shell']:,} line(s) of shell.log have no time of their own: the rest of a command typed over several lines. They were not read.")
    return r


def load(paths) -> list[dict]:
    """One entry per ESXi host. A folder that holds logs is one host; a folder of folders or of bundles is one host each."""
    out = []
    for p in map(Path, paths if isinstance(paths, (list, tuple)) else [paths]):
        if not p.exists():
            raise FileNotFoundError(f"no such file or folder: {p}")
        inner = sorted(x for x in p.iterdir() if x.is_dir() or re.search(r"\.(?:tgz|tar\.gz|tar)$", x.name, re.I)) if p.is_dir() else []
        own = p.is_file() or any(x.is_file() and _NAME.search(x.name) for x in p.iterdir())
        if own or not inner or (len(inner) == 1 and inner[0].is_dir() and inner[0].name.lower() in ("log", "logs", "var")):
            out.append(assess(read_host(p)))
        else:
            out += [assess(read_host(x)) for x in inner]
    return out


# --------------------------------------------------------------------------
# what it adds up to
# --------------------------------------------------------------------------
def _cite(e: dict) -> str:
    return f"{e['ts'] or e['stated'] + ' (as written)'} {e.get('user', '')}{': ' if e.get('user') else ''}{e['text']} [{e['source']}]"


def _logins(rows: list[dict], what: str) -> list[dict]:
    by: dict[tuple, dict] = {}
    for e in rows:
        if e["what"] == what:
            k = (e["user"].lower(), e["ip"], e["how"].split(" (")[0]) if what == "login" else (e["ip"], e["how"])
            r = by.setdefault(k, {"user": e["user"], "users": set(), "ip": e["ip"], "how": e["how"], "count": 0, "first": e["ts"] or e["stated"], "last": e["ts"], "times": [], "source": e["source"]})
            r["count"] += 1
            r["users"].add(e["user"].lower())
            r["last"] = e["ts"] or r["last"]
            if e["ts"]:
                r["times"].append(e["ts"])
    return [{**r, "users": sorted(r["users"])[:20], "user_count": len(r["users"])} for r in by.values()]


def assess(r: dict) -> dict:
    """The rows as logins, commands, changes, findings and leads. The rows themselves are not kept."""
    acts, commands, rows = [], [], r.pop("rows")
    for e in rows:
        if e["what"] == "command":
            found, e = signs(e["text"]), {**e, "many": bool(_LOOP.search(e["text"][:8000]))}
            e["text"] = _safe(e["text"])
            commands.append({"ts": e["ts"] or e["stated"], "user": e["user"], "text": e["text"], "does": "; ".join(w for _, w in found), "how": e["how"], "source": e["source"]})
            acts += [{**e, "sign": s} for s, _ in found]
        elif e["what"] in ("event", "task"):
            acts.append({**e, "many": False})
    by: dict[str, list] = {}
    for a in acts:
        by.setdefault(a["sign"], []).append(a)
    stops = by.get("stop", [])

    def near(sign: str, a: dict) -> list[dict]:
        return [b for b in by.get(sign, []) if a["ts"] and b["ts"] and abs(timeutil.seconds_between(a["ts"], b["ts"]) or 0) <= NIGHT]
    findings, leads = [], []
    def many(a: dict) -> bool:
        """One command for all of them, or several in the same hour (a typed command and its task are one stop)."""
        kinds = Counter(b["what"] for b in near("stop", a))
        return a["many"] or max(kinds.values(), default=0) >= MANY
    anchor = next((a for a in stops if a["ts"] and many(a) and any(b["what"] == "command" for b in near("run", a))), None)
    beside = {s: near(s, anchor) for s in ("run", "snapshots", "unsigned", "logs", "firewall", "look")} if anchor else {}
    if anchor:
        also = [MEANS[s] for s in ("snapshots", "unsigned", "logs", "firewall") if beside[s]]
        ev = sorted([anchor, *[x for s in ("run", "snapshots", "unsigned", "logs") for x in beside[s][:3]]], key=lambda x: timeutil.key(x["ts"]))
        findings.append(item("esxi_shutdown", "T1489", "finding", anchor["ts"], f"on {r['host']}, virtual machines were stopped and a program from outside ESXi was made runnable or started within an hour"
                             + (f"; in the same hour {', and '.join(also)}" if also else ""), [_cite(x) for x in ev],
                             "The logs show the preparation. Whether files were encrypted shows only on the datastore."))
        if beside["snapshots"]:
            findings.append(item("esxi_snapshots", "T1490", "finding", beside["snapshots"][0]["ts"], f"on {r['host']}, snapshots were removed in the same hour", [_cite(x) for x in beside["snapshots"][:5]]))
    needs = {"stop": "whether this was planned maintenance", "snapshots": "whether a backup job or an administrator removed them", "unsigned": "who installed something that needed it, and what", "logs": "a copy of the logs from a syslog server",
             "firewall": "the change record", "tunnel": "what the other end of the tunnel is", "account": "the change record for this account", "ssh": "who asked for remote access, and whether it was switched off again",
             "run": "the file itself and its hash", "fetch": "the file itself and its hash"}
    used = {id(x) for xs in beside.values() for x in xs} | {id(anchor)}
    for sign, meaning in MEANS.items():
        rest = [a for a in by.get(sign, []) if id(a) not in used]
        if rest:
            leads.append(item(f"esxi_{sign}", "", "lead", next((a["ts"] for a in rest if a["ts"]), ""), f"on {r['host']}, {meaning} ({len(rest)} record(s))", [_cite(a) for a in rest[:5]], needs=[needs[sign]]))
    leads.sort(key=lambda x: timeutil.key(x["ts"]))
    # what matters first when the list has to be cut
    kept = commands if len(commands) <= KEEP else sorted(sorted(commands, key=lambda c: not c["does"])[:KEEP], key=lambda c: timeutil.key(c["ts"]))
    r.update(logins=_logins(rows, "login"), rejected=sorted(_logins(rows, "rejected"), key=lambda x: -x["count"]), commands=kept, command_count=len(commands), findings=findings, leads=leads)
    return r


def relate(hosts: list[dict], campaign: dict, vpn: dict | None = None) -> list[dict]:
    """Say where each login came from when a case knows the address: another host of the case, and whether that one was already compromised, or a VPN session.
    A login from a case host is shown beside the attack path and never becomes part of it: the ESXi host has no package and its clock was not measured."""
    from .vpn import _holders, _periods
    owners = {ip: h for h in campaign.get("hosts") or [] for ip in h.get("ips") or []}
    since = {h["host"]: h.get("attack_start") or "" for h in campaign.get("hosts") or [] if h.get("compromised")}
    for p in campaign.get("pivot_chain") or []:
        if p.get("kind") == "pivot" and p.get("ts"):
            since[p["to"]] = min(since.get(p["to"]) or p["ts"], p["ts"], key=timeutil.key)
    held = _periods(vpn["sessions"]) if vpn else {}
    for r in hosts:
        for x in r["logins"] + r["rejected"]:
            x["from"] = []
            times = x.pop("times", [])
            h = owners.get(x["ip"])
            if h:
                start = since.get(h["host"], "")
                after = [t for t in times if start and timeutil.key(t) >= timeutil.key(start)]
                x["from"].append(f"{h['host']}" + (f", which was compromised from {start} on; {len(after)} of these {x['count']} came after that, first at {after[0]}" if after else ""))
                x["after_compromise"] = len(after)
            for s in {id(s): s for t in times if x["ip"] in held for s, _, outside in _holders(held[x["ip"]], timeutil.parse(t).timestamp()) if not outside}.values():
                x["from"].append(f"the VPN session of {s['user']} from {s['public_ip'] or 'an unknown address'} [{s['sources'][0]}]")
    return hosts


def summary(hosts: list[dict]) -> dict:
    """The case's ESXi section."""
    return {"count": sum(len(h["findings"]) + len(h["leads"]) for h in hosts), "hosts": hosts,
            "limits": ["The ESXi host's clock was not measured, so its times can be off by its clock error.",
                       "ESXi keeps few and small logs. On a host that starts from USB, SD or the network they can be lost at a restart. What is not in them is not shown to be absent.",
                       "Values of password options in commands are not shown here. They are in the log itself."]}


def lines(h: dict) -> list[str]:
    """One host in plain lines, for the terminal and the planner."""
    out = [f"{h['host']}" + (f" (named {', '.join(h['names'])} in its lines)" if h["names"] else "") + ": " + ("; ".join(
        f"{k}.log {a} to {b}" for k, (a, b) in sorted(h["reach"].items())) or "no line with a usable time")]
    out += [f"FINDING {x['technique']} {x['ts']}: {x['statement']}. {x['caveat']}".rstrip() + f" Evidence: {'; '.join(x['evidence'])}" for x in h["findings"]]
    out += [f"lead {x['ts']}: {x['statement']}. Needs: {', '.join(x['needs'])}. {'; '.join(x['evidence'][:2])}" for x in h["leads"]]
    out += [f"login: {x['user']} by {x['how']} from {x['ip'] or 'an address not recorded'}" + (f" ({'; '.join(x['from'])})" if x.get("from") else "")
            + f", {x['count']} time(s), {x['first']} to {x['last'] or '?'} [{x['source']}]" for x in sorted(h["logins"], key=lambda x: -x.get("after_compromise", 0))[:20]]
    out += [f"{len(h['logins']) - 20} more login source(s)"] if len(h["logins"]) > 20 else []
    out += [f"rejected: {x['count']} time(s) from {x['ip'] or 'an address not recorded'} for {x['user_count']} user(s), {x['first']} to {x['last'] or '?'} [{x['source']}]" for x in h["rejected"][:5]]
    out += [f"{h['command_count']} command(s) were typed or sent"] if h["command_count"] else []
    return out + [f"! {n}" for n in h["notes"]]
