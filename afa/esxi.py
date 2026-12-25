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
night. Those are leads. A finding needs a program of the intruder's own beside them, and one more sign.

A typed command can hold any text, also text that looks like a log line. So a line counts only when its time
stands at its start, and only from the process that writes that log.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import re
import tarfile
import zlib
from bisect import bisect_left, bisect_right
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

from . import esxilive, servers, timeutil
from .findings import item

LOGS = ("auth", "shell", "hostd", "vobd", "vpxa")
_NAME = re.compile(r"(.{0,200}[_-])?(auth|shell|hostd|vobd|vpxa)(?:\.log(?:[.-]\d{1,14}|\.old|\.txt)?|\.\d{1,3}(?:\.log)?)(?:\.gz)?", re.I)
_LIKE = re.compile(r"(?:auth|shell|hostd|vobd|vpxa)\b.{0,80}\.log|(?:auth|shell|hostd|vobd|vpxa)[ .(].{0,80}log|(?:auth|shell|hostd|vobd|vpxa)\.log", re.I)
_BUNDLE = re.compile(r"\.(?:tgz|tar\.gz|tar|afa)$", re.I)
_PACKED = re.compile(r"\.(?:tgz|tar|tar\.\w{1,4}|zip|7z|rar|txz|tbz2?)$", re.I)
_PLAIN_FOLDERS = {"", ".", "log", "logs", "run", "var", "scratch", "vmfs"}                   # folders every host has: they do not name one
WRITERS = {"auth": {"sshd", "sshd-session", "sshd-auth", "ssh"}, "shell": {"shell", "esxshell", "esxishell", "sh", "ash"}, "hostd": {"hostd"}, "vobd": {"vobd"}, "vpxa": {"vpxa"}}
MAX_LINE, KEEP, MAX_FILE = 1 << 16, 500, 1 << 30
NIGHT = 3600                        # s: how close together the parts of one act lie
MANY = 5                            # servers stopped one by one that count as "many"
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_ISO = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)?"
_SEV = r"(?:(?:[A-Z][a-z]\(\d{1,3}\)|info|warning|error|verbose|trivia|panic)\s{1,3})?"
_RELAY = r"(?:<\d{1,3}>)?(?:(?:[A-Z][a-z]{2}\s{1,2}\d{1,2} \d\d:\d\d:\d\d|" + _ISO + r")\s(?P<relay>[\w.:-]{1,255})\s{1,3})"
# "2024-12-12T04:45:59.543Z In(38) sshd[71874]: message", alone or behind one relay's header, or with the relay's time only
_LINES = [re.compile(x) for x in (
    rf"(?:<\d{{1,3}}>)?{_RELAY}?(?P<ts>{_ISO}):?\s{{1,3}}{_SEV}(?:(?P<host>[\w.-]{{1,255}})\s{{1,3}})?{_SEV}(?:\w{{1,40}}:\s{{1,3}}{_SEV})?(?P<proc>[A-Za-z][\w.-]{{0,60}})(?:\[\w{{1,20}}\]:?|(?<=vobd):)\s{{0,3}}(?P<msg>.*)$",
    rf"<\d{{1,3}}>1 (?P<ts>{_ISO}) (?P<host>[\w.-]{{1,255}}) (?P<proc>[A-Za-z][\w.-]{{0,60}}) \S{{1,60}} \S{{1,60}} (?:-|\[[^\]]{{0,400}}\])\s{{1,2}}(?P<msg>.*)$",
    rf"(?:<\d{{1,3}}>)?(?P<ts>[A-Z][a-z]{{2}}\s{{1,2}}\d{{1,2}} \d\d:\d\d:\d\d)\s(?P<host>[\w.:-]{{1,255}})\s{{1,3}}{_SEV}(?P<proc>[A-Za-z][\w.-]{{0,60}})\[\w{{1,20}}\]:?\s{{0,3}}(?P<msg>.*)$",
    rf"(?P<ts>{_ISO}):\s{{1,3}}(?P<msg>\[\w{{1,60}}\]\s\d{{1,20}}us:.*)$")]                      # vobd.log before ESXi 8 names no process
_BLOCK = re.compile(r"^\[(?:Originator@|[A-Z0-9]{6,16}\s)[^\]]{0,600}\]\s?")
_VOB = re.compile(r"^\[\w{1,60}\]\s\d{1,20}us:\s\[([\w.]{1,120})\]\s?(.*)")
_EVENT = re.compile(r"^Event \d{1,12} : (.*)")
_ADDRESS = r"([0-9A-Fa-f.:]{2,45}(?:%\w{1,20})?)"
_FROM = re.compile(rf" from {_ADDRESS}(?: port \d{{1,5}}(?: ssh2)?(?:: \w{{1,20}} SHA256:\S{{1,60}})?)?$")

# A command that may hold a secret is shown as its known words, options, paths and addresses only. Nothing tries to find the secret itself.
_MAY_HOLD = re.compile(r"(?i)pass|pwd|\bpw\b|secret|token|psk|key|bearer|authori|communit|credential|cookie|licen[sc]e|\bsig=|\bchap\b|domainjoin|shadow|ipmitool|\bvicfg-|\s-U\s{0,3}[^\s%]{1,100}%|<<<|://[^\s/]{0,400}@"
                       r"|\b(?:7z\w?|rar|zip|unzip|mysql\w{0,20}|psql|openssl|smbclient|snmp|ftp|rclone|mega\w{0,20}|ldap\w{0,20})\b|\baccount\s+(?:add|set)\b")
_DASH_P = re.compile(r"\s-p(?!\s|$|\d{1,5}(?:\s|$))|\s-[pP]\s+(?!\d{1,5}(?:\s|$)|[/.])")
_ORDINARY_P = re.compile(r"\s{0,3}(?:sudo\s+)?(?:cp|find|ls|tar|ps|mkdir|nc|scp|touch|rsync|install|test|read|chmod|du)\s")
_KNOWN = set("""esxcli localcli vim-cmd system account add set remove list get permission passwd chpasswd echo printf cat tee sshpass ssh scp sftp ftp curl wget openssl enc smbclient snmp mysql 7z 7za 7zr rar zip unzip rclone
root sh bash python python3 for do done while if then fi in xargs awk grep sed cp mv rm vi chmod chown nohup setsid exec export network firewall ruleset software vib profile component install update acceptance settings
advanced kernel encryption hostd vmsvc getallvms true false admin user stdin""".split())
_TAKES_SECRET = re.compile(r"(?i)--?(?:p|c|u|k|w|s|user|h|d|data|header|communities|\w{0,30}(?:pass|pwd|secret|token|psk|key|cred)[\w-]{0,30})$")


# with `always`: paths under the usual top folders, and the variables every shell has
_PLAIN_WORD = re.compile(r"[<>&\d]{0,3}/(?:Applications|Library|System|Users|Volumes|private|bin|boot|data|dev|etc|home|lib\d{0,2}|lost\+found|media|mnt|opt|proc|root|run|sbin|srv|sys|tmp|usr|var|vmfs|backup)(?:/[\w./*-]{0,200})?|\$(?:HOME|PATH|USER|SHELL|PWD|HISTFILE|TMPDIR|LOGNAME)|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?|[<>&]{1,2}\d?")


def _may_hold(command: str) -> bool:
    if re.search(r"(?i)\b(?:curl|wget)\b", command) and re.search(r"\s(?:-\w{0,10}[ubH]|--user)", command):
        return True
    return bool(_MAY_HOLD.search(command) or any(_DASH_P.search(part) and not _ORDINARY_P.match(part) for part in re.split(r"[;&|]", command)))


def _safe(command: str, known: set[str] = _KNOWN, always: bool = False) -> str:
    """A command as it can be shown, at most 400 characters. The rest stays in the customer's log. With `always`, every
    command is shown as its known words, options, paths and addresses only (afa/linux.py: any program can take a secret there)."""
    if not always and not _may_hold(command):
        return command if len(command) <= 400 else command[:400] + " [cut]"
    out, after, quote, said = [], False, "", False                 # after: the last word takes a secret. quote: still inside its quotes. said: inside what echo passes on
    pipes = bool(re.search(r"(?i)\b(?:ch)?passwd\b|openssl|<<<", command))
    for w in command[:4000].split():
        core = w.strip("\"'`;()|&")
        glue = bool(re.fullmatch(r"[|&;<>(){}$`]{1,3}", w))
        if quote:
            shown, quote = "[not shown]", "" if w.rstrip(";)|&").endswith(quote) else quote
        elif said and not (glue and w[0] in "|;&"):
            shown, said = "[not shown]", not re.search(r"[|;]$", w)
        elif after and not glue and not core.startswith("--"):
            shown = "[not shown]"
            if w[0] in "\"'" and not (len(w) > 1 and w.rstrip(";)|&").endswith(w[0])):
                quote = w[0]
            after = False
        elif option := re.match(r"--[a-z][a-z-]{0,40}|-[A-Za-z](?![A-Za-z]*-)", core):
            whole = core == option[0]
            shown, after = w if whole else option[0] + "[not shown]", whole and bool(_TAKES_SECRET.match(core))
        else:
            address = re.search(r"(?:^|@)((?:\d{1,3}\.){3}\d{1,3}|(?<=@)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,6})(?=[:/]|$)(?!.*@)", core)
            name = re.match(r"([A-Za-z_]\w{0,40}=)", core)
            said = pipes and core.lower() in ("echo", "printf")
            if always and core[:1] in "$/<>&0123456789" and not glue and not _PLAIN_WORD.fullmatch(core):
                shown = "[not shown]"
            elif glue or core.lower() in known or re.fullmatch(r"[<>&\d]{0,3}/[\w./*-]{1,200}|(?:vmsvc|hostsvc)/[\w./]{1,80}|\$\w{1,20}", core):
                shown = w
            elif always and (url := re.match(r"(\w{2,8}://)(?:[^/@]{0,300}@)?([\w.-]{1,255}(?::\d{1,5})?)(?=[/?#]|$)(.*)", core)):
                known_host = "." in url[2] or url[2].split(":")[0] == "localhost"          # a single word there can be anything
                shown = url[1] + (url[2] if known_host else "[not shown]") + ("/[not shown]" if len(url[3]) > 1 else url[3])
            elif name:
                shown = name[1] + "[not shown]"
            elif address:
                shown = ("" if core.startswith(address[1]) else "[not shown]@") + address[1]
            else:
                shown = "[not shown]"
            if glue and w[0] in "|;&":
                after = said = False
        if not (shown == "[not shown]" and out and out[-1] == shown):
            out.append(shown)
    text = " ".join(out)
    return text if len(text) <= 400 else text[:400] + " [cut]"


def _ip(v: str) -> str:
    try:
        a = ip_address((v or "").strip("[]").split("%")[0])
        return str(getattr(a, "ipv4_mapped", None) or a)
    except ValueError:
        return ""


# --------------------------------------------------------------------------
# what a typed command does. The first pattern that fits names it; `sign` is what the rules below count
# --------------------------------------------------------------------------
_PLACE = r"(?:/tmp|/var/tmp|/scratch|/vmfs/volumes|/var/run|/dev/shm|/store|/locker|\.)/"
def _write(path: str) -> str:
    """The path is what is written to: behind >, tee, vi or sed -i, or the last word of cp or mv."""
    return (rf">\s{{0,3}}{path}|\b(?:tee|vi)\s{{1,3}}(?:-a\s{{1,3}})?{path}|\bsed\s{{1,3}}-i.{{0,200}}\s{path}|\b(?:cp|mv)\s.{{1,200}}\s{path}[^\s;&|]{{0,100}}\s{{0,3}}(?:$|[;&|])")


_LOGS = r"/(?:var/(?:run/)?|scratch/)log\b"
_ACROSS = "(?:across)"                       # marks a pattern that may reach over ; and | . Every other one stays inside one simple command
_WEAK = ("accepts packages without a trusted signature", "installs a package without checking its signature")     # also how a community driver is installed
_DOES = [(sign, re.compile(p.replace(_ACROSS, "") if p.startswith(_ACROSS) else p.replace(".{", "[^;&|]{"), re.I), what) for sign, p, what in (
    ("stop", r"\b(?:esxcli|localcli)\b.{0,80}\bvm\s+process\s+kill\b", "stops a virtual machine by its process"),
    ("stop", r"\bvim-cmd\s+vmsvc/power\.(?:off|suspend)\b", "powers a virtual machine off"),
    ("shutdown", r"\bvim-cmd\s+vmsvc/power\.shutdown\b", "asks a virtual machine to shut down"),
    ("stop", r"\b(?:pkill|killall)\b.{0,40}\bvmx", "stops every virtual machine process"),
    ("stop", _ACROSS + r"\bvmx\b[^;]{0,200}(?:\|\s{0,3}|\bxargs\s[^|;]{0,60})kill\b|(?:^|[;&|]\s{0,3})kill\s[^;&]{0,200}\bvmx\b", "stops virtual machine processes"),
    ("destroy", r"\bvmsvc/(?:destroy|unregister)\b|\brm\b.{0,200}/vmfs/volumes/|\bfind\s+/vmfs/volumes.{0,200}\s-(?:delete|exec\s+rm)\b|\bvmkfstools\b.{0,80}\s(?-i:-U|--deletevirtualdisk)\b", "removes a virtual machine or files on a datastore"),
    ("destroy", _ACROSS + r"\bcd\s+/vmfs/volumes[^|]{0,200}\brm\s", "removes files on a datastore"),
    ("autostart", r"\bautostartmanager/enable_autostart\s+(?:0|false)\b", "stops virtual machines from starting with the host"),
    ("persist", _write(r"(?:/var/spool/cron|/etc/rc\.local)"), "changes what the host runs by itself"),
    ("snapshots", r"\bvim-cmd\s+vmsvc/snapshot\.remove(?:all)?\b", "removes snapshots"),
    ("unsigned", r"\bset\b.{0,100}\bexecInstalledOnly\b.{0,60}(?:\s|=)(?:0|false|off|no)\b|\s(?:-i|--int-value)[=\s]0\b.{0,60}\bexecInstalledOnly\b", "lets programs run that were not installed as a signed package"),
    ("unsigned", r"\badvcfg\b.{0,60}\s(?:-s|--set)\s+0\s+\S{0,40}execInstalledOnly\b", "lets programs run that were not installed as a signed package"),
    ("unsigned", r"\brequire-exec-installed-only[=\s]+(?:false|0|f|no)\b", "lets programs run that were not installed as a signed package"),
    ("unsigned", r"\bsoftware\s+acceptance\s+set\b.{0,40}\bCommunitySupported\b", _WEAK[0]),
    ("unsigned", r"\bsoftware\s+(?:vib|profile|component)\s+(?:install|update)\b.{0,300}\s(?-i:--no-sig-check|--force|-f)\b", _WEAK[1]),
    ("package", r"\bsoftware\s+(?:vib|component)\s+install\b", "installs a package"),
    ("logs", _ACROSS + rf"\bcd\s+{_LOGS}[^|]{{0,200}}\b(?:rm|truncate|shred)\s", "removes logs"),
    ("logs", rf"\b(?:rm|truncate|shred)\s.{{0,200}}(?:{_LOGS}/?(?:\s|$|[*]|\S{{0,60}}(?:[*]|(?:auth|shell|hostd|vobd|vpxa|syslog|vmkernel|vmkwarning|esxupdate)\b))|\.ash_history)|\bfind\s+{_LOGS}.{{0,200}}\s-(?:delete|exec\s+rm)\b|>\s{{0,3}}{_LOGS}/", "removes logs or the shell's history"),
    ("logs", r"\bunset\s+HISTFILE\b|\bHISTFILE=|\bHISTSIZE=0|/etc/init\.d/(?:vm)?syslogd?\s+stop|\bsyslog\s+config\s+set\b.{0,200}--logdir", "stops commands or logs being kept where they were"),
    ("logging", r"\bsyslog\s+config\s+set\b", "changes where logs are sent"),
    ("firewall", r"\bnetwork\s+firewall\s+(?:unload|set\b.{0,80}(?:enabled|default-action|\s-e|\s-d)[=\s]+(?:false|f|0|true)\b)|\bfirewall\s+ruleset\s+set\b.{0,200}(?:enabled|\s-e\s)", "changes the firewall"),
    ("tunnel", r"\bssh\s.{0,300}(?<=\s)(?-i:-\w{0,6}[RDL])(?:\s|\d)", "opens an SSH tunnel through the host"),
    ("account", r"\bsystem\s+account\s+(?:add|set|remove)\b|\bsystem\s+permission\s+set\b|(?:^|[;&|]\s{0,3})(?:ch)?passwd\b|" + _write(r"\S{0,100}authorized_keys"), "changes an account, a password or a login key"),
    ("ssh", r"\bvim-cmd\s+hostsvc/(?:enable|start)_(?:ssh|esx_shell)\b|\bSSH\s+start\b", "switches remote access on"),
    ("run", rf"(?:^|[;&|(]\s{{0,3}}|(?<![\w./-])(?:/(?:usr/)?bin/)?(?:nohup|setsid|sh|bash|python[\d.]{{0,5}}|busybox|exec|do|time|timeout\s+\S{{1,10}})\s{{1,3}}(?:-\w{{1,10}}\s{{1,3}}){{0,3}}){_PLACE}\S", "starts a program from a data folder"),
    ("run", r"(?:^|[;&|(]\s{0,3}|\b(?:nohup|setsid|exec|do)\s{1,3})(?:/(?:usr/)?bin/)?(?:sh|bash|python[\d.]{0,5})\s{1,3}(?:-\w{1,10}\s{1,3}){0,3}(?![-/])\S{1,200}\.(?:py|sh)\b", "starts a script"),
    ("run", r"\bchmod\s+(?:\S{1,20}\s+){0,3}(?:[ugoa]*\+\w*x\w*|0?(?=[0-7]{0,2}[1357])[0-7]{3})\s+\S", "makes a file runnable"),
    ("fetch", r"\b(?:wget|curl)\b.{0,200}://", "downloads a file"),
    ("look", r"\bvm\s+process\s+list\b|\bvmsvc/getallvms\b|\bstorage\s+filesystem\s+list\b|\bvm-support\b", "lists the virtual machines or the storage"),
)]
MEANS = {"stop": "virtual machines were stopped", "shutdown": "virtual machines were asked to shut down", "destroy": "virtual machines or files on a datastore were removed",
         "autostart": "virtual machines were kept from starting with the host", "persist": "what the host runs by itself was changed", "package": "a package was installed", "logging": "where logs are sent was changed", "snapshots": "snapshots were removed", "unsigned": "the check for signed programs was switched off", "logs": "logs were removed or redirected",
         "firewall": "the firewall was changed", "tunnel": "an SSH tunnel was opened", "account": "an account, a password or a login key was changed", "ssh": "remote access was switched on",
         "run": "a program outside ESXi's own was made runnable or started", "fetch": "a file was downloaded"}
_LOOP = re.compile(r"\bfor\s+\w+\s+in\b|\bwhile\s+read\b|\bxargs\b|\bvmx-?\*|\b(?:pkill|killall)\b|\bsystem\(|\bkill\b[^;]{0,60}(?:\$\(|`)[^)`]{0,200}\bvmx\b|\bprocess\s+kill\b[^;]{0,120}(?:\$\(|`)[^)`]{0,200}\bprocess\s+list\b|\b(?:getallvms|process\s+list)\b.{0,400}(?:\bkill\b|/power\.|/snapshot\.remove)", re.I)
_CHOSEN = re.compile(r"\bgrep\s(?!\s{0,3}-\w{0,5}v)(?![^|;]{0,60}(?:vmx|world|\bid\b|name|\[0-9\]|\[\[:digit|\\d))|(?:-w|--world-id)[=\s]{1,3}\d|/(?:power|snapshot)\.\w{1,12}\s+\d", re.I)       # one named machine, not all of them
_FORCED = re.compile(r"\bprocess\s+kill\b[^;|]{0,80}(?:-t|--type)[=\s]{1,3}(?:force|hard)\b|\bkill\b[^;|]{0,40}\s-(?:9|KILL)\b|\b(?:pkill|killall)\b[^;|]{0,40}\bvmx|\bkill\s+-(?:9|KILL)\b", re.I)
_WHICH = re.compile(r"(?:-w|--world-id)[=\s]{1,3}\"?(\d{1,12})|/(?:power|snapshot)\.\w{1,12}\s+(\d{1,12})|on virtual machine (\S{1,40})")


def signs(command: str) -> list[tuple[str, str]]:
    out = {}
    for sign, p, what in _DOES:
        if sign not in out and p.search(command):
            out[sign] = what
    return list(out.items())


# --------------------------------------------------------------------------
# lines
# --------------------------------------------------------------------------
_HOSTD_EVENTS = [(kind, re.compile(p, re.I)) for kind, p in (
    ("ssh", r"^(?:SSH access has been enabled|SSH for the host \S{1,255} has been enabled|The ESXi (?:command line|Shell) .{0,120}enabled|ESXi Shell for the host \S{1,255} has been enabled)"),
    ("firewall", r"^Firewall (?:has been disabled|configuration has changed)"),
    ("account", r"^Account .{1,200} was (?:created|updated|removed) on host|^(?:The )?password (?:was changed|for)\b|^Permission (?:created|changed) for"),
    ("unsigned", r"^[\w ]{0,60}\bacceptance level (?:has been |was )?changed"),
    ("logs", r"^(?:The )?(?:syslog|log) .{0,80}(?:changed|stopped)"),
)]
_TASK = re.compile(r"^Task Created : haTask-(?:ha-host-|ha-folder-root-)?([\w-]{0,40}?)-?vim\.(VirtualMachine\.(?:powerOff|terminate|suspend|shutdownGuest|removeAllSnapshots|unregister)|ManagedEntity\.destroy"
                   r"|vm\.Snapshot\.remove|host\.LocalAccountManager\.(?:createUser|updateUser|changePassword))-\d{1,12}")
_TASKS = {"poweroff": "stop", "terminate": "stop", "suspend": "stop", "shutdownguest": "shutdown", "removeallsnapshots": "snapshots", "remove": "snapshots", "unregister": "destroy", "destroy": "destroy",
          "createuser": "account", "updateuser": "account", "changepassword": "account"}


def _parse(log: str, m: re.Match) -> dict | None:
    """One line -> {"what": login | rejected | command | event | task, ...}, or None. Every form is matched from the start of the
    message, because what follows can be text that somebody typed."""
    proc, msg = (m.groupdict().get("proc") or log).lower(), _BLOCK.sub("", m["msg"].strip())
    if proc not in WRITERS[log]:
        return None
    if proc.startswith("sshd"):
        x = re.match(r"Accepted (\S{1,60}) for (.{1,200}?) from ([0-9A-Fa-f.:]{2,45}(?:%\w{1,20})?) port \d", msg)
        if x:
            return {"what": "login", "how": f"SSH ({x[1]})", "user": x[2], "ip": _ip(x[3])}
        x = re.match(r"(?:Failed \S{1,60} for (?:invalid user )?|error: PAM: .{1,80}? for (?:illegal user |invalid user )?)(.{0,4000})$", msg)
        if x:
            end = _FROM.search(msg)
            return {"what": "rejected", "how": "SSH", "user": (x[1][:max(0, end.start() - x.start(1))] if end else x[1])[:200], "ip": _ip(end[1]) if end else ""}
        x = re.match(r"User '(.{1,100}?)' running command '(.*)'$", msg)
        return {"what": "command", "how": "sent with an SSH login", "user": x[1], "text": x[2]} if x else None
    if log == "shell":
        x = re.match(r"\[(.{1,100}?)\]:\s(.*)", msg)
        return {"what": "command", "how": "typed in a shell", "user": x[1], "text": x[2]} if x else None
    if proc == "ssh" and re.match(r"SSH login enabled", msg):
        return {"what": "event", "sign": "ssh", "text": msg[:200]}
    if proc == "vobd":
        x = _VOB.match(msg)
        text = x[2] if x else ""
    elif proc == "hostd":
        x = re.match(rf"(Accepted|Rejected) password for user (.{{1,200}}) from {_ADDRESS}(?: - session=[\w-]{{1,60}})?$", msg)
        if x and "] " not in msg:                                              # the last address is hostd's own; a second header would be typed text
            return {"what": "login" if x[1] == "Accepted" else "rejected", "how": "host client or API", "user": x[2], "ip": _ip(x[3])}
        x = _TASK.match(msg)
        if x:
            sign = _TASKS[x[2].rsplit(".", 1)[1].lower()]
            return {"what": "task", "sign": sign, "text": f"task {x[2]}" + (f" on virtual machine {x[1]}" if x[1] else "")}
        x = _EVENT.match(msg)
        text = x[1] if x else ""
    else:
        return None
    x = re.match(rf"SSH session was opened for '?(.{{1,200}})@{_ADDRESS}'?\.?$", text)
    if x:
        return {"what": "login", "how": f"SSH, as {log}.log saw it", "user": x[1], "ip": _ip(x[2])}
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


def _log_of(path: str) -> str:
    """Which log a file is, by its name; '' for anything else, such as the service of the same name in etc/init.d."""
    *folders, name = path.replace("\\", "/").split("/")
    m = _NAME.fullmatch(name)
    return m[2].lower() if m and not {"etc", "bin", "init.d"} & {f.lower() for f in folders} else ""


def _left_out(path: str) -> str:
    """Why a file that may hold logs is not read, or ''."""
    *folders, name = path.split("/")
    if _PACKED.search(name):
        return "is an archive"
    return "has the name of a log in a form that is not known here" if _LIKE.search(name) and not {"etc", "bin", "init.d"} & {f.lower() for f in folders} else ""


def _files(paths: list[Path], notes: list[str]):
    """(name, which log, SHA-256 of the file as given, its lines as a stream) for every ESXi log in files, a folder or a support bundle. Nothing is
    unpacked to disk, and what is left out (links, archives inside) is noted."""
    for p in paths:
        ours = p.is_file() and esxilive.is_stream(p)
        if ours and esxilive.Part(p).empty:
            notes.append(f"{p.name} holds no log.")
            continue
        if ours or p.is_file() and _BUNDLE.search(p.name):
            with tarfile.open(p, "r:*") if not ours else tarfile.open(fileobj=io.BufferedReader(esxilive.Part(p)), mode="r|") as t:
                for member in t:
                    log = _log_of(member.name)
                    if member.isfile() and log:
                        f = t.extractfile(member)
                        if ours:                    # it is read once from its start to its end
                            f = io.BytesIO(f.read(MAX_FILE))
                        yield f"{p.name}/{member.name}", log, _hash(f), (gzip.GzipFile(fileobj=f) if member.name.lower().endswith(".gz") else f)
                    elif log or member.isfile() and _left_out(member.name):
                        notes.append(f"{p.name}/{member.name} {_left_out(member.name) or 'is a link'} and was not read.")
            continue
        for x in sorted(p.rglob("*")) if p.is_dir() else [p]:
            label = x.relative_to(p.parent).as_posix() if p.is_dir() else x.name
            log = _log_of(x.relative_to(p).as_posix() if p.is_dir() else x.name)
            away = p.is_dir() and x.is_symlink() and not (x.exists() and x.resolve().is_relative_to(p.resolve()))
            if away and (log or _LIKE.search(x.name) or x.is_dir()) or p.is_dir() and not log and x.is_file() and _left_out(label):
                notes.append(f"{label} {'is a link to somewhere else' if away else _left_out(label)} and was not read.")
            elif x.is_file() and log:
                with x.open("rb") as f:
                    yield label, log, _hash(f), (gzip.GzipFile(fileobj=f) if x.suffix.lower() == ".gz" else f)


def _name_of(p: Path) -> str:
    """The folder or bundle that names the host: past folders such as var/run/log that every host has."""
    q = p.resolve()
    if q.is_file():
        q = q.parent if _log_of(q.name) else q.with_name(_BUNDLE.sub("", q.name))
    while q.name.lower() in _PLAIN_FOLDERS and q != q.parent:
        q = q.parent
    return _CONTROL.sub(" ", q.name) or "ESXi host"


def read_host(path, name: str = "") -> dict:
    """One ESXi host's logs. The host is called what the operator's folder or file is called: a local log does not name it."""
    paths = [Path(x) for x in (path if isinstance(path, list) else [path])]
    own = esxilive.read(paths[0]) if len(paths) == 1 and paths[0].is_file() and esxilive.is_stream(paths[0]) else {}
    r = {"host": name or own.get("name") or _name_of(paths[0]), "own": own, "collection": str(paths[0]), "files": [], "reach": {}, "rows": [], "notes": [], "names": []}
    seen, names, undated, unread, known, repeated, long, strange, reach = {}, Counter(), 0, Counter(), set(), 0, 0, Counter(), {}
    lines_of: Counter = Counter()
    seen_as: dict[str, str] = {}
    try:
        for label, log, digest, f in _files(paths, r["notes"]):
            entry = {"name": _CONTROL.sub(" ", label), "log": log, "sha256": digest, "lines": 0, "used": 0}
            rows, mine = [], set()
            try:
                while raw := f.readline(MAX_LINE):
                    entry["lines"] += 1
                    if not raw.endswith(b"\n") and len(raw) == MAX_LINE:             # the rest of a very long line is not a line of its own
                        while (more := f.readline(MAX_LINE)) and not more.endswith(b"\n"):
                            pass
                        long += 1
                    line = _CONTROL.sub(" ", raw.decode("utf-8", "replace")).strip()
                    m = next((m for p in _LINES if (m := p.match(line))), None)
                    stamp = m["ts"] if m else ""
                    try:
                        away = re.search(r"[+-](\d\d):(\d\d)$", stamp)
                        bad = m and stamp[0].isdigit() and (timeutil.parse(stamp) is None or away and (int(away[1]) > 14 or int(away[2]) > 59))
                    except (ValueError, OverflowError):
                        bad = True
                    if not m or bad:
                        unread[log] += bool(line)
                        continue
                    ts = stamp if re.search(r"(?:Z|[+-]\d\d:\d\d)$", stamp) else ""
                    undated += not ts
                    g = m.groupdict()
                    said = next((n for n in (g.get("host"), g.get("relay")) if n and not n.lower().startswith("localhost")), "")
                    said = seen_as.setdefault(said.lower(), said)
                    names[said] += 1
                    strange[log] += (g.get("proc") or log).lower() not in WRITERS[log]
                    lines_of[log] += 1
                    if ts:
                        a, b = reach.setdefault(said, {}).get(log, (ts, ts))
                        reach[said][log] = (min(a, ts, key=timeutil.key), max(b, ts, key=timeutil.key))
                    e = _parse(log, m)
                    if e:
                        entry["used"] += 1
                        mark = hashlib.sha256(raw.strip()).digest()
                        mine.add(mark)
                        if mark in known:                                     # copies of rotated logs overlap; within one file equal lines are separate events
                            repeated += 1
                            continue
                        rows.append({**e, "ts": ts, "stated": stamp, "on": said, "source": f"{entry['name']} line {entry['lines']}"})
            except (OSError, EOFError, zlib.error) as exc:
                r["notes"].append(f"{entry['name']} could not be read to its end: {exc}.")
            r["files"].append(entry)
            if not entry["lines"]:
                r["notes"].append(f"{entry['name']} is empty.")
                continue
            if entry["sha256"] in seen:
                r["notes"].append(f"{entry['name']} is the same file as {seen[entry['sha256']]} and was counted once.")
                continue
            seen[entry["sha256"]] = entry["name"]
            r["rows"] += rows
            known |= mine
    except (OSError, EOFError, zlib.error, tarfile.TarError) as exc:
        r["notes"].append(f"{paths[0].name} could not be read to its end: {exc}.")
    r["rows"].sort(key=lambda e: timeutil.key(e["ts"]))
    r["names"] = [n for n, _ in names.most_common() if n]
    r["by_name"] = reach
    for spans in reach.values():
        for log, (a, b) in spans.items():
            x, y = r["reach"].get(log, (a, b))
            r["reach"][log] = (min(x, a, key=timeutil.key), max(y, b, key=timeutil.key))
    if not r["files"]:
        r["notes"].append("No ESXi log was found here (auth.log, shell.log, hostd.log, vobd.log or vpxa.log). That is not a clean result.")
    missing = [f"{x}.log" for x in ("auth", "shell", "hostd") if x not in {f["log"] for f in r["files"] if f["lines"]}]
    if r["files"] and missing:
        r["notes"].append(f"{', '.join(missing)} was not given, so " + "; ".join({"auth.log": "SSH logins", "shell.log": "typed commands", "hostd.log": "host client logins, tasks and events"}[x] for x in missing) + " are not known.")
    if repeated:
        r["notes"].append(f"{repeated:,} line(s) are in more than one file and were counted once.")
    if undated:
        r["notes"].append(f"{undated:,} line(s) give a time without a zone. They are shown as written and compared with nothing.")
    for log, n in unread.items():
        if n and not lines_of[log]:
            r["notes"].append(f"No line of {log}.log could be read with its time, out of {n:,}. That is not a clean result.")
        elif n:
            r["notes"].append(f"{n:,} line(s) of {log}.log do not start with a time that can be read and were not used. Most are the rest of an entry that spans several lines.")
    for log, n in strange.items():
        if n and n == lines_of[log]:
            r["notes"].append(f"No line of {log}.log is from the program that writes this log on ESXi, so nothing in it was used. That is not a clean result.")
    if long:
        r["notes"].append(f"{long:,} line(s) are longer than {MAX_LINE:,} characters. Only their start was read.")
    return r


def _apart(unit) -> list:
    """Files named esx-01_shell.log and esx-02_shell.log in one place are two hosts: [[files, name], ...]."""
    files = unit if isinstance(unit, list) else [x for x in sorted(unit.iterdir()) if x.is_file() and _log_of(x.name)] if isinstance(unit, Path) and unit.is_dir() else []
    by: dict[str, list] = {}
    for f in files:
        by.setdefault((_NAME.fullmatch(f.name)[1] or "").rstrip("_-"), []).append(f)
    return [[v, k or _name_of(v[0])] for k, v in by.items()] if len(by) > 1 else [unit]


def _by_name(r: dict) -> list[dict]:
    """A syslog server's copy can hold several hosts. Each host its lines name is read on its own, so no conclusion is drawn across them."""
    reach = r.pop("by_name")
    if len(r["names"]) < 2 or r.get("own"):
        return [r]
    note = f"These logs name {len(r['names'])} hosts in their lines. Each is shown on its own; the file notes are about all of them."
    short = Counter(n.split(".")[0].lower() for n in r["names"] if not _ip(n))
    if any(c > 1 for c in short.values()):
        note += " Some of these names may be one host written in two ways: " + ", ".join(n for n in r["names"] if short[n.split(".")[0].lower()] > 1) + ". Read them together."
    out = []
    for n in [*r["names"], *([""] if "" in reach else [])]:
        rows = [e for e in r["rows"] if e["on"] == n]
        out.append({**r, "host": n or r["host"] + ", lines without a name", "names": [], "rows": rows, "reach": reach.get(n, {}), "files": [dict(f) for f in r["files"]], "notes": [note, *r["notes"]]})
    return out


def load(paths) -> list[dict]:
    """One entry per ESXi host. A folder that holds logs, or an unpacked support bundle, is one host; a folder of those is one host each. Single log files from one folder are one host."""
    units, loose, left = [], {}, []
    for p in map(Path, paths if isinstance(paths, (list, tuple)) else [paths]):
        if not p.exists():
            raise FileNotFoundError(f"no such file or folder: {p}")
        if p.is_file():
            if _log_of(p.name):
                if p.parent not in loose:
                    units.append(loose.setdefault(p.parent, []))
                loose[p.parent].append(p)
            else:
                units.append(p)
            continue
        inside = sorted(x for x in p.iterdir() if not x.name.endswith("-not-finished.afa"))
        folders = [x for x in inside if x.is_dir() or x.is_file() and _BUNDLE.search(x.name)]
        real = [x for x in folders if x.name.lower() not in _PLAIN_FOLDERS and (x.is_file() or any(_log_of(f.relative_to(x).as_posix()) or _PACKED.search(f.name) for f in x.rglob("*")))]
        loose_here = [x for x in inside if x.is_file() and _log_of(x.name)]
        if real and loose_here and p.resolve().name.lower() not in _PLAIN_FOLDERS:          # hosts in folders of their own, and files that name none
            units += [*real, loose_here]
            left += [f"{x.name} in {p.name} {_left_out(x.name)} and was not read." for x in inside if x.is_file() and x not in loose_here and x not in real and _left_out(x.name)]
            continue
        if p.resolve().name.lower() in _PLAIN_FOLDERS - {"logs"} or not folders or any(x.is_file() and _log_of(x.name) or x.is_dir() and x.name.lower() in _PLAIN_FOLDERS for x in inside):
            units.append(p)
        else:
            units += folders
            left += [f"{x.name} in {p.name} {_left_out(x.name)} and was not read." for x in inside if x.is_file() and x not in folders and _left_out(x.name)]
    units = [part for u in units for part in _apart(u)]
    out, taken = [], Counter()
    for u in units:
        for h in map(assess, _by_name(read_host(*u) if isinstance(u, list) and len(u) == 2 and isinstance(u[1], str) else read_host(u))):
            taken[h["host"]] += 1
            h["host"] += f" ({taken[h['host']]})" if taken[h["host"]] > 1 else ""
            out.append(h)
    if out:
        out[0]["notes"] += left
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
            r = by.setdefault(k, {"user": e["user"], "users": set(), "ip": e["ip"], "how": e["how"], "count": 0, "first": e["ts"] or e["stated"], "last": e["ts"], "times": [], "undated": 0, "source": e["source"]})
            r["count"] += 1
            r["users"].add(e["user"].lower())
            r["last"] = e["ts"] or r["last"]
            if e["ts"]:
                r["times"].append(e["ts"])
            r["undated"] += not e["ts"]
    return [{**r, "users": sorted(r["users"])[:20], "user_count": len(r["users"])} for r in by.values()]


def assess(r: dict) -> dict:
    """The rows as logins, commands, changes, findings and leads. The rows themselves are not kept."""
    acts, commands, rows = [], [], r.pop("rows")
    own = r.pop("own", {})
    r["records"], r["points"], r["keys"], r["live"], r["changes"] = own.get("records", []), own.get("points", []), own.get("keys", []), own.get("live") or {}, []
    r["notes"] += own.get("notes", [])
    for e in rows:
        text = e.get("text") or (f"{e.get('user') or 'somebody'} {'logged in' if e['what'] == 'login' else 'was rejected'} from {e['ip']}" if e.get("ip") else "")
        servers.add(r["records"], e["ts"], text, e["source"], e["what"] == "command")
        if e["what"] == "command":
            found, e = signs(e["text"]), {**e, "many": bool(_LOOP.search(e["text"]) and not _CHOSEN.search(e["text"])), "forced": bool(_FORCED.search(e["text"])),
                                                 "starts": not re.match(r"\s{0,3}chmod\b[^;&|]{0,400}$", e["text"])}
            raw, e["text"] = e["text"], _safe(e["text"])
            commands.append({"ts": e["ts"] or e["stated"], "user": e["user"], "text": e["text"], "does": "; ".join(w for _, w in found), "how": e["how"], "source": e["source"]})
            which = _WHICH.search(raw)
            if any(s in ("fetch", "tunnel") for s, _ in found):
                for value, kind in servers.named_in(e["text"]):
                    servers.point(r["points"], value, kind, "a command there downloaded from it or opened a tunnel to it")
            acts += [{**e, "sign": s, "weak": w in _WEAK, "vm": next((x for x in which.groups() if x), "") if which else ""} for s, w in found]
        elif e["what"] in ("event", "task"):
            which = _WHICH.search(e["text"])
            acts.append({**e, "weak": True, "vm": which[3] if which else "", "many": False, "forced": False, "starts": False})
    by: dict[str, list] = {}
    for a in acts:
        by.setdefault(a["sign"], []).append(a)
    findings, leads = [], []

    def many(rows: list[dict]) -> bool:
        """One command for all of them, or enough different machines (a typed command and its task are one stop)."""
        apart: dict[str, set] = {}
        for x in rows:
            apart.setdefault(x["what"], set()).add(x["vm"] or x["source"])
        return any(x["many"] for x in rows) or max(map(len, apart.values()), default=0) >= MANY

    # one window of an hour that holds every part
    dated = [(timeutil.parse(a["ts"]).timestamp(), a) for a in acts if a["ts"] and a["sign"] in ("stop", "snapshots", "unsigned", "logs", "run")]
    times, last, anchor, beside = [t for t, _ in dated], 0, None, {}
    ran = [t for t, a in dated if a["sign"] == "run" and a["what"] == "command"]
    for i, t in enumerate(times):
        j = bisect_right(times, t + NIGHT)
        if j == last or bisect_right(ran, t + NIGHT) == bisect_left(ran, t):
            continue                                                             # nothing that the window before did not hold
        last, part = j, {}
        for _, a in dated[i:j]:
            part.setdefault(a["sign"], []).append(a)
        run = sorted((a for a in part.get("run", []) if a["what"] == "command"), key=lambda a: not a["starts"])
        stops, typed = part.get("stop", []), [a for a in part.get("snapshots", []) if a["what"] == "command"]
        if not run or not stops or not many(stops):
            continue
        beside = {"run": run, "stop": stops, "forced": [a for a in stops if a["forced"]], "wiped": typed if typed and many(typed) else [], "unsigned": part.get("unsigned", []), "logs": part.get("logs", [])}
        if beside["wiped"] or beside["forced"] or beside["logs"] or any(not a["weak"] for a in beside["unsigned"]):
            anchor = next((a for a in stops if a["many"]), stops[0])
            break
    cited: list[dict] = []
    if anchor:
        also = [m for s, m in (("forced", "they were stopped by force"), ("wiped", "their snapshots were removed"), ("unsigned", MEANS["unsigned"]), ("logs", MEANS["logs"])) if beside[s]]
        cited = sorted({id(x): x for x in [anchor, *[x for s in ("run", "stop", "forced", "wiped", "unsigned", "logs") for x in beside[s][:5]]]}.values(), key=lambda x: timeutil.key(x["ts"]))
        findings.append(item("esxi_prepared", "T1489", "finding", anchor["ts"], f"on {r['host']}, many virtual machines were stopped and a program that is not part of ESXi was made runnable or started within an hour; "
                             f"in the same hour {', and '.join(also)}", [_cite(x) for x in cited], "The logs show the preparation. Whether files were encrypted shows only on the datastore."))
        if beside["wiped"]:
            findings.append(item("esxi_snapshots", "T1490", "finding", beside["wiped"][0]["ts"], f"on {r['host']}, the snapshots of many virtual machines were removed in the same hour", [_cite(x) for x in beside["wiped"][:5]]))
    needs = {"stop": "whether this was planned maintenance", "snapshots": "whether a backup job or an administrator removed them", "unsigned": "who installed something that needed it, and what", "logs": "a copy of the logs from a syslog server",
             "firewall": "the change record", "tunnel": "what the other end of the tunnel is", "account": "the change record for this account", "ssh": "who asked for remote access, and whether it was switched off again",
             "run": "the file itself and its hash", "shutdown": "whether this was planned maintenance", "destroy": "what was removed, and who asked for it", "autostart": "the change record", "persist": "the file as it is now", "package": "what the package is and who signed it", "logging": "whether the new destination is the company's own",
             "fetch": "the file itself and its hash"}
    used = {id(x) for x in cited}
    for sign, meaning in MEANS.items():
        rest = [a for a in by.get(sign, []) if id(a) not in used]
        if rest:
            leads.append(item(f"esxi_{sign}", "", "lead", next((a["ts"] for a in rest if a["ts"]), ""), f"on {r['host']}, {meaning} ({len(rest)} record(s))", [_cite(a) for a in sorted(rest, key=lambda a: not a["starts"])[:5]] + ([f"and {len(rest) - 5} more"] if len(rest) > 5 else []), needs=[needs[sign]]))
    leads = own.get("leads", []) + sorted(leads, key=lambda x: timeutil.key(x["ts"]))
    users = {a["user"] for a in cited if a.get("user")} | {a["user"] for a in acts if a["sign"] in ("fetch", "tunnel", "run", "logs") and not a["weak"] and a["what"] == "command"}
    went = [{"user": e["user"], "ts": e["ts"], "text": e["text"], "source": e["source"]} for e in rows if e["what"] == "command"]
    # what matters first when the list has to be cut
    kept = commands if len(commands) <= KEEP else sorted(sorted(commands, key=lambda c: not c["does"])[:KEEP], key=lambda c: timeutil.key(c["ts"]))
    r.update(logins=_logins(rows, "login"), rejected=sorted(_logins(rows, "rejected"), key=lambda x: -x["count"]), commands=kept, command_count=len(commands), findings=findings, leads=leads)
    r["onward"] = servers.onward(went, r["logins"], users - {"vpxuser", "dcui"}, r["live"])
    r["addresses"] = own.get("addresses") or servers.own_addresses(r["live"])
    return r


def relate(hosts: list[dict], campaign: dict, vpn: dict | None = None) -> list[dict]:
    """Say where each login came from when a case knows the address: another host of the case, and whether that one was already compromised, or a VPN session.
    A login from a case host is shown beside the attack path and never becomes part of it: the ESXi host has no package and its clock was not measured."""
    from .vpn import _holders, _periods
    owners: dict[str, list] = {}
    for h in campaign.get("hosts") or []:
        for ip in h.get("ips") or []:
            owners.setdefault(ip, []).append(h)
    since = {h["host"]: h.get("attack_start") or "" for h in campaign.get("hosts") or [] if h.get("compromised")}
    for p in campaign.get("pivot_chain") or []:
        if p.get("kind") == "pivot" and p.get("ts"):
            since[p["to"]] = min(since.get(p["to"]) or p["ts"], p["ts"], key=timeutil.key)
    held = _periods(vpn["sessions"]) if vpn else {}
    for r in hosts:
        for x in r["logins"] + r["rejected"]:
            x["from"] = []
            times = x.pop("times", [])
            for h in owners.get(x["ip"], ()):
                start = since.get(h["host"], "")
                after = [t for t in times if start and timeutil.key(t) >= timeutil.key(start)]
                said = h["host"]
                if after:
                    close = (timeutil.seconds_between(after[-1], start) or 0) <= 300
                    said += (f", compromised from {start} on; by the ESXi host's own clock, {'which was measured at collection' if (r.get('clock') or {}).get('measured') else 'which was not measured'}, "
                             + ("this lies within five minutes of it, so which came first is not established" if close else f"{len(after)} of these {x['count']} came after that, first at {after[0]}"))
                    x["after_compromise"] = 0 if close else len(after)
                x["from"].append(said)
            if len(x["from"]) > 1:
                x["from"].append("these hosts had the same address when they were collected, so it does not decide between them")
                x["after_compromise"] = 0
            for s in {id(s): s for t in times if x["ip"] in held for s, _, outside in _holders(held[x["ip"]], timeutil.parse(t).timestamp()) if not outside}.values():
                x["from"].append(f"the VPN session of {s['user']} from {s['public_ip'] or 'an unknown address'} [{s['sources'][0]}]")
    return hosts


def summary(hosts: list[dict]) -> dict:
    """The case's ESXi section."""
    return {"count": sum(len(h["findings"]) + len(h["leads"]) for h in hosts), "hosts": hosts,
            "limits": ["The ESXi host's clock was not measured, so its times can be off by its clock error.",
                       "ESXi keeps few and small logs. On a host that starts from USB, SD or the network they can be lost at a restart. What is not in them is not shown to be absent.",
                       "Someone with root on the host can change these files. A copy kept on a syslog server is stronger.",
                       "Commands that may hold a password are shown only in part. The log itself has them whole."]}


def lines(h: dict) -> list[str]:
    """One host in plain lines, for the terminal and the planner."""
    out = [f"{h['host']}" + (f" (named {', '.join(h['names'])} in its lines)" if h["names"] else "") + ": " + ("; ".join(
        f"{k}.log {a} to {b}" for k, (a, b) in sorted(h["reach"].items())) or "no line with a usable time")]
    out += [f"FINDING {x['technique']} {x['ts']}: {x['statement']}. {x['caveat']}".rstrip() + f" Evidence: {'; '.join(x['evidence'])}" for x in h["findings"]]
    out += [f"lead {x['ts']}: {x['statement']}. Needs: {', '.join(x['needs'])}. {'; '.join(x['evidence'][:2])}" for x in h["leads"]]
    out += [f"login: {x['user']} by {x['how']} from {x['ip'] or 'an address not recorded'}" + (f" ({'; '.join(x['from'])})" if x.get("from") else "")
            + f", {x['count']} time(s), {x['first']} to {x['last'] or '?'}" + (f", {x['undated']} without a usable time" if x["undated"] else "") + f" [{x['source']}]" for x in sorted(h["logins"], key=lambda x: -x.get("after_compromise", 0))[:20]]
    out += [f"{len(h['logins']) - 20} more login source(s)"] if len(h["logins"]) > 20 else []
    out += [f"rejected: {x['count']} time(s) from {x['ip'] or 'an address not recorded'} for {x['user_count']} user(s), {x['first']} to {x['last'] or '?'} [{x['source']}]" for x in h["rejected"][:5]]
    out += [f"{len(h['rejected']) - 5} more source(s) of rejected logins"] if len(h["rejected"]) > 5 else []
    out += [f"{h['command_count']} command(s) were typed or sent"] if h["command_count"] else []
    return out + [f"! {n}" for n in h["notes"]]
