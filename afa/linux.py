"""Linux hosts from AFA's own collector or from a UAC collection: who logged in, what was typed, what runs by itself, and which of it stands out.

AFA's own collector (collector/afa-collect-linux.sh) gives one file, read by afa/linuxlive.py, with the running host in it.
UAC (Unix-like Artifacts Collector, Apache-2.0) is run by the operator. AFA reads its archive (.tar.gz, .tar, .zip) or its
unpacked folder and never runs UAC. Copied files lie under `[root]` in it (UAC documentation, "Artifacts definition").
A folder with the same tree (var/log, etc, home) is read as well. From it, by path:

  var/log/auth.log*, var/log/secure*   OpenSSH's, sudo's and the account tools' own messages (Debian and Red Hat names)
  var/log/messages*                    the same messages where a system writes them there (SUSE)
  var/log/audit/audit.log*             the audit log (afa/linuxaudit.py); its times are UTC
  var/log/wtmp*, var/log/btmp*         sessions and failed ones, struct utmp of 384 bytes (utmp(5)); their times are UTC
  .bash_history, .zsh_history, ...     typed commands; a time only where the shell was set to keep it (bash(1), HISTTIMEFORMAT)
  cron tables and folders, at jobs, systemd units, etc/init.d, start files of shells, etc/ld.so.preload    what runs by itself
  etc/passwd, .ssh/authorized_keys     accounts with full rights, and keys that open an account

A syslog line's time has no year and no zone in the older form. The zone is taken from the host's own etc/timezone when it was
collected, or from the operator. The year comes from the operator only. A time that lacks either is shown as written and
compared with nothing.

Everything here is a LEAD or a plain fact, and nothing maps to a technique. An administrator downloads scripts, clears a
history and adds keys too, and root can change every one of these files.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import gzip
import hashlib
import io
import lzma
import posixpath
import re
import struct
import tarfile
import zipfile
import zlib
from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from ipaddress import IPv6Address
from pathlib import Path

from . import linuxaudit, linuxlive, macdata, macos, servers, timeutil
from .esxi import _KNOWN as _WORDS, _ip, _safe
from .findings import item
from .vpn import _Clock, _year_for, _years, zone_of

MAX_FILE, MAX_ALL = 256 << 20, 1 << 30                    # bytes of one file, and of all wanted files together, once unpacked
MAX_LINE, MAX_ROWS, MAX_FILES, KEEP = 1 << 16, 200_000, 20_000, 500      # bytes of a line; rows of one file (rejected logins: one per address and minute); files; rows shown
MAX_TYPED, MAX_LINES = 5000, 2_000_000                    # commands that stand out, and lines, of one history
JOURNAL = "the systemd journal"
MANY = 10                                                 # rejected logins from one address before an accepted one. A judgment
_USERS = r"(?:root|home/[^/]{1,64}|var/lib/[^/]{1,64}|export/home/[^/]{1,64})"
KINDS = [(k, re.compile(p)) for k, p in (
    ("auth", r"var/log/(?:auth\.log|secure|messages)[\w.-]{0,60}"), ("audit", r"var/log/audit/audit\.log[\w.-]{0,60}"), ("wtmp", r"var/log/(?:wtmp|btmp)[\w.-]{0,60}"),
    ("history", r"(?:.{1,300}/)?\.(?:bash|zsh|sh|ash|ksh)_history|" + _USERS + r"/\.history"),
    ("cron", r"etc/(?:crontab|anacrontab|cron\.d/[^/]{1,128})|var/spool/cron/(?:crontabs/|tabs/)?[^/]{1,128}"),
    ("unit", r"(?:(?:etc|usr/lib|lib|run|usr/local/lib)/systemd/(?:system|user)|" + _USERS + r"/\.config/systemd/user)/(?:[^/]{1,200}/)?[^/]{1,200}\.(?:service|timer|conf)"),
    ("script", r"etc/cron\.(?:hourly|daily|weekly|monthly)/[^/]{1,128}|var/spool/(?:at|cron/atjobs)/[^/]{1,128}|etc/(?:rc\.d/)?init\.d/[^/]{1,128}"),
    ("startup", r"etc/(?:rc\.local|rc\.d/rc\.local|profile|bash\.bashrc|bashrc|zsh/zshrc|zshrc|profile\.d/[^/]{1,128}\.sh)|" + _USERS + r"/\.(?:bashrc|bash_profile|bash_login|profile|zshrc)"),
    ("keys", _USERS + r"/\.ssh/authorized_keys2?"), ("passwd", r"etc/passwd"), ("group", r"etc/group"), ("preload", r"etc/ld\.so\.preload"),
    ("hostname", r"etc/hostname"), ("timezone", r"etc/timezone"))]
_UNREAD = re.compile(r"(var/log/journal|etc/sudoers(?:\.d)?|etc/pam\.d|etc/ssh|var/log/(?:syslog|cron))(?:$|[/.-])")      # telling, and not read yet: said when they are there
_TREE = re.compile(r"(?:^|/)\[root\]/(.*)$", re.S)
_ISO = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)"
_LINE = re.compile(rf"(?:<\d{{1,3}}>)?(?:(?P<iso>{_ISO})|(?P<old>[A-Z][a-z]{{2}}\s{{1,2}}\d{{1,2}} \d\d:\d\d:\d\d)) (?P<host>[\w.:-]{{1,255}}) (?P<proc>[A-Za-z][\w.-]{{0,40}})(?:\[\d{{1,10}}\])?: (?P<msg>.*)$")
_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_ADDRESS = r"([0-9A-Fa-f.:]{2,45}(?:%\w{1,20})?)"
# A message is matched from its start. The name in it is whatever the caller typed, so it takes as much as it can: the address is the last one
_ACCEPTED = re.compile(rf"Accepted ([\w/-]{{1,40}}) for (.{{1,256}}) from {_ADDRESS} port \d{{1,5}}(?: ssh2)?(?:: (.{{1,600}}))?$")
_FAILED = re.compile(rf"Failed ([\w/-]{{1,40}}) for (?:invalid user )?.{{0,256}} from {_ADDRESS} port \d{{1,5}}(?: ssh2)?(?:: .{{1,600}})?$")
_REPEATED = re.compile(r"message repeated (\d{1,7}) times: \[ (.*)\]$")
_KEY = re.compile(r"(?:[\w@.-]{1,40} )?(SHA256:[\w+/=]{1,60}|MD5:[0-9a-f:]{20,60})")
_ACCOUNT = [(re.compile(p), w, much) for p, w, much in (
    (r"new user: name=([^,\s]{1,64}), UID=(0|\d{4,10}),", "account {0} was created (UID {1})", True), (r"new user: name=([^,\s]{1,64}), UID=(\d{1,3}),", "system account {0} was created (UID {1}), as packages do", False),
    (r"add '([^']{1,64})' to group '(sudo|wheel|admin|root|docker|lxd)'", "{0} was added to the group {1}", True), (r"user (\S{1,64}) added by \S{1,64} to group (sudo|wheel|admin|root|docker|lxd)$", "{0} was added to the group {1}", True),
    (r"delete user '([^']{1,64})'", "account {0} was deleted", False), (r"password changed for (\S{1,64})", "the password of {0} was changed", False),
    (r"change user '([^']{1,64})' UID from '\d{1,10}' to '(0)'", "{0} was given UID {1}", True))]
_SCREEN = re.compile(rf"Authentication: (SUCCEEDED|FAILED) :: .{{0,100}}?User Name: (.{{0,256}}) :: Viewer Address: {_ADDRESS}(?: :: Type: (.{{0,60}}))?$")       # screen sharing on a Mac; the name is typed by the caller
_PROCS = {"sshd", "sshd-session", "sshd-auth", "screensharingd", "sudo", "su", "useradd", "adduser", "usermod", "userdel", "passwd", "chpasswd", "gpasswd", "groupadd"}

# What a command does. The words are for an analyst: every one of them is also done by administrators. Case matters: curl -F sends a file, curl -f does not
_AS = r"(?:\w{1,40}=[^\s$`\"'(]{0,100}\s{1,3}){0,3}(?:(?:sudo|env|/usr/bin/env|nohup|setsid|exec|time|timeout|nice)(?:\s{1,3}(?:-u\s{1,3}\S{1,64}|-{1,2}[\w-]{1,20}|\w{1,40}=\S{0,100}|\d{1,6}[smhd]?)){0,4}\s{1,3}){0,3}"
_ODD = r"[\"']?/(?:(?:private/)?(?:tmp|var/tmp)|dev/shm|Users/Shared)/[^\s;&|]"
_FETCH = r"\b(?:curl|wget)\b"
_SH = r"(?:/(?:usr/)?(?:local/)?bin/)?(?:ba|z|da|k)?sh\b"
_RUNS = rf"{_AS}(?:{_SH}|(?:/usr/bin/)?(?:python[\d.]{{0,5}}|perl|php|ruby)\s{{0,3}}(?:-\s{{0,3}})?(?:$|[;&|)\"']))"
_BY_ITSELF = r"(?:(?:(?:/root|/home/[^/\s]{1,64}|~|\$HOME)/|\./)?\.ssh/authorized_keys|/(?:etc/cron|var/spool/cron|etc/ld\.so\.preload|etc/systemd/system/|lib/systemd/system/|etc/rc\.local|etc/sudoers|etc/passwd(?![\w.-])|etc/shadow(?![\w.-]))|(?:/Users/[^/\s]{1,64}|~|\$HOME)?/Library/Launch(?:Agents|Daemons)/)"
_RECORD = r"(?:/var/log/(?:wtmp|btmp|lastlog|auth|secure|syslog|messages|audit|journal|cron)|\S{0,200}_history\b)"
_WATCH = r"(?:auditd?|rsyslogd?|syslog|falcon-sensor|mdatp|wazuh[\w-]{0,20}|osqueryd?|clamav[\w-]{0,20}|fail2ban|apparmor)\b"
_START = r"(?:^|[;&|(]\s{0,3}|\b(?:sh|bash)\s{1,3}-c\s{1,3}[\"']|&&\s{0,3}|\b(?:then|do)\s{1,3})"
_DOES = [(sign, re.compile(p), what) for sign, p, what in (
    ("remote shell", r"/dev/(?:tcp|udp)/[^\s/]{1,255}/\S|\bn(?:c|cat)(?:\.\w{1,20})?\s(?:[^|;&]{0,200}\s)?-(?!\w{0,6}z)\w{0,6}[ec]\s|\bsocat\b[^|;&]{0,300}\b(?:exec|EXEC|system|SYSTEM):|\bmkfifo\b[^\n]{0,300}\bn(?:c|cat)\b|"
                     r"\b(?:python[\d.]{0,5}|perl|ruby|php)\s[^\n]{0,400}(?:socket|fsockopen|TCPSocket|Socket)[^\n]{0,600}(?:subprocess|pty\.|dup2|/bin/(?:ba)?sh|exec)", "connects a shell to another machine"),
    ("download and run", rf"{_FETCH}[^\n]{{0,600}}\|\s{{0,3}}{_RUNS}|{_SH}\s{{1,3}}(?:-c\s{{1,3}})?[\"']?(?:<\(|\$\(|`)\s{{0,3}}{_FETCH}|(?:\beval|\bsource|\bpython[\d.]{{0,5}}\s{{1,3}}-c)\s{{1,3}}[\"']?(?:<\(|\$\(|`)\s{{0,3}}{_FETCH}", "downloads something and runs it at once"),
    ("hidden code", rf"\b(?:base64|base32)\s{{1,3}}(?:-\w{{0,4}}[dD]\w{{0,4}}|--decode)\b[^\n]{{0,300}}\|\s{{0,3}}{_RUNS}|\bopenssl\s{{1,3}}enc\b[^\n|]{{0,300}}\s-d\b[^\n]{{0,300}}\|\s{{0,3}}{_RUNS}|\bxxd\s{{1,3}}-r\b[^\n]{{0,300}}\|\s{{0,3}}{_RUNS}", "decodes something and runs it"),
    ("odd place", rf"{_START}{_AS}(?:{_SH}\s{{1,3}}(?:-\w{{1,10}}\s{{1,3}}){{0,3}}|\.\s{{1,3}}|source\s{{1,3}}|(?:python[\d.]{{0,5}}|perl)\s{{1,3}})?{_ODD}|\bcd\s{{1,3}}/(?:tmp|var/tmp|dev/shm)\b[^;&|\n]{{0,200}}(?:;|&&)\s{{0,3}}(?:(?:chmod|curl|wget)\s[^;&|\n]{{1,300}}(?:;|&&)\s{{0,3}}){{0,3}}\./\w|\bLD_PRELOAD=/(?:tmp|var/tmp|dev/shm)/", "runs a file from a folder everyone can write to"),
    ("tracks", rf"\bhistory\s{{1,3}}-[cw]{{0,2}}c|\bunset\s{{1,3}}HISTFILE\b|\bHISTFILE=(?:/dev/null|[\"']{{0,2}}(?:\s|;|$))|\bHIST(?:FILE)?SIZE=0\b|\bset\s{{1,3}}\+o\s{{1,3}}history\b|\b(?:rm|shred|truncate|unlink)\b[^;&|]{{0,300}}(?:_history\b|/var/log(?:/|\s|$))|\bcp\s{{1,3}}/dev/null\s{{1,3}}{_RECORD}|"
               rf"\bsed\s{{1,3}}-i[^;&|]{{0,300}}{_RECORD}|{_START}(?::|true|echo(?:\s{{1,3}}-n)?(?:\s{{1,3}}[\"']{{2}})?|cat\s{{1,3}}/dev/null)?\s{{0,3}}>\s{{0,3}}{_RECORD}|\bln\s[^;&|]{{0,100}}/dev/null\s[^;&|]{{0,200}}_history\b|\bjournalctl\b[^;&|]{{0,100}}--vacuum|{_START}{_AS}(?:/usr/bin/)?log\s{{1,3}}erase\b", "removes or stops a record of what was done"),
    ("watchers off", rf"\b(?:systemctl|service)\b[^;&|]{{0,60}}\b(?:stop|disable|mask)\b[^;&|]{{0,60}}\b{_WATCH}|\bservice\s{{1,3}}{_WATCH}\s{{1,3}}stop\b|\b(?:apt|apt-get|yum|dnf|zypper)\b[^;&|]{{0,60}}\b(?:remove|purge|erase)\b[^;&|]{{0,100}}\b{_WATCH}|"
                     rf"\bsetenforce\s{{1,3}}0\b|\bauditctl\s{{1,3}}(?:-e\s{{0,3}}0|-D)\b|\b(?:pkill|killall)\b[^;&|]{{0,60}}\b{_WATCH}|\bspctl\s{{1,3}}--(?:master|global)-disable\b|\bcsrutil\s{{1,3}}disable\b", "stops logging or a security program"),
    ("credentials", r"\b(?:cat|less|more|cp|scp|tar|vi|vim|nano|grep|head|tail|strings|unshadow|curl|base64)\b[^;&|]{0,300}(?:/etc/shadow\b|\.ssh/id_\w{2,10}\b(?!\.pub)|\.aws/credentials\b|\.kube/config\b|/etc/krb5\.keytab\b)|\bsecurity\s{1,3}(?:dump-keychain\b|export\s|find-(?:generic|internet)-password\b[^;&|]{0,300}\s-\w{0,6}[wg]\w{0,6}(?=\s|$))|/var/db/dslocal/nodes/Default/users/", "reads stored credentials or password hashes"),
    ("keeps access", rf">\s{{0,3}}[\"']?{_BY_ITSELF}|\btee\s{{1,3}}(?:-a\s{{1,3}})?[\"']?{_BY_ITSELF}|\b(?:cp|mv|install|ln)\s[^;&|]{{1,300}}\s[\"']?{_BY_ITSELF}[^\s;&|]{{0,200}}\s{{0,3}}(?:$|[;&|])|\bsed\s{{1,3}}-i[^;&|]{{0,300}}{_BY_ITSELF}|"
                     r"\bchmod\b[^;&|]{0,40}\s(?:[ugoa]{0,4}\+[rwxt]{0,4}s[rwxt]{0,4}|0?[4-7][0-7]{3})\s|\buseradd\b[^;&|]{0,200}(?:\s-\w{0,4}o|\s-\w{0,4}u\s{0,3}0\b)|\b(?:usermod|gpasswd|adduser)\b[^;&|]{0,100}\b(?:sudo|wheel|docker|root)\b|"
                     r"\|\s{0,3}crontab\s{1,3}-|\bcrontab\s{1,3}(?:-u\s{1,3}\S{1,64}\s{1,3})?(?![-\s])[^\s;&|]|\bsysadminctl\b[^;&|]{0,200}\s-addUser\b|\bdscl\b[^;&|]{0,60}\s-(?:append|merge)\s{1,3}/Groups/admin\b|\bdseditgroup\b[^;&|]{0,200}\s-a\s[^;&|]{0,200}\sadmin\b|\bsystemsetup\b[^;&|]{0,40}\s-setremotelogin\s{1,3}on\b", "changes who can come back, or what runs by itself"),
    ("start entry", rf"\blaunchctl\s{{1,3}}(?:load|bootstrap|submit)\b[^;&|\n]{{0,300}}?\s(?:{_ODD}|[\"']?(?!/System/)(?:[^\s;&|\"']{{0,300}}/)?com\.apple\.[^/\s;&|]{{1,200}}\.plist\b)", "loads a start entry that calls itself Apple's, or one from a folder everyone can write to"),
    ("check avoided", rf"\bxattr\s(?=[^;&|\n]{{0,40}}(?<=\s)-\w{{0,5}}(?:c|d\w{{0,5}}\s[^;&|\n]{{0,20}}com\.apple\.quarantine))[^;&|\n]{{0,300}}?\s{_ODD}|\bspctl\s[^;&|\n]{{0,60}}--add\b[^;&|\n]{{0,200}}?\s{_ODD}", "keeps macOS from checking a file in a folder everyone can write to"),
    ("asks for a password", r"\bdisplay\s{1,3}dialog\b[^\n]{0,1500}\b(?:hidden\s{1,3}answer\b|(?i:password)\b[^\n]{0,600}\bdefault\s{1,3}answer\b)|\bdscl\b[^;&|\n]{0,60}\s-?authonly(?:\s|$)", "asks for a password in a window of its own, or tries one out"),
    ("prepares a program", rf"\bchmod\s{{1,3}}[ugoa]{{0,4}}\+x\s[^;&|\n]{{0,200}}?(?<=[\s\"'])/Users/Shared/|"
                           rf"{_FETCH}(?=[^;&|\n]{{0,600}}\s[\"']?(?P<s>https?://)?(?!10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)\d{{1,3}}(?:\.\d{{1,3}}){{3}}(?(s)(?:[:/\s\"']|$)|(?::\d{{1,5}})?/))[^;&|\n]{{0,600}}?\s(?:-\w{{0,8}}[oOP]|--output|--output-document|--directory-prefix|>)[\s=]{{0,3}}(?:{_ODD}|[\"']?/(?:private/)?(?:var/)?tmp/?(?=[\s\"']|$))",
     "puts a file from a bare address, or a new program, into a folder everyone can write to"),
    ("moves data", r"\brclone\s{1,3}(?:copy|sync|move|config)\b|\bmega-?(?:put|login|cmd)\b|\bcurl\b[^;&|]{0,300}\s(?:-T|--upload-file|-F|--form)[\s=]|\b(?:scp|rsync|sftp)\b[^;&|]{0,400}\s(?!-)(?:[^\s@]{1,200}@)?[\w.-]{1,255}:(?!\s)", "copies files to or from another machine"),
    ("stops servers", r"\bvirsh\s{1,3}(?:destroy|undefine)\b|\bqm\s{1,3}stop\b|\bdocker\s{1,3}(?:rm|kill)\b[^;&|]{0,60}\$\(|\b(?:esxcli|vim-cmd)\b", "stops or removes virtual machines or containers, or steers an ESXi host"))]
FIRST = ["remote shell", "hidden code", "download and run", "asks for a password", "start entry", "check avoided", "prepares a program", "watchers off", "tracks", "keeps access", "odd place", "credentials", "stops servers", "moves data"]
_TELLING = ("remote shell", "download and run", "hidden code", "odd place", "tracks", "watchers off", "start entry", "check avoided", "asks for a password", "prepares a program")       # in something that runs by itself
_NEEDS = {"tracks": "the same time in a log kept on another machine", "moves data": "what was in the files, and the traffic in a firewall or proxy log"}
# words of a command that are shown. All others, file names without a path among them, are not: any program can take a secret as any word
_KNOWN = _WORDS | set("""sudo su env nohup setsid exec time timeout nice eval source cd ls less more head tail vim nano strings touch ln install mkdir rmdir tee truncate shred unlink sleep kill pkill killall ps top id whoami uname hostname
crontab systemctl service journalctl auditctl setenforce chattr useradd usermod userdel adduser gpasswd groupadd passwd apt apt-get yum dnf zypper pip npm git docker podman kubectl virsh qm python2 perl php ruby node nc ncat socat mkfifo
base64 base32 xxd gzip gunzip bzip2 xz tar find sort uniq cut tr wc diff history unset set export histfile histsize histfilesize /dev/null start stop restart status enable disable mask unmask remove purge erase update upgrade
auditd rsyslog rsyslogd syslog falcon-sensor mdatp wazuh-agent osqueryd fail2ban apparmor sync copy move destroy undefine wheel docker run rsync osascript launchctl load unload bootstrap bootout kickstart xattr security spctl csrutil dscl dseditgroup sysadminctl systemsetup codesign plutil brew com.apple.quarantine --master-disable --global-disable dump-keychain sftp mega-put mega-login zsh dash ksh iptables ufw firewall-cmd mount umount""".split())
LIMITS = ["Root can change every one of these files. A copy that a syslog server kept is stronger.",
          "A shell history is written when the shell ends, can be switched off, and usually has no times. Anyone who can write the file can also type a time into it. A command that is not in it is not shown to be absent.",
          "Any local account can write a line into the system log under another program's name.",
          "Commands are shown by their known words, options, paths and addresses only, because any other word can be a secret.",
          "Files that were not collected are not known here. Of a UAC collection, its live response part and the systemd journal are not read either."]


@lru_cache(maxsize=20_000)
def signs(command: str) -> tuple[tuple[str, str], ...]:
    """(sign, what it does) for a command. More than one can fit. A long command is read in overlapping pieces, so that padding hides nothing."""
    out = {}
    for at in range(0, max(1, len(command) - 1000), 3000):
        piece = command[at:at + 4000]
        for s, p, w in _DOES:
            if s not in out and p.search(piece):
                out[s] = w
    return tuple((s, out[s]) for s, _, _ in _DOES if s in out)


def _show(command: str) -> str:
    return _safe(command, _KNOWN, True)


def _clean(v: str) -> str:
    return re.sub("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]", lambda m: f"\\x{ord(m.group()):02x}", v)


def _utc(iso: str) -> str:
    d = timeutil.parse(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", iso))
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else ""


def _epoch(n: int) -> str:
    return datetime.fromtimestamp(n, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if 946_684_800 <= n < 4_102_444_800 else ""      # 2000 to 2100


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------
def _kind(path: str) -> tuple[str, str]:
    """(kind, path on the host, safe to show) of a file in a collection. The kind is '' for a file that is not wanted."""
    p = path.replace("\\", "/")
    m = _TREE.search(p)
    inside = m[1] if m else p.removeprefix("./").lstrip("/")
    if ".." in inside.split("/"):
        return "", ""
    for k, rx in KINDS:
        if rx.fullmatch(inside):
            return k, "/" + _clean(inside)
    if x := _UNREAD.match(inside):
        return "", "/" + x[1]
    if not m:                            # an unpacked tree in a folder of its own: host-a/var/log/auth.log
        cut = re.search(r"/((?:etc|var/log|var/spool|home|root|usr/lib/systemd|lib/systemd|run/systemd)/.*)$", inside[:2000], re.S)
        if cut:
            return _kind(cut[1])
    return "", ""


def _unzipped(src: str, data: bytes, notes: list[str]) -> bytes:
    """The content of a rotated log. What can be unpacked is kept."""
    if not src.endswith((".gz", ".xz", ".bz2")):
        return data
    opened = {".gz": gzip.open, ".xz": lzma.open, "bz2": bz2.open}[src[-3:]]
    whole = _Whole(opened(io.BytesIO(data)))
    out = whole.read(MAX_FILE)
    if len(out) == MAX_FILE:
        notes.append(f"{src} is larger than {MAX_FILE >> 20} MB once unpacked. What comes after that was not read.")
    if whole.error:
        notes.append(f"{src} could not be unpacked to its end.")
    return out


_HOME = {k: re.compile(r"(?:/[^\n]{1,1000})?/" + p) for k, p in (("history", r"\.(?:(?:bash|zsh|sh|ash|ksh)_)?history"), ("startup", r"\.(?:bashrc|bash_profile|bash_login|profile|zshrc)"),
         ("keys", r"\.ssh/authorized_keys2?"), ("unit", r"\.config/systemd/user/(?:[^/\n]{1,200}/)?[^/\n]{1,200}\.(?:service|timer|conf)"))}
_PLACES = re.compile(r"/(?:usr/lib|lib|etc|run|usr/local/lib)/systemd/(?:system|user)/|/dev/null$")


def _of_ours(path: str) -> tuple[str, str]:
    """(kind, path to show) for a file of our own collector. It gives whole paths, and reads homes outside /home too (the folder is in /etc/passwd)."""
    kind = "" if ".." in path.split("/") else next((k for k, rx in KINDS if path[:1] == "/" and rx.fullmatch(path[1:])), "") or next((k for k, rx in _HOME.items() if rx.fullmatch(path)), "")
    return kind, _clean(path)


class _Member(tarfile.TarInfo):
    """An archive member whose name record is of a sane size: tarfile would read a huge one into memory at once."""

    def _proc_member(self, t):
        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK) and self.size > 1 << 20:
            raise tarfile.ReadError("a name record in it is too large")
        return super()._proc_member(t)


class _Whole:
    """A compressed file that may break off: gives what can be unpacked, and keeps the error for the end."""

    def __init__(self, f) -> None:
        self.f, self.error = f, None

    def read(self, n: int) -> bytes:
        out = b""
        while len(out) < n and not self.error:
            try:
                got = self.f.read(min(4096, n - len(out)))
            except (OSError, EOFError, zlib.error, lzma.LZMAError) as exc:
                self.error = exc
                break
            if not got:
                break
            out += got
        return out


def _members(p: Path, notes: list[str], unread: set[str], only=None):
    """(kind, path on the host, bytes) of every file that is wanted. Nothing is unpacked to disk, and no link is followed."""
    room, files = MAX_ALL, 0

    def take(name, size, opened, link=False):
        nonlocal room, files
        kind, src = _kind(name)
        if not kind:
            if src:
                unread.add(src)
            return None
        if only and kind not in only:
            return None
        if link:
            notes.append(f"{src} is only a second name of another file in the archive and was not read.")
            return None
        if size > MAX_FILE or size > room or files >= MAX_FILES:
            notes.append(f"{src} was not read: " + (f"it is larger than {MAX_FILE >> 20} MB." if size > MAX_FILE else "the collection holds more than is read at once."))
            return None
        with opened() as f:
            data = f.read(MAX_FILE + 1)
        if name.endswith(".gz"):
            try:
                with gzip.open(io.BytesIO(data)) as f:
                    data = f.read(min(MAX_FILE, room) + 1)
            except (OSError, EOFError, zlib.error) as exc:
                notes.append(f"{src} could not be unpacked ({type(exc).__name__}) and was not read.")
                return None
            if len(data) > min(MAX_FILE, room):
                data = data[:min(MAX_FILE, room)]
                notes.append(f"Only the first {len(data) >> 20} MB of {src} were read.")
        room, files = room - len(data), files + 1
        return kind, src, data
    if p.is_dir():
        for f in sorted(p.rglob("*")):
            if not f.is_symlink() and f.is_file() and (got := take(f.relative_to(p).as_posix(), f.stat().st_size, lambda f=f: f.open("rb"))):
                yield got
    elif zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            for i in z.infolist():
                if not i.is_dir() and (got := take(i.filename, i.file_size, lambda i=i: z.open(i))):
                    yield got
    else:
        with p.open("rb") as raw:
            head = raw.read(6)
        opened = gzip.open if head[:2] == b"\x1f\x8b" else bz2.open if head[:3] == b"BZh" else lzma.open if head == b"\xfd7zXZ\0" else open
        with opened(p, "rb") as plain, tarfile.open(fileobj=(whole := _Whole(plain)), mode="r|", tarinfo=_Member) as t:
            for i in t:
                if (i.isfile() or i.islnk()) and (got := take(i.name, i.size, lambda i=i: t.extractfile(i), i.islnk())):
                    yield got
                t.members = []               # tarfile remembers every member; a hostile archive has millions
            if whole.error:
                raise whole.error


def _text_lines(data: bytes, joined: bool = False):
    """(number of its first line, text). With `joined`, a line that ends in a backslash goes on in the next one."""
    held, first = "", 0
    for n, raw in enumerate(io.BytesIO(data), 1):
        line = _clean(raw[:MAX_LINE].decode("utf-8", "replace").rstrip("\r\n"))
        # an odd number of backslashes at the end, and no comment: those end with their line
        if joined and (len(line) - len(line.rstrip("\\"))) % 2 and len(held) < MAX_LINE and (held or not line.lstrip().startswith("#")):
            held, first = held + line[:-1] + " ", first or n
            continue
        yield first or n, held + line
        held, first = "", 0
    if held:
        yield first, held


def _sudo(msg: str, e: dict) -> bool:
    """sudo's own line: user : [why it was refused ;] [HOST= ; CHROOT= ;] TTY= ; PWD= ; USER= ; [GROUP= ...] COMMAND=. The folder is the caller's to name, so a field that is there twice settles nothing."""
    m = re.match(r"\s{0,20}(\S{1,64}) : (.*)$", msg)
    if not m or "COMMAND=" not in m[2]:
        return False
    head, _, command = m[2].partition("COMMAND=")
    why = re.match(r"((?!(?:HOST|CHROOT|TTY|PWD|USER)=)[^;=]{1,100}) ; ", head)
    who = re.findall(r"(?:^| ; )USER=(\S{1,64})(?= ;)", head)
    sure = len(who) == 1 and " ; USER=" not in command and "COMMAND=" not in command
    e.update(what="command", user=m[1], text=command, refused=bool(why), how=(f"sudo as {who[0]}" if sure else "sudo, as which account is not certain") + (f", refused: {why[1]}" if why else ""))
    return True


def _auth(data: bytes, src: str, clock: _Clock, notes: list[str], numbered: bool = False):
    """(rows, lines read, lines of the kind that is read). `numbered`: our own collector picked the lines and wrote each one's number before it."""
    rows, total, used, unknown, cut, seen, last, tries = [], 0, 0, 0, 0, "", None, {}
    for n, line in _text_lines(data):
        if numbered and (m := re.match(r"(\d{1,12}):(.*)$", line)):
            n, line = int(m[1]), m[2]
        if not line:
            continue
        total += 1
        m = _LINE.match(line)
        if not m or m["proc"] not in _PROCS:
            continue
        used += 1
        if m["iso"]:
            when = {"ts": _utc(m["iso"]), "stated": m["iso"]}
        else:
            mo, d, t = m["old"].split()
            if mo not in _MONTHS:
                continue
            when = dict(zip(("ts", "stated"), clock.make(0, _MONTHS[mo], int(d), *map(int, t.split(":")))))
        e = {**when, "source": f"{src} line {n}", "named": m["host"], "user": "", "ip": "", "how": "", "text": "", "what": "reach", "n": 1}
        proc, msg = m["proc"], m["msg"]
        if x := _REPEATED.match(msg):
            e["n"], msg = int(x[1]), x[2]
        if proc.startswith("sshd"):
            if x := _ACCEPTED.match(msg):
                key = _KEY.match(x[4] or "")
                e.update(what="login", how=f"SSH, {x[1]}" + (f" ({key[1]})" if key else ""), user=x[2], ip=_ip(x[3]))
            elif x := _FAILED.match(msg):
                e.update(what="failed", how="SSH", ip=_ip(x[2]))
            else:
                unknown += msg.startswith(("Accepted ", "Failed "))
        elif proc == "screensharingd":
            if x := _SCREEN.match(msg):
                e.update(what="login", how="screen sharing", user=x[2], ip=_ip(x[3])) if x[1] == "SUCCEEDED" else e.update(what="failed", how="screen sharing", ip=_ip(x[3]))
            else:
                unknown += msg.startswith("Authentication: ")
        elif proc == "sudo":
            if not _sudo(msg, e):
                unknown += "COMMAND=" in msg or "(command continued)" in msg
        else:
            for rx, words, much in _ACCOUNT:
                if x := rx.search(msg[:2000]):
                    e.update(what="account", text=words.format(*x.groups()), much=much)
                    break
        last = e
        if e["what"] == "failed":                                    # one row for each address and minute: a flood never pushes out a login that worked
            k = (e["ip"], e["stated"][:16 if m["iso"] else 11])
            if k in tries:
                tries[k]["n"] += e["n"]
                continue
            tries[k] = e
        day = e["stated"][:10 if m["iso"] else 5]
        if e["what"] == "reach" and day == seen:                     # of the lines that say nothing, the first of each day is enough for the reach and the year
            continue
        if len(rows) >= MAX_ROWS and e["what"] != "login":
            cut += e["n"]
            continue
        rows.append(e)
        seen = day
    if last and (not rows or rows[-1] is not last):
        rows.append({**last, "what": "reach"})
    if cut:
        notes.append(f"{src}: {cut:,} rejected logins, sudo commands or account changes past the first {MAX_ROWS:,} were not used. Every accepted login was.")
    if unknown:
        notes.append(f"{src}: {unknown:,} line(s) about a login or a sudo command are in a form that is not read here.")
    return rows, total, used


UTMP = struct.Struct("<h2xi32s4s32s256shhiii4I20x")         # utmp(5) on x86-64 and other machines that keep 32-bit times in it: 384 bytes


def _wtmp(data: bytes, src: str, failed: bool, notes: list[str]):
    rows, whole, tries = [], len(data) // 384, {}
    if data and (not whole or len(data) % 384 and not len(data) % 400):         # 400 bytes: 64-bit times, as on some ARM machines
        return None
    for n in range(whole):
        kind, _, line, _, user, host, _, _, _, sec, _, *addr = UTMP.unpack_from(data, n * 384)
        if not 0 <= kind <= 9:
            return None
        if kind not in ((6, 7) if failed else (7,)) or not _epoch(sec):
            continue
        if failed and (k := (host, addr[0], addr[1], addr[2], addr[3], sec // 60)) in tries:
            tries[k]["n"] += 1
            continue
        if len(rows) >= MAX_ROWS:
            notes.append(f"{src}: only the first {MAX_ROWS:,} sessions were used.")
            break
        name, host, line = (_clean(x.split(b"\0")[0].decode("utf-8", "replace")) for x in (user, host, line))
        raw = struct.pack("<4I", *addr)
        ip = _ip(host) or ("" if not any(raw) else ".".join(map(str, raw[:4])) if not any(raw[4:]) else _ip(str(IPv6Address(raw))))
        rows.append({"ts": _epoch(sec), "stated": "", "source": f"{src} record {n + 1}", "named": "", "user": "" if failed else name, "ip": ip, "text": "", "n": 1,
                     "how": "a failed session" if failed else f"a session on {line or 'an unnamed line'}" + (f", host name {host}" if host and host != ip else ""), "what": "failed" if failed else "login"})
        if failed:
            tries[k] = rows[-1]
    if len(data) % 384:
        notes.append(f"{src} ends in the middle of a record.")
    return rows


def _history(data: bytes, src: str, user: str, notes: list[str], records: list, went: list):
    """(commands that stand out, how many there are). All of them go into `records`, to be searched."""
    rows, ts, total, more = [], "", 0, 0
    for n, line in _text_lines(data, joined=True):
        if m := re.fullmatch(r"#(\d{9,11})", line):
            ts = _epoch(int(m[1]))
            continue
        if m := re.match(r": (\d{9,11}):\d{1,10};(.*)$", line):                   # zsh, EXTENDED_HISTORY
            ts, line = _epoch(int(m[1])), m[2]
        if line.strip():
            total += 1
            if total > MAX_LINES:
                continue
            servers.add(records, ts, line, f"{src} line {n}", True)
            if len(went) < MAX_TYPED and servers.reaches(line):
                went.append({"user": user, "ts": ts, "text": line, "source": f"{src} line {n}"})
            if signs(line):
                if len(rows) >= MAX_TYPED:
                    more += 1
                    continue
                rows.append({"ts": ts, "stated": "" if ts else "no time in the file", "source": f"{src} line {n}", "named": "", "user": user, "ip": "", "how": "typed", "text": line, "what": "command", "n": 1})
        ts = ""
    if more or total > MAX_LINES:
        notes.append(f"{src}: " + (f"{more:,} more commands that stand out are only counted here. " if more else "") + (f"Only the first {MAX_LINES:,} of its {total:,} commands were looked at." if total > MAX_LINES else ""))
    return rows, total


def _owner(path: str) -> str:
    return "root" if path.startswith(("/root/", "/var/root/")) else m[1] if (m := re.match(r"/(?:home|export/home|var/lib|Users)/([^/]+)/", path)) else path.rpartition("/")[0]


def _started(kind: str, path: str, data: bytes):
    """(line number, command) of what a cron table, a unit, a script or a start file runs."""
    with_user = path == "/etc/crontab" or path.startswith("/etc/cron.d/")
    for n, line in _text_lines(data, joined=kind != "cron"):             # cron knows no continued line
        t = line.strip()
        if not t or t.startswith(("#", ";")):
            continue
        if kind == "cron":
            if path == "/etc/anacrontab":
                m = re.match(r"(?:\d{1,4}|@\w{2,10})\s{1,10}\d{1,5}\s{1,10}\S{1,128}\s{1,10}(.*)$", t)
            else:
                m = re.match(r"(?:@\w{2,10}\s{1,10}|(?:[\d*/,~A-Za-z-]{1,60}\s{1,10}){5})" + (r"\S{1,64}\s{1,10}" if with_user else "") + r"(.*)$", t)
            if m:
                yield n, m[1]
        elif kind == "unit":
            if m := re.match(r"Exec(?:Condition|Start(?:Pre|Post)?|Stop(?:Post)?|Reload)\s{0,3}=\s{0,3}[-@:+!|]{0,4}(.*)$", t):
                yield n, m[1]
        else:
            yield n, t


def _key_line(line: str) -> tuple[str, list[str], str]:
    """(kind and SHA-256 fingerprint as ssh-keygen -l shows it, names of its options, the command it forces) of an authorized_keys line (sshd(8))."""
    kinds, options, command, t = r"(?:sk-)?(?:ssh|ecdsa)-[\w@.-]{1,60}\s", [], "", line.strip()
    while t and not re.match(kinds, t):                   # options come first, and a quoted value may hold anything, also text like a key
        m = re.match(r'([A-Za-z][\w-]{0,40})(?:="((?:[^"\\]|\\.){0,4000})")?(,|\s+)', t)
        if not m or len(options) > 50:
            return "", [], ""
        options.append(m[1].lower())
        command = m[2] or "" if m[1].lower() == "command" else command
        t = t[m.end():]
    m = re.match(r"(\S+)\s+([A-Za-z0-9+/=]{40,20000})(?:\s|$)", t)
    if not m:
        return "", [], ""
    try:
        digest = hashlib.sha256(base64.b64decode(m[2] + "=" * (-len(m[2]) % 4))).digest()
    except (binascii.Error, ValueError):
        return "", [], ""
    return f"{m[1]} SHA256:{base64.b64encode(digest).decode().rstrip('=')}", options, command


def _collected(live: dict) -> tuple[datetime | None, int]:
    """(when our own script ran, how many days back a log it took was still written). A None when that cannot settle a year."""
    about = dict(x.partition(" ")[::2] for x in (live.get("host") or ("", "", b""))[2].decode("utf-8", "replace").splitlines())
    at, days = timeutil.parse(about.get("at", "").strip()), about.get("days", "").strip()
    known = at and re.fullmatch(r"\d{1,3}", days) and int(days) <= 330 and about.get("find", "none but ages") == "none but ages"          # without find, it takes logs of any age
    return (at, int(days)) if known else (None, 0)


def _own_year(rows: list[dict], at: datetime, days: int) -> int | None:
    """The year of a log's first line. The log was still written in the days before the collection, so the year of its last line is
    known, and going back from there each new year's eve is one less. None when the last line does not lie in those days."""
    parts = [(int(m[1]), int(m[2])) for e in rows if not e["ts"] and (m := re.match(r"(\d\d)-(\d\d) \d\d:", e["stated"]))]
    if not parts:
        return None
    eves = sum(b[0] * 31 + b[1] - a[0] * 31 - a[1] < -2 for a, b in zip(parts, parts[1:]))
    for y in (at.year + 1, at.year, at.year - 1):
        try:
            last = datetime(y, *parts[-1], tzinfo=timezone.utc)
        except ValueError:                      # the 29th of February
            continue
        if timedelta(days=-days - 3) <= last - at <= timedelta(days=2):
            return y - eves
    return None


def _twice(rows: list[dict], clock: _Clock) -> int:
    """Lines whose local time lies in the hour that a change of clocks skips or repeats."""
    n = 0
    for e in rows:
        m = re.fullmatch(r"(?:\d{4}-)?(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)", e["stated"])
        if m and e["ts"] and clock.zone:
            here = datetime.strptime(e["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(clock.zone).replace(fold=0)
            n += here.utcoffset() != here.replace(fold=1).utcoffset() or here.strftime("%m-%d %H:%M:%S") != e["stated"][-14:]
    return n


def read_host(path, zone: str = "", year: str = "") -> dict:
    """One collection, or one folder with a host's files. What was read before an archive breaks off is kept."""
    p = Path(path)
    r = {"host": "", "names": [], "reach": {}, "files": [], "notes": [], "rows": [], "starts": [], "keys": [], "facts": [], "typed": 0, "ran": 0, "live": {}, "records": [], "points": [], "went": [], "uids": {}, "lists": {}, "cut": {}, "collection": str(p)}
    stream, live, linked = p.is_file() and linuxlive.is_stream(p), {}, []
    mac, jobs, lists = stream and linuxlive.from_a_mac(p), [], {}
    r["system"] = "macOS" if mac else "Linux"
    picked: set[str] = set()                              # files of which our own collector brought only the lines that are read

    def files(notes, unread, only=None):
        """The files of the collection, whichever collector made it."""
        if not stream:
            yield from _members(p, notes, unread, only)
            return
        room, count = MAX_ALL, 0
        for name, state, detail, data in linuxlive.sections(p, notes):
            where, _, path = name.partition(":")
            if where == "live" and not only:
                live[path] = (state, detail, live[path][2] + data if path in ("odd", "more") and path in live else data)
                if path == "journal" and data.strip():
                    yield "auth", JOURNAL, data
                elif path == "unified" and mac and data.strip():
                    yield "auth", macos.UNIFIED, macos.log_lines(data, _clean(first.get("hostname", b"")[:200].decode("utf-8", "replace").strip()), notes)
            elif where in ("file", "picked"):
                kind, src = _of_ours(path) if not mac else (macos.kind_of(macos.place(path)), _clean(macos.place(path)))
                if where == "picked":
                    picked.add(src)
                    if not only and state not in ("read", "partial") and not kind:           # the audit folder itself
                        notes.append(f"{src}: {_clean(detail) or state}.")
                if only and kind not in only or not kind and state not in ("link", *(("denied",) if mac else ())):
                    continue
                if state in ("read", "partial"):
                    data = data if where == "picked" else _unzipped(src, data, notes)
                    room, count = room - len(data), count + 1
                    if room < 0 or count > MAX_FILES:
                        notes.append(f"The collection holds more than is read at once. What comes after {src} was not read.")
                        return
                    yield kind, src, data
                if only:
                    continue
                if state == "link" and not (mac and kind in ("downloads", "permissions")):
                    linked.append((src, data.decode("utf-8", "replace").strip()))
                elif state != "read":
                    r["cut"].setdefault(_LIST_OF.get(kind, ""), f"{src} was not read whole")
                    what = {"downloads": f"{macdata.DOWNLOADS} in ", "permissions": f"{macdata.PERMISSIONS} in "}.get(kind, "") if mac else ""
                    notes.append(f"{what}{src}: {_clean(detail) or state}.")
    broken = (tarfile.TarError, lzma.LZMAError, zipfile.BadZipFile, OSError, EOFError, zlib.error, RuntimeError, NotImplementedError)
    first: dict[str, bytes] = {}
    unread: set[str] = set()
    try:                                                 # the host's name and zone first: they can come after the logs in an archive
        for kind, _, data in files([], set(), ("hostname", "timezone")):
            first.setdefault(kind, data)
    except broken:
        pass                                             # said below, where the rest is read
    said = _clean(first.get("hostname", b"")[:1000].decode("utf-8", "replace").strip())[:255]
    if stream:
        r["collector"] = "AFA's own"
    named = re.match(r"uac-(.{1,255})-(?:linux|esxi|freebsd|netbsd|openbsd|macos|solaris|aix|netscaler|haos)-\d{8,14}", p.name)
    r["host"] = said or _clean(named[1] if named else p.name)
    own = _clean(first.get("timezone", b"")[:1000].decode("utf-8", "replace").strip().lstrip("/"))[:64]
    clock, how = _Clock(zone), f"the zone {zone} that was given" if zone else ""
    if own and not zone:
        try:
            clock.zone, how = zone_of(own), f"the zone {own}, set on the host itself ({'/etc/timezone or /etc/localtime' if stream else '/etc/timezone'})"
        except ValueError:
            r["notes"].append(f"/etc/timezone names '{own}', which is no zone known here.")
    r["clock"] = linuxlive.clock_of(p) if stream else {"measured": False, "offset": 0, "tolerance": 0, "at": ""}
    ahead = r["clock"]["offset"] if abs(r["clock"]["offset"]) > r["clock"]["tolerance"] else 0
    names: Counter = Counter()
    have: set[str] = set()
    twice = 0

    def one(kind, src, data):
        nonlocal twice
        used = total = 0
        rows: list[dict] = []
        if "/messages" not in src:                    # that one counts when it holds a line about a login
            have.add("btmp" if "/btmp" in src else kind)
        if kind == "auth":
            clock.year, (at, days) = _year_for(src.lstrip("/"), year), _collected(live) if stream else (None, 0)
            own_year = not clock.year and at
            clock.year = clock.year or own_year and at.year
            rows, total, used = _auth(data, src, clock, r["notes"], src in picked)
            names.update(e["named"] for e in rows)
            if own_year and any(not e["ts"] for e in rows):
                clock.year = _own_year(rows, at, days)
                if clock.year and _years(rows, clock.year, clock):
                    r["notes"].append(f"{src} gives no year. It was still written in the {days} days before the collection, and that settles the year of its last line and of those before it.")
                elif not clock.year:
                    clock.missing["year"] += 1
            elif clock.year and any(not e["ts"] for e in rows) and (text := _years(rows, clock.year, clock)):
                r["notes"].append(f"{src}: {text}")
            twice += _twice(rows, clock)
            if used:
                have.add("auth")
            if total and not used and "/messages" not in src:             # that one also holds everything else
                r["notes"].append(f"None of the {total} lines of {src} is in a form that is read here.")
        elif kind == "audit":
            rows, total, used, off, ran = linuxaudit.read(((n, x) for n, x in _text_lines(data)), src, src in picked, _clean, _epoch, _ip, signs)
            for ts, text, at, who in ran:
                servers.add(r["records"], ts, text, at, True)
                if len(r["went"]) < MAX_TYPED and servers.reaches(text):
                    r["went"].append({"user": who, "ts": ts, "text": text, "source": at})
            r["ran"] += len(ran)
            r["facts"] += off
            if len(rows) > MAX_ROWS:
                kept = [e for e in rows if e["what"] == "login"] + [e for e in rows if e["what"] not in ("login", "reach")][:MAX_ROWS]
                r["notes"].append(f"{src}: {len(rows) - len(kept):,} records were not used, because there are too many. Every login was.")
                rows = kept
            first_last = [e for e in rows if e["what"] == "reach"]
            rows = [e for e in rows if e["what"] != "reach"] + ([first_last[0], first_last[-1]] if first_last else [])
            if not total and data.strip():
                r["notes"].append(f"No line of {src} is in a form that is read here.")
        elif kind == "wtmp":
            found = _wtmp(data, src, "/btmp" in src, r["notes"])
            if found is None:
                r["notes"].append(f"{src} is not in the layout that is read here (records of 384 bytes), so its sessions are not known.")
            rows, total = found or [], len(data) // 384
            used = len(rows)
        elif kind == "history":
            rows, total = _history(data, src, _owner(src), r["notes"], r["records"], r["went"])
            used = total
            r["typed"] += total
        elif kind in ("cron", "unit", "startup", "script"):
            if kind == "script":             # its name only: what is in it differs with each release
                r["lists"].setdefault("start", ("", []))[1].append((src, "", src))
            for n, cmd in _started(kind, src, data):
                total += 1
                servers.add(r["records"], "", cmd, f"{src} line {n}", True)
                if kind in ("cron", "unit") or src.endswith("/rc.local") and cmd.strip() != "exit 0":
                    r["lists"].setdefault("start", ("", []))[1].append((src, cmd, f"{src} line {n}"))
                if words := [w for s, w in signs(cmd) if s in _TELLING]:
                    r["starts"].append({"path": src, "source": f"{src} line {n}", "text": _show(cmd), "words": words})
                    for value, kind_of in servers.named_in(_show(cmd)):
                        servers.point(r["points"], value, kind_of, f"named by {src}, which runs by itself")
            used = total
        elif kind == "launchd":
            jobs.append((src, data))
            used = total = 1
        elif kind in ("downloads", "permissions"):
            lists.setdefault(kind, {})[src] = data
            used = total = 1
        elif kind == "keys":
            for n, line in _text_lines(data):
                if not line.strip() or line.strip().startswith("#"):
                    continue
                total += 1
                fp, options, command = _key_line(line)
                if fp:
                    used += 1
                    r["keys"].append({"user": _owner(src), "key": fp, "options": options, "source": f"{src} line {n}"})
                    servers.add(r["records"], "", f"the key {fp} opens {_owner(src)}", f"{src} line {n}")
                    if words := [w for s, w in signs(command) if s in _TELLING]:
                        r["starts"].append({"path": src, "source": f"{src} line {n}, the command this key starts", "text": _show(command), "words": words})
            if total > used:
                r["notes"].append(f"{src}: {total - used} line(s) are no key that is read here.")
        elif kind == "passwd":
            for n, line in _text_lines(data):
                f = line.split(":")
                if len(f) >= 7:
                    used += 1
                    r["uids"].setdefault(f[2], []).extend(x[:64] for x in (f[0], f[5].rpartition("/")[2]) if x)
                    if not re.search(r"/(?:false|nologin|sync|shutdown|halt)$", f[6].strip()):
                        r["lists"].setdefault("account", ("", []))[1].append((f[0][:64], "", f"{src} line {n}"))
                    if f[2] == "0" and f[0] != "root":
                        r["facts"].append(("full rights", f"The account {f[0][:64]} has UID 0, the same rights as root", f"{src} line {n}: {f[0][:64]}, home {f[5][:200]}, shell {f[6][:200]}"))
        elif kind == "group":
            for n, line in _text_lines(data):
                f = line.strip().split(":")
                if len(f) == 4:
                    used += 1
                    if f[0] in ("sudo", "wheel", "admin", "root", "docker", "lxd"):
                        r["lists"].setdefault("administrator", ("", []))[1].extend((x[:64], f[0], f"{src} line {n}") for x in f[3].split(",") if x)
            r["lists"].setdefault("administrator", ("", []))
        elif kind == "preload":
            for n, line in _text_lines(data):
                if line.strip() and not line.strip().startswith("#"):
                    used += 1
                    r["facts"].append(("library forced into every program", f"{_show(line)} is loaded into every program that starts", f"{src} line {n}: {_show(line)}"))
        if any(len(x) > MAX_LINE for x in io.BytesIO(data)) and kind not in ("wtmp", "launchd", "downloads", "permissions"):
            r["notes"].append(f"{src} has lines longer than {MAX_LINE:,} characters. Only the start of those was read.")
        r["rows"] += rows
        times = [e["ts"] for e in rows if e["ts"]]
        if times and kind != "history":
            r["reach"][src] = (min(times, key=timeutil.key), max(times, key=timeutil.key))
        r["files"].append({"name": src, "sha256": hashlib.sha256(data).hexdigest().upper(), "used": used, "lines": max(total, used)})
    try:
        for got in files(r["notes"], unread):
            one(*got)
        if mac:
            r["live"] = macos.read(live, _show, ahead, clock.zone, jobs, r, lists)
            _corrected(r, ahead)
        elif stream:
            if ahead:                       # what the running host brings next is corrected there
                _twins(r)
                _corrected(r, ahead)
            r["live"] = linuxlive.read(live, _show, ahead)
            r["lists"] |= r["live"].pop("lists")
        if stream:
            r["notes"] += r["live"].pop("notes")
            r["records"] += r["live"].pop("records")
            for x in r["live"].pop("points"):
                servers.point(r["points"], x["value"], x["type"], x["why"])
            for src, to in linked:
                if (macos.kind_of(src) if mac else _of_ours(src)[0]) == "history":
                    r["facts"].append(("history switched off", f"{src} is a link to {_show(to) or 'another file'}, so no typed command is kept there", f"{src} -> {_show(to)}"))
                elif not mac and not _of_ours(src)[0] and not re.search(r"/\.(?:ssh|config)(?:/|$)", src):
                    pass                             # a link of a kind that is not read
                elif not (_of_ours(src)[0] == "unit" and _PLACES.match(posixpath.normpath(posixpath.join(posixpath.dirname(src), to))) or posixpath.normpath(posixpath.join(posixpath.dirname(src), to)) in {f["name"] for f in r["files"]}) and src != "/etc/init.d":      # an enabled unit is a link to a packaged one
                    r["notes"].append(f"{src} is a link to {_show(to) or 'another file'} and was not followed.")
                    r["cut"].setdefault(_LIST_OF.get(macos.kind_of(src) if mac else _of_ours(src)[0], ""), f"{src} is a link that was not followed")
    except broken as exc:
        r["notes"].append(f"{_clean(p.name)} could not be read to its end ({type(exc).__name__}). What it holds after the {len(r['files'])} file(s) that were read is not known.")
    if any(f["name"].endswith(".gz") for f in r["files"]):
        r["notes"].append("The SHA-256 of a .gz log is that of its unpacked content.")
    r["names"] = [n for n, _ in names.most_common() if n and n.split(".")[0].lower() != r["host"].split(".")[0].lower()][:5]
    if len({n.split(".")[0].lower() for n in names if n}) > 1:
        r["notes"].append(f"The log lines name several hosts ({', '.join(n for n, _ in names.most_common(5) if n)}). They are all shown under {r['host']}: check whether this is one host.")
    if clock.missing["year"] and any(not e["ts"] and e["what"] != "command" for e in r["rows"]):
        r["notes"].append("Log lines that give no year are shown as written and compared with nothing. Give the year of each file's first line (--linux-year) to use them.")
    if clock.missing["zone"]:
        r["notes"].append("Log lines give no zone, and /etc/timezone was not collected. Give the host's zone (--linux-zone) to use them.")
    elif how and any(e["ts"] and e["stated"] and "T" not in e["stated"] for e in r["rows"]):
        r["notes"].append(f"Log lines without a zone were read in {how}.")
    if twice:
        r["notes"].append(f"{twice} log line(s) lie in an hour that a change of clocks repeats or skips, so they can be an hour off.")
    if unread:
        r["notes"].append(f"Also in the collection, and not read here: {', '.join(sorted(unread))}. They can say more.")
    if not have:
        r["notes"].append("No file that is read here was found. That is not a clean result.")
    elif mac:
        if lacking := [w for k, w in (("auth", "logins and sudo in the unified log"), ("history", "a shell history")) if k not in have]:
            r["notes"].append(f"Nothing came of: {', '.join(lacking)}. Nothing is said about what they would show.")
    elif lacking := [w for k, w in (("auth", "auth.log or secure"), ("wtmp", "wtmp"), ("history", "a shell history"), ("cron", "a cron table")) if k not in have]:
        r["notes"].append(f"Not in the collection: {', '.join(lacking)}. Nothing is said about what they would show.")
    if picked:
        r["notes"].append(f"Of {', '.join(sorted(picked)[:6])}{' and others' if len(picked) > 6 else ''} only the lines about logins, accounts and programs that ran were collected. Their SHA-256 is that of those lines.")
    _twins(r)
    if r["clock"]["measured"]:
        r["notes"].append(f"The clock of this host was {abs(ahead):,} second(s) {'ahead of' if ahead > 0 else 'behind'} the computer that collected it. All times here are corrected by that. A line in a log on the host still shows the host's own time." if ahead
                          else f"The clock of this host agreed with the computer that collected it, to within {r['clock']['tolerance']} seconds.")
    _listed(r, live, stream, mac)
    r["entries"] = r.pop("files_started", 0) + sum(f["lines"] for f in r["files"] if (macos.kind_of(f["name"]) if mac else _kind(f["name"])[0]) in ("cron", "unit"))
    return assess(r)


def load(paths, zone: str = "", year: str = "") -> list[dict]:
    """One entry per host: a file of AFA's own collector, a UAC archive, its unpacked folder, or a folder with several of either."""
    if zone:
        zone_of(zone)
    _year_for("", year)
    units: list[Path] = []
    for p in map(Path, paths if isinstance(paths, (list, tuple)) else [paths]):
        if not p.exists():
            raise FileNotFoundError(f"no such file or folder: {p}")
        inside = sorted(p.iterdir()) if p.is_dir() else []
        packed = [x for x in inside if x.is_file() and re.search(r"(?<!-not-finished)\.(?:tar\.gz|tgz|tar|zip|afa)$", x.name, re.I)]
        whole = any(x.name in ("[root]", "etc", "var", "home", "root", "live_response", "uac.log") for x in inside)
        units += [p] if not inside or whole else [*packed, *(x for x in inside if x.is_dir())] or [p]
    out, taken = [], Counter()
    for u in units:
        h = read_host(u, zone, year)
        taken[h["host"]] += 1
        h["host"] += f" ({taken[h['host']]})" if taken[h["host"]] > 1 else ""
        out.append(h)
    return out


# --------------------------------------------------------------------------
# what stands out
# --------------------------------------------------------------------------
def _cite(e: dict) -> str:
    return (f"{e['ts'] or (e['stated'] + ' (as written)' if e['stated'] and 'no time' not in e['stated'] else 'no time')} {e['user']}{': ' if e['user'] else ''}{_show(e['text']) if e['what'] == 'command' else e['text']}"
            + (" (it did not start)" if e.get("refused") and e.get("audit") else " (sudo refused it)" if e.get("refused") else "") + f" [{e['source']}]")


def _lead(kind: str, ts: str, statement: str, evidence: list[str], caveat: str, needs: list[str]) -> dict:
    return item(kind, "", "lead", ts, statement, evidence, caveat, needs)


def _group(rows: list[dict], what: str) -> list[dict]:
    """Logins by who, from where and how; rejected ones by address. The names of rejected logins are left out: people type passwords there."""
    by: dict[tuple, dict] = {}
    for e in rows:
        if e["what"] != what:
            continue
        how = re.sub(r" on (?:pts|tty|:)\S{0,20}", "", e["how"])
        k = (e["user"], e["ip"], how) if what == "login" else (e["ip"], how)
        x = by.setdefault(k, {"user": e["user"], "users": [e["user"]] if e["user"] else [], "user_count": 1 if what == "login" else 0, "ip": e["ip"], "how": how, "count": 0, "first": "", "last": "", "times": [], "undated": 0, "stated": e["stated"], "source": e["source"]})
        x["count"] += e["n"]
        if e["ts"]:
            x["times"].append(e["ts"])
        else:
            x["undated"] += e["n"]
    for x in by.values():
        x["times"].sort(key=timeutil.key)
        stated = x.pop("stated")
        x["first"], x["last"] = (x["times"][0], x["times"][-1]) if x["times"] else (f"{stated} (as written)", "")
    return sorted(by.values(), key=lambda x: (not x["times"], timeutil.key(x["times"][0] if x["times"] else "")))


def _local(e: dict) -> int | None:
    """Seconds since the start of a leap year, on the host's own clock: the journal and the text logs both write that, with a year or without."""
    m = re.fullmatch(r"(?:\d{4}-)?(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d).{0,20}", e["stated"])
    try:
        return int((datetime(2000, *map(int, m.groups())) - datetime(2000, 1, 1)).total_seconds()) if m else None
    except ValueError:
        return None


def _once(rows: list[dict], notes: list[str]) -> tuple[list[dict], list[dict]]:
    """The journal and auth.log write the same record each: (rows, logins that are missing in the text log). A row that both have counts once, and takes the time of the one that gives a year and a zone.
    Two records are one by their instant, or by the host's wall clock when the text line gives no year. Rejected logins are one row for each address and minute in both, so of those only what the text log lacks is added."""
    told = ("login", "command", "account", "failed")
    epoch = lambda e: int(t.timestamp()) if e["ts"] and (t := timeutil.parse(e["ts"])) else None       # noqa: E731
    who = lambda e: (e["what"], e["user"], e["ip"], e["how"], e["text"])         # noqa: E731
    step = lambda e, at: at // 60 * 60 if e["what"] == "failed" else at       # noqa: E731
    dated: dict[tuple, list] = {}
    written: dict[tuple, list] = {}
    texts = [e for e in rows if re.match(r"/var/log/(?:auth|secure|messages)", e["source"])]
    journal = [e for e in rows if e["source"].startswith(JOURNAL) and e["what"] in told]
    if not texts or not journal:
        return rows, []
    for e in texts:
        if e["what"] in told:
            at = epoch(e)
            if (here := at if at is not None else _local(e)) is not None:
                (dated if at is not None else written).setdefault((who(e), step(e, here)), []).append(e)
    left = {id(e): e["n"] for e in (*texts, *journal)}
    both = set()

    def pair(shift=0):
        for e in journal:
            for table, at in ((dated, epoch(e)), (written, _local(e))):
                for by in ((0,) if e["what"] == "failed" else (0, -1, 1)) if at is not None else ():
                    same = table.get((who(e), step(e, at + shift + by)), [])
                    while same and left[id(e)]:             # one that is used up goes, so that a flood of equal lines stays quick
                        text = same[-1]
                        took = min(left[id(e)], left[id(text)])
                        left[id(e)] -= took
                        left[id(text)] -= took
                        both.add(id(e))
                        text["ts"] = e["ts"] if shift else text["ts"] or e["ts"]
                        if not left[id(text)]:
                            same.pop()
    pair()
    # the same records a whole number of quarter hours apart: one of the two logs was written in another zone
    apart: Counter = Counter()
    spare: dict[tuple, list[int]] = {}
    for table in (dated, written):
        for (k, at), es in table.items():
            if k[0] == "login" and any(left[id(e)] for e in es):
                spare.setdefault((k, table is dated), []).append(at)
    alone = [e for e in journal if e["what"] == "login" and left[id(e)]]
    for e in alone[:300]:
        for full in (True, False):
            at = epoch(e) if full else _local(e)
            apart.update({round((t - at) / 900) * 900 for t in spare.get((who(e), full), [])[:300] if at is not None and 0 < abs(t - at) <= 14 * 3600 + 1 and abs((t - at + 450) % 900 - 450) <= 1})
    shift, n = max(apart.items(), key=lambda x: (x[1], -abs(x[0])), default=(0, 0))
    if shift and n >= 3 and n * 2 >= len(alone[:300]):
        pair(shift)
        notes.append(f"The text log and the systemd journal write the same logins {abs(shift) / 3600:g} hour(s) apart, so one of them uses another zone. They were counted once, with the journal's times.")
    # each text log covers the time from its first to its last record, and nothing between two files
    reach: dict[str, list[int]] = {}
    for e in texts:
        if (at := epoch(e)) is not None:
            reach.setdefault(e["source"].rpartition(" line ")[0], []).append(at)
    within = lambda e: (at := epoch(e)) is not None and any(min(x) <= at <= max(x) for x in spans)        # noqa: E731
    spans = [(min(x), max(x)) for x in reach.values()]
    logins = [e for e in journal if e["what"] == "login" and within(e)]
    lone, known = [e for e in logins if id(e) not in both], sum(id(e) in both for e in logins)
    if lone and (shift and n >= 3 or known < len(lone)):          # the two logs do not go together well enough to accuse anybody
        notes.append(f"{len(lone)} login(s) are in the systemd journal only.")
        lone = []
    return [e if id(e) not in both else {**e, "n": left[id(e)]} for e in rows if id(e) not in both or left[id(e)] or not e["source"].startswith(JOURNAL)], lone


def _corrected(r: dict, ahead: int) -> None:
    """Takes the clock error out of every time that this host recorded. `stated` keeps what a line says."""
    def move(ts: str) -> str:
        return timeutil.shift(ts, -ahead) if ts and timeutil.parse(ts) else ts
    for e in (*r["rows"], *r["went"]):
        e["ts"] = move(e["ts"])
    r["records"] = [(move(ts), *rest) for ts, *rest in r["records"]]
    r["facts"] = [(k, text, evidence, *map(move, when)) for k, text, evidence, *when in r["facts"]]
    r["reach"] = {k: (move(a), move(b)) for k, (a, b) in r["reach"].items()}


def _twins(r: dict) -> None:
    """sudo and the account tools write to the text log or the journal and to the audit log. One that both have counts once. One that only the audit log has stays: whoever empties auth.log must not empty that too."""
    texts: dict[str, set[int]] = {}
    undated = False
    for e in r["rows"]:
        if e["what"] in ("command", "account") and not e.get("twin") and not e.get("audit") and not e["how"].startswith("typed"):
            if t := timeutil.parse(e["ts"]) if e["ts"] else None:
                texts.setdefault(e["what"], set()).update(int(t.timestamp()) + n for n in range(-3, 4))
            else:
                undated = True
    twins = [e for e in r["rows"] if e.get("twin")]
    alone = [e for e in twins if not e["ts"] or int(timeutil.parse(e["ts"]).timestamp()) not in texts.get(e["what"], ())]
    if undated and alone:
        r["notes"].append(f"{len(alone)} sudo command(s) or account change(s) of the audit log may stand in the text log as well. Its lines have no usable time, so that cannot be told, and they may count twice.")
    elif alone and any(re.match(r"/var/log/(?:auth|secure|messages)", f["name"]) for f in r["files"]) or alone and any(e["source"].startswith(JOURNAL) for e in r["rows"]):
        r["notes"].append(f"{len(alone)} sudo command(s) or account change(s) are in the audit log and not in the text log or the journal. Logs that begin later or were emptied leave that.")
    for e in alone:
        e["twin"] = False                    # settled
    keep = {id(e) for e in alone}
    r["rows"] = [e for e in r["rows"] if not e.get("twin") or id(e) in keep]


_LIST_OF = {"keys": "key", "cron": "start", "unit": "start", "script": "start", "launchd": "start", "passwd": "account", "group": "administrator", "history": "command", "auth": "login", "audit": "command"}         # which list a file belongs to
_COMMAND_LOG = re.compile(r"/\.\w*history\b|\.history(?:new)? line|^/var/log/|" + re.escape(JOURNAL) + "|" + re.escape(macos.UNIFIED))


def _listed(r: dict, live: dict, stream: bool, mac: bool) -> None:
    """The lists that the hunt on servers compares (serverhunt.py): {kind: (why it is not whole or '', rows)}. Nothing raw is kept, because a line can hold a password."""
    from . import serverhunt
    whole = not any(re.search(r"cut off|could not be read to its end|holds more than", n) for n in r["notes"])
    root = not stream or re.search(rb"^uid 0$", live.get("host", ("", "", b""))[2], re.M)
    refused = any(re.match(r"/[^:]*(?:cron|systemd|Launch|var/at)[^:]*: ", n) for n in r["notes"])
    lists = r["lists"]
    if stream or r["keys"]:
        lists["key"] = ("", [(k["key"], f"opens {k['user']}", k["source"]) for k in r["keys"]])
    for k in ("start", "account", "administrator", "key"):
        why, rows = lists.get(k) or ("that collection does not hold it", [])
        lists[k] = (why or r["cut"].get(k, "") or ("" if root else "it was collected without root") or ("a folder was refused" if k == "start" and refused else ""), rows)
    odd = macos.odd if mac else lambda path: bool(linuxlive._ODD.search(path))
    r["login_log"] = "login" not in r.pop("cut") and root and any(re.search(r"/(?:auth\.log|secure|messages|audit)|" + re.escape(JOURNAL) + "|" + re.escape(macos.UNIFIED), x) for x in r["reach"])
    r["lists"] = {k: (why or ("" if whole else "the collection is not whole"), [serverhunt.row(k, _clean(n), what, src, r["host"], _show, signs, odd) for n, what, src in dict.fromkeys(rows)]) for k, (why, rows) in lists.items()}


def _seen(records: list) -> tuple[list[tuple], int]:
    """(what was typed or run on a host, masked, each command once: (command, times, first time, source, what it does, its programs, programs that may not be named), how many were left out)."""
    from .serverhunt import MOST_COMMANDS, programs
    out: dict[str, list] = {}
    left = int(len(records) >= servers.MOST)
    for ts, text, src, command in records:
        if not command or not _COMMAND_LOG.search(src) or not text.strip():
            continue
        if (c := _show(text)[:500]) not in out:
            if len(out) >= MOST_COMMANDS:
                left += 1
                continue
            out[c] = [0, "", src, [w for _, w in signs(text)], *programs(text, _show)]
        x = out[c]
        x[0] += 1
        if ts and (not x[1] or timeutil.key(ts) < timeutil.key(x[1])):
            x[1], x[2] = ts, src
    return [(c, *x) for c, x in out.items()], left


def assess(r: dict) -> dict:
    from .bothends import _user_in
    r["rows"], lone = _once(r["rows"], r["notes"])
    rows, leads, by, shown = r.pop("rows"), list(r["live"].pop("leads", [])), {}, []
    commands = [e for e in rows if e["what"] == "command"]
    for e in commands:
        found = signs(e.get("judged") or e["text"])
        if not e["how"].startswith("typed") and not e.get("audit"):            # those have put their own in already
            servers.add(r["records"], e["ts"], e["text"], e["source"], True)
        for s, w in found:
            by.setdefault(s, (w, []))[1].append(e)
            if s in ("remote shell", "download and run", "moves data") and not e.get("refused"):
                for value, kind in servers.named_in(_show(e["text"])):
                    servers.point(r["points"], value, kind, f"a command there {w}")
        if found:
            shown.append({"ts": e["ts"] or e["stated"], "user": e["user"], "text": _show(e["text"]), "does": "; ".join(w for _, w in found), "how": e["how"], "source": e["source"]})
    for s in FIRST:
        if s in by:
            w, es = by[s]
            es.sort(key=lambda e: (not e["ts"], timeutil.key(e["ts"])))
            refused = sum(bool(e.get("refused")) and not e.get("audit") for e in es)
            idle = sum(bool(e.get("refused")) and bool(e.get("audit")) for e in es)
            leads.append(_lead(s, es[0]["ts"], f"{len(es)} command(s) on {r['host']}: {w}" + (f". sudo refused {'it' if len(es) == 1 else f'{refused} of them'}" if refused else "") + (f". {'It' if len(es) == 1 else f'{idle} of them'} did not start" if idle else ""), [_cite(e) for e in es[:5]],
                               "Administrators and installers do this too.", ["who used the account at that time", _NEEDS.get(s, "the file or address the command names")]))
    for x in r["starts"][:KEEP]:
        leads.append(_lead("runs by itself", "", f"{x['path']} on {r['host']} {'; '.join(x['words'])}", [f"{x['text']} [{x['source']}]"], "", ["when the file was written, and by which account"]))
    for kind, text, evidence, *when in r.pop("facts")[:KEEP]:
        leads.append(_lead(kind, when[0] if when else "", f"{text}, on {r['host']}", [evidence], "Some appliances and monitoring tools are set up this way.", ["when it was set, and by which account"]))
    if lone:
        leads.append(_lead("missing in a log", lone[0]["ts"], f"{len(lone)} login(s) to {r['host']} are in the systemd journal and not in the text log, which has records from before and after", [_cite({**e, "text": f"logged in by {e['how']} from {e['ip'] or 'an address not recorded'}"}) for e in lone[:5]],
                           "The program that writes the text log also leaves out lines when it is flooded or restarted.", ["the same time in a log kept on another machine", "who could write to the text log"]))
    changes = [e for e in rows if e["what"] == "account"]
    made = [e for e in changes if e.get("much")]
    if made:
        leads.append(_lead("accounts", made[0]["ts"], f"{len(made)} new account(s) or additions to powerful groups on {r['host']}", [_cite(e) for e in made[:5]], "Ordinary administration.", ["a change request, or who asked for it"]))
    r["logins"], r["rejected"] = _group(rows, "login"), _group(rows, "failed")
    for e in rows:
        if e["what"] in ("login", "account"):
            servers.add(r["records"], e["ts"], e["text"] or f"{e['user']} logged in by {e['how']} from {e['ip'] or 'an address not recorded'}", e["source"])
    for x in r["rejected"]:                 # by address: a flood of them is one record
        servers.add(r["records"], x["times"][0] if x["times"] else "", f"{x['count']} rejected login(s) from {x['ip'] or 'an address not recorded'}", x["source"])
    # auth.log, btmp and the audit log record the same rejected login each: the largest of the counts, never their sum
    tries: dict[str, dict[str, list]] = {}
    for e in rows:
        if e["what"] == "failed" and e["ip"] and e["ts"]:
            tries.setdefault(e["ip"], {}).setdefault("audit" if "/audit/" in e["source"] else "btmp" if "/btmp" in e["source"] else "text", []).append((timeutil.key(e["ts"]), e["n"]))
    guessed = set()
    other = any(e["what"] in ("login", "failed") and not e["source"].startswith("/var/log/audit/") and "wtmp" not in e["source"] for e in rows)
    for x in sorted((x for x in r["logins"] if x["times"] and x["ip"] in tries), key=lambda x: timeutil.key(x["times"][0])):
        begun = timeutil.key(x["times"][0])
        # sshd also writes a refused login to the audit log for each key that it does not take, so that count speaks only where there is no other
        sides = {k: v for k, v in tries[x["ip"]].items() if k != "audit" or not other}
        before = max((sum(n for t, n in side if t < begun) for side in sides.values()), default=0)
        if before >= MANY and (x["user"], x["ip"]) not in guessed:
            guessed.add((x["user"], x["ip"]))
            if servers.outside(x["ip"]):
                servers.point(r["points"], x["ip"], "ipv4" if ":" not in x["ip"] else "ipv6", f"it logged in as {x['user']} after {before} rejected logins")
            leads.append(_lead("guessed login", x["times"][0], f"{x['user']} logged in to {r['host']} from {x['ip']} after {before} rejected logins from that address", [f"{x['times'][0]} {x['how']} [{x['source']}]"],
                               "Someone who mistypes, or a program with an old password, leaves the same trace." + ("" if other else " In the audit log, so does an ordinary login with several keys."), ["whether the user knows this login", "who holds that address"]))
    users = {e["user"] for s in (*_TELLING, "moves data") if s in by for e in by[s][1] if not e.get("refused")} | {u for u, _ in guessed}
    named = r.pop("uids", {})                # a history is named after the home folder, and a login after the account
    users |= {u for uid in r["live"].pop("stood_out", ()) for u in named.get(uid) or (["root"] if uid == "0" else [])}
    went = r.pop("went") + [{"user": e["user"], "ts": e["ts"], "text": e["text"], "source": e["source"]} for e in commands if not e["how"].startswith("typed") and not e.get("audit")]
    r["trips"] = [{"to": to, "ts": x["ts"], "user": x["user"], "as_user": _user_in(x["text"], to), "source": x["source"]} for x in went[:MAX_TYPED] for to in servers.reaches(x["text"])]
    r["onward"], r["addresses"] = servers.onward(went, r["logins"], users, r["live"]), servers.own_addresses(r["live"])
    order = {s: i for i, s in enumerate(["library forced into every program", "full rights", "runs from memory", "lists disagree", "runs as its owner", "remote shell", "hidden code", "download and run", "runs by itself", "guessed login", "missing in a log"])}
    order |= {"container with the host's rights": 8.5, "changed program of a package": 2.4, "program loaded by hand": 2.5, "changed code": 2.6, "breakpoint in code": 2.7, "library from memory": 2.8, "hidden behind an ended thread": 2.9, "code without a file": 9, "library from an odd place": 9, "code that can be written": 9.5, "library removed": 21}
    order |= {"program removed": 20, "library forced into a program": 21}
    leads.sort(key=lambda i: order.get(i["kind"], 10))
    if len(shown) > KEEP or len(changes) > KEEP or len(r["starts"]) > KEEP:
        r["notes"].append(f"Too many to list: {max(0, len(shown) - KEEP):,} more commands that stand out, {max(0, len(changes) - KEEP):,} more account changes, {max(0, len(r['starts']) - KEEP):,} more entries that run by themselves.")
    r.update(leads=leads, findings=[], commands=shown[:KEEP], command_count=r.pop("typed") + r.pop("ran") + sum(e["how"].startswith("sudo") for e in commands), starts_count=r.pop("entries"), starts=[],
             commands_seen=_seen(r["records"]),
             changes=[{"ts": e["ts"] or f"{e['stated']} (as written)", "text": e["text"], "source": e["source"]} for e in changes[:KEEP]])
    return r


def relate(hosts: list[dict], campaign: dict, vpn: dict | None = None) -> list[dict]:
    """Where each login came from, when the case knows the address. As with ESXi hosts, a login is shown beside the attack path and never becomes part of it."""
    from .esxi import relate as place
    place(hosts, campaign, vpn)
    for r in hosts:
        for x in r["logins"] + r["rejected"]:
            x["from"] = [t.replace("the ESXi host's", "the Linux host's") for t in x.get("from") or []]
    return hosts


def summary(hosts: list[dict], steps: dict | None = None) -> dict:
    return {"steps": steps or {"items": [], "count": 0, "note": ""}, "count": sum(len(h["leads"]) for h in hosts), "hosts": hosts, "limits": [*([f"The clock of {', '.join(lost[:10])}{' and others' if len(lost) > 10 else ''} was not measured, so these times can be off by the clock error."] if (lost := [h["host"] for h in hosts if not h["clock"]["measured"]]) else []), *LIMITS]}


def lines(h: dict) -> list[str]:
    """One host in plain lines, for the terminal and the planner."""
    out = [h["host"] + (f" (named {', '.join(h['names'])} in its lines)" if h["names"] else "") + ": " + ("; ".join(f"{k} {a} to {b}" for k, (a, b) in sorted(h["reach"].items())) or "no line with a usable time")]
    out += [f"lead {x['ts'] or 'no usable time'}: {x['statement']}. {x['caveat']} Needs: {', '.join(x['needs'])}. {'; '.join(x['evidence'][:3])}".replace("  ", " ") for x in h["leads"][:40]]
    if len(h["leads"]) > 40:
        out.append(f"{len(h['leads']) - 40} more lead(s)")
    first = sorted(h["logins"], key=lambda x: (-x.get("after_compromise", 0), not x.get("from"), not x["ip"]))
    out += linuxlive.lines(h["live"]) if h.get("live") else []
    out += [f"login: {x['user']} by {x['how']} from {x['ip'] or 'an address not recorded'}" + (f" ({'; '.join(x['from'])})" if x.get("from") else "")
            + f", {x['count']} time(s), {x['first']} to {x['last'] or '?'} [{x['source']}]" for x in first[:20]]
    out += [f"{len(first) - 20} more login source(s)"] if len(first) > 20 else []
    out += [f"rejected: {x['count']} time(s) from {x['ip'] or 'an address not recorded'} from {x['first']} to {x['last'] or '?'} [{x['source']}]" for x in sorted(h["rejected"], key=lambda x: -x["count"])[:5]]
    out += [f"{len(h['rejected']) - 5} more source(s) of rejected logins"] if len(h["rejected"]) > 5 else []
    out += [f"account: {x['ts']} {x['text']} [{x['source']}]" for x in h["changes"][:10]]
    out += [f"{len(h['changes']) - 10} more account change(s)"] if len(h["changes"]) > 10 else []
    out += [f"key: {k['key']} opens {k['user'] or 'an account not named'}" + (f", with the options {', '.join(k['options'][:10])}" if k["options"] else "") + f" [{k['source']}]" for k in h["keys"][:20]]
    out += [f"{len(h['keys']) - 20} more key(s)"] if len(h["keys"]) > 20 else []
    if h["files"]:
        out.append(f"{h['command_count']} command(s) and {h['starts_count']} entries of cron tables and units were read" + ("" if h["leads"] else "; none of the acts AFA looks for is in what was read"))
    return out + [f"! {n}" for n in h["notes"]]
