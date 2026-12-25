"""The Linux audit log (/var/log/audit/audit.log): logins, sudo, accounts, programs that were run, and whether watching was switched off.

A record is `type=X msg=audit(<seconds>.<ms>:<serial>): key=value ...` (audit.log(8), "Understanding Audit log files" in Red Hat's Security
Guide). A value in quotes is as it is; without quotes it is hexadecimal when it holds a space or a control character. Its times are
seconds since 1970, so they need neither a year nor a zone.

  USER_LOGIN                      a login that worked or was refused. The names of refused ones are not kept: people type passwords there
  EXECVE with its SYSCALL         a program that ran, with what stood behind it. Only there when a rule asks for it
  USER_CMD, ADD_USER, ...         what sudo and the account tools also write to auth.log or secure. Used when that log is not there
  CONFIG_CHANGE, MAC_STATUS       auditing or SELinux was switched off

Everything is a lead or a plain fact. Root can change this file, and a rule that is missing leaves no trace of what it would have shown.
"""

from __future__ import annotations

import re

_RECORD = re.compile(r"(?:node=\S{1,255} )?type=([A-Z_0-9]{2,40}) msg=audit\((\d{9,11})\.\d{1,3}:(\d{1,20})\):(?: (.*))?$")
_FIELD = re.compile(r"([A-Za-z_][\w-]{0,40}(?:\[\d{1,6}\])?)=(\"[^\"]{0,60000}\"|'[^']{0,60000}'|[^\s'\"]{0,60000})")
MANY_ARGS = 2000
UNSET = {"4294967295", "-1", "unset", ""}
POWERFUL = {"sudo", "wheel", "admin", "root", "docker", "lxd"}


def _value(raw: str, always: bool = False) -> str:
    """`always`: a value without quotes is hexadecimal here, as in EXECVE. Elsewhere only one with letters or a control character in it is taken for that."""
    if raw[:1] in ("\"", "'"):
        return raw[1:-1]
    if raw == "(null)":
        return ""
    if re.fullmatch(r"(?:[0-9A-F]{2})+", raw) and (always or len(raw) > 6):
        return bytes.fromhex(raw).decode("utf-8", "replace").replace("\0", " ")
    return raw


def _fields(text: str) -> dict[str, str]:
    """The fields of a record, raw. In a user record the tool's own part stands in msg='...'; it is typed by programs, so a field before it wins."""
    out: dict[str, str] = {}
    own, _, more = text.partition(" msg='")
    for part in (own.replace("\x1d", " "), more.replace("\x1d", " ").replace("'", " ")):
        for k, v in _FIELD.findall(part):
            out.setdefault(k, v)
    return out


def _who(f: dict[str, str]) -> str:
    """The account that logged in, which stays the same through sudo and su. The log has its number, and its name only when it was written that way."""
    n = f.get("auid", "")
    if n in UNSET:
        return ""
    return _value(f.get("AUID", "")) if f.get("AUID", "\"unset\"").strip("\"") not in ("unset", "") else f"uid {n}"


def command(f: dict[str, str]) -> str:
    """The words of an EXECVE record. A long one is cut in pieces: a1[0]=, a1[1]=."""
    words: dict[int, str] = {}
    for k, v in f.items():
        if (m := re.fullmatch(r"a(\d{1,6})(?:\[(\d{1,6})\])?", k)) and int(m[1]) < MANY_ARGS:
            words[int(m[1])] = words.get(int(m[1]), "") + _value(v, True)
    return " ".join(w for _, w in sorted(words.items()))          # without quotes: `sh -c a | b` is what the rules for typed commands read


def read(lines, src: str, numbered: bool, clean, epoch, ip_of):
    """(rows, how many records, how many of them are read here, what was switched off [(kind, text, evidence, time)], every program run [(time, text, source)]).
    `lines` are (number, text). Our own collector writes a line's own number before it."""
    rows, off, ran, tries, total, used, seen, call = [], [], [], {}, 0, 0, set(), ("", {})
    for n, line in lines:
        if numbered:
            m = re.match(r"(\d{1,12}):(.*)$", line, re.S)
            if not m:
                continue
            n, line = int(m[1]), m[2]
        m = _RECORD.match(line)
        if not m:
            continue
        kind, serial = m[1], m[3]
        if (n, kind) in seen and numbered:
            continue
        if numbered:
            seen.add((n, kind))
        total += 1
        ts, f = epoch(int(m[2])), _fields(m[4] or "")
        at = f"{src} line {n}"
        e = {"ts": ts, "stated": "", "source": at, "named": "", "user": "", "ip": "", "how": "", "text": "", "what": "reach", "n": 1}
        if kind == "SYSCALL":
            call = (serial, f)
            continue
        good = _value(f.get("res", "")) in ("success", "1", "yes")
        if kind == "EXECVE":
            text = clean(command(f))
            own = call[1] if call[0] == serial else {}
            if not text:
                continue
            used += 1
            who = _who(own)
            failed = own.get("success") == "no"
            ran.append((ts, text, at))
            e.update(what="command", user=clean(who or "a service"), text=text, how="run, in the audit log" + (", and it did not start" if failed else ""), refused=False, audit=True)
        elif kind == "USER_LOGIN":
            used += 1
            ip = ip_of(_value(f.get("addr", ""))) or ip_of(_value(f.get("hostname", "")))
            if good:
                e.update(what="login", user=clean(_value(f.get("acct", "")) or (f"uid {f['id']}" if f.get("id", "") not in UNSET else _who(f))), ip=ip, how=f"a session, {clean(_value(f.get('exe', '')).rpartition('/')[2]) or 'program not named'}, in the audit log")
            else:
                k = (ip, int(m[2]) // 60)
                if k in tries:
                    tries[k]["n"] += 1
                    continue
                e.update(what="failed", ip=ip, how="a login, in the audit log")
                tries[k] = e
        elif kind == "USER_CMD":
            used += 1
            text = clean(_value(f.get("cmd", ""), "cmd" in f and f["cmd"][:1] != "\""))
            e.update(what="command", user=clean(_who(f)), text=text, refused=not good, how="sudo, in the audit log" + ("" if good else ", refused"), twin=True)
        elif kind in ("ADD_USER", "DEL_USER", "USER_MGMT", "GRP_MGMT", "ADD_GROUP", "DEL_GROUP", "USER_CHAUTHTOK"):
            used += 1
            what = clean(_value(f.get("acct", ""))) or (f"uid {clean(f['id'])}" if f.get("id") else "an account not named")
            group = clean(_value(f.get("grp", "")))
            op = clean(_value(f.get("op", "")))
            says = {"ADD_USER": f"account {what} was created", "DEL_USER": f"account {what} was deleted", "USER_CHAUTHTOK": f"the password or the account data of {what} were changed"}.get(kind, f"{what}: {op or kind.lower()}" + (f", group {group}" if group else ""))
            if good:
                e.update(what="account", text=f"{says}, by {clean(_who(f)) or 'a service'}", much=kind == "ADD_USER" and "home" not in op and "group" not in op or group in POWERFUL and "delet" not in op, twin=True)
        elif kind == "CONFIG_CHANGE" and f.get("audit_enabled") == "0" and f.get("old", "1") != "0" and f.get("res", "1") == "1":
            used += 1
            off.append(("watchers off", f"Auditing was switched off by {clean(_who(f)) or 'a service'}", f"{ts} audit_enabled 0, before that {clean(f.get('old', '?'))} [{at}]", ts))
        elif kind == "MAC_STATUS" and f.get("enforcing") == "0" and f.get("old_enforcing") == "1":
            used += 1
            off.append(("watchers off", f"SELinux was told to stop enforcing by {clean(_who(f)) or 'a service'}", f"{ts} enforcing 0, before that 1 [{at}]", ts))
        elif kind == "DAEMON_ABORT":
            used += 1
            off.append(("watchers off", "The audit service ended by an error", f"{ts} DAEMON_ABORT [{at}]", ts))
        rows.append(e)
    return rows, total, used, off, ran
