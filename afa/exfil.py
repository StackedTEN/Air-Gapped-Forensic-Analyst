"""Staging and exfiltration, with the numbers the host kept (v2.9).

  staging    large archives on disk, and the commands that made them
  transfer   a command that copies files to a remote, and where the tools were pointed
             (rclone and WinSCP settings, MEGAsync's own log), never their passwords
  numbers    archive sizes, rclone's own totals, and SRUM's bytes sent per program

The numbers are kept apart on purpose. An archive's size is what was packed. SRUM's bytes are
everything a program sent to anywhere, internal hosts included. Neither proves what was
taken, and AFA never adds them up into a figure for it.

A transfer command is a finding only when something beside the tool's name speaks against
ordinary use; otherwise it is a lead, because companies run rclone and 7-Zip for backups.
"""

from __future__ import annotations

import re

from . import coverage as _cov
from . import timeutil
from .execution import SRUM_LIMITS, _place, srum_usage
from .findings import commands, file_name, item, tokens
from .toolkit import attacker_toolkit, tool_of

LARGE_SENT = 100_000_000          # bytes: a transfer tool that sent this much is worth a lead
PACK_BEFORE = 86400               # s: an archive made this long before a transfer can be what was sent
_ARCHIVE_CMD = (r"\b(?:7z[ag]?|7zr)(?:\.exe)?\"?\s+a\b|\b(?:win)?rar(?:\.exe)?\"?\s+(?:a|m)\b|\bcompress-archive\b|"
                r"\bmakecab(?:\.exe)?\b|\btar(?:\.exe)?\"?(?!.*\s-?-?(?:x|t)[a-z]*\b)\s+-?[a-z]*c[a-z]*\b")
_PASSWORD = r"\s-(?:hp|p)(?=\S)"
_VOLUMES = r"\s-v\d+[bkmg]?\b"
_TOOL_IDS = ("rclone", "megasync", "winscp")
_VERBS = ("copy", "sync", "move", "copyto", "moveto")
# rclone options no ordinary copy command has
_RCLONE_FLAGS = ("--transfers", "--multi-thread-streams", "--no-check-certificate", "--ignore-existing", "--max-age",
                 "--bwlimit", "--auto-confirm", "--checkers", "--config", "--drive-chunk-size", "--fast-list")
_PS_VALUED = ("-w", "-windowstyle", "-ep", "-ex", "-exec", "-executionpolicy", "-v", "-version", "-inputformat", "-outputformat",
              "-psconsolefile", "-configurationname")
_REMOTE = re.compile(r"^(:[a-z0-9]+|[\w.+-]{2,}[\w.+ -]*)(?:,[^:]*)?:(?![\\/]{1,2}[^\s]*\\)(?!//)")
CLOUD_TYPES = {"mega": "MEGA", "s3": "S3 storage", "drive": "Google Drive", "dropbox": "Dropbox", "onedrive": "OneDrive",
               "b2": "Backblaze B2", "azureblob": "Azure Blob storage", "pcloud": "pCloud", "box": "Box", "koofr": "Koofr",
               "putio": "put.io", "swift": "OpenStack Swift", "gcs": "Google Cloud Storage", "jottacloud": "Jottacloud"}
SERVER_TYPES = {"sftp": "an SFTP server", "ftp": "an FTP server", "webdav": "a WebDAV server", "http": "a web server",
                "smb": "an SMB share"}
# folders any user can write to, where package managers also put honest programs
_MANAGED = ("\\programdata\\chocolatey\\", "\\scoop\\", "\\programdata\\microsoft\\", "\\programdata\\package cache\\")


def _segments(text: str) -> list[str]:
    """The separate commands on one line: split at a new line, ; & && | || outside quotes."""
    out, cur, quote = [], "", ""
    for ch in text:
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "\"'":
            quote = ch
        elif ch in "\n;&|":
            out.append(cur)
            cur = ""
            continue
        cur += ch
    return [x.strip() for x in [*out, cur] if x.strip()]


def _join(words: list[str]) -> str:
    return words[0] if len(words) == 1 else " ".join(f'"{w}"' if re.search(r"[\s;&|]", w) else w for w in words)


def _inner(words: list[str], seg: str) -> str | None:
    """The command a shell was asked to run; '' when these words are not a shell; None for a script file."""
    shell, rest = file_name(words[0]).removesuffix(".exe"), words[1:]
    if shell == "cmd":
        m = re.search(r"\s/[ck]\s+(.+)$", seg)          # as written, so a quoted window title stays quoted
        whole = m.group(1).strip() if m else ""
        t = tokens(whole)
        return t[0] if len(t) == 1 else whole or None
    if shell == "start":
        rest = rest[1:] if re.match(r"^\S+\s+\"", seg) and len(rest) > 1 else rest
        while rest and rest[0].startswith("/"):
            rest = rest[2:] if rest[0] == "/d" else rest[1:]
        return _join(rest) if rest else None
    if shell in ("powershell", "pwsh"):
        while rest:
            w = rest[0]
            if w.startswith("-") and "-file".startswith(w) and len(w) > 1:
                return _join(rest[1:]) if len(rest) > 1 else None
            if w.startswith("-c"):                      # -c, -command
                return _join(rest[1:]) if len(rest) > 1 else None
            if w.startswith(("-e", "/e")) and w not in _PS_VALUED:
                return None                             # encoded: findings.commands() adds the decoded text
            if not w.startswith("-"):
                return _join(rest)
            rest = rest[2:] if w in _PS_VALUED else rest[1:]
        return None
    return ""


def parse_transfer(low: str, depth: int = 0) -> dict | None:
    """An rclone-shaped copy from this host to a remote, out of one command line: the program, the
    verb, the source and the remote's name. Shells in front are looked through. None when the
    command does not say that: a local copy, a download, or another program's 'copy'."""
    if depth > 4:
        return None
    for seg in _segments(low):
        words = tokens(seg)
        while words and words[0] in (".", "call"):
            words = words[1:]
        if not words:
            continue
        inner = _inner(words, seg)
        found = parse_transfer(inner, depth + 1) if inner else None if inner is None else _copy_out(words)
        if found:
            return found
    return None


def _copy_out(words: list[str]) -> dict | None:
    # the verb, with nothing but options (and their values) between it and the program
    at = next((i for i, w in enumerate(words) if i and w in _VERBS), None)
    if at is None or any(not w.startswith("-") and not words[i].startswith("-") for i, w in enumerate(words[1:at])):
        return None
    prog = file_name(words[0])
    script = prog.endswith((".ps1", ".bat", ".cmd", ".vbs", ".py"))
    known = prog.startswith("rclone")
    if not known and not any(w.split("=")[0] in _RCLONE_FLAGS for w in words[1:]):
        return None
    # the destination is the last word that names a remote; the source is the word before it. An
    # option's value can stand before the source, never between the two
    places = [w for w in words[at + 1:] if not w.startswith("-")]
    d = next((i for i in range(len(places) - 1, 0, -1) if _REMOTE.match(places[i])), None)
    if d is None or _REMOTE.match(places[d - 1]):
        return None
    flags = dict(zip(words, words[1:]))
    return {"prog": words[0], "verb": words[at], "from": places[d - 1], "remote": _REMOTE.match(places[d]).group(1),
            "known": known or script, "config": flags.get("--config", "")}


def _site(sites: list[dict], remote: str, config: str) -> tuple[dict | None, str]:
    """(the settings behind a remote's name, why there are none). Two users can each have a
    remote of that name: then the command has to say which settings file it used."""
    same = [s for s in sites if s["tool"] == "rclone" and str(s["name"]).lower() == remote]
    if config:
        exact = [s for s in same if s["source"].lower() == config or file_name(s["source"]) == config]
        same = exact or same
    if len({(s["type"], s["host"], s["user"]) for s in same}) > 1:
        return None, "several settings files name it, and the command does not say which was used"
    return (same[0], "") if same else (None, "its settings were not collected")


def _has_password(low: str) -> bool:
    """7-Zip's -p and WinRAR's -p / -hp; PowerShell's -Path is not one."""
    return bool(re.search(r"\b(?:7z[ag]?|7zr|rar|winrar)(?:\.exe)?\b", low) and re.search(_PASSWORD, low))


def _inside(ev, host: str) -> bool:
    """Whether a server is on the customer's own network: a private address, a bare name, or a
    name in the host's own domain."""
    from .tools import _is_external
    h = re.sub(r":\d+$", "", (host or "").strip().lower())
    if not h:
        return False
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", h):
        return not _is_external(h)
    domain = str((ev.host_meta or {}).get("domain") or "").lower()
    return "." not in h or (bool(domain) and "." in domain and h.endswith("." + domain))


def _bytes(n) -> int:
    try:
        return int(n or 0)
    except (TypeError, ValueError):
        return 0


def remotes(ev) -> list[dict]:
    """Every place a transfer tool was set up to send to, with the settings that are not secret."""
    out = []
    for t in ev.transfer_tools:
        for r in t.get("remotes") or []:
            s = r.get("settings") or {}
            out.append({"tool": t.get("tool", ""), "name": r.get("name", ""), "type": s.get("type", "") or
                        ("sftp/ftp" if t.get("tool") == "WinSCP" else ""),
                        "host": s.get("host") or s.get("endpoint") or s.get("url") or "", "user": s.get("user", ""),
                        "secrets_present": list(r.get("secrets_present") or []), "source": t.get("path", ""),
                        "modified": t.get("modified", "")})
    return out


def _archives(ev) -> list[dict]:
    rows = [dict(a) for a in (ev.file_scan or {}).get("archives") or []]
    if not rows:
        rows = [{"path": f.get("path", ""), "size": f.get("size"), "created": f.get("created", ""),
                 "modified": f.get("modified", "")} for f in ev.filesystem
                if re.search(r"\.(?:7z|zip|rar|tar|t?gz|cab|001)$", f.get("path") or "", re.I) and _bytes(f.get("size")) >= 10_485_760]
    rows.sort(key=lambda a: -_bytes(a.get("size")))
    return rows


def staging_exfiltration(ev) -> dict:
    """Data staging and exfiltration with the numbers the host kept: large archives and the commands that made them, transfer commands and where the tools were pointed (never their secrets), rclone's totals and SRUM's bytes sent per program with the period they cover."""
    from .tools import _is_suspicious_path
    items: list[dict] = []
    cmds = commands(ev)
    kit = [e for e in attacker_toolkit(ev)["items"] if e["id"] in _TOOL_IDS]
    sites = remotes(ev)
    archives = _archives(ev)
    made = [c for c in cmds if re.search(_ARCHIVE_CMD, c["low"])]
    transfers = [{**t, "c": c} for c in cmds if (t := parse_transfer(c["low"]))]

    # what the transfer tools sent, by SRUM. A copy under another name counts only when SRUM
    # names the same file, path and all: the real svchost.exe is not the renamed one
    alias = {_place(t["prog"])[1]: "rclone" for t in transfers if _place(t["prog"])[1]}
    alias.update({_place(e["path"])[1]: e["id"] for e in kit if _place(e["path"])[1]})

    def which(u: dict) -> str:
        known = (tool_of(u["program"]) or {}).get("id") or alias.get(_place(u["path"])[1], "")
        return known if known in _TOOL_IDS else ""

    usage = srum_usage(ev)
    sent = [{**u, "tool": which(u)} for u in usage["items"] if which(u)]

    out_at = []
    for t in transfers:
        c = t["c"]
        site, unsure = _site(sites, t["remote"], t["config"])
        kind = site["type"] if site else (t["remote"][1:] if t["remote"].startswith(":") else "")
        host = site["host"] if site else ""
        where = f"the remote '{t['remote']}'"
        label = CLOUD_TYPES.get(kind) or SERVER_TYPES.get(kind) or kind
        bits = [x for x in (label, host, f"as {site['user']}" if site and site["user"] else "") if x]
        where += f" ({', '.join(bits)})" if bits else f" ({unsure})"
        technique = "T1567.002" if kind in CLOUD_TYPES else "T1048" if kind in SERVER_TYPES else "T1567"
        packed = [a for a in made if _has_password(a["low"])
                  and (gap := timeutil.seconds_between(c["ts"], a["ts"])) is not None and 0 <= gap <= PACK_BEFORE]
        renamed = not t["known"]
        open_folder = _is_suspicious_path(t["prog"]) and not any(m in t["prog"] for m in _MANAGED)
        why = [w for w, on in ((f"the tool runs under another name ({file_name(t['prog'])})", renamed),
                               ("it runs from a folder any user can write to", open_folder),
                               ("a password-protected archive was made in the day before", bool(packed))) if on]
        inside = _inside(ev, host)
        nums = [f"SRUM records {u['bytes_sent']:,} bytes sent by {u['program']} as {u['account'] or 'an unknown account'} "
                f"between {u['first']} and {u['last']}" for u in sent if u["tool"] == "rclone"]
        support = nums[:2] + [p["cite"] for p in packed[:2]] + ([f"{site['source']}: remote '{site['name']}'"] if site else [])
        text = f"a command to {t['verb'].removesuffix('to')} {t['from']} to {where} {c['how']} on {ev.host}"
        kw = dict(support=support, tool="rclone", source=t["from"], remote=t["remote"])
        # one sign alone also fits a backup job; a tool under a false name does not
        if (renamed or len(why) >= 2) and not c["script"] and not inside:
            items.append(item("transfer", technique, "finding", c["ts"], text, [c["cite"]],
                              caveat=f"What speaks against ordinary use: {'; '.join(why)}.", **kw))
            out_at.append(c["ts"])
        else:
            needs = ["whether this remote belongs to the customer"]
            if inside:
                needs.append("what that server is: it is on the internal network")
            items.append(item("transfer", technique, "lead", c["ts"], text, [c["cite"]], needs=needs,
                              caveat="Companies use rclone for backups." + (f" Worth noting: {'; '.join(why)}." if why else ""), **kw))
    for c in made:
        secret, parts = _has_password(c["low"]), bool(re.search(_VOLUMES, c["low"]))
        extra = [w for w, on in (("with a password", secret), ("split into parts", parts)) if on]
        text = f"a command that makes an archive{' ' + ' and '.join(extra) if extra else ''} {c['how']} on {ev.host}"
        before = any((gap := timeutil.seconds_between(t, c["ts"])) is not None and 0 <= gap <= PACK_BEFORE for t in out_at)
        if before and secret and not c["script"]:
            items.append(item("staging", "T1560.001", "finding", c["ts"], text, [c["cite"]],
                              caveat="It stands as staging because a transfer out of this host followed within a day."))
        else:
            items.append(item("staging", "T1560.001", "lead", c["ts"], text, [c["cite"]], caveat="Archives are made every day.",
                              needs=["what went into it, and whether it left the host"]))
    named = {i.get("tool") for i in items if i["kind"] == "transfer"}
    for u in sent:
        if u["bytes_sent"] >= LARGE_SENT and u["tool"] not in named:
            items.append(item("volume", "", "lead", u["first"],
                              f"{u['program']} sent {u['bytes_sent']:,} bytes as {u['account'] or 'an unknown account'} between "
                              f"{u['first']} and {u['last']}", [f"{u['first']} {ev.host} SRUDB.dat: {u['path']}, {u['records']} record(s)"],
                              caveat=SRUM_LIMITS, needs=["where it was sent: the tool's settings, or proxy and firewall logs"]))
    items.sort(key=lambda i: timeutil.key(i["ts"]))

    logs = [{"tool": t["tool"], "path": t["path"], "lines": t.get("lines") or [], "line_count": t.get("line_count", 0), "partial": bool(t.get("partial")),
             "modified": t.get("modified", "")} for t in ev.transfer_tools if t.get("kind") == "log"]
    limits = []
    if usage["note"]:
        limits.append(usage["note"])
    for key, label in (("file scan", "The file scan"), ("transfer tool settings", "Transfer tool settings")):
        n = _cov.source_note(ev, key, label)
        if n:
            limits.append(n)
    if any(t.get("encrypted") for t in ev.transfer_tools):
        limits.append("an rclone settings file is encrypted, so where it points is not known")
    if any(x["tool"] == "MEGAsync" for x in logs):
        limits.append("MEGAsync's log format is not documented by its maker: lines that name an upload are counted, and nothing else is read from it")
    limits.append("archives under 10 MiB are not listed")
    return {"count": len(items), "items": items, "findings": [i for i in items if i["level"] == "finding"],
            "leads": [i for i in items if i["level"] == "lead"], "archives": archives[:100],
            "archive_count": (ev.file_scan or {}).get("archive_count", len(archives)),
            "archive_bytes_listed": sum(_bytes(a.get("size")) for a in archives),
            "remotes": sites, "logs": logs, "sent": sent, "srum_covers": usage["covers"], "srum_limits": SRUM_LIMITS,
            "tools": [{"tool": e["tool"], "state": e["state"], "path": e["path"]} for e in kit], "limits": limits}


def evidence_for(ev, technique: str) -> list[str]:
    return [line for i in staging_exfiltration(ev)["findings"] if i["technique"] == technique for line in i["evidence"]]
