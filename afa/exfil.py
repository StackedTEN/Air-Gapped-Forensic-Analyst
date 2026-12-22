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
from .execution import SRUM_LIMITS, srum_usage
from .findings import commands, item
from .toolkit import TOOLS, attacker_toolkit, tool_of

LARGE_SENT = 100_000_000          # bytes: a transfer tool that sent this much is worth a lead
_ARCHIVE_CMD = (r"\b(?:7z[ag]?|7zr)(?:\.exe)?\"?\s+a\b|\b(?:win)?rar(?:\.exe)?\"?\s+(?:a|m)\b|\bcompress-archive\b|"
                r"\bmakecab(?:\.exe)?\b|\btar(?:\.exe)?\"?\s+-?[a-z]*c[a-z]*f?\b")
_PASSWORD = r"\s-(?:hp|p)(?=\S)"
_VOLUMES = r"\s-v\d+[bkmg]?\b"
_REMOTE_COPY = re.compile(r"\s(copy|sync|move|copyto|moveto)\s+(\"[^\"]+\"|\S+)\s+\"?([\w.-]{2,}):(?!\\)([^\s\"]*)")
_TOOL_IDS = ("rclone", "megasync", "winscp")
CLOUD_TYPES = {"mega": "MEGA", "s3": "S3 storage", "drive": "Google Drive", "dropbox": "Dropbox", "onedrive": "OneDrive",
               "b2": "Backblaze B2", "azureblob": "Azure Blob storage", "pcloud": "pCloud", "box": "Box", "webdav": "WebDAV",
               "sftp": "an SFTP server", "ftp": "an FTP server", "koofr": "Koofr", "putio": "put.io"}


def _has_password(low: str) -> bool:
    """7-Zip's -p and WinRAR's -p / -hp; PowerShell's -Path is not one."""
    return bool(re.search(r"\b(?:7z[ag]?|7zr|rar|winrar)(?:\.exe)?\b", low) and re.search(_PASSWORD, low))


def _file(path: str) -> str:
    return re.split(r"[\\/]", (path or "").strip('"').lower())[-1]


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
    kit = {e["id"]: e for e in attacker_toolkit(ev)["items"] if e["id"] in _TOOL_IDS}
    sites = remotes(ev)
    by_name = {s["name"].lower(): s for s in sites}
    archives = _archives(ev)

    made = [c for c in cmds if re.search(_ARCHIVE_CMD, c["low"])]
    transfers = []
    for c in cmds:
        m = _REMOTE_COPY.search(c["low"])
        first = re.match(r'\s*"?([^"\s]+)', c["low"])
        prog = first.group(1) if first else ""
        known = (tool_of(prog) or {}).get("id") == "rclone"
        shape = bool(re.search(next(t["command"] for t in TOOLS if t["id"] == "rclone"), c["low"]))
        if m and (known or shape):
            transfers.append({"c": c, "prog": prog, "verb": m.group(1), "from": m.group(2).strip('"'),
                              "remote": m.group(3), "to": m.group(4), "known": known})

    # what the transfer tools sent, by SRUM, a copy under another name included when this
    # evidence says what it is; every other program stays in srum_usage
    alias = {_file(t["prog"]): "rclone" for t in transfers if t["prog"]}
    alias.update({_file(e["path"]): i for i, e in kit.items() if e["path"]})

    def which(u: dict) -> str:
        known = (tool_of(u["program"]) or {}).get("id") or alias.get(u["program"].lower(), "")
        return known if known in _TOOL_IDS else ""

    usage = srum_usage(ev)
    sent = [{**u, "tool": which(u)} for u in usage["items"] if which(u)]

    for t in transfers:
        c, site = t["c"], by_name.get(t["remote"])
        where = f"the remote '{t['remote']}'"
        if site:
            where += f" ({CLOUD_TYPES.get(site['type'], site['type'] or 'type not recorded')}" + \
                     (f", {site['host']}" if site["host"] else "") + (f", as {site['user']}" if site["user"] else "") + ")"
        why = []
        if not t["known"]:
            why.append(f"the tool runs under another name ({_file(t['prog'])})")
        if _is_suspicious_path(t["prog"]):
            why.append("it runs from a folder any user can write to")
        packed = [a for a in made if _has_password(a["low"])
                  and (gap := timeutil.seconds_between(c["ts"], a["ts"])) is not None and 0 <= gap <= 86400]
        if packed:
            why.append("a password-protected archive was made in the day before")
        nums = [f"SRUM records {u['bytes_sent']:,} bytes sent by {u['program']} as {u['account'] or 'an unknown account'} "
                f"between {u['first']} and {u['last']}" for u in sent if u["tool"] == "rclone"]
        support = nums[:2] + [p["cite"] for p in packed[:2]] + ([f"{site['source']}: remote '{site['name']}'"] if site else [])
        verb = {"was run": "was run", "was running at collection": "was running at collection"}.get(c["how"], c["how"])
        text = f"a command to {t['verb'].replace('to', '')} {t['from']} to {where} {verb} on {ev.host}"
        if why and not c["script"]:
            items.append(item("transfer", "T1567.002", "finding", c["ts"], text, [c["cite"]], support=support,
                              caveat=f"What speaks against ordinary use: {'; '.join(why)}.", tool="rclone",
                              source=t["from"], remote=t["remote"]))
        else:
            items.append(item("transfer", "T1567.002", "lead", c["ts"], text, [c["cite"]], support=support, tool="rclone",
                              source=t["from"], remote=t["remote"], caveat="Companies use rclone for backups.",
                              needs=["whether this remote belongs to the customer"]))
    moved = any(i["level"] == "finding" for i in items)
    for c in made:
        secret, parts = _has_password(c["low"]), bool(re.search(_VOLUMES, c["low"]))
        extra = [w for w, on in (("with a password", secret), ("split into parts", parts)) if on]
        text = f"a command that makes an archive{' ' + ' and '.join(extra) if extra else ''} {c['how']} on {ev.host}"
        if moved and secret and not c["script"]:
            items.append(item("staging", "T1560.001", "finding", c["ts"], text, [c["cite"]],
                              caveat="It stands as staging because a transfer out of this host was also found."))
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

    logs = [{"tool": t["tool"], "path": t["path"], "lines": t.get("lines") or [], "line_count": t.get("line_count", 0),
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
        limits.append("MEGAsync's log format is not documented by its maker: its lines are quoted, and no size or time is read from them")
    limits.append("archives under 10 MiB are not listed")
    return {"count": len(items), "items": items, "findings": [i for i in items if i["level"] == "finding"],
            "leads": [i for i in items if i["level"] == "lead"], "archives": archives[:100],
            "archive_count": (ev.file_scan or {}).get("archive_count", len(archives)),
            "archive_bytes_listed": sum(_bytes(a.get("size")) for a in archives),
            "remotes": sites, "logs": logs, "sent": sent, "srum_covers": usage["covers"], "srum_limits": SRUM_LIMITS,
            "tools": [{"tool": e["tool"], "state": e["state"], "path": e["path"]} for e in kit.values()], "limits": limits}


def evidence_for(ev, technique: str) -> list[str]:
    return [line for i in staging_exfiltration(ev)["findings"] if i["technique"] == technique for line in i["evidence"]]
