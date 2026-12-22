"""Ingest real evidence.

The bundled artifacts use a tidy internal schema, but real analysts arrive with
whatever their tooling produced. This module normalizes the formats people
actually have on hand into that internal schema, so the tools and the agent work
on real exports — not just the sample case.

Events:
  * native JSONL / JSON (our schema)
  * `Get-WinEvent ... | ConvertTo-Json` output (the no-extra-tools default)
  * CSV with flexible column names (Sysmon/SIEM exports)

Registry:
  * native registry.json (our schema)
  * `.reg` text exports (regedit / `reg export`)
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path

# ---- internal event schema keys ----
# logon_type/src_ip/src_host are v2 additions for cross-host correlation. They are
# populated for 4624/4625 by newer collectors; older packages omit them and they
# default to "" — so old and new packages both load and analyze unchanged.
EVENT_KEYS = ("ts", "event_id", "channel", "computer", "user",
              "process", "parent_process", "cmdline", "dst_ip", "detail",
              "logon_type", "src_ip", "src_host",
              # v2.2: the source side of lateral movement (4648) and remote service
              # installs (7045 System / 4697 Security). Optional; "" when absent.
              #   subject_user  4648/4697: the account that ran the process / installed
              #   target_host   4648 TargetServerName: the machine the credentials were for
              #   target_info   4648 TargetInfo, usually an SPN such as cifs/DB-02
              #   net_address   4648 "Network Address" (Microsoft's documentation and real
              #                 events disagree on whether it names the source or the
              #                 target, so it is only matched against a host's own IPs)
              #   service_name  7045/4697 ServiceName (ImagePath goes in cmdline)
              "subject_user", "target_host", "target_info", "net_address", "service_name",
              # v2.3: whether a reused account is local or domain, more ways to move, and
              # the logon-session identifiers that stitch a logon to what it did. All "".
              #   target_domain      4624/4625/4648: the account's domain (vs the host
              #                      name = a local account -> T1078.003, else T1078.002)
              #   auth_package       4624/4625: NTLM, Kerberos, Negotiate
              #   logon_process      4624/4625: Advapi, NtLmSsp, Kerberos, seclogo, User32
              #   logon_id           4624/4688: the session a logon opened / a process runs in
              #   subject_logon_id   the session that caused the event (the actor's)
              #   task_name          4698/4699/106/141: the scheduled task
              #   client_process_id  4698: 0 with rpc_locality 0 = created from another host
              #   rpc_locality       4698: RpcCallClientLocality (0 = remote RPC)
              #   account_hash       RDP client 1029: Base64(SHA256(user name typed))
              "target_domain", "auth_package", "logon_process", "logon_id", "subject_logon_id",
              "task_name", "client_process_id", "rpc_locality", "account_hash",
              # v2.8: where the row came from, and the fields of the new event types. All "".
              #   record_id        EventRecordID: the row's own number in its log. With the
              #                    raw .evtx export it points at the exact original record
              #   provider         the provider that wrote the event
              #   status           4768/4769/4771/4776 result code (0x0 = success); Defender
              #                    1117 action taken
              #   encryption_type  4768/4769 TicketEncryptionType (0x17 = RC4, 0x12 = AES256)
              #   properties       the rest that matters, as "Name=value; ...": 4662's access
              #                    GUIDs, 5136's attribute change, 4738's changed attributes,
              #                    a group's SID (4728/4732/4756), Defender's severity and values
              #   target_file      5145: the file touched under the share
              "record_id", "provider", "status", "encryption_type", "properties", "target_file")


_LOG_CLEAR_CHANNEL = {1102: "security", 104: "system"}


def is_log_clear(e: dict) -> bool:
    """A cleared event log: the Security log's 1102 or the System log's 104. The RDP
    client log writes its own, unrelated 1102 (a multi-transport connection), so the
    channel decides; a row with no channel (an older export) is read as before."""
    eid = e.get("event_id")
    if eid not in _LOG_CLEAR_CHANNEL:
        return False
    ch = str(e.get("channel") or "").strip().lower()
    return ch in ("", _LOG_CLEAR_CHANNEL[eid])


def record_id(v) -> int | str:
    """An EventRecordID as an int, or "" when there is none."""
    s = str(v if v is not None else "").strip()
    return int(s) if s.isdigit() else ""


# --------------------------------------------------------------------------
# timestamps
# --------------------------------------------------------------------------
_WCF_DATE = re.compile(r"/Date\((\d+)(?:[+-]\d+)?\)/")  # PowerShell ConvertTo-Json date


def parse_ts(value) -> str:
    """Normalize a timestamp from several shapes into ISO-8601 UTC (…Z)."""
    if value is None or value == "":
        return ""
    if isinstance(value, (int, float)):
        # epoch seconds vs milliseconds
        secs = value / 1000 if value > 1e12 else value
        return datetime.fromtimestamp(secs, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    s = str(value).strip()
    m = _WCF_DATE.search(s)
    if m:
        return datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return s  # leave as-is; better to keep than to drop


# --------------------------------------------------------------------------
# Get-WinEvent JSON
# --------------------------------------------------------------------------
def _from_message(msg: str, field: str) -> str:
    m = re.search(rf"{re.escape(field)}:\s*([^\r\n]+)", msg or "")
    return m.group(1).strip() if m else ""


def _basename(p: str) -> str:
    """Last path component, splitting on either separator (Windows paths on Linux)."""
    return re.split(r"[\\/]", p.strip())[-1] if p else p


def _section(msg: str, header: str, field: str) -> str:
    """A field read from one section of a rendered message ('' if the section is absent).

    Several events repeat a label (4624 and 4648 both carry two 'Account Name' lines:
    the subject's, then the logon's). Reading after the section header picks the
    right one.
    """
    i = (msg or "").find(header)
    return _from_message(msg[i + len(header):], field) if i >= 0 else ""


_IMAGE_RE = re.compile(r'^\s*"?([^"]*?\.(?:exe|com|bat|cmd|ps1|dll|sys|scr))\b', re.I)


def image_name(command: str) -> str:
    """The executable a service ImagePath / command line starts, as a file name.

    Handles quoted and unquoted paths with spaces and %COMSPEC% (cmd.exe); falls back
    to the first token. '' for an empty command.
    """
    c = (command or "").strip()
    if not c:
        return ""
    if c.lower().startswith("%comspec%"):
        return "cmd.exe"
    m = _IMAGE_RE.match(c)
    path = m.group(1) if m else c.strip('"').split()[0]
    return _basename(path)


_RDP_LOG = "terminalservices-rdpclient"
_TASK_LOG = "taskscheduler"


def _clean(v: str) -> str:
    return "" if v in ("-", "", None) else v.strip()


def _task_from_content(xml_text: str) -> tuple[str, str, str]:
    """(command, principal, author) from a scheduled task's TaskContent XML."""
    if not xml_text or "<" not in xml_text:
        return "", "", ""
    cmds = re.findall(r"<Command>(.*?)</Command>", xml_text, re.S)
    args = re.findall(r"<Arguments>(.*?)</Arguments>", xml_text, re.S)
    command = " ".join(f"{c.strip()} {(args[i].strip() if i < len(args) else '')}".strip()
                       for i, c in enumerate(cmds)).strip()
    princ = re.search(r"<UserId>(.*?)</UserId>", xml_text, re.S)
    author = re.search(r"<Author>(.*?)</Author>", xml_text, re.S)
    return command, (princ.group(1).strip() if princ else ""), (author.group(1).strip() if author else "")


def _norm_winevent(obj: dict) -> dict:
    msg = obj.get("Message") or obj.get("message") or ""
    eid = obj.get("Id", obj.get("EventID", obj.get("event_id", 0)))
    eid_i = int(eid) if str(eid).isdigit() else 0
    channel = obj.get("LogName") or obj.get("channel") or ""
    chan_l = channel.lower()
    proc = _basename(_from_message(msg, "New Process Name"))
    parent = _basename(_from_message(msg, "Creator Process Name"))
    cmdline = _from_message(msg, "Process Command Line")
    user = _from_message(msg, "Account Name") or obj.get("user", "")
    logon_type = _from_message(msg, "Logon Type")
    # logon source (4624/4625) — for cross-host correlation. Best-effort from the
    # rendered message; absent on other event types, defaults to "".
    src_ip = _clean(_from_message(msg, "Source Network Address"))
    if src_ip in ("::1", "127.0.0.1"):
        src_ip = ""
    src_host = _clean(_from_message(msg, "Workstation Name"))
    extra = {k: "" for k in EVENT_KEYS[13:]}   # every v2.2+ field, defaulting to ""
    # v2.8: the record's own number in its log, so a finding points at its exact row
    extra["record_id"] = record_id(obj.get("RecordId", obj.get("record_id", "")))
    extra["provider"] = str(obj.get("ProviderName") or obj.get("provider") or "")

    # RDP client log (the SOURCE side of Remote Desktop) — same IDs as other logs,
    # so disambiguate by channel before anything else.
    if _RDP_LOG in chan_l:
        proc = "mstsc.exe"
        if eid_i == 1024:
            m = re.search(r"server\s*\(?([^)\r\n]+)\)?", msg, re.I)
            extra["target_host"] = _clean(m.group(1).strip()) if m else ""
        elif eid_i == 1102:
            m = re.search(r"server\s+([0-9a-fA-F:.]+)", msg)
            extra["net_address"] = _clean(m.group(1)) if m else ""
        elif eid_i == 1027:
            m = re.search(r"domain\s*\(?([^)\r\n]+?)\)?\s+with session", msg, re.I)
            extra["target_info"] = _clean(m.group(1).strip()) if m else ""
        elif eid_i == 1029:
            m = re.search(r"([A-Za-z0-9+/]{20,}=+-?)", msg)
            extra["account_hash"] = m.group(1) if m else ""
        return {"ts": parse_ts(obj.get("TimeCreated") or obj.get("ts")), "event_id": eid_i,
                "channel": channel, "computer": obj.get("MachineName") or obj.get("computer") or "",
                "user": "", "process": proc, "parent_process": "", "cmdline": "", "dst_ip": "",
                "detail": (msg.splitlines()[0].strip() if msg else ""), "logon_type": "",
                "src_ip": "", "src_host": "", **extra}
    if _TASK_LOG in chan_l:   # Task Scheduler Operational: 106 registered / 141 deleted
        extra["task_name"] = _clean(_from_message(msg, "Task Scheduler task") or _from_message(msg, "task"))
        return {"ts": parse_ts(obj.get("TimeCreated") or obj.get("ts")), "event_id": eid_i,
                "channel": channel, "computer": obj.get("MachineName") or obj.get("computer") or "",
                "user": _clean(_from_message(msg, "User")), "process": "", "parent_process": "",
                "cmdline": "", "dst_ip": "", "detail": (msg.splitlines()[0].strip() if msg else ""),
                "logon_type": "", "src_ip": "", "src_host": "", **extra}

    # the first 'Account Name' in these messages is the subject (often '-' or the
    # computer account), not the account that logged on
    if eid_i == 4624:
        user = _section(msg, "New Logon:", "Account Name") or user
        extra["target_domain"] = _clean(_section(msg, "New Logon:", "Account Domain"))
        extra["logon_process"] = _clean(_from_message(msg, "Logon Process"))
        extra["auth_package"] = _clean(_from_message(msg, "Authentication Package"))
        extra["logon_id"] = _clean(_section(msg, "New Logon:", "Logon ID"))
        extra["subject_user"] = _clean(_section(msg, "Subject:", "Account Name"))
    elif eid_i == 4625:
        user = _section(msg, "Account For Which Logon Failed:", "Account Name") or user
        extra["target_domain"] = _clean(_section(msg, "Account For Which Logon Failed:", "Account Domain"))
        extra["logon_process"] = _clean(_from_message(msg, "Logon Process"))
        extra["auth_package"] = _clean(_from_message(msg, "Authentication Package"))
    elif eid_i == 4648:     # explicit credentials, logged on the SOURCE of a remote logon
        extra["subject_user"] = _clean(_section(msg, "Subject:", "Account Name"))
        used = "Account Whose Credentials Were Used:"
        user = _section(msg, used, "Account Name") or user
        extra["target_domain"] = _clean(_section(msg, used, "Account Domain"))
        extra["target_host"] = _clean(_from_message(msg, "Target Server Name"))
        extra["target_info"] = _clean(_from_message(msg, "Additional Information"))
        proc = _basename(_section(msg, "Process Information:", "Process Name"))
        extra["net_address"] = _clean(_from_message(msg, "Network Address"))
        if extra["net_address"] in ("::1", "127.0.0.1"):
            extra["net_address"] = ""
    elif eid_i in (4698, 4699):   # a scheduled task was created / deleted
        extra["subject_user"] = _clean(_section(msg, "Subject:", "Account Name"))
        extra["task_name"] = _clean(_from_message(msg, "Task Name"))
        cmd, princ, author = _task_from_content(_from_message(msg, "Task Content") or msg)
        cmdline, user, proc = cmd, princ, image_name(cmd)
        extra["target_info"] = author
        extra["client_process_id"] = _clean(_from_message(msg, "Client Process Id")
                                            or _from_message(msg, "ClientProcessId"))
        extra["rpc_locality"] = _clean(_from_message(msg, "RPC Call Client Locality")
                                      or _from_message(msg, "RpcCallClientLocality"))
    elif eid_i in (7045, 4697):  # a service was installed (System / Security log)
        extra["service_name"] = _from_message(msg, "Service Name")
        cmdline = _from_message(msg, "Service File Name")
        proc = image_name(cmdline)
        user = _from_message(msg, "Service Account")
        if eid_i == 4697:
            extra["subject_user"] = _clean(_section(msg, "Subject:", "Account Name"))
    for k in ("subject_user", "target_host"):
        if extra[k] == "-":
            extra[k] = ""
    return {
        "ts": parse_ts(obj.get("TimeCreated") or obj.get("ts")),
        "event_id": eid_i,
        "channel": channel,
        "computer": obj.get("MachineName") or obj.get("computer") or "",
        "user": user,
        "process": proc,
        "parent_process": parent,
        "cmdline": cmdline,
        "dst_ip": "",
        "detail": (msg.splitlines()[0].strip() if msg else ""),
        "logon_type": logon_type,
        "src_ip": src_ip,
        "src_host": src_host,
        **extra,
    }


# --------------------------------------------------------------------------
# CSV (flexible columns)
# --------------------------------------------------------------------------
_CSV_ALIASES = {
    "ts": ("ts", "timecreated", "time", "timestamp", "date"),
    "event_id": ("event_id", "eventid", "event id", "id"),
    "channel": ("channel", "logname", "log"),
    "computer": ("computer", "machinename", "host", "hostname"),
    "user": ("user", "targetusername", "username", "account", "accountname", "serviceaccount"),
    "process": ("process", "newprocessname", "image", "processname"),
    "parent_process": ("parent_process", "parentprocessname", "parentimage", "parent"),
    "cmdline": ("cmdline", "commandline", "command", "imagepath", "servicefilename"),
    "dst_ip": ("dst_ip", "destinationip", "remoteaddress", "destip"),
    "detail": ("detail", "message", "description", "info"),
    "logon_type": ("logon_type", "logontype"),
    "src_ip": ("src_ip", "sourcenetworkaddress", "sourceaddress", "ipaddress", "srcip"),
    "src_host": ("src_host", "workstationname", "sourceworkstation", "srchost"),
    "subject_user": ("subject_user", "subjectusername"),
    "target_host": ("target_host", "targetservername"),
    "target_info": ("target_info", "targetinfo"),
    "net_address": ("net_address",),
    "service_name": ("service_name", "servicename"),
    "target_domain": ("target_domain", "targetdomainname"),
    "auth_package": ("auth_package", "authenticationpackagename"),
    "logon_process": ("logon_process", "logonprocessname"),
    "logon_id": ("logon_id", "targetlogonid"),
    "subject_logon_id": ("subject_logon_id", "subjectlogonid"),
    "task_name": ("task_name", "taskname"),
    "client_process_id": ("client_process_id", "clientprocessid"),
    "rpc_locality": ("rpc_locality", "rpccallclientlocality"),
    "account_hash": ("account_hash",),
    # v2.8: EvtxECmd writes RecordNumber, Hayabusa RecordID, Get-WinEvent RecordId
    "record_id": ("record_id", "recordid", "recordnumber", "record number", "eventrecordid",
                  "event record id"),
    "provider": ("provider", "providername"),
    "status": ("status", "resultcode", "failurecode"),
    "encryption_type": ("encryption_type", "ticketencryptiontype"),
    "properties": ("properties",),
    "target_file": ("target_file", "relativetargetname"),
}


def _norm_csv_row(row: dict) -> dict:
    lower = {k.lower().strip(): v for k, v in row.items() if k}
    out = {}
    for key, aliases in _CSV_ALIASES.items():
        val = next((lower[a] for a in aliases if a in lower and lower[a] not in (None, "")), "")
        out[key] = val
    out["ts"] = parse_ts(out["ts"])
    out["event_id"] = int(out["event_id"]) if str(out["event_id"]).isdigit() else 0
    out["record_id"] = record_id(out["record_id"])
    if out["event_id"] == 4648 and out["src_ip"] and not out["net_address"]:
        # a 4648's IpAddress column is its 'Network Address', not a logon source
        out["net_address"], out["src_ip"] = out["src_ip"], ""
    if out["event_id"] in (7045, 4697) and not out["process"]:
        out["process"] = image_name(out["cmdline"])
    if out["process"]:
        out["process"] = _basename(out["process"])
    if out["parent_process"]:
        out["parent_process"] = _basename(out["parent_process"])
    return out


# --------------------------------------------------------------------------
# .reg text export
# --------------------------------------------------------------------------
_HIVE_MAP = {
    "HKEY_LOCAL_MACHINE": "HKLM", "HKLM": "HKLM",
    "HKEY_CURRENT_USER": "HKCU", "HKCU": "HKCU",
    "HKEY_USERS": "HKU", "HKEY_CLASSES_ROOT": "HKCR",
}


def _categorize(key: str) -> str:
    k = key.lower()
    if k.endswith("\\run") or "\\run\\" in k:
        return "run"
    if "\\services\\" in k:
        return "service"
    if "usbstor" in k:
        return "usbstor"
    return "other"


def _unescape_reg(s: str) -> str:
    return s.replace('\\\\', '\\').replace('\\"', '"')


def normalize_reg(text: str) -> list[dict]:
    rows: list[dict] = []
    hive, key = "", ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("windows registry editor"):
            continue
        if line.startswith("[") and line.endswith("]"):
            full = line[1:-1]
            root, _, rest = full.partition("\\")
            hive = _HIVE_MAP.get(root.upper(), root)
            key = rest
            continue
        if "=" not in line:
            continue
        name_part, _, val_part = line.partition("=")
        name = "(Default)" if name_part.strip() == "@" else _unescape_reg(name_part.strip().strip('"'))
        val = val_part.strip()
        if val.startswith('"'):
            data = _unescape_reg(val.strip('"'))
        elif val.lower().startswith("dword:"):
            try:
                data = str(int(val.split(":", 1)[1], 16))
            except ValueError:
                data = val
        else:
            data = val
        rows.append({"hive": hive, "key": key, "value_name": name, "value_data": data,
                     "last_write": "", "category": _categorize(key)})
    return rows


# --------------------------------------------------------------------------
# dispatch by format
# --------------------------------------------------------------------------
def normalize_events(path: str | Path) -> list[dict]:
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".csv":
        return [_norm_csv_row(r) for r in csv.DictReader(io.StringIO(text))]
    if path.suffix.lower() == ".jsonl":
        objs = [json.loads(l) for l in text.splitlines() if l.strip()]
    else:  # .json — could be native list or Get-WinEvent array (or a single object)
        data = json.loads(text)
        objs = data if isinstance(data, list) else [data]
    # native rows already carry our keys; Get-WinEvent rows carry "Id"/"TimeCreated"
    out = []
    for o in objs:
        if "event_id" in o and "ts" in o:
            row = {k: o.get(k, "") for k in EVENT_KEYS}
            row["record_id"] = record_id(row["record_id"])
            out.append(row)
        else:
            out.append(_norm_winevent(o))
    return out


def normalize_registry(path: str | Path) -> list[dict]:
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".reg":
        return normalize_reg(text)
    data = json.loads(text)
    return data if isinstance(data, list) else [data]


# --------------------------------------------------------------------------
# deeper forensic sources — each is "one normalizer plus one tool"
#
# Every normalizer accepts (a) our native JSON/JSONL rows (pass-through) and
# (b) the export real analysts actually have on hand (Eric Zimmerman CSVs,
# BrowsingHistoryView, Autorunsc), auto-detected by column names. The aim is the
# same as the events/registry path: the tools work on real evidence, not just
# the sample.
# --------------------------------------------------------------------------
def _read_rows(path: str | Path) -> list[dict]:
    """Read .json (list or single obj), .jsonl, or .csv into a list of dicts."""
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    suf = path.suffix.lower()
    if suf == ".csv":
        return [dict(r) for r in csv.DictReader(io.StringIO(text))]
    if suf == ".jsonl":
        return [json.loads(l) for l in text.splitlines() if l.strip()]
    data = json.loads(text)
    return data if isinstance(data, list) else [data]


def _pick(row: dict, aliases: tuple[str, ...], default=""):
    """First non-empty value among case-insensitive column aliases."""
    lower = {k.lower().strip(): v for k, v in row.items() if k}
    return next((lower[a] for a in aliases if a in lower and lower[a] not in (None, "")), default)


def _to_int(v, default=0) -> int:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def _suspicious_path(p: str) -> bool:
    pl = (p or "").lower()
    return any(s in pl for s in ("\\users\\public\\", "\\windows\\temp\\",
                                 "\\appdata\\local\\temp\\", "\\appdata\\roaming\\",
                                 "\\programdata\\", "\\downloads\\"))


def normalize_prefetch(path: str | Path) -> list[dict]:
    """Prefetch execution evidence. Accepts native JSON or PECmd (Zimmerman) CSV."""
    out = []
    for r in _read_rows(path):
        if "run_count" in r and "name" in r:  # native
            out.append({k: r.get(k, "") for k in
                        ("name", "path", "run_count", "last_run", "first_run", "prefetch_file")})
            out[-1]["run_count"] = _to_int(out[-1]["run_count"])
            continue
        exe = _pick(r, ("executablename", "name", "exename"))
        path_val = _pick(r, ("path", "fullpath", "filepath"))
        out.append({
            "name": _basename(exe) or exe,
            "path": path_val,
            "run_count": _to_int(_pick(r, ("runcount", "run_count", "timesexecuted"))),
            "last_run": parse_ts(_pick(r, ("lastrun", "last_run", "lastrun0", "lastexecuted"))),
            "first_run": parse_ts(_pick(r, ("firstrun", "first_run", "sourcecreated", "created"))),
            "prefetch_file": _pick(r, ("sourcefilename", "prefetch_file", "sourcefile")),
        })
    return out


def normalize_shimcache(path: str | Path) -> list[dict]:
    """Amcache/Shimcache (AppCompatCache) presence evidence. Native or Zimmerman CSV."""
    out = []
    for i, r in enumerate(_read_rows(path), 1):
        if "position" in r and ("path" in r or "name" in r):  # native
            row = {k: r.get(k, "") for k in ("position", "name", "path", "last_modified", "executed", "sha1")}
            row["position"] = _to_int(row["position"], i)
            # None: the source does not say (Windows 10 and later record no execution flag)
            row["executed"] = None if row.get("executed") is None else bool(row["executed"])
            out.append(row)
            continue
        path_val = _pick(r, ("path", "fullpath", "filepath", "applicationname"))
        executed = _pick(r, ("executed", "isexecuted", "execflag"))
        out.append({
            "position": _to_int(_pick(r, ("position", "cacheentryposition", "order")), i),
            "name": _basename(path_val) or _pick(r, ("name", "filename")),
            "path": path_val,
            "last_modified": parse_ts(_pick(r, ("lastmodifiedtimeutc", "last_modified",
                                                "lastmodified", "filekeylastwritetimestamp"))),
            "executed": str(executed).strip().lower() in ("true", "yes", "1", "executed"),
            "sha1": _pick(r, ("sha1", "sha1hash", "hash")),
        })
    return out


def _truthy(v, default: bool = False) -> bool:
    """Parse a boolean-ish cell ('True'/'yes'/'1'); fall back to `default` when blank."""
    s = str(v).strip().lower()
    if s in ("true", "yes", "1"):
        return True
    if s in ("false", "no", "0"):
        return False
    return default


def normalize_mft(path: str | Path) -> list[dict]:
    """File-system timeline ($MFT). Native, MFTECmd CSV, or a generic file listing.

    Carries both the $STANDARD_INFORMATION (0x10) times (created/modified) AND the
    $FILE_NAME (0x30) times (fn_*) so a timestomp check can compare SI vs FN, plus a
    `deleted` flag from MFTECmd's InUse column. All four are optional: old packages /
    generic listings simply leave fn_* empty and `deleted` False, so they still load.
    """
    out = []
    for r in _read_rows(path):
        if "path" in r and ("created" in r or "modified" in r):  # native
            row = {k: r.get(k, "") for k in
                   ("path", "name", "created", "modified", "mft_modified", "size", "is_directory",
                    "fn_created", "fn_modified", "fn_record_change", "times_from")}
            row["size"] = _to_int(row.get("size"), 0)
            row["is_directory"] = bool(row.get("is_directory"))
            # native rows may carry `deleted` directly or `in_use` (deleted = not in_use)
            if "deleted" in r:
                row["deleted"] = bool(r.get("deleted"))
            elif "in_use" in r:
                row["deleted"] = not _truthy(r.get("in_use"), True)
            else:
                row["deleted"] = False
            out.append(row)
            continue
        parent = _pick(r, ("parentpath", "parent_path"))
        fname = _pick(r, ("filename", "name", "file"))
        full = _pick(r, ("path", "fullpath"))
        if not full and (parent or fname):
            full = (parent.rstrip("\\") + "\\" + fname) if parent else fname
        in_use_cell = _pick(r, ("inuse", "in_use"), default="")
        out.append({
            "path": full,
            "name": _basename(full) or fname,
            "created": parse_ts(_pick(r, ("created0x10", "created", "creationtime", "sicreated"))),
            "modified": parse_ts(_pick(r, ("lastmodified0x10", "modified", "lastwritetime", "simodified"))),
            "mft_modified": parse_ts(_pick(r, ("lastrecordchange0x10", "mft_modified", "entrymodified"))),
            # $FILE_NAME (0x30) attribute times — the timestomp comparison baseline
            "fn_created": parse_ts(_pick(r, ("created0x30", "fn_created", "fncreated"))),
            "fn_modified": parse_ts(_pick(r, ("lastmodified0x30", "fn_modified", "fnmodified"))),
            "fn_record_change": parse_ts(_pick(r, ("lastrecordchange0x30", "fn_record_change"))),
            "size": _to_int(_pick(r, ("filesize", "size", "length"))),
            "is_directory": str(_pick(r, ("isdirectory", "is_directory"))).strip().lower() in ("true", "yes", "1"),
            # MFTECmd InUse column: a record not in use is a deleted file. Absent -> not deleted.
            "deleted": (not _truthy(in_use_cell, True)) if in_use_cell != "" else False,
        })
    return out


def normalize_browser(path: str | Path) -> list[dict]:
    """Browser history + downloads. Native, or BrowsingHistoryView/Hindsight CSV."""
    out = []
    for r in _read_rows(path):
        if "url" in r and "type" in r:  # native
            out.append({k: r.get(k, "") for k in
                        ("type", "url", "title", "timestamp", "target_path", "browser")})
            continue
        url = _pick(r, ("url", "address"))
        target = _pick(r, ("target_path", "downloadpath", "savedfile", "filename", "fulltargetpath"))
        rtype = (_pick(r, ("type", "recordtype")) or ("download" if target else "visit")).lower()
        out.append({
            "type": "download" if "download" in rtype or target else "visit",
            "url": url,
            "title": _pick(r, ("title", "pagetitle")),
            "timestamp": parse_ts(_pick(r, ("timestamp", "visittime", "visiteddate",
                                            "starttime", "datetime", "lastvisiteddate"))),
            "target_path": target,
            "browser": _pick(r, ("browser", "source", "webbrowser")),
        })
    return out


def normalize_wmi(path: str | Path) -> list[dict]:
    """WMI event-subscription persistence. Native, or Autorunsc/wmi-dump CSV/JSON."""
    out = []
    for r in _read_rows(path):
        if "consumer_type" in r or ("filter_name" in r and "consumer_name" in r):  # native
            out.append({k: r.get(k, "") for k in
                        ("filter_name", "consumer_name", "consumer_type", "query", "command")})
            continue
        out.append({
            "filter_name": _pick(r, ("filter_name", "filter", "eventfilter", "name")),
            "consumer_name": _pick(r, ("consumer_name", "consumer", "eventconsumer")),
            "consumer_type": _pick(r, ("consumer_type", "consumerclass", "type")) or "CommandLineEventConsumer",
            "query": _pick(r, ("query", "queryexpression", "wql")),
            "command": _pick(r, ("command", "commandlinetemplate", "executablepath", "scripttext")),
        })
    return out


# --------------------------------------------------------------------------
# Sysmon (Microsoft-Windows-Sysmon/Operational)
#
# Optional, read only when the host ran Sysmon. The AFA collector writes these
# already in the flat schema below (sysmon.json); this normalizer also ingests a
# CSV/JSON export with Sysmon's own field names (SIEM dumps) and a best-effort
# raw Get-WinEvent object by parsing its rendered Message. Absent file -> [].
# --------------------------------------------------------------------------
SYSMON_KEYS = (
    "ts", "event_id", "channel", "computer", "utc_time", "rule_name",
    "process_guid", "pid", "image", "user",
    "command_line", "parent_image", "parent_pid", "parent_command_line",
    "original_file_name", "integrity_level", "description", "product", "company",
    "hashes", "sha256", "signed", "signature", "signature_status",
    "target_filename", "creation_utc", "previous_creation_utc", "ads_contents",
    "protocol", "initiated", "src_ip", "src_port", "dest_ip", "dest_port", "dest_hostname",
    "image_loaded", "device",
    "source_image", "source_pid", "source_guid", "target_image", "target_pid", "target_guid",
    "granted_access", "call_trace", "start_address", "start_module", "start_function", "new_thread_id",
    "registry_event", "target_object", "details", "pipe_name",
    "query_name", "query_status", "query_results",
    "wmi_operation", "wmi_name", "wmi_type", "wmi_destination", "wmi_consumer", "wmi_filter", "wmi_query",
    "tamper_type", "detail",
)

_SHA256_RE = re.compile(r"SHA256=([0-9A-Fa-f]{64})")


def _sysmon_sha256(hashes: str) -> str:
    m = _SHA256_RE.search(hashes or "")
    return m.group(1).upper() if m else ""


def _norm_sysmon_raw(o: dict) -> dict:
    """A CSV/SIEM row or a raw Get-WinEvent object with a rendered Message."""
    msg = str(o.get("Message", o.get("message", "")))

    def f(*aliases: str) -> str:
        v = _pick(o, tuple(a.lower() for a in aliases))
        if v:
            return str(v)
        for a in aliases:  # from the rendered message, if present
            hit = _from_message(msg, a)
            if hit:
                return hit
        return ""

    r = {k: "" for k in SYSMON_KEYS}
    r["channel"] = "sysmon"
    r["event_id"] = _to_int(_pick(o, ("event_id", "id", "eventid")), 0)
    r["ts"] = _pick(o, ("ts", "timecreated", "utctime", "_time", "time"))
    r["computer"] = f("computer", "Computer", "hostname")
    r["utc_time"] = f("UtcTime")
    r["image"] = f("Image")
    r["pid"] = f("ProcessId")
    r["process_guid"] = f("ProcessGuid")
    r["user"] = f("User")
    r["command_line"] = f("CommandLine")
    r["parent_image"] = f("ParentImage")
    r["original_file_name"] = f("OriginalFileName")
    r["hashes"] = f("Hashes", "Hash")
    r["sha256"] = _sysmon_sha256(r["hashes"])
    r["signed"] = f("Signed")
    r["signature_status"] = f("SignatureStatus")
    r["target_filename"] = f("TargetFilename")
    r["creation_utc"] = f("CreationUtcTime")
    r["previous_creation_utc"] = f("PreviousCreationUtcTime")
    r["protocol"] = f("Protocol")
    r["dest_ip"] = f("DestinationIp")
    r["dest_port"] = f("DestinationPort")
    r["dest_hostname"] = f("DestinationHostname")
    r["image_loaded"] = f("ImageLoaded")
    r["device"] = f("Device")
    r["source_image"] = f("SourceImage")
    r["source_pid"] = f("SourceProcessId")
    r["target_image"] = f("TargetImage")
    r["target_pid"] = f("TargetProcessId")
    r["granted_access"] = f("GrantedAccess")
    r["call_trace"] = f("CallTrace")
    r["start_address"] = f("StartAddress")
    r["start_module"] = f("StartModule")
    r["target_object"] = f("TargetObject")
    r["registry_event"] = f("EventType")
    r["details"] = f("Details")
    r["pipe_name"] = f("PipeName")
    r["query_name"] = f("QueryName")
    r["query_status"] = f("QueryStatus")
    r["query_results"] = f("QueryResults")
    r["tamper_type"] = f("Type")
    r["detail"] = (o.get("detail") or msg.split("\n")[0].strip()
                   or f"Sysmon event {r['event_id']}")
    return r


def normalize_sysmon(path: str | Path) -> list[dict]:
    """Sysmon events. Native sysmon.json (pass-through), or CSV/SIEM/raw Get-WinEvent."""
    out = []
    for o in _read_rows(path):
        if str(o.get("channel", "")).lower() == "sysmon" and "event_id" in o:
            out.append({k: o.get(k, "") for k in SYSMON_KEYS})
        elif "event_id" in o and ("image" in o or "detail" in o) and "Message" not in o:
            r = {k: o.get(k, "") for k in SYSMON_KEYS}
            r["channel"] = "sysmon"
            out.append(r)
        else:
            out.append(_norm_sysmon_raw(o))
    for r in out:
        r["ts"] = parse_ts(r.get("ts"))
        r["event_id"] = _to_int(r.get("event_id"), 0)
        if not r.get("sha256") and r.get("hashes"):
            r["sha256"] = _sysmon_sha256(r["hashes"])
    return out
