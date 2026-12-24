"""Sysmon resolvers: the telemetry Windows built-in auditing cannot give.

Sysmon (Microsoft-Windows-Sysmon/Operational) is optional. When a host ran it,
the collector writes its events to `sysmon.json` and `package.load_package`
custody-checks that file like any other. This module turns those events into the
same kind of grounded findings the rest of the tool belt produces: every item
names the host and the Sysmon event it came from, and every ATT&CK technique
below appears only when a concrete event supports it. On a host without Sysmon
`ev.sysmon` is empty and every resolver here returns nothing — silent, not a
guess.

What Sysmon adds over 4688/Security auditing:
  * E8  CreateRemoteThread   -> thread injection                 T1055
  * E10 ProcessAccess        -> LSASS read / injection handles   T1003.001 / T1055
  * E25 ProcessTampering     -> hollowing / herpaderping         T1055.012
  * E7  ImageLoad            -> DLL side-loading                  T1574.002
  * E6  DriverLoad           -> unsigned / BYOVD driver           T1014
  * E3  NetworkConnect       -> C2 WITH the owning process        T1071.001
  * E22 DnsQuery             -> C2 domain WITH the process        T1071.004
  * E2  FileCreateTime       -> timestomp WITH the process        T1070.006
  * E19/20/21 WmiEvent       -> WMI event-subscription persist.   T1546.003
  * E17/18 PipeEvent         -> remote-exec named pipes           T1021.002
  * E9  RawAccessRead        -> raw volume read (bypass ACLs)     T1006
  * E15 FileCreateStreamHash -> execution from an NTFS ADS        T1564.004
  * E1  ProcessCreate        -> renamed-binary masquerade         T1036.005

None of these is asserted from a process list or a point-in-time snapshot; each
is a Sysmon event the attacker's own action generated.
"""

from __future__ import annotations

from .loader import Evidence

# Access-mask bits (winnt.h) used to tell a credential read / an injection handle
# apart from a benign query. GrantedAccess is a hex string in the event.
_VM_READ = 0x0010
_VM_WRITE = 0x0020
_VM_OPERATION = 0x0008
_CREATE_THREAD = 0x0002

# Where a DLL/EXE has no business loading from: user-writable, non-system paths.
_USER_WRITABLE = (
    "\\users\\public\\", "\\appdata\\", "\\windows\\temp\\", "\\programdata\\",
    "\\downloads\\", "\\temp\\", "\\$recycle.bin\\", "\\perflogs\\", "\\tmp\\",
)
# System directories a signed OS module legitimately loads from.
_SYSTEM_DIRS = ("\\windows\\system32\\", "\\windows\\syswow64\\",
                "\\windows\\winsxs\\", "\\program files\\", "\\program files (x86)\\")
# Names so often sideloaded / masqueraded that the wrong directory is the whole tell.
_SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "services.exe", "rundll32.exe",
                 "explorer.exe", "spoolsv.exe", "winlogon.exe", "csrss.exe",
                 "smss.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe"}
# Named pipes created by the common remote-execution / C2 frameworks.
_LATERAL_PIPES = ("psexesvc", "paexec", "remcom", "csexec", "winexesvc",
                  "msagent_", "status_", "postex_", "msse-", "cobaltstrike")
_LSASS = "lsass.exe"


def present(ev: Evidence) -> bool:
    """True when this host ran Sysmon (so a quiet result means clean, not uncollected)."""
    cov = ev.coverage or {}
    if "sysmon_present" in cov:
        return bool(cov.get("sysmon_present"))
    return bool(ev.sysmon)


def _sm(ev: Evidence, *eids: int) -> list[dict]:
    return [r for r in ev.sysmon if _eid(r) in eids]


def _eid(r: dict) -> int:
    try:
        return int(r.get("event_id") or 0)
    except (TypeError, ValueError):
        return 0


def _access_int(s: str) -> int:
    try:
        return int(str(s).strip(), 16)
    except (TypeError, ValueError):
        return 0


def _base(path: str) -> str:
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _user_writable(path: str) -> bool:
    return any(frag in (path or "").lower() for frag in _USER_WRITABLE)


def _in_system_dir(path: str) -> bool:
    return any(frag in (path or "").lower() for frag in _SYSTEM_DIRS)


def _external(ip: str) -> bool:
    h = (ip or "").strip()
    if not h or h in ("0.0.0.0", "::", "127.0.0.1", "::1", "-"):
        return False
    if h.startswith(("10.", "192.168.", "127.", "169.254.", "fe80", "::", "ff")):
        return False
    if h.startswith("172."):
        try:
            return not (16 <= int(h.split(".")[1]) <= 31)
        except (IndexError, ValueError):
            return True
    return ":" in h or "." in h


# what each kind of finding is called in a report and on the console's page (a test holds the two together)
NAMES = {
    "remote_thread": "Process injection", "lsass_read": "LSASS memory access", "inject_handle": "Handle that allows injection",
    "process_tampering": "Process tampering", "sideload": "DLL side-loading", "driver_load": "Unsigned driver load",
    "network": "C2 network connection", "dns": "C2 DNS query", "timestomp": "Timestomp (attributed)", "wmi": "WMI subscription persistence",
    "named_pipe": "Lateral named pipe", "raw_access": "Raw disk access", "ads": "NTFS alternate data stream", "masquerade": "Masquerade",
}


def _prov(ev: Evidence, r: dict) -> str:
    host = r.get("computer") or ev.host
    return f"{r.get('ts','')} {host} sysmon {_eid(r)}: {r.get('detail','')}".strip()


def _suspicious_images(ev: Evidence) -> set[str]:
    """Image paths Sysmon E1 saw launch from a user-writable location (lowercased)."""
    return {(r.get("image") or "").lower() for r in _sm(ev, 1)
            if _user_writable(r.get("image") or "")}


# --------------------------------------------------------------------------
# resolvers — each returns item dicts; the *_ev helpers below expose provenance
# --------------------------------------------------------------------------
def _remote_threads(ev: Evidence) -> list[dict]:
    """E8: a thread created in another process. Every E8 is cross-process by design."""
    out = []
    for r in _sm(ev, 8):
        out.append({"technique": "T1055", "kind": "remote_thread",
                    "source_image": r.get("source_image", ""), "target_image": r.get("target_image", ""),
                    "start_module": r.get("start_module", ""), "start_address": r.get("start_address", ""),
                    "ts": r.get("ts", ""), "provenance": _prov(ev, r)})
    return out


def _proc_access(ev: Evidence) -> list[dict]:
    """E10: a handle opened into another process. LSASS + read: judged by who asked (afa/lsass.py);
    write or thread rights: injection."""
    from .lsass import _signed, judge
    out, signed = [], _signed(ev)
    for r in _sm(ev, 10):
        src, tgt = r.get("source_image", ""), r.get("target_image", "")
        if _base(src) == _base(tgt):   # a process opening itself is not cross-process
            continue
        access = _access_int(r.get("granted_access", ""))
        if _base(tgt) == _LSASS and (access & _VM_READ):
            level, why = judge(src, str(r.get("call_trace") or ""), signed)
            if level == "ordinary":
                continue
            out.append({"technique": "T1003.001" if level == "finding" else "", "kind": "lsass_read", "level": level, "why": why,
                        "source_image": src, "target_image": tgt,
                        "granted_access": r.get("granted_access", ""),
                        "ts": r.get("ts", ""), "provenance": _prov(ev, r)})
        elif access & (_VM_WRITE | _CREATE_THREAD):
            out.append({"technique": "T1055", "kind": "inject_handle",
                        "source_image": src, "target_image": tgt,
                        "granted_access": r.get("granted_access", ""),
                        "ts": r.get("ts", ""), "provenance": _prov(ev, r)})
    return out


def _tampering(ev: Evidence) -> list[dict]:
    """E25: process image replaced after start (hollowing / herpaderping)."""
    return [{"technique": "T1055.012", "kind": "process_tampering",
             "image": r.get("image", ""), "tamper_type": r.get("tamper_type", ""),
             "ts": r.get("ts", ""), "provenance": _prov(ev, r)} for r in _sm(ev, 25)]


def _sideloads(ev: Evidence) -> list[dict]:
    """E7: a module loaded from a user-writable path, or an unsigned module, or a system
    DLL name loading from the wrong directory. Each reason is stated, never inferred."""
    out = []
    for r in _sm(ev, 7):
        loaded = r.get("image_loaded", "")
        reasons = []
        if _user_writable(loaded):
            reasons.append("loaded from a user-writable path")
        signed = str(r.get("signed", "")).lower()
        status = str(r.get("signature_status", "")).lower()
        if signed == "false" or (status and status not in ("valid", "")):
            reasons.append(f"module not validly signed (signed={signed or '?'}, {status or 'no status'})")
        if _base(loaded) in _SYSTEM_NAMES and loaded and not _in_system_dir(loaded):
            reasons.append("a system DLL name loading from outside a system directory")
        if not reasons:
            continue
        out.append({"technique": "T1574.002", "kind": "sideload",
                    "image": r.get("image", ""), "image_loaded": loaded,
                    "reasons": reasons, "ts": r.get("ts", ""),
                    "provenance": _prov(ev, r) + " — " + "; ".join(reasons)})
    return out


def _drivers(ev: Evidence) -> list[dict]:
    """E6: a kernel driver load that is unsigned or not validly signed (rootkit / BYOVD). The driver of the capture
    tool that the operator started is named with the capture, not here."""
    from .tools import _is_captures_own
    out = []
    for r in _sm(ev, 6):
        signed = str(r.get("signed", "")).lower()
        status = str(r.get("signature_status", "")).lower()
        if (signed == "false" or (status and status not in ("valid", ""))) and not _is_captures_own(ev, str(r.get("image_loaded") or ""), r.get("ts") or "-"):
            out.append({"technique": "T1014", "kind": "driver_load",
                        "image_loaded": r.get("image_loaded", ""),
                        "signed": signed, "signature_status": status,
                        "ts": r.get("ts", ""), "provenance": _prov(ev, r)})
    return out


def _net(ev: Evidence) -> list[dict]:
    """E3: outbound connections. Flagged = external AND by a process seen launching from a
    user-writable path; the rest are inventoried, not asserted as C2."""
    susp = _suspicious_images(ev)
    out = []
    for r in _sm(ev, 3):
        dest = r.get("dest_ip", "")
        if not _external(dest):
            continue
        flagged = (r.get("image") or "").lower() in susp
        out.append({"technique": "T1071.001", "kind": "network", "flagged": flagged,
                    "image": r.get("image", ""), "dest_ip": dest, "dest_port": r.get("dest_port", ""),
                    "ts": r.get("ts", ""), "provenance": _prov(ev, r)})
    return out


def _dns(ev: Evidence) -> list[dict]:
    """E22: DNS queries. Flagged = asked by a process seen launching from a user-writable path, or answered
    with an address that already counts as C2 on this host; the rest are inventoried. An outside answer alone
    is every lookup of a browser or an updater."""
    from .tools import _remote_host, corroborated_c2
    susp = _suspicious_images(ev)
    c2 = {i["dest_ip"] for i in _net(ev) if i["flagged"]} | {_remote_host(c["endpoint"]) for c in corroborated_c2(ev)}
    out = []
    for r in _sm(ev, 22):
        results = r.get("query_results", "")
        known = any(tok.strip().removeprefix("::ffff:") in c2 for tok in str(results).replace(";", ",").split(",") if tok.strip())
        flagged = (r.get("image") or "").lower() in susp or known
        out.append({"technique": "T1071.004", "kind": "dns", "flagged": flagged,
                    "image": r.get("image", ""), "query_name": r.get("query_name", ""),
                    "query_results": results, "ts": r.get("ts", ""), "provenance": _prov(ev, r)})
    return out


def _timestomps(ev: Evidence) -> list[dict]:
    """E2: a file's creation time changed, WITH the process that did it (built-in auditing
    cannot attribute this)."""
    return [{"technique": "T1070.006", "kind": "timestomp", "image": r.get("image", ""),
             "target_filename": r.get("target_filename", ""),
             "previous_creation_utc": r.get("previous_creation_utc", ""),
             "creation_utc": r.get("creation_utc", ""),
             "ts": r.get("ts", ""), "provenance": _prov(ev, r)} for r in _sm(ev, 2)]


def _wmi(ev: Evidence) -> list[dict]:
    """E19/20/21: WMI event-subscription persistence (filter, consumer, binding)."""
    return [{"technique": "T1546.003", "kind": "wmi", "ts": r.get("ts", ""),
             "provenance": _prov(ev, r)} for r in _sm(ev, 19, 20, 21)]


def _pipes(ev: Evidence) -> list[dict]:
    """E17/18: a named pipe matching a known remote-execution / C2 framework."""
    out = []
    for r in _sm(ev, 17, 18):
        name = (r.get("pipe_name") or "").lower()
        if any(p in name for p in _LATERAL_PIPES):
            out.append({"technique": "T1021.002", "kind": "named_pipe",
                        "pipe_name": r.get("pipe_name", ""), "image": r.get("image", ""),
                        "ts": r.get("ts", ""), "provenance": _prov(ev, r)})
    return out


def _rawaccess(ev: Evidence) -> list[dict]:
    """E9: raw volume read (\\\\.\\C: and the like), which bypasses file-system ACLs."""
    return [{"technique": "T1006", "kind": "raw_access", "device": r.get("device", ""),
             "image": r.get("image", ""), "ts": r.get("ts", ""),
             "provenance": _prov(ev, r)} for r in _sm(ev, 9)]


def _ads(ev: Evidence) -> list[dict]:
    """E15: content written to an NTFS alternate data stream (hidden execution)."""
    return [{"technique": "T1564.004", "kind": "ads", "target_filename": r.get("target_filename", ""),
             "image": r.get("image", ""), "ts": r.get("ts", ""),
             "provenance": _prov(ev, r)} for r in _sm(ev, 15)]


def _masquerade(ev: Evidence) -> list[dict]:
    """E1: a process using a system-binary name from the wrong directory, or whose embedded
    OriginalFileName does not match its on-disk name while it runs from a user-writable path."""
    out = []
    for r in _sm(ev, 1):
        image = r.get("image", "")
        base = _base(image)
        orig = (r.get("original_file_name") or "").lower()
        reason = ""
        if base in _SYSTEM_NAMES and image and not _in_system_dir(image):
            reason = f"{base} running from outside a system directory ({image})"
        elif orig and orig.endswith(".exe") and base and orig != base and _user_writable(image):
            reason = f"on-disk name {base} does not match embedded OriginalFileName {orig}"
        if reason:
            out.append({"technique": "T1036.005", "kind": "masquerade", "image": image,
                        "original_file_name": r.get("original_file_name", ""),
                        "ts": r.get("ts", ""), "provenance": _prov(ev, r) + " — " + reason})
    return out


# --------------------------------------------------------------------------
# ATT&CK evidence helpers (consumed by the rules in tools.py)
# --------------------------------------------------------------------------
def _provs(items: list[dict]) -> list[str]:
    return [i["provenance"] for i in items]


def injection_ev(ev: Evidence) -> list[str]:
    return _provs(_remote_threads(ev)) + _provs([i for i in _proc_access(ev) if i["technique"] == "T1055"])


def lsass_ev(ev: Evidence) -> list[str]:
    return _provs([i for i in _proc_access(ev) if i["technique"] == "T1003.001"])


def hollowing_ev(ev: Evidence) -> list[str]:
    return _provs(_tampering(ev))


def sideload_ev(ev: Evidence) -> list[str]:
    return _provs(_sideloads(ev))


def driver_ev(ev: Evidence) -> list[str]:
    return _provs(_drivers(ev))


def web_c2_ev(ev: Evidence) -> list[str]:
    return _provs([i for i in _net(ev) if i["flagged"]])


def dns_c2_ev(ev: Evidence) -> list[str]:
    return _provs([i for i in _dns(ev) if i["flagged"]])


def timestomp_ev(ev: Evidence) -> list[str]:
    return _provs(_timestomps(ev))


def wmi_ev(ev: Evidence) -> list[str]:
    return _provs(_wmi(ev))


def pipe_lateral_ev(ev: Evidence) -> list[str]:
    return _provs(_pipes(ev))


def rawaccess_ev(ev: Evidence) -> list[str]:
    return _provs(_rawaccess(ev))


def ads_ev(ev: Evidence) -> list[str]:
    return _provs(_ads(ev))


def masquerade_ev(ev: Evidence) -> list[str]:
    return _provs(_masquerade(ev))


# --------------------------------------------------------------------------
# tools (registered in tools.py)
# --------------------------------------------------------------------------
def sysmon_events(ev: Evidence, event_id: int | None = None) -> dict:
    """List Sysmon events (optionally one event ID); reports whether Sysmon ran at all."""
    items = _sm(ev, int(event_id)) if event_id is not None else list(ev.sysmon)
    by_id: dict[int, int] = {}
    for r in ev.sysmon:
        by_id[_eid(r)] = by_id.get(_eid(r), 0) + 1
    return {"present": present(ev), "count": len(items), "total": len(ev.sysmon),
            "by_event_id": dict(sorted(by_id.items())), "items": items}


def process_injection(ev: Evidence) -> dict:
    """Process injection from Sysmon: remote threads (8), injection/LSASS handles (10), tampering (25)."""
    threads, access, tamper = _remote_threads(ev), _proc_access(ev), _tampering(ev)
    items = threads + access + tamper
    lsass = [i for i in access if i["technique"] == "T1003.001"]
    return {"present": present(ev), "count": len(items),
            "remote_threads": threads, "process_access": access,
            "lsass_access": lsass, "tampering": tamper, "items": items}


def image_loads(ev: Evidence) -> dict:
    """DLL/image loads from Sysmon (7), flagging side-loading tells; plus unsigned driver loads (6)."""
    loads = _sm(ev, 7)
    sideloads = _sideloads(ev)
    return {"present": present(ev), "count": len(loads), "items": loads,
            "sideloads": sideloads, "sideload_count": len(sideloads),
            "drivers": _drivers(ev)}


def dns_queries(ev: Evidence) -> dict:
    """Per-process DNS queries from Sysmon (22), flagging those tied to a suspicious process or external result."""
    items = _dns(ev)
    return {"present": present(ev), "count": len(items), "items": items,
            "flagged": [i for i in items if i["flagged"]]}


def sysmon_network(ev: Evidence) -> dict:
    """Per-process outbound connections from Sysmon (3), flagging external ones by a suspicious process."""
    items = _net(ev)
    return {"present": present(ev), "count": len(items), "items": items,
            "flagged": [i for i in items if i["flagged"]]}


def sysmon_findings(ev: Evidence) -> dict:
    """Every flagged Sysmon finding across all resolvers, for the report and console."""
    groups = {
        "injection": _remote_threads(ev) + [i for i in _proc_access(ev) if i["technique"] == "T1055"],
        "lsass_access": [i for i in _proc_access(ev) if i["technique"] == "T1003.001"],
        "tampering": _tampering(ev), "sideloads": _sideloads(ev), "drivers": _drivers(ev),
        "network_c2": [i for i in _net(ev) if i["flagged"]],
        "dns_c2": [i for i in _dns(ev) if i["flagged"]],
        "timestomp": _timestomps(ev), "wmi": _wmi(ev), "named_pipes": _pipes(ev),
        "raw_access": _rawaccess(ev), "ads": _ads(ev), "masquerade": _masquerade(ev),
    }
    items = [i for g in groups.values() for i in g]
    return {"present": present(ev), "count": len(items),
            "groups": {k: v for k, v in groups.items() if v}, "items": items}
