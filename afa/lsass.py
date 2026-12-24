"""Was LSASS dumped? One answer for a host, from every source together (v2.15).

LSASS holds the credentials of the accounts that are logged on. The answer is one of four and
never a bare no:

  dumped           a dump of LSASS exists or existed, or the records show one being made
  memory was read  a program that is not one of the usual readers opened LSASS with the right to read it
  signs only       leads, each with what it still needs
  not visible      nothing was seen, with what was missing on this host and what would have shown it

Sources, each from its vendor's page (learn.microsoft.com):
  Sysmon 10, 11, 23, 26; Security 4663 for lsass.exe ("Audit Kernel Object" writes it; 4656 needs "Audit Handle Manipulation" too)
  Defender 1121 and 1122: the attack surface reduction rule for LSASS (RULE below)
  SilentProcessExit, Image File Execution Options and LocalDumps in the registry
  minidump files found by their first bytes, and the names in their list of modules (minidumpapiset.h)
  the change journal, for dumps that were deleted or renamed
A right to read is the ability. No source records that memory was really copied, except the dump.
"""

from __future__ import annotations

import re

from . import coverage, timeutil
from .findings import bare, cite, commands, file_name, item
from .joined import fold
from .livemem import _in_defender, _low, _num, _rows, _vals
from .normalize import is_log_clear

DUMPED, READ, SIGNS, UNSEEN = "dumped", "memory was read", "signs only", "not visible"
FILE, MADE, OPENED, COMMAND, SETTING, NAMED, STOPPED, CRASH = (
    "dump of LSASS on disk", "dump of LSASS that was made", "program that opened LSASS to read it", "command that dumps credentials", "setting that makes Windows dump LSASS",
    "file named like a dump of LSASS", "access to LSASS that Defender's rule stopped or noted", "crash of LSASS")
RULE = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"        # "Block credential stealing from the Windows local security authority subsystem"
KERNEL_OBJECT = "0cce921f-69ae-11d9-bed3-505054503030"    # the audit subcategory that writes 4656 and 4663 for a process
_READS = (4656, 4663, 1121, 1122, 4624)      # events of the Security and Defender logs this answer rests on
VM_READ = 0x10
WITHIN = 600                        # seconds between a program opening LSASS and the dump file it wrote. A judgment.
SHOWN = 20
# Windows' own programs that open LSASS as part of their job. Known by name, folder and signature together.
USUAL = {"csrss.exe", "wininit.exe", "services.exe", "svchost.exe", "winlogon.exe", "lsm.exe", "smss.exe", "lsass.exe", "lsaiso.exe", "wbem\\wmiprvse.exe"}
_WRITES_DUMPS = re.compile(r"\b(?:dbghelp|dbgcore|comsvcs)\.dll", re.I)        # in Sysmon's call trace: the parts of Windows that write dumps
_CRASH_FOLDER = re.compile(r"\\crashdumps\\|\\windows\\wer\\|\\microsoft\\windows\\wer\\|\\livekernelreports\\|\\windows\\minidump\\", re.I)
_WER = {"c:\\windows\\system32\\werfault.exe", "c:\\windows\\system32\\werfaultsecure.exe"}        # Windows' crash reporter, which writes a dump when LSASS crashes
_BARE_PLACE = re.compile(r"^[a-z]:\\(?:users\\public|perflogs|\$recycle\.bin)\\|^[a-z]:\\[^\\]+$", re.I)        # where no installer puts a program
_LSASS_NAME = re.compile(r"lsass", re.I)
LIMITS = [
    "A right to read LSASS is the ability to. No log records that its memory was copied.",
    "A dump that was kept in memory only or sent straight out leaves no file. On a host that did not log who opens LSASS, it cannot be shown afterwards.",
    "A dump whose first bytes were changed, or that was packed into an archive, is not recognized as one. Files under 1 MiB are opened only when their name says dump, and most subfolders of the Windows folder are not searched.",
    "Only the right to read is counted. With the right to copy handles (0x40) or to start a child process (0x80) LSASS can be read by a detour, and such opens are not listed here.",
    "Audit and rule settings are those at collection. They may have been different before.",
    "When someone logged off is not collected, so an account listed at risk may have left before.",
]
# sessions that leave credentials in LSASS: at the console, a batch job, a service, unlock, a clear-text network logon, runas, Remote Desktop, cached
_HELD = {"2": "at the console", "4": "a batch job", "5": "a service", "7": "an unlock", "8": "a network logon with the password", "9": "other credentials", "10": "Remote Desktop", "11": "cached credentials"}


def _guard(ev) -> dict:
    g = (getattr(ev, "coverage", None) or {}).get("lsass_guard")
    return g if isinstance(g, dict) else {}


def _flag(v) -> int:
    try:
        return int(str(v).strip(), 0)
    except ValueError:
        return 0


def _hex(v) -> int:
    try:
        return int(str(v).strip(), 16)
    except ValueError:
        return 0


def _is_lsass(path: str) -> bool:
    return file_name(str(path or "")) == "lsass.exe"


def _signed(ev) -> dict:
    return {_low(r.get("path")): r for r in _rows(_guard(ev).get("readers")) if r.get("path")}


def _usual_place(path: str) -> bool:
    p = _low(path)
    return p[1:].startswith(":\\windows\\system32\\") and p[len("c:\\windows\\system32\\"):] in USUAL or _in_defender(path)


def judge(path: str, trace: str, signed: dict) -> tuple[str, str]:
    """How a program that opened LSASS to read it is taken: ordinary, lead or finding, and why."""
    from .tools import _odd_place
    p = _low(path)
    s = signed.get(p)
    status = str((s or {}).get("signature") or "")
    valid = status == "Valid"
    ours = valid and ((s or {}).get("microsoft") is True or "o=microsoft corporation" in _low((s or {}).get("signer")))
    if p in _WER and ours:
        return "lead", "it is Windows' own crash reporter, which writes a dump when LSASS crashes or is made to crash"
    if _WRITES_DUMPS.search(trace or ""):
        return "finding", "the part of Windows that writes dumps was at work in it at that moment"
    known = _usual_place(path)
    odd_code = "unknown(" in _low(trace)
    if known and ours and not odd_code:
        return "ordinary", "it is part of Windows or of Defender, in its own folder and signed by Microsoft"
    if status in ("HashMismatch", "NotTrusted"):
        return "finding", f"its signature is not valid ({status})"
    if status == "NotSigned" and (known or _odd_place(path)):
        return "finding", "it is not signed, " + ("though it has the name and folder of a part of Windows" if known else "and it ran from a place where users can write")
    if not valid and (_BARE_PLACE.search(path) or file_name(path) in {u.split("\\")[-1] for u in USUAL} and not known):
        return "finding", ("it has the name of a part of Windows and ran from another folder" if file_name(path) in {u.split("\\")[-1] for u in USUAL} else "it ran from a place where users can write and no installer puts programs") + ("" if status else ", and no signature is known")
    if status == "NotSigned":
        return "lead", "it is not signed"
    if not valid:
        return "lead", "who signed it is not known"
    if odd_code:
        return "lead", "the call came from memory that belongs to no file, as compiled scripts and injected code do"
    return "lead", f"it is signed by {s.get('signer') or 'a signer with no name'}, and it is not one of the programs known to open LSASS"


def _asked(e: dict) -> dict:
    """The program and the rights in Windows' own record of a handle to LSASS (4656, 4663); {} for any other event."""
    if e.get("event_id") not in (4656, 4663) or str(e.get("channel") or "Security") != "Security" or not _is_lsass(e.get("target_info")):
        return {}
    return dict(x.split("=", 1) for x in str(e.get("properties") or "").split("; ") if "=" in x)


def openers(ev) -> list[dict]:
    """Every program that opened LSASS with the right to read it, one row for each program and judgment."""
    signed, groups = _signed(ev), {}

    def add(path, access, ts, line, trace="", handle=False):
        if not _hex(access) & VM_READ or not path or _is_lsass(path) and _low(path)[1:].startswith(":\\windows\\system32\\"):
            return
        level, why = judge(path, trace, signed)
        if handle:                                           # an open handle at one moment: the ability, never a finding of its own
            same = next((k for k in groups if k[0] == _low(path)), None)
            if same:
                level, why = same[1], same[2]
            elif level != "ordinary" and _low(path) not in signed and _usual_place(path):
                level, why = "ordinary", "it is part of Windows or of Defender by its name and folder; its signature was not collected"
            elif level == "finding":
                level = "lead"
        g = groups.setdefault((_low(path), level, why), {"path": path, "level": level, "why": why, "count": 0, "first": "", "last": "", "access": set(), "lines": [], "times": []})
        g["count"] += 1
        g["access"].add(str(access))
        if ts:
            g["times"].append(ts)
            g["first"] = min(filter(None, (g["first"], ts)), key=timeutil.key)
            g["last"] = max(filter(None, (g["last"], ts)), key=timeutil.key)
        g["lines"].append((ts, line))
    from .sysmon import _prov
    for r in ev.sysmon:
        if str(r.get("event_id")) == "10" and _is_lsass(r.get("target_image")):
            add(str(r.get("source_image") or ""), r.get("granted_access"), str(r.get("ts") or ""), _prov(ev, r), str(r.get("call_trace") or ""))
    for e in ev.events:
        if _asked(e) and e.get("status") != "refused":
            m = _asked(e)
            add(m.get("Program", ""), m.get("AccessMask"), str(e.get("ts") or ""), cite(e, ev.host))
    live = getattr(ev, "live_memory", None) or {}
    for h in _rows((live.get("lsass") or {}).get("holders") if isinstance(live.get("lsass"), dict) else []):
        if _num(h.get("pid")) == 4:
            continue
        for a in h.get("access") if isinstance(h.get("access"), list) else []:
            add(str(h.get("path") or h.get("name") or ""), a, "", f"{ev.host} live_memory.json: {h.get('name')} ({h.get('pid')}) held a handle to LSASS at collection, access {a}", handle=True)
    order = {"finding": 0, "lead": 1, "ordinary": 2}
    # the earliest record first, whatever order the log was read in: it dates the item
    return sorted(({**g, "access": sorted(g["access"]), "lines": [x for _, x in sorted(g["lines"], key=lambda x: (not x[0], timeutil.key(x[0])))[:5]]} for g in groups.values()), key=lambda g: (order[g["level"]], g["path"].lower()))


def _dumps(ev) -> tuple[list[dict], dict]:
    d = (getattr(ev, "file_scan", None) or {}).get("dumps")
    d = d if isinstance(d, dict) else {}
    return [x for x in _rows(d.get("found")) if x.get("path") and isinstance(x["path"], str)], d


def _lsass_pid(ev) -> str:
    return next((str(p.get("pid")) for p in ev.processes if _low(p.get("name")) == "lsass.exe" and "\\system32\\" in _low(p.get("path") or "\\system32\\")), "")


def _dump_commands(ev) -> list[dict]:
    from .tools import _DUMPING
    out, pid = [], _lsass_pid(ev)
    for c in commands(ev):
        if c["script"] or not _DUMPING.search(c["low"]):
            continue
        n = re.search(r"(?:minidump|#\+?0*24)[\s,\"']{1,5}(\d{1,10})\b", c["low"])
        out.append({**c, "pid": n.group(1) if n else "", "right": bool(n and pid and n.group(1) == pid)})
    return out


def _named_files(ev) -> list[dict]:
    """Files whose name says they are a dump, as they were made, renamed or deleted."""
    out = []
    for r in ev.sysmon:
        eid, path = str(r.get("event_id")), str(r.get("target_filename") or "")
        if eid in ("11", "23", "26") and re.search(r"\.[mh]?dmp$|lsass(?!\.exe|srv)[^\\]{0,80}$", path, re.I):
            out.append({"ts": str(r.get("ts") or ""), "path": path, "what": "created" if eid == "11" else "deleted", "by": str(r.get("image") or ""),
                        "line": f"{r.get('ts', '')} {ev.host} sysmon {eid}: {path} was {'created' if eid == '11' else 'deleted'} by {r.get('image') or 'an unnamed program'}"})
    for r in _rows(((getattr(ev, "journal", None) or {}).get("journal") or {}).get("dumps")):
        out.append({"ts": str(r.get("ts") or ""), "path": str(r.get("path") or ""), "new_path": str(r.get("new_path") or ""), "what": str(r.get("what") or "changed"), "by": "",
                    "line": f"{r.get('ts', '')} {ev.host} change journal: {r.get('path')} was {r.get('what')}{' to ' + str(r.get('new_path')) if r.get('new_path') else ''} [{r.get('source')}]"})
    return sorted(out, key=lambda r: timeutil.key(r["ts"]))


def _near(a: str, b: str) -> bool:
    x, y = timeutil.parse(a), timeutil.parse(b)
    return bool(x and y and abs((x - y).total_seconds()) <= WITHIN)


def _settings(ev) -> dict[str, dict]:
    return {_low(s.get("key")).rsplit("\\currentversion\\", 1)[-1].removeprefix("hklm\\"): (s.get("values") if isinstance(s.get("values"), dict) else {}) for s in _rows(_guard(ev).get("settings"))}


def _drives_unread(ev) -> bool:
    """Is there a drive whose journal the package could not read, and that no collection beside it covers?"""
    have = {str(d.get("drive")).upper() for d in _rows((ev.journal.get("journal") or {}).get("drives"))}
    rows = [r for r in coverage.source_rows(ev) if r.get("source") == "change journal" and r.get("state") not in ("read", "absent")]
    # a row for "fixed drives" says that none was tried, and what was given beside it is all there is
    return any(re.fullmatch(r"[A-Za-z]:", str(r.get("location") or "")) and str(r["location"]).upper() not in have or bool(ev.journal.get("own")) for r in rows)


def _missing(ev, search: dict) -> list[str]:
    """What this host did not record or the collection did not reach, and what it would have shown."""
    from .sysmon import present
    out, cov = [], getattr(ev, "coverage", None) or {}
    if not present(ev):
        out.append("Sysmon did not run here, or its log was not collected. Its event 10 names every program that opens LSASS.")
    elif not any(str(r.get("event_id")) == "10" and _is_lsass(r.get("target_image")) for r in ev.sysmon):
        out.append("Sysmon ran and recorded no event 10 for LSASS. Its settings may leave out who opens it.")
    audit = next((a for a in _rows(cov.get("audit_policy")) if KERNEL_OBJECT in _low(a.get("guid"))), None)
    if audit is None:
        out.append("Whether 'Audit Kernel Object' was on is not known. It writes 4663 when a program opens LSASS.")
    elif str(audit.get("value")) == "0" or _low(audit.get("setting")) == "no auditing":
        out.append("'Audit Kernel Object' was off at collection, so Windows wrote no 4663 for LSASS.")
    elif str(audit.get("value")) == "2" or _low(audit.get("setting")) == "failure":
        out.append("'Audit Kernel Object' recorded only refused requests at collection, so an open of LSASS that worked is not in the log.")
    cleared = [e for e in ev.events if is_log_clear(e)]
    if cleared:
        out.append(f"An event log was cleared ({', '.join(sorted({str(e.get('ts')) for e in cleared})[:3])}). What it held about LSASS before is gone.")
    bad = [r for r in cov.get("events") or [] if isinstance(r, dict) and r.get("state") not in (None, "", "read", "absent") and (r.get("event_id") in _READS and "sysmon" not in _low(r.get("log")) or r.get("event_id") in (10, 11, 23, 26) and "sysmon" in _low(r.get("log")))]
    if bad:
        out.append("Not read, or only in part: " + ", ".join(f"event {r.get('event_id')} ({r.get('state')})" for r in bad[:8]) + ".")
    asr = {_low(r.get("id")): str(r.get("action")) for r in _rows(_guard(ev).get("asr_rules"))}
    if not _guard(ev):
        out.append("How LSASS was protected was not collected. A new collection of this host brings it.")
    elif asr.get(RULE) not in ("1", "2"):
        out.append("Defender's rule against credential theft from LSASS was not on, so it wrote no 1121 or 1122.")
    if not search:
        state = coverage.source_state(ev, "file scan")
        out.append(f"No search for dump files was made ({'the file scan was ' + state if state != coverage.NOT_COLLECTED else 'a new collection of this host makes one'}).")
    elif _num(search.get("not_reached")) + _num(search.get("failed")) + _num(search.get("kept_elsewhere")) or coverage.source_state(ev, "file scan") != "read":
        out.append(f"Not every file was checked for being a dump: {_num(search.get('not_reached')):,} not reached, {_num(search.get('failed')):,} could not be opened, {_num(search.get('kept_elsewhere')):,} not opened because they are not on this disk as a whole (cloud files, container layers)"
                   + ("" if coverage.source_state(ev, "file scan") == "read" else ", and the file scan itself did not reach every folder") + ".")
    if _num(search.get("list_full")) or search.get("list_full") is True:
        out.append("More than 500 dump files were found, and not all are listed.")
    if search.get("places_refused"):
        out.append(f"{len(_vals(search.get('places_refused')))} folder(s) where Windows writes dumps could not be read.")
    if _num(_guard(ev).get("readers_left_out")):
        out.append(f"The signatures of {_num(_guard(ev).get('readers_left_out'))} program(s) that opened LSASS were not checked.")
    if not ((getattr(ev, "journal", None) or {}).get("journal") or {}).get("records"):
        out.append("There is no change journal to show a dump that was deleted or renamed.")
    elif _drives_unread(ev):
        out.append("The change journal was not read whole on every drive, so a deleted dump can be missing.")
    capped = [c for c in coverage.event_rows(ev) if c["capped"] and (c["event_id"] in (4656, 4663) or c["event_id"] in (10, 11, 23, 26) and "sysmon" in _low(c["log"]))]
    if capped:
        out.append("Not every record was kept for event " + ", ".join(f"{c['event_id']} (all of them back to {c['complete_back_to']})" for c in capped) + ". Older ones are kept once for each program.")
    return out


def _protection(ev) -> list[str]:
    """How well LSASS was protected: what was possible, never what happened."""
    g, s, out = _guard(ev), _settings(ev), []
    if g:
        lsa = s.get("system\\currentcontrolset\\control\\lsa", {})
        unread = any(_low(r.get("key")).endswith("control\\lsa") and r.get("state") not in (None, "read", "absent") for r in _rows(g.get("settings")))
        starts = [e for e in ev.events if e.get("event_id") == 12 and "wininit" in _low(e.get("provider"))]
        if starts:
            out.append(f"Windows started LSASS as a protected process ({max((str(e.get('ts')) for e in starts), key=timeutil.key)}).")
        else:
            v = lsa.get("RunAsPPL") if lsa.get("RunAsPPL") not in (None, "0") else lsa.get("RunAsPPLBoot")
            out.append(f"LSASS is set to run as a protected process ({'RunAsPPL' if v == lsa.get('RunAsPPL') else 'RunAsPPLBoot'} = {v}), and no record of such a start was collected." if v not in (None, "0") else "Whether LSASS is set to run as a protected process could not be read." if unread else "No setting asks for LSASS to run as a protected process.")
        run = g.get("security_services_running")
        out.append("Whether Credential Guard runs is not known." if not isinstance(run, list) else "Credential Guard was running." if 1 in run else "Credential Guard was not running.")
        if s.get("system\\currentcontrolset\\control\\securityproviders\\wdigest", {}).get("UseLogonCredential") == "1":
            out.append("WDigest is set to keep passwords in clear text in LSASS (UseLogonCredential = 1). Windows does not do this by default since 8.1 and Server 2012 R2.")
    loads = [e for e in ev.events if e.get("event_id") in (3033, 3063, 3065, 3066) and "codeintegrity" in _low(e.get("channel"))]
    if loads:
        out.append(f"Code Integrity recorded {len(loads)} file(s) that LSASS loaded or tried to load and that its protection does not accept: " + ", ".join(sorted({str(e.get("target_file") or "not named") for e in loads})[:5]) + ".")
    packs = sorted({str(e.get("target_info")) for e in ev.events if e.get("event_id") in (4610, 4614, 4622) and e.get("target_info")})
    if packs:
        out.append(f"{len(packs)} package(s) were recorded as loaded into LSASS at a start: " + ", ".join(packs[:12]) + (" and more" if len(packs) > 12 else "") + ".")
    return out


def _at_risk(ev, when: list[str]) -> list[dict]:
    """The accounts whose credentials LSASS may have held at the time."""
    from .correlate import is_pivot_account
    out: dict[str, dict] = {}
    last = max(when, key=timeutil.key) if when else ""
    boot = str((getattr(ev, "host_meta", None) or {}).get("boot_time") or "")
    if boot and last and timeutil.key(boot) > timeutil.key(last):
        boot = ""                                            # it started again since: this start says nothing about then

    def add(name, how, ts, line, domain=""):
        name = str(name or "").strip()
        domain = domain or (name.rpartition("\\")[0] if "\\" in name else "")
        if not is_pivot_account(name) or bare(name).lower() in ("localsystem", "localservice", "networkservice", ""):
            return
        r = out.setdefault(bare(name).lower(), {"account": bare(name), "domain": "" if domain == "." else domain, "how": [], "first": ts, "evidence": line})
        if how not in r["how"]:
            r["how"].append(how)
    for e in sorted((e for e in ev.events if e.get("event_id") == 4624 and str(e.get("logon_type")) in _HELD), key=lambda e: timeutil.key(str(e.get("ts") or ""))):
        ts = str(e.get("ts") or "")
        if last and timeutil.key(ts) > timeutil.key(last) or boot and timeutil.key(ts) < timeutil.key(boot):
            continue
        add(e.get("user"), _HELD[str(e.get("logon_type"))], ts, cite(e, ev.host), str(e.get("target_domain") or ""))
    for s in _rows((getattr(ev, "volatile", None) or {}).get("logon_sessions")):
        ts = str(s.get("created") or "")
        if str(s.get("logon_type")) in _HELD and (not last or not ts or timeutil.key(ts) <= timeutil.key(last)):
            add(s.get("user"), f"a session still open at collection, {_HELD[str(s.get('logon_type'))]}", ts, f"{ts} {ev.host} volatile.json: {s.get('user')}, logon type {s.get('logon_type')}, session {s.get('logon_id')}")
    for s in ev.services:
        if _low(s.get("state")) == "running":
            add(s.get("account"), "a running service", "", f"{ev.host} services.json: {s.get('name')} runs as {s.get('account')}")
    for p in ev.processes:
        ts = str(p.get("created") or "")
        if not last or not ts or timeutil.key(ts) <= timeutil.key(last):
            add(p.get("user"), "a running program", ts, f"{ts} {ev.host} processes.json: {p.get('name')} ({p.get('pid')}) runs as {p.get('user')}")
    return sorted(out.values(), key=lambda r: r["account"].lower())


def _together(given: list[tuple[str, dict]]) -> dict:
    """Several collections of one host: the strongest answer counts, whichever collection it is from. A dump that was on the disk last
    week was there. A source is missing only when no collection had it."""
    # the logs are the same for each, so a program that one collection also saw at work is in the others with less behind it
    def less(n: int, i: dict) -> bool:
        return any(m != n and i["kind"] == j["kind"] and i["path"] == j["path"] and set(i["evidence"]) < set(j["evidence"]) for m, (_, r) in enumerate(given) for j in r["items"])
    # which process LSASS was when a command ran is best known from the first collection after it
    first: dict = {}
    for at, r in given:
        for i in r["items"]:
            if i["kind"] == COMMAND:
                have = first.get(i["evidence"][0])
                if have is None or timeutil.key(i["ts"]) > timeutil.key(have[0]):
                    first[i["evidence"][0]] = (at, i)
    given = [(at, {**r, "items": [i for i in r["items"] if not less(n, i) and (i["kind"] != COMMAND or first[i["evidence"][0]][1] is i)]}) for n, (at, r) in enumerate(given)]
    order = [UNSEEN, SIGNS, READ, DUMPED]
    at, best = max(given, key=lambda g: order.index(g[1]["answer"]))        # the first of equals: the oldest
    out = fold(given)
    said: dict = {}                                     # one gap, whatever numbers stand in its sentence
    for x, r in given:
        for m in r["missing"]:
            said.setdefault(re.sub(r"\d[\d,]*", "#", m), {}).setdefault(m, []).append(x)
    missing = []
    for lines in said.values():
        every = {x for on in lines.values() for x in on} == {x for x, _ in given}
        # what was switched off at one collection was not recorded then, whatever the other one found
        if every or any(w in next(iter(lines)) for w in ("at collection", "was not on")):
            missing += [m if len(lines) == 1 and every else f"{m.rstrip('.')} (collected {', '.join(on)})." for m, on in lines.items()]
    accounts: dict = {}
    for a in out["accounts_at_risk"]:
        accounts.setdefault((str(a.get("account")).lower(), str(a.get("domain")).lower()), a)
    same = all(r["text"] == best["text"] for _, r in given)
    return {**out, "answer": best["answer"], "text": best["text"] + ("" if same else f" That is from the collection of {at}."), "missing": missing, "accounts_at_risk": list(accounts.values()),
            "count": len(out["items"]), "when": sorted(dict.fromkeys(out["when"]), key=timeutil.key), "searched": best["searched"], "limits": LIMITS,
            "note": f"What was missing here: {' '.join(missing)}" if missing else "Every source this answer reads was there in one collection or another.", "collections": [x for x, _ in given]}


def lsass_dump(ev) -> dict:
    """Was LSASS dumped? One answer from every source together (dumped, memory was read, signs only, not visible), with the evidence, what was missing, how LSASS was protected and the accounts at risk."""
    if len(ev.parts) > 1:
        return _together([(p.label, lsass_dump(p)) for p in ev.parts])
    items: list[dict] = []
    files, search = _dumps(ev)
    who = openers(ev)
    named, cmds, settings = _named_files(ev), _dump_commands(ev), _settings(ev)
    telling = [g for g in who if g["level"] != "ordinary"]
    other = []

    for d in files:
        size, said = f"{_num(d.get('size')):,} bytes", f", written {d.get('written')} by its own header" if d.get("written") else ""
        sha = f"; SHA-256 {d.get('sha256')}" if d.get("sha256") else "; not hashed"
        if d.get("lsass") is not True:
            other.append({"path": d["path"], "kind": str(d.get("kind") or ""), "size": _num(d.get("size")), "written": str(d.get("written") or ""), "created": str(d.get("created") or ""),
                          "of": str(d.get("first_module") or ""), "note": str(d.get("note") or ""), "lsass": d.get("lsass")})
            continue
        crash = bool(_CRASH_FOLDER.search(d["path"]))
        items.append(item(FILE, "T1003.001", "lead" if crash else "finding", str(d.get("written") or ""),
                          f"{d['path']} is a dump of LSASS ({size}). It can hold the credentials of everyone who was logged on.",
                          [f"{ev.host} file_scan.json: {d['path']}, {size}{said}, its list of {_num(d.get('modules'))} modules names LSASS{sha}"],
                          ("It is in a folder where Windows itself puts dumps after a crash." if crash else "An administrator or a support case can make one too.")
                          + " It was not copied into the package. Secure it: whoever has it has the credentials.",
                          ["whether LSASS crashed at that time, or was made to"] if crash else [], [f"{ev.host} file times: created {d.get('created')}, changed {d.get('modified')}"], path=d["path"]))
    unsure = [o for o in other if o["lsass"] is None]
    paired, not_it = set(), {_low(o["path"]) for o in other if o["lsass"] is False}        # the list of modules of these names another program
    # a dump file that came with a program opening LSASS, or with a command that dumps it
    for n, f in enumerate(named):
        if _low(f["path"]) in not_it or _low(f.get("new_path")) in not_it:
            paired.add(n)
            continue
        lsass_name = bool(_LSASS_NAME.search(file_name(f["path"]) + " " + file_name(f.get("new_path", ""))))
        near = [g for g in telling if any(_near(t, f["ts"]) for t in g["times"]) and (lsass_name or g["level"] == "finding" and f["by"] and _low(f["by"]) == _low(g["path"]))]
        ran = [c for c in cmds if _near(c["ts"], f["ts"]) and (lsass_name or file_name(f["path"]) in c["low"])]
        if not near and not ran:
            continue
        paired.add(n)
        if any(i["kind"] == MADE and i["path"].lower() == f["path"].lower() for i in items):
            continue
        crash = bool(_CRASH_FOLDER.search(f["path"])) and not ran
        items.append(item(MADE, "T1003.001", "lead" if crash else "finding", f["ts"], f"{f['path']} was {f['what']} within {WITHIN // 60} minutes of {'a command that dumps LSASS' if ran else file_name(near[0]['path']) + ' opening LSASS to read it'}.",
                          [f["line"]] + [c["cite"] for c in ran[:3]] + [x for g in near[:3] for x in g["lines"][:2]], "The file was not opened, so that it held LSASS's memory rests on its name and the time." + (" It is in a folder where Windows itself puts dumps after a crash." if crash else ""),
                          ["whether LSASS crashed at that time, or was made to"] if crash else [], path=f["path"]))
    beside = [f for n, f in enumerate(named) if n not in paired and not f["by"] and not _LSASS_NAME.search(file_name(f["path"]) + " " + file_name(f.get("new_path", "")))
              and any(_near(t, f["ts"]) for g in telling for t in g["times"])]
    if beside:
        items.append(item(NAMED, "", "lead", beside[0]["ts"], f"{len(beside)} record(s) of dump files that were made, renamed or deleted within {WITHIN // 60} minutes of a program opening LSASS: {', '.join(dict.fromkeys(f['path'] for f in beside[:5]))}.",
                          [f["line"] for f in beside[:SHOWN]], "The journal does not say which program wrote a file, and crash reports of other programs look the same.", ["the file, or who wrote it"], path=beside[0]["path"]))
    loose = [f for n, f in enumerate(named) if n not in paired and _LSASS_NAME.search(file_name(f["path"]) + " " + file_name(f.get("new_path", "")))]
    if loose:
        items.append(item(NAMED, "", "lead", loose[0]["ts"], f"{len(loose)} record(s) of a file whose name says it is a dump of LSASS: {', '.join(dict.fromkeys(f['path'] for f in loose[:5]))}.", [f["line"] for f in loose[:SHOWN]],
                          "A name is not proof of what was in it.", ["the file, or a program that opened LSASS at that time"], path=loose[0]["path"]))
    for g in telling:
        items.append(item(OPENED, "T1003.001", g["level"], g["first"], f"{g['path']} opened LSASS {g['count']} time(s) with the right to read its memory; {g['why']}.", g["lines"],
                          "That is the ability to read it. Security, backup and monitoring software opens LSASS too.",
                          [] if g["level"] == "finding" else ["what the program is, and who installed it", "whether it opens LSASS on other hosts as well"], path=g["path"], count=g["count"], access=", ".join(g["access"])))
    for c in cmds[:SHOWN]:
        mine = f" The process number in it, {c['pid']}, is LSASS's." if c["right"] else f" The process number in it is {c['pid']}." if c["pid"] else ""
        items.append(item(COMMAND, "T1003.001", "finding", c["ts"], f"A command that dumps credentials {c['how']}.{mine}", [c["cite"]], "The command shows the attempt. Whether it worked is in the other records, if at all.", path=""))
    for key, values, words in (("silentprocessexit\\lsass.exe", ("MonitorProcess", "ReportingMode"), "Windows is told to act when LSASS ends: write a dump or start a program (SilentProcessExit)"),
                               ("image file execution options\\lsass.exe", ("Debugger", "GlobalFlag"), "LSASS has a debugger or a debug flag set in the registry (Image File Execution Options)"),
                               ("software\\microsoft\\windows\\windows error reporting\\localdumps\\lsass.exe", ("DumpFolder", "DumpType"), "Windows is told to keep a dump of LSASS when it crashes (LocalDumps)")):
        v = settings.get(key) or {}
        if any(v.get(k) and (k != "GlobalFlag" or _flag(v[k]) & 0x200) and (k != "ReportingMode" or _flag(v[k]) & 3) for k in values):       # 0x200: watch for its end
            items.append(item(SETTING, "", "lead", "", f"{words}.", [f"{ev.host} coverage.json: HKLM ...\\{key}: " + ", ".join(f"{k} = {x}" for k, x in v.items())],
                              "Microsoft's own support uses these settings to look into a crash.", ["who set it, and when", "a dump file, or the end of LSASS at a time nobody asked for"], path=""))
    stopped: dict[tuple, list] = {}
    for e in ev.events:
        if e.get("event_id") in (1121, 1122) and "defender" in _low(e.get("channel")) and RULE in _low(e.get("target_info")):
            m = re.search(r"Program=([^;]*)", str(e.get("properties") or ""))
            stopped.setdefault((m.group(1) if m else str(e.get("process") or "a program"), e.get("event_id")), []).append(e)
    signed = _signed(ev)
    for (prog, eid), rows in stopped.items():
        if eid == 1122 and judge(prog, "", signed)[0] == "ordinary":
            continue
        items.append(item(STOPPED, "", "lead", str(rows[0].get("ts") or ""), f"Defender {'stopped' if eid == 1121 else 'noted'} {prog} opening LSASS, {len(rows)} time(s).", [cite(e, ev.host) for e in rows[:5]],
                          "Microsoft says that nearly all of these records come from programs that ask for more rights than they need."
                          + (" This one was refused." if eid == 1121 else " In this mode the program was let through."), ["what the program is"], path=prog))
    asked: dict[str, list] = {}
    for e in ev.events:
        m = _asked(e)
        if m and e.get("status") == "refused" and _hex(m.get("AccessMask")) & VM_READ and judge(m.get("Program", ""), "", signed)[0] != "ordinary":
            asked.setdefault(m.get("Program") or "a program", []).append(e)
        elif e.get("event_id") in (1116, 1117) and "defender" in _low(e.get("channel")) and "lsass" in _low(f"{e.get('target_info')} {e.get('cmdline')} {e.get('properties')}"):
            items.append(item(STOPPED, "", "lead", str(e.get("ts") or ""), f"Defender reported {e.get('target_info')} in connection with LSASS.", [cite(e, ev.host)], "What Defender did about it is in its own record.", ["what the file or program was"], path=str(e.get("cmdline") or "")))
    for prog, rows in asked.items():
        items.append(item(STOPPED, "", "lead", min((str(e.get("ts") or "") for e in rows), key=timeutil.key), f"{prog} asked for the right to read LSASS's memory and Windows refused, {len(rows)} time(s).", [cite(e, ev.host) for e in rows[:5]],
                          "Security and monitoring software asks for it too.", ["what the program is", "whether another try worked"], path=prog))
    crashes = [e for e in ev.events if e.get("event_id") in (1000, 1001, 3000, 3001) and _low(e.get("channel")) == "application" and _low(e.get("process")) == "lsass.exe"]
    if crashes:
        items.append(item(CRASH, "", "lead", str(crashes[0].get("ts") or ""), f"LSASS crashed or its end was recorded, {len(crashes)} record(s). Windows can write a dump then.", [cite(e, ev.host) for e in crashes[:5]],
                          "A faulty driver or package can make LSASS crash.", ["a dump file from that time", "what was loaded into LSASS"], path=""))

    kinds = {i["kind"] for i in items}
    answer = DUMPED if kinds & {FILE, MADE} else READ if OPENED in kinds else SIGNS if items else UNSEEN
    missing = _missing(ev, search)
    if answer == DUMPED:
        first = next(i for i in items if i["kind"] in (FILE, MADE))
        text = f"LSASS was dumped on this host: {first['statement']}"
    elif answer == READ:
        text = f"A program that is not one of the usual readers opened LSASS with the right to read its memory: {', '.join(dict.fromkeys(g['path'] for g in telling[:5]))}. " + ("Dump files are named below, and none is known to be of LSASS." if any(i["kind"] == NAMED for i in items) else "No dump was found.") + " Whether its memory was copied is not recorded."
    elif answer == SIGNS:
        ran = any(i["kind"] == COMMAND for i in items)
        text = ("A command that dumps credentials was recorded, and no record shows whether it worked." if ran else "There are signs, and none of them shows a dump or an unusual program that read LSASS.") + f" What was seen: {'; '.join(dict.fromkeys(i['kind'] for i in items))}."
    else:
        text = "Nothing that was collected shows LSASS being dumped or opened by an unusual program. That is not proof that it was not."
    if unsure:
        text += f" {len(unsure)} memory dump(s) on disk do not say whose they are, or hold the whole system's memory: {', '.join(o['path'] for o in unsure[:3])}."
    # the surest records date it: a dump, else a finding, else the leads
    made = [i["ts"] for i in items if i["kind"] in (FILE, MADE) and i["ts"]]
    sure = [t for g in telling if g["level"] == "finding" for t in (g["first"], g["last"]) if t]
    when = made or sure or [t for g in telling for t in (g["first"], g["last"]) if t]
    risk = _at_risk(ev, when) if answer in (DUMPED, READ) else []
    order = {FILE: 0, MADE: 1, COMMAND: 2, OPENED: 3, SETTING: 4, STOPPED: 5, NAMED: 6, CRASH: 7}
    items.sort(key=lambda i: (i["level"] != "finding", order[i["kind"]], timeutil.key(i["ts"])))
    ordinary = [{"path": g["path"], "why": g["why"], "count": g["count"]} for g in who if g["level"] == "ordinary"]
    return {"answer": answer, "text": text, "count": len(items), "items": items, "missing": missing, "protection": _protection(ev), "other_dumps": other, "ordinary": ordinary,
            "accounts_at_risk": risk, "reset": bool(made or sure or any(i["kind"] in (FILE, MADE) for i in items)), "when": sorted(set(when), key=timeutil.key), "searched": {k: _num(search.get(k)) for k in ("candidates", "opened", "not_reached", "failed", "kept_elsewhere")} if search else {},
            "present": True, "quiet": "", "note": (f"What was missing here: {' '.join(missing)}" if missing else "Every source this answer reads was there."), "limits": LIMITS}


def evidence_for(ev) -> list[str]:
    """Evidence lines for T1003.001: findings only. The commands come from the rule itself."""
    return [i["evidence"][0] for i in lsass_dump(ev)["items"] if i["technique"] == "T1003.001" and i["kind"] in (FILE, MADE, OPENED)]


def ordinary_evidence(ev) -> list[str]:
    """Programs that open LSASS as part of their job: shown beside the technique, never counted."""
    return list(dict.fromkeys(g["lines"][0] for p in ev.parts or [ev] for g in openers(p) if g["level"] == "ordinary"))
