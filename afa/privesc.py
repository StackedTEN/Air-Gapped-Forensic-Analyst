"""Privilege escalation in Active Directory, from the events v2.8 collects (v2.9).

Four questions, each answered from named records and graded in the open:

  finding  the records show the thing itself
  lead     the records fit it and also fit ordinary use; `needs` says what would settle it

  admin group add   4728 / 4732 / 4756 into a privileged group (by well-known SID or RID first).
                    A lead, because administrators do this every week. A finding when the account
                    was created less than a day before.
  DCSync            4662 by an account that is not a computer account, asking for
                    DS-Replication-Get-Changes-All, the right that returns password hashes.
                    A computer account is a lead: domain controllers replicate as theirs.
  NTDS theft        a command that copies the domain database, or a copy of ntds.dit outside its
                    own folder. A shadow copy made on a domain controller is only a lead.
  Kerberoasting     one account asking for tickets to many service accounts within minutes, with
                    RC4. RC4 alone is a lead and nothing more: old domains and old applications
                    use it every day.

ATT&CK techniques come from findings only. Quiet results say whether the log was read.
"""

from __future__ import annotations

import re
from collections import defaultdict

from . import timeutil

GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
ROAST_WINDOW = 600          # s: the requests of one roast fall within minutes
ROAST_SERVICES = 5          # distinct service accounts in that window
LONG_SCRIPT = 4000          # characters: past this, a script block may be a library, not one command
RC4 = ("0x17", "0x18")
AES = ("0x11", "0x12")

TECHNIQUES = {"admin_group_add": "T1098.007", "dcsync": "T1003.006", "ntds_theft": "T1003.003",
              "kerberoasting": "T1558.003"}

# commands that copy the domain database: (pattern, what it is, what a legitimate use looks like).
# ntdsutil accepts any unambiguous abbreviation of its words ("i" for ifm, "cr fu" for create full).
_DB = r"(?:\bntds\.dit\b|\\windows\\+ntds(?=[\\\"'\s*]|$))"
_NTDS_COMMANDS = [
    (r"\bntdsutil(?:\.exe)?\b.*(?:\bifm\b|[\"'\s]i(?:f)?[\"'\s].*\bcr\w*\s+(?:s\w*\s+)?f\w*\b)",
     "ntdsutil making an install-from-media copy",
     "an administrator preparing to promote another domain controller runs the same command"),
    (r"\besentutl(?:\.exe)?\b(?=.*\s[/-]y\b).*" + _DB, "esentutl copying ntds.dit", "a backup script"),
    (r"\b(?:copy|xcopy|robocopy|cp|copy-item|move|7z|rar|makecab)(?:\.exe)?\b.*" + _DB,
     "a copy of the NTDS database files", "a backup product"),
    (r"harddiskvolumeshadowcopy\d+\\+windows\\+ntds", "the NTDS folder read out of a shadow copy", "a backup product"),
]
_SHADOW_COMMANDS = (r"\bvssadmin(?:\.exe)?\b.*\bcreate\s+shadow\b|\bdiskshadow(?:\.exe)?\b|"
                    r"\bshadowcopy\s+call\s+create\b|\bwin32_shadowcopy\b.*\bcreate\b")
_ROAST_TOOLS = r"\bkerberoast\b|invoke-kerberoast|getuserspns|\bsetspn(?:\.exe)?\b.*\s-q\s+\*/\*"
NEW_ACCOUNT = 86400         # s: an account made admin within a day of being created
TOOL_NEAR = 3600            # s: a roasting command and the burst it made


def _bare(a: str) -> str:
    return (a or "").split("\\")[-1].split("@")[0].strip()


def _cite(e: dict, host: str) -> str:
    src = f" [{e['source']}]" if e.get("source") else ""
    return f"{e.get('ts', '')} {e.get('computer') or host} event {e.get('event_id')}: {e.get('detail', '')}{src}"


def _security(e: dict) -> bool:
    return str(e.get("channel") or "Security").lower() == "security"


def _item(kind: str, level: str, ts: str, statement: str, evidence: list[str], caveat: str = "",
          needs: list[str] | None = None, support: list[str] | None = None, **more) -> dict:
    """`evidence` is the activity itself and dates it. `support` is what else was relied on, such
    as an ordinary ticket from another day: shown, and never used to date the activity."""
    return {"kind": kind, "level": level, "technique": TECHNIQUES[kind] if level == "finding" else "",
            "ts": ts, "statement": statement, "evidence": evidence, "support": support or [],
            "caveat": caveat, "needs": needs or [], **more}


def _commands(ev) -> list[dict]:
    """Every command line and script block, with who ran it and the record it is in. Script
    blocks are read from the full text (the collector's `detail` is a 400-character summary),
    without their comment lines, and an encoded command is read as what it decodes to."""
    from .tools import SERVICE_INSTALL_IDS, _decode_command
    out = []

    def add(text: str, how: str, ts: str, user: str, where: str) -> None:
        if not text:
            return
        decoded, was = _decode_command(text)
        full = f"{text}\n{decoded}" if was else text
        out.append({"low": full.lower(), "how": how, "ts": ts or "", "user": _bare(user).lower(), "script": False,
                    "cite": f"{ts or ''} {ev.host} [{where}]: {text[:200]}".strip()})

    for e in ev.events:
        eid, cmd = e.get("event_id"), str(e.get("cmdline") or "")
        where = e.get("source") or f"event {eid}"
        if eid == 4688:
            add(cmd, "was run", e.get("ts"), e.get("user"), where)
        elif eid in SERVICE_INSTALL_IDS:
            add(cmd, "is the command of a service that was installed", e.get("ts"), e.get("subject_user"), where)
        elif eid == 4104:
            text = cmd or str(e.get("detail") or "")
            code = "\n".join(x for x in text.splitlines() if not x.lstrip().startswith("#"))
            if re.match(r"\s*(?:scriptblock:\s*)?#", text) and "\n" not in text:
                code = ""                                    # one line, and all of it a comment
            before = len(out)
            add(code, "is in a script block that was logged", e.get("ts"), "", where)
            for r in out[before:]:
                r["script"] = len(text) > LONG_SCRIPT
    for p in ev.processes:
        add(str(p.get("cmdline") or ""), "was running at collection", p.get("created"), p.get("user"), "processes.json")
    return out


def _admin_adds(ev) -> list[dict]:
    from .tools import group_changes
    created = {}
    for e in ev.events:
        if e.get("event_id") == 4720 and _security(e):
            created.setdefault(_bare(e.get("user")).lower(), e)
    out = []
    for a in group_changes(ev)["privileged_adds"]:
        member, sid = _bare(a["member"]), a["member"] or ""
        # joining a domain puts Domain Admins into every machine's local Administrators
        if a["scope"] == "local" and (member.lower() == "domain admins" or re.fullmatch(r"S-1-5-21-[\d-]+-512", sid)):
            continue
        ref = f" [{a['ref']}]" if a["ref"] else ""
        where = f", a local group on {ev.host}," if a["scope"] == "local" and \
            (ev.host_meta or {}).get("domain_role") not in (4, 5) else ""
        text = f"{a['member'] or 'an account'} was added to {a['group']}{where} by {a['by'] or 'an unrecorded account'}"
        evidence = [f"{a['ts']} {ev.host} event {a['event_id']}: {a['detail']}{ref} ({a['basis']})"]
        born = created.get(member.lower())
        age = timeutil.seconds_between(a["ts"], born.get("ts")) if born else None
        if age is not None and 0 <= age <= NEW_ACCOUNT:
            out.append(_item("admin_group_add", "finding", a["ts"],
                             f"{text}, {timeutil.duration(age)} after the account was created", evidence,
                             support=[_cite(born, ev.host)], account=member, by=a["by"], group=a["group"],
                             caveat="A new administrator set up in the ordinary way looks the same: ask whether it was approved."))
        else:
            out.append(_item("admin_group_add", "lead", a["ts"], text, evidence, account=member, by=a["by"],
                             group=a["group"], caveat="The add is a fact, and administrators make them every week.",
                             needs=["the customer's word on whether it was approved, or other evidence against "
                                    "either account"]))
    return out


def _dcsync(ev) -> list[dict]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in ev.events:
        if e.get("event_id") != 4662 or not _security(e):
            continue
        acct = _bare(e.get("subject_user") or e.get("user"))
        own = acct.lower() == f"{(e.get('computer') or ev.host or '').split('.')[0]}$".lower()
        if not acct or own or acct.lower() in ("system", "local service", "network service"):
            continue
        if GET_CHANGES_ALL in str(e.get("properties") or "").lower():
            groups[(acct.lower(), str(e.get("subject_logon_id") or ""), str(e.get("computer") or ""))].append(e)
    out = []
    for (_a, session, computer), rows in sorted(groups.items()):
        rows.sort(key=lambda e: timeutil.key(e.get("ts")))
        first = rows[0]
        acct = _bare(first.get("subject_user") or first.get("user"))
        # the logon that opened this very session, on this machine, before the request
        logon = None
        for e in ev.events:
            if session and e.get("event_id") == 4624 and str(e.get("logon_id") or "") == session and \
                    str(e.get("computer") or "") == computer:
                d = timeutil.seconds_between(first.get("ts"), e.get("ts"))
                if d is not None and d >= 0 and (logon is None or timeutil.key(e["ts"]) > timeutil.key(logon["ts"])):
                    logon = e
        came = (logon.get("src_host") or logon.get("src_ip") or "") if logon else ""
        evidence, support = [_cite(e, ev.host) for e in rows[:4]], [_cite(logon, ev.host)] if logon else []
        text = (f"{acct} asked {ev.host} to replicate the directory's secrets (DS-Replication-Get-Changes-All) "
                f"{len(rows)} time(s)" + (f", over a logon from {came}" if came else ""))
        kw = dict(support=support, account=acct, source=came)
        if acct.endswith("$"):
            out.append(_item("dcsync", "lead", first.get("ts", ""), text, evidence, **kw,
                             caveat="Domain controllers replicate this way all day, as their own computer accounts.",
                             needs=[f"whether {acct[:-1]} is a domain controller: if it is not, this is a DCSync"]))
        elif acct.lower().startswith(("msol_", "aad_")):
            out.append(_item("dcsync", "lead", first.get("ts", ""), text, evidence, **kw,
                             caveat="Microsoft Entra Connect's sync account is named like this and replicates in normal use.",
                             needs=["confirm the account is the sync account and that the logon came from the sync server"]))
        else:
            out.append(_item("dcsync", "finding", first.get("ts", ""), f"{text}. It is not a computer account", evidence, **kw,
                             caveat="A product that was granted replication rights would look the same: ask what this "
                                    "account is for."))
    return out


def _ntds(ev) -> list[dict]:
    out, seen = [], set()
    dc = (ev.host_meta or {}).get("domain_role") in (4, 5)
    for rec in _commands(ev):
        key = (rec["ts"], rec["low"][:200])
        if key in seen:
            continue
        hit = next(((w, c) for rx, w, c in _NTDS_COMMANDS if re.search(rx, rec["low"])), None)
        if hit and rec["script"]:
            seen.add(key)
            out.append(_item("ntds_theft", "lead", rec["ts"], f"a long script logged on {ev.host} contains {hit[0]}",
                             [rec["cite"]], caveat="A script library can contain a command it never runs.",
                             needs=["a process creation or a file showing that this part of the script ran"]))
        elif hit:
            seen.add(key)
            out.append(_item("ntds_theft", "finding", rec["ts"], f"{hit[0]} {rec['how']} on {ev.host}", [rec["cite"]],
                             caveat=f"Legitimate use to rule out: {hit[1]}."))
        elif dc and re.search(_SHADOW_COMMANDS, rec["low"]):
            seen.add(key)
            out.append(_item("ntds_theft", "lead", rec["ts"],
                             f"a command that makes a shadow copy {rec['how']} on {ev.host}, a domain controller",
                             [rec["cite"]], caveat="Backups create shadow copies too.",
                             needs=["a command or file showing ntds.dit copied out of it"]))
    own = re.compile(r"^[a-z]:\\windows\\(?:ntds|system32|winsxs)\\", re.I)
    for f in ev.filesystem:
        p = f.get("path") or ""
        if not re.search(r"(?:^|\\)ntds\.dit$", p, re.I) or own.search(p):
            continue
        t = f.get("created") or f.get("modified") or ""
        line = [f"{t} {ev.host} filesystem.json: {p} ({f.get('size', '?')} bytes)"]
        if re.match(r"^[a-z]:\\ntds\\", p, re.I):
            out.append(_item("ntds_theft", "lead", t, f"an ntds.dit sits at {p}", line, path=p,
                             caveat="The live database can be kept on another drive.",
                             needs=["the database path this domain controller is set to use "
                                    "(NTDS\\Parameters, 'DSA Database file')"]))
        else:
            out.append(_item("ntds_theft", "finding", t, f"a copy of ntds.dit sits outside its own folder: {p}", line,
                             caveat="Legitimate use to rule out: a backup or install-from-media folder.", path=p))
    for e in ev.events:
        if e.get("event_id") != 5145 or not re.search(r"(?:^|\\)ntds\.dit$", str(e.get("target_file") or ""), re.I):
            continue
        who, src = _bare(e.get("user")), e.get("src_ip") or "an unrecorded address"
        m = re.search(r"AccessMask=(0x[0-9a-f]+)", str(e.get("properties") or ""), re.I)
        read = bool(m) and bool(int(m.group(1), 16) & 0x1)               # FILE_READ_DATA
        if m and not read:
            continue                                                    # attributes only: nothing was read
        kw = dict(account=who, source=src)
        text = f"access to {'read ' if read else ''}ntds.dit over a share on {ev.host} was checked for {who or 'an account'} from {src}"
        if read:
            out.append(_item("ntds_theft", "finding", e.get("ts", ""), text, [_cite(e, ev.host)], **kw,
                             caveat="The event is the access check, not the copy. Legitimate use to rule out: a backup product."))
        else:
            out.append(_item("ntds_theft", "lead", e.get("ts", ""), text, [_cite(e, ev.host)], **kw,
                             caveat="The record does not say what access was asked for.",
                             needs=["the event's access mask, or a copy of the file"]))
    return out


def _kerberoast(ev) -> list[dict]:
    tickets = []
    for e in ev.events:
        if e.get("event_id") != 4769 or not _security(e) or str(e.get("status") or "0x0").lower() != "0x0":
            continue
        svc, acct = _bare(e.get("target_info")), _bare(e.get("user"))
        if not svc or svc.endswith("$") or svc.lower() == "krbtgt" or not acct or acct.endswith("$"):
            continue                       # computer accounts have passwords nobody cracks
        enc = e.get("encryption_type")
        tickets.append({"e": e, "svc": svc.lower(), "name": svc, "acct": acct.lower(), "who": acct,
                        "src": e.get("src_ip") or "", "t": timeutil.parse(e.get("ts")),
                        "enc": hex(enc) if isinstance(enc, int) else str(enc or "").lower()})
    # a service that was already being given AES tickets supports AES: RC4 for it was asked for
    aes = defaultdict(list)
    for t in tickets:
        if t["enc"] in AES and t["t"]:
            aes[t["svc"]].append(t)
    commands = [r for r in _commands(ev) if re.search(_ROAST_TOOLS, r["low"]) and not r["script"]]
    by = defaultdict(list)
    for t in tickets:
        if t["enc"] in RC4 and t["t"]:
            by[(t["acct"], t["src"])].append(t)
    out = []
    for (acct, src), rows in sorted(by.items()):
        rows.sort(key=lambda t: (t["t"], t["svc"]))
        best: list[dict] = []
        lo = 0
        for hi in range(len(rows)):                     # the window naming the most services
            while (rows[hi]["t"] - rows[lo]["t"]).total_seconds() > ROAST_WINDOW:
                lo += 1
            win = rows[lo:hi + 1]
            if len({t["svc"] for t in win}) > len({t["svc"] for t in best}):
                best = win
        services = sorted({t["name"] for t in best}, key=str.lower)
        first, who = best[0]["e"], best[0]["who"]
        start = best[0]["t"]
        forced = [min(prior, key=lambda t: t["t"]) for svc in sorted({t["svc"] for t in best})
                  if (prior := [t for t in aes[svc] if t["t"] <= start])]
        most = len(forced) * 2 > len(services)
        # the same account's command, close to the burst (a script block does not name its user)
        tool = [r for r in commands if r["user"] in ("", acct)
                and (gap := timeutil.seconds_between(r["ts"], first.get("ts"))) is not None and abs(gap) <= TOOL_NEAR]
        broad = len(services) >= ROAST_SERVICES
        text = (f"{who}{' from ' + src if src else ''} was given RC4 tickets for {len(services)} service account(s) "
                f"within {ROAST_WINDOW // 60} minutes: {', '.join(services[:10])}")
        have, needs, support = [], [], []
        if broad:
            have.append(f"{len(services)} service accounts in one burst")
        else:
            needs.append(f"requests for at least {ROAST_SERVICES} service accounts within {ROAST_WINDOW // 60} "
                         "minutes from one account and address")
        if most:
            have.append(f"{len(forced)} of them were already being given AES tickets, so RC4 was asked for")
            support += [_cite(t["e"], ev.host) for t in forced[:3]]
        if tool:
            have.append("a command that lists or roasts service accounts is recorded within the hour")
            support += [r["cite"] for r in tool[:2]]
        if not most and not tool:
            needs.append("a sign that RC4 was asked for: most of these services given AES tickets before, "
                         "or the command that made the requests")
        level = "finding" if broad and (most or tool) else "lead"
        out.append(_item("kerberoasting", level, first.get("ts", ""), text, [_cite(t["e"], ev.host) for t in best[:5]],
                         support=support, account=who, source=src, services=services,
                         needs=needs if level == "lead" else [],
                         caveat=("; ".join(have) + "." if level == "finding" else
                                 "RC4 tickets are ordinary where a service account or an application supports nothing newer.")))
    return out


def _limits(ev) -> list[str]:
    """What this host, or this collection, could not have shown."""
    from . import coverage as _cov
    from .tools import _channel_state, _unread_note
    out = []
    role = (ev.host_meta or {}).get("domain_role")
    dc = role in (4, 5)
    if role is None:
        out.append("the package does not say whether this host is a domain controller, and only one records DCSync "
                   "and service tickets")
    elif not dc:
        out.append("this host is not a domain controller, so DCSync and Kerberoasting would not be recorded here")
    have = {e.get("event_id") for e in ev.events}
    ps = "Microsoft-Windows-PowerShell/Operational"
    want = [("Security", 4728, "adds to global groups"), ("Security", 4732, "adds to local groups"),
            ("Security", 4756, "adds to universal groups"), ("Security", 4688, "process creations"),
            (ps, 4104, "PowerShell script blocks"), ("Security", 5145, "files opened over shares")]
    if dc or role is None:
        want += [("Security", 4662, "directory replication requests"), ("Security", 4769, "Kerberos service tickets")]
    missing, silent = [], []
    for log, eid, what in want:
        state = _channel_state(ev, log, (eid,))
        if state == "unknown" and eid not in have:
            missing.append(f"{what} ({eid})")
        elif state not in ("read", "unknown"):
            out.append(_unread_note(state, f"the {log} log ({what})") or f"{what}: the {log} log is not on this host")
        elif eid not in have:
            silent.append(f"{what} ({eid})")
    if missing:
        out.append("not collected: " + ", ".join(missing))
    if silent:
        out.append("none recorded, which can also mean that the auditing was off: " + ", ".join(silent))
    for r in _cov.event_rows(ev):
        if r["capped"] and r["event_id"] in {eid for _, eid, _ in want}:
            out.append(f"event {r['event_id']} is complete only back to {r['complete_back_to']}; before that only the "
                       "first of each combination was kept")
    creations = [e for e in ev.events if e.get("event_id") == 4688]
    if creations and not any(e.get("cmdline") for e in creations):
        out.append("process creations carry no command lines (that auditing was off), so a command that copies the "
                   "database would not show")
    if not ev.filesystem:
        out.append("no file listing was collected, so a copy of ntds.dit on disk would not show")
    elif ev.method:
        out.append("the file listing covers a few user-writable folders, not the whole disk")
    if dc and ev.coverage:
        out.append("replication requests and tickets made by computer accounts are counted by the collector, not "
                   "kept, so a DCSync or roast run as a computer account would not show here")
    if dc:
        out.append("Kerberoasting with AES tickets is not covered by this rule")
    return out


def privilege_escalation(ev) -> dict:
    """Privilege escalation in Active Directory: accounts added to admin groups, DCSync from an account that is not a domain controller, theft of the NTDS database and Kerberoasting, each a finding or a lead with what it still needs."""
    items = _admin_adds(ev) + _dcsync(ev) + _ntds(ev) + _kerberoast(ev)
    items.sort(key=lambda i: timeutil.key(i["ts"]))
    findings = [i for i in items if i["level"] == "finding"]
    return {"count": len(items), "finding_count": len(findings), "items": items, "findings": findings,
            "leads": [i for i in items if i["level"] == "lead"], "limits": _limits(ev)}


def evidence_for(ev, technique: str) -> list[str]:
    """The ATT&CK evidence lines of one technique: findings only, never leads."""
    build = {"T1098.007": _admin_adds, "T1003.006": _dcsync, "T1003.003": _ntds, "T1558.003": _kerberoast}[technique]
    return [line for i in build(ev) if i["level"] == "finding" for line in i["evidence"]]
