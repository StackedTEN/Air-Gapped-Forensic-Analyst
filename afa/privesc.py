"""Privilege escalation in Active Directory, from the events v2.8 collects (v2.9).

Four questions, each answered from named records and graded in the open:

  finding  the records show the thing itself
  lead     the records fit it and also fit ordinary use; `needs` says what would settle it

  admin group add   4728 / 4732 / 4756 into a privileged group (by well-known SID or RID first).
                    The add is a fact. Whether it was approved is a question for the customer.
  DCSync            4662 by an account that is not a domain controller, asking for
                    DS-Replication-Get-Changes-All, the right that returns password hashes.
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

# commands that copy the domain database: (pattern, what it is, what a legitimate use looks like)
_NTDS_COMMANDS = [
    (r"\bntdsutil(?:\.exe)?\b.*\b(?:ifm|create\s+(?:sysvol\s+)?full)\b", "ntdsutil making an install-from-media copy",
     "an administrator preparing to promote another domain controller runs the same command"),
    (r"\besentutl(?:\.exe)?\b(?=.*\s[/-]y\b).*\bntds\.dit\b", "esentutl copying ntds.dit", "a backup script"),
    (r"\b(?:copy|xcopy|robocopy|cp|copy-item|move|7z|rar|makecab)(?:\.exe)?\b.*\bntds(?:\.dit\b|\\)",
     "a copy of the NTDS database files", "a backup product"),
    (r"harddiskvolumeshadowcopy\d+\\+windows\\+ntds", "the NTDS folder read out of a shadow copy", "a backup product"),
]
_SHADOW_COMMANDS = (r"\bvssadmin(?:\.exe)?\b.*\bcreate\s+shadow\b|\bdiskshadow(?:\.exe)?\b|"
                    r"\bshadowcopy\s+call\s+create\b|\bwin32_shadowcopy\b.*\bcreate\b")
_ROAST_TOOLS = r"\bkerberoast\b|invoke-kerberoast|getuserspns|\bsetspn(?:\.exe)?\b.*\s-q\s+\*/\*"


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


def _admin_adds(ev) -> list[dict]:
    from .tools import group_changes
    out = []
    for a in group_changes(ev)["privileged_adds"]:
        ref = f" [{a['ref']}]" if a["ref"] else ""
        where = f", a local group on {ev.host}," if a["scope"] == "local" and \
            (ev.host_meta or {}).get("domain_role") not in (4, 5) else ""
        out.append(_item(
            "admin_group_add", "finding", a["ts"],
            f"{a['member'] or 'an account'} was added to {a['group']}{where} by {a['by'] or 'an unrecorded account'}",
            [f"{a['ts']} {ev.host} event {a['event_id']}: {a['detail']}{ref} ({a['basis']})"],
            caveat="The add is recorded; whether it was approved is a question for the customer.",
            account=a["member"], by=a["by"], group=a["group"], scope=a["scope"]))
    return out


def _dcsync(ev) -> list[dict]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for e in ev.events:
        if e.get("event_id") != 4662 or not _security(e):
            continue
        acct = _bare(e.get("subject_user") or e.get("user"))
        # domain controllers replicate as their own computer accounts all day
        if not acct or acct.endswith("$") or acct.lower() in ("system", "local service", "network service"):
            continue
        if GET_CHANGES_ALL in (e.get("properties") or "").lower():
            groups[acct.lower()].append(e)
    logons = {str(e.get("logon_id")): e for e in ev.events if e.get("event_id") == 4624 and e.get("logon_id")}
    out = []
    for rows in groups.values():
        rows.sort(key=lambda e: timeutil.key(e.get("ts")))
        first = rows[0]
        acct = _bare(first.get("subject_user") or first.get("user"))
        # the same logon session, recorded by this domain controller, says where it came from
        logon = next((logons[str(e.get("subject_logon_id"))] for e in rows
                      if str(e.get("subject_logon_id")) in logons), None)
        came = (logon.get("src_host") or logon.get("src_ip") or "") if logon else ""
        evidence, support = [_cite(e, ev.host) for e in rows[:4]], [_cite(logon, ev.host)] if logon else []
        text = (f"{acct}, which is not a computer account, asked {ev.host} to replicate the directory's secrets "
                f"(DS-Replication-Get-Changes-All) {len(rows)} time(s)" + (f", over a logon from {came}" if came else ""))
        if acct.lower().startswith(("msol_", "aad_")):
            out.append(_item("dcsync", "lead", first.get("ts", ""), text, evidence, support=support, account=acct, source=came,
                             caveat="Microsoft Entra Connect's sync account is named like this and replicates in normal use.",
                             needs=["confirm the account is the sync account and that the logon came from the sync server"]))
        else:
            out.append(_item("dcsync", "finding", first.get("ts", ""), text, evidence, support=support, account=acct, source=came,
                             caveat="A product that was granted replication rights would look the same: ask what this "
                                    "account is for."))
    return out


def _ntds(ev) -> list[dict]:
    from .tools import _command_records, _prov
    out, seen = [], set()
    dc = (ev.host_meta or {}).get("domain_role") in (4, 5)
    for rec in _command_records(ev):
        low = (rec["text"] or "").lower()
        key = (rec["ts"], low[:200])
        if key in seen:
            continue
        hit = next(((w, c) for rx, w, c in _NTDS_COMMANDS if re.search(rx, low)), None)
        if hit and rec["event_id"] == 4104 and len(low) > LONG_SCRIPT:
            seen.add(key)
            out.append(_item("ntds_theft", "lead", rec["ts"], f"a long script logged on {ev.host} mentions {hit[0]}",
                             [_prov(rec)], caveat="A script library can contain a command it never runs.",
                             needs=["a process creation or a file showing that this part of the script ran"]))
        elif hit:
            seen.add(key)
            out.append(_item("ntds_theft", "finding", rec["ts"], f"{hit[0]} was run on {ev.host}", [_prov(rec)],
                             caveat=f"Legitimate use to rule out: {hit[1]}."))
        elif dc and re.search(_SHADOW_COMMANDS, low):
            seen.add(key)
            out.append(_item("ntds_theft", "lead", rec["ts"],
                             f"a shadow copy was created on {ev.host}, a domain controller", [_prov(rec)],
                             caveat="Backups create shadow copies too.",
                             needs=["a command or file showing ntds.dit copied out of it"]))
    own = re.compile(r"\\windows\\(?:ntds|system32|winsxs)\\", re.I)
    for f in ev.filesystem:
        p = f.get("path") or ""
        if re.search(r"(?:^|\\)ntds\.dit$", p, re.I) and not own.search(p):
            t = f.get("created") or f.get("modified") or ""
            out.append(_item("ntds_theft", "finding", t, f"a copy of ntds.dit sits outside its own folder: {p}",
                             [f"{t} {ev.host} filesystem.json: {p} ({f.get('size', '?')} bytes)"],
                             caveat="Legitimate use to rule out: a backup or install-from-media folder.", path=p))
    for e in ev.events:
        name = (e.get("target_file") or "").lower()
        if e.get("event_id") == 5145 and re.search(r"(?:^|\\)ntds\.dit$", name):
            who, src = _bare(e.get("user")), e.get("src_ip") or "an unrecorded address"
            out.append(_item("ntds_theft", "finding", e.get("ts", ""),
                             f"{who or 'an account'} opened ntds.dit over a share on {ev.host} from {src}",
                             [_cite(e, ev.host)], caveat="Legitimate use to rule out: a backup product.",
                             account=who, source=src))
    return out


def _kerberoast(ev) -> list[dict]:
    tickets = []
    for e in ev.events:
        if e.get("event_id") != 4769 or not _security(e) or (e.get("status") or "0x0").lower() != "0x0":
            continue
        svc, acct = _bare(e.get("target_info")), _bare(e.get("user"))
        if not svc or svc.endswith("$") or svc.lower() == "krbtgt" or not acct or acct.endswith("$"):
            continue                       # computer accounts have passwords nobody cracks
        tickets.append({"e": e, "svc": svc.lower(), "name": svc, "acct": acct.lower(), "who": acct,
                        "src": e.get("src_ip") or "", "enc": (e.get("encryption_type") or "").lower(),
                        "t": timeutil.parse(e.get("ts"))})
    # a service that is given AES tickets at other times supports AES: RC4 for it was asked for
    aes = defaultdict(list)
    for t in tickets:
        if t["enc"] in AES:
            aes[t["svc"]].append(t["e"])
    tool = _tool_records(ev)
    by = defaultdict(list)
    for t in tickets:
        if t["enc"] in RC4 and t["t"]:
            by[(t["acct"], t["src"])].append(t)
    out = []
    for (_a, src), rows in by.items():
        rows.sort(key=lambda t: t["t"])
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
        forced = sorted({t["name"] for t in best if t["svc"] in aes}, key=str.lower)
        broad = len(services) >= ROAST_SERVICES
        text = (f"{who}{' from ' + src if src else ''} was given RC4 tickets for {len(services)} service account(s) "
                f"within {ROAST_WINDOW // 60} minutes: {', '.join(services[:10])}")
        evidence = [_cite(t["e"], ev.host) for t in best[:5]]
        have, needs, support = [], [], []
        if broad:
            have.append(f"{len(services)} service accounts in one burst")
        else:
            needs.append(f"requests for at least {ROAST_SERVICES} service accounts within {ROAST_WINDOW // 60} "
                         "minutes from one account and address")
        if forced:
            have.append(f"{', '.join(forced[:5])} is given AES tickets at other times, so RC4 was asked for")
            support.append(_cite(aes[forced[0].lower()][0], ev.host))
        if tool:
            have.append("a command that lists or roasts service accounts was run on this host")
            support += tool[:2]
        if not forced and not tool:
            needs.append("a sign that RC4 was asked for: the same service given AES tickets at other times, "
                         "or the command that made the requests")
        level = "finding" if broad and (forced or tool) else "lead"
        out.append(_item("kerberoasting", level, first.get("ts", ""), text, evidence, support=support, account=who,
                         source=src, services=services, needs=needs if level == "lead" else [],
                         caveat=("; ".join(have) + "." if level == "finding" else
                                 "RC4 tickets are ordinary where a service account or an application supports nothing newer.")))
    return out


def _tool_records(ev) -> list[str]:
    from .tools import _command_records, _prov
    return [_prov(r) for r in _command_records(ev)
            if re.search(_ROAST_TOOLS, (r["text"] or "").lower())
            and not (r["event_id"] == 4104 and len(r["text"]) > LONG_SCRIPT)]


def privilege_escalation(ev) -> dict:
    """Privilege escalation in Active Directory: accounts added to admin groups, DCSync from an account that is not a domain controller, theft of the NTDS database and Kerberoasting, each a finding or a lead with what it still needs."""
    from .tools import _channel_state, _unread_note
    items = _admin_adds(ev) + _dcsync(ev) + _ntds(ev) + _kerberoast(ev)
    items.sort(key=lambda i: timeutil.key(i["ts"]))
    findings = [i for i in items if i["level"] == "finding"]
    dc = (ev.host_meta or {}).get("domain_role") in (4, 5)
    limits = []
    for ids, what in (((4728, 4732, 4756), "group membership changes"), ((4662,), "directory replication requests"),
                      ((4769,), "Kerberos service tickets"), ((4688,), "process creations")):
        state = _channel_state(ev, "Security", ids)
        if state == "unknown":
            limits.append(f"{what} were not collected")
        elif state != "read":
            limits.append(_unread_note(state, f"the Security log ({what})") or f"{what}: the log is not on this host")
        elif 4662 in ids and dc and not any(e.get("event_id") == 4662 for e in ev.events):
            limits.append("no directory access event (4662) was recorded: they need Directory Service Access "
                          "auditing, so a quiet DCSync result says little")
    if dc:
        limits.append("replication requests and tickets made by computer accounts are counted by the collector, not "
                      "kept, so a DCSync or roast run as a computer account would not show here")
        limits.append("Kerberoasting with AES tickets is not covered by this rule")
    return {"count": len(items), "finding_count": len(findings), "items": items, "findings": findings,
            "leads": [i for i in items if i["level"] == "lead"], "limits": limits}


def evidence_for(ev, technique: str) -> list[str]:
    """The ATT&CK evidence lines of one technique: findings only, never leads."""
    return [line for i in privilege_escalation(ev)["findings"] if i["technique"] == technique for line in i["evidence"]]
