"""The readout for the people who decide, and the report (v3.1), as blocks for afa/document.py.

Both are put together from the findings register, the advice, the block list and what was asked of the customer.
No sentence here says more than its finding. What is certain, what is not and what was never collected stand
in the readout as well as in the report. The report is a draft until a person has looked at every finding.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from . import timeutil
from .advice import AFTER, BEFORE, TOGETHER
from .register import read
from .register import verify as verify_chain
from .rootcause import build_reconstruction
from .vpn import zone_of

SURE = {"high": "recorded, and other records agree or show the act itself", "medium": "recorded, with a question left open", "low": "not certain"}
SHOWN = 12              # records of one finding in the report. It says how many more there are
SHORT = {"high": "sure", "medium": "recorded", "low": "not certain"}
# what belongs in a readout for people who decide. Everything else is in the report
_KEY_KINDS = {"entry", "foothold", "hop", "admin_group_add", "dcsync", "ntds_theft", "kerberoasting", "staging", "transfer", "encryption", "esxi_prepared", "esxi_snapshots"}
_KEY_TECHNIQUES = {"T1070.001", "T1136.001", "T1490", "T1003.001", "T1562.001", "T1505.003", "T1052.001"}


def _clock(zone: str):
    """(function that writes a time, the zone's name)"""
    z = zone_of(zone) if zone else None

    def show(ts: str) -> str:
        t = timeutil.parse(ts) if ts else None
        if t is None:
            return "no time recorded"
        return (t.astimezone(z) if z else t.astimezone(timezone.utc)).strftime("%Y-%m-%d %H:%M")
    return show, zone if z else "UTC"


def _live(reg: dict, level: str) -> list[dict]:
    return [f for f in reg["items"] if f["level"] == level and not f["set_aside"]]


def _names(xs: list[str], most: int = 8) -> str:
    return ", ".join(xs[:most]) + (f" and {len(xs) - most} more" if len(xs) > most else "")


def summary(case, reg: dict) -> list[str]:
    """What happened, in a few sentences, each from a finding or from the lack of one."""
    camp, found = case.campaign, _live(reg, "finding")
    by = lambda *k: [f for f in found if f["kind"] in k]
    tech = lambda *t: [f for f in found if set(f["techniques"]) & set(t)]
    out = []
    entry = next(iter(by("entry")), None)
    n = len(case.evidence)
    if not _broken_in(case, reg):
        out.append(f"The records do not establish a break-in. That does not prove the {n} host(s) clean: it covers only what was collected.")
        out += [f"This stands out and needs an explanation: {f['plain']}." for f in found[:6]]
        if len(found) > 6:
            out.append(f"{len(found) - 6} more finding(s) are in the report.")
        if leads := _live(reg, "lead"):
            out.append(f"{len(leads)} lead(s) still have to be looked at.")
        return out
    if entry:
        out.append(entry["plain"] + ". " + ("The confidence in this is high." if camp["confidence"] == "high" else f"This is not certain yet: the confidence is {camp['confidence']}."))
    else:
        out.append("Where it began is not known.")
    hops = by("hop")
    if hops:
        reached = list(dict.fromkeys(f["dest"] for f in hops))
        out.append(("From there the" if entry else "The") + f" attacker reached {_names(reached)}, with the account(s) {_names(list(dict.fromkeys(f['account'] for f in hops)))}.")
    if f := by("dcsync") + tech("T1003.003"):
        out.append(f"The records on {_names(sorted({h for x in f for h in x['hosts']}))} show that the passwords of the whole domain were asked for or copied. They have to be treated as known.")
    if f := by("transfer"):
        out.append(f"A command to send data out was run on {_names(sorted({h for x in f for h in x['hosts']}))}. What arrived, and how much, these records do not show.")
    elif any(f["kind"] in ("transfer", "volume") for f in _live(reg, "lead")):
        out.append("Whether data was sent out is open: there are records that could show it, and they still have to be checked.")
    else:
        out.append("No record shows data being sent out. That is not proof that none was.")
    if f := by("encryption"):
        out.append(f"Files were encrypted on {_names(sorted({h for x in f for h in x['hosts']}))}.")
    if f := by("esxi_prepared"):
        out.append(f"On {_names(sorted({h for x in f for h in x['hosts']}))}, many virtual machines were stopped from the host's command line.")
    if f := tech("T1070.001"):
        out.append(f"An event log was cleared on {_names(sorted({h for x in f for h in x['hosts']}))}, so part of the story there may be missing.")
    return out


def _broken_in(case, reg: dict) -> bool:
    """Is there a machine whose records say more than that something stands out?"""
    word = {h["host"]: h["verdict"] for h in case.campaign["hosts"]}
    return any(f["kind"] in ("entry", "foothold", "hop", "encryption", "transfer", "dcsync", "ntds_theft", "esxi_prepared") or any(word.get(h) in ("confirmed", "likely") for h in f["hosts"]) for f in _live(reg, "finding"))


def checks(folder, reg: dict, requests: dict | None = None, rehash: bool = False) -> tuple[list[str], dict]:
    """What is wrong with the lists of this case, for the readout and the report alike, and the evidence register's own check."""
    path = Path(folder) / "evidence-register.jsonl" if folder else None
    chain = verify_chain(path, rehash=rehash) if path and path.exists() else {"ok": True, "chain_problems": [], "files_changed": [], "files_missing": []}
    return [*chain["chain_problems"], *[f"changed after it arrived: {p}" for p in chain["files_changed"]], *[f"not in its place, so it could not be hashed again: {p}" for p in chain["files_missing"]],
            *reg["problems"], *(requests or {}).get("problems", [])], chain


def _key(reg: dict) -> list[dict]:
    return [f for f in _live(reg, "finding") if f["ts"] and (f["kind"] in _KEY_KINDS or set(f["techniques"]) & _KEY_TECHNIQUES)]


def _open_points(case, reg: dict, requests: dict | None, scope: dict | None) -> list[str]:
    camp, out = case.campaign, []
    if camp["confidence"] != "high" and _broken_in(case, reg):
        out.append(f"How it began: the confidence is {camp['confidence']}.")
    if camp.get("rejected"):
        out.append(f"{len(camp['rejected'])} collection(s) failed the check of their hashes and were not used.")
    if leads := _live(reg, "lead"):
        out.append(f"{len(leads)} record(s) may belong to the attack or to everyday work. Each still needs an answer.")
    if requests:
        waiting = [r for r in requests["items"] if r["state"] in ("open", "asked", "part")]
        gone = [r for r in requests["items"] if r["state"] == "unavailable"]
        if waiting:
            out.append(f"We still wait for {len(waiting)} thing(s): {'; '.join(r['what'] for r in waiting[:4])}" + ("; and more." if len(waiting) > 4 else "."))
        out += [f"Not to be had: {r['what']} ({r['history'][-1]['note']})." for r in gone]
    if scope and (scope["answers"].get("cloud") or {}).get("value") != "no":
        out.append("The cloud directory's sign-ins (such as Microsoft 365) are not covered by this analysis.")
    return out


def readout_blocks(case, reg: dict, advice: dict, requests: dict | None = None, scope: dict | None = None, zone: str = "", made: str = "") -> list[tuple]:
    """A few pages for the people who decide: what happened, what is open, what to decide."""
    show, name = _clock(zone)
    out: list[tuple] = [("title", f"Where we stand, case {_number(case, scope)}"), ("small", f"As of {made or _now()} UTC, from the records of {len(case.evidence)} host(s). Times below are in {name}.")]
    out += [("h1", "In short")] + [("p", s) for s in summary(case, reg)]
    key = _key(reg)
    if key:
        out += [("h1", "What happened, in order"), ("table", ["When", "What", "How sure", "No."], [[show(f["ts"]), f["plain"] + ".", SHORT[f["confidence"]], f["id"]] for f in key], [4, 11, 3, 4]),
                ("small", "\"Sure\" means that other records agree, or that a record shows the act itself. \"Recorded\" means that it stands in the records and a question is left open. The numbers lead to the records in the report.")]
    more = len(_live(reg, "finding")) - len(key)
    if more > 0:
        out.append(("p", f"{more} more finding(s) of a technical kind, or without a time, are in the report."))
    out += [("h1", "What we do not know yet")] + ([("li", x) for x in _open_points(case, reg, requests, scope)] or [("p", "No question is open in the records. Hosts that were not collected are not covered.")])
    now = [s for s in advice["steps"] if s["when"] == TOGETHER]
    if now:
        out += [("h1", "What to decide now"), ("p", "These belong together. Done one by one, they warn the attacker.")] + [("num", s["do"] + ".", i) for i, s in enumerate(now, 1)]
    later = [s for s in advice["steps"] if s["when"] == BEFORE]
    middle = [s for s in advice["steps"] if s["when"] == AFTER]
    if middle:
        out += [("h2", "After the evidence is saved")] + [("li", s["do"] + ".") for s in middle]
    if later:
        out += [("h2", "Before anything is restored")] + [("li", s["do"] + ".") for s in later]
    if not advice["steps"]:
        out += [("h1", "What to decide now"), ("p", " ".join(advice["notes"]))]
    return out


def _number(case, scope: dict | None) -> str:
    return (scope or {}).get("case_id") or case.campaign["case_id"]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")


def draft(reg: dict, problems: list[str]) -> str:
    """What the readout and the report say of their own state, on every page. '' only when every finding was reviewed, every list is whole and a person has signed the case as it is now."""
    if problems:
        return "DRAFT: a check of this case's lists or files failed. The report says which."
    if reg["to_review"]:
        return f"DRAFT: {reg['to_review']} of {reg['count']} finding(s) and leads not reviewed yet"
    return "" if reg["signed"] else "DRAFT: nobody has signed off the case as it is now"


def report_blocks(case, reg: dict, advice: dict, blocks: dict, folder=None, requests: dict | None = None, scope: dict | None = None, zone: str = "", made: str = "", rehash: bool = False) -> tuple[list[tuple], str]:
    """The whole report and its banner."""
    from . import __version__
    show, name = _clock(zone)
    camp, made = case.campaign, made or _now()
    arrived = read(Path(folder) / "evidence-register.jsonl") if folder else []
    problems, chain = checks(folder, reg, requests, rehash)
    customer = (scope or {}).get("customer", "")
    found, leads = _live(reg, "finding"), _live(reg, "lead")
    out: list[tuple] = [("title", f"Incident report, case {_number(case, scope)}"),
                        ("p", (f"For {customer}. " if customer else "") + f"As of {made} UTC. Times are in {name}, unless a line quotes a record: records are in UTC."),
                        ("h1", "1. Summary"), *[("p", s) for s in summary(case, reg)],
                        ("p", f"The report rests on {len(case.evidence)} host(s), {len(found)} finding(s) and {len(leads)} open lead(s). A finding is something that the records show. A lead also fits everyday work, and is no accusation."),
                        ("h1", "2. What happened, in order")]
    key = _key(reg)
    out.append(("table", ["When", "What", "How sure", "No."], [[show(f["ts"]), f["plain"] + ".", SHORT[f["confidence"]], f["id"]] for f in key], [4, 11, 3, 4]) if key else ("p", "No finding with a time stands."))
    out += [("h1", "3. What is not known")] + ([("li", x) for x in _open_points(case, reg, requests, scope)] or [("p", "No question is open in the records that were collected.")])
    out.append(("p", "Hosts that nobody collected are not covered, and what a log no longer held is not shown to be absent. Section 8 has the gaps of every host."))

    out += [("h1", "4. Findings"), ("small", "Confidence: " + "; ".join(f"{k} = {v}" for k, v in SURE.items()) + ". It follows fixed rules. A reviewer's decision stands beside a finding and does not change it.")]
    for f in found:
        out += [("h2", f"{f['id']}  {f['plain'][:1].upper()}{f['plain'][1:]}"), ("p", f["statement"] + "."),
                ("small", f"{show(f['ts'])}  |  {', '.join(f['hosts'])}  |  confidence: {f['confidence']} ({f['because'].rstrip('.')})" + (f"  |  MITRE ATT&CK {', '.join(f['techniques'])}" if f["techniques"] else "")),
                *([("p", f"What speaks against it, or is left open: {f['caveat']}")] if f["caveat"] else []), *[("code", e) for e in f["evidence"][:SHOWN]], *([("small", f"{f['records'] - SHOWN} more record(s) belong to it: afa engage findings --show {f['id']}")] if f["records"] > SHOWN else []), ("small", _reviewed(f))]
    if not found:
        out.append(("p", "None."))
    out.append(("h1", "5. Leads: to be settled"))
    out.append(("table", ["No.", "What the records show", "What would settle it", "Reviewed"], [[f["id"], f"{show(f['ts'])}  {f['statement']}. {f['caveat']}\n{f['evidence'][0] if f['evidence'] else ''}", "; ".join(f["needs"]), _reviewed(f)] for f in leads], [4, 11, 6, 4]) if leads else ("p", "None."))
    out.append(("small", reg["not_here"]))
    aside = [f for f in reg["items"] if f["set_aside"]]
    if aside:
        out += [("h2", "False positives, set aside after a review"), ("table", ["No.", "What it was", "Why it was set aside"], [[f["id"], f["statement"], f"{f['review']['reason']} ({f['review']['by']}, {f['review']['at']})"] for f in aside], [3, 9, 8])]
    if reg["gone"]:
        out += [("h2", "Reviewed, and no longer in the analysis"), ("table", ["No.", "What it was", "Decision"], [[g["id"], g["statement"], f"{g['decision']} by {g['by']}, {g['at']}"] for g in reg["gone"]], [3, 11, 6])]

    out += [("h1", "6. Response actions"), ("p", advice["note"])]
    for when in (TOGETHER, AFTER, BEFORE):
        steps = [s for s in advice["steps"] if s["when"] == when]
        if steps:
            out.append(("h2", when))
            for s in steps:
                out += [("num", f"{s['do']}. {s['why']}", s["n"]), ("small", f"{s['phase']}. " + (f"Take care: {s['care']} " if s["care"] else "") + (f"Source: {s['source']} " if s["source"] else "") + f"Rests on {_names(s['findings'], 12)}."), *[("code", d) for d in s["details"]]]
    out += [("p", n) for n in advice["notes"]]

    out += [("h1", "7. Indicators"), ("p", blocks["limit"])]
    for title, rows, extra in (("IOC blocklist", blocks["block"], ""), ("Hold for review", blocks["hold"], "Held because"), ("Hunt-only IOCs: search, do not block", blocks["search"], "")):
        if rows:
            out += [("h2", title), ("table", ["Kind", "Value", extra or "Findings"], [[x["type"], x["value"], "; ".join(x["held"]) if extra else _names(x["findings"], 6)] for x in rows], [3, 11, 7])]

    out += [("h1", "8. What was collected, and what it does not reach")]
    for h in camp["hosts"]:
        gaps = list(dict.fromkeys(build_reconstruction(case.evidence[h["host"]])["gaps"]))
        out += [("h2", h["host"]), ("p", h["clock_text"])] + [("li", g) for g in gaps]
    out += [("h2", "For the whole case")] + [("li", n) for n in camp["notes"]] if camp["notes"] else []

    out += [("h1", "9. Evidence and method"), ("p", f"The Air-Gapped Forensic Analyst {__version__} read the collections below, offline. Every collection carries a list of the SHA-256 of its files, and each was checked against it before anything was read. "
             "The findings come from fixed rules. No language model wrote or judged anything in this report."), ("p", f"Signed off by {reg['signed']['by']} on {reg['signed']['at']}." + (f" {reg['signed']['reason']}" if reg["signed"]["reason"] else "") if reg["signed"] else "Nobody has signed off the case as it is now.")]
    if camp["case_id"] != _number(case, scope):
        out.append(("note", f"The collections were made under the number {camp['case_id']}, and this report is for {_number(case, scope)}."))
    rows = []
    for h, m, custody in [(h, x["manifest"], x["custody"]) for h in camp["hosts"] for x in h["collections"] or [h]]:
        c = m.get("collection") or {}
        rows.append([h["host"], f"{m.get('collected_at', '')}\nby {m.get('operator', '?')}, {c.get('method') or 'method not recorded'}", f"collector {m.get('collector_version', '?')}\n{m.get('collector_sha256') or 'its hash was not recorded'}", f"{sum(x['ok'] for x in custody['files'])} of {len(custody['files'])} files match"])
    out.append(("table", ["Host", "Collected (UTC)", "With", "Check"], rows, [3, 5, 8, 4]))
    if camp.get("rejected"):
        out.append(("table", ["Collection that was refused", "Why"], [[str(r["package"]), r["reason"]] for r in camp["rejected"]], [1, 1]))
    other = [f for s in ("vpn",) for f in (camp.get(s) or {}).get("files", [])] + [f for s in ("esxi", "linux", "vcenter") for h in (camp.get(s) or {}).get("hosts", []) for f in h.get("files", [])] + [f for ev in case.evidence.values() for f in (getattr(ev, "memory", None) or {}).get("files", [])]
    if other:
        out += [("h2", "Other logs that were read"), ("table", ["File", "SHA-256"], [[f["name"], f["sha256"]] for f in other], [2, 3])]
    out += [("h2", "Checking a line by hand"), ("p", "A line that ends in [Security.evtx #51213] names one record in one file of the collection. This shows it again:"),
            ("code", "Get-WinEvent -Path '.\\evtx\\Security.evtx' -FilterXPath '*[System[EventRecordID=51213]]'"), ("p", "Where a line says \"log\" and not a file, the raw log was not collected, and the number leads to the record on the host as long as its log still has it.")]
    if folder:
        out += [("h2", "Files that arrived"), ("p", (f"{len(arrived)} file(s) were hashed on arrival. " + ("The register is whole" if chain["ok"] else "The register FAILS its check") + (", and every file that is still in its place was hashed again." if rehash else ". The files were not hashed again for this report.")
                 + f" The register ends with entry {arrived[-1]['entry_sha256']}: a register that ends otherwise is not the one of this report.") if arrived else "No file was entered in the evidence register.")]
        if arrived:
            out.append(("table", ["No.", "File", "From", "SHA-256"], [[str(e["seq"]), e["file"], f"{e.get('received_from') or 'sender not recorded'}\n{e['recorded_at']}", e["sha256"]] for e in arrived], [2, 6, 5, 9]))
        if reg["last_entry"]:
            out.append(("p", f"The list of reviews ends with entry {reg['last_entry']}."))
    if problems:
        out.append(("note", "These checks failed: " + "; ".join(problems)))
    if requests and requests["items"]:
        out += [("h2", "What was asked for"), ("table", ["No.", "What", "State"], [[r["id"], r["what"], r["state_text"] + (f": {r['history'][-1]['note']}" if r["state"] == "unavailable" else "")] for r in requests["items"]], [2, 12, 6])]
    return out, draft(reg, problems)


def _reviewed(f: dict) -> str:
    r = f["review"]
    return "Not reviewed yet." if not r else f"Review: {f['status']}, {r['at']}" + (f". {r['reason']}" if r["reason"] else "") + "."
