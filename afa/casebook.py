"""The findings register (v3.1): every finding of a case, its evidence, how sure it is, and who looked at it.

The findings come from the analysis alone. A reviewer adds a decision beside a finding and never changes it: a
lead that a person confirmed is still shown as a lead, with that person's name and reason. A review holds for the
finding as it was. When a later collection changes the finding, the review is shown as given for an older version.
A finding that was set aside is kept, with the reason, and gives no advice.

  level       "finding" (the records show the thing itself) or "lead" (they also fit ordinary use), as the rules gave it
  confidence  by fixed rules, with the reason in words: never a number
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import timeutil
from .engagement import append
from .exfil import staging_exfiltration
from .lsass import lsass_dump
from .privesc import privilege_escalation
from .procmem import process_memory
from .ransom import encryption_activity
from .register import read
from .register import verify as verify_chain
from .rootcause import build_reconstruction

DECISIONS = {"confirmed": "confirmed", "dismissed": "set aside", "open": "needs more work"}
SHOWN = 12              # evidence lines kept for each finding; the campaign report has all of them

# what a technique means for somebody who does not know the names. Only what its rule shows, never what usually follows
PLAIN = {
    "T1003": "a command that takes passwords out of Windows was run", "T1003.001": "a program that is not one of the usual ones opened the part of Windows that holds passwords (LSASS)",
    "T1003.003": "the domain's password database was copied, or a command to copy it was run", "T1003.006": "a user account asked for the passwords of the whole domain",
    "T1006": "a program read the disk directly, past the file system", "T1014": "an unsigned driver was loaded", "T1021.001": "the attacker moved to another machine with Remote Desktop",
    "T1021.002": "a program was started from another machine over Windows file sharing", "T1021.003": "a program was started from another machine through Windows components (DCOM)", "T1021.006": "commands were run from another machine with PowerShell remoting",
    "T1027": "commands were hidden or encoded", "T1036.005": "a program carried the name of a part of Windows but lay in another folder", "T1047": "Windows' own management interface was used to run commands",
    "T1048": "a command was run that sends data out with a transfer tool", "T1052.001": "a USB storage device was used", "T1053.005": "a scheduled task was set up that starts a program", "T1055": "a program placed code in another program",
    "T1055.012": "a running program was replaced by another one", "T1059.001": "PowerShell was used in a way that stands out", "T1059.003": "the command prompt was used in a way that stands out",
    "T1070": "traces were removed", "T1070.001": "a Windows event log was cleared", "T1070.004": "a program file was deleted", "T1070.006": "a file's dates were changed", "T1071.001": "programs were connected to an outside address that counts as the attacker's",
    "T1071.004": "a program asked for the name of a site that counts as the attacker's", "T1078.002": "a domain account was used to move between machines", "T1078.003": "a local account was used to move between machines",
    "T1098.007": "an account was made an administrator", "T1105": "a program was fetched from outside", "T1127.001": "a developer tool that is part of Windows was used to run code", "T1136.001": "a new user account was created",
    "T1140": "a hidden command was decoded", "T1204.002": "a program from a place where users can write was run", "T1218": "a program that is part of Windows was used to run other code", "T1486": "files were encrypted", "T1489": "servers were stopped", "T1490": "copies that data could be restored from were removed, or a command for it was run",
    "T1505.003": "a web server started a command, as a hidden web page of an attacker does", "T1543.003": "a service was set up that starts a program", "T1546.003": "a hidden Windows subscription was set up that starts a program", "T1547.001": "a program was set to start with Windows",
    "T1558.003": "tickets of service accounts were requested in bulk, which lets their passwords be guessed", "T1560.001": "a command was run that packs data into an archive", "T1562.001": "a protection was switched off or changed", "T1564.004": "a file was hidden inside another one",
    "T1566.001": "an attachment in a mail or document started a program", "T1567": "a command was run that sends data to a web service", "T1567.002": "a command was run that sends data to a cloud storage", "T1569.002": "a service was used to run a program", "T1574.002": "a program was made to load a foreign library",
}


def _id(*key) -> str:
    return "F-" + hashlib.sha256("|".join(str(k) for k in key).lower().encode("utf-8")).hexdigest()[:8].upper()


def _digest(f: dict) -> str:
    body = {k: f[k] for k in ("level", "confidence", "statement", "hosts", "evidence", "techniques", "needs", "caveat")}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest().upper()


def plain(tid: str, name: str = "") -> str:
    return PLAIN.get(tid) or PLAIN.get(tid.split(".")[0]) or (name.split(":")[-1].strip() if name else tid)


def find_all(case) -> list[dict]:
    """Every finding and lead of the case, each once, in the order of time (undated ones last)."""
    camp = case.campaign
    out: dict[str, dict] = {}

    def add(key: tuple, kind: str, level: str, statement: str, simple: str, hosts: list[str], evidence: list[str], ts: str = "", techniques: list[str] = (), confidence: str = "",
            because: str = "", caveat: str = "", needs: list[str] = (), **more) -> None:
        fid = _id(kind, *key)
        while fid in out:                           # two of one kind on one record: both are kept
            if out[fid]["_key"] == (kind, *key) and out[fid]["statement"] == statement.strip().rstrip("."):
                return
            fid += "X"
        if level == "lead":
            confidence, because = "low", "The records also fit ordinary use."
        out[fid] = {"id": fid, "kind": kind, "level": level, "ts": ts or "", "statement": statement.strip().rstrip("."), "plain": simple.strip().rstrip("."), "hosts": list(hosts), "techniques": [t for t in techniques if t],
                    "evidence": list(dict.fromkeys(str(e) for e in evidence if e))[:SHOWN], "confidence": confidence, "because": because, "caveat": caveat, "needs": list(needs), "_key": (kind, *key), **more}

    # how it began
    views = {h["host"]: h for h in camp["hosts"]}
    entry = views.get(camp.get("entry_host") or "", {})
    if entry and entry.get("compromised"):
        sure = entry["verdict"] in ("confirmed", "likely")
        chain = build_reconstruction(case.evidence[entry["host"]])["chain"]
        add(("entry",), "entry", "finding" if sure else "lead", camp["root_cause"], f"The earliest activity that was found is on {entry['host']}", [entry["host"]], [e for s in chain[:2] for e in s["evidence"]],
            camp.get("entry_ts", ""), (), camp["confidence"], "As the analysis gives it for the start of the case. What was not collected is listed with the gaps.",
            needs=[] if sure else ["what the program is that ran there"])
    for host in camp.get("other_footholds", []):
        h = views[host]
        sure = h["verdict"] in ("confirmed", "likely")
        add((host,), "foothold", "finding" if sure else "lead", f"{host} shows malicious activity, and no record shows how it was reached. {h['root_cause']}", f"{host} was hit as well, and it is not known how it was reached", [host],
            [e for s in build_reconstruction(case.evidence[host])["chain"][:2] for e in s["evidence"]], h.get("attack_start", ""), (), "medium", "The activity is recorded. The way in is not.", needs=[] if sure else ["what the program is that ran there"])

    # each step from machine to machine
    covered: dict[str, set] = {}
    where: dict[tuple, str] = {}
    for s in camp["pivot_chain"]:
        if s["kind"] != "pivot":
            continue
        both = [c for c in s.get("corroboration", []) if c["kind"] != "valid_account"]
        ids = [*s.get("techniques", []), (s.get("account_scope") or {}).get("id", "")]
        unsure = bool(s.get("order_uncertain"))
        add((s["from"], s["to"], s["account"], s.get("logon_type", "")), "hop", "finding", f"{s['from']} -> {s['to']} as {s['account']}" + (f" by {s['method']}" if s.get("method") else ", by a way that was not recorded"),
            f"The attacker went from {s['from']} to {s['to']} with the account {s['account']}", [s["from"], s["to"]], [s["evidence"], *[c["evidence"] for c in both]], s["ts"], ids,
            "high" if both and not unsure else "medium", ("The logon was successful, and other records of it agree." if both else "The logon was successful. Nothing else about it was recorded.") + (" The two clocks are too close to settle which came first." if unsure else ""),
            account=s["account"], source=s["from"], dest=s["to"])
        fid = _id("hop", s["from"], s["to"], s["account"], s.get("logon_type", ""))
        for t in ids:
            if t:
                covered.setdefault(t, set()).add(s["to"])
                where.setdefault((t, s["to"]), fid)

    # what the rules found on each host
    def rule(host: str, i: dict, group: str) -> None:
        tid = i.get("technique", "")
        add((host, i["evidence"][0] if i["evidence"] else i["statement"]), i["kind"], i["level"], i["statement"], f"On {host}, {plain(tid)}" if tid else i["statement"], [host], [*i["evidence"], *i.get("support", [])], i.get("ts", ""), [tid],
            "medium" if i.get("caveat") else "high", "The records show the act itself." + (" What it does not settle stands beside it." if i.get("caveat") else ""), i.get("caveat", ""), i.get("needs", []), group=group,
            **{k: i[k] for k in ("account", "by", "path", "remote", "services") if k in i})
        if tid:
            covered.setdefault(tid, set()).add(host)
            where.setdefault((tid, host), _id(i["kind"], host, i["evidence"][0] if i["evidence"] else i["statement"]))

    risk: dict[str, list] = {}
    for host, ev in sorted(case.evidence.items()):
        esc, exf, enc, lsa, mem = privilege_escalation(ev), staging_exfiltration(ev), encryption_activity(ev), lsass_dump(ev), process_memory(ev)
        for group, items in (("escalation", esc["items"]), ("exfiltration", exf["items"]), ("encryption", enc["items"]), ("lsass", lsa["items"]), ("memory", mem.get("items", []))):
            for i in items:
                rule(host, i, group)
        if lsa["reset"] and lsa["accounts_at_risk"]:
            risk[host] = [a["account"] for a in lsa["accounts_at_risk"]]
    for f in out.values():
        if f["kind"] and f.get("group") == "lsass" and f["level"] == "finding" and f["hosts"][0] in risk:
            f["at_risk"] = risk[f["hosts"][0]]
    for section in ("esxi", "linux", "vcenter"):
        for h in (camp.get(section) or {}).get("hosts", []):
            for i in [*h.get("findings", []), *h.get("leads", [])]:
                rule(h["host"], i, section)

    # every technique that has evidence and is not one of the above already
    for t in camp["attack"]["techniques"]:
        done = covered.get(t["id"], set())
        left = [h for h in t["hosts"] if h not in done]
        for h in done:                              # its other records go to the finding that has it
            f = out.get(where.get((t["id"], h), ""))
            if f:
                f["evidence"] = list(dict.fromkeys([*f["evidence"], *[e for e in t["evidence"] if e.startswith(f"[{h}]") and not any(e.endswith(x) for x in f["evidence"])]]))[:SHOWN]
        if left:
            rows = [e for e in t["evidence"] if any(e.startswith(f"[{h}]") for h in left)] or t["evidence"]
            add((t["id"],), "technique", "finding", f"{t['name']} on {', '.join(left)}", f"On {', '.join(left)}, {plain(t['id'], t['name'])}", left, rows, t["first_seen"] if len(left) == len(t["hosts"]) else timeutil.earliest([x for e in rows for x, _ in timeutil.find_all(e)]), [t["id"]],
                "medium", "A rule matched these records. Each can be looked up.")
    # a compromised host used an account against another one, and nothing there answers it
    for x in camp.get("unconfirmed_lateral", []):
        if x.get("source_compromised"):
            add((x["source"], x["dest"], x["account"]), "attempt", "lead", f"{x['source']} used credentials for {x['account']} against {x['dest']}, and {x['dest']} has no record of a logon", f"From {x['source']}, the account {x['account']} was tried against {x['dest']}",
                [x["source"], x["dest"]], [x["evidence"]], x["ts"], (), caveat=x.get("reason", ""), needs=[f"other logs of {x['dest']} or of the network for that time"], account=x["account"])
    for f in out.values():
        del f["_key"]
        f["digest"] = _digest(f)
    return sorted(out.values(), key=lambda f: (not f["ts"], timeutil.key(f["ts"]), f["id"]))


def review(folder, findings: list[dict], fid: str, decision: str, by: str, reason: str = "") -> dict:
    """Record what a person decided about one finding, as it stands now."""
    f = next((x for x in findings if x["id"].lower() == fid.lower()), None)
    if not f:
        raise ValueError(f"no such finding: {fid}")
    if decision not in DECISIONS:
        raise ValueError(f"no such decision: {decision}. There are {', '.join(DECISIONS)}")
    if not by.strip():
        raise ValueError("a review needs the name of the person who did it (--by)")
    if decision != "confirmed" and not reason.strip() or f["level"] == "lead" and not reason.strip():
        raise ValueError("say why (--reason): it stands in the report beside the finding")
    return append(Path(folder) / "reviews.jsonl", [{"finding": f["id"], "decision": decision, "by": by.strip(), "reason": " ".join(reason.split()), "digest": f["digest"], "statement": f["statement"]}])[0]


def register_of(case, folder=None) -> dict:
    """The findings with what people decided about them. Without a folder, nobody has."""
    items = find_all(case)
    path = Path(folder) / "reviews.jsonl" if folder else None
    rows = read(path) if path else []
    problems = verify_chain(path)["chain_problems"] if rows else []
    last: dict[str, dict] = {}
    for r in rows:
        last[r["finding"]] = r
    for f in items:
        r = last.pop(f["id"], None)
        f["review"] = {k: r[k] for k in ("decision", "by", "at", "reason")} if r else {}
        f["stale"] = bool(r) and r["digest"] != f["digest"]
        f["status"] = ("not reviewed" if not r else DECISIONS[r["decision"]] + f" by {r['by']}" + (", for an older version of it" if f["stale"] else ""))
        # a decision about an older version does not take a finding out of the report
        f["set_aside"] = bool(r) and r["decision"] == "dismissed" and not f["stale"]
    live = [f for f in items if not f["set_aside"]]
    return {"case_id": case.campaign["case_id"], "count": len(items), "items": items, "findings": sum(f["level"] == "finding" for f in live), "leads": sum(f["level"] == "lead" for f in live),
            "set_aside": len(items) - len(live), "to_review": sum(not f["review"] or f["stale"] or f["review"]["decision"] == "open" for f in items),
            "gone": [{"id": k, "statement": r["statement"], "decision": DECISIONS[r["decision"]], "by": r["by"], "at": r["at"]} for k, r in last.items()], "problems": problems,
            "last_entry": rows[-1]["entry_sha256"] if rows else ""}
