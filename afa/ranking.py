"""Hosts by triage priority: which host to work on first, and why (v2.9).

An order, not a score. Each host is placed by the most serious thing its own records show,
in the fixed order below, and carries every reason that applied with the record behind it.
Hosts in the same place are ordered by how many different reasons they have, then by time.
Nothing is weighted or added up, and the place says nothing about probability.
"""

from __future__ import annotations

from . import coverage as _cov
from . import timeutil
from .exfil import staging_exfiltration
from .privesc import privilege_escalation
from .ransom import encryption_activity

ORDER = [
    ("domain", "domain credential theft (DCSync or NTDS.dit) is recorded here"),
    ("encryption", "files were encrypted here"),
    ("transfer", "an exfiltration command ran here"),
    ("entry", "patient zero: the intrusion is traced back to here"),
    ("path", "compromised by lateral movement on the attack path"),
    ("foothold", "separate foothold: malicious activity with no recorded initial access"),
    ("escalation", "privilege escalation is recorded here"),
    ("leads", "only leads: records that also fit ordinary use"),
    ("nothing", "no findings in what was collected"),
]
_PLACE = {k: i for i, (k, _) in enumerate(ORDER)}
NOTE = ("A triage order, not a score: each host is placed by the most serious thing its records show. "
        "A host whose sources were refused can belong higher than it stands.")


def rank_hosts(campaign: dict, evidence: dict) -> dict:
    """Every host in the case in working order, with the reason and the record behind each place."""
    by = {h["host"]: h for h in campaign["hosts"]}
    hops = {s["to"]: s for s in reversed([s for s in campaign["pivot_chain"] if s["kind"] == "pivot"])}
    rows = []
    for host, ev in evidence.items():
        reasons: list[dict] = []

        def add(kind: str, ts: str, text: str, proof: str) -> None:
            reasons.append({"kind": kind, "ts": ts or "", "text": text, "evidence": proof})

        esc, out, enc = privilege_escalation(ev), staging_exfiltration(ev), encryption_activity(ev)
        for i in esc["findings"]:
            add("domain" if i["kind"] in ("dcsync", "ntds_theft") else "escalation", i["ts"], i["statement"], i["evidence"][0])
        for i in enc["findings"]:
            add("encryption", i["ts"], i["statement"], i["evidence"][0])
        for i in out["findings"]:
            if i["kind"] == "transfer":
                add("transfer", i["ts"], i["statement"], i["evidence"][0])
        h = by.get(host, {})
        unsure = h.get("verdict") == "possible"         # a program in a temporary folder, connected, and little more
        if unsure:
            add("leads", h.get("attack_start", ""), h.get("root_cause", ""), h.get("root_cause", ""))
        if host == campaign.get("entry_host") and h.get("compromised") and not unsure:
            add("entry", campaign.get("entry_ts", ""), h.get("root_cause", ""), h.get("root_cause", ""))
        if host in hops:
            s = hops[host]
            add("path", s["ts"], f"reached from {s['from']} as {s['account']}" + (f" by {s['method']}" if s.get("method") else ""),
                s["evidence"])
        if host in campaign.get("other_footholds", []) and not unsure:
            add("foothold", h.get("attack_start", ""), h.get("root_cause", ""), h.get("root_cause", ""))
        for i in (esc["leads"] + enc["leads"] + out["leads"])[:5]:
            add("leads", i["ts"], f"lead: {i['statement']}", i["evidence"][0])
        for x in campaign.get("unconfirmed_lateral", []):
            if x["dest"] == host and x.get("source_compromised"):
                add("leads", x["ts"], f"lead: {x['source']} used credentials for {x['account']} against it", x["evidence"])
        if not reasons and h.get("compromised"):
            add("foothold", h.get("attack_start", ""), h.get("root_cause", ""), h.get("root_cause", ""))
        if not reasons:
            add("nothing", "", ORDER[-1][1], "")
        reasons.sort(key=lambda r: (_PLACE[r["kind"]], timeutil.key(r["ts"])))
        rows.append({"host": host, "place": reasons[0]["kind"], "why": dict(ORDER)[reasons[0]["kind"]], "reasons": reasons,
                     "first": timeutil.earliest([r["ts"] for r in reasons if r["ts"]]),
                     "unread": [f"{u.get('source')}: {u.get('state')}" for u in _cov.unread_sources(ev)
                                if u.get("state") in ("denied", "locked", "failed")]})
    rows.sort(key=lambda r: (_PLACE[r["place"]], -len({x["kind"] for x in r["reasons"]}), timeutil.key(r["first"]), r["host"]))
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    return {"count": len(rows), "items": rows, "note": NOTE, "order": [t for _, t in ORDER]}
