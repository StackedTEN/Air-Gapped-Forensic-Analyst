"""What a domain controller's Kerberos log says about the attack path (v2.9).

To log on to a member server with Kerberos, an account first asks a domain controller for a
ticket to that server. The controller writes 4768 (the account's first ticket) and 4769 (the
ticket for one service), each with the address that asked. So a hop recorded by the member
server (4624) can be seen a second time, by a machine the attacker had not touched yet.

These events corroborate a pivot and never create one: a ticket was asked for, and only the
server's own 4624 shows that it was used. A reused account's tickets for servers with no
logon in the case are listed as leads, most usefully for hosts nobody has collected.
"""

from __future__ import annotations

from . import joined, timeutil

TICKET_LIFETIME = 36000     # s: 10 hours, the default lifetime of a ticket in a domain
AFTER = 5                   # s: a ticket is written just before the logon; allow for rounding
SKEW = 300                  # s: Kerberos itself refuses clocks further apart than this by default


def _bare(a: str) -> str:
    return (a or "").split("\\")[-1].split("@")[0].strip().lower()


def tickets(hosts: list[dict], res) -> list[dict]:
    """Every successful 4768/4769 for a user account in the case, resolved to case hosts."""
    out = []
    for h in hosts:
        for e in h["_ev"].events:
            if e.get("event_id") not in (4768, 4769) or str(e.get("channel") or "Security").lower() != "security":
                continue
            if str(e.get("status") or "0x0").lower() != "0x0":
                continue
            acct, svc = _bare(e.get("user")), _bare(e.get("target_info"))
            if not acct or acct.endswith("$"):
                continue
            ip = e.get("src_ip") or ""
            ip = "" if ip in ("::1", "127.0.0.1", "::ffff:127.0.0.1") else ip
            ref = f" [{e['source']}]" if e.get("source") else ""
            out.append({"dc": h["host"], "package": joined.package_of(h["_ev"], e, h["package"]), "event_id": e["event_id"], "ts": e.get("ts", ""),
                        "account": acct, "service": svc, "src_ip": ip,
                        # no address means the request came from the controller itself
                        "source": (res.ip(ip) or "") if ip else h["host"],
                        "host": (res.name(svc[:-1]) or "") if svc.endswith("$") else "",
                        "evidence": f"{h['host']} event {e['event_id']} at {e.get('ts', '')}: {e.get('detail', '')}{ref}"})
    return out


def _clocks_known(by: dict, a: str, b: str) -> bool:
    return a == b or all((by.get(x, {}).get("clock") or {}).get("measured") for x in (a, b))


def _tolerance(by: dict, a: str, b: str) -> float:
    if a == b:
        return AFTER                    # one machine, one clock
    if not _clocks_known(by, a, b):
        return SKEW
    return AFTER + sum(float((by.get(x, {}).get("clock") or {}).get("tolerance_seconds") or 0) for x in (a, b))


def _nearest(rows: list[dict], ts: str, slack: float) -> dict | None:
    """The last ticket issued before `ts` that could still have been valid then."""
    best = None
    for t in rows:
        d = timeutil.seconds_between(ts, t["ts"])
        if d is None or not -slack <= d <= TICKET_LIFETIME:
            continue
        if best is None or d < best[1]:
            best = (t, d)
    return {**best[0], "seconds_before": best[1]} if best else None


def _when(d: float) -> str:
    return "at the same second as the logon" if abs(d) < 1 else \
        f"{timeutil.duration(d)} {'before' if d > 0 else 'after'} the logon"


def corroborate_hop(edge: dict, all_tickets: list[dict], by: dict) -> tuple[dict | None, dict]:
    """(signal, status) for one successful host-to-host logon.

    status.state: 'confirmed' (a controller issued the ticket), 'not seen' (it could have been
    and was not found in the collected logs), 'no controller log', or 'not kerberos'.
    """
    package = (edge.get("auth_package") or "").lower()
    if package.startswith("ntlm") or (edge.get("account_scope") or {}).get("scope") == "local":
        return None, {"state": "not kerberos", "text": "this logon did not use Kerberos, so no ticket is expected"}
    if not any(t["event_id"] == 4769 for t in all_tickets):
        return None, {"state": "no controller log",
                      "text": "no domain controller in this case has ticket events to check this hop against"}
    mine = [t for t in all_tickets if t["account"] == _bare(edge["account"]) and t["source"] == edge["source"]]
    hit = None
    for dc in sorted({t["dc"] for t in mine}):
        t = _nearest([t for t in mine if t["dc"] == dc and t["event_id"] == 4769 and t["host"] == edge["dest"]],
                     edge["ts"], _tolerance(by, dc, edge["dest"]))
        if t and (hit is None or t["seconds_before"] < hit["seconds_before"]):
            hit = t
    if not hit:
        if package != "kerberos":
            return None, {"state": "not kerberos", "text": "the logon does not say it used Kerberos"}
        return None, {"state": "not seen",
                      "text": (f"no ticket for {edge['dest']} from {edge['source']} is in the collected domain controller "
                               "logs: another controller may have issued it, or the log does not reach back that far")}
    tgt = _nearest([t for t in mine if t["event_id"] == 4768 and t["dc"] == hit["dc"]], hit["ts"], AFTER)
    text = (f"{hit['dc']} issued {edge['account']} a Kerberos ticket for {edge['dest']}, asked for from "
            f"{edge['source']}{' (' + hit['src_ip'] + ')' if hit['src_ip'] else ''}, {_when(hit['seconds_before'])}")
    if not _clocks_known(by, hit["dc"], edge["dest"]):
        text += "; at least one of the two clocks was not measured, so the gap can be clock difference"
    evidence = hit["evidence"]
    if tgt:
        text += f"; the account's own ticket was issued there at {tgt['ts']}"
        evidence += " | " + tgt["evidence"]
    signal = {"kind": "kerberos", "side": "domain controller", "protocol": "", "techniques": [], "tool": "",
              "ts": hit["ts"], "host": hit["dc"], "package": hit["package"], "text": text, "evidence": evidence}
    return signal, {"state": "confirmed", "text": text, "dc": hit["dc"], "ts": hit["ts"]}


def tickets_beyond(all_tickets: list[dict], path: list[dict], reached: dict[str, str]) -> list[dict]:
    """Tickets the accounts on the attack path asked for, from hosts already compromised, to
    servers with no logon from there in this case. A request, not a logon: always a lead."""
    accounts = {_bare(e["account"]) for e in path}
    hops = {(e["source"], e["dest"], _bare(e["account"])) for e in path}
    groups: dict[tuple, dict] = {}
    for t in sorted(all_tickets, key=lambda t: timeutil.key(t["ts"])):
        if t["event_id"] != 4769 or t["account"] not in accounts or t["service"] in ("", "krbtgt"):
            continue
        since = reached.get(t["source"])
        if since is None or (since and (timeutil.seconds_between(t["ts"], since) or 0) < 0):
            continue
        if t["host"] == t["source"] or (t["source"], t["host"], t["account"]) in hops:
            continue
        g = groups.setdefault((t["account"], t["source"], t["service"]), {
            "account": t["account"], "source": t["source"], "service": t["service"], "host": t["host"],
            "ts": t["ts"], "count": 0, "dc": t["dc"], "package": t["package"], "evidence": t["evidence"]})
        g["count"] += 1
    for g in groups.values():
        if g["host"]:
            g["reason"] = f"{g['host']} is in this case and records no logon by {g['account']} from {g['source']} on the path"
        elif g["service"].endswith("$"):
            g["reason"] = f"{g['service'][:-1].upper()} is not in this case: a host to collect"
        else:
            g["reason"] = f"{g['service']} is a service account; its server is not named by the ticket"
    return sorted(groups.values(), key=lambda g: timeutil.key(g["ts"]))
