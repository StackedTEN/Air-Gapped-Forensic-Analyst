"""Logins between the hosts of a case where one end is a Linux server, held against what the other end recorded (plan, v3.4 item 8).

  to a Linux server     its accepted logins, by the address they came from. The way out on the other end: on Windows an ssh, PuTTY or
                        WinSCP command and a Sysmon connection to port 22, on Linux a typed command, sudo or the audit log
  to a Windows host     its 4624s from an address of a Linux server

  both ends       the way out fits the login in time: from two minutes before it to a few seconds after
  named           the other end names the place, without a time, or with one that does not fit
  one end         only the host that was logged in to recorded it

They are facts beside the attack path. AFA walks the path from Windows hosts whose records show when they were compromised, and a
server has no such verdict. A shared address says which machine it was only as long as one host of the case had it.
"""

from __future__ import annotations

from bisect import bisect_left

from . import timeutil

BEFORE, AFTER = 120, 10             # seconds: a password is typed in between, and two clocks agree to within about five
SHOWN = 200


def _at(ts: str) -> float | None:
    t = timeutil.parse(ts) if ts else None
    return t.timestamp() if t else None


def _short(name: str) -> str:
    return name.lower().split(".")[0]


def _ways_out(linux: list[dict], windows: list[dict]) -> dict[str, list[dict]]:
    """By host: {to, ts, user, ref} of everything that shows it going somewhere by SSH."""
    from .findings import commands
    from .targets import _SSH_WORDS, ssh_to
    out: dict[str, list[dict]] = {}
    for h in linux:
        out[h["as"]] = [{"to": x["to"], "ts": x["ts"], "user": x["user"], "ref": f"{h['as']} {x['source']}: a command of {x['user'] or 'an account not known'} goes to {x['to']}"} for x in h.get("trips") or []]
    for h in windows:
        rows = out.setdefault(h["host"], [])
        for c in commands(h["ev"]):
            if not c["script"] and _SSH_WORDS.search(c["low"]):
                rows += [{"to": to, "ts": c["ts"], "user": c["user"], "ref": f"{c['ts']} {h['host']} [{c['where']}]: {name} was started for {to}".strip()} for name, to in ssh_to(c["text"])]
        for r in h["ev"].sysmon:
            if isinstance(r, dict) and r.get("event_id") == 3 and str(r.get("dest_port") or "") == "22" and str(r.get("initiated") or "true").lower() != "false":
                rows.append({"to": str(r.get("dest_ip") or ""), "ts": str(r.get("ts") or ""), "user": str(r.get("user") or "").split("\\")[-1], "ref": f"{r.get('ts') or ''} {h['host']} event 3 (Sysmon): {r.get('image') or '?'} connected to {r.get('dest_ip') or ''}:22"})
    return out


def between(linux: list[dict], windows: list[dict]) -> dict:
    """`linux`: the servers of a case (linux.assess, with `as`). `windows`: [{host, ips, ev}]. Read before linux.relate, which takes the times out of the logins."""
    from .correlate import _account_name, is_pivot_account
    from .lateral import norm_ip
    owners: dict[str, set[str]] = {}
    for h in windows:
        for a in h["ips"]:
            owners.setdefault(norm_ip(a).lower(), set()).add(h["host"])
    for h in linux:
        for a in h.get("addresses") or []:
            owners.setdefault(norm_ip(a).lower(), set()).add(h["as"])
    theirs = {h["as"] for h in linux}
    found: dict[tuple, dict] = {}
    unsure = set()

    def login(source_ip: str, dest: str, user: str, how: str, times: list[str], ref: str, count: int):
        have = owners.get(norm_ip(source_ip).lower(), set()) if source_ip else set()
        if len(have) > 1:
            unsure.add(source_ip)
        if len(have) != 1 or dest in have:
            return
        x = found.setdefault((next(iter(have)), dest, user), {"how": how, "times": set(), "ref": ref, "count": 0})
        x["times"] |= {t for t in times if _at(t) is not None}
        x["count"] = max(x["count"], count)              # auth.log, wtmp and the audit log hold the same login
    for h in linux:
        for x in h["logins"]:
            login(x["ip"], h["as"], x["user"], x["how"], x.get("times") or [], x["source"], x["count"])
    for h in windows:
        by: dict[tuple, list] = {}
        for e in h["ev"].events:
            if isinstance(e, dict) and e.get("event_id") == 4624 and owners.get(norm_ip(str(e.get("src_ip") or "")).lower(), set()) & theirs:
                who = _account_name(str(e.get("user") or ""))
                if is_pivot_account(who):
                    by.setdefault((str(e["src_ip"]), who), []).append(e)
        for (ip, who), es in by.items():
            login(ip, h["host"], who, f"Windows logon type {es[0].get('logon_type') or '?'}", [str(e.get("ts") or "") for e in es], str(es[0].get("source") or "event 4624"), len(es))
    if not found and not unsure:
        return {"items": [], "count": 0, "note": ""}
    ways, names = _ways_out(linux, windows), {}
    for h in linux:
        names[h["as"]] = ({_short(h["host"]), *(_short(n) for n in h.get("names") or [])}, {norm_ip(a).lower() for a in h.get("addresses") or []})
    for h in windows:
        names[h["host"]] = ({_short(h["host"])}, {norm_ip(a).lower() for a in h["ips"]})
    items = []
    for (source, dest, user), x in found.items():
        called, at = names[dest]
        out = [w for w in ways.get(source, ()) if norm_ip(w["to"]).lower() in at or not w["to"].replace(".", "").isdigit() and ":" not in w["to"] and _short(w["to"]) in called]
        times = sorted(x["times"], key=timeutil.key)
        when, near = [_at(t) for t in times], []
        for w in out:
            if (w0 := _at(w["ts"])) is not None:                  # the first login that this way out can have led to
                n = bisect_left(when, w0 - AFTER)
                if n < len(when) and when[n] <= w0 + BEFORE:
                    near.append((abs(when[n] - w0), times[n], w["ref"]))
        near.sort()
        state = "both ends" if near else "named" if out else "one end"
        first = near[0][1] if near else times[0] if times else ""
        text = f"{user or 'An account not named'} logged in to {dest} from {source}, {x['how']}" + (f", {x['count']} time(s)" if x["count"] > 1 else "") + (f", {'this one' if near and x['count'] > 1 else 'first' if x['count'] > 1 else ''} at {first}".replace(",  at", ", at") if first else ", at a time that is not known")
        text += {"both ends": f". {source} recorded the way out {near[0][0]:.0f} second(s) apart" if near else "", "named": f". {source} names {dest} as a place it went to by SSH, " + ("without a time" if not any(w["ts"] for w in out) else "at no time that fits"),
                 "one end": f". Nothing that was read on {source} shows the way out"}[state]
        items.append({"from": source, "to": dest, "user": user, "how": x["how"], "count": x["count"], "ts": first, "state": state, "text": text + ".", "evidence": [f"{dest} [{x['ref']}]", *([near[0][2]] if near else [w["ref"] for w in out[:2]])]})
    order = {"both ends": 0, "named": 1, "one end": 2}
    items.sort(key=lambda i: (order[i["state"]], not i["ts"], timeutil.key(i["ts"]), i["from"], i["to"], i["user"]))
    note = "These logins stand beside the attack path and not on it: AFA does not work out when a Linux server was compromised."
    if unsure:
        note += f" {len(unsure)} address(es) belonged to more than one host of this case, so logins from there are not in this list."
    return {"items": items[:SHOWN], "count": len(items), "note": note + (f" {len(items) - SHOWN} more are not listed." if len(items) > SHOWN else "")}
