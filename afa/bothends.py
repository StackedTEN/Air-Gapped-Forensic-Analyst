"""Logins between the hosts of a case where one end is a Linux server, held against what the other end recorded (plan, v3.4 item 8).

  to a Linux server     its accepted logins, by the address they came from. The way out on the other end: on Windows an ssh, PuTTY or
                        WinSCP command and a Sysmon connection to port 22, on Linux a typed command, sudo or the audit log
  to a Windows host     its 4624s from an address of a Linux server

  both ends       the way out fits the login in time, from two minutes before it to a few seconds after, and names no other account
  named           the other end names the place, without a time, or with a time or an account that does not fit
  one end         only the host that was logged in to recorded it

They are facts beside the attack path. AFA walks the path from Windows hosts whose records show when they were compromised, and a
server has no such verdict. A shared address says which machine it was only as long as one host of the case had it.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from ipaddress import ip_address

from . import timeutil
from .lateral import norm_ip

BEFORE, AFTER = 120, 10             # seconds: a password is typed in between, and two clocks agree to within about five
SHOWN = 200


def _at(ts: str) -> float | None:
    t = timeutil.parse(ts) if ts else None
    return t.timestamp() if t else None


def _ip(v) -> str:
    try:
        return str(ip_address(norm_ip(str(v or "")).split("%")[0]))
    except ValueError:
        return ""


def _user_in(command: str, host: str) -> str:
    """The account that a command names for the other side. It is compared and never shown."""
    m = re.search(rf"(?:^|[\s\"'/])([A-Za-z0-9_][\w.$\\-]{{0,63}})@\[?{re.escape(host)}", command[:20_000], re.I) or re.search(r"\s-l\s{0,3}([\w.$-]{1,64})(?=\s|$)", command[:20_000])
    return m[1].lower() if m else ""


def _ways_out(linux: list[dict], windows: list[dict]) -> dict[str, list[dict]]:
    """By host: {to, at, user, ref} of everything that shows it going somewhere by SSH. `user` is the account over there, when it was named."""
    from .findings import commands
    from .targets import _SSH_WORDS, ssh_to
    out: dict[str, list[dict]] = {}
    for h in linux:
        out[h["as"]] = [{"to": x["to"], "at": _at(x["ts"]), "user": x["as_user"], "ref": f"{x['ts']} {h['as']} {x['source']}: a command of {x['user'] or 'an account not known'} goes to {x['to']}".strip()} for x in h.get("trips") or []]
    for h in windows:
        rows = out.setdefault(h["host"], [])
        for c in commands(h["ev"]):
            if not c["script"] and _SSH_WORDS.search(c["low"]):
                rows += [{"to": to, "at": _at(c["ts"]), "user": _user_in(c["text"], to), "ref": f"{c['ts']} {h['host']} [{c['where']}]: {name} was started for {to}".strip()} for name, to in ssh_to(c["text"])]
        for r in h["ev"].sysmon:
            if isinstance(r, dict) and r.get("event_id") == 3 and str(r.get("dest_port") or "") == "22" and str(r.get("initiated") or "true").lower() != "false":
                rows.append({"to": str(r.get("dest_ip") or ""), "at": _at(str(r.get("ts") or "")), "user": "", "ref": f"{r.get('ts') or ''} {h['host']} event 3 (Sysmon): {r.get('image') or '?'} connected to {r.get('dest_ip') or ''}:22"})
    return out


def _goes_there(to: str, names: set[str], addresses: set[str]) -> bool:
    if a := _ip(to):
        return a in addresses
    to, full = to.lower().rstrip("."), {n for n in names if "." in n}
    if "." in to and full:                    # both sides have a domain: the same short name elsewhere is another machine
        return to in full
    return to.split(".")[0] in {n.split(".")[0] for n in names}


def _times(n: int, what: str) -> str:
    return f"{n} {what}{'' if n == 1 else 's'}"


def between(linux: list[dict], windows: list[dict]) -> dict:
    """`linux`: the servers of a case (linux.assess, with `as`). `windows`: [{host, ips, ips_until, ev}]. Read before linux.relate, which takes the times out of the logins."""
    from .correlate import _account_name, is_pivot_account
    owners: dict[str, dict[str, float | None]] = {}             # address -> host -> until when it had it (None: still, at its newest collection)
    for h in windows:
        for a in h["ips"]:
            owners.setdefault(_ip(a), {})[h["host"]] = _at((h.get("ips_until") or {}).get(a, ""))
    for h in linux:
        for a in h.get("addresses") or []:
            owners.setdefault(_ip(a), {})[h["as"]] = None
    owners.pop("", None)
    theirs, found, unsure = {h["as"] for h in linux}, {}, set()

    def login(address: str, dest: str, user: str, how: str, times: list[str], ref: str, count: int, log: str):
        address = _ip(address)
        have = owners.get(address, {})
        dated = [t for t in times if _at(t) is not None]
        fits = {}
        for host, until in have.items():
            fits[host] = dated if until is None else [t for t in dated if _at(t) <= until]
        fits = {h: ts for h, ts in fits.items() if ts or not dated and have[h] is None}
        if len(fits) > 1:
            unsure.add(address)
        if len(fits) != 1 or dest in fits:
            return
        (source, mine), = fits.items()
        x = found.setdefault((source, dest, user), {"how": how, "log": log, "times": set(), "ref": ref, "by": {}})
        if log == "text" and x["log"] != "text":            # the log that says how
            x.update(how=how, log=log, ref=ref)
        x["times"] |= set(mine)
        # auth.log, wtmp and the audit log hold the same login each. Within one log, addresses and ways to log in add up
        x["by"].setdefault(log, []).append(count if len(mine) == len(dated) else len(mine))
    for h in linux:
        for x in h["logins"]:
            login(x["ip"], h["as"], x["user"], x["how"], x.get("times") or [], x["source"], x["count"], "audit" if "/audit/" in x["source"] else "wtmp" if "/wtmp" in x["source"] else "text")
    for h in windows:
        by: dict[tuple, list] = {}
        for e in h["ev"].events:
            if isinstance(e, dict) and e.get("event_id") == 4624 and set(owners.get(_ip(e.get("src_ip")), {})) & theirs:
                who = _account_name(str(e.get("user") or ""))
                if is_pivot_account(who):
                    by.setdefault((str(e["src_ip"]), who, str(e.get("logon_type") or "?")), []).append(e)
        for (ip, who, kind), es in by.items():
            login(ip, h["host"], who, f"Windows logon type {kind}", [str(e.get("ts") or "") for e in es], str(es[0].get("source") or "event 4624"), len(es), "text")
    note = "These logins stand beside the attack path and not on it: AFA does not work out when a Linux server was compromised."
    if unsure:
        note += f" {len(unsure)} address{'' if len(unsure) == 1 else 'es'} belonged to more than one host of this case at the time, so logins from there are not in this list."
    if not found:
        return {"items": [], "count": 0, "note": note if unsure else ""}
    ways, names = _ways_out(linux, windows), {}
    for h in linux:
        names[h["as"]] = ({n.lower().rstrip(".") for n in (h["host"], *(h.get("names") or []))}, {_ip(a) for a in h.get("addresses") or []} - {""})
    for h in windows:
        names[h["host"]] = ({h["host"].lower()}, {_ip(a) for a in h["ips"]} - {""})
    there: dict[tuple, tuple] = {}
    for source, dest, _ in found:
        if (source, dest) not in there:
            out = [w for w in ways.get(source, ()) if _goes_there(w["to"], *names[dest])]
            dated = sorted((w for w in out if w["at"] is not None), key=lambda w: w["at"])
            there[source, dest] = out, dated, [w["at"] for w in dated]
    items, used = [], set()
    for (source, dest, user), x in found.items():
        out, dated, at = there[source, dest]
        times, near = sorted(x["times"], key=timeutil.key), None
        if dest in theirs:                          # SSH leads to an sshd. A logon on Windows was made in some other way
            for t in times[:20_000]:
                for n in range(bisect_left(at, _at(t) - BEFORE), bisect_right(at, _at(t) + AFTER)):
                    w = dated[n]
                    if id(w) not in used and w["user"] in ("", user.lower()):          # one way out made one login
                        used.add(id(w))
                        near = near or (abs(_at(t) - w["at"]), t, w["ref"])
                        break
        state = "both ends" if near else "named" if out else "one end"
        count, first = max(map(sum, x["by"].values())), near[1] if near else times[0] if times else ""
        text = f"{user or 'An account not named'} logged in to {dest} from {source}, {x['how']}" + (f", {count} times" if count > 1 else "")
        text += (f"{', this one' if near and count > 1 else ', first' if count > 1 else ','} at {first}" if first else ", at a time that is not known") + ". "
        if near:
            text += f"{source} recorded the way out {_times(round(near[0]), 'second')} apart."
        elif out:
            text += f"{source} names {dest} as a place it went to by SSH, " + ("without a time." if not dated else "but not at that time, or for another account." if dest in theirs else "and this logon is not one by SSH.")
        else:
            text += f"No SSH command or connection that was read on {source} shows the way out."
        items.append({"from": source, "to": dest, "user": user, "how": x["how"], "count": count, "ts": first, "state": state, "text": text, "evidence": [f"{dest} [{x['ref']}]", *([near[2]] if near else [w["ref"] for w in out[:2]])]})
    order = {"both ends": 0, "named": 1, "one end": 2}
    items.sort(key=lambda i: (order[i["state"]], not i["ts"], timeutil.key(i["ts"]), i["from"], i["to"], i["user"]))
    return {"items": items[:SHOWN], "count": len(items), "note": note + (f" {len(items) - SHOWN} more are not listed." if len(items) > SHOWN else "")}
