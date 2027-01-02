"""Is the timeline complete? What an investigation still does not know, asked as fixed questions (plan, v3.3 item 2).

A case that stopped growing is not the same as a case that is understood. Each question here is answered from the
packages' own records, and from the run of the investigation when there was one:

  yes      the records say so
  no       the records say that something is missing, and `next` says what would settle it
  unsure   it cannot be told from what was collected

The timeline is called complete only when every question is answered with yes. Nothing here changes a finding, the attack
path or the host order, and a machine that did not answer is never clean.
"""

from __future__ import annotations

from . import coverage as _coverage
from . import timeutil
from .further import GONE, QUIET, days_text, key_rows, late, unread
from .lateral import norm_ip, split_endpoint
from .targets import CAME, REACHED, find_targets

SHOWN = 12
LIMITS = [
    "Yes means that the records at hand answer the question. A record that was forged or never written cannot be seen here.",
    "Only Windows hosts with a package count for how far back the records reach. Whether the logs of a Linux or ESXi server go back far enough, a person has to read on its own page.",
]


def _some(names) -> str:
    names = list(dict.fromkeys(names))
    return ", ".join(names[:SHOWN]) + (f" and {len(names) - SHOWN} more" if len(names) > SHOWN else "")


def _plain(v) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(v or ""))[:300]


def _rows(v) -> list[dict]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else [v] if isinstance(v, dict) and v else []


# what a server's own leads say about its records: somebody removed or stopped one
_GONE = ("tracks", "watchers off", "missing in a log", "history switched off", "esxi_logs")


def _servers(c: dict) -> list[dict]:
    return [h for k in ("linux", "esxi") for h in (c.get(k) or {}).get("hosts") or []]


def _beginning(c: dict) -> tuple:
    if not c["hosts"]:
        return "unsure", ["No Windows host is in this case, and AFA works out a beginning from Windows records only."], ["Read the timeline: the first act that stands out there is where to start. Then ask how that account or address came in."]
    entry = next((h for h in c["hosts"] if h["host"] == c["entry_host"]), None)
    if not entry or not entry["compromised"]:
        if any(h["compromised"] for h in c["hosts"]):
            return "no", ["Hosts here are compromised, and no record says on which one it began."], ["Collect the hosts that the records name (Pending collection)."]
        return "unsure", ["No host in this case is compromised as far as the records show, so there is no beginning to find."], ["Start from a host where something was noticed, or hunt."]
    if entry["root_cause_lateral"]:
        return "no", [f"{entry['host']} is the first host of the path, and the attacker came to it from another host."], ["Collect the host that reached it (Pending collection)."]
    if c["other_footholds"]:
        return "unsure", [f"The path begins on {entry['host']}. {len(c['other_footholds'])} other host(s) show an attack with no way that leads to them, so there may be a second beginning: {_some(_plain(f.get('host') if isinstance(f, dict) else f) for f in c['other_footholds'])}."], ["Read those hosts' own pages: what is the first thing that happened there?"]
    if entry["root_cause_confidence"] not in ("high", "medium"):
        return "unsure", [f"It began on {entry['host']} at {c['entry_ts'] or 'an unknown time'}, and how it came in rests on weak evidence."], [f"Collect {entry['host']} again with more days, or add the logs of what lets people in: VPN, mail, web."]
    if b := c.get("entry_coverage"):
        return "unsure", [f"The earliest record of the intrusion is on {entry['host']} at {c['entry_ts']}, with {days_text(b['days'])} of complete log coverage before it ({_some(map(_plain, b['kinds']))}, complete from {_plain(b['begins'])}). AFA looks for {QUIET} days, so it may only be the first record that was collected. {_plain(entry['root_cause'])}"], \
               [f"Collect {entry['host']} again with a longer lookback period." if b.get("more") else f"{entry['host']}'s own log begins there. Ask for a backup of the host or for the central log store (SIEM)."]
    return "yes", [f"It began on {entry['host']} at {c['entry_ts']}. {_plain(entry['root_cause'])}"], []


def _reach(case, run: dict) -> tuple:
    c, short, none, fine, shut = case.campaign, [], [], [], []
    for h in c["hosts"]:
        if not h["compromised"] or not h["attack_start"]:
            continue
        ev, start = case.evidence[h["host"]], h["attack_start"]
        if not key_rows(ev):
            none.append(h["host"])
            continue
        found, closed = late(ev, start, h["clock"]), unread(ev)
        if closed:
            shut.append((h["host"], closed))
        if found:
            short.append((h["host"], start, found))
        elif not closed:
            fine.append(h["host"])
    if not c["hosts"]:
        return "unsure", ["How far back the logs of a Linux or ESXi server reach stands on its own page. It is not judged here."], ["Compare it with the first act that stands out there. If the logs begin later, collect again with more days."]
    if not (short or none or fine or shut):
        return "unsure", ["No host here is compromised as far as the records show, so there is no start to reach back to."], []
    because, nxt = [], []
    tried = {str(x.get("name") or x.get("host") or "").lower(): _plain(x.get("reason")) for x in _rows(run.get("not_again")) if x.get("kind") != "cannot"}
    for host, start, found in short:
        whole = _some(f"{x['what']} are whole only back to {x['begins']}" for x in found)
        because.append(f"{host}: the attack shows from {start}, and its records of {whole}.")
        again = [x for x in found if x["why"] != GONE]
        if again:
            nxt.append(f"Collect {host} again with more days and more events kept in full." + (f" The investigation could not: {tried[host.lower()]}." if host.lower() in tried else ""))
        if len(again) < len(found):
            nxt.append(f"{host}'s log itself begins later than that, so a new collection cannot bring more. Older records are only in a backup of the host or in a central log store.")
    for host, closed in shut:
        because.append(f"{host}: its records of {_some(closed)} could not be read, so how far they go back is not known.")
        nxt.append(f"Collect {host} again with an account that may read these logs.")
    if none:
        because.append(f"{_some(none)}: the package does not say how far back its event logs were read.")
        nxt.append(f"Collect {_some(none)} with this version of the collector.")
    if short or shut:
        return "no", because, nxt
    if none:
        return "unsure", because, nxt
    return "yes", [f"On {_some(fine)} the logs were read whole from before the attack shows there."], []


def _named(case, run: dict) -> tuple:
    why = {str(r.get("host") or "").lower(): _plain(r.get("reason")) for k in ("left", "out_of_scope", "could_not_collect") for r in _rows(run.get(k))}
    t = find_targets(case)
    every = [*t["items"], *t["servers"], *t["servers_far"]]
    open_ = [x for x in every if x["tier"] in (REACHED, CAME)]
    rest = [x for x in every if x["tier"] not in (REACHED, CAME)]
    more = [f"{len(rest)} more host(s) are named without a sign that the attacker was there: {_some(x['target'] for x in rest)}."] if rest else []
    if not open_:
        return "yes", ["Every host that the attacker reached, or came from, as far as the records name it, is in this case."] + more, []
    because = [f"{x['target']}: {x['why']}." + (f" Not collected: {why[x['target'].lower()]}." if x["target"].lower() in why else "") for x in open_[:SHOWN]]
    if len(open_) > SHOWN:
        because.append(f"And {len(open_) - SHOWN} more.")
    return "no", because + more, ["Collect these hosts, or write down who decided not to and why."]


def _answered(case, run: dict, servers: list[dict] = ()) -> tuple:
    # the newest answer of each server counts
    rows = {(r["system"], r["host"].lower()): r for s in servers for r in s["rows"]}
    lost = [f"{_plain(r['host'])}: {_plain(r['why']) or 'not collected'}." for r in rows.values() if r["state"] != "done" and not case.resolve_server(r["host"])]
    lost += [f"{_plain(r['host'])}: {_plain(r['why'])}" for r in rows.values() if r["state"] == "done" and r["system"] == "vcenter" and r["why"]]
    ways = {"vcenter" if r["system"] == "vcenter" else "ssh" for r in rows.values() if r["system"] == "vcenter" and r["why"] or r["state"] != "done" and not case.resolve_server(r["host"])}
    if lost:
        said, because, nxt = _answered(case, run) if run else ("no", [], [])
        return "no", lost[:SHOWN] + ([f"And {len(lost) - SHOWN} more servers."] if len(lost) > SHOWN else []) + (because if said == "no" else []), [*(nxt if said == "no" else []), *(["A server that did not answer is not clean. Find out whether SSH works there with this account, and collect it again."] if "ssh" in ways else []),
                *(["Collect vCenter again with an account that has the role Read-only on the whole vCenter Server. This computer has to reach its port 443."] if "vcenter" in ways else [])]
    if not run and rows:
        return "unsure", [f"Every server that was named was collected ({len(rows)}). Nobody looked at the rest of the network."], ["Run Investigate with an authorized scope."]
    if not run:
        return "unsure", ["No investigation has looked beyond the hosts of this case."], ["Run Investigate with an authorized scope."]
    silent = [(str(r.get("host") or "?"), _plain(r.get("reason"))) for k in ("not_answering", "could_not_collect") for r in _rows(run.get(k))
              if r.get("again") or not case.resolve_host(str(r.get("host") or ""))]             # one that has a package since did answer
    hosts = (run.get("scope") or {}).get("hosts") if isinstance(run.get("scope"), dict) else None
    if silent:
        return "no", [f"{h}: {w}." if w else f"{h} did not answer." for h, w in dict(silent[:SHOWN]).items()] + ([f"And {len(silent) - SHOWN} more."] if len(silent) > SHOWN else []), ["A host that did not answer is not clean. Find out whether it is switched off, unknown or closed, and collect it with a USB drive if need be."]
    if isinstance(run.get("scope"), dict) and run["scope"].get("only_collect"):
        first = run.get("first") if isinstance(run.get("first"), dict) else {}
        asked, got = (len(v) if isinstance(v := first.get(k), list) else int(bool(v)) for k in ("asked", "got"))
        left = [f"{_plain(r.get('host'))}: {_plain(r.get('reason'))}." for r in _rows(run.get("left"))]
        if not run.get("finished_at") or got < asked or left:
            return "no", [f"{got} of {asked} chosen host(s) brought a package" + ("." if run.get("finished_at") else ", and the run did not finish.")] + left[:SHOWN] + ([f"And {len(left) - SHOWN} more."] if len(left) > SHOWN else []), ["Collect what is missing, or run Investigate over the whole scope."]
        return "unsure", [f"The {asked} chosen host(s) were collected, and nobody looked at the rest of the authorized scope."], ["Run Investigate over the whole authorized scope."]
    if isinstance(run.get("scope"), dict) and run["scope"].get("targets_only"):
        return "unsure", ["Only the hosts that the evidence names were looked at, not the whole authorized scope."], ["Run Investigate over the whole authorized scope."]
    return "yes", [f"Every host of the authorized scope that was contacted answered. It held {hosts} name(s) or addresses." if hosts else "Every host that was contacted answered."], []


def _searched(run: dict) -> tuple:
    if not run:
        return "unsure", ["The indicators of this case were not looked for on other hosts."], ["Run Investigate with an authorized scope."]
    stopped = _plain(run.get("stopped"))
    if isinstance(run.get("scope"), dict) and run["scope"].get("only_collect"):
        return "unsure", ["The indicators of this case were not looked for on other hosts: the last run only collected the chosen ones."], ["Run Investigate with an authorized scope. It can go on from this case."]
    if "names no further host" in stopped or "added no host" in stopped:
        last = _rows(run.get("rounds"))[-1:]
        weak = [str(r.get("host") or "?") for r in _rows(run.get("left")) if "many hosts have" in str(r.get("reason")) or "many machines have" in str(r.get("reason"))]      # the second form is what older runs wrote
        if weak:
            return "unsure", [f"{len(weak)} host(s) show something that was looked for, and only things that many hosts have, so they were not collected: {_some(weak)}.", "As ordinary counted: " + _some(f"{_plain(r.get('value'))} (on {r.get('hosts')} of {r.get('of')})" for r in _rows(run.get("ordinary"))) + "."], [
                "Look at the list of what counted as ordinary. If one of these things is the attacker's, start again with it as an indicator: then it counts everywhere."]
        return "yes", [f"The last round looked for every indicator known by then and brought no new host ({stopped})."] + ([f"It looked for {last[0]['indicators']} indicator(s)."] if last and last[0].get("indicators") else []), []
    if not run.get("finished_at"):
        return "no", ["The investigation is still running, or it was cut off."], ["Let it finish, or start it again: it goes on from the packages that are there."]
    return "no", [f"The investigation ended before it ran out of new hosts: {stopped or 'no reason was written'}."], ["Start it again from this case, with a higher limit if a limit ended it."]


def _clocks(c: dict) -> tuple:
    rows = c["clock"]["hosts"]
    if servers := [h for h in _servers(c) if not (h.get("clock") or {}).get("measured")]:
        return "unsure", [f"The clock of {_some(h['as'] for h in servers)} was not measured at collection, so the order of events against the other hosts can be off by its clock error."], ["Collect a Linux server over SSH, from the page: then its clock is measured. Compare an ESXi host's time with a clock you trust, and write the difference into the case."]
    lost = [r["host"] for r in rows if not r.get("measured")]
    if len(rows) + len(_servers(c)) < 2:
        return "yes", ["One host, one clock."], []
    if lost:
        return "unsure", [f"The clock of {_some(lost)} was not measured at collection, so the order of events against the other hosts rests on clocks that may disagree."], ["Collect over the network, or with -TimeReference, so that the clock is measured."]
    fixed = [*c["clock"]["corrected"], *(h["as"] for h in _servers(c) if abs(h["clock"]["offset"]) > h["clock"]["tolerance"])]
    return "yes", ["Every host's clock was measured at collection." + (f" {_some(fixed)} was off, and its times are corrected." if fixed else "")], []


def _erased(case) -> tuple:
    bad = set()
    for h in case.campaign["hosts"]:
        ev = case.evidence[h["host"]]
        for e in ev.events:
            if isinstance(e, dict) and e.get("event_id") in (1102, 104) and "terminalservices" not in str(e.get("channel") or "").lower() and "rdpclient" not in str(e.get("channel") or "").lower():
                bad.add(f"{h['host']}: the {'Security' if e['event_id'] == 1102 else _plain(e.get('target_info')) or 'System'} log was cleared at {e.get('ts') or 'an unknown time'}.")
    for h in _servers(case.campaign):
        bad |= {f"{h['as']}: {_plain(x['statement'])}." for x in h["leads"] if x["kind"] in _GONE}
    denied = [f"{h['host']}: {_plain(r.get('source'))} ({_plain(r.get('state'))})" for h in case.campaign["hosts"] if h["compromised"]
              for r in _coverage.source_rows(case.evidence[h["host"]]) if r.get("state") in ("denied", "locked", "failed")]
    if bad:
        return "no", sorted(bad)[:SHOWN] + ([f"Not read on a compromised host: {_some(denied)}."] if denied else []), ["What was in a cleared log is gone from that host. Look for it in a central log store, in the domain controllers' logs and on the other end of each connection."]
    if denied:
        return "unsure", [f"Not read on a compromised host: {_some(denied)}."], ["Find out what refused it. A security product may have to allow the collector."]
    return "yes", ["No log was cleared as far as the records show, and nothing was refused on a compromised host."], []


def _over(case) -> tuple:
    live = []
    for h in case.campaign["hosts"]:
        bad = {norm_ip(x) for x in h["c2"]}
        for n in case.evidence[h["host"]].network:
            if isinstance(n, dict) and str(n.get("state") or "").lower().startswith("estab") and norm_ip(split_endpoint(str(n.get("remote") or ""))[0]) in bad:
                live.append(f"{h['host']} was connected to {_plain(n.get('remote'))} when it was collected ({_plain(n.get('process')) or 'program unknown'}).")
    theirs = {norm_ip(x) for h in case.campaign["hosts"] for x in h["c2"]}
    for h in _servers(case.campaign):
        bad = theirs | {p["value"] for p in h.get("points") or []}
        for x in (h.get("live") or {}).get("connections") or []:
            if x["state"] == "open" and x["remote"] and norm_ip(x["remote"].rpartition(":")[0]) in bad:
                live.append(f"{h['as']} was connected to {_plain(x['remote'])} when it was collected ({_plain(x['process']) or 'program unknown'}).")
    if live:
        return "no", list(dict.fromkeys(live))[:SHOWN], ["Contain these hosts, then collect them once more: what happens between now and then belongs to the timeline."]
    if not case.campaign["hosts"] and not any((h.get("live") or {}).get("at") for h in _servers(case.campaign)):
        return "unsure", ["What was running on these servers was not collected."], ["Collect them with AFA's own script."]
    if case.campaign["hosts"] and not any(h["compromised"] for h in case.campaign["hosts"]):
        return "yes", ["No Windows host here is compromised as far as the records show, and no server was connected to an address that stands out."] if _servers(case.campaign) else ["No host here is compromised as far as the records show."], []
    return "yes", ["No host was connected to an attacker's address when it was collected."], []


QUESTIONS = (
    ("beginning", "Is it known where and how it began?"),
    ("reach", "Do the logs go back to before the attack on every compromised host?"),
    ("named", "Is every host collected that the attacker reached or came from?"),
    ("answered", "Did every host in the authorized scope answer?"),
    ("searched", "Was every indicator looked for everywhere, until nothing new came?"),
    ("clocks", "Can the events of all hosts be put in one order?"),
    ("erased", "Is nothing missing because it was erased or refused?"),
    ("over", "Had the attack stopped when the hosts were collected?"),
)


def judge(case, run: dict | None = None, servers: list[dict] = ()) -> dict:
    """The questions with their answers. `run` is what Invoke-AfaSweep.ps1 wrote about itself (sweep-run.json), `servers` how the runs over SSH went, the newest last."""
    run, c = run if isinstance(run, dict) else {}, case.campaign
    said = {"beginning": _beginning(c), "reach": _reach(case, run), "named": _named(case, run), "answered": _answered(case, run, servers), "searched": _searched(run), "clocks": _clocks(c), "erased": _erased(case), "over": _over(case)}
    rows = [{"id": k, "question": q, "state": said[k][0], "because": said[k][1], "next": said[k][2]} for k, q in QUESTIONS]
    yes = sum(r["state"] == "yes" for r in rows)
    whole = yes == len(rows)
    times = [t for t in (r.get("ts") for r in c["timeline"] if isinstance(r, dict)) if timeutil.parse(t)]
    n = len(c["hosts"]) + len(_servers(c))
    return {"complete": whole, "yes": yes, "of": len(rows), "questions": rows, "hosts": n, "first": min(times, key=timeutil.key, default=""), "last": max(times, key=timeutil.key, default=""), "limits": LIMITS,
            "text": f"The timeline is complete as far as these {n} host(s) can show: all {len(rows)} questions are answered." if whole else f"The timeline is not complete yet: {yes} of {len(rows)} questions are answered with yes."}


def render_terminal(r: dict) -> str:
    mark = {"yes": "yes    ", "no": "NO     ", "unsure": "unsure "}
    out = [r["text"], ""]
    for q in r["questions"]:
        out.append(f"  {mark[q['state']]}{q['question']}")
        out += [f"           {x}" for x in q["because"]] + [f"           Next: {x}" for x in q["next"]]
    return "\n".join(out)
