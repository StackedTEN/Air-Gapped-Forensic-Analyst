"""Frequency stacking: what sits on only one or two of the hosts in a case.

Most hosts of a kind run the same services, drivers, tasks, autoruns and programs. What only one or
two of them have is worth a look. Rare is a LEAD and never a verdict: a host with a job of its own
has rare things for good reasons, so nothing here maps to ATT&CK or changes a host's conclusion.

Like is compared with like. Hosts are grouped by role (domain controller, server, workstation) from
the manifest, a host whose source was not read in full is left out of that kind's N, and parts that
differ on every machine (user names, SIDs, GUIDs, version folders, the host's own name, the suffix
of per-user services) are leveled before comparing. What is shown is always the row as collected.
"""

from __future__ import annotations

import re

from . import coverage as _coverage
from .findings import cite, file_name

MIN_HOSTS = 5               # hosts of one role below which nothing is called rare
WIDE = 8                    # from this many hosts, "rare" is one or two of N; below it, only one

NOTE = "Rare is a lead, not a verdict: a host with a job of its own has rare items for good reasons."
LIMITS = [
    "What is on every host, or on most of them, is not listed. An attacker who reached the whole fleet looks ordinary here.",
    "Items are compared by name and path. A file replaced in place, under its usual name and path, is not seen.",
    "Services, drivers, tasks, autoruns and processes are what the host reported at collection. Something hidden from "
    "Windows, or already gone, is not in them.",
    "Autoruns are the Run keys of the machine and of the collecting account, not of every user.",
]

# kind -> (Evidence field, the collector's name for the source, the file in the package)
KINDS = {
    "service": ("services", "services", "services.json"),
    "driver": ("drivers", "drivers", "drivers.json"),
    "task": ("tasks", "scheduled tasks", "tasks.json"),
    "autorun": ("registry", "run keys", "registry.json"),
    "process": ("processes", "processes", "processes.json"),
}
_NEEDS = {
    "service": ["who installed it and when (System 7045, Security 4697)"],
    "driver": ["who installed it and when (System 7045, Security 4697; Sysmon 6 for its loading)"],
    "task": ["who created it and when (Security 4698, TaskScheduler 106)"],
    "autorun": ["when the value was written (the Run key's last write time)"],
    "process": ["what started it (Security 4688 or Sysmon 1)"],
}
_ALWAYS = ["the file's hash and signature", "whether the people who run the host know it"]


def role_of(meta: dict | None) -> str:
    """The host's role from its own manifest: DomainRole first, then the name of its Windows edition."""
    meta = meta or {}
    try:
        n = int(meta.get("domain_role"))
        return "domain controller" if n >= 4 else "server" if n >= 2 else "workstation"
    except (TypeError, ValueError):
        os_name = str(meta.get("os") or "").lower()
        return "server" if "server" in os_name else "workstation" if "windows" in os_name else "role not recorded"


def level(text: str, host: str = "") -> str:
    """A path or command with the parts that differ from machine to machine replaced by a mark.

    Every rule here can hide an outlier, so each is as narrow as the difference it is for: a version
    only as a folder of its own (an address in a command line stays), Windows only on drive C."""
    t = re.sub(r"\s+", " ", str(text or "").strip().lower().replace('"', ""))
    t = re.sub(r"^\\\?\?\\", "", t)
    t = re.sub(r"%(?:systemroot|windir)%|\\systemroot(?=\\)|\bc:\\windows(?=\\|$)", "<windows>", t)
    t = re.sub(r"^system32\\", r"<windows>\\system32\\", t)
    t = t.replace("%programfiles%", "c:\\program files").replace("%programdata%", "c:\\programdata")
    t = re.sub(r"\\users\\(?!public\\|default\\|all users\\)[^\\]+\\", r"\\users\\<user>\\", t)
    t = re.sub(r"s-1-5-21(?:-\d+){3,4}", "<sid>", t)
    t = re.sub(r"\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?", "<guid>", t)
    # c:\app\1.2.3\ or vendor_1.2.3_x64__id\, never \\10.0.0.5\share or -server 10.0.0.5
    t = re.sub(r"(?<=[^\\]\\)\d+(?:\.\d+){2,}(?:-\d+)?(?=\\)|(?<=[a-z]_)\d+(?:\.\d+){2,}(?=_)", "<version>", t)
    if host:
        short = re.escape(host.split(".")[0].lower())
        t = re.sub(rf"(?<![a-z0-9<]){short}(?![a-z0-9>])", "<host>", t)
    return t


def _level_name(name: str, host: str = "") -> str:
    # a per-user service carries its logon session's number: CDPUserSvc_5a3bc
    return re.sub(r"_(?=[0-9a-f]*\d)[0-9a-f]{4,8}$", "_<session>", level(name, host))


def _image(text: str) -> str:
    """The program or driver file a leveled command starts, arguments left off."""
    m = re.match(r"(.+?\.(?:exe|sys|dll|com|scr|bat|cmd|ps1|vbs|js))(?=\s|,|$)", text)
    return m.group(1) if m else text


def _forms(name: str, what: str, host: str) -> list[tuple]:
    n, w = _level_name(name), level(what)
    image = _image(w)
    return [(n, w), (n, image + level(w[len(image):], host) if len(w) > len(image) else w), (_level_name(name, host), level(what, host))]


def _rows(kind: str, ev) -> tuple[list[tuple], int]:
    """([(name, what it runs, row)] as collected, rows that name no file)."""
    out, blank = [], 0
    for r in getattr(ev, KINDS[kind][0]) or []:
        if kind == "autorun":
            if r.get("category") != "run":
                continue
            name, what = f"{r.get('hive', '')}\\{r.get('key', '')}\\{r.get('value_name', '')}", r.get("value_data")
        elif kind == "task":
            name, what = f"{r.get('path') or ''}{r.get('name') or ''}", r.get("action")
        else:
            name, what = r.get("name"), r.get("path")
        if not what and kind == "process":
            cmd = str(r.get("cmdline") or "")
            what = _image(cmd.replace('"', "").strip()) if "\\" in cmd else ""
            if not what:
                blank += 1              # Windows gives no path for its protected processes
                continue
        out.append((str(name or ""), str(what or ""), r))
    return out, blank


def _readable(kind: str, ev) -> str:
    """'' when this host's listing is complete, or why it is left out."""
    field, source, _ = KINDS[kind]
    state = _coverage.source_state(ev, source)
    if state in ("read", "absent"):
        return ""
    if state == _coverage.NOT_COLLECTED:
        # packages from before 2.9 record no states; a listing that is there was read
        return "" if getattr(ev, field) else state
    return "read only in part" if state == "partial" else state


def _origin(kind: str, ev, name: str) -> list[str]:
    """The host's own records of the item arriving, when it logged them."""
    want = {"service": (7045, 4697), "driver": (7045, 4697), "task": (4698, 106)}.get(kind, ())
    field = "task_name" if kind == "task" else "service_name"
    return [cite(e, ev.host) for e in ev.events if e.get("event_id") in want
            and str(e.get(field) or "").lower().lstrip("\\") == name.lower().lstrip("\\")][:3]


def _newest(kind: str, ev):
    """What the host had last: of several collections the newest that asked for this listing. A program that was updated in between is not two."""
    source = KINDS[kind][1]
    return next((p for p in reversed(ev.parts) if _coverage.source_state(p, source) != "skipped" and (_coverage.source_state(p, source) != _coverage.NOT_COLLECTED or getattr(p, KINDS[kind][0]))), ev.parts[-1] if ev.parts else ev)


def _gone(kind: str, ev, now) -> list[tuple[str, str, str]]:
    """(name, what it runs, collection) of what only an older collection of this host has. Running processes come and go, so they are left out."""
    if len(ev.parts) < 2 or kind == "process":
        return []
    have, out = {(n.lower(), w.lower()) for n, w, _ in _rows(kind, now)[0]}, {}
    for p in ev.parts:
        if p is not now:
            out |= {(n.lower(), w.lower()): (n, w, p.label) for n, w, _ in _rows(kind, p)[0]}
    return [v for k, v in out.items() if k not in have]


def _plural(role: str, n: int) -> str:
    many = "hosts of unrecorded role" if role == "role not recorded" else f"{role}s"
    return f"{n} {many if n != 1 else many.replace('hosts', 'host', 1) if role == 'role not recorded' else role}"


def stack(evidence: dict, kind: str | None = None, host: str | None = None) -> dict:
    """What only one or two hosts of a role have. `evidence` is host -> Evidence."""
    from .sysmon import _user_writable
    if kind and kind not in KINDS:
        return {"error": f"unknown kind: {kind} (one of {', '.join(KINDS)})", "count": 0, "items": []}
    roles: dict[str, list[str]] = {}
    for h, ev in evidence.items():
        roles.setdefault(role_of(ev.host_meta), []).append(h)
    role = {h: r for r, hs in roles.items() for h in hs}
    items, apart, summary = [], [], []
    for k in [kind] if kind else list(KINDS):
        now = {h: _newest(k, ev) for h, ev in evidence.items()}
        why = {h: _readable(k, ev) for h, ev in now.items()}
        listed, blanks = {}, {}
        for h, ev in now.items():
            listed[h], blanks[h] = _rows(k, ev)
            if not why[h] and blanks[h] > len(listed[h]):
                why[h] = "most rows have no path"
        # a host's own name is leveled only where it must be: first the row as it stands, then its
        # arguments, then all of it. The first form another host has too is the one compared.
        forms: dict[tuple, set] = {}
        for h, rows in listed.items():
            for name, what, _ in rows:
                for key in _forms(name, what, h):
                    forms.setdefault(key, set()).add(h)
        seen: dict[tuple, dict[str, tuple]] = {}
        for h, rows in listed.items():
            for name, what, row in rows:
                mine = _forms(name, what, h)
                key = next((x for x in mine if len(forms[x]) > 1), mine[-1])
                seen.setdefault(key if k != "process" else ("", key[1]), {}).setdefault(h, (name, what, row))
        groups, compared = [], set()
        for r, members in sorted(roles.items()):
            on = sorted(h for h in members if not why[h])
            small = len(on) < MIN_HOSTS
            compared |= set() if small else set(on)
            groups.append({"role": r, "n": len(on), "of": len(members), "hosts": on, "too_small": small})

        def aside(h: str) -> str:
            """Why a host is not part of any count."""
            return why[h] or f"too few of its role ({role[h]})"

        def shown(h: str, found: dict) -> dict:
            name, what, row = found[h]
            return {"host": h, "file": KINDS[k][2], "name": name, "runs": what, "records": _origin(k, evidence[h], name),
                    "started": str(row.get("created") or "") if k == "process" else "", **({"collection": now[h].label} if now[h].label else {})}

        for key, found in seen.items():
            if not compared & set(found):
                hosts = sorted(found)
                name, what, _ = found[hosts[0]]
                apart.append({"kind": k, "name": name, "runs": what, "hosts": hosts,
                              "why": "; ".join(f"{h}: {aside(h)}" for h in hosts)})
        for h, ev in evidence.items():
            apart += [{"kind": k, "name": n, "runs": w, "hosts": [h], "why": f"{h}: it was there when collected {at}, and not when collected {now[h].label}"} for n, w, at in _gone(k, ev, now[h])]
        for g in groups:
            if g["too_small"]:
                continue
            on, n = set(g["hosts"]), g["n"]
            most = 1 if n < WIDE else 2
            usual: dict[str, tuple] = {}            # a name -> (on how many hosts, what it runs there)
            for key, found in seen.items():
                here = on & set(found)
                if len(here) * 2 > n:
                    name = _level_name(found[min(here)][0], min(here))
                    usual[name] = max(usual.get(name, (0, "", "")), (len(here), key[1], found[min(here)][1]))
            for key, found in seen.items():
                here = sorted(on & set(found))
                if not here or len(here) > most:
                    continue
                name, what, _ = found[here[0]]
                also = [{"host": h, "why": aside(h) if h not in compared else role[h]} for h in sorted(set(found) - on)]
                u = usual.get(_level_name(name, here[0])) if name else None
                items.append({
                    "kind": k, "name": name, "runs": what, "image": _image(key[1]), "role": g["role"], "n": n,
                    "count": len(here), "hosts": here, "also_on": also, "writable": _user_writable(what),
                    "usual": {"runs": u[2], "count": u[0]} if u else None,
                    "evidence": [shown(h, found) for h in here], "needs": _NEEDS[k] + _ALWAYS,
                    "statement": f"{k} {name or file_name(what)} is on {len(here)} of {_plural(g['role'], n)}: {', '.join(here)}."
                                 + (f" On {u[0]} of them the same name runs {u[2]}." if u else "")
                                 + (" Also on " + ", ".join(f"{a['host']} ({a['why']})" for a in also) + ", outside this count." if also else "")})
        summary.append({"kind": k, "distinct": len(seen), "groups": groups, "no_path": {h: n for h, n in blanks.items() if n},
                        "left_out": [{"host": h, "reason": w} for h, w in why.items() if w]})
    # one file behind several rare items on the same host reads as one thing
    files: dict[tuple, set] = {}
    for r in items:
        for h in r["hosts"]:
            files.setdefault((r["image"], h), set()).add(r["kind"])
    for r in items:
        r["same_file"] = sorted(set().union(*(files[(r["image"], h)] for h in r["hosts"])) - {r["kind"]}) if r["image"] else []
    items.sort(key=lambda r: (0 if r["usual"] else 1 if r["writable"] else 2, not r["same_file"], r["count"],
                              list(KINDS).index(r["kind"]), r["name"].lower(), r["runs"].lower()))
    big = [(s["kind"], g) for s in summary for g in s["groups"] if not g["too_small"]]
    if host:
        items = [r for r in items if host in r["hosts"] or any(a["host"] == host for a in r["also_on"])]
        apart = [r for r in apart if host in r["hosts"]]
    if not big:
        apart = []
    return {"count": len(items), "stacked": bool(big), "minimum_hosts": MIN_HOSTS, "host_count": len(evidence), "host": host or "",
            "roles": {r: sorted(h) for r, h in sorted(roles.items())}, "kinds": summary, "items": items, "apart": apart,
            "apart_count": len(apart), "quiet": "" if items else _quiet(big, summary, host),
            "notes": _notes(big, summary, roles), "limits": LIMITS}


def _quiet(big: list, summary: list, host: str | None) -> str:
    """What an empty answer means, and no more than that."""
    if not big:
        return "Too few hosts to compare, so nothing is called rare. That is not a clean result."
    if host:
        off = [s["kind"] for s in summary if not any(host in g["hosts"] and not g["too_small"] for g in s["groups"])]
        if len(off) == len(summary):
            return f"{host} was not compared with other hosts, so this says nothing about it."
        return f"Nothing on {host} is rare in what it was compared for." + (f" It was not compared for: {', '.join(off)}." if off else "")
    one = sorted({g["n"] for _, g in big if g["n"] < WIDE})
    return ("Nothing compared sits on only one host" + (" (or two, among eight hosts or more)" if any(g["n"] >= WIDE for _, g in big) else "")
            + "." + (f" With {' or '.join(map(str, one))} hosts, something on two of them is not listed." if one else ""))


def _notes(big: list, summary: list, roles: dict) -> list[str]:
    if not big:
        notes = [f"The fleet is too small to stack: it takes at least {MIN_HOSTS} hosts of one role with the source read. "
                 "Nothing is called rare here, and that is not a clean result."]
    else:
        notes = [NOTE]
        few = [_plural(r, len(h)) for r, h in sorted(roles.items()) if len(h) < MIN_HOSTS]
        if few:
            notes.append(f"Too few to compare among themselves: {', '.join(few)} (it takes {MIN_HOSTS}). What no compared host has "
                         "is listed apart, because it cannot be told from their role.")
    for s in summary:
        for g in s["groups"]:
            if g["too_small"] and g["of"] >= MIN_HOSTS:
                notes.append(f"{s['kind']}: only {g['n']} of {_plural(g['role'], g['of'])} have a complete listing, too few to compare.")
        if s["left_out"]:
            notes.append(f"{s['kind']}: left out of the count, listing not complete: "
                         + ", ".join(f"{x['host']} ({x['reason']})" for x in s["left_out"]) + ".")
        if s["no_path"]:
            most = sorted(s["no_path"].items(), key=lambda x: (-x[1], x[0]))
            notes.append("Running processes with no path or command recorded were not compared: "
                         + ", ".join(f"{h} ({n})" for h, n in most[:10]) + (f" and {len(most) - 10} more hosts" if len(most) > 10 else "") + ".")
    return notes
