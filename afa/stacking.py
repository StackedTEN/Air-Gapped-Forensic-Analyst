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
    """A path or command with the parts that differ from machine to machine replaced by a mark."""
    t = re.sub(r"\s+", " ", str(text or "").strip().lower().replace('"', ""))
    t = re.sub(r"^\\\?\?\\", "", t)
    t = re.sub(r"%(?:systemroot|windir)%|\\systemroot(?=\\)|\b[a-z]:\\windows(?=\\|$)", "<windows>", t)
    t = re.sub(r"^system32\\", r"<windows>\\system32\\", t)
    t = t.replace("%programfiles%", "c:\\program files").replace("%programdata%", "c:\\programdata")
    t = re.sub(r"\\users\\(?!public\\|default\\|all users\\)[^\\]+\\", r"\\users\\<user>\\", t)
    t = re.sub(r"s-1-5-21(?:-\d+){3,4}", "<sid>", t)
    t = re.sub(r"\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?", "<guid>", t)
    if host:
        short = re.escape(host.split(".")[0].lower())
        t = re.sub(rf"(?<![a-z0-9]){short}(?![a-z0-9])", "<host>", t)
    return re.sub(r"(?<![\w.])\d+(?:\.\d+){2,}(?:-\d+)?(?![\w.])", "<version>", t)


def _level_name(name: str, host: str) -> str:
    # a per-user service carries its logon session's number: CDPUserSvc_5a3bc
    return re.sub(r"_(?=[0-9a-f]*\d)[0-9a-f]{4,8}$", "_<session>", level(name, host))


def _image(text: str) -> str:
    """The program or driver file a leveled command starts, arguments left off."""
    m = re.match(r"(.+?\.(?:exe|sys|dll|com|scr|bat|cmd|ps1|vbs|js))(?=\s|,|$)", text)
    return m.group(1) if m else text


def _rows(kind: str, ev) -> tuple[list[tuple], int]:
    """([(name, what it runs, name as shown, command as shown, row)], rows that name no file)."""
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
            blank += 1                  # Windows gives no path for its protected processes
            continue
        out.append((_level_name(name or "", ev.host), level(what, ev.host), str(name or ""), str(what or ""), r))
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


def stack(evidence: dict, kind: str | None = None, host: str | None = None) -> dict:
    """What only one or two hosts of a role have. `evidence` is host -> Evidence."""
    from .sysmon import _user_writable
    kinds = [kind] if kind else list(KINDS)
    if kind and kind not in KINDS:
        return {"error": f"unknown kind: {kind} (one of {', '.join(KINDS)})", "count": 0, "items": []}
    roles: dict[str, list[str]] = {}
    for h, ev in evidence.items():
        roles.setdefault(role_of(ev.host_meta), []).append(h)
    items, own_role, summary = [], [], []
    for k in kinds:
        left_out = [{"host": h, "reason": why} for h, ev in evidence.items() if (why := _readable(k, ev))]
        out_names = {x["host"] for x in left_out}
        seen: dict[tuple, dict[str, tuple]] = {}
        no_path = 0
        for h, ev in evidence.items():
            rows, blank = _rows(k, ev)
            no_path += blank
            for name, what, shown, cmd, row in rows:
                key = (what,) if k == "process" else (name, what)
                seen.setdefault(key, {}).setdefault(h, (name, shown, cmd, row))
        groups = []
        for role, members in sorted(roles.items()):
            on = [h for h in members if h not in out_names]
            groups.append({"role": role, "n": len(on), "hosts": sorted(on), "too_small": len(on) < MIN_HOSTS})
        by_name: dict[str, list[tuple]] = {}
        for key, found in seen.items():
            by_name.setdefault(next(iter(found.values()))[0], []).append((key, found))
        for g in groups:
            on, n = set(g["hosts"]), g["n"]
            most = 1 if n < WIDE else 2
            for key, found in seen.items():
                here = sorted(on & set(found))
                if not here:
                    continue
                elsewhere = sorted(set(found) - on)
                name, shown, cmd, _ = found[here[0]]
                row = {"kind": k, "name": shown, "runs": cmd, "image": _image(key[-1]), "role": g["role"],
                       "n": n, "count": len(here), "hosts": here, "also_on": elsewhere}
                if g["too_small"]:
                    if not elsewhere:
                        own_role.append(row)
                    continue
                if len(here) > most:
                    continue
                usual = max(((len(on & set(f)), kk, f) for kk, f in by_name[name] if kk != key),
                            key=lambda x: (x[0], x[1]), default=None)
                differs = bool(name) and usual is not None and usual[0] * 2 > n
                if differs:
                    h0 = sorted(on & set(usual[2]))[0]
                    row["usual"] = {"runs": usual[2][h0][2], "count": usual[0]}
                row["writable"] = _user_writable(cmd)
                row["evidence"] = [{"host": h, "file": KINDS[k][2], "name": found[h][1], "runs": found[h][2],
                                    "records": _origin(k, evidence[h], found[h][1]),
                                    "started": str(found[h][3].get("created") or "") if k == "process" else ""}
                                   for h in here]
                row["needs"] = _NEEDS[k] + _ALWAYS
                row["statement"] = (f"{k} {shown or file_name(cmd)} is on {len(here)} of {n} {g['role']}s: {', '.join(here)}."
                                    + (f" On {usual[0]} of them the same name runs {row['usual']['runs']}." if differs else "")
                                    + (f" Also on {', '.join(elsewhere)}, outside this group." if elsewhere else ""))
                items.append(row)
        summary.append({"kind": k, "distinct": len(seen), "groups": groups, "left_out": left_out,
                        "no_path": no_path})
    # one file behind several rare items on the same host reads as one thing
    for r in items:
        r["same_file"] = sorted({o["kind"] for o in items if o is not r and o["image"] and o["image"] == r["image"]
                                 and o["kind"] != r["kind"] and set(o["hosts"]) & set(r["hosts"])})
    items.sort(key=lambda r: (0 if r.get("usual") else 1 if r["writable"] else 2, not r["same_file"], r["count"],
                              list(KINDS).index(r["kind"]), r["name"].lower(), r["runs"].lower()))
    if host:
        items = [r for r in items if host in r["hosts"]]
        own_role = [r for r in own_role if host in r["hosts"]]
    small = sorted({(g["role"], g["n"]) for s in summary for g in s["groups"] if g["too_small"]})
    stacked = any(not g["too_small"] for s in summary for g in s["groups"])
    notes = [NOTE]
    if not stacked:
        own_role = []
        notes = [f"The fleet is too small to stack: it takes at least {MIN_HOSTS} hosts of one role with the source read. "
                 "Nothing is called rare here, and that is not a clean result."]
    elif small:
        notes.append("Too few to compare among themselves: " + ", ".join(f"{r} ({n})" for r, n in small) +
                     f" (it takes {MIN_HOSTS}). What only they have is listed apart, because it cannot be told from their role.")
    for s in summary:
        if s["left_out"]:
            notes.append(f"{s['kind']}: left out of the count, listing not complete: "
                         + ", ".join(f"{x['host']} ({x['reason']})" for x in s["left_out"]) + ".")
        if s["no_path"]:
            notes.append(f"{s['no_path']} running process rows had no path recorded and were not compared.")
    return {"count": len(items), "stacked": stacked, "minimum_hosts": MIN_HOSTS, "host_count": len(evidence),
            "roles": {r: sorted(h) for r, h in sorted(roles.items())}, "kinds": summary, "items": items,
            "own_role": own_role, "own_role_count": len(own_role), "notes": notes, "limits": LIMITS}
