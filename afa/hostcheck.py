"""The light checks of many hosts (v2.16): what the collector's -Sweep brought back, read offline.

A host ends in one of three states: hit, clean in what was read, or not reached. A light check looks for a
list of indicators in a few places and keeps only the rows that match. It is never a collection and never a
verdict on a host, so nothing here enters a case: it says where to collect next. The state is worked out from
the sources and the rows, and a result whose file does not match its manifest is not used.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import timeutil

LIMITS = ["Clean means that none of the indicators was in what this check read on that host. It is not a finding that the host is clean.",
          "Not reached says nothing about a host. Look at it another way: in the customer's EDR, or by a local collection."]
_READ = ("read", "partial")
# a file, a path or an account that shows on this many of the machines that answered is part of everyday work there. An
# address, a domain or a hash that the analysis named never is, however many machines have it, and nothing a person gave is.
WEAK, ORDINARY_HOSTS, ORDINARY_PART = {"path", "filename", "account", "registry"}, 5, 0.25


def _text(v, most: int = 2000) -> str:
    """Text from a checked host: one line, printable, bounded."""
    return "" if v is None else "".join(c if c.isprintable() else " " if c in "\r\n\t" else "?" for c in str(v)[:most])


def _rows(v) -> list[dict]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _object(path: Path) -> tuple[dict, bytes]:
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} does not hold one object")
    return data, raw


def _one(folder: Path) -> dict:
    manifest, _ = _object(folder / "manifest.json")
    if manifest.get("kind") != "light check":
        raise ValueError("not a light check")
    data, raw = _object(folder / "sweep.json")
    listed = [f for f in _rows(manifest.get("files")) if f.get("name") == "sweep.json"]
    if len(listed) != 1 or hashlib.sha256(raw).hexdigest().upper() != _text(listed[0].get("sha256")).upper():
        raise ValueError("sweep.json does not match the hash in its manifest")
    host = data.get("host") if isinstance(data.get("host"), dict) else {}
    sources = [{k: _text(s.get(k)) for k in ("source", "location", "state", "count", "detail", "back_to")} for s in _rows(data.get("sources"))]
    hits = []
    for h in _rows(data.get("hits")):
        row = h.get("row") if isinstance(h.get("row"), dict) else {}
        what = ", ".join(f"{k}: {_text(v, 400)}" for k, v in row.items() if _text(v).strip() not in ("", "-"))
        hits.append({"value": _text(h.get("value")), "type": _text(h.get("type")), "source": _text(h.get("source")), "matched": _text(h.get("matched")), "ts": _text(h.get("ts")), "record_id": _text(h.get("record_id")), "what": what})
    kept: dict = {}
    for h in hits:
        kept[h["source"], h["value"]] = kept.get((h["source"], h["value"]), 0) + 1
    cut = []
    for n in _rows(data.get("hit_counts")):
        have, count = kept.get((_text(n.get("source")), _text(n.get("value"))), 0), n.get("count")
        if isinstance(count, int) and count > have:
            cut.append({"source": _text(n.get("source")), "value": _text(n.get("value")), "count": count, "kept": have})
    days = data.get("days")
    return {"cut": cut, "days": days if isinstance(days, int) and 0 < days <= 366 else 7, "domain": _text(host.get("domain")), "target": _text(manifest.get("target")) or _text(host.get("computer")), "computer": _text(host.get("computer")), "ips": [_text(a) for a in host.get("ips") or []] if isinstance(host.get("ips"), list) else [],
            "at": _text(data.get("finished_at")), "written": _text(manifest.get("collected_at")), "folder": folder.name, "sources": sources, "hits": hits, "own_logons_set_aside": _text(data.get("own_logons_set_aside") or 0),
            "indicators": [{"value": _text(i.get("value")), "type": _text(i.get("type"))} for i in _rows(data.get("indicators"))]}


def _gaps(c: dict) -> list[str]:
    """What the check could not see on this host, source by source."""
    out = []
    end = timeutil.parse(c["at"])
    for s in c["sources"]:
        why = f": {s['detail']}" if s["detail"] else ""
        if s["state"] == "absent":
            out.append(f"{s['source']}: not on this host")
        elif s["state"] not in _READ:
            out.append(f"{s['source']}: {s['state'] or 'state not known'}{why}")
        else:
            begin = timeutil.parse(s["back_to"])
            short = bool(s["back_to"]) and (not begin or not end or (end - begin).total_seconds() < c["days"] * 86400 - 3600)
            if s["state"] == "partial" or why or short:
                out.append(f"{s['source']}: {'read in part' if s['state'] == 'partial' else 'read'}{why}" + (f"; back to {s['back_to']}" if short else ""))
    for n in c["cut"]:
        out.append(f"only the first {n['kept']} of {n['count']} rows for {n['value']} in {n['source']} were kept")
    return out


def _ordinary(hosts: list[dict], given) -> list[dict]:
    """What so many machines have that finding it says nothing: frequency stacking's thought, for the pivots. Marks the hosts on which nothing else was found."""
    given, on, kind = {str(g).lower() for g in given}, {}, {}
    for h in hosts:
        for v in h["values"]:
            on.setdefault(v.lower(), []).append(h["target"])
        kind.update({x["value"].lower(): x["type"] for x in h["hits"]})
    rows = [{"value": next(v for h in hosts for v in h["values"] if v.lower() == k), "type": kind.get(k, ""), "hosts": len(t), "of": len(hosts)} for k, t in on.items()
            if kind.get(k) in WEAK and k not in given and len(t) >= ORDINARY_HOSTS and len(t) >= ORDINARY_PART * len(hosts)]
    names = {r["value"].lower() for r in rows}
    for h in hosts:
        h["ordinary_only"] = bool(h["values"]) and all(v.lower() in names for v in h["values"])
    return sorted(rows, key=lambda r: (-r["hosts"], r["value"].lower()))


def load(folder, given=()) -> dict:
    """Every light check under a folder: one entry per host, with every round's hits, and the hosts not reached."""
    folder, found, rejected = Path(folder), [], []
    for d in sorted(p for p in folder.iterdir() if p.is_dir()):
        if not (d / "manifest.json").is_file():
            rejected.append({"file": d.name, "reason": "it has no manifest; the run may have been stopped while it was written"})
            continue
        try:
            found.append(_one(d))
        except (ValueError, OSError, RecursionError) as exc:
            rejected.append({"file": d.name, "reason": f"{exc}"})
    late: dict = {}
    asked: dict = {}
    silent: dict = {}
    for f in sorted(folder.glob("sweep-summary-*.json")):
        try:
            data, _ = _object(f)
        except (ValueError, OSError, RecursionError) as exc:
            rejected.append({"file": f.name, "reason": f"{exc}"})
            continue
        at = _text(data.get("finished_at"))
        when = at or _text(data.get("started_at"))      # the workstation's clock, as in a check's manifest: a host's own can be wrong
        for t in data.get("asked") if isinstance(data.get("asked"), list) else []:
            asked.setdefault(_text(t).lower(), _text(t))
            if not at:
                silent.setdefault(_text(t).lower(), "the check was stopped before this host answered")
                late[_text(t).lower()] = max(when, late.get(_text(t).lower(), when), key=timeutil.key)
        for n in _rows(data.get("not_reached")):
            silent[_text(n.get("target")).lower()] = _text(n.get("reason")) or "no reason was recorded"
            late[_text(n.get("target")).lower()] = max(when, late.get(_text(n.get("target")).lower(), when), key=timeutil.key)
    hosts: dict = {}
    for c in sorted(found, key=lambda c: (timeutil.key(c["written"]), c["folder"])):
        hosts.setdefault(c["target"].lower(), []).append(c)
    out = []
    for key, runs in sorted(hosts.items()):
        last, hits, had = runs[-1], [], set()
        for c in runs:
            for h in c["hits"]:
                k = (h["value"].lower(), h["source"], h["ts"], h["record_id"], h["what"])
                if k not in had:
                    had.add(k)
                    hits.append(h)
        read = [s for s in last["sources"] if s["state"] in _READ]
        if not hits and not [s for s in read if s["source"] != "named paths"]:        # that a named file is not there is too little to go by
            silent[key] = "it answered, and nothing on it could be read"
            continue
        gaps = _gaps(last)
        if key in silent and timeutil.key(late[key]) > timeutil.key(last["written"]):
            gaps.append(f"it was asked again later and not reached ({silent[key]}), so newer indicators were not checked")
        hits.sort(key=lambda h: (h["type"] == "account", h["value"].lower(), h["source"], timeutil.key(h["ts"])))
        out.append({"target": last["target"], "computer": last["computer"], "domain": last["domain"], "ips": last["ips"], "state": "hit" if hits else "clean", "at": last["at"], "checks": len(runs), "own_logons_set_aside": last["own_logons_set_aside"], "hits": hits,
                    "values": list(dict.fromkeys(h["value"] for h in hits)), "accounts_only": bool(hits) and all(h["type"] == "account" for h in hits),
                    "read": [s["source"] for s in read], "sources": last["sources"], "gaps": gaps, "indicators": sorted({i["value"].lower() for c in runs for i in c["indicators"]})})
    answered = {h["target"].lower() for h in out}
    for k, v in asked.items():              # asked, and neither a result nor a reason: said, never dropped
        if k not in answered:
            silent.setdefault(k, "no result was kept for it")
    lost = [{"target": asked.get(k, k), "reason": v} for k, v in sorted(silent.items()) if k not in answered]
    out.sort(key=lambda h: (h["state"] != "hit", h["accounts_only"], h["target"].lower()))
    hit = sum(h["state"] == "hit" for h in out)
    return {"ordinary": _ordinary(out, given), "asked": len(out) + len(lost), "hit": hit, "clean": len(out) - hit, "no_answer": len(lost), "hosts": out, "not_reached": lost, "rejected": rejected, "limits": LIMITS}


def beside(result: dict, case, values: list[str]) -> dict:
    """The same answer beside a case: which hosts have a package since, and which indicators a host was never checked for."""
    have = {h.lower().split(".")[0] for h in case.evidence}
    for h in result["hosts"]:
        h["collected"] = h["computer"].lower() in have
        missed = [v for v in values if v.lower() not in h["indicators"]]
        if missed and not h["collected"]:
            h["gaps"].append(f"not checked for {len(missed)} of the {len(values)} indicators: {', '.join(missed[:5])}" + (" ..." if len(missed) > 5 else ""))
    return result
