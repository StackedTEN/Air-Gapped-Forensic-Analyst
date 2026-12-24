"""The evidence register (v2.8): a record of everything that came into the case.

On a remote engagement most evidence does not come from the collector. The customer's
staff send firewall and VPN exports, an ESXi support bundle, a folder of logs. Each item
has to be hashed the moment it arrives and tied to who sent it, when and how, or nobody
can later show that the file the report rests on is the file the customer handed over.

`intake()` hashes every file it is given (folders are walked) and appends one entry per
file to a JSON-lines register. Each entry carries the SHA-256 of the entry before it, so
the register is a hash chain: editing, deleting or reordering any past entry breaks every
link after it, and `verify()` says exactly where. A collection package is also
custody-checked on arrival, and the result is written into its entries.

The register only reads the evidence; it never moves or changes a file.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
LOCK = threading.RLock()      # two entries written at once would name the same one before them


def _sha256(path: Path, tick=None) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            if tick:
                tick()
            h.update(chunk)
    return h.hexdigest().upper()


def _entry_hash(entry: dict) -> str:
    """SHA-256 over the entry's canonical JSON, without its own hash field."""
    body = {k: v for k, v in entry.items() if k != "entry_sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def read(register: str | Path) -> list[dict]:
    p = Path(register)
    if not p.exists():
        return []
    with LOCK:                      # never half a line
        text = p.read_text(encoding="utf-8-sig")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _files_of(path: Path) -> list[Path]:
    if path.is_dir():
        return sorted(f for f in path.rglob("*") if f.is_file())
    return [path]


def _package_custody(path: Path) -> dict | None:
    """Custody result when the item is a collection package (folder or .zip with a manifest)."""
    from .package import verify_package
    is_pkg = (path.is_dir() and (path / "manifest.json").exists()) or path.suffix.lower() == ".zip"
    if not is_pkg:
        return None
    try:
        v = verify_package(path)
    except Exception as exc:          # not a package after all, or unreadable
        return {"checked": False, "reason": str(exc)}
    bad = [f["name"] for f in v["files"] if not f["ok"]]
    host = (v.get("manifest", {}).get("host", {}) or {}).get("computer", "")
    return {"checked": True, "ok": v["ok"], "host": host, "files": len(v["files"]), "failed": bad}


def intake(paths: list[str | Path], register: str | Path, case_id: str = "", received_from: str = "",
           received_via: str = "", note: str = "", recorded_by: str = "", tick=None) -> list[dict]:
    """Hash every file under `paths` and append one chained entry per file. Returns the new entries. `tick` is called while it hashes, and may stop it: then nothing is recorded."""
    reg = Path(register)
    reg.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    new: list[dict] = []
    for raw in paths:
        item = Path(raw)
        if not item.exists():
            raise FileNotFoundError(f"not found: {item}")
        custody = _package_custody(item)
        # a folder of packages: each of them is checked by itself
        inside = {c.name: _package_custody(c) for c in item.iterdir()} if item.is_dir() and custody is None else {}
        base = item if item.is_dir() else item.parent
        for f in _files_of(item):
            entry = {
                "recorded_at": now, "case_id": case_id,
                "item": str(item), "file": str(f.relative_to(base)) if item.is_dir() else f.name,
                "path": str(f.resolve()), "size": f.stat().st_size, "sha256": _sha256(f, tick),
                "received_from": received_from, "received_via": received_via, "note": note,
                "recorded_by": recorded_by,
                "package_custody": custody or inside.get(f.relative_to(base).parts[0]) if inside else custody,
            }
            new.append(entry)
    with LOCK:                      # hashing can take an hour. Only the chain itself has to be written by one at a time
        existing = read(reg)
        prev = existing[-1]["entry_sha256"] if existing else GENESIS
        seq = (existing[-1]["seq"] + 1) if existing else 1
        for n, e in enumerate(new):
            e = new[n] = {"seq": seq, **e, "prev_sha256": prev}
            e["entry_sha256"] = _entry_hash(e)
            prev, seq = e["entry_sha256"], seq + 1
        with reg.open("a", encoding="utf-8", newline="\n") as out:
            for e in new:
                out.write(json.dumps(e, sort_keys=True) + "\n")
    return new


def verify(register: str | Path, rehash: bool = False, tick=None) -> dict:
    """Check the chain (every entry's own hash and its link to the one before), and with
    rehash=True also re-hash every file still at its recorded path."""
    entries = read(register)
    problems: list[str] = []
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        if e.get("prev_sha256") != prev:
            problems.append(f"entry {e.get('seq', i)}: link broken (its prev_sha256 does not match the entry before it)")
        if _entry_hash(e) != e.get("entry_sha256"):
            problems.append(f"entry {e.get('seq', i)}: contents changed after it was recorded")
        prev = e.get("entry_sha256", "")
    changed, missing = [], []
    if rehash:
        for e in entries:
            p = Path(e.get("path", ""))
            if not p.exists():
                missing.append(e.get("path", ""))
            elif _sha256(p, tick) != e.get("sha256"):
                changed.append(e.get("path", ""))
    return {"ok": not problems and not changed, "entries": len(entries), "chain_problems": problems,
            "files_changed": changed, "files_missing": missing, "rehashed": rehash}
