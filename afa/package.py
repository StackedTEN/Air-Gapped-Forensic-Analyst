"""Collection packages.

A package is what the live collector produces: normalized artifact files plus a
`manifest.json` carrying chain-of-custody (case id, operator, host, collector
version, collection time) and a SHA-256 for every file. This module loads a
package into Evidence and verifies its integrity before analysis — because in a
real incident, evidence you can't vouch for is evidence you can't use.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import zipfile
from pathlib import Path

from . import capture, execution, journal, nameservers, sources
from .loader import Evidence
from .normalize import (normalize_browser, normalize_events, normalize_mft,
                        normalize_prefetch, normalize_shimcache, normalize_sysmon,
                        normalize_wmi)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _safe_extract(z: zipfile.ZipFile, dest: Path) -> None:
    """Extract a package zip. Windows PowerShell 5.1's Compress-Archive writes entry names
    with backslashes (evtx\\Security.evtx), which other systems would extract as one
    oddly named file, so both separators are treated as folders. Absolute paths and '..'
    are dropped: nothing is ever written outside the destination."""
    root = dest.resolve()
    for info in z.infolist():
        parts = [p for p in info.filename.replace("\\", "/").split("/") if p not in ("", ".", "..")]
        if parts and ":" in parts[0]:          # a drive letter ("C:"): never a path here
            parts = parts[1:]
        if not parts:
            continue
        target = root.joinpath(*parts)
        if root not in target.resolve().parents and target.resolve() != root:
            continue
        if info.is_dir() or info.filename.endswith(("/", "\\")):
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with z.open(info) as src, target.open("wb") as out:
            for chunk in iter(lambda: src.read(1 << 20), b""):
                out.write(chunk)


def _resolve_dir(path: str | Path) -> tuple[Path, tempfile.TemporaryDirectory | None]:
    p = Path(path)
    if p.is_dir():
        return p, None
    if p.suffix.lower() == ".zip":
        tmp = tempfile.TemporaryDirectory()
        with zipfile.ZipFile(p) as z:
            _safe_extract(z, Path(tmp.name))
        root = Path(tmp.name)
        # collector zips the contents directly; handle a nested folder too
        inner = [d for d in root.iterdir() if d.is_dir()]
        if not (root / "manifest.json").exists() and len(inner) == 1:
            root = inner[0]
        return root, tmp
    raise ValueError(f"not a package (dir or .zip): {path}")


def verify_package(path: str | Path) -> dict:
    """Recompute every file's hash and compare to the manifest."""
    root, tmp = _resolve_dir(path)
    try:
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8-sig"))
        if isinstance(manifest, dict) and manifest.get("kind") == "light check":
            raise ValueError("this is the result of a light check (-Sweep), not a collection: read it with `afa checks`")
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list) or not manifest["files"]:
            raise ValueError("its manifest.json names no files, so it is not a collection package")      # nothing checked is not the same as nothing changed
        results = []
        for entry in manifest["files"]:
            fp = root / entry["name"]
            actual = _sha256(fp) if fp.exists() else None
            results.append({"name": entry["name"], "expected": entry["sha256"],
                            "actual": actual, "ok": actual == entry["sha256"].upper(),
                            "raw": bool(entry.get("raw"))})
        return {"ok": all(r["ok"] for r in results), "manifest": manifest, "files": results}
    finally:
        if tmp:
            tmp.cleanup()


def _load_json(root: Path, name: str) -> list[dict]:
    fp = root / name
    if not fp.exists():
        return []
    data = json.loads(fp.read_text(encoding="utf-8-sig"))
    for r in data if isinstance(data, list) else [data]:
        if isinstance(r, dict):
            r.pop("collection", None)           # AFA's own word for where a row is from (joined.py), never the package's
    return data if isinstance(data, list) else [data]


def _load_obj(root: Path, name: str) -> dict:
    fp = root / name
    if not fp.exists():
        return {}
    data = json.loads(fp.read_text(encoding="utf-8-sig"))
    return data if isinstance(data, dict) else {}


def method_of(manifest: dict) -> dict:
    """How the package was made: the collector, its exact hash, the settings it ran with,
    and what happened to the raw logs. Empty values for packages that predate a field."""
    coll = manifest.get("collection", {}) or {}
    return {
        "collector_version": str(manifest.get("collector_version", "")),
        "collector_sha256": str(manifest.get("collector_sha256", "")),
        "live_memory_sha256": str(manifest.get("live_memory_sha256", "") or ""),
        "process_memory_sha256": str(manifest.get("process_memory_sha256", "") or ""),
        "operator": str(manifest.get("operator", "")),
        "case_id": str(manifest.get("case_id", "")),
        "profile": str(manifest.get("profile", "")),
        "collection_method": str(coll.get("method", "")),
        "workstation": str(coll.get("workstation", "")),
        "account": str(coll.get("account", "")),
        "started_at": str(coll.get("started_at", "")),
        "finished_at": str(coll.get("finished_at", "")),
        "parameters": dict(coll.get("parameters", {}) or {}),
        "raw_logs_staging": dict(manifest.get("raw_logs_staging", {}) or {}),
    }


def load_package(path: str | Path, verify: bool = True) -> tuple[Evidence, dict]:
    """Load a collection package into Evidence, returning (evidence, manifest).

    Raises if integrity verification fails (unless verify=False).
    """
    root, tmp = _resolve_dir(path)
    try:
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8-sig"))
        if verify:
            v = verify_package(root)
            if not v["ok"]:
                bad = [f["name"] for f in v["files"] if not f["ok"]]
                raise ValueError(f"package integrity check failed for: {', '.join(bad)}")
        ev = Evidence(
            events=normalize_events(root / "events.json") if (root / "events.json").exists() else [],
            registry=_load_json(root, "registry.json"),
            processes=_load_json(root, "processes.json"),
            network=_load_json(root, "network.json"),
            users=_load_json(root, "users.json"),
            services=_load_json(root, "services.json"),
            drivers=_load_json(root, "drivers.json"),
            programs=_load_json(root, "programs.json"),
            prefetch=normalize_prefetch(root / "prefetch.json") if (root / "prefetch.json").exists() else [],
            shimcache=normalize_shimcache(root / "shimcache.json") if (root / "shimcache.json").exists() else [],
            filesystem=normalize_mft(root / "filesystem.json") if (root / "filesystem.json").exists() else [],
            browser=normalize_browser(root / "browser.json") if (root / "browser.json").exists() else [],
            wmi=normalize_wmi(root / "wmi.json") if (root / "wmi.json").exists() else [],
            sysmon=normalize_sysmon(root / "sysmon.json") if (root / "sysmon.json").exists() else [],
            tasks=_load_json(root, "tasks.json"),
            collection_warnings=list(manifest.get("warnings", []) or []),
            file_scan=_load_obj(root, "file_scan.json"),
            volatile=_load_obj(root, "volatile.json"),
            live_memory=_load_obj(root, "live_memory.json"),
            process_memory=_load_obj(root, "process_memory.json"),
            transfer_tools=_load_json(root, "transfer_tools.json"),
            coverage=_load_obj(root, "coverage.json"),
            collection=manifest.get("collection", {}) or {},
            host_meta=manifest["host"] if isinstance(manifest.get("host"), dict) else {},
            source=str(path),
            host_name=str((manifest["host"] if isinstance(manifest.get("host"), dict) else {}).get("computer") or ""),
            memory_capture=capture.from_manifest(manifest),
            raw_logs=list(manifest.get("raw_logs", []) or []),
            method=method_of(manifest),
        )
        # v2.8: every event with a record number points at its row in the original log
        sources.annotate(ev.events, ev.raw_logs, ev.host)
        # v2.9: Amcache, SRUM and Shimcache, parsed from the hash-checked copies
        execution.load_raw(root, manifest, ev)
        nameservers.load(root, manifest, ev)
        # v2.14: the change journal, with its paths put together from the drive's folder names
        try:
            ev.journal = journal.from_package(root, manifest, ev.host)
            if ev.journal.get("file"):
                ev.parsed_files["change journal"] = {"file": ev.journal["file"], "parsed": ev.journal["parsed"], "error": "" if ev.journal["parsed"] else "it holds no valid record"}
        except Exception as exc:  # noqa: BLE001 - one damaged file never stops the rest of a package
            ev.journal = {"file": "journal.json", "sha256": "", "host": ev.host, "read": [], "unread": [], "journal": {}, "mft": {}, "own": True,
                          "error": f"could not be read: {type(exc).__name__}"}
        return ev, manifest
    finally:
        if tmp:
            tmp.cleanup()
