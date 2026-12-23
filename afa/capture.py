"""A memory image that the collector took before it collected anything else (v2.17): what the manifest says of it.

AFA captures and does not read an image. The image is not in the package, because it can hold passwords:
the manifest names its place, size and SHA-256. Nothing here is a finding.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

GOOD = {"captured": "A memory image was captured", "incomplete": "A memory image was captured and is not whole"}
NEXT = "AFA does not read an image. Another tool, such as Volatility 3, reads it, and `afa memory` reads that tool's output."


def _text(v, most: int = 1000) -> str:
    return "" if v is None else "".join(c if c.isprintable() else " " for c in str(v)[:most])


def _list(v) -> list:
    return v if isinstance(v, list) else [v] if v else []


def from_manifest(manifest: dict) -> dict:
    """{} when no capture was asked for."""
    r = manifest.get("memory_capture")
    if not isinstance(r, dict) or not r:
        return {}
    tool = r.get("tool") if isinstance(r.get("tool"), dict) else {}
    head = r.get("header") if isinstance(r.get("header"), dict) else {}
    return {**{k: _text(r.get(k)) for k in ("way", "state", "detail", "contains", "note", "order", "place", "place_kind", "started_at", "finished_at")},
            "sha256_script": _text(manifest.get("memory_capture_sha256")), "header": {k: _text(v, 200) for k, v in head.items()}, "tool": {k: _text(v) for k, v in tool.items()},
            "space_checked": r.get("space_checked") is not False, "drivers_seen": [_text(x) for x in _list(r.get("drivers_seen"))], "drivers_added": [_text(x) for x in _list(r.get("drivers_added"))], "left_behind": [_text(x) for x in _list(r.get("left_behind"))],
            "files": [{"path": _text(f.get("path")), "size": f["size"] if isinstance(f.get("size"), int) else 0, "sha256": _text(f.get("sha256"), 64).upper(), "note": _text(f.get("note"))} for f in _list(r.get("files")) if isinstance(f, dict)]}


def rows(c: dict) -> list[tuple[str, str]]:
    """The capture as (label, text), for every place that shows it."""
    if not c:
        return []
    out = [("Memory capture", f"{GOOD.get(c['state']) or ('The memory capture did not end well and left files that may hold memory' if c['files'] else 'No memory image was captured')} ({c['state'] or 'state not recorded'}), {c['order']}. " + ("Way: Windows' own live kernel dump." if c["way"] == "Windows" else "Way: a tool the operator brought.") + (f" {c['detail'][0].upper()}{c['detail'][1:]}." if c["detail"] else "")),
           ("When and where", f"{c['started_at'] or '?'} to {c['finished_at'] or '?'}, to {c['place']} ({c['place_kind'] or 'kind of place not known'})")]
    if c["contains"] and c["files"]:
        out.append(("What it holds", c["contains"] + ". Treat it as holding passwords and keys: it is not in this package."))
    if c["files"] and (c["place_kind"] == "the host's own disk" or c["way"] == "Windows"):
        out.append(("Written to the examined disk", "The operator accepted that this can overwrite deleted evidence there."))
    if not c["space_checked"]:
        out.append(("Free space", "It could not be checked: a share does not say how much it has."))
    if c["note"]:
        out.append(("How", c["note"]))
    if t := c["tool"]:
        out.append(("Tool", f"{t.get('file')} · SHA-256 {t.get('sha256') or 'not taken'}{' (as expected)' if t.get('sha256') and t.get('sha256') == t.get('expected_sha256') else ' (NOT the expected ' + str(t.get('expected_sha256')) + ')'} · signature {t.get('signature') or 'not read'}{', ' + t['signer'] if t.get('signer') else ''}"))
        if t.get("command_line"):
            out.append(("Command", f"{t['command_line']} · {t.get('started_at')} to {t.get('ended_at') or '?'} · exit code {t.get('exit_code') or 'none'}"))
    out += [("Driver while it ran", x) for x in c["drivers_seen"]]
    out += [("Left behind on the host", x) for x in c["left_behind"]]
    out += [("Image file", f"{f['path']} · {f['size']:,} bytes · " + (f"SHA-256 {f['sha256']}" if f["sha256"] else f["note"] or "no hash")) for f in c["files"]]
    return out + ([("Next", NEXT)] if c["files"] else [])


def check_image(c: dict, path) -> dict:
    """Whether a file is one the capture recorded, by its SHA-256."""
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    got = h.hexdigest().upper()
    hit = next((f for f in c.get("files", []) if f["sha256"] and f["sha256"] == got), None)
    return {"ok": bool(hit), "sha256": got, "recorded": hit["path"] if hit else ""}
