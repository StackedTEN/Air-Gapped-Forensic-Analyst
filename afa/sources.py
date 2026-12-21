"""Where each event came from (v2.8).

A finding is only as good as the row behind it, and another examiner has to be able to
find that row again. Every event the collector reads carries its EventRecordID: its own
number in its log. When the collector also exported that log whole (the raw .evtx in the
package's evtx/ folder, hashed in the manifest), the row is pinned to one record in one
custody-checked file, and one PowerShell command shows it again:

    Get-WinEvent -Path '.\\evtx\\Security.evtx' -FilterXPath '*[System[EventRecordID=51213]]'

Without the raw export the record number still names the row in the host's live log, for
as long as the log has not wrapped past it, and the reference says exactly that. A row
with no record number (an older package, or an export that did not carry one) gets no
reference rather than an invented one.
"""

from __future__ import annotations

from typing import Any

from .normalize import record_id as _rid


def raw_file_map(raw_logs: list[dict] | None) -> dict[str, dict]:
    """channel (lower-case) -> its raw export, for exports that arrived intact."""
    out: dict[str, dict] = {}
    for r in raw_logs or []:
        if not isinstance(r, dict):
            continue
        if r.get("error") or not r.get("sha256") or not r.get("name"):
            continue
        out[str(r.get("channel", "")).lower()] = r
    return out


def reproduce_command(channel: str, rid: int, file: str = "", host: str = "") -> str:
    """The one command that shows this record again."""
    xpath = f"*[System[EventRecordID={rid}]]"
    if file:
        win = ".\\" + file.replace("/", "\\")
        return f"Get-WinEvent -Path '{win}' -FilterXPath '{xpath}'"
    where = f" (on {host}, while the record is still in its live log)" if host else \
        " (on the host, while the record is still in its live log)"
    return f"Get-WinEvent -LogName '{channel}' -FilterXPath '{xpath}'{where}"


def reference(e: dict, raw: dict[str, dict], host: str = "") -> dict:
    """The source fields for one event row: {} when it carries no record number."""
    rid = _rid(e.get("record_id"))
    if rid == "":
        return {}
    channel = str(e.get("channel") or "")
    hit = raw.get(channel.lower())
    if hit:
        name = str(hit["name"])
        short = name.split("/")[-1]
        return {"source": f"{short} #{rid}", "source_file": name,
                "source_sha256": str(hit.get("sha256", "")),
                "reproduce": reproduce_command(channel, rid, name)}
    label = channel or "event"
    return {"source": f"{label} log #{rid}", "source_file": "", "source_sha256": "",
            "reproduce": reproduce_command(channel, rid, host=host)}


def annotate(events: list[dict], raw_logs: list[dict] | None, host: str = "") -> int:
    """Add source / source_file / source_sha256 / reproduce to every row that has a record
    number. Returns how many rows got a reference. Rows without one are left untouched."""
    raw = raw_file_map(raw_logs)
    n = 0
    for e in events:
        ref = reference(e, raw, host)
        if ref:
            e.update(ref)
            n += 1
    return n


def suffix(e: dict) -> str:
    """' [Security.evtx #51213]' for evidence lines, or '' when the row has no reference."""
    s = e.get("source") if isinstance(e, dict) else ""
    return f" [{s}]" if s else ""


def locate(events: list[dict], rid: Any, channel: str = "") -> list[dict]:
    """Every collected row with this record number (in this channel, when one is given).
    A record number is unique within one log, not across logs."""
    want = _rid(rid)
    if want == "":
        return []
    ch = (channel or "").lower()
    return [e for e in events if _rid(e.get("record_id")) == want
            and (not ch or str(e.get("channel") or "").lower() == ch)]
