"""Ransom notes and the encryption window, from file names and times (v2.9).

An encryptor leaves two marks on a disk that a listing can show: many files that gained the
same second extension (report.docx.xyz), and one small text file repeated folder after
folder. Together they are a finding. Either one alone is a lead, because backup and
developer tools also add extensions and repeat small files.

The window is read from the files' last-modified times. Encryptors usually change them as
they write, but can keep or set them, so the window says when these files were last written,
not when the attacker acted. The change journal ($UsnJrnl) settles that: when a Velociraptor
collection is given beside the package (afa/journal.py), the window comes from the renames in it.
"""

from __future__ import annotations

import re
from datetime import timedelta

from . import coverage as _cov
from . import timeutil
from .findings import item
from .joined import each

MASS_FILES = 100            # files with the same added extension
MASS_FOLDERS = 5
NOTE_FOLDERS = 5            # folders holding the same small text file
NOTE_SLACK = 3600           # s: notes are written while encrypting, or just after
SHARE = 0.5                 # the note sits in at least this share of the folders that were hit
# small files that ordinary software repeats; a note can use such a name, so it is then a lead
ORDINARY_NAMES = ("license", "licence", "readme", "notice", "copying", "changelog", "changes", "authors", "requirements",
                  "top_level", "entry_points", "cmakelists", "index", "robots", "version", "thirdpartynotices", "eula")
GAP = 600                   # s: a pause longer than this ends a run of writing


def _z(ts: str) -> str:
    """A minute bin ('2026-05-02T03:10Z') as a full time."""
    return ts[:-1] + ":00Z" if len(ts) == 17 and ts.endswith("Z") else ts


def _window(a: dict) -> dict:
    """The busiest unbroken run of writing, from the per-minute counts; the whole span without them."""
    first, last = a.get("first_modified", ""), a.get("last_modified", "")
    bins = sorted(((timeutil.parse(_z(m.get("minute") or "")), int(m.get("count") or 0)) for m in a.get("minutes") or []
                   if timeutil.parse(_z(m.get("minute") or ""))), key=lambda x: x[0])
    if not bins:
        return {"start": first, "end": last, "files": a.get("count", 0), "outside": 0}
    runs, cur = [], [bins[0]]
    for b in bins[1:]:
        if (b[0] - cur[-1][0]).total_seconds() > GAP:
            runs.append(cur)
            cur = []
        cur.append(b)
    runs.append(cur)
    best = max(runs, key=lambda r: (sum(c for _, c in r), -r[0][0].timestamp()))
    n = sum(c for _, c in best)
    # a minute bin is wider than the files in it: never state a time outside the real first and last
    start, end = best[0][0], best[-1][0] + timedelta(seconds=59)
    lo, hi = timeutil.parse(first), timeutil.parse(last)
    start, end = max(start, lo) if lo else start, min(end, hi) if hi else end
    return {"start": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "end": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "files": n, "outside": max(0, int(a.get("count") or 0) - n)}


@each("file_scan", "journal", same=lambda i: str(i.get("extension")).lower())
def encryption_activity(ev) -> dict:
    """Signs of ransomware encryption on disk: files that gained the same extension, the note repeated beside them, and the window they were written in. States what file times can and cannot show."""
    scan = ev.file_scan or {}
    journal = ((getattr(ev, "journal", None) or {}).get("journal")) or {}
    renames = {a["extension"]: a for a in journal.get("appended_extensions") or []}
    items, windows = [], []
    repeated = [{**n, "where": f"[{n['source']}]"} for n in journal.get("repeated_files") or []] + list(scan.get("repeated_files") or [])
    repeated = [n for n in repeated if int(n.get("folders") or 0) >= NOTE_FOLDERS]
    on_disk = {a.get("extension") for a in scan.get("appended_extensions") or []}
    rows = list(scan.get("appended_extensions") or []) + [{**a, "journal_only": True} for x, a in renames.items() if x not in on_disk and x != "*"]
    named = sum(int(a.get("count") or 0) for a in renames.values() if a["extension"] != "*" and int(a.get("count") or 0) >= MASS_FILES)
    if "*" in renames and int(renames["*"]["count"]) >= 2 * max(named, MASS_FILES / 2):
        rows.append({**renames["*"], "journal_only": True})         # most renamed documents share no extension
    for a in rows:
        if int(a.get("count") or 0) < MASS_FILES or int(a.get("folders") or 0) < MASS_FOLDERS:
            continue
        # the journal's own times when its records alone show the burst; a journal that has already
        # overwritten most of them must not hide what the disk still shows
        seen = renames.get(a.get("extension")) or {}
        w = _window(seen) if seen else {"files": 0}
        if w["files"] < MASS_FILES:
            seen, w = {}, _window(a)
        if w["files"] < MASS_FILES:
            continue                            # a few files a night for months is a backup, not an encryptor
        notes = []
        for n in repeated:                      # first written inside the window, or shortly after it
            into = timeutil.seconds_between(n.get("first_created"), w["start"])
            past = timeutil.seconds_between(n.get("first_created"), w["end"])
            if into is not None and past is not None and into >= -NOTE_SLACK and past <= NOTE_SLACK and n["name"].lower() not in {x["name"].lower() for x in notes}:
                notes.append(n)
        notes = [n for n in notes if int(n.get("folders") or 0) >= SHARE * int(a.get("folders") or 0)]
        notes.sort(key=lambda n: -int(n.get("folders") or 0))
        plain = bool(notes) and all(re.split(r"[.\-_ ]", n["name"].lower())[0] in [x.split("_")[0] for x in ORDINARY_NAMES] for n in notes)
        text = (f"{int(a['count']):,} files in {int(a['folders']):,}{'+' if int(a['folders']) >= 5000 else ''} folders on {ev.host} "
                + ("were renamed to names that show no common extension" if a["extension"] == "*" else
                   f"had their extension replaced by .{a['extension']}" if a.get("how") == "replaced" else f"gained the extension .{a['extension']}"))
        evidence = ([f"{s['ts']} {ev.host} change journal: {s['path']} -> {s['new_name']} [{s['source']}]" for s in (seen.get("samples") or [])[:3]]
                    + ([] if a.get("journal_only") else [f"{'' if seen else w['start'] + ' '}{ev.host} file_scan.json: {s}" for s in (a.get("samples") or [])[:3]]))
        span = (f"the change journal records {w['files']:,} of these changes between {w['start']} and {w['end']}" if seen else
                f"{w['files']:,} of them were last written between {w['start']} and {w['end']}")
        begun = next((d for d in journal.get("drives") or [] if seen and timeutil.seconds_between(w["start"], d["first_created"]) is not None
                      and 0 <= timeutil.seconds_between(w["start"], d["first_created"]) < 60), None)
        if begun:
            span += ". The journal's own first record is from that minute, so it may have begun earlier"
        kw = dict(extension=a["extension"], files=int(a["count"]), bytes=int(a.get("bytes") or 0), window=w,
                  notes=[{"name": n["name"], "folders": n["folders"], "first_created": n.get("first_created", ""),
                          "sha256": n.get("sha256", ""), "sample": n.get("sample", ""), "text": n.get("text", "")} for n in notes[:3]])
        windows.append({"extension": a["extension"], **w})
        if plain:
            items.append(item("encryption", "T1486", "lead", w["start"],
                              f"{text}, and '{notes[0]['name']}' was repeated beside them in {int(notes[0]['folders']):,} folders. "
                              f"{span[0].upper() + span[1:]}", evidence,
                              caveat="Ordinary software repeats files with that name, and so do some ransom notes.",
                              needs=["what that file says, or one of the files that no longer opens"], **kw))
        elif notes:
            n = notes[0]
            items.append(item("encryption", "T1486", "finding", w["start"],
                              f"{text}, and the same file '{n['name']}' was left in {int(n['folders']):,} folders. {span[0].upper() + span[1:]}",
                              evidence, support=[f"{n.get('first_created', '')} {ev.host} {'change journal' if n.get('where') else 'file_scan.json'}: {n.get('sample', '')} {n.get('where', '')}".rstrip()],
                              caveat="The journal's times are written by Windows at each change, from the host's clock, and do not follow a file's own times." if seen else
                                     "File times show when these files were last written. An encryptor can keep or change them.", **kw))
        else:
            items.append(item("encryption", "T1486", "lead", w["start"], f"{text}. {span[0].upper() + span[1:]}", evidence,
                              caveat="Backup, sync and developer tools also add an extension to many files.",
                              needs=["a note repeated beside them, or one of these files that no longer opens"], **kw))
    state = _cov.source_state(ev, "file scan")
    note = _cov.source_note(ev, "file scan", "The file scan")
    if not note and not scan:
        note = "The file scan holds nothing, so encryption on disk could not be looked for: not a clean result."
    if journal and not scan:
        note = "The file scan holds nothing. The change journal shows only renames within the time it covers."
    return {"count": len(items), "items": items, "findings": [i for i in items if i["level"] == "finding"],
            "leads": [i for i in items if i["level"] == "lead"], "windows": windows, "state": state,
            "scan": {k: scan.get(k) for k in ("files", "folders", "complete", "seconds", "folders_left", "folders_denied")} if scan else {},
            "limits": [n for n in (note, "encryption that keeps file names unchanged, or adds something other than an extension, would not show here") if n]}


def evidence_for(ev, technique: str) -> list[str]:
    return [line for i in encryption_activity(ev)["findings"] if i["technique"] == technique for line in i["evidence"]]
