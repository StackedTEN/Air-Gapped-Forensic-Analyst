"""Findings and leads: the shape every v2.9 rule answers in, and the command lines they read.

  finding  the records show the thing itself; only a finding maps to ATT&CK
  lead     the records fit it and also fit ordinary use; `needs` says what would settle it
"""

from __future__ import annotations

import re

LONG_SCRIPT = 4000          # characters: past this, a script block may be a library, not one command


def bare(a: str) -> str:
    return (a or "").split("\\")[-1].split("@")[0].strip()


def cite(e: dict, host: str) -> str:
    src = f" [{e['source']}]" if e.get("source") else ""
    return f"{e.get('ts', '')} {e.get('computer') or host} event {e.get('event_id')}: {e.get('detail', '')}{src}"


def item(kind: str, technique: str, level: str, ts: str, statement: str, evidence: list[str], caveat: str = "",
          needs: list[str] | None = None, support: list[str] | None = None, **more) -> dict:
    """`evidence` is the activity itself and dates it. `support` is what else was relied on, such
    as an ordinary ticket from another day: shown, and never used to date the activity."""
    return {"kind": kind, "level": level, "technique": technique if level == "finding" else "",
            "ts": ts, "statement": statement, "evidence": evidence, "support": support or [],
            "caveat": caveat, "needs": needs or [], **more}


def commands(ev) -> list[dict]:
    """Every command line and script block, with who ran it and the record it is in. Script
    blocks are read from the full text (the collector's `detail` is a 400-character summary),
    without their comment lines, and an encoded command is read as what it decodes to."""
    from .tools import SERVICE_INSTALL_IDS, _decode_command
    out = []

    def add(text: str, how: str, ts: str, user: str, where: str) -> None:
        if not text:
            return
        decoded, was = _decode_command(text)
        full = f"{text}\n{decoded}" if was else text
        out.append({"text": full, "where": where, "low": full.lower(), "how": how, "ts": ts or "", "user": bare(user).lower(), "script": False,
                    "cite": f"{ts or ''} {ev.host} [{where}]: {text[:200]}".strip()})

    for e in ev.events:
        if not isinstance(e, dict):
            continue
        eid, cmd = e.get("event_id"), str(e.get("cmdline") or "")
        where = e.get("source") or f"event {eid}"
        if eid == 4688:
            add(cmd, "was run", e.get("ts"), e.get("user"), where)
        elif eid in SERVICE_INSTALL_IDS:
            add(cmd, "is the command of a service that was installed", e.get("ts"), e.get("subject_user"), where)
        elif eid == 4104:
            text = cmd or str(e.get("detail") or "")
            code = "\n".join(x for x in text.splitlines() if not x.lstrip().startswith("#"))
            if re.match(r"\s*(?:scriptblock:\s*)?#", text) and "\n" not in text:
                code = ""                                    # one line, and all of it a comment
            before = len(out)
            add(code, "is in a script block that was logged", e.get("ts"), "", where)
            for r in out[before:]:
                r["script"] = len(text) > LONG_SCRIPT
    for p in ev.processes:
        if not isinstance(p, dict):
            continue
        add(str(p.get("cmdline") or ""), "was running at collection", p.get("created"), p.get("user"), "processes.json" + (f", collected {p['collection']}" if p.get("collection") else ""))
    return out


def tokens(text: str) -> list[str]:
    """A command line's words, quotes removed; a quoted string is one word."""
    return [a or b or c for a, b, c in re.findall(r'"([^"]*)"|\'([^\']*)\'|(\S+)', text) if a or b or c]


def program(text: str) -> str:
    """The program a command line starts, with its whole path ("C:\\Program Files\\x.exe" too)."""
    t = tokens(text.strip())
    return t[0] if t else ""


def file_name(path: str) -> str:
    return re.split(r"[\\/]", (path or "").strip('"').lower())[-1]
