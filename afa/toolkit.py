"""The tools attackers usually bring, found by name, path, command line and hash (v2.9).

Every one of these has honest uses. A tool is reported as present or as run, with where it
sat, when, under which account and its hash, and never as malicious by name alone: nothing in
this module maps to ATT&CK. A copy under another name is recognized when Windows kept its
original name (Sysmon) or its product name (Amcache), or when its command line is
unmistakable. No hash list ships with AFA: the hashes are for you to look up.
"""

from __future__ import annotations

import re

from . import coverage as _cov
from .execution import PROVES, _place, execution_evidence
from .findings import bare, commands, file_name, program

# files: exact names (the collector's $ToolNames is the same list); starts: versioned names;
# product: how Amcache or Sysmon names it; command: a shape no other program shares
TOOLS: list[dict] = [
    {"id": "adfind", "name": "AdFind", "use": "queries Active Directory", "files": ["adfind.exe"], "starts": [],
     "product": r"^adfind", "command": r"\s-sc\s+trustdmp\b|\s-f\s+\"?\(?objectcategory="},
    {"id": "advanced_ip_scanner", "name": "Advanced IP Scanner", "use": "scans networks",
     "files": ["advanced_ip_scanner.exe", "advanced_ip_scanner_console.exe"], "starts": ["advanced_ip_scanner"],
     "product": r"advanced ip scanner", "command": ""},
    {"id": "rclone", "name": "rclone", "use": "copies files to cloud storage and servers", "files": ["rclone.exe"],
     "starts": [], "product": r"^rclone",
     "command": ""},                      # its shape is parsed: afa/exfil.py parse_transfer
    {"id": "megasync", "name": "MEGAsync / MEGAcmd", "use": "copies files to MEGA cloud storage",
     "files": ["megasync.exe", "megasyncsetup64.exe", "megasyncsetup32.exe", "megacmdserver.exe", "megacmdshell.exe",
               "megaclient.exe"], "starts": [], "product": r"^mega(?:sync|cmd)", "command": ""},
    {"id": "winscp", "name": "WinSCP", "use": "copies files over SFTP and FTP", "files": ["winscp.exe", "winscp.com"],
     "starts": [], "product": r"^winscp", "command": ""},
    {"id": "7zip", "name": "7-Zip", "use": "makes archives",
     "files": ["7z.exe", "7za.exe", "7zr.exe", "7zg.exe", "7zfm.exe"], "starts": [], "product": r"^7-?zip", "command": ""},
    {"id": "winrar", "name": "WinRAR", "use": "makes archives", "files": ["rar.exe", "winrar.exe"], "starts": [],
     "product": r"^winrar", "command": ""},
    {"id": "anydesk", "name": "AnyDesk", "use": "remote control", "files": ["anydesk.exe"], "starts": ["anydesk"],
     "product": r"^anydesk", "command": ""},
    {"id": "psexec", "name": "PsExec", "use": "runs commands on other hosts",
     "files": ["psexec.exe", "psexec64.exe", "psexesvc.exe"], "starts": [], "product": r"psexec", "command": ""},
]
# a file still named after its product was not renamed (unrar.exe, 7z2408-x64.exe, rclonebrowser.exe)
_OWN_WORDS = ("adfind", "scanner", "rclone", "mega", "winscp", "7z", "rar", "anydesk", "psexec")
DUAL_USE = "These tools have ordinary uses. Being here, or having run, is a fact about the host and not a verdict."


def tool_of(name: str) -> dict | None:
    """The tool a file name belongs to."""
    n = re.split(r"[\\/]", (name or "").lower())[-1]
    return next((t for t in TOOLS if n in t["files"] or (n.endswith(".exe") and any(n.startswith(s) for s in t["starts"]))), None)


def _renamed(ev) -> dict[str, tuple[dict, str]]:
    """path (lower case) -> (tool, why) for copies whose file name says something else."""
    out: dict[str, tuple[dict, str]] = {}

    def look(path: str, original: str, where: str) -> None:
        # an installer or uninstaller carries its product's name and is not the tool itself
        if not path or tool_of(path) or not original or any(w in file_name(path) for w in _OWN_WORDS) or re.search(r"\\(?:unins|setup)[^\\]*$", path.lower()):
            return
        t = tool_of(original) or next((t for t in TOOLS if re.search(t["product"], original.strip().lower())), None)
        if t:
            out.setdefault(path.lower(), (t, f"{where} records it as {original}"))

    for s in ev.sysmon:
        if s.get("event_id") == 1:
            look(s.get("image", ""), s.get("original_file_name") or "", "Sysmon")
    for r in ev.amcache:
        if r.get("kind") == "file" and str(r.get("name", "")).lower().endswith(".exe"):
            look(r.get("path", ""), r.get("product") or "", "Amcache")
    return out


def _path_key(p: str) -> str:
    return (p or "").strip().strip('"').lower()


def attacker_toolkit(ev, tool: str | None = None) -> dict:
    """The usual attacker tools on this host (AdFind, Advanced IP Scanner, rclone, MEGAsync, WinSCP, 7-Zip, WinRAR, AnyDesk, PsExec): run or only present, where, when, by whom, with hashes. Dual-use: never a verdict by name."""
    from .exfil import parse_transfer
    from .tools import _is_suspicious_path
    renamed = _renamed(ev)
    found: dict[tuple, dict] = {}

    def entry(t: dict, path: str, name: str) -> dict:
        return found.setdefault((t["id"], _path_key(path) or f"name:{name.lower()}"), {
            "tool": t["name"], "id": t["id"], "use": t["use"], "file": name, "path": path, "ran": False,
            "evidence": [], "sha1": "", "sha256": "", "size": "", "first": "", "notes": [], "commands": []})

    for g in execution_evidence(ev)["items"]:
        t, why = tool_of(g["program"]), ""
        if not t and _path_key(g["path"]) in renamed:
            t, why = renamed[_path_key(g["path"])]
        if not t:
            continue
        e = entry(t, g["path"], g["program"])
        e["ran"] = e["ran"] or g["ran"]
        e["evidence"] += [f"{x['ts'] or 'no time'} {x['source']} ({PROVES[x['source']].split(':')[0]}): {x['detail'][:200]}"
                          for x in g["evidence"][:4]]
        if why:
            e["notes"].append(f"renamed: {why}")
        if not g["path_known"]:
            e["notes"].append("the source records only the name")
    for r in (ev.file_scan or {}).get("named") or []:
        t = tool_of(r.get("name", ""))
        if not t:
            continue
        e = entry(t, r["path"], r["name"])
        e.update(sha1=r.get("sha1", ""), sha256=r.get("sha256", ""), size=r.get("size", ""))
        e["evidence"].append(f"{r.get('created', '')} file_scan.json (present): {r['path']}, {r.get('size')} bytes, "
                             f"created {r.get('created', '?')}")
    for r in ev.amcache:
        k = _path_key(r.get("path", ""))
        for e in found.values():
            if r.get("sha1") and _path_key(e["path"]) == k and not e["sha1"]:
                e["sha1"] = r["sha1"]
    for s in ev.services:
        t = tool_of(re.sub(r'^"?(.*?\.exe).*$', r"\1", str(s.get("path") or ""), flags=re.I))
        if t:
            e = entry(t, "", s.get("name", ""))
            e["evidence"].append(f"services.json (present): service {s.get('name')} -> {s.get('path')}, {s.get('state')}")
            e["notes"].append("installed as a service")
    # command lines: by the program they name first, else by a shape only that tool has
    for c in commands(ev):
        prog = program(c["low"])
        t, shape = tool_of(prog), None
        if not t:
            shape = next((x for x in TOOLS if x["command"] and re.search(x["command"], c["low"])), None)
            sent = parse_transfer(c["low"])
            if sent:                                  # looked through a shell to the program itself
                prog, inner = sent["prog"], tool_of(sent["prog"])
                t, shape = inner, None if inner else next(x for x in TOOLS if x["id"] == "rclone")
        if not t and not shape:
            continue
        t = t or shape
        name = file_name(prog) or "?"
        # attach to the one entry with that file name; otherwise it stands by itself
        # (the same file, when the command gives a path; the only one of that name, when it does not)
        rest = _place(prog)[1]
        same = [e for e in found.values() if e["id"] == t["id"] and e["file"].lower() == name
                and (not rest or not e["path"] or _place(e["path"])[1] == rest)]
        same = [e for e in same if e["path"]] or same
        e = same[0] if len(same) == 1 else entry(t, prog if rest else "", name)
        if rest and not e["path"]:                    # the log kept only the name; the command says which file
            e["path"] = prog
            e["notes"] = [n for n in e["notes"] if n != "the source records only the name"]
        e["ran"] = e["ran"] or c["how"] in ("was run", "was running at collection")
        e["commands"].append(c["cite"])
        if shape and "its command line has the form of" not in " ".join(e["notes"]):
            e["notes"].append(f"its command line has the form of {t['name']}, and the file is named {name}")

    items = []
    for e in found.values():
        if tool and tool.lower() not in f"{e['tool']} {e['id']} {e['file']}".lower():
            continue
        if _is_suspicious_path(e["path"]):
            e["notes"].append("in a folder any user can write to")
        e["notes"] = list(dict.fromkeys(e["notes"]))
        times = [x.split(" ")[0] for x in e["evidence"] if x[:2] == "20"]
        e["first"] = min(times) if times else ""
        e["state"] = "run" if e["ran"] else "present"
        items.append(e)
    items.sort(key=lambda e: (not e["ran"], e["tool"].lower(), e["path"].lower()))
    note = "The Windows folder is not searched file by file, so a tool that only sat there shows only if it ran."
    scan = _cov.source_state(ev, "file scan")
    if scan != "read":
        note = _cov.source_note(ev, "file scan", "The file scan") + " " + note
    return {"count": len(items), "ran_count": sum(e["ran"] for e in items), "items": items,
            "tools": sorted({e["tool"] for e in items}), "dual_use": DUAL_USE, "note": note,
            "accounts": sorted({bare(p.get("user", "")) for p in ev.processes if p.get("user") and tool_of(p.get("name", ""))})}
