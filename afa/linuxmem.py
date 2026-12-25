"""The memory checks for Linux: what each running program had mapped as code, and code that no longer matches its file (plan, v3.4 item 5).

The collector reads the kernel's own list of each program's memory (proc_pid_smaps(5)) only when it was asked to. With the word
"code" it also compares changed code with its file, through /proc/<pid>/mem, without stopping or changing the program. What comes
back is addresses, sizes and one word about each place, never the memory itself.

Everything is a LEAD or a plain fact, never a finding:

  executable memory without a file     every program that compiles as it runs has it (Java, .NET, Node, browsers). They are named
                                       as NOT JUDGED, never as clean
  code from memory only (memfd)        container runtimes and packers do it too
  a library from a temporary folder    Java and Python programs unpack theirs there
  code that differs from its file      debuggers, tracing tools and live patches change code too

A page that a program changed is the program's own copy, and the kernel says so (proc_pid_pagemap(5)). So code whose pages are all
the file's own needs no comparing.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict

from .findings import item

NOT_ASKED = "The memory checks were not asked for on this host, so nothing is said about the memory of its programs. That is not a clean result."
LIMITS = ("Memory was looked at once. Code that is kept in memory which cannot be executed while it waits, a program that ended, and whatever the kernel itself hides are not in it.")
# a mapped file with one of these names, in a folder of installed programs, compiles code as it runs
ENGINES = (("Java", r"libjvm\.so"), (".NET", r"libcoreclr\.so|libclrjit\.so|libmono[\w.-]*\.so[\d.]*"), ("Node.js", r"node|nodejs|libnode\.so[\d.]*"),
           ("a browser engine", r"chrome|chromium|chromium-browser|headless_shell|chrome-headless-shell|msedge|electron|firefox(?:-bin|-esr)?|libxul\.so|libQt[56]WebEngineCore\.so[\d.]*|lib(?:javascriptcoregtk|webkit2gtk)-[\w.]+\.so[\d.]*"),
           ("a script engine", r"libmozjs-[\w.]+\.so[\d.]*|libv8[\w.-]*\.so[\d.]*|libluajit[\w.-]*\.so[\d.]*|luajit[\w.-]*|opcache\.so|libgjs\.so[\d.]*"), ("Erlang", r"beam(?:\.smp)?"),
           ("a compiler library", r"libLLVM[\w.-]*\.so[\w.-]*|llvmjit\.so|libgccjit\.so[\d.]*"), ("an emulator", r"qemu-(?:system-)?[a-z0-9_]+|qemu-kvm"))
# these make a small piece of code: for one search pattern, or for a function that C calls back
SMALL, HELPERS = 1 << 16, re.compile(r"/lib(?:pcre|pcre2-8|pcre2-16|pcre2-32|pcre2-posix|ffi)\.so[\d.]*")
_INSTALLED = re.compile(r"/(?:usr|lib|lib64|bin|sbin|opt|snap|nix/store)/")
_ODD = re.compile(r"/(?:tmp|var/tmp|dev/shm|run/user/\d{1,10})/|/\.[^/]{1,200}/[^/]*$")
_FFI = re.compile(r"/memfd:libffi|/(?:tmp|var/tmp|dev/shm)/ffi\w{6}$")
_RANGE = re.compile(r"[0-9a-f]{1,16}-[0-9a-f]{1,16}")
MARKS = {"program", "empty", "other", "gone", "unread", "-"}
SHOWN = 5


def _size(n: int) -> str:
    return f"{n / 1048576:.1f} MiB" if n >= 1048576 else f"{n // 1024} KiB"


def _span(text: str) -> tuple[int, int]:
    a, b = (int(x, 16) for x in text.split("-"))
    if b <= a:
        raise ValueError(text)
    return a, b


def _parsed(text: str) -> tuple[list[dict], dict]:
    """The section's lines. What is in no known form is counted and never guessed at."""
    files, procs, about, p, last = {}, [], {"asked": "", "refused": 0, "late": 0, "more": 0, "bad": 0, "whole": False}, None, None
    for line in text.split("\n"):
        key, _, value = line.partition(" ")
        f = value.split(" ")
        try:
            if key == "asked":
                about["asked"] = value if value in ("maps", "code") else ""
            elif key == "F":
                files[f[0]] = value.partition(" ")[2]
            elif key == "P":
                p, last = {"pid": int(f[0]), "ppid": int(f[1]), "ticks": int(f[2]), "files": [], "regions": [], "changed": []}, None
                procs.append(p)
            elif key == "f" and p:
                p["files"] = [files[n] for n in f if n in files]
            elif key == "X" and p and f[2] in MARKS:
                a, b = _span(f[0])
                p["regions"].append({"at": f[0], "size": b - a, "writable": "w" in f[1], "mark": f[2], "name": " ".join(f[3:])})
            elif key == "T" and p:
                last = {"at": f[0], "base": _span(f[0])[0], "file": files[f[1]], "pages": int(f[2]), "places": [], "same": 0, "unread": 0, "more": 0}
                p["changed"].append(last)
            elif key == "D" and last is not None:
                if f[0] in ("same", "unread"):
                    last[f[0]] += 1
                elif f[0] == "more":
                    last["more"] += int(f[1])
                else:
                    last["places"].append({"at": last["base"] + int(f[0]), "length": int(f[1]), "bytes": int(f[2]), "kind": f[3] if f[3] in ("breakpoint", "jump") else "other"})
            elif key == "refused":
                about["refused"] = int(f[0])
            elif key == "more":
                about["more"] += int(f[0])
            elif key == "late":
                about["late"] += 1
            elif key == "whole":
                about["whole"] = True
            elif line:
                about["bad"] += 1
        except (ValueError, IndexError, KeyError):
            about["bad"] += 1
    return procs, about


def _engine(p: dict) -> str:
    for path in p["files"]:
        path = path.removesuffix(" (deleted)")
        if _INSTALLED.match(path) and not _ODD.search(path):
            for name, pattern in ENGINES:
                if re.fullmatch(pattern, path.rpartition("/")[2]):
                    return name
    return ""


def read(state: str, detail: str, text: str, procs: list[dict], own: set[int], show, plain) -> dict:
    """`procs` are the processes of the same collection, `own` the collector's own. {leads, facts, notes, asked}"""
    if state == "skipped" or not state:
        return {"asked": "", "leads": [], "facts": [], "notes": [NOT_ASKED]}
    if state == "absent":
        return {"asked": "", "leads": [], "facts": [], "notes": [f"The memory checks did not run: {plain(detail) or 'no reason is given'}. That is not a clean result."]}
    rows, about = _parsed(text)
    known, leads, facts, notes = {(p["pid"], p["ticks"]): p for p in procs}, [], [], []
    rows = [p for p in rows if p["pid"] not in own and p["ppid"] not in own]
    found: dict[tuple, list] = {}
    judged_not, small, stacks, replaced, back, unread = Counter(), 0, 0, 0, 0, 0

    def lead(kind: str, p: dict, about_: str, says: str, evidence: list[str]):
        found.setdefault((kind, p["who"]["exe"] or p["who"]["name"], about_, p["who"]["uid"]), []).append((p, says, evidence))
    for p in rows:
        p["who"] = known.get((p["pid"], p["ticks"])) or {"name": "a program that started during the collection", "exe": next((x for x in p["files"] if "/ld-" not in x), ""), "uid": "", "started": "", "cmd": ""}
        exe = p["who"]["exe"].removesuffix(" (deleted)")
        engine = _engine(p)
        helper = any(HELPERS.search(x) for x in p["files"])
        stacks += any(r["name"].startswith(("[heap]", "[stack")) for r in p["regions"]) and not engine
        regions = [r for r in p["regions"] if not r["name"].startswith(("[heap]", "[stack", "/"))] + [r for r in p["regions"] if r["name"].startswith(("/dev/zero", "/SYSV"))]
        whole = [r for r in regions if r["mark"] == "program"]
        cites = lambda rs: [f"{r['at']} ({_size(r['size'])}, executable{' and writable' if r['writable'] else ''}{', begins like a program' if r['mark'] == 'program' else ''}{', empty at its start' if r['mark'] == 'empty' else ''}) [/proc/{p['pid']}/smaps]" for r in rs[:SHOWN]]    # noqa: B023, E731
        if whole:
            lead("program loaded by hand", p, "", f"{len(whole)} piece(s) of memory that begin like a program and belong to no file", cites(whole))
        elif regions and engine:
            judged_not[engine] += 1
        elif regions and helper and sum(r["size"] for r in regions) <= SMALL:
            small += 1
        elif regions:
            mine = exe and not any(x.removesuffix(" (deleted)") == exe for x in p["files"])
            lead("code without a file", p, "", f"{len(regions)} piece(s) of executable memory that no file explains, {_size(sum(r['size'] for r in regions))}" + (", and its own program file is not mapped as code any more" if mine else ""), cites(regions))
        for r in p["regions"]:
            if r["name"].startswith("/") and r["writable"] and not r["name"].startswith(("/dev/zero", "/SYSV", "/memfd:")) and not engine and not _FFI.search(r["name"].removesuffix(" (deleted)")):
                lead("code that can be written", p, r["name"], "code of a file that can be written while it runs: {file}", cites([r]))
        for x in p["files"]:
            bare, gone = x.removesuffix(" (deleted)"), x.endswith(" (deleted)")
            if bare == exe or _FFI.search(bare) and helper:
                continue
            if bare.startswith("/memfd:"):
                if engine:
                    judged_not[engine] += not regions
                else:
                    lead("library from memory", p, x, "code that is in memory only and has no file: {file}", [f"{plain(x)} [/proc/{p['pid']}/smaps]"])
            elif _ODD.search(bare):
                lead("library from an odd place", p, x, "code from a folder where that is unusual" + (", and that file was deleted" if gone else "") + ": {file}", [f"{show(bare)} [/proc/{p['pid']}/smaps]"])
        replaced += any(x.endswith(" (deleted)") and _INSTALLED.match(x) and x.removesuffix(" (deleted)") != exe for x in p["files"])
        by = defaultdict(lambda: {"places": [], "pages": 0, "more": 0, "unread": 0, "same": 0})
        for t in p["changed"]:
            v = by[t["file"]]
            v["places"] += t["places"]
            for k in ("pages", "more", "unread", "same"):
                v[k] += t[k]
        for file, v in by.items():
            unread += v["unread"]
            if v["places"]:
                kinds = Counter(x["kind"] for x in v["places"])
                only = len(kinds) == 1 and kinds["breakpoint"]
                says = ("a breakpoint set" if only else "code that is not the same as in its file") + f" in {{file}}, {len(v['places']) + v['more']} place(s)" + (f", {kinds['jump']} of them a jump to somewhere else" if kinds["jump"] else "")
                lead("breakpoint in code" if only else "changed code", p, file, says, [f"{x['at']:x}: {x['bytes']} byte(s) differ, {'a breakpoint' if x['kind'] == 'breakpoint' else 'a jump' if x['kind'] == 'jump' else 'other code'} [/proc/{p['pid']}/mem beside {show(file)}]" for x in v["places"][:SHOWN]])
            elif v["same"] and not v["unread"]:
                back += 1
            else:
                lead("changed code", p, file, f"{v['pages']} page(s) of the code of {{file}} that are its own copy, so they were written to. What was changed was not read", [f"{v['pages']} page(s) [/proc/{p['pid']}/pagemap]"])
    why = {"program loaded by hand": ("Programs that were packed to be smaller unpack themselves like this.", ["what the program is, and what started it", "the same program on another machine"]),
           "code without a file": ("Programs that compile as they run have this, and AFA knows only the usual ones by name. So do packed programs.", ["whether this program compiles code as it runs", "the same program on another machine"]),
           "code that can be written": ("Old programs are built like this.", ["how the program was built", "the same program on another machine"]),
           "library from memory": ("Container runtimes, graphics drivers and some language runtimes do this too.", ["what put it there", "the same program on another machine"]),
           "library from an odd place": ("Java and Python programs unpack their own libraries there.", ["the file itself, and who wrote it"]),
           "breakpoint in code": ("Debuggers, bpftrace and monitoring agents set them. So does a program that reads passwords as they pass through libpam.", ["which tracing or monitoring tool runs here", "the list of loaded eBPF programs"]),
           "changed code": ("Debuggers, profilers, live patches and security products change code too.", ["which of them runs here", "the same program on another machine"])}
    for (kind, exe, about_, uid), same in found.items():
        p, says, evidence = min(same, key=lambda x: (x[0]["who"]["started"] or "9", x[0]["pid"]))
        w = p["who"]
        says = says.replace("{file}", plain(about_) if about_.startswith("/memfd:") else show(about_))
        who = f"{w['name'] or 'a process without a name'} ({p['pid']}), account {w['uid'] or '?'}" + (f", started {w['started']}" if w["started"] else "")
        program = f", from {show(exe.removesuffix(' (deleted)'))}," if exe.startswith("/") else ""
        first = f"{who}{program} has {says}" if len(same) == 1 else f"{len(same)} processes{program or ' of ' + plain(exe, 60)} have {says}. The first is {who}"
        leads.append(item(kind, "", "lead", w["started"], first, evidence, *why[kind]))
    if judged_not:
        facts.append(f"Not judged: {sum(judged_not.values())} process(es) compile code as they run ({', '.join(f'{k} {n}' for k, n in sorted(judged_not.items()))}), so executable memory without a file says nothing there.")
    if small:
        facts.append(f"Not judged: {small} process(es) hold up to {_size(SMALL)} of code that a library for search patterns or for callbacks makes.")
    if stacks:
        facts.append(f"{stacks} process(es) may execute their own stack or heap, as programs do that were built without the mark that forbids it.")
    if replaced:
        facts.append(f"{replaced} process(es) still use a library whose file was replaced or removed since, as after an update without a restart.")
    if back:
        facts.append(f"{back} piece(s) of code were written to and are the same as their file again.")
    what = "What was mapped as code was looked at" if about["asked"] == "maps" else "What was mapped as code was looked at, and changed code was compared with its file"
    facts.append(f"{what} in {len(rows)} process(es).")
    if about["asked"] == "maps":
        notes.append("The memory of programs was not read, only the kernel's list of it.")
    if about["refused"]:
        notes.append(f"{about['refused']} process(es) did not show their memory or had just ended.")
    if about["late"] or not about["whole"] or state != "read":
        notes.append("The memory checks did not get through everything in their time. What they did not reach is not a clean result.")
    if about["more"]:
        notes.append(f"{about['more']} more piece(s) of memory were not listed.")
    if unread:
        notes.append(f"{unread} changed place(s) could not be held against their file.")
    if about["bad"]:
        notes.append(f"{about['bad']} line(s) of the memory checks could not be read.")
    return {"asked": about["asked"], "leads": leads, "facts": facts, "notes": [*notes, LIMITS]}
