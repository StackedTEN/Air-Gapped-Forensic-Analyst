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
LIMITS = "Memory was looked at once. Code that is kept in memory which cannot be executed while it waits, code that was changed in the file itself, a program that ended, and whatever the kernel itself hides are not in it."
# a mapped file with one of these names, in a folder of installed programs, compiles code as it runs
ENGINES = (("Java", r"libjvm\.so"), (".NET", r"libcoreclr\.so|libclrjit\.so|libmono[\w.-]*\.so[\d.]*"), ("Node.js", r"node|nodejs|libnode\.so[\d.]*"),
           ("a browser engine", r"chrome|chromium|chromium-browser|headless_shell|chrome-headless-shell|msedge|electron|firefox(?:-bin|-esr)?|libxul\.so|libQt[56]WebEngineCore\.so[\d.]*|lib(?:javascriptcoregtk|webkit2gtk)-[\w.]+\.so[\d.]*"),
           ("a script engine", r"libmozjs-[\w.]+\.so[\d.]*|libv8[\w.-]*\.so[\d.]*|libluajit[\w.-]*\.so[\d.]*|luajit[\w.-]*|opcache\.so|libgjs\.so[\d.]*"), ("Erlang", r"beam(?:\.smp)?"),
           ("a compiler library", r"libLLVM[\w.-]*\.so[\w.-]*|llvmjit\.so|libgccjit\.so[\d.]*"), ("an emulator", r"qemu-(?:system-)?[a-z0-9_]+|qemu-kvm"))
# these make a small piece of code: for one search pattern, or for a function that C calls back
SMALL, HELPERS = 1 << 16, re.compile(r"/(?:usr|lib|lib64|opt|snap|nix/store)/.*/lib(?:pcre|pcre2-8|pcre2-16|pcre2-32|pcre2-posix|ffi)\.so[\d.]*|/lib(?:64)?/lib(?:pcre|pcre2-8|ffi)\.so[\d.]*")
# the programs that let people in and give rights: nothing of this is taken as ordinary there
GATES = {"sshd", "sshd-session", "sshd-auth", "dropbear", "sudo", "su", "login", "systemd", "systemd-logind", "systemd-executor", "init", "agetty", "getty", "cron", "crond", "pkexec", "sssd", "passwd"}
_INSTALLED = re.compile(r"/(?:usr|lib|lib64|bin|sbin|opt|snap|nix/store)/")
_ODD = re.compile(r"/(?:tmp|var/tmp|dev/shm|run/user/\d{1,10})/|/\.[^/]{1,200}/[^/]*$")
_FFI = re.compile(r"/memfd:libffi|/(?:tmp|var/tmp|dev/shm)/ffi\w{6}$")
_RANGE = re.compile(r"[0-9a-f]{1,16}-[0-9a-f]{1,16}")
MARKS = {"program", "empty", "other", "gone", "unread", "late", "-"}
NO_FILE = ("/dev/zero", "/SYSV", "/anon_hugepage")
SHOWN, NAMED = 5, 12


def _size(n: int) -> str:
    return f"{n / 1048576:.1f} MiB" if n >= 1048576 else f"{n // 1024} KiB"


def _span(text: str) -> tuple[int, int]:
    a, b = (int(x, 16) for x in text.split("-"))
    if b <= a:
        raise ValueError(text)
    return a, b


def _parsed(text: str) -> tuple[list[dict], dict]:
    """The section's lines. What is in no known form is counted and never guessed at."""
    files, procs, p, last = {}, [], None, None
    about = {"asked": "", "refused": 0, "probed": 0, "more": 0, "bad": 0, "whole": False, "gone": set(), "leaderless": []}
    for line in text.split("\n"):
        key, _, value = line.partition(" ")
        f = value.split(" ")
        try:
            if key == "asked":
                about["asked"] = value if value in ("maps", "code") else ""
            elif key == "F":
                files[f[0]] = value.partition(" ")[2]
            elif key == "P":
                p, last = {"pid": int(f[0]), "ppid": int(f[1]), "ticks": int(f[2]), "all": f[3], "files": [], "regions": [], "changed": []}, None
                procs.append(p)
            elif key == "f" and p:
                p["files"] = [files[n] for n in f if n in files]
            elif key == "X" and p and f[2] in MARKS:
                a, b = _span(f[0])
                p["regions"].append({"at": f[0], "size": b - a, "writable": "w" in f[1], "mark": f[2], "name": " ".join(f[3:])})
            elif key == "T" and p:
                last = {"at": f[0], "base": _span(f[0])[0], "file": files[f[1]], "pages": int(f[2] or 0) if len(f) > 2 else 0, "places": [], "same": 0, "unread": 0, "late": 0, "limit": 0, "data": 0, "more": 0}
                p["changed"].append(last)
            elif key == "D" and last is not None:
                if f[0] in ("same", "unread", "late", "limit", "data"):
                    last[f[0]] += 1
                elif f[0] == "more":
                    last["more"] += int(f[1])
                else:
                    last["places"].append({"at": last["base"] + int(f[0]), "length": int(f[1]), "bytes": int(f[2]), "kind": f[3] if f[3] in ("breakpoint", "jump") else "other"})
            elif key in ("refused", "probed"):
                about[key] = int(f[0])
            elif key == "gone":
                about["gone"].add(files[f[0]])
            elif key == "L":
                about["leaderless"].append({"pid": int(f[0]), "ppid": int(f[1]), "ticks": int(f[2]), "threads": int(f[3])})
            elif key == "more":
                about["more"] += int(f[0])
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


def _named(who: dict) -> str:
    """Programs with their process numbers: what is called ordinary has to be there to look at."""
    return "; ".join(f"{name} ({', '.join(map(str, sorted(pids)[:NAMED]))}{f' and {len(pids) - NAMED} more' if len(pids) > NAMED else ''})" for name, pids in sorted(who.items())[:NAMED * 2]) + (f" and {len(who) - NAMED * 2} more programs" if len(who) > NAMED * 2 else "")


def read(state: str, detail: str, text: str, procs: list[dict], own: set[int], show, plain) -> dict:
    """`procs` are the processes of the same collection, `own` the collector's own. {asked, leads, facts, notes}"""
    if state == "skipped" or not state:
        return {"asked": "", "leads": [], "facts": [], "notes": [NOT_ASKED]}
    if state == "absent":
        return {"asked": "", "leads": [], "facts": [], "notes": [f"The memory checks did not run: {plain(detail) or 'no reason is given'}. That is not a clean result."]}
    rows, about = _parsed(text)
    known, leads, facts, notes = {(p["pid"], p["ticks"]): p for p in procs}, [], [], []
    rows = [p for p in rows if p["pid"] not in own and p["ppid"] not in own]
    found: dict[tuple, list] = {}
    engines, small, stacks, net, late, limited, unread = (defaultdict(set) for _ in range(7))
    replaced, moved, back, starts = 0, 0, 0, 0

    def lead(kind: str, p: dict, about_: str, says: str, evidence: list[str], much: int, more: str = ""):
        """`much` puts the most telling of several processes first. `more` is what else can explain this one."""
        found.setdefault((kind, p["who"]["exe"] or p["who"]["name"], about_, p["who"]["uid"]), []).append((p, says, evidence, much, more))

    def whose(p):
        return known.get((p["pid"], p["ticks"])) or {"name": "a program that started during the collection", "exe": next((x for x in p.get("files", ()) if "/ld-" not in x), ""), "uid": "", "started": "", "cmd": ""}
    for p in rows:
        w = p["who"] = whose(p)
        exe = w["exe"].removesuffix(" (deleted)")
        gate = exe.rpartition("/")[2] in GATES
        name = plain(exe.rpartition("/")[2] or w["name"], 60)
        engine = "" if gate else _engine(p)
        helper = not gate and any(HELPERS.fullmatch(x.removesuffix(" (deleted)")) for x in p["files"])

        def cites(rs, p=p):
            return [f"{r['at']} ({_size(r['size'])}, executable{' and writable' if r['writable'] else ''}{', begins like a program' if r['mark'] == 'program' else ''}{', empty at its start' if r['mark'] == 'empty' else ''}) [/proc/{p['pid']}/smaps]" for r in sorted(rs, key=lambda r: (r["mark"] != "program", -r["size"]))[:SHOWN]]
        # its own heap and stack. A program built without the mark that forbids it may execute its whole stack; a piece is something else
        held = [r for r in p["regions"] if r["name"].startswith(("[heap]", "[stack"))]
        whole_stack = any(r["name"].startswith("[stack") and "part" not in r["name"] for r in held) and not any(r["name"].startswith("[stack") and "part" in r["name"] for r in held)
        if p["all"] == "2" or held and whole_stack:
            stacks[name].add(p["pid"])
        elif held and not engine:
            lead("code without a file", p, "its own data", f"{len(held)} piece(s) of its own heap or stack made executable, {_size(sum(r['size'] for r in held))}", cites(held), sum(r["size"] for r in held))
        regions = [r for r in p["regions"] if r not in held and (not r["name"].startswith("/") or r["name"].startswith(NO_FILE))]
        loose = [r for r in p["regions"] if r["name"].startswith("/memfd:libffi")]
        begun = [r for r in regions if r["mark"] == "program"]
        starts += sum(r["mark"] in ("unread", "gone") for r in regions)
        if any(r["mark"] == "late" for r in regions):
            late[name].add(p["pid"])
        if begun:
            lead("program loaded by hand", p, "", f"{len(begun)} piece(s) of memory that begin like a program and belong to no file", cites(begun), len(begun))
        elif regions and engine:
            engines[engine + ": " + name].add(p["pid"])
        elif regions and helper and sum(r["size"] for r in [*regions, *loose]) <= SMALL:
            small[name].add(p["pid"])
        elif regions and p["all"] == "2":
            pass                                 # the kernel makes all its data executable, and that is said below
        elif regions:
            gone = exe and not any(x.removesuffix(" (deleted)") == exe for x in p["files"])
            size = sum(r["size"] for r in regions)
            lead("code without a file", p, "", f"{len(regions)} piece(s) of executable memory that no file explains, {_size(size)}" + (", and its own program file is not mapped as code any more" if gone else ""), cites(regions), size,
                 "This program may execute its stack, and then the stacks of its threads look like this. " if whole_stack else "")
        for r in p["regions"]:
            if r["name"].startswith("/") and r["writable"] and not r["name"].startswith((*NO_FILE, "/memfd:")) and not engine and not (_FFI.search(r["name"].removesuffix(" (deleted)")) and helper and r["size"] <= SMALL):
                lead("code that can be written", p, r["name"], "code of a file that can be written while it runs: {file}", cites([r]), r["size"])
        for x in p["files"]:
            bare = x.removesuffix(" (deleted)")
            if bare == exe:
                continue
            if _FFI.search(bare) and helper and sum(r["size"] for r in loose) <= SMALL:
                small[name].add(p["pid"])
            elif bare.startswith("/memfd:"):
                if engine:
                    engines[engine + ": " + name].add(p["pid"])
                else:
                    lead("library from memory", p, x, "code that is in memory only and has no file: {file}", [f"{plain(x)} [/proc/{p['pid']}/smaps]"], 1)
            elif _ODD.search(bare):
                lead("library from an odd place", p, x, "code from a folder where that is unusual" + (", and that file was deleted" if x != bare else "") + ": {file}", [f"{show(bare)} [/proc/{p['pid']}/smaps]"], 1)
            elif x in about["gone"] and not _INSTALLED.match(bare):
                lead("library removed", p, x, "code of a file that is no longer there: {file}", [f"{show(bare)} [/proc/{p['pid']}/smaps]"], 1)
        old = [x for x in p["files"] if x.endswith(" (deleted)") and _INSTALLED.match(x) and x.removesuffix(" (deleted)") != exe and not _ODD.search(x.removesuffix(" (deleted)"))]
        replaced += bool(old)
        moved += any(x in about["gone"] for x in old)
        by = defaultdict(lambda: {"places": [], "pages": 0, **dict.fromkeys(("more", "unread", "same", "late", "limit", "data"), 0)})
        for t in p["changed"]:
            v = by[t["file"]]
            v["places"] += t["places"]
            for k in v:
                if k != "places":
                    v[k] += t[k]
        for file, v in by.items():
            for k, where in (("unread", unread), ("late", late), ("limit", limited)):
                if v[k]:
                    where[name].add(p["pid"])
            if v["data"]:
                stacks[name].add(p["pid"])
            elif v["places"]:
                if engine == ".NET" and file.removesuffix(" (deleted)").endswith(".dll"):          # it finishes its own precompiled code when it loads it, on ARM
                    net[name].add(p["pid"])
                    continue
                kinds = Counter(x["kind"] for x in v["places"])
                only = len(kinds) == 1 and kinds["breakpoint"]
                much = sum(x["bytes"] * (1 if x["kind"] == "breakpoint" else 1000 if x["kind"] == "jump" else 10) for x in v["places"])
                says = ("a breakpoint set" if only else "code that is not the same as in its file") + f" in {{file}}, {'at least ' if v['more'] or v['unread'] or v['late'] or v['limit'] else ''}{len(v['places']) + v['more']} place(s)" + (f", {kinds['jump']} of them a jump to somewhere else" if kinds["jump"] else "")
                lead("breakpoint in code" if only else "changed code", p, file, says, [f"{x['at']:x}: {x['bytes']} byte(s) differ, {'a breakpoint' if x['kind'] == 'breakpoint' else 'a jump' if x['kind'] == 'jump' else 'other code'} [/proc/{p['pid']}/mem beside {show(file)}]" for x in sorted(v["places"], key=lambda x: (x["kind"] != "jump", -x["bytes"]))[:SHOWN]], much)
            elif v["same"] and not (v["unread"] or v["late"] or v["limit"]):
                back += 1
            elif engine == ".NET" and file.removesuffix(" (deleted)").endswith(".dll"):
                net[name].add(p["pid"])
            else:
                lead("changed code", p, file, f"{v['pages'] or 'some'} page(s) of the code of {{file}} that are its own copy, so they were written to. What was changed was not read", [f"{v['pages'] or 'some'} page(s) [/proc/{p['pid']}/pagemap]"], v["pages"])
    for p in about["leaderless"]:
        if p["pid"] not in own and p["ppid"] not in own:
            p["who"] = whose(p)
            lead("hidden behind an ended thread", p, "", f"ended its first thread while others run on ({p['threads'] - 1}), so the kernel shows neither its program nor its memory in the usual place. Its memory was not looked at", [f"state Z with {p['threads']} thread(s) [/proc/{p['pid']}/stat]"], 1)
    why = {"program loaded by hand": ("Programs that were packed to be smaller unpack themselves like this.", ["what the program is, and what started it", "the same program on another machine"]),
           "code without a file": ("Programs that compile as they run have this, and AFA knows only the usual ones by name. So do packed programs.", ["whether this program compiles code as it runs", "the same program on another machine"]),
           "code that can be written": ("Old programs are built like this.", ["how the program was built", "the same program on another machine"]),
           "library from memory": ("Container runtimes, graphics drivers and some language runtimes do this too.", ["what put it there", "the same program on another machine"]),
           "library from an odd place": ("Java and Python programs unpack their own libraries there.", ["the file itself, and who wrote it"]),
           "library removed": ("An update, or a container whose files lie elsewhere, leaves this too.", ["what the file was, and who removed it"]),
           "hidden behind an ended thread": ("A few programs are written like this.", ["what the program is: its threads are in /proc/<number>/task", "what started it"]),
           "breakpoint in code": ("Debuggers, bpftrace and monitoring agents set them. So does a program that reads passwords as they pass through libpam.", ["which tracing or monitoring tool runs here", "the list of loaded eBPF programs"]),
           "changed code": ("Debuggers, profilers, live patches and security products change code too, and the loader itself changes old libraries that were built with text relocations.", ["which of them runs here", "the same program on another machine"])}
    for (kind, exe, about_, uid), same in found.items():
        p, says, evidence, _, more = min(same, key=lambda x: (-x[3], x[0]["who"]["started"] or "9", x[0]["pid"]))
        w = p["who"]
        file = plain(about_) if about_.startswith("/memfd:") else show(about_)
        who = f"{w['name'] or 'a process without a name'} ({p['pid']}), account {w['uid'] or '?'}" + (f", in the container {w['box']}" if w.get("box") else "") + (f", started {w['started']}" if w["started"] else "")
        program = f", from {show(exe.removesuffix(' (deleted)'))}," if exe.startswith("/") else ""
        verb = "" if says.startswith("ended ") else "has "
        first = f"{who}{program} {verb}{says}"
        if len(same) > 1:
            alike = len({x[1] for x in same}) == 1
            pids = sorted(x[0]["pid"] for x in same)
            first = f"{len(same)} processes{program or ' of ' + plain(exe, 60)} stand out in the same way ({', '.join(map(str, pids[:NAMED]))}{f' and {len(pids) - NAMED} more' if len(pids) > NAMED else ''}). {'Each' if alike else 'They differ. The one with the most'}, {'such as ' if alike else ''}{who}, {verb}{says}"
        leads.append(item(kind, "", "lead", w["started"], first.replace("{file}", file), evidence, more + why[kind][0], why[kind][1]))
    if engines:
        facts.append(f"Not judged, because they compile code as they run: {_named(engines)}. Executable memory without a file says nothing there. The name of a library is no proof: ask whether each of these programs should be of that kind.")
    if small:
        facts.append(f"Not judged: up to {_size(SMALL)} of code that a library for search patterns or for callbacks makes, in {_named(small)}.")
    if net:
        facts.append(f"Not judged: .NET changes its own precompiled files when it loads them, in {_named(net)}.")
    if stacks:
        facts.append(f"May execute its own stack or data, as a program does that was built without the mark that forbids it: {_named(stacks)}. That memory was not read.")
    if replaced:
        facts.append(f"{replaced} process(es) still use a library whose file was replaced or removed since, as after an update without a restart" + (f". In {moved} of them nothing is at that place any more" if moved else "") + ".")
    if about["probed"]:
        facts.append(f"The kernel has set probes in {about['probed']} process(es), as tracing and monitoring tools ask it to.")
    if back:
        facts.append(f"{back} piece(s) of code were written to and are the same as their file again.")
    what = "What was mapped as code was looked at" if about["asked"] == "maps" else "What was mapped as code was looked at, and changed code was compared with its file"
    facts.append(f"{what} in {len(rows)} process(es).")
    if about["asked"] == "maps":
        notes.append("The memory of programs was not read, only the kernel's list of it.")
    if about["refused"]:
        notes.append(f"{about['refused']} process(es) did not show their memory or had just ended.")
    if not about["whole"] or state != "read" or not rows:
        notes.append("The memory checks did not get through everything. What they did not reach is not a clean result.")
    if late:
        notes.append(f"The time for the memory checks ran out before the details were read of: {_named(late)}. That is not a clean result.")
    if limited:
        notes.append(f"Only the first of many changed places were read of: {_named(limited)}.")
    if about["more"]:
        notes.append(f"{about['more']} more piece(s) of memory were not listed.")
    if unread:
        notes.append(f"Changed code could not be held against its file in: {_named(unread)}.")
    if starts:
        notes.append(f"The start of {starts} piece(s) of memory without a file could not be read.")
    if about["bad"]:
        notes.append(f"{about['bad']} line(s) of the memory checks could not be read.")
    return {"asked": about["asked"], "leads": leads, "facts": facts, "notes": [*notes, LIMITS]}
