"""More of a running Linux host, from AFA's own collector: who is logged in, containers by name, and programs that differ from their package.

  /run/utmp, /run/systemd/sessions   who was logged in at that moment (utmp(5), sd-login(3)). Newer systems keep only the second
  Docker, Podman, Kubernetes         names, images, and which containers were given the host's own rights. Of Docker's settings the collector
                                     takes single fields on the host, because the rest holds passwords
  dpkg --verify, rpm -Va             programs of installed packages whose content is not the package's any more. Only when it was asked for

Facts and leads only. A container that may do everything is how many monitoring tools are set up, and an administrator replaces a program too.
"""

from __future__ import annotations

import re

from .findings import item

SHOWN = 200
LOGIN_PARTS = re.compile(r"/(?:sshd|sudo|su|login|passwd|pam_\w{1,40}\.so[\d.]*|libpam\w{0,20}\.so[\d.]*|ls|ps|ss|netstat|lsof|top|find|systemctl|libsystemd[\w.-]*|libc\.so[\d.]*|bash|dash|sh|cron|crond)$")
CHECKED = re.compile(r"([S.?][M.?][5.?][D.?][L.?][U.?][G.?][T.?][P.?]?) {1,4}([acdglmr] )? {0,4}(/.{1,4000})$")
PROGRAM = re.compile(r"/(?:usr/)?(?:local/)?(?:s?bin|libexec)/|\.(?:so(?:\.[\d.]{1,40})?|ko(?:\.\w{1,4})?|py)$|/(?:usr/)?lib/systemd/[^/]{1,100}$")


def _blocks(text: str, first: str) -> list[dict]:
    out: list[dict] = []
    for line in text.split("\n"):
        key, _, value = line.partition(" ")
        if key == first:
            out.append({"id": value, "more": []})
        elif out and line:
            out[-1]["more"].append(line)
    return out


def sessions(given: dict, plain, rows_of_utmp) -> tuple[list[dict], list[str]]:
    """([{user, where, from, since}], notes). `rows_of_utmp(data, notes)` reads the records, as those of wtmp are read."""
    out, notes = [], []
    for b in _blocks(given.get("sessions", ("", "", b""))[2].decode("utf-8", "replace"), "session"):
        f = {k: plain(v, 200) for k, _, v in (x.partition("=") for x in b["more"])}
        if f.get("USER") and f.get("CLASS", "user").startswith("user") and f.get("STATE") != "closing":
            out.append({"user": f["USER"], "where": f.get("TTY") or f.get("SERVICE") or f.get("TYPE", ""), "from": f.get("REMOTE_HOST", ""), "since": int(f["REALTIME"]) // 1_000_000 if re.fullmatch(r"\d{10,17}", f.get("REALTIME", "")) else 0})
    if "utmp" in given:
        found = rows_of_utmp(given["utmp"][2], notes)
        told, loose = {(x["user"], x["where"]) for x in out}, {(x["user"], x["from"]) for x in out if not x["where"].startswith(("pts", "tty"))}
        if found is None:
            notes.append("/run/utmp is not in the layout that is read here.")
        for e in found or []:
            where = plain(re.sub(r"^a session on |, host name .*$", "", e["how"]), 60)
            if (e["user"], where) not in told and (e["user"], e["ip"]) not in loose:
                told.add((e["user"], where))
                out.append({"user": e["user"], "where": where, "from": e["ip"], "since": e["ts"]})
    if "utmp" not in given and given.get("sessions", ("absent",))[0] != "read":
        notes.append("Who was logged in at that moment is not known: this host has neither /run/utmp nor systemd's list of sessions.")
    return out, notes


def containers(text: str, plain) -> dict[str, dict]:
    """By their long number: {name, image, kind, rights}."""
    out: dict[str, dict] = {}
    for b in _blocks(text, "box"):
        kind, _, number = b["id"].partition(" ")
        c = {"kind": "Docker", "name": "", "image": "", "running": "running yes" in b["more"], "started": "", "rights": [], "sees": []}
        for x in b["more"]:
            key, _, v = x.partition(" ")
            if key in ("name", "image", "started"):
                c[key] = plain(v.strip().removeprefix("/") if key == "name" else v.strip(), 200)
            elif key == "privileged":
                c["rights"].append("it may do everything (privileged)")
            elif key == "sees":
                c["sees"].append("the host's processes")
            elif key == "may":
                (c["sees"] if v in ("SYS_PTRACE", "DAC_READ_SEARCH") else c["rights"]).append(f"it has the kernel right {plain(v, 40)}")
            elif key == "host" and (m := re.fullmatch(r"(true|false) (/.{0,100})", v)):
                path = plain(m[2], 60)
                # a socket is as good read-only: what counts is who listens. /home and /proc give no rights by themselves
                (c["rights"] if (m[1] == "true" and path not in ("/home", "/proc", "/var") or path.endswith(".sock") or path in ("/run", "/var/run")) else c["sees"]).append(f"the host's {path} is in it" + ("" if m[1] == "true" else ", to be read"))
        if re.fullmatch(r"[0-9a-f]{64}", number):
            out[number] = c
    for line in text.split("\n"):
        if m := re.fullmatch(r"podman ([0-9a-f]{64}) (.{1,200})", line):
            out[m[1]] = {"kind": "Podman", "name": plain(m[2], 200), "image": "", "running": False, "started": "", "rights": [], "sees": []}
        elif m := re.fullmatch(r"pod ([a-z0-9.-]{1,253})_([a-z0-9-]{1,63})_([a-z0-9.-]{1,253})-([0-9a-f]{64})\.log", line):
            out[m[4]] = {"kind": "Kubernetes", "name": f"{m[3]} in {m[2]}/{m[1]}", "image": "", "running": False, "started": "", "rights": [], "sees": []}
    return out


def seen(known: dict[str, dict]) -> tuple[list[str], list[str]]:
    """(facts, notes): what is no lead by itself, and what was not looked at."""
    more = [f"{c['name'] or n[:12]} ({', '.join(c['sees'])})" for n, c in sorted(known.items()) if c["sees"] and not c["rights"]]
    dark = [c["name"] or n[:12] for n, c in sorted(known.items()) if c["kind"] != "Docker"]
    return ([f"Containers that see more of the host than usual, as monitoring tools do: {'; '.join(more[:20])}{f' and {len(more) - 20} more' if len(more) > 20 else ''}."] if more else [],
            [f"Whether these containers of Podman or Kubernetes were given the host's rights was not read: {', '.join(dark[:20])}{f' and {len(dark) - 20} more' if len(dark) > 20 else ''}."] if dark else [])


def called(box: str, known: dict[str, dict]) -> str:
    """How a process's container is spoken of. An unknown one keeps the start of its number, as docker ps shows it."""
    if not box:
        return ""
    return known[box]["name"] or box[:12] if box in known else box[:12] if re.fullmatch(r"[0-9a-f]{64}", box) else box


def rights(known: dict[str, dict]) -> list[dict]:
    return [item("container with the host's rights", "", "lead", c["started"][:19] + "Z" if re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", c["started"]) and not c["started"].startswith("0001") else "",
                 f"The container {c['name'] or n[:12]}{' from the image ' + c['image'] if c['image'] else ''} could take over the host: {', '.join(c['rights'])}", [f"{c['kind']} {n[:12]} [hostconfig.json]"],
                 "Monitoring agents, backup tools and build servers are set up like this.", ["who started it, and what the image is"])
            for n, c in sorted(known.items()) if c["rights"]][:SHOWN]


def capture(text: str, show, plain) -> tuple[list[str], list[str]]:
    """(facts, notes) of a memory image that collector/afa-capture-linux.sh took before the collection. Nothing of the image is read here."""
    f: dict[str, str] = {}
    left = []
    for line in text.split("\n"):
        key, _, value = line.partition(" ")
        if key == "module_left":
            left.append(plain(value.strip(), 80))
        elif key:
            f.setdefault(key, value.strip())
    state = f.get("state", "")
    locked = [f"The kernel of this host was locked down ({plain(f['lockdown'], 60)}) and that was left as it is. It can keep a capture tool from the memory."] if f.get("lockdown") and "[none]" not in f["lockdown"] else []
    tool = f"the tool {show(f.get('tool', '')) or 'not named'} (SHA-256 {plain(f.get('sha256', ''), 64) or 'not taken'})"
    if state not in ("captured", "incomplete"):
        if not text.strip():
            return [], []
        said = plain(f.get("said", ""), 300)
        return [], [f"No memory image was captured: {plain(f.get('detail', '')) or 'the capture did not end'}. It was asked for, with {tool}." + (f" The tool ended with the code {plain(f['exit_code'], 10)}." if f.get("exit_code") else "") + (f" It said: {said}." if said else ""), *locked]
    size = int(f["size"]) if re.fullmatch(r"\d{1,18}", f.get("size", "")) else 0
    facts = [f"Memory was captured before anything else was collected: {show(f.get('image', ''))}, {size:,} bytes, SHA-256 {plain(f.get('image_sha256', ''), 64)}, by {tool}. The image holds passwords and keys. AFA does not read it: another tool, such as Volatility 3, does."]
    if f.get("place_kind") == "own":
        facts.append("The image was written to a disk of this host. Whoever collected accepted that this can overwrite deleted evidence there.")
    if left:
        facts.append(f"New kernel modules after the capture: {', '.join(left[:10])}. The tool most likely left them behind.")
    notes = [f"The memory image is most likely not whole, or not what it should be: {plain(f.get('detail', '')) or 'the tool ended with an error'}."] if state == "incomplete" else ["The capture tool said that it was done. Whether the image is whole is not known."]
    return facts, notes + locked


def packages(state: str, how: str, text: str, show, plain) -> tuple[list[dict], list[str], list[str]]:
    """(leads, facts, notes)"""
    if state in ("skipped", ""):
        return [], [], []
    if state != "read":
        return [], [], [f"The programs of installed packages were not checked: {plain(how) or state}. That is not a clean result."]
    changed, gone, unread, others, ended, wrong = [], 0, 0, 0, False, ""
    for line in text.split("\n"):
        if line == "ended":
            ended = True
        elif line.startswith("error "):
            wrong = wrong or plain(line[6:])
        elif line.startswith("missing"):
            gone += 1
        elif m := CHECKED.match(line):
            if m[1][2] == "5" and not m[2]:
                if PROGRAM.search(m[3]):
                    changed.append(m[3])
                else:
                    others += 1
        elif line:
            unread += 1
    leads, facts, notes = [], [], []
    first = [x for x in changed if LOGIN_PARTS.search(x)]
    for some, what in ((first, "programs that people log in with, look around with, or that every program uses"), ([x for x in changed if x not in first], "programs or libraries of installed packages")):
        if some:
            leads.append(item("changed program of a package", "", "lead", "", f"{len(some)} {what}: the content is not that of the package any more: {', '.join(show(x) for x in some[:5])}{f' and {len(some) - 5} more' if len(some) > 5 else ''}",
                              [f"{show(x)} [{'dpkg --verify' if how == 'dpkg' else 'rpm -Va'}]" for x in some[:20]], "An administrator, a vendor's installer or a local rebuild replaces programs too.", ["the file's hash beside that of the package", "who replaced it, and when"]))
    if ended or changed:
        facts.append(f"The programs of installed packages were checked by {'dpkg' if how == 'dpkg' else 'rpm'}: {len(changed)} differ from their package" + (f", and so do {others} other files" if others else "") + (f". {gone} programs are missing" if gone else "") + ". Whoever is root can change what the check goes by.")
    if not ended:
        notes.append(f"The check of installed packages did not get to its end{': ' + wrong if wrong else ''}. What it did not reach is not a clean result.")
    if unread:
        notes.append(f"{unread} line(s) of the check of installed packages could not be read.")
    return leads, facts, notes
