"""The engagement (v3.1): what the case is about, what to collect first, and what was asked of whom.

Everything lives in one folder on the analyst's computer, never in this repository:

  scope.json               the answers to the scoping questions, each with who gave it and when
  requests.jsonl           what was asked of the customer and what became of it (a hash chain)
  evidence-register.jsonl  what arrived, hashed on arrival (afa/register.py)
  reviews.jsonl            who looked at which finding, and what they decided (afa/casebook.py)

The first plan is worked out by fixed rules from the answers. Its order is one question: what is lost first?
Each step names the answers it rests on. A question nobody has answered counts as "it may be there": the step
stays in the plan and says so. This module contacts nothing and starts nothing.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import re
import threading
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .register import GENESIS, LOCK, _entry_hash, read
from .register import verify as verify_chain
from .targets import _valid

RUNBOOKS = Path(__file__).parent / "runbooks"
UNKNOWN = "not known"
LOOK_BACK = 30              # days before the first sign: break-ins are often older than what was noticed first
LONGEST = 365               # the collector's own limit for -Days
FIRST = LONGEST             # days for the domain controllers and the hosts that were hit: the beginning is looked for there

# id, the question, why it is asked, the kind of answer. "hosts" and "exclude" end up in commands and are checked.
QUESTIONS = [
    ("safe_channel", "Do you have a way to talk that does not use your own mail, chat or accounts?", "Attackers read the mail of the people who look for them.", "yesno"),
    ("decider", "Who decides about disconnecting hosts and shutting things down, day and night?", "Containment waits for this person.", "text"),
    ("noticed", "What was noticed first?", "It says where to look first.", "text"),
    ("noticed_at", "On which day was it noticed (YYYY-MM-DD)?", f"The latest date the intrusion could have begun. Logs are read from at least {LOOK_BACK} days before it.", "date"),
    ("time_zone", "Which time zone do you use when you tell us a time?", "One hour can turn the order of events around.", "text"),
    ("encrypting_now", "Are files being encrypted at this moment?", "Then disconnecting comes before everything else.", "yesno"),
    ("affected", "Which hosts are hit, as far as you know?", "They are collected first.", "hosts"),
    ("domain_controllers", "What are your domain controllers called?", "They know every logon in the domain, and their logs are overwritten first.", "hosts"),
    ("domain", "What is the name of your Windows domain?", "Later, the sweep takes its list of hosts from it.", "domain"),
    ("exclude", "What must never be touched (names, name patterns, addresses or networks)?", "Medical devices or a plant's control system are left out completely.", "exclude"),
    ("winrm", "Can one of our workstations reach the servers with PowerShell remoting (WinRM)?", "Otherwise the collector runs on each host from a USB drive.", "yesno"),
    ("esxi", "Do you run VMware ESXi hosts?", "Their logs can be lost with a restart.", "yesno"),
    ("esxi_restarted", "Was an ESXi host restarted since it began?", "Then part of its logs may be gone.", "yesno"),
    ("vcenter", "Do you run a vCenter Server?", "Its events are kept for 30 days unless that was changed.", "yesno"),
    ("vpn", "Which VPN or firewall product do people log in through?", "Many break-ins begin there. Answer 'none' if there is none.", "text"),
    ("vpn_mfa", "Does every VPN user need a second factor?", "A stolen password alone would then not be enough.", "yesno"),
    ("storage", "Which storage systems or NAS devices hold your files and backups?", "Attackers delete the snapshots there first. Answer 'none' if there is none.", "text"),
    ("linux", "Are there Linux servers?", "They are collected in another way.", "yesno"),
    ("macs", "Are there Macs that are hit, or that administrators work on?", "They are collected in another way, and they hold keys to servers.", "yesno"),
    ("dhcp_dns", "Are DHCP and DNS run on Windows servers?", "They say which host had which address, and who asked for the attacker's site.", "yesno"),
    ("edr", "Which security product (EDR, antivirus) runs on the hosts?", "It may block our collector, and it has records of its own.", "text"),
    ("siem", "Are logs sent to a central place (SIEM, syslog server), and for how long are they kept?", "An attacker can clear a host's own log. A copy elsewhere is harder to change.", "text"),
    ("cloud", "Do you use Microsoft 365 or another cloud directory?", "Its sign-in records are deleted after days or weeks.", "yesno"),
    ("backups", "Are the backups disconnected from the network?", "They are the next target.", "yesno"),
    ("done_already", "What was already restarted, restored, cleaned or reset, and when?", "It explains traces that are missing, and traces that you made yourselves.", "text"),
]
_Q = {q[0]: q for q in QUESTIONS}


def put(path: Path, text: str) -> None:
    """Writes a file whole or not at all: another part of the console may read it at this very moment, and half a file is no answer."""
    new = path.with_name(f"{path.name}.{threading.get_ident()}.new")
    new.write_text(text, encoding="utf-8")
    for n in range(40):
        try:
            os.replace(new, path)
            return
        except PermissionError:             # Windows: somebody has it open right now
            if n == 39:
                raise
            time.sleep(0.05)


def now_utc() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---- the scope -----------------------------------------------------------------------

def _words(v) -> list[str]:
    parts = v if isinstance(v, (list, tuple)) else re.split(r"[,;\n]+", str(v))
    return list(dict.fromkeys(str(p).strip().rstrip(".") for p in parts if str(p).strip()))


def _net(w: str):
    """The address or network somebody wrote, or None. No zone name ("fe80::1%eth0"): Python takes any text there."""
    if not re.fullmatch(r"[0-9A-Fa-f.:]+(/\d{1,3})?", w):
        return None
    try:
        n = ipaddress.ip_network(w, strict=False)
    except ValueError:
        return None
    inner = getattr(n.network_address, "ipv4_mapped", None)
    return ipaddress.ip_network(f"{inner}/{max(n.prefixlen - 96, 0)}", strict=False) if inner else n


def _host(w: str) -> bool:
    return (_net(w) is not None and "/" not in w) or _valid(w)


def _exclusion(w: str) -> bool:
    """An address, a network, or a name with * and ? as the sweep's own -Exclude takes them. What looks like half an address is refused, because it would fence nothing."""
    if _net(w) is not None:
        return True
    return bool(re.fullmatch(r"[A-Za-z0-9_*?][A-Za-z0-9_.*?-]{0,252}", w)) and bool(re.search(r"[A-Za-z]", w)) and not re.fullmatch(r"\d+\.\d+.*", w)


def check_answer(key: str, value) -> object:
    """The answer in the form it is kept in. ValueError says what is wrong with it: names that end up in a command are never taken unchecked."""
    if key not in _Q:
        raise ValueError(f"no such question: {key}. The questions are {', '.join(_Q)}")
    kind = _Q[key][3]
    v = str(value).strip() if not isinstance(value, (list, tuple)) else value
    if isinstance(v, str) and v.lower() in ("", "?", "unknown", UNKNOWN, "don't know", "do not know"):
        return UNKNOWN
    if kind == "yesno":
        low = str(v).lower()
        if low in ("yes", "y", "true", "no", "n", "false"):
            return "yes" if low[0] in "yt" else "no"
        raise ValueError(f"{key}: answer yes, no or '{UNKNOWN}'")
    if kind == "date":
        try:
            d = date.fromisoformat(str(v)[:10])
        except ValueError:
            raise ValueError(f"{key}: write the day as YYYY-MM-DD") from None
        if d > date.today() + timedelta(days=1):
            raise ValueError(f"{key}: {d} is in the future")
        return d.isoformat()
    if kind == "domain":
        if not _valid(str(v)) or "." not in str(v):
            raise ValueError(f"{key}: give the domain's full name, for example corp.example")
        return str(v)
    if kind in ("hosts", "exclude"):
        if isinstance(v, str) and v.lower() == "none":
            return []
        words = _words(v)
        bad = [w for w in words if not (_host(w) if kind == "hosts" else _exclusion(w))]
        if bad:
            raise ValueError(f"{key}: not a host name or address: {', '.join(repr(b)[:60] for b in bad)}")
        return words
    text = " ".join(str(v).split())
    if len(text) > 2000:
        raise ValueError(f"{key}: more than 2,000 characters")
    return text


def _case_id(text) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", str(text or "")):
        raise ValueError("the case number may hold letters, digits, dot, dash and underscore (64 at most)")
    return str(text)


def _load(folder) -> dict:
    p = Path(folder) / "scope.json"
    if not p.exists():
        raise FileNotFoundError(f"no engagement at {folder}: start one with `afa engage start`")
    for n in range(40):
        try:
            text = p.read_text(encoding="utf-8-sig")
            break
        except PermissionError:             # Windows: it is being written right now
            if n == 39:
                raise
            time.sleep(0.05)
    s = json.loads(text)
    if not isinstance(s, dict) or not isinstance(s.get("answers"), dict) or not all(isinstance(a, dict) for a in s["answers"].values()):
        raise ValueError(f"{p} is not a scope file")
    s["case_id"] = _case_id(s.get("case_id"))
    s["customer"] = " ".join(str(s.get("customer") or "").split())[:200]
    s["changed"] = s["changed"] if isinstance(s.get("changed"), list) else []
    for k, a in s["answers"].items():               # the file can be edited by hand: check it like anything typed
        a["value"] = check_answer(k, a.get("value", ""))
        a.setdefault("by", "")
        a.setdefault("at", "")
    return s


def start(folder, case_id: str, customer: str = "") -> dict:
    p = Path(folder) / "scope.json"
    if p.exists():
        raise ValueError(f"{p} exists already")
    s = {"case_id": _case_id(case_id), "customer": " ".join(customer.split())[:200], "started": now_utc(), "answers": {}, "changed": []}
    p.parent.mkdir(parents=True, exist_ok=True)
    put(p, json.dumps(s, indent=1) + "\n")
    return s


def answer(folder, given: dict, by: str = "") -> dict:
    """Write answers into the scope. All are checked first, so one wrong answer changes nothing. An answer that is replaced stays under `changed`."""
    s = _load(folder)
    checked = {k: check_answer(k, v) for k, v in given.items()}
    for k, v in checked.items():
        old = s["answers"].get(k)
        if old and old["value"] != v:
            s["changed"].append({"question": k, **old, "replaced_at": now_utc()})
        if not old or old["value"] != v:
            s["answers"][k] = {"value": v, "by": by, "at": now_utc()}
    put(Path(folder) / "scope.json", json.dumps(s, indent=1) + "\n")
    return s


def scope(folder) -> dict:
    s = _load(folder)
    rows = []
    for k, ask, why, kind in QUESTIONS:
        a = s["answers"].get(k)
        v = a["value"] if a else None
        rows.append({"id": k, "ask": ask, "why": why, "kind": kind, "value": v, "by": (a or {}).get("by", ""), "at": (a or {}).get("at", ""),
                     "open": v is None or v == UNKNOWN})
    return {**s, "questions": rows, "open": sum(r["open"] for r in rows)}


def shown(v) -> str:
    return "not asked yet" if v is None else ("none" if v == [] else ", ".join(v)) if isinstance(v, list) else str(v)


# ---- the first plan ------------------------------------------------------------------

def _excluded(host: str, rules: list[str]) -> str:
    """"yes", "" or "unsure": a name and an address cannot be compared without asking DNS, and this module asks nobody. The sweep's own rules (Test-ExcludedName) decide about names."""
    at, low = _net(host), host.lower()
    short, unsure = low.split(".")[0], False
    for rule in rules:
        net, x = _net(rule), rule.lower()
        if (net is None) != (at is None):
            unsure = True
        elif net is not None:
            if at.version == net.version and at.subnet_of(net):
                return "yes"
        else:
            wild = bool(re.search(r"[*?]", x))
            if fnmatch.fnmatchcase(low, x) or fnmatch.fnmatchcase(short, x) or ("." not in low and "." in x and fnmatch.fnmatchcase(low, x.split(".")[0]) and x.split(".")[0] != "*"):
                return "yes"
            if not wild and (x.split(".")[0] == short and ("." not in x or "." not in low) or low.endswith("." + x)):
                return "yes"
            if wild and "." in x and "." not in low:
                unsure = True                       # "*.ot.corp.example", and a name without its domain
    return "unsure" if unsure else ""


def off_limits(host: str, addresses: list[str], rules: list[str]) -> str:
    """"yes", "" or "unsure" for a machine of which more than its name may be known: names are held against names, addresses against addresses."""
    names, nets = [r for r in rules if _net(r) is None], [r for r in rules if _net(r) is not None]
    at = [a for a in [host, *addresses] if _net(a) is not None]
    name = "" if _net(host) is not None else host
    said = [_excluded(name, names)] * bool(name and names) + [_excluded(a, nets) for a in at if nets] + ["unsure"] * bool(names and not name or nets and not at)
    return "yes" if "yes" in said else "unsure" if "unsure" in said else ""


def kept_off(s: dict, campaign: dict) -> dict[str, str]:
    """The machines of the case that the customer said must never be touched, by name or by one of their addresses: "yes", or "unsure" for one that cannot be told apart. Both are left alone."""
    rules = (s["answers"].get("exclude") or {}).get("value", UNKNOWN)
    if rules == UNKNOWN or not rules:
        return {}
    out = {}
    for h in campaign["hosts"]:
        domain = str((h.get("host_meta") or {}).get("domain") or "")
        full = h["host"] if "." in h["host"] or "." not in domain else f"{h['host']}.{domain}"
        if said := off_limits(full, h["ips"], rules):
            out[h["host"]] = said
    return out


def look_back(s: dict, today: date | None = None) -> int:
    """How many days back the event logs are read: to the day it was noticed and LOOK_BACK days before it, and 365 at most. That day is only
    the latest one on which the intrusion can have begun. The first hosts of an investigation are read further back than this (FIRST)."""
    today = today or datetime.now(timezone.utc).date()
    noticed = (s["answers"].get("noticed_at") or {}).get("value", UNKNOWN)
    return min(LONGEST, max((today - date.fromisoformat(noticed)).days, 0) + LOOK_BACK) if noticed != UNKNOWN else LOOK_BACK


def make_plan(s: dict, today: date | None = None) -> dict:
    """The first collection plan: steps in the order in which their evidence is lost, each with the answers it rests on."""
    today = today or datetime.now(timezone.utc).date()
    get = lambda k: (s["answers"].get(k) or {}).get("value", UNKNOWN)
    lst = lambda k: get(k) if isinstance(get(k), list) else []
    maybe = lambda k: get(k) != "no"
    steps: list[dict] = []

    def add(key: str, title: str, who: str, lost: str, why: str, rests: list[str], do: list[str] = (), commands: list[str] = (), runbook: str = "", request: str = "") -> None:
        steps.append({"n": len(steps) + 1, "key": key, "title": title, "who": who, "lost": lost, "why": why,
                      "because": [{"question": _Q[k][1], "answer": shown((s["answers"].get(k) or {}).get("value"))} for k in rests],
                      "assumed": get(rests[0]) == UNKNOWN, "do": list(do), "commands": list(commands), "runbook": runbook, "request": request})

    exclude = lst("exclude")
    named = list(dict.fromkeys(lst("domain_controllers") + lst("affected")))
    left_out = [h for h in named if _excluded(h, exclude) == "yes"]
    unsure = [h for h in named if _excluded(h, exclude) == "unsure"]
    first = [h for h in named if h not in left_out and h not in unsure]
    fenced = get("exclude") != UNKNOWN              # until somebody said what must not be touched, there is no line to copy
    noticed = get("noticed_at")
    days = look_back(s, today)
    case = s["case_id"]

    if get("encrypting_now") == "yes":
        add("stop", "Get the hosts that are being encrypted off the network now", "customer", "every minute costs files",
            "The network connection is what lets it spread. Cut the network and leave the power on. If a host cannot be disconnected, switch it off, but not an ESXi host.",
            ["encrypting_now"], runbook="first-hour")
    if get("safe_channel") != "yes":
        add("channel", "Agree on a way to talk that the attacker cannot read", "both", "from now on", "Plans that go through a mailbox that was taken over reach the attacker too.", ["safe_channel"], runbook="first-hour")
    add("rules", "Send the rules for the first hour to everyone who can touch a server", "you", "with every restart and every repair",
        "Most traces are lost by repairs. The page says what to leave alone, and asks for a note of what was already done.", ["done_already"], runbook="first-hour",
        request="A list of everything that was already restarted, restored, cleaned or reset, with times")
    if get("backups") != "yes":
        add("backups", "Have the backups disconnected from the network", "customer", "at the attacker's next step", "Attackers go for the backups so that nothing can be restored. This step protects them. It collects nothing.", ["backups"])
    if maybe("esxi"):
        add("esxi", "Save the logs of the ESXi hosts, and restart none of them", "customer", "at the next restart, on hosts that keep their logs in memory",
            "The logs show who logged in and what was typed before the servers went down." + (" A host was already restarted: collect it all the same, and ask for the syslog server's copy." if get("esxi_restarted") == "yes" else ""),
            ["esxi", "esxi_restarted"], runbook="esxi-hosts", request="Support bundle or log folders of every ESXi host, and the syslog server's copy")
    if named:
        add("memory", "Keep the memory of one or two of the hosts that were hit", "customer", "at the next restart",
            "Programs that were never written to a file are only there. A snapshot of a virtual machine with its memory changes nothing inside it. Name the hosts yourself: the ones that matter most, and never a domain controller without asking.",
            ["affected"], runbook="memory-snapshot", request="Snapshot with memory of the hosts we name")
    vpn = str(get("vpn"))
    if vpn.lower() not in ("none", "no"):
        add("vpn", "Export the VPN and firewall logs", "customer", "within hours or days, on devices that keep their logs in memory",
            "The way in is often a VPN login, and only this device knows the outside address behind it." + (" Not every user needs a second factor, so a stolen password may have been enough." if get("vpn_mfa") == "no" else ""),
            ["vpn", "vpn_mfa"], runbook="vpn-firewall", request="VPN logins, logouts and rejected logins, and traffic logs, for the last 30 days or as far back as they go")
    quoted = lambda xs: ",".join(f"'{x}'" for x in xs)      # _host and _exclusion let no quote through
    names = quoted(first)
    how = [f"-CaseId {case}", f"-Days {FIRST}"]
    if get("winrm") == "no":
        do = ["Run it on each host from a USB drive, domain controllers first: " + (", ".join(first) or "the hosts are not named yet") + "."]
        cmds = [f"powershell -ExecutionPolicy Bypass -File E:\\collector\\Invoke-AfaCollect.ps1 {' '.join(how)} -OutputPath E:\\afa-collections"]
    else:
        do = ["Domain controllers come first, because their logs are written over soonest."]
        cmds = [f".\\collector\\Invoke-AfaCollect.ps1 -ComputerName {names} {' '.join(how)} -Credential (Get-Credential)"] if first and fenced else []
        if first and not fenced:
            do.append("There is no line to copy yet: first ask what must never be touched. 'none' is an answer too.")
        if any(_net(h) for h in first):
            do.append("Windows takes an address here only over HTTPS or when it is in your workstation's TrustedHosts. A name is easier.")
        if not named:
            do.append("No host is named yet. Ask for the domain controllers and the hosts that were hit.")
    if exclude and named:
        do.append(f"Exclusions, never to be contacted: {', '.join(exclude)}.")
    if unsure:
        do.append(f"Not in the line, because a name and an address cannot be compared here: {', '.join(unsure)}. Look up each one, make sure that it is not excluded, and add it by hand.")
    add("windows", "Collect the domain controllers and the hosts that were hit", "you", "within hours or days on a busy domain controller",
        f"The logs of these hosts are read as far back as a collection goes ({FIRST} days, and a log that holds less ends the reading by itself). The beginning of the intrusion is looked for on them, and the day it was noticed is only the latest day it can have begun. "
        f"Every other host is read {days} days back" + (f": to {noticed} and {LOOK_BACK} days before it, because a break-in is often older than what was noticed first." if noticed != UNKNOWN else ", because the day it was noticed is not known."),
        ["domain_controllers", "affected", "winrm", "noticed_at", "edr"], do, cmds, "windows-access", "An account for the collector, and access with WinRM or by hand")
    if str(get("storage")).lower() not in ("none", "no"):
        add("storage", "Keep the snapshots on the storage, and export its logs", "customer", "as old snapshots and logs are deleted by their schedule, often after days",
            "Attackers delete snapshots so that nothing can be restored, and the storage writes down who did it.", ["storage"], runbook="storage", request="The audit and event logs of each storage system or NAS device, and a list of the snapshots that are missing")
    if maybe("dhcp_dns"):
        add("names", "Copy the DHCP, DNS and proxy logs", "customer", "after a week: Windows' DHCP log has one file for each weekday",
            "Many records name a host only by its address. These logs say who had it.", ["dhcp_dns"], runbook="dhcp-dns-proxy", request="DHCP server logs, DNS logs if they were on, and the web proxy's log")
    if maybe("cloud"):
        add("cloud", "Have the sign-in and audit records of the cloud directory exported", "customer", "after 7 to 30 days, depending on the licence",
            "An attacker with a password from your network can use it there too. This tool does not read these records: they have to be looked at with another one, and until then the cloud is not covered.",
            ["cloud"], request="Export of the cloud directory's sign-in and audit logs, all users, as far back as they go")
    if maybe("vcenter"):
        add("vcenter", "Export vCenter Server's events and sign-ins", "customer", "after 30 days, unless that was changed", "From there one account can stop every server.", ["vcenter"], runbook="vcenter", request="vCenter events of the last 30 days and audit_events.log")
    if maybe("linux"):
        add("linux", "Collect the Linux servers", "customer", "as their logs are rotated, often after four weeks", "Attackers use them because they are watched less.", ["linux"], runbook="linux-servers", request="The file of our script, or a UAC archive, of every Linux server that was hit or can be reached from outside")
    if maybe("macs"):
        add("macs", "Collect the Macs", "customer", "with a restart, and the log after some days or weeks", "Administrators and developers often work on Macs, and those hold keys to servers.", ["macs"], runbook="macs", request="The file of our script of every Mac that was hit or that an administrator uses")
    add("central", "Have the central logs and the security product's records kept", "customer", "when their storage time runs out",
        "An attacker can clear the log on a host. A copy that was already sent away is harder to change. Ask to stop the deletion first, and export later.", ["siem", "edr"],
        request="Stop the deletion of old logs in the SIEM, syslog server and security product, and tell us how far back they go")
    sweep = f".\\collector\\Invoke-AfaSweep.ps1 -Packages .\\afa-collections -Domain {get('domain')} -CaseId {case} -Days {days} -Credential (Get-Credential)" + (f" -Exclude {quoted(exclude)}" if exclude else "")
    add("analyze", "Read what came in, and let it name the next hosts", "you", "",
        "Every package is checked, then read as one case. The sweep then looks for what was found, on the other hosts.", ["domain", "exclude"],
        ["Read the list of hosts before you collect from them. What you excluded is left out of it.", "The sweep contacts nothing outside the domain you give it, and never what is excluded."] if get("domain") != UNKNOWN and fenced else
        ["Read the list of hosts before you collect from them. What you excluded is left out of it.", "The sweep's line comes when two things are known: the domain's name, and what must never be touched."],
        ["python -m afa.cli engage use <this folder> --packages afa-collections", "python -m afa.cli engage findings <this folder>", "python -m afa.cli engage targets <this folder>"] + ([sweep] if get("domain") != UNKNOWN and fenced else []))
    notes = []
    if left_out:
        notes.append(f"Left out because you excluded them: {', '.join(left_out)}. If one of them was hit, somebody has to decide about it.")
    whole = [r for r in exclude if _net(r) is None and not re.search(r"[*?]", r) and any(h.lower().endswith("." + r.lower()) for h in named)]
    if whole:
        notes.append(f"{', '.join(whole)} looks like a domain. The sweep takes it as one host's name: write *.{whole[0]} for everything in it.")
    if days == LONGEST:
        notes.append(f"The collector reads {LONGEST} days back at most, which does not reach {LOOK_BACK} days before {noticed}.")
    notes.append("The logs may not reach back that far. Each package says how far they did.")
    open_ = [q[1] for q in QUESTIONS if get(q[0]) == UNKNOWN]
    return {"case_id": case, "customer": s.get("customer", ""), "made": today.isoformat(), "days": days, "steps": steps, "notes": notes, "open": open_,
            "runbooks": list(dict.fromkeys([x["runbook"] for x in steps if x["runbook"]] + ["send-files"]))}


def plan_blocks(p: dict) -> list[tuple]:
    out: list[tuple] = [("title", f"First collection plan, case {p['case_id']}"),
                        ("small", f"Made on {p['made']} (UTC) from the answers so far. The order is what is lost first. Nothing here was started by itself.")]
    out.append(("table", ["", "Step", "Who", "What is lost, and when"], [[str(x["n"]), x["title"], x["who"], x["lost"] or "nothing"] for x in p["steps"]], [1, 9, 3, 8]))
    if p["open"]:
        out += [("h1", "Still to ask"), ("p", "Until these are answered, the plan assumes that the thing may be there.")] + [("li", q) for q in p["open"]]
    for x in p["steps"]:
        out += [("h1", f"{x['n']}. {x['title']}"), ("p", x["why"])]
        if x["assumed"]:
            out.append(("note", f"Not answered yet: {x['because'][0]['question']} Until it is, the plan assumes that it applies."))
        out += [("li", d) for d in x["do"]] + [("code", c) for c in x["commands"]]
        if x["runbook"]:
            out.append(("p", f"Page for the customer's staff: {runbook_title(x['runbook'])}"))
        out.append(("small", "Rests on: " + " / ".join(f"{b['question']} {b['answer']}" for b in x["because"])))
    return out + [("h1", "Good to know")] + [("li", n) for n in p["notes"]]


def runbook_names() -> list[str]:
    return sorted(p.stem for p in RUNBOOKS.glob("*.md"))


def runbook(name: str) -> str:
    if name not in runbook_names():
        raise ValueError(f"no such runbook: {name}. There are {', '.join(runbook_names())}")
    return (RUNBOOKS / f"{name}.md").read_text(encoding="utf-8")


def runbook_title(name: str) -> str:
    return runbook(name).splitlines()[0].lstrip("# ").strip()


# ---- evidence requests ---------------------------------------------------------------

STATES = {"open": "not requested yet", "asked": "requested", "part": "partially received", "received": "received", "unavailable": "not available", "withdrawn": "withdrawn"}


def append(path, rows: list[dict]) -> list[dict]:
    """Add rows to a chained list (the evidence register's own form). A list whose chain is broken takes no new row.
    The chain shows a row that was changed, moved or taken out. It cannot show that the last rows are gone: the report prints the last row's hash for that."""
    with LOCK:
        return _append(path, rows)


def _append(path, rows: list[dict]) -> list[dict]:
    p = Path(path)
    if p.exists() and not (check := verify_chain(p))["ok"]:
        raise ValueError(f"{p.name} was changed after it was written, so nothing is added: {check['chain_problems'][0]}")
    have = read(p)
    prev, seq = (have[-1]["entry_sha256"], have[-1]["seq"] + 1) if have else (GENESIS, 1)
    out = []
    for r in rows:
        e = {**r, "seq": seq, "at": now_utc(), "prev_sha256": prev}
        e["entry_sha256"] = _entry_hash(e)
        out.append(e)
        prev, seq = e["entry_sha256"], seq + 1
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8", newline="\n") as f:
        for e in out:
            f.write(json.dumps(e, sort_keys=True) + "\n")
    return out


def requests(folder, today: date | None = None) -> dict:
    """Every request with its state now, and the files in the evidence register that answered it."""
    today = today or datetime.now(timezone.utc).date()
    path, reg = Path(folder) / "requests.jsonl", Path(folder) / "evidence-register.jsonl"
    chain = verify_chain(path) if path.exists() else {"ok": True, "chain_problems": []}
    arrived = {e["seq"]: e for e in read(reg)}
    reg_ok = verify_chain(reg)["ok"] if arrived else True
    items: dict[str, dict] = {}
    for e in read(path):
        r = items.setdefault(e["id"], {"id": e["id"], "what": "", "why": "", "runbook": "", "key": "", "state": "open", "asked_of": "", "asked_at": "", "due": "", "files": [], "history": []})
        r.update({k: e[k] for k in ("what", "why", "runbook", "key") if e.get(k)})
        if e["action"] in STATES:
            r["state"] = e["action"]
        if e["action"] == "asked":
            r.update(asked_of=e.get("to", ""), asked_at=e["at"], due=e.get("due", ""))
        r["files"] += [{"seq": n, "file": arrived[n]["file"], "sha256": arrived[n]["sha256"], "received_from": arrived[n].get("received_from", "")} if n in arrived
                       else {"seq": n, "file": "", "sha256": "", "missing": True} for n in e.get("entries", [])]
        r["history"].append({k: e.get(k, "") for k in ("at", "action", "by", "to", "due", "note")})
    rows = list(items.values())
    for r in rows:
        r["overdue"] = r["state"] in ("asked", "part") and bool(r["due"]) and date.fromisoformat(r["due"]) < today
        r["state_text"] = STATES[r["state"]] + (", overdue" if r["overdue"] else "")
    problems = list(chain["chain_problems"]) + ([] if reg_ok else ["the evidence register fails its own check: run `afa register-verify`"])
    problems += [f"{r['id']} names entry {f['seq']}, which the evidence register does not have" for r in rows for f in r["files"] if f.get("missing")]
    return {"count": len(rows), "items": rows, "waiting": sum(r["state"] in ("open", "asked", "part") for r in rows), "overdue": sum(r["overdue"] for r in rows), "problems": problems}


def request(folder, what: str, why: str = "", runbook_name: str = "", key: str = "", by: str = "") -> dict:
    what = " ".join(what.split())
    if not what:
        raise ValueError("say what is asked for")
    if runbook_name:
        runbook(runbook_name)
    with LOCK:                              # two at once would get the same number
        n = len({e["id"] for e in read(Path(folder) / "requests.jsonl")}) + 1
        return append(Path(folder) / "requests.jsonl", [{"action": "open", "id": f"R-{n:02d}", "what": what, "why": why, "runbook": runbook_name, "key": key, "by": by}])[0]


def request_from_plan(folder, plan: dict, by: str = "") -> list[dict]:
    """A request for each step of the plan that needs something from the customer. A step that has one already gets no second one."""
    have = {r["key"] for r in requests(folder)["items"] if r["key"]}
    return [request(folder, x["request"], x["why"], x["runbook"], x["key"], by) for x in plan["steps"] if x["request"] and x["key"] not in have]


def set_request(folder, rid: str, action: str, by: str = "", to: str = "", due: str = "", note: str = "", entries: list[int] = ()) -> dict:
    """A new state for one request. `received` and `part` need entries of the evidence register: a word that something came is not evidence that it did."""
    now = requests(folder)
    r = next((x for x in now["items"] if x["id"].lower() == rid.lower()), None)
    if not r:
        raise ValueError(f"no such request: {rid}")
    if action not in STATES or action == "open":
        raise ValueError(f"no such state: {action}")
    if due:
        try:
            due = date.fromisoformat(due).isoformat()
        except ValueError:
            raise ValueError("write the day it is due as YYYY-MM-DD") from None
    if action == "unavailable" and not note.strip():
        raise ValueError("say why it cannot be had: the report names it as a gap")
    if action in ("received", "part"):
        reg = {e["seq"] for e in read(Path(folder) / "evidence-register.jsonl")}
        if not entries or any(n not in reg for n in entries):
            raise ValueError("name the entries of the evidence register that answer it")
    return append(Path(folder) / "requests.jsonl", [{"action": action, "id": r["id"], "by": by, "to": to, "due": due, "note": note, "entries": list(entries)}])[0]


def receive(folder, rid: str, paths: list, received_from: str = "", via: str = "", by: str = "", note: str = "", part: bool = False) -> list[dict]:
    """Files that came for a request: hashed into the evidence register, then the request is closed with those entries."""
    from .register import intake
    if not any(x["id"].lower() == rid.lower() for x in requests(folder)["items"]):
        raise ValueError(f"no such request: {rid}")
    reg = Path(folder) / "evidence-register.jsonl"
    for p in (reg, Path(folder) / "requests.jsonl"):        # both, before anything is written into either
        if p.exists() and not verify_chain(p)["ok"]:
            raise ValueError(f"{p.name} was changed after it was written, so nothing is added")
    rows = intake(paths, reg, _load(folder)["case_id"], received_from, via, f"{rid.upper()}{': ' + note if note else ''}", by)
    if not rows:
        raise ValueError("there is no file in what you gave")
    set_request(folder, rid, "part" if part else "received", by, note=note, entries=[r["seq"] for r in rows])
    return rows


def requests_blocks(r: dict, case_id: str) -> list[tuple]:
    """The list for the customer: what is still needed, and what is settled."""
    waiting = [x for x in r["items"] if x["state"] in ("open", "asked", "part")]
    done = [x for x in r["items"] if x not in waiting]
    out: list[tuple] = [("title", f"What we need from you, case {case_id}")]
    if waiting:
        out += [("p", "The first ones are the most urgent: their data is lost first."),
                ("table", ["No.", "What", "How", "Due", "State"], [[x["id"], x["what"], runbook_title(x["runbook"]) if x["runbook"] else "", x["due"], x["state_text"]] for x in waiting], [2, 8, 6, 3, 4])]
    else:
        out.append(("p", "Nothing is open."))
    if done:
        out += [("h1", "Settled"), ("table", ["No.", "What", "State", "Files"], [[x["id"], x["what"], x["state_text"] + (f": {x['history'][-1]['note']}" if x["state"] == "unavailable" else ""),
                                                                                f"{len(x['files'])} file(s)" if x["files"] else ""] for x in done], [2, 9, 6, 3])]
    return out
