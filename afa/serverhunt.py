"""Hunting on Macs and Linux servers without an indicator (plan, v3.8): what stands out against machines of the same kind.

The same methods as for Windows (stacking.py, hunting.py, measures.py), with their constants, on what these systems keep:

  frequency            start entries, programs, listening ports, keys, accounts, administrators, signers, profiles, packages and
                       commands that only one or two machines of a kind have
  time series          a login at an hour the account never uses
  anomaly detection    one account on many machines within an hour, rejected logins from inside the network, names that look random
  clustering           machines that have less in common with the others than those have with each other, and commands by their words

A Mac is compared with Macs, and a Linux server with those of its own family of distributions. A Mac and a Linux server keep no
history of their connections and no bytes per program. The tests that need them are listed as "thin", with what is missing, and
never as quiet. Everything here is a LEAD: no technique, no effect on a verdict, the path or any confidence.

What is compared is the line as it was collected, with the parts set aside that differ on every machine. What is kept of it is its
masked form and a hash, because a command can hold a password.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from datetime import timedelta
from statistics import median

from . import timeutil
from .findings import item
from .hunting import FAR, MIN_FAILED, MIN_SPREAD, _spread
from .measures import AWAY, MIN_DAYS, MIN_LOGONS, MIN_THINGS, UNLIKE_BY, _drawn, groups_of
from .stacking import MIN_HOSTS, WIDE

KEEP = 15                   # leads listed for one test, one kind of thing and one machine, so that a busy server hides nobody else's
MOST_APART = 200            # things listed that only machines outside a count have
MOST_COMMANDS = 20_000      # different commands kept of one machine
RARE, COMMAND, HOUR, SPREAD, FAILED, RANDOM, UNLIKE = ("rare item", "rare command", "a login at an hour the account never uses", "one account on many machines within an hour", "rejected logins from inside the network",
                                                      "a name that looks random", "a machine unlike its peers")
FAMILY = {RARE: "Frequency", COMMAND: "Frequency", HOUR: "Time series", SPREAD: "Anomaly detection", FAILED: "Anomaly detection", RANDOM: "Anomaly detection", UNLIKE: "Clustering"}
# kind -> (what it is called, several of them, what settles it)
KINDS = {"start": ("start entry", "start entries", "when the file was written, and by which account"), "program": ("running program", "running programs", "what started it, and its file's hash"), "port": ("open port", "open ports", "what the program behind it is"),
         "key": ("login key", "login keys", "whose key it is"), "account": ("account that can log in", "accounts that can log in", "who made it, and when"), "administrator": ("administrator", "administrators", "who gave it these rights"),
         "signer": ("signer of a program", "signers of programs", "who installed the program"), "profile": ("configuration profile", "configuration profiles", "who installed it"), "package": ("package", "packages", "when it was installed, in the package manager's own log")}
OTHER, TELLING, PLACE = "on most of the others, the same name runs something else", "it ", "it lies in a folder where that is unusual"
LIMITS = ["What is on every machine, or on most of them, is not listed. An attacker who reached all of them looks ordinary here.",
          "A file that was replaced under its usual name and place is not seen here. The check of packages looks for that.",
          "Start files of a shell (.bashrc, .zshrc, /etc/profile) are not compared, because everybody has his own. Of scripts in folders such as cron.daily and init.d only the name is compared.",
          "A typed command is compared by its programs, and only when their names are known words or paths. How many were not is said beside the test."]
_FAMILIES = ((r"debian|ubuntu|mint|raspbian|kali|proxmox", "Debian and Ubuntu"), (r"red hat|rocky|alma|centos|fedora|oracle|amazon", "Red Hat and its relatives"), (r"suse|sles", "SUSE"), (r"alpine", "Alpine"), (r"arch|manjaro", "Arch"))


def level(text: str, host: str = "") -> str:
    """A line with the parts that differ from machine to machine replaced by a mark. As in stacking.py, each rule can hide an outlier, so there are few, and an address stays."""
    t = re.sub(r"\s+", " ", str(text or "").strip())
    t = re.sub(r"/(home|Users)/(?!Shared/)[^/\s]+(?=/)", r"/\1/<user>", t)
    t = re.sub(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b", "<guid>", t)
    t = re.sub(r"(?<=[^/]/)v?\d+(?:\.\d+)+(?:[-+~][\w.]{1,40})?(?=/)|(?<=/snap/)([\w-]+)/\d+(?=/)", lambda m: f"{m[1]}/<version>" if m[1] else "<version>", t)
    if host and len(short := re.escape(host.split(".")[0])) > 2:
        t = re.sub(rf"(?<![A-Za-z0-9<]){short}(?![A-Za-z0-9>])", "<host>", t, flags=re.I)
    return t


def programs(text: str, show) -> tuple[list[str], int]:
    """(the programs that a typed line starts, how many of them may not be named). What stands in the place of a program can be a password that was typed at a prompt."""
    out, hidden = [], 0
    for part in re.split(r"&&|\|\|?|;|\n", text[:4000]):
        words, sudo = part.split(), False
        while words:
            w = words[0]
            if re.match(r"\w+=", w) or w in ("env", "nohup", "time", "exec", "then", "do", "else", "if", "while", "!", "{", "("):
                words.pop(0)
            elif w == "sudo":
                sudo = bool(words.pop(0))
            elif sudo and w.startswith("-"):
                words = words[2:] if re.fullmatch(r"-\w*[ugphCTrtRD]", w) else words[1:]
            else:
                break
        if not words or words[0].startswith(("#", "-", ")", "}")) or words[0] in ("fi", "done", "for", "esac", "case"):
            continue
        name = words[0].strip("\"'()")
        if show(name) == name and re.fullmatch(r"[\w./+~-]{2,200}", name):
            out.append(name.rpartition("/")[2] or name)
        else:
            hidden += 1
    return list(dict.fromkeys(out)), hidden


def row(kind: str, name: str, what: str, source: str, host: str, show, signs, odd) -> dict:
    """One thing that a machine has, as the hunt keeps it: its masked form, and hashes of the leveled one."""
    if kind == "port" and (m := re.search(r"(?<= )(\d{1,5})$", name)) and int(m[1]) >= 32768:         # given out anew at each start
        name = name[:m.start()] + "a high port"

    def form(h):
        n = level(name, h)
        return n, hashlib.sha256(f"{n}\n{level(what, h)}".encode("utf-8", "replace")).hexdigest()[:24]
    (n, a), (own, b) = form(""), form(host)
    path = name if kind == "program" else ""
    says = [w for _, w in signs(what)] if kind == "start" else []
    if path and odd(path):
        says.append("runs from a folder where that is unusual")
    return {"name": show(name) if kind == "start" else name, "what": show(what) if kind == "start" else what, "source": source, "keys": (a, b), "names": (n, own), "does": says}


def family(h: dict) -> str:
    """The kind of machine that this one is compared with."""
    if h.get("system") == "macOS":
        return "Macs"
    said = str((h.get("live") or {}).get("release") or "").lower()
    return "Linux servers, " + (next((n for p, n in _FAMILIES if re.search(p, said)), "another distribution") if said else "distribution not known")


def _lead(kind, host, ts, statement, evidence, caveat, needs, signs, group, **more) -> dict:
    return item(kind, "", "lead", ts, statement + (f" Also: {'; '.join(signs)}." if signs else ""), evidence, caveat, needs, signs=signs, host=host, group=group, family=FAMILY[kind], **more)


def _names(shown: str) -> list[str]:
    """The addresses and sites outside that a masked line names: what can be looked for on other machines."""
    from .servers import named_in
    return [v for v, _ in named_in(shown)]


def follow(r: dict | None) -> tuple[dict[str, list[str]], dict[str, str]]:
    """What the leads with a second sign lead to: ({an address inside: why}, {an address or site outside: why}). The server itself was collected whole already. An address is a place to go to, and the fence of the run decides about it."""
    from .servers import outside
    places, look = {}, {}
    for i in (r or {}).get("items") or []:
        if not i["signs"]:
            continue
        for x in i.get("look_for") or []:
            look.setdefault(x, i["statement"])
        for ip in i.get("from") or []:
            if outside(ip):
                look.setdefault(ip, i["statement"])
            else:
                places.setdefault(ip, []).append(i["statement"])
    return places, look


def _some(n: int, of: int) -> str:
    return f"{n} of {of} machines"


# ---- frequency ---------------------------------------------------------------
def rare(group: str, lists: dict[str, dict]) -> tuple[list[dict], list[dict], dict[str, int], list[str]]:
    """(leads, what only machines outside the count have, kind -> machines compared, notes). `lists`: machine -> {kind: (why it is not whole, rows)}."""
    items, apart, on, notes = [], [], {}, []
    for kind, (one, many, needs) in KINDS.items():
        have = {h: x[kind] for h, x in lists.items() if kind in x}
        if not have:                # no machine of this kind has such a list at all: signers and profiles are Apple's
            continue
        whole = sorted(h for h, (why, _) in have.items() if not why)
        on[kind] = len(whole)
        off = {h: have[h][0] if h in have else "not collected" for h in lists if h not in whole}
        if len(whole) < MIN_HOSTS:
            if len(lists) >= MIN_HOSTS:
                notes.append(f"{group}, {many}: only {len(whole)} of {len(lists)} lists are whole, too few to compare. " + "; ".join(f"{h}: {w}" for h, w in sorted(off.items())[:10]) + ".")
            continue
        if off:
            notes.append(f"{group}, {many}: left out of the count, because the list is not whole: " + "; ".join(f"{h} ({w})" for h, w in sorted(off.items())[:20]) + ".")
        most = 1 if len(whole) < WIDE else 2
        forms: dict[str, set] = {}
        for h in whole:
            for r in have[h][1]:
                for k in r["keys"]:
                    forms.setdefault(k, set()).add(h)
        seen: dict[str, dict[str, dict]] = {}
        named: dict[str, dict[str, set]] = {}               # a name -> each thing under it -> its machines
        mine: dict[str, set] = {}
        for h in whole:
            for r in have[h][1]:
                key = next((k for k in r["keys"] if len(forms[k]) > 1), r["keys"][-1])
                seen.setdefault(key, {}).setdefault(h, r)
                named.setdefault(r["names"][-1], {}).setdefault(key, set()).add(h)
                mine.setdefault(h, set()).add(key)
        lone: dict[tuple, list] = {}
        for found in seen.values():
            if len(found) > most:
                continue
            hosts = sorted(found)
            r = found[hosts[0]]
            if kind == "package":               # a server with a job of its own has dozens
                lone.setdefault(tuple(hosts), []).append(r["name"])
                continue
            signs = list(dict.fromkeys(f"{TELLING}{w}" for w in r["does"]))
            # the line that most have under this name is missing here. One more line in a file that all of them have is only one more
            if kind == "start" and any(len(x) * 2 > len(whole) and k not in mine[hosts[0]] for k, x in named[r["names"][-1]].items()):
                signs.insert(0, OTHER)
            also = [h for h, (why, rows) in have.items() if why and any(set(x["keys"]) & set(r["keys"]) for x in rows)]
            items.append(_lead(RARE, hosts[0] if len(hosts) == 1 else "", "", f"The {one} {r['name']}{' (' + r['what'][:300] + ')' if r['what'] else ''} is on {_some(len(hosts), len(whole))}: {', '.join(hosts)}." + (f" Also on {', '.join(sorted(also))}, outside this count." if also else ""),
                               [f"{h}: {found[h]['name']} {found[h]['what'][:300]}".strip() + f" [{found[h]['source']}]" for h in hosts], "A machine with a job of its own has rare things for good reasons.", [needs, "whether the people who run it know it"], signs, group, hosts=hosts, thing=kind, name=r["name"], look_for=_names(r["what"]) if kind == "start" else []))
        for hosts, names in lone.items():
            names.sort()
            items.append(_lead(RARE, hosts[0] if len(hosts) == 1 else "", "", f"{len(names)} {many if len(names) > 1 else one} only on {', '.join(hosts)}, of {len(whole)} machines: {', '.join(names[:30])}{f' and {len(names) - 30} more' if len(names) > 30 else ''}.",
                               [f"{h}: {', '.join(names[:10])} [{have[h][1][0]['source']}]" for h in hosts], "A server's own job brings its own packages.", [needs], [], group, hosts=list(hosts), thing=kind, name=""))
        # never dropped: what no counted machine has cannot be told from the reason why its list is not whole
        beside: dict[tuple, dict] = {}
        for h in sorted(set(have) - set(whole)):
            for r in have[h][1]:
                if not set(r["keys"]) & forms.keys():
                    beside.setdefault((r["name"], r["what"]), {"kind": one, "name": r["name"], "what": r["what"][:300], "group": group, "hosts": {}, "does": r["does"]})["hosts"][h] = f"{h}: {off[h]}"
        apart += [{**x, "why": "; ".join(x["hosts"].values()), "hosts": sorted(x["hosts"])} for x in beside.values()] if kind != "package" else []
    return items, sorted(apart, key=lambda x: (not x["does"], x["kind"], x["name"])), on, notes


def commands(group: str, seen: dict[str, tuple]) -> tuple[list[dict], int, str, str]:
    """(leads, machines with commands, what clustering says, what was not compared). `seen`: machine -> (rows of linux._seen, how many were left out).

    A command is known here by the programs in it whose names may be shown."""
    have = {h: rows for h, (rows, _) in seen.items() if rows}
    near = groups_of([re.sub(r"\d+", "<n>", c) for rows in have.values() for c, *_ in rows])
    n = Counter(g for g, _, _ in near.values())
    said = f"{len(near):,} different commands of {group} form {len(n):,} groups, {sum(v == 1 for v in n.values()):,} command(s) stand alone" if near else ""
    hidden = sum(r[6] > 0 for rows in have.values() for r in rows)
    said_not = f"{hidden:,} command(s) name a program that is no known word, which can be a password typed by mistake, and were not compared by it" if hidden else ""
    if len(have) < MIN_HOSTS:
        return [], len(have), said, said_not
    of: dict[str, dict[str, list]] = {}
    whole: dict[str, dict[str, list]] = {}
    for h, rows in have.items():
        for r in rows:
            for program in r[5]:
                of.setdefault(program, {}).setdefault(h, []).append(r)
            if r[4]:                # a line that does something telling, whatever its programs
                whole.setdefault(re.sub(r"\d+", "<n>", r[0]), {}).setdefault(h, []).append(r)
    items, most, told = [], 1 if len(have) < WIDE else 2, set()
    for what, by, program in [(f"{p} was run", f, p) for p, f in of.items()] + [("A command that stands out was run", f, "") for f in whole.values()]:
        if len(by) > most:
            continue
        for h, rows in by.items():
            if not program and all((h, r[0]) in told for r in rows):
                continue
            rows.sort(key=lambda r: (not r[4], r[2] or "9"))
            told |= {(h, r[0]) for r in rows}
            c, _, ts, _, does, *_ = rows[0]
            like = near.get(re.sub(r"\d+", "<n>", c), (0, 0.0, ""))
            items.append(_lead(COMMAND, h, ts, f"{what} on {_some(len(by), len(have))} with commands kept: {c[:300]}" + (f", and {len(rows) - 1} more like it" if len(rows) > 1 else "") + f". Its nearest neighbor shares {like[1]:.0%} of its words.",
                               [f"{h}: {r[2] or 'no time'} {r[0][:300]} [{r[3]}]" for r in rows[:3]], "Every administrator has his own habits.", ["who used the account at that time"], [f"{TELLING}{w}" for w in does], group, hosts=[h], name=program, look_for=_names(c) if does else []))
    return items, len(have), said, said_not


# ---- logins --------------------------------------------------------------------
def _logins(hosts: dict[str, dict]) -> dict[str, list]:
    """account -> [(time, machine, address)], each login once."""
    out: dict[str, list] = {}
    for h, x in hosts.items():
        for g in x.get("logins") or []:
            for ts in g["times"]:
                if (t := timeutil.parse(ts)) and g["user"]:
                    out.setdefault(g["user"], []).append((t, h, g["ip"], g["source"]))
    for u, rows in out.items():              # auth.log and wtmp hold one login each, a second apart, and not always both with the address
        kept, last = [], {}
        for r in sorted(set(rows), key=lambda r: (r[0], r[1], not r[2])):
            if (n := last.get(r[1])) is not None and r[0] - kept[n][0] <= timedelta(seconds=2) and (r[2] == kept[n][2] or not r[2] or not kept[n][2]):
                kept[n] = kept[n] if kept[n][2] else r
                continue
            last[r[1]] = len(kept)
            kept.append(r)
        out[u] = kept
    return out


def new_hours(logins: dict[str, list], where: dict[str, str]) -> tuple[list[dict], int]:
    """(leads, accounts whose hours are known), by the rule for Windows' logons."""
    items, known = [], 0
    clock = lambda t: t.hour + t.minute / 60       # noqa: E731
    for user, rows in sorted(logins.items()):
        days = {t.date() for t, *_ in rows}
        if len(rows) < MIN_LOGONS or len(days) < MIN_DAYS:
            continue
        known += 1
        odd = []
        for r in rows:
            off = min((min(d := abs(clock(r[0]) - clock(o[0])), 24 - d) for o in rows if o[0].date() != r[0].date()), default=0)
            if off >= AWAY:
                odd.append((off, r))
        if not odd or len({r[0].date() for _, r in odd}) > 2:
            continue
        off, (t, h, ip, source) = max(odd, key=lambda x: (x[0], x[1][0]))
        before = {r[2] for r in rows if r[0].date() != t.date()}
        usual = Counter(r[0].hour for r in rows if r[0].date() != t.date()).most_common(3)
        on = sorted({r[1] for _, r in odd})
        items.append(_lead(HOUR, on[0] if len(on) == 1 else "", t.strftime("%Y-%m-%dT%H:%M:%SZ"), f"{user} logged in at {t.strftime('%H:%M')} UTC to {', '.join(on)}, {off:.0f} hours away from any time of day at which it logged in on another day. Usually at {', '.join(f'{x:02d}:00' for x, _ in usual)}.",
                           [f"{r[0].strftime('%Y-%m-%dT%H:%M:%SZ')} {r[1]}: {user} from {r[2] or 'an address not recorded'} [{r[3]}]" for _, r in sorted(odd, key=lambda x: x[1][0])[:3]], "People travel, and are called at night.", ["whether the user knows this login"],
                           ["it came from an address this account never used before"] if ip and ip not in before else [], where[h], hosts=on, account=user, **{"from": [ip] if ip else []}))
    return items, known


def spread(logins: dict[str, list], where: dict[str, str]) -> list[dict]:
    """One account on many machines within an hour. How often it does that at the same time of day on other days is said, and hides nothing."""
    items = []
    for user, rows in sorted(logins.items()):
        rows = [r for r in rows if r[2]]            # at each machine's own keyboard sits somebody else, perhaps under the same name
        best, at = set(), None
        for n, (t, *_) in enumerate(rows):
            on = {r[1] for r in rows[n:n + 5000] if r[0] - t <= timedelta(hours=1)}
            if len(on) > len(best):
                best, at = on, t
        if len(best) < MIN_SPREAD:
            continue
        inside = [r for r in rows if timedelta() <= r[0] - at <= timedelta(hours=1)]
        days: dict = {}
        for r in rows:
            off = abs((r[0] - at).total_seconds()) % 86400
            if min(off, 86400 - off) <= 7200 and r[0].date() != at.date():
                days.setdefault(r[0].date(), set()).add(r[1])
        again, from_ = sum(len(x) >= MIN_SPREAD for x in days.values()), sorted({r[2] for r in inside if r[2]})
        first: dict = {}
        for r in inside:
            first.setdefault(r[1], r)
        items.append(_lead(SPREAD, "", at.strftime("%Y-%m-%dT%H:%M:%SZ"), f"{user} logged in to {len(best)} machines within an hour{', from ' + ', '.join(from_[:4]) if from_ else ''}: {', '.join(sorted(best))}. " + (f"It did so around that time on {again} other day(s) too." if again else "It did so around that time on no other day here."),
                           [f"{r[0].strftime('%Y-%m-%dT%H:%M:%SZ')} {h}: {user} from {r[2] or 'an address not recorded'} [{r[3]}]" for h, r in sorted(first.items())[:8]], "Backup, monitoring and tools like Ansible do this every day.", ["whether that account belongs to such a tool"],
                           [], where[min(best)], hosts=sorted(best), account=user, again=again))
    return items


def failed(hosts: dict[str, dict], where: dict[str, str]) -> tuple[list[dict], int, int]:
    """(leads, rejected logins, addresses outside with many). The internet knocks at every server that it reaches, so only addresses inside are leads. A guessed login is one already."""
    from .servers import outside
    by: dict[str, dict[str, dict]] = {}
    for h, x in hosts.items():
        for g in x.get("rejected") or []:
            if g["ip"] and not g["ip"].startswith("127.") and g["ip"] != "::1":
                f = by.setdefault(g["ip"], {}).setdefault(h, {"count": 0, "first": "", "source": g["source"]})
                f["count"], f["first"] = max(f["count"], g["count"]), min(x for x in (f["first"] or "9", g["times"][0] if g["times"] else "9"))
    items, far = [], 0
    for ip, on in sorted(by.items()):
        n = sum(f["count"] for f in on.values())
        if n < MIN_FAILED and len(on) < MIN_SPREAD:
            continue
        if outside(ip):
            far += 1
            continue
        ts = min(f["first"] for f in on.values())
        items.append(_lead(FAILED, next(iter(on)) if len(on) == 1 else "", "" if ts == "9" else ts, f"{n:,} logins from {ip}, an address inside, were rejected on {len(on)} machine(s): {', '.join(f'{h} ({c:,})' for h, c in sorted((h, f['count']) for h, f in on.items()))}.",
                           [f"{h}: {f['count']:,} rejected logins from {ip} [{f['source']}]" for h, f in sorted(on.items())[:8]], "A program with an old password does this for months.", ["what runs on that address"], [], where[min(on)], hosts=sorted(on), address=ip))
    return items, sum(f["count"] for on in by.values() for f in on.values()), far


# ---- names, and what machines have in common --------------------------------------
def _random(name: str) -> bool:
    """Does a part of a name look drawn at random? The parts that programs number themselves by (hexadecimal, or digits alone) do not count."""
    base = re.sub(r"\.(?:service|timer|conf|plist|sh|py|pl)$", "", name.rpartition("/")[2])
    return any(_drawn(p.lower()) and not re.fullmatch(r"[0-9a-fA-F]+", p) for p in re.split(r"[-_.@ ]+", base))


def random_names(group: str, lists: dict[str, dict]) -> tuple[list[dict], int]:
    items, looked, by = [], set(), {}
    for h, x in lists.items():
        for kind in ("start", "program", "account"):
            for r in x.get(kind, ("", []))[1]:
                if r["name"].startswith("/etc/cron") and r["name"].count("/") < 3:
                    continue
                looked.add((kind, r["name"]))
                if _random(r["name"]):
                    by.setdefault((kind, r["name"]), {})[h] = r
    for (kind, name), found in sorted(by.items()):
        if len(found) * 2 > len(lists) and len(lists) >= MIN_HOSTS:            # a vendor's own way of naming things
            continue
        hosts = sorted(found)
        items.append(_lead(RANDOM, hosts[0] if len(hosts) == 1 else "", "", f"The {KINDS[kind][0]} {name} on {', '.join(hosts)} has a name that looks drawn at random.", [f"{h}: {name} {found[h]['what'][:200]}".strip() + f" [{found[h]['source']}]" for h in hosts[:5]],
                           "Some installers name their files like this.", [KINDS[kind][2]], [f"{TELLING}{w}" for w in found[hosts[0]]["does"]], group, hosts=hosts, thing=kind, name=name))
    return items, len(looked)


def alike(group: str, lists: dict[str, dict]) -> tuple[list[dict], str, int]:
    """(leads, a sentence, machines compared): how much of what they start, run, open and have installed two machines share (Jaccard)."""
    have = {h: {k: {r["keys"][-1] for r in x[k][1]} for k in ("start", "program", "port", "package", "account") if k in x and not x[k][0]} for h, x in lists.items()}
    have = {h: t for h, t in have.items() if sum(map(len, t.values())) >= MIN_THINGS}
    if len(have) < MIN_HOSTS:
        return [], "", len(have)

    def share(a, b):
        parts = [len(have[a][k] & have[b][k]) / len(u) for k in have[a].keys() & have[b].keys() if (u := have[a][k] | have[b][k])]          # each list counts the same, or a thousand packages would decide alone
        return sum(parts) / len(parts) if parts else 1.0
    pair = {(a, b): share(a, b) for a in have for b in have if a < b}
    mine = {h: median(s for p, s in pair.items() if h in p) for h in have}
    usual, off = _spread(list(mine.values()))
    odd, close = min(mine, key=lambda h: (mine[h], h)), max(pair, key=lambda p: (pair[p], p))
    items = []
    if usual - mine[odd] >= max(UNLIKE_BY, FAR * off / 2):
        only = [r["name"] for k in have[odd] for r in lists[odd][k][1] if not any(r["keys"][-1] in have[h].get(k, ()) for h in have if h != odd)]
        items.append(_lead(UNLIKE, odd, "", f"{odd} shares {mine[odd]:.0%} of its lists with the other {len(have) - 1} machines of its kind. They usually share {usual:.0%}.", [f"{odd}: only here, {n[:200]}" for n in sorted(set(only))[:5]] or [f"{odd}: {len(have[odd])} lists compared"],
                           "A machine with a job of its own differs from the others for good reasons.", ["what this machine is for"], [], group, hosts=[odd]))
    return items, f"{close[0]} and {close[1]} are most alike ({pair[close]:.0%} in common), {odd} is the least like the others ({mine[odd]:.0%})", len(have)


# ---- all of it -----------------------------------------------------------------------
_NO_TRAFFIC = "A Mac and a Linux server keep no history of their connections. A flow log of the network would"
_THIN = (("Frequency", "Unusual parents", "Only a list of started programs with their parents would show it. The audit log of most servers does not keep one"), ("Time series", "Steady connections", _NO_TRAFFIC), ("Time series", "Traffic in every hour", _NO_TRAFFIC),
         ("Time series", "Sudden bursts", "Started programs are not kept with their times on these systems"), ("Anomaly detection", "Large transfers", "Neither system counts bytes for each program"), ("Anomaly detection", "Direction of traffic", "Neither system counts bytes for each program"),
         ("Anomaly detection", "Several numbers at once", "Too few of these numbers are kept on these systems"))


def _order(i: dict) -> tuple:
    return (0 if OTHER in i["signs"] else 1 if i["signs"] else 2 if i["kind"] in (SPREAD, FAILED, HOUR, UNLIKE) else 3 if i["kind"] != RARE or i.get("thing") != "package" else 4, i.get("again", 0) > 0, i["kind"], list(KINDS).index(i["thing"]) if i.get("thing") else 0, i["host"], i["statement"])


def _once_each(hosts: list[dict]) -> tuple[dict[str, dict], dict[str, list[str]]]:
    """(machine -> its newest collection, machine -> the names of its older ones). linux.load calls a second collection of web-01 "web-01 (2)"."""
    by: dict[tuple, list] = {}
    for h in hosts:
        by.setdefault((h.get("system"), re.sub(r" \(\d+\)$", "", h["host"]).lower()), []).append(h)
    named, twice = {}, {}
    for same in by.values():
        same.sort(key=lambda h: timeutil.key((h.get("live") or {}).get("at") or ""), reverse=True)
        n = same[0].get("as") or same[0]["host"]
        named[n] = same[0]
        if same[1:]:
            twice[n] = [h.get("as") or h["host"] for h in same[1:]]
    return named, twice


def hunt(hosts: list[dict], records: dict, host: str = "") -> dict:
    """`hosts`: the Linux servers and Macs of a case, `records`: their Records. {present, items, count, groups, tests, notes, quiet, limits}. With `host` the answer is cut to it after everything was compared."""
    named, twice = _once_each(hosts)
    if not named:
        return {"present": False, "count": 0, "items": [], "apart": [], "groups": [], "tests": [], "notes": [], "quiet": "", "limits": []}
    groups: dict[str, list[str]] = {}
    for n, h in named.items():
        groups.setdefault(family(h), []).append(n)
    where = {n: g for g, names in groups.items() for n in names}
    seen = {n: records[n].logins if n in records else {} for n in named}
    for n, older in twice.items():              # an older collection brings its logins and commands, and its lists are of another day
        for o in older:
            theirs = records[o].logins if o in records else {}
            seen[n] = {"read": seen[n].get("read") or theirs.get("read"), **{k: [*(seen[n].get(k) or []), *(theirs.get(k) or [])] for k in ("logins", "rejected")}}
    logins = _logins(seen)
    all_items, tests, notes, shown, beside = [], [], [], [], []
    notes += [f"{n} was collected {len(o) + 1} times, or several machines call themselves that. It counts as one, with the lists of the newest collection: look at {', '.join(o)} by itself." for n, o in sorted(twice.items())]
    people, known = new_hours(logins, where)
    wide = spread(logins, where)
    knocks, rejected, far = failed(seen, where)
    for g, names in sorted(groups.items()):
        lists = {n: records[n].lists for n in names if n in records and records[n].lists}
        a, out_, on, said = rare(g, lists)
        beside += out_
        rootless = sorted(n for n, x in lists.items() if any("without root" in why for why, _ in x.values()))
        given = {n: ([r for c in (n, *twice.get(n, ())) if c in records for r in records[c].commands[0]], sum(records[c].commands[1] for c in (n, *twice.get(n, ())) if c in records)) for n in names if n not in rootless}
        b, typed, clusters, hidden = commands(g, given)
        full = sorted(n for n, (_, left) in given.items() if left)
        mute = sorted(n for n in names if not seen[n].get("read"))
        said += [f"{g}, commands: {', '.join(full)} hold more than are compared here. The rest was searched and not compared."] * bool(full) + [f"{g}, commands: {', '.join(rootless)} was collected without root, so the commands of the others there are not known."] * bool(rootless)
        said += [f"{g}, logins: no login log was read of {', '.join(mute[:20])}, so nothing is said about logins there."] * bool(mute)
        c, looked = random_names(g, lists)
        d, likeness, compared = alike(g, lists)
        notes += said
        mine = [*a, *b, *c, *d, *(i for i in (*people, *wide, *knocks) if i["group"] == g)]
        n = Counter(i["kind"] for i in mine)
        enough = f"{MIN_HOSTS} machines of one kind"

        def test(name, what, kind, ran_on, ok, needs, count=None, family_=""):
            c = n[kind] if count is None else count
            return {"group": g, "family": family_ or FAMILY[kind], "name": name, "what": what, "on": ran_on, "leads": c, "state": "leads" if c else "quiet" if ok else "thin", "needs": "" if ok or c else needs}
        account = [u for u, rows in logins.items() if any(where[r[1]] == g for r in rows)]
        sure = [u for u in account if len(logins[u]) >= MIN_LOGONS and len({r[0].date() for r in logins[u]}) >= MIN_DAYS]
        log = f"the login log of every machine; it is missing for {', '.join(mute[:5])}" if mute else ""
        rows = [test("Rare items", "counts on how many machines of its kind each thing is", RARE, "; ".join(f"{KINDS[k][1]} on {v}" for k, v in on.items()) or "no list", any(v >= MIN_HOSTS for v in on.values()), f"{enough} with whole lists"),
                test("Rare commands", "counts on how many machines each program was typed or run", COMMAND, f"{typed} of {len(names)} machines with commands" + (f"; {hidden}" if hidden else ""), typed >= MIN_HOSTS and not full and not rootless, f"{enough} with a history, sudo records or an audit log, all of it kept and collected as root"),
                test("Logins at a new hour", "distance on the clock from any time of day the account used on another day", HOUR, f"{len(sure)} account(s) with {MIN_LOGONS} logins on {MIN_DAYS} days", sure and not mute, log or f"an account with {MIN_LOGONS} logins on {MIN_DAYS} days"),
                test("One account on many machines", "different machines within one hour, by account", SPREAD, f"{len(account)} account(s) that logged in", account and len(named) >= MIN_SPREAD and not mute, log or f"{MIN_SPREAD} machines with their logins"),
                test("Rejected logins", "rejected ones and the machines they were tried on, by address", FAILED, f"{rejected:,} rejected logins on all kinds of machines" + (f"; {far} address(es) outside with many, as at every server that the internet reaches" if far else ""), not mute, log),
                test("Random names", "letters, digits and entropy of the names of programs, start entries and accounts", RANDOM, f"{looked:,} names", looked, "a list of programs or start entries"),
                test("Groups of commands", "commands that share half of their words are one group (Jaccard, single link)", "", clusters or "no commands", clusters, "commands", 0, "Clustering"),
                test("Machines that are alike", "what two machines share of start entries, programs, ports, packages and accounts (Jaccard)", UNLIKE, likeness or f"{compared} machine(s)", likeness, enough + " with whole lists")]
        rows += [{"group": g, "family": f, "name": name, "what": "", "on": "nothing", "leads": 0, "state": "thin", "needs": why} for f, name, why in _THIN]
        order = ["Frequency", "Time series", "Anomaly detection", "Clustering"]
        tests += sorted(rows, key=lambda t: order.index(t["family"]))
        shown.append({"group": g, "hosts": sorted(names), "too_small": len(names) < MIN_HOSTS})
        if len(names) < MIN_HOSTS:
            notes.append(f"{g}: {len(names)} machine(s), too few to compare with each other (it takes {MIN_HOSTS}). Nothing is called rare there, and that is not a clean result.")
        all_items += mine
    if host:
        beside = [x for x in beside if host in x["hosts"]]
        all_items = [i for i in all_items if host in (i["host"], *i["hosts"])]
        notes = [x for x in notes if x.startswith(where.get(host, "?"))]
        tests = [t for t in tests if t["group"] == where.get(host)]
    all_items.sort(key=_order)
    kept, out = Counter(), []
    for i in all_items:
        kept[k := (i["hosts"][0], i["kind"], i.get("thing", ""))] += 1
        if kept[k] <= KEEP:
            out.append(i)
    notes += [f"{h}: {n - KEEP} more lead(s) of the kind '{k}{' (' + KINDS[t][0] + ')' if t else ''}' are counted and not listed." for (h, k, t), n in sorted(kept.items()) if n > KEEP]
    if len(beside) > MOST_APART:
        notes.append(f"{len(beside) - MOST_APART:,} more things are only on machines whose list is not whole, and are not listed.")
    judged = [t["group"] for t in tests if t["state"] != "thin"]
    quiet = "" if all_items else f"Nothing stood out in what was compared, on {', '.join(dict.fromkeys(judged))}. The tests say how much that was." if judged else "Too little was collected to compare anything, so nothing is called unusual. That is not a clean result."
    return {"present": True, "count": len(all_items), "items": out, "apart": beside[:MOST_APART], "groups": shown, "tests": tests, "notes": notes, "quiet": quiet, "limits": LIMITS}
