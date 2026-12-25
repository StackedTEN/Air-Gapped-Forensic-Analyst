"""What a Mac says about where its programs came from and what they may do (plan, v3.7): profiles, download marks, and two lists.

  com.apple.quarantine       the mark that a browser or a mail program puts on what it saved: flags;time;program;number. The time
                             is hexadecimal, in seconds since 1970. No web address is in it
  kMDItemWhereFroms          the addresses that a file came from, a property list in an attribute of its own
  profiles show              configuration profiles: who gave them, when, and which kinds of settings they hold
  QuarantineEventsV2         macOS's list of what was downloaded by each account (SQLite, table LSQuarantineEvent)
  TCC.db                     which program may read files, watch the screen or steer other programs (SQLite, table access)

The last two are collected only when the operator asks, because they say what a person did. An account on the Mac can write its own
list of downloads, so both are read as a hostile file: a copy in a folder of its own, one table with fixed columns, no view, no
function of theirs, no extension, and limits on size, rows and seconds.
"""

from __future__ import annotations

import plistlib
import re
import sqlite3
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit
from xml.parsers.expat import ExpatError

from . import servers
from .findings import item

MOST_ROWS, SECONDS, MOST_BYTES, LONGEST = 5000, 5.0, 64 << 20, 2000
DOWNLOADS, PERMISSIONS = "The list of downloads", "The list of permissions"
SINCE_2001 = 978307200                      # LSQuarantineTimeStamp counts from there
# what a program may do with it, and whether that matters when an unknown one has it
MAY = {"kTCCServiceSystemPolicyAllFiles": "read every file", "kTCCServiceAccessibility": "steer other programs", "kTCCServicePostEvent": "type and click by itself", "kTCCServiceListenEvent": "read what is typed",
       "kTCCServiceScreenCapture": "record the screen", "kTCCServiceAppleEvents": "send commands to another program", "kTCCServiceMicrophone": "use the microphone", "kTCCServiceCamera": "use the camera",
       "kTCCServiceDeveloperTool": "start programs without Apple's check", "kTCCServiceSystemPolicySysAdminFiles": "change files of the system's administration"}
ANSWER = {0: "refused", 1: "not decided", 2: "allowed", 3: "allowed in part"}
BECAUSE = {2: "a person agreed", 3: "a person set it", 4: "macOS set it", 5: "macOS set it", 6: "a management profile set it", 7: "a management profile set it"}
# kinds of settings that decide whom this Mac trusts, or where its traffic goes
STEERS = [(re.compile(p), w) for p, w in (
    (r"com\.apple\.security\.(?:root|pem|pkcs1)$", "adds a certificate that this Mac trusts"), (r"com\.apple\.proxy\.http\.global$", "sends its web traffic through a proxy"), (r"com\.apple\.webcontent-filter$", "lets a program look at its web traffic"),
    (r"com\.apple\.vpn\.managed", "sets up a VPN"), (r"com\.apple\.dnsSettings\.managed$", "chooses who answers its DNS questions"), (r"com\.apple\.TCC\.configuration-profile-policy$", "gives programs permissions without asking"),
    (r"com\.apple\.(?:system|syspolicy\.kernel)-extension-policy$", "lets extensions of the system start without asking"), (r"(?:com\.google\.Chrome|org\.mozilla\.firefox|com\.microsoft\.Edge|com\.apple\.Safari)\b", "changes settings of a web browser"))]


def _plain(v, most: int = 300) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(v)[:most])


# ---- marks on programs ----

def mark(more: dict[str, list[str]], epoch) -> dict:
    """{ts, by, urls} out of the lines mark= and from= of one program, or {}. The newest mark counts: an app has one on its folder and one on its program."""
    out: dict = {}
    for v in more.get("mark", []):
        f = v.split(";")
        if len(f) >= 3 and re.fullmatch(r"[0-9a-fA-F]{1,8}", f[0]) and re.fullmatch(r"[0-9a-fA-F]{1,9}", f[1]):
            ts = epoch(int(f[1], 16))
            if not out or ts > out["ts"]:
                out = {"ts": ts, "by": _plain(re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), f[2]), 100), "urls": out.get("urls", [])}
    for v in more.get("from", []):
        try:
            got = plistlib.loads(bytes.fromhex(v))
        except (ValueError, TypeError, OverflowError, RecursionError, KeyError, IndexError, AttributeError, MemoryError, ExpatError, plistlib.InvalidFileException):
            continue
        out.setdefault("ts", "")
        out.setdefault("by", "")
        out["urls"] = list(dict.fromkeys([*out.get("urls", []), *(_plain(x, LONGEST) for x in got[:5] if isinstance(x, str) and x)])) if isinstance(got, list) else out.get("urls", [])
    return out


# ---- configuration profiles ----

def profiles(text: str) -> tuple[list[dict], bool]:
    """([{level, name, id, by, at, fixed, verified, kinds}], did macOS answer in a form that is read here)."""
    out: list[dict] = []
    level, whole = "", False
    for line in text.split("\n"):
        k, _, v = line.partition(" ")
        if k == "level":
            level = _plain(v, 100)
        elif k == "profile":
            out.append({"level": level, "name": "", "id": "", "by": "", "at": "", "fixed": False, "verified": "", "kinds": []})
        elif k == "done" or k == "said" and re.search(r"\bno\b.{0,40}\bprofiles\b", v):
            whole = True
        elif out and k == "PayloadType" and len(out[-1]["kinds"]) < 200:
            out[-1]["kinds"].append(_plain(v, 150))
        elif out and k in (names := {"ProfileDisplayName": "name", "ProfileIdentifier": "id", "ProfileOrganization": "by", "ProfileInstallDate": "at", "ProfileVerificationState": "verified"}):
            out[-1][names[k]] = _plain(v)
        elif out and k == "ProfileRemovalDisallowed":
            out[-1]["fixed"] = v.strip().lower() == "true"
    return out[:500], whole


def about_profiles(rows: list[dict], shift, facts: list, leads: list, records: list) -> None:
    """A company's management puts all of these on every Mac it has. So a profile is a lead only where no management is, or where its signature does not hold."""
    managed = next((p for p in rows if "com.apple.mdm" in p["kinds"]), None)
    for p in rows:
        p["at"] = shift(f"{m[1]}T{m[2]}Z") if (m := re.match(r"(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) \+0000$", p["at"])) else ""
        name = f"{p['name'] or p['id'] or 'without a name'}" + (f" of {p['by']}" if p["by"] else "")
        servers.add(records, p["at"], f"The configuration profile {name} was installed ({', '.join(p['kinds'][:20])})", "profiles")
        does = list(dict.fromkeys(w for k in p["kinds"] for rx, w in STEERS if rx.search(k)))
        p["does"] = does
        loose = p["verified"].lower() != "verified"
        if does and p is not managed and (not managed or loose):
            leads.append(item("configuration profile", "", "lead", p["at"], f"The configuration profile {name} {', '.join(does)}" + ("" if managed else ", and this Mac is under no management") + (". Nobody's signature stands behind it" if loose else ""),
                              [f"{p['id']}: {', '.join(p['kinds'][:20])} [profiles show]"], "Schools, VPN services and advertisement blockers give people such profiles too.", ["who installed it, and where it came from"]))
    if managed:
        facts.append(f"This Mac is managed by another computer, through the profile {managed['name'] or managed['id']}{' of ' + managed['by'] if managed['by'] else ''}. Whoever holds that can install programs here. Compare the name with the customer's own.")
    if rows:
        facts.append(f"{len(rows)} configuration profile(s): " + "; ".join(f"{p['name'] or p['id']}{' of ' + p['by'] if p['by'] else ''}" for p in rows[:20]) + (" and more" if len(rows) > 20 else "") + ".")


# ---- the two lists ----

def _table(main: bytes, wal: bytes, table: str, columns: list[str], order: str) -> tuple[list[dict], int]:
    """Rows of one table, the newest first, and how many there are. A row whose time is no number is left out: sorting by a long text would fill the memory. ValueError says why it cannot be read."""
    if main[:16] != b"SQLite format 3\0" or len(main) + len(wal) > MOST_BYTES * 2:
        raise ValueError("it is no such list, or not whole")
    end = time.monotonic() + SECONDS
    with tempfile.TemporaryDirectory(prefix="afa-mac-") as d:
        p = Path(d) / "list.db"
        p.write_bytes(main)
        if wal[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
            p.with_name("list.db-wal").write_bytes(wal)
        db = sqlite3.connect(p, timeout=0, cached_statements=0)
        try:
            db.text_factory = lambda b: b.decode("utf-8", "replace")
            db.set_progress_handler(lambda: time.monotonic() > end, 10_000)
            if hasattr(db, "setlimit"):             # Python 3.11
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32 << 20)
            for x in ("trusted_schema=OFF", "cell_size_check=ON", "mmap_size=0", "query_only=ON", "temp_store=MEMORY"):
                db.execute(f"PRAGMA {x}").fetchall()
            found = db.execute("SELECT type, substr(sql, 1, 40) FROM sqlite_master WHERE name = ?", (table,)).fetchall()
            if len(found) != 1 or found[0][0] != "table" or not re.match(r"CREATE TABLE\b", str(found[0][1]), re.I):
                raise ValueError(f"it holds no table {table}")
            have = {str(r[1]) for r in db.execute(f"PRAGMA table_xinfo({table})") if not r[6]}            # not one that is worked out as it is read
            use = [c for c in columns if c in have]
            if order not in use:
                raise ValueError(f"its table {table} has other columns than those that are read here")
            # strftime stands in Apple's own table, as the usual value of a column
            may = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION}
            db.set_authorizer(lambda what, a, b, base, source: sqlite3.SQLITE_OK if what in may and (what != sqlite3.SQLITE_FUNCTION or b in ("substr", "count", "typeof", "strftime")) or what == sqlite3.SQLITE_READ and a == table else sqlite3.SQLITE_DENY)
            count = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            rows = db.execute(f"SELECT {', '.join(f'substr({c}, 1, {LONGEST})' if c != order else c for c in use)} FROM {table} WHERE typeof({order}) IN ('integer', 'real') ORDER BY {order} DESC LIMIT {MOST_ROWS}").fetchall()
            return [dict(zip(use, r)) for r in rows], count
        except (sqlite3.Error, sqlite3.Warning, OverflowError, MemoryError, TypeError) as exc:
            raise ValueError("it is damaged or was made to stop its reader" if time.monotonic() <= end else "it took too long to read") from exc
        finally:
            db.close()


def _text(v) -> str:
    return _plain(v, LONGEST) if isinstance(v, str) else ""


def _time(v, epoch, begin: int = 0) -> str:
    try:
        return epoch(int(v) + begin) if isinstance(v, (int, float)) else ""
    except (OverflowError, ValueError):
        return ""


def _by_list(lists: dict[str, bytes]):
    for src, data in lists.items():
        if not src.endswith("-wal"):
            yield src, data, lists.get(src + "-wal", b"")


def downloads(lists: dict[str, bytes], owner, epoch, notes: list[str]) -> list[dict]:
    """What each account downloaded, the newest first: {ts, user, by, url, page, sender, source}."""
    out = []
    for src, main, wal in _by_list(lists):
        try:
            rows, count = _table(main, wal, "LSQuarantineEvent", ["LSQuarantineTimeStamp", "LSQuarantineAgentName", "LSQuarantineAgentBundleIdentifier", "LSQuarantineDataURLString", "LSQuarantineOriginURLString", "LSQuarantineSenderAddress"], "LSQuarantineTimeStamp")
        except ValueError as exc:
            notes.append(f"{DOWNLOADS} in {src}: {exc}. Nothing is said about what was downloaded there.")
            continue
        if count > len(rows):
            notes.append(f"{DOWNLOADS} in {src}: {len(rows):,} of {count:,} entries were read, the newest ones that have a time.")
        out += [{"ts": _time(r.get("LSQuarantineTimeStamp"), epoch, SINCE_2001), "user": owner(src), "by": _text(r.get("LSQuarantineAgentName")) or _text(r.get("LSQuarantineAgentBundleIdentifier")), "url": _text(r.get("LSQuarantineDataURLString")),
                 "page": _text(r.get("LSQuarantineOriginURLString")), "sender": _text(r.get("LSQuarantineSenderAddress")), "source": src} for r in rows]
    return sorted(out, key=lambda x: x["ts"], reverse=True)


def permissions(lists: dict[str, bytes], owner, epoch, notes: list[str]) -> list[dict]:
    """Which program may do what: {ts, user, client, may, service, answer, because, source}."""
    out = []
    for src, main, wal in _by_list(lists):
        try:
            rows, count = _table(main, wal, "access", ["service", "client", "client_type", "auth_value", "auth_reason", "indirect_object_identifier", "last_modified"], "last_modified")
        except ValueError as exc:
            notes.append(f"{PERMISSIONS} in {src}: {exc}. Nothing is said about the permissions in it.")
            continue
        if count > len(rows):
            notes.append(f"{PERMISSIONS} in {src}: {len(rows):,} of {count:,} entries were read, the newest ones that have a time.")
        number = lambda v: int(v) if isinstance(v, int) or isinstance(v, str) and re.fullmatch(r"[0-9]{1,4}", v) else -1         # noqa: E731
        for r in rows:
            to = _text(r.get("indirect_object_identifier"))
            out.append({"ts": _time(r.get("last_modified"), epoch), "user": owner(src) if "/Users/" in src or "/root/" in src else "everybody", "client": _text(r.get("client")), "service": _text(r.get("service")),
                        "may": MAY.get(_text(r.get("service")), _text(r.get("service")).removeprefix("kTCCService")) + (f" ({to})" if to and to != "UNUSED" else ""),
                        "answer": ANSWER.get(number(r.get("auth_value")), "not known"), "because": BECAUSE.get(number(r.get("auth_reason")), ""), "source": src})
    return sorted(out, key=lambda x: x["ts"], reverse=True)


def bare(url: str) -> str:
    """The address outside that a web address names without a name, or ''."""
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host if servers.outside(host) else ""


def about_downloads(rows: list[dict], show, facts: list, leads: list, records: list, points: list) -> None:
    found: dict[str, list[dict]] = {}
    for x in rows:
        servers.add(records, x["ts"], f"{x['user']} downloaded {x['url'] or 'a file from an address not recorded'} with {x['by'] or 'a program not named'}" + (f", from {x['page']}" if x["page"] else "") + (f", sent by {x['sender']}" if x["sender"] else ""), x["source"], True)
        if ip := bare(x["url"]) or bare(x["page"]):
            found.setdefault(ip, []).append(x)
        x["url"], x["page"] = show(x["url"]), show(x["page"])           # an address can hold a key to somebody's files
    for ip, same in found.items():
        first = min(same, key=lambda x: x["ts"] or "9")
        servers.point(points, ip, "ipv6" if ":" in ip else "ipv4", "something was downloaded from it, and it has no name")
        leads.append(item("download from a bare address", "", "lead", first["ts"], f"{first['user']} downloaded {len(same)} file(s) from {ip}, an address without a name", [f"{x['ts'] or 'no usable time'} {x['url']} with {x['by']} [{x['source']}]" for x in same[:5]],
                          "Devices and small test servers are reached that way too.", ["what the file was, and who holds that address"]))
    if rows:
        facts.append(f"{len(rows)} download(s) are on macOS's own list. A person can empty it.")


def about_permissions(rows: list[dict], stranger, facts: list, leads: list, records: list) -> None:
    """`stranger(client)` says why that program stands out, or ''. A client is a path, or the identifier of an app. One lead for each program: a real Mac has a dozen permissions for one."""
    odd: dict[str, tuple[str, list]] = {}
    for x in rows:
        servers.add(records, x["ts"], f"{x['client']} was {x['answer']}: {x['may']}" + (f" ({x['because']})" if x["because"] else ""), x["source"])
        if x["answer"].startswith("allowed") and x["service"] in MAY and (why := stranger(x["client"])):
            odd.setdefault(x["client"], (why, []))[1].append(x)
    for client, (why, same) in odd.items():
        leads.append(item("permission", "", "lead", min((x["ts"] for x in same if x["ts"]), default=""), f"{client} may {', '.join(dict.fromkeys(x['may'] for x in same))}, and it {why}", [f"{x['ts'] or 'no usable time'} {x['service']}, {x['answer']}{', ' + x['because'] if x['because'] else ''} [{x['source']}]" for x in same[:12]],
                          "Developers and support staff give their own tools such rights.", ["what the program is, and who agreed"]))
    strong = [x for x in rows if x["answer"].startswith("allowed") and x["service"] in ("kTCCServiceSystemPolicyAllFiles", "kTCCServiceAccessibility", "kTCCServiceScreenCapture", "kTCCServiceListenEvent", "kTCCServicePostEvent")]
    if rows:
        facts.append(f"{len(rows)} permission(s) are on macOS's own lists." + (f" Strong ones: {'; '.join(dict.fromkeys(f'''{x['client']} may {x['may']}''' for x in strong[:30]))}." if strong else ""))
