"""Where a Mac's programs came from and what they may do (plan, v3.7, items 3 and 4). The lists are made here, in the columns that public descriptions of them give."""

import plistlib
import sqlite3
import time

import pytest
from test_console_navigation import _at, _open, _serve, browser  # noqa: F401  (browser is a fixture)
from test_macos import ORDINARY, kinds, mac, running

from afa import linux, macdata, opening, overssh
from afa.collecting import Refused
from afa.investigating import asked

APP = "/Applications/Free Tool.app/Contents/MacOS/Free Tool"
DEVELOPER = "Authority=Developer ID Application: Somebody (ABCDE12345)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\nholds developer"
MARK = "mark=0083;69f5a0f0;Safari;E56EFC36-29AB-4F77-89E6-F4264336060F"            # 2026-05-02T07:00:00Z
Q = "/Users/ann/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
T = "/Library/Application Support/com.apple.TCC/TCC.db"
EVENTS = """CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT PRIMARY KEY NOT NULL, LSQuarantineTimeStamp REAL, LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineAgentName TEXT, LSQuarantineDataURLString TEXT,
  LSQuarantineSenderName TEXT, LSQuarantineSenderAddress TEXT, LSQuarantineTypeNumber INTEGER, LSQuarantineOriginTitle TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineOriginAlias BLOB)"""
ACCESS = """CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, auth_reason INTEGER NOT NULL, auth_version INTEGER NOT NULL, csreq BLOB, policy_id INTEGER,
  indirect_object_identifier_type INTEGER, indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED', indirect_object_code_identity BLOB, flags INTEGER, last_modified INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)))"""


def made(tmp_path, *lines, rows=(), into="", wal=False):
    """The bytes of a list (and of its -wal file)."""
    p = tmp_path / f"{time.monotonic_ns()}.db"
    db = sqlite3.connect(p)
    if wal:
        db.execute("PRAGMA journal_mode=WAL")
    for x in lines:
        db.execute(x)
    if rows:
        db.executemany(into, rows)
    db.commit()
    out = p.read_bytes(), p.with_name(p.name + "-wal").read_bytes() if wal else b""
    db.close()
    return out


def events(tmp_path, *rows, **more):
    return made(tmp_path, EVENTS, rows=[(str(n), 799_401_600 + n, "com.apple.Safari", "Safari", url, page) for n, (url, page) in enumerate(rows)], into="INSERT INTO LSQuarantineEvent (LSQuarantineEventIdentifier, LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier, LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineOriginURLString) VALUES (?,?,?,?,?,?)", **more)


def access(tmp_path, *rows):
    return made(tmp_path, ACCESS, rows=rows, into="INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, last_modified) VALUES (?,?,?,?,?,1,1777700000)")[0]


def asked_for(*words):
    return "live:also", "read", "", "\n".join(words)


class TestMarks:
    def signed(self, how, *more, path=APP):
        return ("live:signatures", "read", "", "\n".join([f"program {path}", how, *more]))

    def test_a_downloaded_program_that_nobody_signed(self, tmp_path):
        urls = "from=" + plistlib.dumps(["https://dl.example.test/a/Free.dmg?key=hunter2", "https://example.test/"], fmt=plistlib.FMT_BINARY).hex()
        h = mac(tmp_path, *running(*ORDINARY, (400, 1, 501, APP, APP)), self.signed("Signature=adhoc", MARK, urls))
        x, = h["leads"]
        assert x["kind"] == "downloaded and not signed" and x["ts"] == "2026-05-02T07:00:00Z" and "with Safari at 2026-05-02T07:00:00Z from https://dl.example.test/" in x["statement"] and x["needs"] and not x["technique"]
        assert "hunter2" not in str({k: v for k, v in h.items() if k != "records"})

    def test_its_everyday_twins(self, tmp_path):
        for n, (how, more) in enumerate(((DEVELOPER, [MARK]), ("Signature=adhoc", []), ("Signature=adhoc", ["mark=what;is;this"]), ("Signature=adhoc", ["mark="]))):
            h = mac(tmp_path, *running(*ORDINARY, (400, 1, 501, APP, APP)), self.signed(how, *more), name=f"{n}.afa")
            assert h["leads"] == [], more
        assert "were downloaded" in str(mac(tmp_path, *running(*ORDINARY, (400, 1, 501, APP, APP)), self.signed(DEVELOPER, MARK), name="x.afa")["live"]["facts"])

    def test_a_program_from_an_odd_folder_says_where_it_came_from(self, tmp_path):
        odd = "/Users/Shared/.x/upd"
        h = mac(tmp_path, *running(*ORDINARY, (400, 1, 501, odd, odd)), self.signed("Signature=adhoc", MARK, "from=" + plistlib.dumps(["http://203.0.113.9/upd"], fmt=plistlib.FMT_BINARY).hex(), path=odd))
        assert kinds(h) == ["odd place"] and "downloaded with Safari" in h["leads"][0]["statement"] and "203.0.113.9" in str(h["points"])

    @pytest.mark.parametrize("value", ["zz", "62706c697374", "00" * 40, plistlib.dumps({"a": 1}, fmt=plistlib.FMT_BINARY).hex(), plistlib.dumps([1, b"x"], fmt=plistlib.FMT_BINARY).hex()])
    def test_a_damaged_attribute_stops_nothing(self, tmp_path, value):
        assert mac(tmp_path, *running(*ORDINARY, (400, 1, 501, APP, APP)), self.signed(DEVELOPER, "from=" + value))["leads"] == []


class TestProfiles:
    def one(self, *kinds_, name="Settings", verified="verified", by="Example Corp"):
        return "\n".join(["profile", f"ProfileDisplayName {name}", "ProfileIdentifier com.x", "ProfileInstallDate 2026-05-01 10:00:00 +0000", *(x for k in kinds_ for x in ("payload", f"PayloadType {k}")), f"ProfileOrganization {by}", f"ProfileVerificationState {verified}"])

    def read(self, tmp_path, *profiles, name="p.afa"):
        return mac(tmp_path, ("live:profiles", "read", "", "\n".join(["level _computerlevel", *profiles, "done"])), name=name)

    def test_one_that_steers_a_mac_without_management(self, tmp_path):
        h = self.read(tmp_path, self.one("com.apple.security.root", "com.apple.dnsSettings.managed", name="Free VPN", verified="unsigned", by=""))
        x, = h["leads"]
        assert x["kind"] == "configuration profile" and x["ts"] == "2026-05-01T10:00:00Z" and "adds a certificate that this Mac trusts" in x["statement"] and "DNS" in x["statement"] and "under no management" in x["statement"]

    def test_what_a_company_installs_is_a_fact(self, tmp_path):
        company = self.one("com.apple.mdm", name="Company")
        h = self.read(tmp_path, company, self.one("com.apple.security.root", "com.apple.vpn.managed"), self.one("com.apple.wifi.managed", verified="unsigned"))
        assert h["leads"] == [] and any("managed by another computer, through the profile Company of Example Corp" in f for f in h["live"]["facts"])
        assert self.read(tmp_path, self.one("com.apple.wifi.managed", "com.apple.dock"), name="q.afa")["leads"] == []
        assert kinds(self.read(tmp_path, company, self.one("com.apple.proxy.http.global", verified="unsigned"), name="r.afa")) == ["configuration profile"]          # beside the company's own

    def test_an_answer_in_another_form_is_no_clean_result(self, tmp_path):
        assert any("no form that is read here" in n for n in mac(tmp_path, ("live:profiles", "read", "", "said profiles: something else"))["notes"])
        assert any("read only in part" in n for n in mac(tmp_path, ("live:profiles", "partial", "", ""), name="b.afa")["notes"])


class TestDownloads:
    def test_what_was_downloaded(self, tmp_path):
        main, _ = events(tmp_path, ("https://dl.example.test/x.dmg?sig=hunter2", "https://example.test/"), ("http://203.0.113.9/upd", ""), ("http://10.0.4.9/tool", ""), (None, None))
        h = mac(tmp_path, asked_for("downloads"), (f"file:{Q}", "read", "", main))
        x, = h["leads"]
        assert x["kind"] == "download from a bare address" and "ann downloaded 1 file(s) from 203.0.113.9" in x["statement"] and x["ts"].startswith("2026-05-02T")
        assert h["live"]["download_count"] == 4 and h["live"]["downloads"][-1]["url"].startswith("https://dl.example.test/") and "hunter2" not in str(h["live"]) and any(p["value"] == "203.0.113.9" for p in h["points"])
        assert "The list of permissions was not asked for" in str(h["notes"]) and "The list of downloads was not" not in str(h["notes"])

    def test_rows_that_still_lie_in_the_second_file(self, tmp_path):
        main, wal = events(tmp_path, ("https://example.test/a", ""), wal=True)
        rows = macdata.downloads({Q: main, Q + "-wal": wal}, lambda s: "ann", linux._epoch, notes := [])
        assert [r["url"] for r in rows] == ["https://example.test/a"] and not notes

    def test_asked_for_and_not_there(self, tmp_path):
        assert "no account has one" in str(mac(tmp_path, asked_for("downloads"))["notes"])
        assert "macOS keeps it from everybody without full disk access" in str(mac(tmp_path, asked_for("permissions"), name="b.afa")["notes"])

    def test_a_list_that_cannot_be_used_never_reads_as_an_empty_one(self, tmp_path):
        """The page shows the first note that begins with the list's name, and says that the list is empty only when there is none."""
        for n, given in enumerate(((f"file:{Q}", "read", "", b"hello"), (f"file:{Q}", "denied", "it is a second name of another file, so it was not read", ""), (f"file:{Q}", "link", "a link, not followed", "/tmp/x"))):
            notes = mac(tmp_path, asked_for("downloads"), given, name=f"{n}.afa")["notes"]
            assert any(x.startswith("The list of downloads") for x in notes) and not any("no account has one" in x for x in notes), notes

    def test_a_hostile_list(self, tmp_path):
        """An account on the Mac can write its own list. None of these may hang the reader, run anything, or look like an empty list."""
        slow = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x AS LSQuarantineTimeStamp, 'a' AS LSQuarantineAgentName FROM c"
        good, _ = events(tmp_path, ("https://example.test/a", ""))
        for name, data in {
                "a view": made(tmp_path, f"CREATE VIEW LSQuarantineEvent AS {slow}", rows=[], into="SELECT 1")[0],
                "another table": made(tmp_path, "CREATE TABLE x (a)", rows=[], into="INSERT INTO x VALUES (?)")[0],
                "other columns": made(tmp_path, "CREATE TABLE LSQuarantineEvent (a)", rows=[], into="INSERT INTO LSQuarantineEvent VALUES (?)")[0],
                "a virtual table": made(tmp_path, "CREATE VIRTUAL TABLE LSQuarantineEvent USING fts5(LSQuarantineTimeStamp)", rows=[], into="INSERT INTO LSQuarantineEvent VALUES (?)")[0],
                "text": b"hello", "nothing": b"", "its end": good[4096:], "cut": good[:5000], "scrambled": good[:100] + bytes(255 - b for b in good[100:])}.items():
            began, notes = time.monotonic(), []
            rows = macdata.downloads({Q: data}, lambda s: "ann", linux._epoch, notes)
            assert time.monotonic() - began < 8 and (notes and "Nothing is said" in notes[0]) and not rows, name
        calls = made(tmp_path, "CREATE TABLE LSQuarantineEvent (LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT GENERATED ALWAYS AS (hex(zeroblob(300000000))))", rows=[(1,)], into="INSERT INTO LSQuarantineEvent (LSQuarantineTimeStamp) VALUES (?)")[0]
        row, = macdata.downloads({Q: calls}, lambda s: "ann", linux._epoch, [])
        assert not row["by"]                # that column is never asked for

    def test_a_long_list_and_odd_values(self, tmp_path):
        many, _ = events(tmp_path, *((f"https://example.test/{n}", "") for n in range(macdata.MOST_ROWS + 5)))
        rows = macdata.downloads({Q: many}, lambda s: "ann", linux._epoch, notes := [])
        assert len(rows) == macdata.MOST_ROWS and "5,000 of 5,005 entries were read" in notes[0]
        odd = made(tmp_path, EVENTS, rows=[("1", v, u) for v, u in ((1e300, "x"),)] + [("2", 799_372_800, "\x1b[2J" + "x" * 9000), ("3", None, b"\xff\xfe"), ("4", "t" * 1000, "y")], into="INSERT INTO LSQuarantineEvent (LSQuarantineEventIdentifier, LSQuarantineTimeStamp, LSQuarantineDataURLString) VALUES (?,?,?)")[0]
        rows = macdata.downloads({Q: odd}, lambda s: "ann", linux._epoch, notes := [])
        assert sorted((r["ts"], r["url"]) for r in rows) == [("", "x"), ("2026-05-02T00:00:00Z", "?[2J" + "x" * 1996)]
        assert "2 of 4 entries were read" in notes[0]


class TestPermissions:
    def test_a_strange_program_and_its_twins(self, tmp_path):
        ok = access(tmp_path, ("kTCCServiceSystemPolicyAllFiles", "com.apple.Terminal", 0, 2, 3), ("kTCCServiceScreenCapture", "com.example.meet", 0, 2, 2), ("kTCCServiceAccessibility", "/Users/Shared/.x/upd", 1, 0, 2), ("kTCCServiceSystemPolicyAllFiles", "/usr/libexec/sshd-keygen-wrapper", 1, 2, 3))
        h = mac(tmp_path, asked_for("permissions"), (f"file:{T}", "read", "", ok))
        assert h["leads"] == [] and "com.apple.Terminal may read every file" in str(h["live"]["facts"]) and h["live"]["permission_count"] == 4 and {p["answer"] for p in h["live"]["permissions"]} == {"allowed", "refused"}
        bad = access(tmp_path, ("kTCCServiceAccessibility", "/Users/Shared/.x/upd", 1, 2, 2), ("kTCCServiceMicrophone", "/Users/Shared/.x/upd", 1, 2, 2), ("kTCCServiceSystemPolicyAllFiles", APP, 1, 2, 3))
        h = mac(tmp_path, asked_for("permissions"), (f"file:{T}", "read", "", bad), *running(*ORDINARY, (400, 1, 501, APP, APP)), ("live:signatures", "read", "", f"program {APP}\nSignature=adhoc"), name="b.afa")
        assert kinds(h) == ["permission"] * 2 and "may use the microphone, steer other programs, and it lies in a folder" in str(h["leads"]).replace("steer other programs, use the microphone", "use the microphone, steer other programs") and "Accessibility" in str(h["leads"]) and "a person agreed" in str(h["leads"])


    def test_an_app_is_known_by_its_identifier(self, tmp_path):
        given = access(tmp_path, ("kTCCServiceSystemPolicyAllFiles", "com.free.tool", 0, 2, 2), ("kTCCServiceSystemPolicyAllFiles", "com.not.running", 0, 2, 2))
        for n, (how, want) in enumerate((("Signature=adhoc", ["permission"]), (DEVELOPER, []))):
            h = mac(tmp_path, asked_for("permissions"), (f"file:{T}", "read", "", given), *running(*ORDINARY, (400, 1, 501, APP, APP)), ("live:signatures", "read", "", f"program {APP}\nIdentifier=com.free.tool\n{how}"), name=f"{n}.afa")
            assert kinds(h) == want
        assert "is signed by nobody" not in str(h["leads"])


class TestAsking:
    def test_only_when_somebody_asks(self):
        want = {"kind": "servers", "macos": "admin@mac-01", "nothing_excluded": True, "by": "A"}
        assert asked(want)["servers"]["also"] == "" and asked({**want, "server_downloads": True, "server_permissions": True})["servers"]["also"] == "downloads,permissions" and asked({**want, "server_downloads": "yes"})["servers"]["also"] == ""
        line = overssh.command("mac-01", system="macos", also="downloads")[-1]
        assert "sh -s 30 268435456 downloads" in line and "sh -s 30;" in overssh.command("mac-01", system="macos")[-1]
        for bad in ({"also": "downloads; id", "system": "macos"}, {"also": "downloads", "system": "linux"}):
            with pytest.raises((Refused, overssh.Refused)):
                overssh.command("mac-01", **bad)


def test_the_page_of_a_mac(browser, tmp_path):  # noqa: F811
    main, _ = events(tmp_path, ("https://dl.example.test/x.dmg", "https://example.test/"))
    mac(tmp_path, asked_for("downloads"), (f"file:{Q}", "read", "", main), ("live:profiles", "read", "", TestProfiles().one("com.apple.security.root", name="Free VPN") + "\ndone"))
    from test_servers import server as made_server
    made_server(tmp_path / "x")
    server, url = _serve(opening.read_case({"linux": [str(tmp_path / "mac-9.afa"), str(tmp_path / "x")]}))
    try:
        for width in (390, 1280):
            page = _open(browser, url + "#server/mac-9/v_came", width=width, height=900)
            page.wait_for_selector("h1:has-text('Downloads and profiles')")
            said = page.inner_text("#main")
            assert "Free VPN" in said and "dl.example.test" in said and "The list of permissions was not asked for" in said and page.evaluate("document.documentElement.scrollWidth") <= width and not page.errors
            page.context.close()
        page = _open(browser, url + "#server/web-9/v_over", width=1280, height=900)
        page.wait_for_selector("#nav [data-v=v_over]")
        assert not page.query_selector("#nav [data-v=v_came]")
        page.context.close()
    finally:
        server.should_exit = True
