"""v2.9: program execution and traffic on servers (Amcache, SRUM, Shimcache), and what the
collector says about every source it could not read. All files here are synthetic
(examples/synthetic_files.py); the readers also run against real ones in the Windows CI."""

import hashlib
import json
import shutil
import struct
from pathlib import Path

import pytest

from afa import coverage as cov
from afa import ese, regf
from afa.correlate import open_case
from afa.case_tools import case_coverage, case_ioc_sweep
from afa.execution import (amcache_entries, execution_evidence, parse_amcache, parse_shimcache, parse_srum,
                           sid_text, srum_usage)
from afa.loader import Evidence, load_evidence
from afa.package import load_package, verify_package
from afa.providers import CaseOfflinePlanner, OfflinePlanner
from afa.rootcause import build_reconstruction, extract_iocs
from afa.tools import collection_sources, dc_authentication, defender_detections, dispatch, inbound_rdp, map_attack
from examples.synthetic_files import (_NET, build_amcache, build_ese, build_hive, build_log, build_shimcache,
                                      build_srum, seal_hive)

CASE_DIR = "examples/sample-case"
SHA1 = "ab" * 20
USER = "S-1-5-21-1-2-3-1105"
TOOL = "\\Device\\HarddiskVolume3\\ProgramData\\sync\\rclone.exe"
EDGE = "\\Device\\HarddiskVolume3\\Program Files\\App\\agent.exe"
FILES = [{"path": "C:\\Tools\\scan.exe", "sha1": SHA1, "time": "2026-05-02T09:05:00Z", "size": 4096,
          "publisher": "example corp"},
         {"path": "C:\\Windows\\System32\\cmd.exe", "time": "2026-04-01T00:00:00Z", "size": 100}]
NET = [{"ts": "2026-05-02T09:00:00Z", "app": TOOL, "sid": USER, "sent": 3_000_000_000, "received": 1_000_000},
       {"ts": "2026-05-02T10:00:00Z", "app": TOOL, "sid": USER, "sent": 1_200_000_000, "received": 500_000},
       {"ts": "2026-05-02T10:00:00Z", "app": TOOL, "sid": USER, "sent": 5, "received": 7, "luid": 99},
       {"ts": "2026-05-01T10:00:00Z", "app": EDGE, "sid": "S-1-5-18", "sent": 2048, "received": 4096}]
USE = [{"ts": "2026-05-02T09:00:00Z", "app": TOOL, "sid": USER, "read": 10, "written": 20},
       {"ts": "2026-05-02T10:00:00Z", "app": TOOL, "sid": USER, "read": 5, "written": 1}]


def _sources(**states):
    return [{"source": s.replace("_", " "), "location": f"loc-{s}", "state": st, "count": 0, "denied_items": 0,
             "method": "", "detail": d} for s, (st, d) in states.items()]


def make_package(tmp_path, raw: dict, sources=None, base="db-02", profiles=True) -> Path:
    """A sample-case package plus copied files, recorded the way the collector records them."""
    dst = tmp_path / base
    shutil.copytree(f"{CASE_DIR}/{base}", dst, dirs_exist_ok=True)
    shutil.rmtree(dst / "raw", ignore_errors=True)          # the sample's own copied files and file scan
    (dst / "raw").mkdir()
    m = json.loads((dst / "manifest.json").read_text())
    own = ("file_scan.json", "transfer_tools.json")
    for name in own:
        (dst / name).unlink(missing_ok=True)
    m["files"] = [f for f in m["files"] if not f["name"].startswith("raw/") and f["name"] not in own]
    m["raw_files"] = []
    for name, data in raw.items():
        (dst / "raw" / name).write_bytes(data)
        sha = hashlib.sha256(data).hexdigest().upper()
        m["files"] = [f for f in m["files"] if f["name"] != f"raw/{name}"]
        m["files"].append({"name": f"raw/{name}", "sha256": sha, "count": 0, "raw": True})
        m["raw_files"] = [f for f in m["raw_files"] if f["name"] != f"raw/{name}"]
        m["raw_files"].append({"name": f"raw/{name}", "sha256": sha, "source_sha256": sha, "size": len(data),
                               "match": True, "error": "", "source": "", "path": "", "method": "file read", "note": ""})
    if profiles:
        m["host"]["profiles"] = [{"sid": USER, "path": "C:\\Users\\svc_backup"}]
    if sources is not None:
        c = json.loads((dst / "coverage.json").read_text())
        c["sources"] = sources
        (dst / "coverage.json").write_text(json.dumps(c))
        for f in m["files"]:
            if f["name"] == "coverage.json":
                f["sha256"] = hashlib.sha256((dst / "coverage.json").read_bytes()).hexdigest().upper()
        m["sources"] = sources
    (dst / "manifest.json").write_text(json.dumps(m))
    return dst


# ---- the readers ----
class TestHiveReader:
    def test_reads_files_and_drivers_with_the_key_each_came_from(self):
        rows, about = parse_amcache(build_amcache(FILES, [{"path": "C:\\Windows\\System32\\drivers\\x.sys",
                                                           "time": "2026-05-02T09:06:00Z", "signed": "0"}]))
        assert about["files"] == 2 and about["drivers"] == 1 and about["damaged_cells"] == 0
        scan = next(r for r in rows if r["name"] == "scan.exe")
        assert scan["sha1"] == SHA1 and scan["recorded"].startswith("2026-05-02T09:05:00")
        assert scan["key"].startswith("Root\\InventoryApplicationFile\\scan.exe|") and scan["size"] == 4096
        assert next(r for r in rows if r["kind"] == "driver")["signed"] == "no"
        assert next(r for r in rows if r["name"] == "cmd.exe")["sha1"] == ""     # none recorded: none claimed

    def test_the_server_2012_layout(self):
        hive = build_hive({"name": "x", "keys": [{"name": "Root", "keys": [{"name": "File", "keys": [
            {"name": "{vol}", "keys": [{"name": "1000a", "time": "2026-05-02T09:05:00Z",
                                        "values": {"15": "C:\\Tools\\old.exe", "101": "0000" + SHA1}}]}]}]}]})
        rows, _ = parse_amcache(hive)
        assert rows[0]["path"] == "C:\\Tools\\old.exe" and rows[0]["sha1"] == SHA1

    def _dirty(self):
        """A hive whose newest change ('scan.exe' became 'late.exe') is only in the log."""
        new = build_amcache([{**FILES[0], "path": "C:\\Tools\\late.exe"}])
        old = build_amcache([FILES[0]])
        assert len(new) == len(old)
        root, size = struct.unpack_from("<II", old, 36)
        dirty = seal_hive(bytearray(old), root, size, (8, 7))
        writes = [(o, new[4096 + o:4096 + o + 512]) for o in range(0, size, 512)
                  if new[4096 + o:4096 + o + 512] != old[4096 + o:4096 + o + 512]]
        assert writes
        return dirty, size, writes

    def test_a_hive_in_use_gets_its_transaction_log_applied(self):
        dirty, size, writes = self._dirty()
        log = build_log([(7, size, writes)], regf.marvin32)
        rows, about = parse_amcache(dirty, [log])
        assert rows[0]["name"] == "late.exe" and "1 transaction log entries were applied" in about["hive"]
        # without the log the old content is read, and the result says what may be missing
        rows, about = parse_amcache(dirty, [])
        assert rows[0]["name"] == "scan.exe" and "newest changes may be missing" in about["hive"]

    def test_a_damaged_or_older_log_entry_is_never_applied(self):
        dirty, size, writes = self._dirty()
        log = bytearray(build_log([(7, size, writes)], regf.marvin32))
        log[700] ^= 0xFF
        assert parse_amcache(dirty, [bytes(log)])[0][0]["name"] == "scan.exe"
        stale = build_log([(3, size, writes)], regf.marvin32)
        assert parse_amcache(dirty, [stale])[0][0]["name"] == "scan.exe"

    def test_marvin32_matches_a_checksum_windows_wrote(self):
        # the first 32 bytes of a log entry header written by Windows Server 2022 on a CI
        # runner, and the checksum it stored for them: sizes and counters, no case data
        head = struct.pack("<4sIIIIIQ", b"HvLE", 28160, 0, 131, 8404992, 4, 0x3B448DC10BD4875)
        assert regf.marvin32(head) == 0xA4236EF2BDE1457C

    def test_junk_is_refused(self):
        with pytest.raises(regf.HiveError):
            parse_amcache(b"not a hive" * 1000)
        with pytest.raises(regf.HiveError):
            parse_amcache(build_hive({"name": "x", "keys": [{"name": "Other"}]}))


class TestEseReader:
    def _db(self, tmp_path, data):
        p = tmp_path / "t.dat"
        p.write_bytes(data)
        return ese.Database(p)

    def test_many_pages_nulls_and_deleted_rows(self, tmp_path):
        rows = [{"AutoIncId": i, "TimeStamp": 46000.5, "AppId": i, "BytesSent": i * 10} for i in range(400)]
        with self._db(tmp_path, build_ese({"T": (_NET, rows)}, deleted={"T": {3}})) as db:
            got = list(db.rows("T"))
            assert len(got) == 399 and 3 not in [r["AutoIncId"] for r in got]      # deleted rows stay out
            assert "UserId" not in got[0] and got[-1]["BytesSent"] == 3990 and db.problems == 0
            assert list(db.rows("missing")) == []

    def test_a_damaged_page_is_counted_not_guessed(self, tmp_path):
        rows = [{"AutoIncId": i, "TimeStamp": 46000.5, "AppId": i} for i in range(400)]
        data = bytearray(build_ese({"T": (_NET, rows)}))
        data[13 * ese_page(data):13 * ese_page(data) + 40] = b"\xff" * 40
        with self._db(tmp_path, bytes(data)) as db:
            assert 0 < len(list(db.rows("T"))) < 400 and db.problems == 1

    def test_compressed_values(self, tmp_path):
        text = "svc host"
        acc = sum(ord(c) << (7 * i) for i, c in enumerate(text))
        packed = bytes((2 << 3 | (7 * len(text) - 1) % 8,)) + acc.to_bytes((7 * len(text) + 7) // 8, "little")
        assert ese.decompress(packed) == text.encode("utf-16-le")
        # LZ77: the example in [MS-XCA] 3.1, 300 bytes of "abc" repeated
        lz = bytes.fromhex("ffffff1f61626317000fff2601")
        assert ese.decompress(b"\x18" + (300).to_bytes(2, "little") + lz) == b"abc" * 100
        cols = [(1, "Id", 4), (256, "Blob", 11)]
        with self._db(tmp_path, build_ese({"T": (cols, [{"Id": 1, "Blob": (2, packed)},
                                                        {"Id": 2, "Blob": (4, b"\1\0\0\0")}])})) as db:
            a, b = db.rows("T")
            assert a["Blob"].decode("utf-16-le") == text
            assert b["Blob"] is None                      # kept outside the record: said, not invented

    def test_not_a_database(self, tmp_path):
        with pytest.raises(ese.EseError):
            self._db(tmp_path, b"x" * 9000)


def ese_page(data) -> int:
    return struct.unpack_from("<I", data, 236)[0]


class TestShimcache:
    def test_entries_in_order_without_an_execution_claim(self):
        rows, about = parse_shimcache(build_shimcache([("C:\\Users\\Public\\a.exe", "2026-05-02T09:00:00Z"),
                                                       ("C:\\Windows\\b.exe", "2026-05-01T09:00:00Z")]))
        assert [r["name"] for r in rows] == ["a.exe", "b.exe"] and not about["damaged"]
        assert rows[0]["last_modified"].startswith("2026-05-02T09:00:00") and rows[0]["executed"] is None

    def test_a_cut_value_is_marked_and_an_unknown_format_refused(self):
        whole = build_shimcache([("C:\\a.exe", "2026-05-02T09:00:00Z"), ("C:\\b.exe", "2026-05-02T09:00:00Z")])
        rows, about = parse_shimcache(whole[:-6])
        assert len(rows) == 1 and about["damaged"]
        with pytest.raises(ValueError, match="not supported"):
            parse_shimcache(b"\xee\x0f\xdc\xba" + b"\0" * 200)

    def test_presence_alone_is_never_execution_or_an_indicator(self, tmp_path):
        shim = build_shimcache([("C:\\Users\\Public\\seen-only.exe", "2026-05-02T09:00:00Z")])
        pkg = make_package(tmp_path, {"AppCompatCache.bin": shim}, base="db-02")
        (pkg / "shimcache.json").unlink()
        m = json.loads((pkg / "manifest.json").read_text())
        m["files"] = [f for f in m["files"] if f["name"] != "shimcache.json"]
        (pkg / "manifest.json").write_text(json.dumps(m))
        ev, _ = load_package(pkg)
        assert ev.shimcache[0]["name"] == "seen-only.exe"
        assert not any("seen-only" in e for t in map_attack(ev)["techniques"] for e in t["evidence"])
        assert not any("seen-only" in p for p in extract_iocs(ev)["suspicious_paths"])
        r = execution_evidence(ev, "seen-only.exe")
        assert r["items"][0]["ran"] is False and "no collected source shows that it ran" in r["items"][0]["statement"]


# ---- the tools, over a package ----
class TestAmcacheAndSrum:
    def _ev(self, tmp_path, **kw):
        return load_package(make_package(tmp_path, {"Amcache.hve": build_amcache(FILES),
                                                    "SRUDB.dat": build_srum(NET, USE, **kw)}))[0]

    def test_the_copies_are_custody_checked(self, tmp_path):
        pkg = make_package(tmp_path, {"SRUDB.dat": build_srum(NET, USE)})
        assert verify_package(pkg)["ok"]
        (pkg / "raw" / "SRUDB.dat").write_bytes(build_srum(NET[:1], USE))
        with pytest.raises(ValueError, match="raw/SRUDB.dat"):
            load_package(pkg)

    def test_bytes_per_program_with_the_period_and_the_limits(self, tmp_path):
        r = srum_usage(self._ev(tmp_path))
        top = r["items"][0]
        assert top["program"] == "rclone.exe" and top["bytes_sent"] == 4_200_000_005 and top["records"] == 2
        assert top["account"] == "svc_backup" and top["sid"] == USER
        assert top["peak_sent"] == 3_000_000_000 and top["peak_at"] == "2026-05-02T09:00:00Z"
        assert r["covers"]["network_from"] == "2026-05-01T10:00:00Z"
        assert r["covers"]["network_to"] == "2026-05-02T10:00:00Z"
        assert "not proof of what was taken" in r["limits"] and r["note"] == ""
        one = srum_usage(self._ev(tmp_path), program="rclone", start="2026-05-02T09:30:00Z")
        assert one["count"] == 1 and one["items"][0]["bytes_sent"] == 1_200_000_005

    def test_a_server_without_the_network_table_is_not_zero_traffic(self, tmp_path):
        ev = load_package(make_package(tmp_path, {"SRUDB.dat": build_srum(None, USE)}))[0]
        r = srum_usage(ev)
        assert r["count"] == 0 and "not zero traffic" in r["note"] and r["ran_count"] == 1
        a = OfflinePlanner().investigate("How much data did each program send?", ev)
        assert "not zero traffic" in a.text and [c.name for c in a.tool_calls] == ["srum_usage"]

    def test_a_database_in_use_says_so(self, tmp_path):
        assert "newest records may be missing" in srum_usage(self._ev(tmp_path, state=2))["note"]

    def test_a_file_that_cannot_be_parsed_is_not_a_clean_result(self, tmp_path):
        ev = load_package(make_package(tmp_path, {"SRUDB.dat": b"junk" * 3000, "Amcache.hve": b"junk" * 3000}))[0]
        assert "could not be parsed" in srum_usage(ev)["note"] and "could not be parsed" in amcache_entries(ev)["note"]
        assert "not a clean result" in amcache_entries(ev)["note"]

    def test_quiet_without_the_files_and_says_not_collected(self):
        ev = Evidence()
        assert srum_usage(ev)["count"] == 0 and "was not collected" in srum_usage(ev)["note"]
        assert amcache_entries(ev)["count"] == 0 and "was not collected" in amcache_entries(ev)["note"]
        assert execution_evidence(ev)["count"] == 0

    def test_ran_and_present_are_kept_apart(self, tmp_path):
        ev = self._ev(tmp_path)
        ran = execution_evidence(ev, "rclone.exe")["items"][0]
        assert ran["ran"] and ran["evidence"][0]["source"] == "srum" and ran["evidence"][0]["proves"].startswith("ran")
        only = execution_evidence(ev, "scan.exe")["items"][0]
        assert not only["ran"] and only["sources"] == ["amcache"]
        a = OfflinePlanner().investigate("Did scan.exe run?", ev)
        assert "no collected source shows that it ran" in a.text
        assert [c.name for c in a.tool_calls] == ["execution_evidence", "find_indicator"]

    def test_the_sweep_finds_an_indicator_that_is_only_in_amcache(self, tmp_path):
        make_package(tmp_path, {"Amcache.hve": build_amcache(FILES)})
        case = open_case(tmp_path)
        r = case_ioc_sweep(case, iocs=[SHA1])
        # the hit names the file the row is really in, never a .json that does not exist
        assert r["results"][0]["artifact_types"] == ["raw/Amcache.hve"] and r["hosts_affected"] == ["DB-02"]
        assert case_ioc_sweep(case, iocs=["cd" * 20])["hits"] == 0

    def test_times_follow_the_case_clock(self, tmp_path):
        make_package(tmp_path, {"SRUDB.dat": build_srum(NET, USE)}, base="web-01")   # clock 1h 00m 07s ahead
        ev = open_case(tmp_path).evidence["WEB-01"]
        assert srum_usage(ev, program="rclone")["items"][0]["first"] == "2026-05-02T07:59:53Z"
        assert srum_usage(ev)["covers"]["network_to"] == "2026-05-02T08:59:53Z"


# ---- what happened to each source ----
class TestSourceStates:
    ST = _sources(amcache=("denied", "Access to the path is denied."), srum=("locked", "in use"),
                  prefetch=("off", "EnablePrefetcher=0"), shimcache=("read", ""), services=("read", ""))

    def test_a_refused_source_is_never_clean(self, tmp_path):
        ev = load_package(make_package(tmp_path, {}, sources=self.ST))[0]
        r = collection_sources(ev)
        assert {u["source"] for u in r["unread"]} == {"amcache", "srum"}
        assert all("not a clean result" in n for n in r["notes"]) and r["off"][0]["source"] == "prefetch"
        assert "refused" in amcache_entries(ev)["note"] and "not a clean result" in amcache_entries(ev)["note"]
        assert "locked" in srum_usage(ev)["note"]
        a = OfflinePlanner().investigate("Which sources were denied or locked?", ev)
        assert "Access to the path is denied." in a.text and "Off on this host: prefetch" in a.text
        gaps = " ".join(build_reconstruction(ev)["gaps"])
        assert "Not covered: amcache" in gaps

    def test_prefetch_off_is_said_and_never_read_as_no_execution(self, tmp_path):
        ev = load_package(make_package(tmp_path, {}, sources=self.ST))[0]
        ev.prefetch = []
        blind = execution_evidence(ev)["blind_spots"]
        assert any(b.startswith("Prefetch is off on this host") for b in blind)
        assert any("Prefetch is off" in g for g in build_reconstruction(ev)["gaps"])

    def test_a_host_where_everything_was_read_has_nothing_to_say(self, tmp_path):
        ev = load_package(make_package(tmp_path, {}, sources=_sources(amcache=("read", ""), prefetch=("read", ""))))[0]
        r = collection_sources(ev)
        assert r["recorded"] and not r["unread"] and not r["notes"]
        assert not any("Not covered" in g for g in build_reconstruction(ev)["gaps"])

    def test_an_older_package_says_it_does_not_know(self):
        r = collection_sources(Evidence())
        assert not r["recorded"] and "does not say" in r["note"]

    def test_a_refused_log_is_not_a_read_one(self):
        def ev(channel, state, ids):
            return Evidence(coverage={"events": [{"log": channel, "event_id": i, "state": state,
                                                  "error": "Attempted to perform an unauthorized operation."}
                                                 for i in ids]})
        d = defender_detections(ev("Microsoft-Windows-Windows Defender/Operational", "denied", [1116]))
        assert d["state"] == "denied" and not d["present"] and "refused" in d["note"]
        k = dc_authentication(ev("Security", "denied", [4768, 4769]))
        assert "refused" in k["note"] and "not a clean result" in k["note"]
        r = inbound_rdp(ev("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "failed", [21]))
        assert r["state"] == "failed" and "not a clean result" in r["note"]

    def test_the_case_names_the_host_and_the_source(self, tmp_path):
        shutil.copytree(f"{CASE_DIR}/web-01", tmp_path / "web-01")
        make_package(tmp_path, {}, sources=self.ST)
        case = open_case(tmp_path)
        assert any(n.startswith("DB-02: amcache") and "not a clean result" in n for n in case.campaign["notes"])
        assert {(u["host"], u["source"]) for u in case_coverage(case)["unread_sources"]} == {
            ("DB-02", "amcache"), ("DB-02", "srum"), ("WEB-01", "live memory"), ("WEB-01", "process memory")}
        a = CaseOfflinePlanner().investigate("What was the collection coverage?", case)
        assert "DB-02: amcache" in a.text


def test_the_new_tools_are_registered_and_answer_on_the_bundled_evidence():
    ev = load_evidence()
    for name in ("amcache_entries", "srum_usage", "execution_evidence", "collection_sources"):
        assert "error" not in dispatch(name, {}, ev)


def test_sid_text():
    assert sid_text(bytes.fromhex("010100000000000512000000")) == "S-1-5-18"
    assert sid_text(b"\1\5\0") == ""


class TestReportAndConsole:
    def test_the_report_lists_the_copies_and_the_refused_sources(self, tmp_path):
        from afa.report import render_html
        ev = load_package(make_package(tmp_path, {"SRUDB.dat": build_srum(NET, USE)}, sources=TestSourceStates.ST))[0]
        page = render_html([], ev, map_attack(ev))
        assert "raw/SRUDB.dat" in page and "amcache: denied" in page and "Access to the path is denied." in page
        clean = load_package(f"{CASE_DIR}/db-02")[0]
        assert "the operator left it out" in render_html([], clean, map_attack(clean))         # its change journal: not asked for is said too
        clean.coverage["sources"] = [s for s in clean.coverage["sources"] if s["state"] == "read"]
        assert "Sources that were not read in full" not in render_html([], clean, map_attack(clean))

    def test_the_console_serves_the_new_pages_offline(self, tmp_path):
        from starlette.testclient import TestClient
        from afa.gui import create_app
        pkg = make_package(tmp_path, {"SRUDB.dat": build_srum(NET, USE), "Amcache.hve": build_amcache(FILES)},
                           sources=TestSourceStates.ST)
        c = TestClient(create_app({"package": str(pkg)}))
        d = c.get("/api/case").json()
        assert d["artifacts"]["srum"][0]["program"] == "rclone.exe" and len(d["artifacts"]["amcache"]) == 2
        assert d["execution"]["ran"] >= 1 and d["sources"]["unread"]
        html = c.get("/").text
        assert "SRUM traffic" in html and "What happened to each source" in html and "http://" not in html.split("<script>")[0]


class TestDamageIsNeverReadAsAnAnswer:
    """Each of these once gave a wrong or falsely clean answer (found in review)."""

    def _srum_with(self, tmp_path, find: bytes, put: bytes):
        data = build_srum(NET, USE)
        assert data.count(find) >= 1
        return load_package(make_package(tmp_path, {"SRUDB.dat": data.replace(find, put, 1)}))[0]

    def test_a_damaged_column_list_never_shifts_the_byte_counts(self, tmp_path):
        # the catalog row of InterfaceLuid gets an unknown type: every later offset would move
        row = struct.pack("<ihii", 22, 2, 5, 15)
        ev = self._srum_with(tmp_path, row, struct.pack("<ihii", 22, 2, 5, 99))
        r = srum_usage(ev)
        assert r["count"] == 0 and "damaged" in r["note"] and "not zero traffic" in r["note"]
        assert r["ran_count"] == 1                     # the other table is intact and still used

    def test_a_missing_column_is_not_a_zero(self, tmp_path):
        ev = self._srum_with(tmp_path, b"BytesSent", b"BytesXent")
        assert srum_usage(ev)["count"] == 0 and "BytesSent missing" in srum_usage(ev)["note"]

    def test_a_copy_that_did_not_arrive_is_not_clean(self, tmp_path):
        loc = "C:\\Windows\\appcompat\\Programs\\Amcache.hve"
        st = [{"source": "amcache", "location": loc, "state": "read", "count": 1, "detail": ""}]
        pkg = make_package(tmp_path, {}, sources=st)
        m = json.loads((pkg / "manifest.json").read_text())
        m["raw_files"] = [{"name": "raw/Amcache.hve", "path": loc, "sha256": "", "error": "copy from the target failed"}]
        (pkg / "manifest.json").write_text(json.dumps(m))
        ev = load_package(pkg)[0]
        assert "did not arrive" in amcache_entries(ev)["note"]
        assert [u["state"] for u in collection_sources(ev)["unread"]] == ["failed"]
        assert any("did not arrive" in b for b in execution_evidence(ev)["blind_spots"])

    def test_known_damage_is_said_beside_the_answer(self, tmp_path):
        hive = bytearray(build_amcache(FILES))
        hive[hive.index(b"cmd.exe|") - 76] ^= 0xFF     # that key's cell loses its signature
        root, size = struct.unpack_from("<II", hive, 36)
        ev = load_package(make_package(tmp_path, {"Amcache.hve": seal_hive(hive, root, size, (9, 7))}))[0]
        note = amcache_entries(ev)["note"]
        assert "1 part(s) of the file could not be read" in note and "newest changes may be missing" in note
        assert any("could not be read" in b for b in execution_evidence(ev)["blind_spots"])

    def test_a_namesake_that_ran_does_not_make_another_file_run(self):
        ev = Evidence(processes=[{"name": "svchost.exe", "path": "C:\\Windows\\System32\\svchost.exe", "created": ""}],
                      amcache=[{"kind": "file", "name": "svchost.exe", "path": "c:\\users\\public\\svchost.exe",
                                "sha1": "", "recorded": "", "publisher": "", "product": "", "signed": "", "key": "k"}],
                      events=[{"event_id": 4688, "process": "svchost.exe", "ts": "2026-05-02T09:00:00Z"}],
                      srum=[{"kind": "resource", "program": "svchost.exe", "records": 1, "account": "", "sid": "",
                             "path": "\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe",
                             "first": "2026-05-02T09:00:00Z", "last": "2026-05-02T09:00:00Z"}])
        by = {i["path"].lower(): i for i in execution_evidence(ev, "svchost.exe")["items"]}
        assert by["c:\\users\\public\\svchost.exe"]["ran"] is False
        assert by["c:\\windows\\system32\\svchost.exe"]["sources"] == ["running", "srum"]
        assert "does not record which file" in by[""]["statement"]

    def test_a_volume_number_joins_a_drive_only_when_one_drive_fits(self):
        def row(p):
            return {"kind": "file", "name": "a.exe", "path": p, "sha1": "", "recorded": "", "publisher": "",
                    "product": "", "signed": "", "key": p}
        ev = Evidence(amcache=[row("c:\\t\\a.exe"), row("d:\\t\\a.exe")],
                      srum=[{"kind": "resource", "program": "a.exe", "path": "\\Device\\HarddiskVolume9\\t\\a.exe",
                             "records": 1, "account": "", "sid": "", "first": "", "last": ""}])
        items = execution_evidence(ev)["items"]
        assert len(items) == 3 and [i["path"] for i in items if i["ran"]] == ["\\Device\\HarddiskVolume9\\t\\a.exe"]

    def test_a_log_read_part_way_is_not_a_read_one(self):
        ev = Evidence(coverage={"events": [{"log": "Microsoft-Windows-Windows Defender/Operational",
                                            "event_id": 1116, "state": "partial", "error": "x"}]})
        r = defender_detections(ev)
        assert not r["present"] and "only in part" in r["note"]
        rdp = Evidence(coverage={"events": [{"log": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                                             "event_id": 21, "state": "partial", "error": "x"}]})
        assert "only in part" in inbound_rdp(rdp)["note"]

    def test_a_refused_amcache_is_said_even_with_shimcache_rows(self, tmp_path):
        ev = load_package(make_package(tmp_path, {}, sources=TestSourceStates.ST))[0]
        a = OfflinePlanner().investigate("What does Amcache show?", ev)
        assert ev.shimcache and "refused" in a.text

    def test_ran_questions_reach_every_source(self, tmp_path):
        ev = load_package(make_package(tmp_path, {"SRUDB.dat": build_srum(NET, USE)}))[0]
        a = OfflinePlanner().investigate("Is there evidence rclone.exe ran?", ev)
        assert "rclone.exe: ran" in a.text and "raw/SRUDB.dat" in a.text

    def test_shimcache_damage_part_way(self):
        whole = bytearray(build_shimcache([(f"C:\\{c}.exe", "2026-05-02T09:00:00Z") for c in "abcd"]))
        second = whole.index(b"10ts", whole.index(b"10ts") + 4)
        broken = bytearray(whole)
        broken[second:second + 4] = b"XXXX"
        rows, about = parse_shimcache(bytes(broken))
        assert len(rows) == 1 and about["damaged"]
        long = bytearray(whole)
        struct.pack_into("<H", long, second + 12, 60)      # a path length that runs into the next entry
        rows, about = parse_shimcache(bytes(long))
        assert len(rows) == 1 and about["damaged"]

    def test_hostile_files_neither_hang_nor_block_the_package(self, tmp_path):
        import time
        # a subkey list that lists itself many times over
        hive = bytearray(build_amcache(FILES))
        at = hive.index(b"lh")
        hive[at:at + 2] = b"ri"
        t = time.time()
        # a log entry that claims a 4 GB hive, and one that writes outside it
        root, size = struct.unpack_from("<II", hive, 36)
        logs = build_log([(7, 0xFFFFF000, [(0, b"x" * 512)])], regf.marvin32)
        outside = build_log([(7, size, [(size + 4096, b"x" * 512)])], regf.marvin32)
        dirty = seal_hive(hive, root, size, (8, 7))
        short = build_ese({"T": (_NET, [])}).replace(b"\x07\x80", b"\x01\x80", 1)
        ev = load_package(make_package(tmp_path, {"Amcache.hve": dirty, "Amcache.hve.LOG1": logs,
                                                  "Amcache.hve.LOG2": outside, "SRUDB.dat": short}))[0]
        assert time.time() - t < 5 and ev.events
        assert "not a clean result" in srum_usage(ev)["note"] or srum_usage(ev)["note"]

    def test_odd_manifest_rows_are_ignored(self, tmp_path):
        pkg = make_package(tmp_path, {})
        m = json.loads((pkg / "manifest.json").read_text())
        m["raw_files"] = ["junk", None, {"name": "raw/none.dat", "sha256": "x"}]
        m["host"]["profiles"] = ["junk"]
        (pkg / "manifest.json").write_text(json.dumps(m))
        assert load_package(pkg)[0].events

    def test_a_size_that_is_not_a_number_is_left_out(self):
        hive = build_hive({"name": "x", "keys": [{"name": "Root", "keys": [{"name": "InventoryApplicationFile", "keys": [
            {"name": "a.exe|1", "values": {"LowerCaseLongPath": "c:\\a.exe", "Size": b"\xff\xfe\xfd\xfc\xfb"}}]}]}]})
        assert json.dumps(parse_amcache(hive)[0]) and parse_amcache(hive)[0][0]["size"] == ""
