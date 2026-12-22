"""v2.12: a Velociraptor collection's change journal and $MFT, read beside a host's package."""

import io
import json
import struct
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from afa.case_tools import case_find_indicator
from afa.cli import app
from afa.clock import corrected_evidence
from afa.correlate import open_case
from afa.gui import create_app
from afa.journal import attach, collections, file_journal, load, usn_records
from afa.loader import Evidence
from afa.package import load_package
from afa.providers import OfflinePlanner
from afa.ransom import encryption_activity
from afa.report import render_html
from afa.tools import map_attack

CASE, PKG = "examples/sample-case", "examples/sample-case/db-02"
VELO = "examples/sample-velociraptor/Collection-DB-02.zip"
T0 = datetime(2026, 5, 2, 10, 0, tzinfo=timezone.utc)


def usn(name, reason, folder="D:\\S", mft=1, parent=9, at=T0, usn=1, **kw):
    return {"Timestamp": at.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z", "Filename": name, "OSPath": f"{folder}\\{name}", "Reason": reason, "MFTId": mft,
            "Sequence": 1, "ParentMFTId": parent, "Usn": usn, **kw}


def renames(n, ext="k7", folders=20, start=T0, step=1):
    for i in range(n):
        at = start + timedelta(seconds=i * step)
        yield usn(f"a{i}.docx", ["RENAME_OLD_NAME"], f"D:\\F{i % folders}", 1000 + i, i % folders, at)
        yield usn(f"a{i}.docx.{ext}", ["RENAME_NEW_NAME"], f"D:\\F{i % folders}", 1000 + i, i % folders, at)
        yield usn(f"a{i}.docx.{ext}", ["RENAME_NEW_NAME", "CLOSE"], f"D:\\F{i % folders}", 1000 + i, i % folders, at)


def notes(n, name="READ_ME_NOW.txt"):
    return [usn(name, ["FILE_CREATE"], f"D:\\F{i}", 5000 + i, i) for i in range(n)]


def collection(tmp_path, rows=(), mft=(), host="H", name="c.zip", extra=None):
    p = tmp_path / name
    with zipfile.ZipFile(p, "w") as z:
        if host:
            z.writestr("client_info.json", json.dumps({"Hostname": host}))
        if rows:
            z.writestr("results/Windows.Forensics.Usn.json", "\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows))
        if mft:
            z.writestr("results/Custom%2FMft.json", "\n".join(json.dumps(r) for r in mft))
        for k, v in (extra or {}).items():
            z.writestr(k, v)
    return p


def beside(tmp_path, rows=(), mft=(), scan=None, **kw):
    ev = Evidence(host_name="H", file_scan=scan or {})
    attach(ev, load(collection(tmp_path, rows, mft, **kw)))
    return ev


class TestTheJournal:
    def test_renames_give_the_window_and_the_note_makes_it_a_finding(self, tmp_path):
        r = encryption_activity(beside(tmp_path, [*renames(300), *notes(20)]))
        i = r["findings"][0]
        assert i["files"] == 300 and i["window"]["start"] == "2026-05-02T10:00:00Z" and i["window"]["end"] == "2026-05-02T10:04:59Z"
        assert "The change journal records 300 of these renames" in i["statement"] and "journal's times" in i["caveat"]
        assert "a0.docx -> a0.docx.k7 [c.zip: Windows.Forensics.Usn.json row 2, USN 1]" in i["evidence"][0]
        assert {t["id"] for t in map_attack(beside(tmp_path, [*renames(300), *notes(20)]))["techniques"]} == {"T1486"}

    def test_the_closing_record_is_not_a_second_rename(self, tmp_path):
        assert file_journal(beside(tmp_path, renames(30)))["totals"]["renamed"] == 30

    def test_without_a_note_it_is_a_lead_and_few_files_are_nothing(self, tmp_path):
        assert not encryption_activity(beside(tmp_path, renames(300)))["findings"] and encryption_activity(beside(tmp_path, renames(300)))["leads"]
        assert not encryption_activity(beside(tmp_path, [*renames(50), *notes(20)]))["items"]

    def test_a_download_that_loses_its_extension_is_not_an_added_one(self, tmp_path):
        rows = [usn("a.iso.crdownload", ["RENAME_OLD_NAME"]), usn("a.iso", ["RENAME_NEW_NAME"])]
        assert not file_journal(beside(tmp_path, rows))["appended"]

    def test_the_journal_wins_over_file_times_and_the_scan_still_shows(self, tmp_path):
        scan = {"files": 1000, "appended_extensions": [{"extension": "k7", "count": 300, "bytes": 5, "folders": 20, "first_modified": "2019-01-01T00:00:00Z",
                "last_modified": "2019-01-01T00:04:00Z", "samples": ["D:\\F0\\a0.docx.k7"], "minutes": [{"minute": "2019-01-01T00:00Z", "count": 300}]}]}
        i = encryption_activity(beside(tmp_path, [*renames(300), *notes(20)], scan=scan))["findings"][0]
        assert i["window"]["start"].startswith("2026-05-02T10:00") and any("file_scan.json" in e for e in i["evidence"]) and not any("2019" in e for e in i["evidence"])

    def test_a_window_at_the_start_of_the_journal_may_have_begun_before(self, tmp_path):
        early = [usn("x.log", ["FILE_CREATE"], at=T0 - timedelta(days=1), mft=7)]
        assert "may have begun earlier" in encryption_activity(beside(tmp_path, [*renames(300), *notes(20)]))["findings"][0]["statement"]
        assert "may have begun earlier" not in encryption_activity(beside(tmp_path, [*early, *renames(300), *notes(20)]))["findings"][0]["statement"]

    def test_programs_in_places_users_can_write_and_nothing_else(self, tmp_path):
        up = "C:\\Users\\Public"
        r = file_journal(beside(tmp_path, [
            usn("a.exe", ["FILE_CREATE"], up, 1), usn("a.exe", ["RENAME_OLD_NAME"], up, 1), usn("svc.exe", ["RENAME_NEW_NAME"], up, 1), usn("svc.exe", ["FILE_DELETE", "CLOSE"], up, 1),
            usn("svc.exe", ["FILE_DELETE", "CLOSE"], up, 1), usn("b.exe", ["FILE_DELETE"], "C:\\Program Files\\V", 2), usn("c.txt", ["FILE_DELETE"], up, 3),
            usn("Security.evtx", ["FILE_DELETE"], "C:\\Windows\\System32\\winevt\\Logs", 4)]))
        assert [d["path"] for d in r["deletions"]] == [up + "\\svc.exe", "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"]
        assert r["renames"][0]["new_path"] == up + "\\svc.exe" and [c["path"] for c in r["creations"]] == [up + "\\a.exe"] and r["totals"]["deleted"] == 4

    def test_facts_from_the_journal_alone_map_to_no_technique(self, tmp_path):
        ev = beside(tmp_path, [usn("setup.exe", ["FILE_DELETE"], "C:\\Users\\a\\AppData\\Local\\Temp", 1)])
        assert file_journal(ev)["count"] == 1 and not map_attack(ev)["techniques"]

    @pytest.mark.parametrize("reason", [["FILE_DELETE"], "FILE_DELETE|CLOSE", "USN_REASON_FILE_DELETE, USN_REASON_CLOSE", 0x80000200])
    def test_reasons_in_any_form(self, tmp_path, reason):
        assert file_journal(beside(tmp_path, [usn("a.exe", reason, "C:\\Users\\Public")]))["totals"]["deleted"] == 1

    def test_times_with_an_offset_are_the_same_instant(self, tmp_path):
        d = file_journal(beside(tmp_path, [{**usn("a", ["CLOSE"]), "Timestamp": "2026-05-02T05:00:00-05:00"}, usn("b", ["CLOSE"], at=T0 - timedelta(hours=1))]))["drives"][0]
        assert d["first_created"].startswith("2026-05-02T09:00:00") and d["last_created"].startswith("2026-05-02T10:00:00")

    def test_how_far_it_reaches_and_what_could_not_be_read_are_said(self, tmp_path):
        note = file_journal(beside(tmp_path, [usn("a", ["CLOSE"]), "{broken", usn("b", ["CLOSE"], "C:\\x"), {**usn("c", ["CLOSE"]), "Timestamp": None}]))["note"]
        assert "C: 2026-05-02T10:00:00" in note and "D: 2026" in note and "2 row(s) could not be read" in note and "not known from it" in note

    def test_long_lists_are_counted_not_dropped(self, tmp_path):
        rows = [usn(f"a{i}.exe", ["FILE_DELETE"], "C:\\Users\\Public", i) for i in range(2100)]
        r = file_journal(beside(tmp_path, rows))
        assert len(r["deletions"]) == 2000 and "100 more deletions" in r["note"]


class TestTheMft:
    def row(self, path, used=True, **kw):
        return {"EntryNumber": 7, "InUse": used, "OSPath": path, "FileName": path.rpartition("\\")[2], "FileSize": 5, "IsDir": False, "Created0x10": "2026-05-02T09:00:00Z", **kw}

    def test_deleted_programs_are_listed_by_their_columns_whatever_the_file_is_called(self, tmp_path):
        ev = beside(tmp_path, mft=[self.row("C:\\Users\\Public\\e.exe", False), self.row("C:\\Windows\\System32\\cmd.exe"), self.row("C:\\Users\\Public", IsDir=True)])
        r = file_journal(ev)
        assert [(m["path"], m["deleted"]) for m in r["mft_rows"]] == [("C:\\Users\\Public\\e.exe", True)]
        assert "3 records, 1 of them no longer in use" in r["note"] and "nothing is said about renamed files" in r["note"]


def record(name, reason, when=T0, major=2, usn_=4096, ref=5 | 3 << 48, parent=9 | 1 << 48):
    raw = name.encode("utf-16-le")
    ft = int((when - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000 + 1234567
    head = 60 if major == 2 else 76
    size = (head + len(raw) + 7) & ~7
    ids = struct.pack("<QQ", ref, parent) if major == 2 else ref.to_bytes(16, "little") + parent.to_bytes(16, "little")
    return (struct.pack("<IHH", size, major, 0) + ids + struct.pack("<qqIIIIHH", usn_, ft, reason, 0, 0, 0x20, len(raw), head) + raw).ljust(size, b"\0")


class TestARawJournal:
    def test_both_versions_after_the_empty_start_and_across_reads(self):
        data = b"\0" * ((1 << 20) - 40) + b"".join(record(f"f{i}.txt", 0x100, major=2 + i % 2) for i in range(3000)) + b"\0" * 4096 + record("last.exe", 0x80000200)
        rows = list(usn_records(io.BytesIO(data)))
        assert [r["Filename"] for r in rows] == [f"f{i}.txt" for i in range(3000)] + ["last.exe"]
        assert rows[0]["Timestamp"] == "2026-05-02T10:00:00.1234567Z" and {(r["MFTId"], r["Sequence"], r["ParentMFTId"]) for r in rows} == {(5, 3, 9)}

    def test_damage_is_stepped_over(self):
        bad = struct.pack("<IHH", 0xFFFFFFF0, 2, 0) + b"\xff" * 80
        assert [r["Filename"] for r in usn_records(io.BytesIO(record("a", 1) + bad + record("b", 1) + b"\x01\x02\x03"))] == ["a", "b"]
        assert not list(usn_records(io.BytesIO(b"\xff" * 100000)))

    def test_it_is_read_only_without_the_parsed_result(self, tmp_path):
        extra = {"uploads/ntfs/%5C%5C.%5CC%3A/$Extend/$UsnJrnl%3A$J": record("raw.exe", 0x200)}
        assert load(collection(tmp_path, [usn("a", ["CLOSE"])], extra=extra))["journal"]["records"] == 1
        g = load(collection(tmp_path, extra=extra))
        assert g["read"][0]["kind"].startswith("change journal, raw") and g["journal"]["deleted"] == 1


class TestTheCollection:
    def test_one_from_another_host_is_refused(self, tmp_path):
        with pytest.raises(ValueError, match="it is from OTHER, and the package is from H"):
            beside(tmp_path, [usn("a", ["CLOSE"])], host="OTHER")
        beside(tmp_path, [usn("a", ["CLOSE"])], host="h.corp.example")

    def test_one_that_names_no_host_says_so(self, tmp_path):
        assert "operator's statement" in file_journal(beside(tmp_path, [usn("a", ["CLOSE"])], host=""))["note"]

    def test_empty_protected_and_missing_ones_are_never_clean(self, tmp_path):
        ev = beside(tmp_path, extra={"results/Other.json": "{\"a\": 1}\n"})
        assert "holds no rows" in file_journal(ev)["note"] and "not a clean result" in file_journal(ev)["note"]
        p = collection(tmp_path, [usn("a", ["CLOSE"])])
        data = bytearray(p.read_bytes())
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = -1
            while (i := data.find(sig, i + 1)) >= 0:
                data[i + off] |= 1
        p.write_bytes(data)
        assert "protected with a password" in load(p)["error"]
        assert "No file system journal was given" in file_journal(Evidence())["note"]

    def test_an_unpacked_folder_is_the_same(self, tmp_path):
        with zipfile.ZipFile(VELO) as z:
            z.extractall(tmp_path / "c")
        a, b = load(tmp_path / "c"), load(VELO)
        assert a["journal"]["appended_extensions"][0]["count"] == b["journal"]["appended_extensions"][0]["count"] == 3204 and b["sha256"] and not a["sha256"]


class TestAcrossTheTool:
    def test_questions_report_and_console(self):
        ev, _ = load_package(PKG)
        attach(ev, load(VELO))
        a = OfflinePlanner().investigate("What was deleted or renamed?", ev)
        assert [c.name for c in a.tool_calls] == ["file_journal"] and "C:\\Users\\Public\\enc.exe" in a.text and "What this cannot show" in a.text
        page = render_html([a], ev)
        assert "<h2>File system journal</h2>" in page and "svcsync.exe" in page
        assert "<h2>File system journal</h2>" not in render_html([a], load_package(PKG)[0])
        body = TestClient(create_app({"package": PKG, "journal": load(VELO)})).get("/api/case").json()
        assert body["journal"]["present"] and "change journal records 3,204" in json.dumps(body["back_half"]["encryption"])

    def test_in_a_case_it_goes_to_the_host_it_names_and_is_swept(self, tmp_path):
        case = open_case(CASE, velociraptor="examples/sample-velociraptor")
        assert case.evidence["DB-02"].journal and not case.evidence["WEB-01"].journal
        hits = case_find_indicator(case, "enc.exe")["items"]
        assert {h["artifact"] for h in hits} == {"Collection-DB-02.zip"} and hits[0]["host"] == "DB-02"
        stray = collection(tmp_path, [usn("a", ["CLOSE"])], host="ELSEWHERE", name="s.zip")
        assert any("s.zip is from ELSEWHERE" in n and "not used" in n for n in open_case(CASE, velociraptor=stray).campaign["notes"])
        assert len(collections(tmp_path)) == 1

    def test_the_hosts_clock_is_corrected_everywhere_in_it(self, tmp_path):
        ev = corrected_evidence(beside(tmp_path, [*renames(300), *notes(20), usn("a.exe", ["FILE_DELETE"], "C:\\Users\\Public", 3)]), {"measured": True, "applied_seconds": 3600})
        i = encryption_activity(ev)["findings"][0]
        assert i["window"]["start"].startswith("2026-05-02T09:00") and i["evidence"][0].startswith("2026-05-02T09:00") and "T10:0" not in i["statement"]
        assert file_journal(ev)["deletions"][0]["ts"].startswith("2026-05-02T09:00") and file_journal(ev)["drives"][0]["first_created"].startswith("2026-05-02T09:00")

    def test_the_command_line(self, tmp_path):
        run = CliRunner().invoke
        ok = run(app, ["journal", "--package", PKG, "--velociraptor", VELO, "--register", str(tmp_path / "r.jsonl")])
        assert ok.exit_code == 0 and "1 file(s) recorded" in ok.output
        assert run(app, ["journal", "--package", f"{CASE}/web-01", "--velociraptor", VELO]).exit_code == 1
        assert run(app, ["journal", "--package", PKG, "--velociraptor", str(tmp_path / "none.zip")]).exit_code == 1
        assert run(app, ["case", "--packages", CASE, "--velociraptor", "examples/sample-velociraptor"]).exit_code == 0
        assert run(app, ["gui", "--velociraptor", VELO]).exit_code == 1
