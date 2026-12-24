"""v2.12: a Velociraptor collection's change journal and $MFT, read beside a host's package."""

import hashlib
import io
import json
import shutil
import struct
import time
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from afa.case_tools import case_find_indicator
from afa.cli import _checked_collection, app
from afa.clock import corrected_evidence
from afa.correlate import open_case
from afa.gui import create_app
from afa.coverage import source_state
from afa.journal import UNKNOWN, _Paths, attach, collections, file_journal, load, usn_records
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
        assert "The change journal records 300 of these changes" in i["statement"] and "journal's times" in i["caveat"]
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


SCAN = {"files": 9000, "appended_extensions": [{"extension": "k7", "count": 5000, "bytes": 5, "folders": 20, "first_modified": "2026-05-02T10:00:00Z",
        "last_modified": "2026-05-02T10:04:00Z", "samples": ["D:\\F0\\a0.docx.k7"], "minutes": [{"minute": "2026-05-02T10:00Z", "count": 5000}]}],
        "repeated_files": [{"name": "READ_ME_NOW.txt", "folders": 20, "first_created": "2026-05-02T10:00:10Z", "sample": "D:\\F0\\READ_ME_NOW.txt"}]}


class TestAJournalNeverMakesThingsWorse:
    def test_what_browsers_do_at_every_start_is_nothing(self, tmp_path):
        rows = []
        for i in range(150):
            f = f"C:\\Users\\a\\AppData\\Local\\App\\{i}\\leveldb"
            rows += [usn("LOG", ["RENAME_OLD_NAME"], f, i, i), usn("LOG.old", ["RENAME_NEW_NAME"], f, i, i), usn("LOG", ["FILE_CREATE"], f, 9000 + i, i)]
        assert not encryption_activity(beside(tmp_path, rows))["items"]

    @pytest.mark.parametrize("ext", ["bak", "old", "tmp", "zip", "lnk"])
    def test_extensions_ordinary_software_adds_are_nothing(self, tmp_path, ext):
        assert not encryption_activity(beside(tmp_path, [*renames(300, ext), *notes(20)]))["items"]

    def test_the_rules_are_the_collectors_own(self):
        import re
        from pathlib import Path

        from afa import journal
        ps = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8")
        assert f"({journal.DOCUMENTS})" in ps
        block = ps[ps.index("$OrdinarySecond = @{}"):ps.index("$OrdinarySecond[$x] = $true")]
        assert set(re.findall(r"'([^']+)'", block)) == set(journal.ORDINARY_SECOND)
        assert "@('" + "', '".join(journal.NOTES) + "')" in ps

    def test_a_journal_that_wrapped_keeps_the_disks_finding(self, tmp_path):
        i = encryption_activity(beside(tmp_path, renames(120, step=700), scan=SCAN))["findings"][0]
        assert "5,000 of them were last written" in i["statement"]

    def test_a_note_the_journal_dates_counts_even_when_its_file_time_was_changed(self, tmp_path):
        scan = {**SCAN, "repeated_files": [{**SCAN["repeated_files"][0], "first_created": "2019-01-01T00:00:00Z"}]}
        i = encryption_activity(beside(tmp_path, [*renames(300), *notes(20)], scan=scan))["findings"][0]
        assert "change journal" in i["support"][0]

    def test_a_note_in_too_few_folders_is_not_one(self, tmp_path):
        assert not encryption_activity(beside(tmp_path, [*renames(300, folders=5), *notes(4)]))["findings"]


class TestOtherWaysToEncrypt:
    def doc(self, i, new, old="a{i}.docx", create=False):
        at, f = T0 + timedelta(seconds=i), f"D:\\F{i % 20}"
        old = old.format(i=i)
        if create:
            return [usn(new, ["FILE_CREATE"], f, 100000 + i, i % 20, at), usn(old, ["FILE_DELETE"], f, 1000 + i, i % 20, at)]
        return [usn(old, ["RENAME_OLD_NAME"], f, 1000 + i, i % 20, at), usn(new, ["RENAME_NEW_NAME"], f, 1000 + i, i % 20, at)]

    @pytest.mark.parametrize("new, create, said", [
        ("a{i}.K7", False, "had their extension replaced by .k7"), ("a{i}.docx.id-4F.[box@example.org].Combo", False, "gained the extension .combo"),
        ("a{i}.docx.[box@example.org]", False, "gained the extension .[box@example.org]"), ("a{i}.docx.k7", True, "gained the extension .k7"),
        ("f{i:x}9q", False, "no common extension"), ("a{i}.docx.r{i}x", False, "no common extension")])
    def test_each_leaves_its_mark(self, tmp_path, new, create, said):
        rows = [r for i in range(300) for r in self.doc(i, new.format(i=i), create=create)]
        items = encryption_activity(beside(tmp_path, [*rows, *notes(20)]))["findings"]
        assert len(items) == 1 and said in items[0]["statement"], [i["statement"] for i in items]

    def test_documents_renamed_to_documents_are_nothing(self, tmp_path):
        rows = [r for i in range(300) for r in self.doc(i, f"final-{i}.docx")]
        assert not encryption_activity(beside(tmp_path, [*rows, *notes(20)]))["items"]


class TestDamageAndDeceit:
    @pytest.mark.parametrize("bad", [
        {"Timestamp": "2026-99-99T10:00:00Z"}, {"MFTId": [1]}, {"ParentMFTId": {}}, {"Timestamp": "0001-01-01T00:00:00+05:00"}, {"Filename": 5}, {"OSPath": ["x"]},
        {"Usn": "x"}, {"Reason": {"a": 1}}, {"Sequence": {}}])
    def test_one_bad_row_never_costs_the_rest(self, tmp_path, bad):
        r = file_journal(beside(tmp_path, [{**usn("b.exe", ["FILE_DELETE"], "C:\\Users\\Public", 8, usn=1), **bad}, usn("a.exe", ["FILE_DELETE"], "C:\\Users\\Public", 9, usn=2)]))
        assert "C:\\Users\\Public\\a.exe" in [d["path"] for d in r["deletions"]]

    def test_a_damaged_start_and_other_encodings_are_still_a_journal(self, tmp_path):
        good = json.dumps(usn("a", ["CLOSE"]))
        assert load(collection(tmp_path, ["{broken", good]))["journal"]["skipped"] == 1
        for text in (("\n".join([good, good.replace('"Usn": 1', '"Usn": 2')])).encode("utf-16"), json.dumps([usn("a", ["CLOSE"]), usn("b", ["CLOSE"], usn=2)], indent=1).encode(),
                     b"\xef\xbb\xbf" + good.encode() + b"\n" + good.replace('"Usn": 1', '"Usn": 2').encode()):
            assert load(collection(tmp_path, extra={"results/Windows.Forensics.Usn.json": text}))["journal"]["records"] == 2
        csv_text = "Timestamp,Filename,OSPath,Reason,MFTId,Usn\n2026-05-02T10:00:00Z,a.exe,C:\\Users\\Public\\a.exe,\"FILE_DELETE,CLOSE\",5,77\n"
        assert load(collection(tmp_path, extra={"results/Windows.Forensics.Usn.csv": csv_text}))["journal"]["deleted"] == 1

    def test_a_result_that_cannot_be_read_is_named_and_never_called_absent(self, tmp_path):
        ev = beside(tmp_path, mft=[TestTheMft().row("C:\\Users\\Public\\e.exe")], extra={"results/Windows.Forensics.Usn.json": "{broken\n{broken\n"})
        note = file_journal(ev)["note"]
        assert "Windows.Forensics.Usn.json has none of the columns" in note and "There is no change journal" not in note

    def test_files_taken_from_the_host_are_never_read_as_results(self, tmp_path):
        extra = {"uploads/auto/C%3A/x/client_info.json": '{"Hostname": "OTHER"}', "uploads/auto/z.json": json.dumps(usn("evil.exe", ["FILE_DELETE"], "C:\\Users\\Public", usn=99))}
        g = load(collection(tmp_path, [usn("a", ["CLOSE"])], extra=extra))
        assert g["host"] == "H" and g["journal"]["records"] == 1

    def test_two_raw_journals_are_two_drives(self, tmp_path):
        extra = {f"uploads/ntfs/%5C%5C.%5C{d}%3A/$Extend/$UsnJrnl%3A$J": b"".join(record(f"{i}.exe", 0x200, ref=i | 1 << 48) for i in range(1, 5)) for d in "CD"}
        g = load(collection(tmp_path, extra=extra))
        assert g["journal"]["deleted"] == 8 and [d["drive"] for d in g["journal"]["drives"]] == ["C:", "D:"]

    def test_every_documented_reason_is_a_record(self, tmp_path):
        data = b"".join(record(f"{b}", 1 << b, usn_=b) for b in (0, 4, 5, 6, 10, 11, 14, 16, 17, 18, 19, 20, 21, 22, 23, 31))
        g = load(collection(tmp_path, extra={"uploads/$J": data}))
        assert g["journal"]["records"] == 16 and not g["journal"]["skipped"]

    def test_the_same_result_twice_counts_once(self, tmp_path):
        rows = [{**r, "Usn": n} for n, r in enumerate(renames(300))]
        g = load(collection(tmp_path, rows, extra={"results/copy.json": "\n".join(json.dumps(r) for r in rows)}))
        assert g["journal"]["renamed"] == 300 and g["journal"]["repeated_rows"] == 900

    def test_shadow_copies_are_left_out_and_said(self, tmp_path):
        row = {**usn("a.exe", ["FILE_DELETE"]), "OSPath": "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\Users\\Public\\a.exe"}
        assert "1 row(s) from volume shadow copies" in file_journal(beside(tmp_path, [row, usn("b", ["CLOSE"])]))["note"]

    def test_names_that_would_break_a_screen_or_a_file(self, tmp_path):
        ev = beside(tmp_path, [usn("\x1b[2J\u202e\ud800.exe", ["FILE_DELETE"], "C:\\Users\\Public")])
        text = json.dumps(file_journal(ev), ensure_ascii=False)
        assert text.encode("utf-8") and "\x1b" not in text and "\u202e" not in text and "\\\\x1b[2J" in text
        assert render_html([], ev).encode("utf-8")

    def test_a_cap_that_was_hit_is_said_and_a_note_still_counts(self, tmp_path, monkeypatch):
        monkeypatch.setattr("afa.journal.MAX_NAMES", 50)
        many = [usn(f"n{i}.txt", ["FILE_CREATE"], f"D:\\X{i}", 20000 + i, i) for i in range(300)]
        ev = beside(tmp_path, [*many, *renames(300), *notes(20)])
        assert encryption_activity(ev)["findings"] and "names of small text files" in file_journal(ev)["note"]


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
        assert "No file system journal is in this package" in file_journal(Evidence())["note"]

    def test_an_unpacked_folder_is_the_same(self, tmp_path):
        with zipfile.ZipFile(VELO) as z:
            z.extractall(tmp_path / "c")
        a, b = load(tmp_path / "c"), load(VELO)
        assert a["journal"]["appended_extensions"][0]["count"] == b["journal"]["appended_extensions"][0]["count"] == 3204 and b["sha256"] and not a["sha256"]


class TestAcrossTheTool:
    @pytest.mark.parametrize("q, tool", [("Were shadow copies deleted?", "detect_antiforensics"), ("Were any accounts deleted?", "account_changes"),
                                         ("Which files were deleted?", "file_journal"), ("Were programs renamed?", "file_journal")])
    def test_other_questions_keep_their_tools(self, q, tool):
        ev, _ = load_package(PKG)
        attach(ev, load(VELO))
        assert tool in [c.name for c in OfflinePlanner().investigate(q, ev).tool_calls]

    def test_two_collections_of_one_host_complete_each_other(self, tmp_path):
        d = tmp_path / "all"
        d.mkdir()
        (d / "a.zip").write_bytes(b"not a zip")
        collection(d, [usn("a.exe", ["FILE_DELETE"], "C:\\Users\\Public")], host="DB-02", name="b.zip")
        collection(d, mft=[TestTheMft().row("C:\\Users\\Public\\e.exe", False)], host="DB-02", name="c.zip")
        collection(d, [usn("z", ["CLOSE"])], host="DB-02", name="d.zip")
        case = open_case(CASE, velociraptor=d)
        j = file_journal(case.evidence["DB-02"])
        assert j["deletions"] and j["mft_rows"] and j["file"]["file"] == "b.zip and c.zip"
        notes_ = " ".join(case.campaign["notes"])
        assert "d.zip is from DB-02" in notes_ and "a.zip holds no rows" in notes_

    def test_a_case_corrects_the_journal_with_the_host(self, tmp_path):
        c = collection(tmp_path, [usn("a.exe", ["FILE_DELETE"], "C:\\Users\\Public")], host="WEB-01")          # its clock ran 1h 00m 07s ahead
        assert file_journal(open_case(CASE, velociraptor=c).evidence["WEB-01"])["deletions"][0]["ts"].startswith("2026-05-02T08:59:53")

    def test_questions_report_and_console(self):
        ev, _ = load_package(PKG)
        attach(ev, load(VELO))
        a = OfflinePlanner().investigate("What was deleted or renamed?", ev)
        assert [c.name for c in a.tool_calls] == ["file_journal"] and "C:\\Users\\Public\\enc.exe" in a.text and "What this cannot show" in a.text
        page = render_html([a], ev)
        assert "<h2>File system journal</h2>" in page and "svcsync.exe" in page
        without = load_package(PKG)[0]
        assert "the operator left it out" in render_html([a], without)
        without.journal = {}
        assert "<h2>File system journal</h2>" not in render_html([a], without)
        body = TestClient(create_app({"package": PKG, "journal": load(VELO)})).get("/api/case").json()
        assert body["journal"]["present"] and "change journal records 3,204" in json.dumps(body["back_half"]["encryption"])

    def test_in_a_case_it_goes_to_the_host_it_names_and_is_swept(self, tmp_path):
        case = open_case(CASE, velociraptor="examples/sample-velociraptor")
        assert case.evidence["DB-02"].journal["host"] == "DB-02" and case.evidence["WEB-01"].journal.get("own")
        note = file_journal(case.evidence["DB-02"])["note"]
        assert "was not read" not in note                       # the package left both drives out, and the collection has both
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


# --------------------------------------------------------------------------
# v2.14: the journal AFA's own collector saved
# --------------------------------------------------------------------------
def rec(name, reason=0x100, ref=(1000, 1), parent=(40, 1), at=T0, usn=0, folder=False):
    """One USN_RECORD_V2, as FSCTL_READ_USN_JOURNAL and FSCTL_ENUM_USN_DATA give it."""
    text = name.encode("utf-16-le")
    size = (60 + len(text) + 7) & ~7
    when = int((at - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)
    return struct.pack("<IHHQQqqIIIIHH", size, 2, 0, ref[1] << 48 | ref[0], parent[1] << 48 | parent[0], usn, when, reason, 0, 0, 0x10 if folder else 0x20,
                       len(text), 60) .ljust(60, b"\0") + text.ljust(size - 60, b"\0")


TOP = (5, 5)
FOLDERS = b"".join([rec(".", 0, TOP, TOP, folder=True), rec("Users", 0, (40, 1), TOP, folder=True), rec("Public", 0, (41, 1), (40, 1), folder=True)])


def packed(tmp_path, records, folders=FOLDERS, row=None, listed=True, sources=None):
    """The sample case's DB-02 with a change journal its own collector saved."""
    dst = tmp_path / "db-02"
    shutil.copytree(PKG, dst)
    m = json.loads((dst / "manifest.json").read_text())
    rows = [{"drive": "C:", "state": "read", "detail": "", "file": "UsnJrnl_C.bin", "folders_file": "Folders_C.bin", **(row or {})}]
    for name, data in (("raw/UsnJrnl_C.bin", b"".join(records)), ("raw/Folders_C.bin", folders), ("journal.json", json.dumps(rows).encode())):
        (dst / name).write_bytes(data)
        sha = hashlib.sha256(data).hexdigest().upper()
        m["files"] = [f for f in m["files"] if f["name"] != name] + ([{"name": name, "sha256": sha, "count": 1}] if listed or name == "journal.json" else [])
        if name.startswith("raw/"):
            m["raw_files"].append({"name": name, "sha256": sha, "source_sha256": sha, "size": len(data), "match": True, "error": "", "source": "change journal", "method": "volume query"})
    (dst / "manifest.json").write_text(json.dumps(m))
    return dst


class TestOurOwnCollectorsJournal:
    def test_a_deleted_program_with_its_whole_path_and_record(self, tmp_path):
        r = file_journal(load_package(packed(tmp_path, [rec("evil.exe", 0x200, parent=(41, 1), usn=4096)]))[0])
        assert [(d["path"], d["source"]) for d in r["deletions"]] == [("C:\\Users\\Public\\evil.exe", "raw/UsnJrnl_C.bin, USN 4096")]
        assert r["present"] and "Read from the host itself by AFA's collector" in r["note"] and "operator's statement" not in r["note"]
        assert r["file"]["sha256"] and any("the name it had when the change happened" in x for x in r["limits"])

    def test_the_same_rules_date_the_encryption(self, tmp_path):
        rows = []
        for i in range(400):
            at, ref, parent = T0 + timedelta(seconds=i), (1000 + i, 1), (100 + i % 20, 1)
            rows += [rec(f"a{i}.docx", 0x1000, ref, parent, at, 8 * i), rec(f"a{i}.docx.k7", 0x2000, ref, parent, at, 8 * i + 4)]
        rows += [rec("READ_ME_NOW.txt", 0x100, (9000 + i, 1), (100 + i, 1), T0, 9000 + i) for i in range(20)]
        folders = FOLDERS + b"".join(rec(f"F{i}", 0, (100 + i, 1), TOP, folder=True) for i in range(20))
        pkg = packed(tmp_path, rows, folders)
        (pkg / "file_scan.json").unlink()
        m = json.loads((pkg / "manifest.json").read_text())
        m["files"] = [f for f in m["files"] if f["name"] != "file_scan.json"]
        (pkg / "manifest.json").write_text(json.dumps(m))
        i = encryption_activity(load_package(pkg)[0])["findings"][0]
        assert i["window"]["start"].startswith("2026-05-02T10:00:00") and "C:\\F0\\a0.docx" in i["evidence"][0] and "raw/UsnJrnl_C.bin" in i["evidence"][0]

    def test_a_folder_that_is_gone_is_named_from_the_journal_and_an_unknown_one_is_said(self, tmp_path):
        gone = [rec("Temp7", 0x100, (77, 3), (41, 1), folder=True, usn=1), rec("a.exe", 0x200, (300, 1), (77, 3), usn=2), rec("Temp7", 0x200, (77, 3), (41, 1), folder=True, usn=3),
                rec("b.exe", 0x200, (301, 1), (77, 4), usn=4)]                         # the number was given out again: another folder
        r = file_journal(load_package(packed(tmp_path, gone))[0])
        assert [d["path"] for d in r["deletions"]] == ["C:\\Users\\Public\\Temp7\\a.exe"]
        assert "1 change(s) were in a folder whose name is not known any more" in r["note"]

    def test_a_loop_of_folders_or_junk_never_stops_the_package(self, tmp_path):
        loop = rec("a", 0, (50, 1), (51, 1), folder=True) + rec("b", 0, (51, 1), (50, 1), folder=True)
        assert file_journal(load_package(packed(tmp_path / "1", [rec("x.exe", 0x200, parent=(50, 1))], loop))[0])["present"]
        ev = load_package(packed(tmp_path / "2", [b"junk" * 999], b"\x01" * 777))[0]
        assert not file_journal(ev)["present"] and "not a clean result" in file_journal(ev)["note"]

    @pytest.mark.parametrize("state, words", [("off", "not read (off: no journal)"), ("denied", "not read (denied: no journal)")])
    def test_a_drive_without_one_is_never_clean(self, tmp_path, state, words):
        ev = load_package(packed(tmp_path, [], row={"state": state, "detail": "no journal", "file": "", "folders_file": ""}))[0]
        r = file_journal(ev)
        assert not r["present"] and words in r["note"] and "not a clean result" in r["note"]

    def test_what_was_not_read_is_said_beside_what_was(self, tmp_path):
        r = file_journal(load_package(packed(tmp_path, [rec("evil.exe", 0x200, parent=(41, 1))], row={"state": "partial", "detail": "only the newest 256 MB were read"}))[0])
        assert r["present"] and "read in part (partial: only the newest 256 MB were read)" in r["note"]

    def test_a_copy_outside_the_custody_list_is_not_read_and_a_changed_one_blocks(self, tmp_path):
        r = file_journal(load_package(packed(tmp_path / "1", [rec("evil.exe", 0x200)], listed=False))[0])
        assert not r["present"] and "did not arrive intact" in r["note"]
        p = packed(tmp_path / "2", [rec("evil.exe", 0x200)])
        (p / "raw/UsnJrnl_C.bin").write_bytes(b"changed")
        with pytest.raises(ValueError):
            load_package(p)

    def test_a_velociraptor_collection_comes_first_and_the_rest_is_kept(self, tmp_path):
        ev = load_package(packed(tmp_path, [rec("evil.exe", 0x200, parent=(41, 1))]))[0]
        attach(ev, load(VELO))
        assert "enc.exe" in json.dumps(file_journal(ev)["deletions"]) and "was set aside" in file_journal(ev)["note"]
        ev = load_package(tmp_path / "db-02")[0]
        attach(ev, load(collection(tmp_path, mft=[TestTheMft().row("C:\\Users\\Public\\e.exe", False)], host="DB-02")))
        r = file_journal(ev)
        assert r["mft_rows"] and r["deletions"][0]["path"].endswith("evil.exe")

    def test_a_case_a_sweep_and_the_command_line_use_it(self, tmp_path):
        packed(tmp_path, [rec("evil.exe", 0x200, parent=(41, 1))])
        shutil.copytree(f"{CASE}/web-01", tmp_path / "web-01")
        case = open_case(tmp_path)
        assert "raw/UsnJrnl_C.bin" in [h["artifact"] for h in case_find_indicator(case, "evil.exe")["items"]]
        ok = CliRunner().invoke(app, ["journal", "--package", str(tmp_path / "db-02")])
        assert ok.exit_code == 0 and "evil.exe" in ok.output
        assert CliRunner().invoke(app, ["journal", "--package", PKG]).exit_code == 1            # it was left out there, and none is given

    def test_changes_that_are_only_counted_still_set_the_reach(self, tmp_path):
        rows = [rec("a.txt", 0x2, at=T0 - timedelta(days=2)), rec("evil.exe", 0x200, parent=(41, 1)), rec("a.txt", 0x80000002, at=T0 + timedelta(hours=1))]
        d = file_journal(load_package(packed(tmp_path, rows))[0])["drives"][0]
        assert d["records"] == 3 and d["first_created"].startswith("2026-04-30T10:00:00") and d["last_created"].startswith("2026-05-02T11:00:00")

    def test_what_happened_in_a_folder_before_it_was_moved_keeps_its_old_path(self, tmp_path):
        rows = [rec("kit", 0x100, (70, 1), (41, 1), folder=True, usn=10), rec("a.exe", 0x100, (300, 1), (70, 1), usn=20), rec("a.exe", 0x200, (300, 1), (70, 1), usn=30),
                rec("kit", 0x1000, (70, 1), (41, 1), folder=True, usn=40), rec("kit2", 0x2000, (70, 1), (42, 1), folder=True, usn=50), rec("b.exe", 0x200, (301, 1), (70, 1), usn=60)]
        folders = FOLDERS + rec("Windows", 0, (42, 1), TOP, folder=True) + rec("kit2", 0, (70, 1), (42, 1), folder=True)
        ev = load_package(packed(tmp_path / "1", rows, folders))[0]
        r = file_journal(ev)
        assert [d["path"] for d in r["deletions"]] == ["C:\\Users\\Public\\kit\\a.exe"] and [c["path"] for c in r["creations"]] == ["C:\\Users\\Public\\kit\\a.exe"]
        # without its first records, the old half of the rename still tells
        assert file_journal(load_package(packed(tmp_path / "2", rows[2:], folders))[0])["deletions"][0]["path"] == "C:\\Users\\Public\\kit\\a.exe"

    def test_a_very_deep_tree_does_not_fill_the_memory(self, monkeypatch):
        monkeypatch.setattr("afa.journal.MAX_PATHS", 1 << 20)
        n = 3000
        paths = _Paths("C:", {(1 << 48) + 100 + i: ("d", (1 << 48) + 99 + i if i else 5 << 48 | 5) for i in range(n)}, {})
        for i in range(n):
            paths.of((1 << 48) + 100 + i, 0)
        assert sum(map(len, [*paths.known.values(), *paths.now.values()])) <= (1 << 20) * 1.25 + 80000

    def test_the_collectors_own_staging_folder_is_counted_apart(self, tmp_path):
        folders = FOLDERS + b"".join([rec("Windows", 0, (42, 1), TOP, folder=True), rec("Temp", 0, (43, 1), (42, 1), folder=True), rec("AFA-0123456789ab", 0, (44, 1), (43, 1), folder=True)])
        r = file_journal(load_package(packed(tmp_path, [rec("Security.evtx", 0x200, (i, 1), (44, 1), usn=i) for i in range(300, 312)], folders))[0])
        assert not r["deletions"] and "12 deletion(s) under Windows\\Temp\\AFA-" in r["note"]

    @pytest.mark.parametrize("when", [1, 2**63 - 1])
    def test_a_time_that_is_damage_is_no_reach(self, tmp_path, when):
        bad = bytearray(rec("a.txt", 0x2))
        bad[32:40] = struct.pack("<q", when)
        r = file_journal(load_package(packed(tmp_path, [bytes(bad), rec("evil.exe", 0x200, parent=(41, 1))]))[0])
        assert r["drives"][0]["first_created"] == r["drives"][0]["last_created"] and "1 row(s) could not be read" in r["note"]

    def test_a_copy_that_was_lost_or_holds_nothing_is_not_read(self, tmp_path):
        src = [{"source": "change journal", "location": "C:", "state": "read", "count": 1, "detail": ""}]
        ev = load_package(packed(tmp_path, [b"junk" * 999]))[0]
        ev.coverage["sources"] = src
        assert source_state(ev, "change journal") == "failed"
        ev = Evidence(host_name="H", coverage={"sources": src}, raw_files=[{"path": "C:", "error": "copy failed"}])
        assert source_state(ev, "change journal") == "failed" and "did not arrive" in file_journal(ev)["note"]

    def test_a_collection_of_one_drive_does_not_push_out_the_others(self, tmp_path):
        p = packed(tmp_path, [rec("evil.exe", 0x200, parent=(41, 1))])
        ev = load_package(p)[0]
        ev.journal["journal"]["drives"].append({"drive": "E:", "records": 1, "first_created": "2026-05-02T10:00:00Z", "last_created": "2026-05-02T10:00:00Z"})
        attach(ev, load(collection(tmp_path, [usn("x.exe", ["FILE_DELETE"], "C:\\Users\\Public")], host="DB-02")))
        r = file_journal(ev)
        assert r["deletions"][0]["path"].endswith("evil.exe") and "covers C: only, so the package's own was used" in r["note"]

    def test_the_console_attaches_it_once(self, tmp_path):
        p, c = packed(tmp_path, [rec("evil.exe", 0x200, parent=(41, 1))]), collection(tmp_path, mft=[TestTheMft().row("C:\\Users\\Public\\e.exe", False)], host="DB-02")
        note = TestClient(create_app({"package": str(p), "journal": _checked_collection(c, p)})).get("/api/case").json()["journal"]["note"]
        assert "set aside" not in note and "c.zip says it is from DB-02" in note and note.startswith("Read from the host itself by AFA's collector (raw/UsnJrnl_C.bin)")

    def test_over_the_limit_the_newest_rows_are_kept_too(self, tmp_path):
        r = file_journal(load_package(packed(tmp_path, [rec(f"p{i}.exe", 0x200, (1000 + i, 1), (41, 1), usn=i) for i in range(2500)]))[0])
        assert len(r["deletions"]) == 2000 and r["deletions"][0]["path"].endswith("p0.exe") and r["deletions"][-1]["path"].endswith("p2499.exe") and "500 more deletions" in r["note"]

    def test_a_deep_path_under_a_renamed_folder_does_not_stall(self):
        names = {1 << 48 | 100 + i: ("d", 1 << 48 | 99 + i if i else 5 << 48 | 5) for i in range(200)}
        paths = _Paths("C:", names, {1 << 48 | 100: [(10, True, ("old", 5 << 48 | 5)), (11, False, ("d", 5 << 48 | 5))]})
        began = time.monotonic()
        assert [paths.of(1 << 48 | 299, u)[:7] for u in (1, 10)] == ["C:\\old\\", "C:\\d\\d\\"]
        for u in range(20, 60000):
            paths.of(1 << 48 | 299, u)
        assert time.monotonic() - began < 2

    def test_a_raw_journal_without_folders_does_not_replace_whole_paths(self, tmp_path):
        ev = load_package(packed(tmp_path, [rec("evil.exe", 0x200, parent=(41, 1))]))[0]
        attach(ev, load(collection(tmp_path, host="DB-02", extra={"uploads/ntfs/C%3A/$Extend/$UsnJrnl%3A$J": rec("evil.exe", 0x200)})))
        r = file_journal(ev)
        assert r["deletions"][0]["path"] == "C:\\Users\\Public\\evil.exe" and "has no folders in it" in r["note"]

    def test_a_drive_that_was_refused_stays_said_beside_a_collection(self, tmp_path):
        p = packed(tmp_path, [rec("evil.exe", 0x200, parent=(41, 1))])
        ev = load_package(p)[0]
        ev.journal["unread"].append("The change journal of D: was not read (denied: refused)")
        attach(ev, load(collection(tmp_path, [usn("x.exe", ["FILE_DELETE"], "C:\\Users\\Public")], host="DB-02")))
        r = file_journal(ev)
        assert r["deletions"][0]["path"].endswith("x.exe") and "D: was not read (denied: refused)" in r["note"] and "set aside" in r["note"]

    def test_a_second_collection_that_adds_nothing_is_not_named_as_the_source(self, tmp_path):
        packed(tmp_path / "case", [rec("evil.exe", 0x200, parent=(41, 1))])
        (tmp_path / "v").mkdir()
        for n in ("a", "b"):
            collection(tmp_path / "v", mft=[TestTheMft().row(f"C:\\Users\\Public\\{n}.exe", False)], host="DB-02", name=f"{n}.zip")
        case = open_case(tmp_path / "case", velociraptor=tmp_path / "v")
        r = file_journal(case.evidence["DB-02"])
        assert [x["name"] for x in r["mft_rows"]] == ["a.exe"] and "a.zip says it is from" in r["note"] and any("b.zip" in n and "not used" in n for n in case.campaign["notes"])

    def test_folder_names_that_did_not_arrive_are_said(self, tmp_path):
        p = packed(tmp_path, [rec("evil.exe", 0x200, parent=(41, 1))])
        m = json.loads((p / "manifest.json").read_text())
        next(r for r in m["raw_files"] if "Folders" in r["name"])["error"] = "copy failed"
        (p / "manifest.json").write_text(json.dumps(m))
        assert "folder names of C: did not arrive intact" in file_journal(load_package(p)[0])["note"]

    def test_a_run_that_skipped_it(self):
        ev = Evidence(host_name="H", coverage={"sources": [{"source": "change journal", "location": "fixed drives", "state": "skipped", "detail": "-JournalSeconds 0"}]})
        assert "was not read (fixed drives: skipped, -JournalSeconds 0)" in file_journal(ev)["note"]
