"""v2.9: the attacker toolkit, staging and exfiltration, encryption on disk, and the work order.
Each rule is shown to fire, to hold back on the ordinary lookalike, and to say what it could not see."""

import json
import re
from pathlib import Path

import pytest

from afa.case_tools import case_host_ranking, case_ioc_sweep, case_tool_names
from afa.correlate import correlate_case, open_case, render_case_terminal
from afa.execution import SRUM_LIMITS
from afa.exfil import staging_exfiltration
from afa.loader import Evidence
from afa.normalize import EVENT_KEYS
from afa.package import load_package
from afa.providers import CaseOfflinePlanner, OfflinePlanner
from afa.ransom import encryption_activity
from afa.rootcause import build_reconstruction, extract_iocs
from afa.tools import map_attack
from afa.toolkit import TOOLS, attacker_toolkit

CASE_DIR = "examples/sample-case"
EXFIL = {"T1560.001", "T1567.002"}


def run(cmd, proc="x.exe", ts="2026-05-02T10:00:00Z", user="svc", eid=4688):
    r = {k: "" for k in EVENT_KEYS}
    r.update(event_id=eid, ts=ts, channel="Security", process=proc, cmdline=cmd, user=user, detail=proc)
    return r


def techs(ev):
    return {t["id"] for t in map_attack(ev)["techniques"]}


def scan(**kw):
    return {"files": 1000, "folders": 50, "complete": True, "named": [], "archives": [], "appended_extensions": [],
            "repeated_files": [], **kw}


class TestToolkit:
    def test_the_collector_looks_for_the_same_files(self):
        text = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8")
        block = re.search(r"\$ToolNames = @\((.*?)\)", text, re.S).group(1)
        assert set(re.findall(r"'([^']+)'", block)) == {f for t in TOOLS for f in t["files"]}

    @pytest.mark.parametrize("name, tool", [("AdFind.exe", "AdFind"), ("advanced_ip_scanner_2.5.exe", "Advanced IP Scanner"),
                                            ("rclone.exe", "rclone"), ("MEGAsync.exe", "MEGAsync / MEGAcmd"),
                                            ("WinSCP.exe", "WinSCP"), ("7za.exe", "7-Zip"), ("Rar.exe", "WinRAR"),
                                            ("AnyDesk.exe", "AnyDesk"), ("PsExec64.exe", "PsExec")])
    def test_each_tool_present_then_run_and_never_a_technique(self, name, tool):
        path = f"C:\\Tools\\{name}"
        here = Evidence(file_scan=scan(named=[{"path": path, "name": name, "size": 5, "created": "2026-05-01T00:00:00Z",
                                               "sha1": "", "sha256": "AB" * 32}]))
        i = attacker_toolkit(here)["items"][0]
        assert i["tool"] == tool and i["state"] == "present" and i["sha256"] == "AB" * 32
        ran = Evidence(processes=[{"name": name, "path": path, "created": "2026-05-01T00:00:00Z", "cmdline": ""}])
        assert attacker_toolkit(ran)["items"][0]["state"] == "run"
        assert not techs(here) and "not a verdict" in attacker_toolkit(here)["dual_use"]

    def test_a_renamed_copy_is_recognized_and_a_namesake_is_not(self):
        ev = Evidence(sysmon=[{"event_id": 1, "ts": "2026-05-01T00:00:00Z", "image": "C:\\x\\svc.exe",
                               "original_file_name": "rclone.exe", "command_line": ""}])
        i = attacker_toolkit(ev)["items"][0]
        assert i["tool"] == "rclone" and "Sysmon records it as rclone.exe" in i["notes"][0]
        shape = Evidence(events=[run("c:\\x\\a.exe copy d:\\data store:in --transfers 8 --config c", "a.exe")])
        assert "form of rclone" in " ".join(attacker_toolkit(shape)["items"][0]["notes"])
        plain = Evidence(events=[run("robocopy copy d:\\data e:\\x", "robocopy.exe"), run("notepad rclone.txt", "notepad.exe")])
        assert attacker_toolkit(plain)["count"] == 0

    def test_quiet_says_when_the_disk_was_not_scanned(self):
        assert "was not collected" in attacker_toolkit(Evidence())["note"]


class TestExfiltration:
    CMD = "C:\\Tools\\rclone.exe copy D:\\Finance store:in --transfers 8"

    def test_rclone_alone_is_a_lead(self):
        ev = Evidence(events=[run(self.CMD, "rclone.exe")])
        r = staging_exfiltration(ev)
        assert [i["level"] for i in r["items"]] == ["lead"] and "belongs to the customer" in r["leads"][0]["needs"][0]
        assert not techs(ev) & EXFIL

    @pytest.mark.parametrize("cmd, why", [
        ("C:\\ProgramData\\rclone.exe copy D:\\Finance store:in --transfers 8", "any user can write to"),
        ("C:\\Tools\\svc.exe copy D:\\Finance store:in --transfers 8", "another name")])
    def test_what_speaks_against_ordinary_use_makes_it_a_finding(self, cmd, why):
        ev = Evidence(events=[run(cmd)])
        assert why in staging_exfiltration(ev)["findings"][0]["caveat"] and "T1567.002" in techs(ev)

    def test_archives_are_leads_until_something_left(self):
        zipped = run("7z.exe a -pX -v1g c:\\t\\a.7z d:\\hr", "7z.exe", ts="2026-05-02T09:00:00Z")
        assert not staging_exfiltration(Evidence(events=[zipped]))["findings"]
        both = Evidence(events=[zipped, run(self.CMD, "rclone.exe")])
        r = staging_exfiltration(both)
        assert {i["technique"] for i in r["findings"]} == EXFIL
        late = {**zipped, "ts": "2026-05-02T12:00:00Z"}                    # packed after the copy: no support for it
        assert not staging_exfiltration(Evidence(events=[late, run(self.CMD, "rclone.exe")]))["findings"]

    @pytest.mark.parametrize("cmd", ["tar -xzf a.tgz", "7z x a.7z", "Compress-Archive -Path C:\\x -DestinationPath c:\\y.zip",
                                     "rclone.exe copy C:\\a D:\\b", "rclone.exe listremotes"])
    def test_ordinary_commands_are_never_findings(self, cmd):
        r = staging_exfiltration(Evidence(events=[run(cmd)]))
        assert not r["findings"] and not [i for i in r["items"] if i["kind"] == "transfer"]

    def test_srum_volume_alone_is_a_lead_and_never_proof(self):
        def ev(n):
            return Evidence(srum=[{"kind": "network", "ts": "2026-05-02T10:00:00Z", "program": "MEGAsync.exe", "path": "x",
                                   "sid": "", "account": "a", "bytes_sent": n, "bytes_received": 0}],
                            parsed_files={"srum": {"parsed": True, "network_table": True, "database_state": "clean shutdown"}})
        r = staging_exfiltration(ev(3 * 10**9))
        assert r["leads"][0]["kind"] == "volume" and r["leads"][0]["caveat"] == SRUM_LIMITS and not techs(ev(3 * 10**9)) & EXFIL
        assert staging_exfiltration(ev(5000))["count"] == 0

    def test_the_sample_ties_command_settings_and_numbers(self):
        ev, _ = load_package(f"{CASE_DIR}/db-02")
        r = staging_exfiltration(ev)
        t = next(i for i in r["findings"] if i["kind"] == "transfer")
        assert "203.0.113.77" in t["statement"] and "4,285,000,000 bytes sent by svcsync.exe" in t["support"][0]
        assert r["remotes"][0]["secrets_present"] == ["pass"] and r["archive_count"] == 3
        a = OfflinePlanner().investigate("Was data exfiltrated?", ev)
        assert "its value was not collected" in a.text and "not proof of what was taken" in a.text
        assert "203.0.113.77" in extract_iocs(ev)["external_ips"]

    def test_quiet_and_unread_are_different_answers(self):
        r = staging_exfiltration(Evidence())
        assert r["count"] == 0 and any("not collected" in x for x in r["limits"])


class TestEncryption:
    def ext(self, **kw):
        return {"extension": "zzz9", "count": 500, "folders": 40, "bytes": 1, "first_modified": "2026-05-02T03:10:20Z",
                "last_modified": "2026-05-02T03:14:40Z", "samples": ["D:\\a.docx.zzz9"],
                "minutes": [{"minute": f"2026-05-02T03:1{i}Z", "count": 100} for i in range(5)], **kw}

    NOTE = {"name": "README_NOW.txt", "size": 900, "folders": 40, "first_created": "2026-05-02T03:10:21Z",
            "last_created": "2026-05-02T03:14:41Z", "sample": "D:\\README_NOW.txt", "sha256": "", "text": "x"}

    def test_both_marks_together_are_a_finding_with_the_window(self):
        ev = Evidence(file_scan=scan(appended_extensions=[self.ext()], repeated_files=[self.NOTE]))
        i = encryption_activity(ev)["findings"][0]
        assert i["window"] == {"start": "2026-05-02T03:10:20Z", "end": "2026-05-02T03:14:40Z", "files": 500, "outside": 0}
        assert "T1486" in techs(ev) and "keep or change them" in i["caveat"]
        assert any(p["phase"] == "Impact" and p["ts"].startswith("2026-05-02T03:10") for p in build_reconstruction(ev)["chain"])

    def test_one_mark_alone_is_a_lead_or_nothing(self):
        ev = Evidence(file_scan=scan(appended_extensions=[self.ext()]))
        assert encryption_activity(ev)["leads"] and not encryption_activity(ev)["findings"] and "T1486" not in techs(ev)
        old = {**self.NOTE, "first_created": "2025-01-01T00:00:00Z"}      # a licence file that was always there
        assert not encryption_activity(Evidence(file_scan=scan(appended_extensions=[self.ext()], repeated_files=[old])))["findings"]
        assert encryption_activity(Evidence(file_scan=scan(repeated_files=[self.NOTE])))["count"] == 0
        few = self.ext(count=20, folders=3)
        assert encryption_activity(Evidence(file_scan=scan(appended_extensions=[few], repeated_files=[self.NOTE])))["count"] == 0

    def test_the_window_is_the_busiest_run_and_strays_are_counted(self):
        e = self.ext(first_modified="2026-04-01T00:00:00Z",
                     minutes=[{"minute": "2026-04-01T00:00Z", "count": 3}, {"minute": "2026-05-02T03:10Z", "count": 497}])
        w = encryption_activity(Evidence(file_scan=scan(appended_extensions=[e])))["leads"][0]["window"]
        assert w["start"] == "2026-05-02T03:10:00Z" and w["files"] == 497 and w["outside"] == 3

    def test_an_unscanned_disk_is_not_a_clean_one(self):
        cov = {"sources": [{"source": "file scan", "location": "D:\\", "state": "partial", "detail": "the time budget ran out"}]}
        r = encryption_activity(Evidence(file_scan=scan(), coverage=cov))
        assert r["count"] == 0 and "time budget ran out" in r["limits"][0]
        assert "was not collected" in encryption_activity(Evidence())["limits"][0]

    def test_scan_times_follow_the_case_clock(self):
        from afa.clock import corrected_evidence
        ev = Evidence(file_scan=scan(appended_extensions=[self.ext()], repeated_files=[self.NOTE]))
        fixed = corrected_evidence(ev, {"measured": True, "applied_seconds": 3607})
        w = encryption_activity(fixed)["findings"][0]["window"]
        assert w["start"] == "2026-05-02T02:10:13Z" and w["end"] == "2026-05-02T02:14:33Z"
        assert ev.file_scan["repeated_files"][0]["first_created"] == self.NOTE["first_created"]   # the original is untouched


class TestWorkOrder:
    def test_the_sample_order_and_its_reasons(self):
        r = correlate_case(CASE_DIR)["host_ranking"]
        assert [(x["rank"], x["host"], x["place"]) for x in r["items"]] == [
            (1, "DC-01", "domain"), (2, "DB-02", "encryption"), (3, "WEB-01", "entry")]
        assert all(x["evidence"] for h in r["items"] for x in h["reasons"]) and r["items"][0]["unread"] == ["amcache: denied"]
        assert "not a score" in r["note"] and not re.search(r"\d+\s?%", json.dumps(r["items"]))

    def test_a_host_with_nothing_is_last_and_says_so(self, tmp_path):
        import shutil
        shutil.copytree(CASE_DIR, tmp_path / "c")
        quiet = tmp_path / "c" / "app-09"
        quiet.mkdir()
        (quiet / "manifest.json").write_text(json.dumps({"host": {"computer": "APP-09"}, "files": []}))
        last = correlate_case(tmp_path / "c")["host_ranking"]["items"][-1]
        assert last["host"] == "APP-09" and last["place"] == "nothing" and "in what was collected" in last["why"]

    def test_everywhere_it_is_shown(self):
        case = open_case(CASE_DIR)
        assert "case_host_ranking" in case_tool_names() and case_host_ranking(case)["count"] == 3
        a = CaseOfflinePlanner().investigate("Which host should we work on first?", case)
        assert [c.name for c in a.tool_calls] == ["case_host_ranking"] and a.text.startswith("1. DC-01")
        assert "Work order" in render_case_terminal(case.campaign)
        from afa.report import render_case_html
        assert "Which host first" in render_case_html(case.campaign)

    def test_the_transfer_destination_is_swept_across_the_case(self):
        r = case_ioc_sweep(open_case(CASE_DIR), from_analysis=True)
        hit = next(i for i in r["results"] if i["value"] == "203.0.113.77")
        assert hit["host_count"] == 1


def test_the_console_page_has_what_it_shows():
    from starlette.testclient import TestClient
    from afa.gui import create_app
    c = TestClient(create_app({"packages": CASE_DIR}))
    b = c.get("/api/host/db-02").json()["back_half"]
    assert b["encryption"]["findings"] and b["exfil"]["findings"] and b["toolkit"]["items"]
    assert "Ransomware back half" in c.get("/").text
