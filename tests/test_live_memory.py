"""v2.11: the live memory tier. What Windows says is mapped, as leads; a finding only with Sysmon's record."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from afa.case_tools import case_find_indicator, case_live_memory
from afa.cli import app
from afa.clock import corrected_evidence
from afa.correlate import open_case
from afa.gui import create_app
from afa.livemem import CODE, LSASS, live_memory
from afa.loader import Evidence
from afa.package import load_package
from afa.providers import CaseOfflinePlanner, OfflinePlanner
from afa.report import render_html
from afa.tools import map_attack

CASE = "examples/sample-case"
PWSH = shutil.which("pwsh") or shutil.which("powershell")
COLLECTOR = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8")
LIVE = Path("collector/AfaLiveMemory.ps1").read_text(encoding="utf-8")
AT = "2026-05-02T10:00:00Z"


def region(base="0x900000", size=8192, protect="execute/read/write"):
    return {"base": base, "size": size, "type": "private", "protect": protect, "allocated_as": protect}


def thread(tid=77, start="0x900010"):
    return {"tid": tid, "start": start, "region": "0x900000", "size": 8192, "type": "private", "protect": "execute/read/write", "executable": True}


def proc(pid=10, name="plain.exe", path="C:\\Tools\\plain.exe", regions=(), odd=(), **kw):
    return {"pid": pid, "name": name, "path": path, "created": "2026-05-02T09:00:00Z", "complete": True, "exec_regions": len(regions),
            "exec_bytes": sum(r["size"] for r in regions), "exec_writable": len(regions), "regions": list(regions), "odd_threads": list(odd),
            "threads_listed": 4, "threads_read": 4, "threads_refused": 0, "threads_not_reached": 0, **kw}


def host(procs=(), modules=(), holders=(), sysmon=(), **kw):
    return Evidence(host_name="H", sysmon=list(sysmon), live_memory={
        "read_at": AT, "processes_listed": len(procs), "processes_read": len(procs), "processes": list(procs), "modules": list(modules),
        "not_read": [], "lsass": {"pid": 700, "state": "read", "holders": list(holders)}, **kw})


def s8(**kw):
    return {"event_id": 8, "ts": "2026-05-02T09:30:00Z", "source_image": "C:\\Temp\\a.exe", "target_image": "C:\\Tools\\plain.exe", "target_pid": "10",
            "new_thread_id": "77", "start_address": "0x0000000000900010", "detail": "CreateRemoteThread: a.exe -> plain.exe", **kw}


def shown(ev):
    return [(i["kind"], i["level"]) for i in live_memory(ev)["items"]]




def test_executable_memory_and_odd_threads_are_leads_and_map_to_nothing():
    ev = host([proc(regions=[region()]), proc(pid=11, regions=[region()], odd=[thread()])])
    r = live_memory(ev)
    assert shown(ev) == [(CODE, "lead"), (CODE, "lead")]
    assert r["items"][0]["pid"] == 11 and all(i["needs"] and i["evidence"] for i in r["items"])      # the thread first
    assert not map_attack(ev)["techniques"]


def test_memory_of_a_program_that_compiles_code_is_ordinary_but_a_thread_there_is_not():
    clr = {"path": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll", "on_disk": True, "pids": [10, 11]}
    ev = host([proc(regions=[region()]), proc(pid=11, regions=[region()], odd=[thread()])], [clr])
    r = live_memory(ev)
    assert [i["pid"] for i in r["items"]] == [11] and ".NET" in r["items"][0]["caveat"]
    assert [e["engine"] for e in r["engines"]] == [".NET", ".NET"]


def test_a_finding_needs_sysmons_record_of_that_very_thread():
    target = proc(regions=[region()], odd=[thread()])
    ev = host([target], sysmon=[s8()])
    i = live_memory(ev)["items"][0]
    assert (i["level"], i["technique"], i["ts"]) == ("finding", "T1055", "2026-05-02T09:30:00Z")
    t = next(t for t in map_attack(ev)["techniques"] if t["id"] == "T1055")
    assert t["first_seen"] == "2026-05-02T09:30:00Z" and any("thread 77" in e for e in t["evidence"])
    # a start in the region is enough, and so is the number when Sysmon gave no address
    assert shown(host([target], sysmon=[s8(start_address="")])) == [(CODE, "finding")]
    assert shown(host([target], sysmon=[s8(new_thread_id="")])) == [(CODE, "finding")]


@pytest.mark.parametrize("change", [
    {"new_thread_id": "78", "start_address": "0x7ff900000000"},                   # another thread of the same process
    {"start_address": "0x7ff900000000"},                                          # the number given out again
    {"ts": "2026-05-02T11:00:00Z"},                                               # after the memory was read
    {"target_pid": "12"}, {"target_image": "C:\\Tools\\other.exe"},                # another process
    {"ts": "2026-05-02T08:00:00Z"}, {"ts": ""},                                   # before this process started, or undated
])
def test_a_remote_thread_that_is_not_this_one_leaves_a_lead(change):
    assert shown(host([proc(regions=[region()], odd=[thread()])], sysmon=[s8(**change)])) == [(CODE, "lead")]


def test_lsass_and_the_kernel_hold_handles_to_lsass_themselves():
    own = [{"pid": 700, "count": 5, "access": ["0x1478"], "name": "lsass.exe", "path": ""}, {"pid": 4, "count": 7, "access": ["0x1fffff"], "name": "System", "path": ""}]
    r = live_memory(host([proc()], holders=own))
    assert not r["items"] and all(h["usual"] for h in r["holders"])


def test_a_finding_covers_only_the_thread_sysmon_recorded():
    r = live_memory(host([proc(regions=[region()], odd=[thread(), {**thread(tid=99, start="0xa00000"), "region": "0xa00000"}])], sysmon=[s8()]))
    finding, lead = r["items"]
    assert finding["level"] == "finding" and "has 1 thread(s)" in finding["statement"] and not any("thread 99" in e for e in finding["evidence"])
    assert lead["level"] == "lead" and "thread 99" in lead["evidence"][0]


def test_a_thread_whose_memory_cannot_run_now_is_still_a_lead():
    r = live_memory(host([proc(odd=[{**thread(), "executable": False}])]))
    assert r["items"][0]["level"] == "lead" and "cannot run at the moment" in r["items"][0]["statement"]


def test_an_engine_counts_only_from_a_program_folder_and_what_it_covers_is_said():
    fake = {"path": "C:\\Windows\\Temp2\\clr.dll", "on_disk": True, "pids": [10]}
    assert shown(host([proc(regions=[region()])], [fake])) == [(CODE, "lead")]
    r = live_memory(host([proc(regions=[region()])], [{**fake, "path": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll"}]))
    assert not r["items"] and "apart from 1 process(es) with an engine" in r["quiet"]


def test_one_program_running_many_times_is_one_lead():
    r = live_memory(host([proc(pid=i, regions=[region()]) for i in range(10, 40)]))
    assert r["count"] == 1 and "and 25 more have 30 region(s)" in r["items"][0]["statement"]


@pytest.mark.parametrize("damage", [
    {"processes": [proc(odd=["x"]), "y", 3]}, {"modules": [{"path": "C:\\Users\\Public\\a.dll", "pids": 10}, None]}, {"processes": {"pid": 1}},
    {"lsass": []}, {"lsass": {"state": "read", "holders": {"pid": 9, "access": "0x1010"}}}, {"not_read": "x"}, {"modules": 7}])
def test_a_damaged_file_never_stops_the_analysis(damage):
    ev = host([proc()])
    ev.live_memory.update(damage)
    r = live_memory(ev)
    assert r["present"] and isinstance(map_attack(ev)["techniques"], list)
    if "holders" in str(damage):
        assert shown(ev) == [(LSASS, "lead")]
    if damage.get("processes") and isinstance(damage["processes"], list):
        assert "3 damaged row(s)" in r["note"]


def test_files_from_folders_users_can_write_to():
    dll = {"path": "C:\\Users\\Public\\x.dll", "on_disk": True, "pids": [10]}
    assert shown(host([proc()], [dll])) == [("program file from a folder users can write to", "lead")]
    # an application that lives there loads its own files, and Defender's folder is not users'
    assert not shown(host([proc(path="C:\\Users\\Public\\app.exe")], [dll]))
    assert not shown(host([proc()], [{**dll, "path": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MpOAV.dll"}]))
    assert shown(host([proc()], [{**dll, "path": "C:\\Tools\\gone.dll", "on_disk": False}])) == [("mapped file no longer on disk", "lead")]


@pytest.mark.parametrize("name, path, access, lead", [
    ("csrss.exe", "C:\\Windows\\System32\\csrss.exe", ["0x1fffff"], False),
    ("MsMpEng.exe", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe", ["0x1410"], False),
    ("agent.exe", "C:\\Program Files\\Agent\\agent.exe", ["0x1000", "0x400"], False),      # cannot read memory
    ("agent.exe", "C:\\Program Files\\Agent\\agent.exe", ["0x1000", "0x1410"], True),
    ("csrss.exe", "C:\\Users\\Public\\csrss.exe", ["0x1010"], True),                       # the name alone excuses nothing
    ("csrss.exe", "D:\\x\\windows\\system32\\csrss.exe", ["0x1010"], True),
    ("rundll32.exe", "C:\\Windows\\System32\\rundll32.exe", ["0x1010"], True),
    ("unknown", "", ["0x1010"], True),
    ("agent.exe", "C:\\Program Files\\Agent\\agent.exe", ["0x80"], True),                 # a child of LSASS is a copy of it
    ("agent.exe", "C:\\Program Files\\Agent\\agent.exe", ["0x40"], True),
])
def test_handles_to_lsass(name, path, access, lead):
    ev = host(holders=[{"pid": 900, "count": len(access), "access": access, "name": name, "path": path}])
    assert shown(ev) == ([(LSASS, "lead")] if lead else [])
    assert not map_attack(ev)["techniques"]


class TestWhatItCannotSay:
    def test_a_host_that_was_not_asked(self):
        r = live_memory(Evidence(host_name="H"))
        assert not r["present"] and "not a clean result" in r["note"] and not r["quiet"]

    @pytest.mark.parametrize("state, words", [("skipped", "off unless"), ("denied", "asked for and did not run (denied: blocked by the antivirus)")])
    def test_a_run_that_was_skipped_or_blocked(self, state, words):
        ev = Evidence(host_name="H", coverage={"sources": [{"source": "live memory", "state": state, "detail": "blocked by the antivirus"}]})
        assert words in live_memory(ev)["note"] and "not a clean result" in live_memory(ev)["note"]

    def test_a_quiet_host_says_what_was_read_and_names_what_refused(self):
        ev = host([proc()], not_read=[{"pid": 5, "name": "shield.exe", "state": "denied"}, {"pid": 6, "name": "late.exe", "state": "time"},
                                      {"pid": 7, "name": "over.exe", "state": "gone"}], processes_listed=4)
        r = live_memory(ev)
        assert not r["items"] and "In what was read of 1 process(es)" in r["quiet"] and "No other process held a handle" in r["quiet"]
        assert "1 refused: shield.exe (5)" in r["note"] and "1 not reached in the time given: late.exe (6)" in r["note"] and "over.exe" not in r["note"]

    def test_a_handle_table_that_was_not_read_is_never_quiet(self):
        r = live_memory(host([proc()], lsass={"pid": 700, "state": "denied", "detail": "withheld", "holders": []}))
        assert "LSASS" not in r["quiet"] and "Handles to LSASS were not all listed (denied: withheld)" in r["note"]


    def test_threads_that_could_not_be_listed_or_named_are_said(self):
        note = live_memory(host([proc(threads_listed=None), proc(pid=11, threads_unmapped=2, modules_unnamed=1)]))["note"]
        assert "1 process(es) were read only in part" in note and "plain.exe (10)" in note
        assert "2 thread(s) started in memory that had been freed" in note and "1 mapped program file(s) have no name" in note


def test_the_host_clock_is_corrected_in_both_records():
    ev = corrected_evidence(host([proc()], sysmon=[s8()]), {"measured": True, "applied_seconds": 3600})
    assert ev.live_memory["read_at"] == "2026-05-02T09:00:00Z" and ev.live_memory["processes"][0]["created"] == "2026-05-02T08:00:00Z"
    assert ev.sysmon[0]["ts"] == "2026-05-02T08:30:00Z"


class TestAcrossTheTool:
    def test_the_case_says_where_it_ran_and_where_the_same_program_looks_the_same(self):
        case = open_case(CASE)
        r = case_live_memory(case)
        assert r["read_on"] == ["WEB-01"] and r["not_read_on"] == ["DB-02", "DC-01"] and r["count"] == 2 and r["items"][0]["package"]
        one = case.evidence["WEB-01"].live_memory
        case.evidence["DB-02"].live_memory = one
        assert case_live_memory(case)["items"][0]["also_on"]
        # the same file name in another folder is not the same program
        case.evidence["DB-02"].live_memory = json.loads(json.dumps(one).replace("Users\\\\Public", "Program Files\\\\Agent"))
        assert not any(i["also_on"] for i in case_live_memory(case)["items"])
        a = CaseOfflinePlanner().investigate("Which hosts have executable memory that no file explains?", case)
        assert [c.name for c in a.tool_calls] == ["case_live_memory"] and "Lead only on WEB-01" in a.text and "powershell.exe (2104) on WEB-01 (.NET)" in a.text and "DC-01: The live memory tier did not run" in a.text

    def test_a_mapped_file_is_found_by_the_sweep(self):
        hits = [h for h in case_find_indicator(open_case(CASE), "clr.dll")["items"] if h["artifact"] == "live_memory.json"]
        assert hits and "powershell.exe (2104)" in hits[0]["what"]

    def test_question_console_and_report(self, tmp_path):
        ev, _ = load_package(f"{CASE}/web-01")
        a = OfflinePlanner().investigate("What does the live memory show?", ev)
        assert [c.name for c in a.tool_calls] == ["live_memory"] and "Lead only: svchost.exe (3320)" in a.text and "What this cannot show" in a.text
        page = render_html([a], ev)
        assert "<h2>Memory</h2>" in page and "From Volatility" not in page
        assert "<h2>Memory</h2>" not in render_html([a], load_package(f"{CASE}/dc-01")[0])
        m = TestClient(create_app({"packages": CASE})).get("/api/host/WEB-01").json()["memory"]
        assert m["live"]["present"] and not m["image"]["present"]

    def test_volatility_output_reaches_the_report_and_the_console(self, tmp_path):
        vol = tmp_path / "malfind.json"
        vol.write_text(json.dumps([{"PID": 3320, "Process": "svchost.exe", "Start VPN": 2031616, "End VPN": 2097151, "Protection": "PAGE_EXECUTE_READWRITE"}]))
        out = tmp_path / "r.html"
        ok = CliRunner().invoke(app, ["report", "--package", f"{CASE}/web-01", "--vol", str(vol), "--out", str(out)])
        assert ok.exit_code == 0, ok.output
        assert "In the memory image, from Volatility 3" in out.read_text() and "malfind.json row 1" in out.read_text()
        assert CliRunner().invoke(app, ["report", "--vol", str(vol), "--out", str(out)]).exit_code == 1
        assert CliRunner().invoke(app, ["gui", "--packages", CASE, "--vol", str(vol)]).exit_code == 1
        from afa.memory import load
        m = TestClient(create_app({"package": f"{CASE}/web-01", "memory": load([vol])})).get("/api/case").json()["memory"]
        assert m["image"]["present"] and m["image"]["items"]


class TestTheCollector:
    def test_no_right_to_read_or_change_memory_is_ever_asked_for(self):
        code = "\n".join(x.split("#")[0] for x in LIVE.splitlines())
        opened = re.findall(r"::Open(Process|Thread)\(\[uint32\](0x[0-9a-fA-F]+)", code)
        assert sorted(set(opened)) == [("Process", "0x1000"), ("Process", "0x400"), ("Thread", "0x40")]
        assert len(opened) == len(re.findall(r"::Open(?:Process|Thread)\(", code))
        for call in ("ReadProcessMemory", "WriteProcessMemory", "VirtualAlloc", "VirtualProtect", "CreateRemoteThread", "DuplicateHandle",
                     "MiniDump", "SuspendThread", "NtReadVirtualMemory", "DebugActiveProcess", "Add-Type"):
            assert call not in code

    def test_off_unless_asked_and_its_text_travels_so_old_script_blocks_are_known(self):
        assert "[int]$LiveMemorySeconds = 0" in COLLECTOR and "if ($LiveMemorySeconds -le 0) { Add-Source 'live memory' 'running processes' 'skipped'" in COLLECTOR
        assert '`n$LiveMemoryCode`n$ProcessMemoryCode`n$SweepCheckCode`n$MemoryCaptureCode"' in COLLECTOR and "live_memory_sha256" in COLLECTOR and "live_memory_seconds = $LiveMemorySeconds" in COLLECTOR

    @pytest.mark.skipif(not PWSH, reason="PowerShell is not installed")
    def test_against_a_stand_in_for_windows(self, tmp_path):
        out = tmp_path / "live.json"
        r = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-File", "tests/live_memory_functions.ps1", "-OutFile", str(out)], capture_output=True, text=True, timeout=180)
        assert r.returncode == 0 and "FAIL" not in r.stdout, f"{r.stdout}\n{r.stderr}"
        # what the collector writes is what the analyzer reads
        shown_ = live_memory(Evidence(host_name="H", live_memory=json.loads(out.read_text(encoding="utf-8-sig"))))
        assert {(i["kind"], i["pid"]) for i in shown_["items"]} == {(CODE, 1000), (LSASS, 1100)} | {
            (i["kind"], i["pid"]) for i in shown_["items"] if i["kind"] == "mapped file no longer on disk"}
