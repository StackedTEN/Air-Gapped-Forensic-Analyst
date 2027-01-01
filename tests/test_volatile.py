"""v2.15: what a reboot erases: lists that disagree, drivers, programs without their file, and the facts beside them."""

import re
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from afa.case_tools import case_find_indicator, case_volatile
from afa.clock import corrected_evidence
from afa.correlate import open_case
from afa.gui import create_app
from afa.loader import Evidence
from afa.package import load_package
from afa.providers import CaseOfflinePlanner, OfflinePlanner
from afa.report import render_html
from afa.tools import map_attack
from afa.volatile import DRIVER, GONE, PIPE, PROCESS, REPLACED, THREAD, WMI, volatile_state

CASE = "examples/sample-case"
COLLECTOR = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8")
T = "2026-05-02T09:00:00Z"
D = "C:\\Windows\\System32\\drivers\\"


def driver(path=D + "disk.sys", **kw):
    return {"base": "0xfffff80012340000", "raw": path, "path": path, "on_disk": True, "signature": "Valid", "signer": "CN=Microsoft Windows", "microsoft": True, **kw}


def host(lists=None, drivers=None, files=(), **kw):
    whole = {"processes_listed": 90, "threads_listed": 1200, "asked_up_to": 40000, "complete": True, "control_asked": 100, "control_answered": 100, "refused_threads": 0, "threads_not_listed_for": 0, "wmi_compared": True, "threads_found": 0, "processes": [], "threads": [], "not_in_wmi": []}
    return Evidence(host_name="H", volatile={"lists": {**whole, **(lists or {})}, "drivers": [driver()] if drivers is None else drivers, "program_files": list(files), "udp": [], "neighbors": [], "pipes": [], "smb_sessions": [],
                                             "smb_open_files": [], "logon_sessions": [], "program_files_checked": 80, "program_files_skipped": 0, "read_order": [{"what": "TCP connections", "at": T}], **kw})


def kinds(ev):
    r = volatile_state(ev)
    assert all(i["level"] == "lead" and not i["technique"] and i["needs"] for i in r["items"]) and not map_attack(ev)["techniques"]
    return [i["kind"] for i in r["items"]]


class TestLeads:
    @pytest.mark.parametrize("ev, kind, words", [
        (host({"processes": [{"pid": 300, "path": "C:\\Users\\Public\\h.exe", "refused": False}]}), PROCESS, "in none of the lists"),
        (host({"processes": [{"pid": 300, "path": "", "refused": True}]}), PROCESS, "Its path is not known"),
        (host({"threads": [{"tid": 600, "pid": 100, "process": "a"}, {"tid": 604, "pid": 100, "process": "a"}]}), THREAD, "2 thread(s) of a (100)"),
        (host({"not_in_wmi": [{"pid": 104, "name": "b"}]}), WMI, "WMI does not name it"),
        (host(files=[{"pid": 5, "name": "x.exe", "path": "C:\\Users\\Public\\x.exe", "created": T, "state": "gone"}]), GONE, "is not on disk any more"),
        (host(files=[{"pid": 5, "name": "x.exe", "path": "C:\\A\\x.exe", "created": T, "state": "replaced", "file_created": "2026-05-02T10:00:00Z"}]), REPLACED, "made after it started"),
        (host(drivers=[driver("C:\\Windows\\System32\\drivers\\evil.sys", on_disk=False, signature="")]), DRIVER, "its file is not on disk"),
        (host(drivers=[driver(signature="NotSigned")]), DRIVER, "its signature is NotSigned"), (host(drivers=[driver("C:\\Users\\Public\\rw.sys")]), DRIVER, "users can write"),
        (host(drivers=[driver("", raw="", on_disk=None)]), DRIVER, "gives no file name"), (host(pipes=["lsass", "PSEXESVC-WEB-01-4-stdin"]), PIPE, "PSEXESVC")])
    def test_each_one(self, ev, kind, words):
        assert kinds(ev) == [kind] and words in volatile_state(ev)["items"][0]["statement"]

    def test_everyday_twins_are_quiet(self):
        ev = host(drivers=[driver(), driver(D + "storahci.sys"), driver(D + "dump_storahci.sys", on_disk=False, signature=""), driver(D + "dump_diskdump.sys", on_disk=False, signature="")], pipes=["lsass", "spoolss"])
        r = volatile_state(ev)
        assert kinds(ev) == [] and "Each of the 80 running programs" in r["quiet"] and "dump_storahci.sys" in r["quiet"] and "2 copies that Windows keeps" in r["quiet"] and "agree with what answered" in r["quiet"]

    @pytest.mark.parametrize("path", [D + "dump_rootkit.sys", "C:\\Users\\Public\\dump_diskdump.sys", "C:\\Windows\\System32\\dump_disk.sys"])
    def test_a_driver_only_named_like_a_crash_copy(self, path):
        assert kinds(host(drivers=[driver(), driver(path, on_disk=False, signature="")])) == [DRIVER]
        assert kinds(host(drivers=[driver("C:\\Users\\Public\\dump_x.sys")])) == [DRIVER]


class TestWhatItCannotSay:
    def test_an_older_package_is_never_clean(self):
        r = volatile_state(Evidence(host_name="H"))
        assert not r["present"] and "not a clean result" in r["note"] and not r["quiet"]

    def test_a_list_that_was_not_finished(self):
        r = volatile_state(host({"complete": False}))
        assert "up to 40,000, which is not all of them" in r["note"] and "agree" not in r["quiet"]
        ev = host()
        ev.volatile["lists"] = None
        assert "were not compared" in volatile_state(ev)["note"] and "agree" not in volatile_state(ev)["quiet"]

    def test_drivers_that_were_not_read_or_not_checked(self):
        assert "was not read" in volatile_state(host(drivers=[]))["note"] and "loaded drivers has its file" not in volatile_state(host(drivers=[]))["quiet"]
        r = volatile_state(host(drivers=[driver("", base="0x0", raw="", on_disk=None)]))
        assert "withheld the address and name of 1" in r["note"] and not r["items"] and "loaded drivers has its file" not in r["quiet"]
        assert "signature of 1 driver(s) was not checked" in volatile_state(host(drivers=[driver(signature="not reached")]))["note"]

    @pytest.mark.parametrize("lists, words", [({"control_answered": 3}, "Only 3 of 100"), ({"refused_threads": 2}, "2 thread number(s)"), ({"processes": "x"}, "damaged"), ({"processes_listed": 0}, "asked for up to 40,000")])
    def test_agreement_is_said_only_when_asking_worked(self, lists, words):
        r = volatile_state(host(lists))
        assert "agree" not in r["quiet"] and words in r["note"]

    def test_what_could_not_be_judged_is_counted(self):
        ev = host({"wmi_compared": False, "threads_not_listed_for": 2}, files=[{"pid": 5, "name": "x.exe", "path": "C:\\A\\x.exe", "state": "not known"}], drivers=[driver("", raw="\\Device\\HarddiskVolume3\\x.sys", on_disk=None)])
        ev.volatile["program_files_skipped"] = 3
        ev.volatile["logon_sessions"] = [{"user": "\\", "logon_type": "3"}]
        r = volatile_state(ev)
        assert not r["items"] and all(w in r["note"] for w in ("not known for 4 running", "a form that was not understood", "WMI's list of processes was not whole", "threads of 2 process(es)", "1 logon session(s) have no account name")) and "running programs" not in r["quiet"]
        assert "At least 1 thread(s)" in volatile_state(host({"threads": [{"tid": 1, "pid": 5}], "threads_found": 900}))["items"][0]["statement"]

    def test_a_hidden_process_can_be_swept(self):
        from afa.case_tools import rows_of
        ev = host({"processes": [{"pid": 300, "path": "C:\\Users\\Public\\ghost.exe"}]})
        assert any(r.get("path", "").endswith("ghost.exe") for r in rows_of("volatile", ev))

    def test_the_kernel_can_lie_is_on_every_answer(self):
        assert any("can lie to every list" in x for x in volatile_state(host())["limits"])

    @pytest.mark.parametrize("damage", [{"lists": 3}, {"drivers": "x"}, {"drivers": [1, {}]}, {"pipes": 5}, {"pipes": [None, 4]}, {"program_files": {"pid": 1}}, {"logon_sessions": [{"user": None}]}, {"read_order": 7}, {"lists": {"processes": [{"pid": "x"}], "threads": [{}]}}])
    def test_damage_stops_nothing(self, damage):
        ev = host()
        ev.volatile.update(damage)
        assert volatile_state(ev)["present"]


class TestAcrossTheTool:
    def test_question_report_console_case_and_sweep(self):
        ev, _ = load_package(f"{CASE}/web-01")
        a = OfflinePlanner().investigate("Are there hidden processes or loaded drivers that stand out?", ev)
        assert [c.name for c in a.tool_calls] == ["volatile_state"] and "Limitations" in a.text and "rootkit" not in a.text
        assert "Volatile data (lost at reboot)" in render_html([a], ev) and "Volatile data (lost at reboot)" not in render_html([a], load_package(f"{CASE}/dc-01")[0])
        case = open_case(CASE)
        r = case_volatile(case)
        assert r["read_on"] == ["WEB-01"] and "DC-01" in r["not_read_on"]
        q = CaseOfflinePlanner().investigate("What would be lost in a reboot?", case)
        assert [c.name for c in q.tool_calls] == ["case_volatile"] and "DC-01" in q.text
        hits = case_find_indicator(case, "192.0.2.12")["items"]
        assert any(h["artifact"] == "volatile.json" for h in hits)
        assert TestClient(create_app({"packages": CASE})).get("/api/host/WEB-01").json()["memory"]["volatile"]["present"]

    def test_the_times_follow_the_clock(self):
        ev = corrected_evidence(host(files=[{"pid": 5, "created": T, "file_created": T, "state": "replaced"}]), {"measured": True, "applied_seconds": 3600})
        assert ev.volatile["program_files"][0]["file_created"] == ev.volatile["read_order"][0]["at"] == "2026-05-02T08:00:00Z"


class TestTheCollector:
    def test_it_only_asks(self):
        part = COLLECTOR[COLLECTOR.index("function Get-NativeListApi"):COLLECTOR.index("function Get-LoadedDrivers")]
        assert sorted(set(re.findall(r"::Open(Process|Thread)\(\[uint32\](0x[0-9a-fA-F]+)", part))) == [("Process", "0x1000"), ("Thread", "0x800")]
        assert set(re.findall(r"n = '(\w+)'; r = ", part)) == {"OpenProcess", "OpenThread", "CloseHandle", "GetExitCodeProcess", "GetExitCodeThread", "GetProcessTimes", "GetThreadTimes", "GetProcessIdOfThread", "QueryFullProcessImageNameW", "EnumDeviceDrivers", "GetDeviceDriverFileNameW"}

    def test_what_goes_first_is_read_first(self):
        order = [COLLECTOR.index(x) for x in ("Get-NetTCPConnection -ErrorAction", "$volatile.lists = Compare-ProcessLists", "# ---- the live memory tier (v2.11), only when", "# ---- event logs: each event ID", "$fileScan = Read-FileScan $scanRoots")]
        assert order == sorted(order)

    @pytest.mark.skipif(not (shutil.which("pwsh") or shutil.which("powershell")), reason="PowerShell is not installed")
    def test_the_stand_in_checks_exist(self):
        assert Path("tests/collector_functions.ps1").read_text(encoding="utf-8").count("Check 'v2.15 ") >= 6
