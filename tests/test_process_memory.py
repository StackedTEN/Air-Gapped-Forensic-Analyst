"""v2.13: reading process memory. What each check found, as findings and leads; never the memory itself."""

import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from afa.case_tools import case_find_indicator, case_process_memory, rows_of
from afa.clock import corrected_evidence
from afa.correlate import open_case
from afa.gui import create_app
from afa.loader import Evidence
from afa.lsa import lsa_packages
from afa.package import load_package
from afa.procmem import CODE, DATA, HIDDEN, IN_LSASS, OTHER, SLEEPS, UNLISTED, OWN, SHUT, START, process_memory
from afa.providers import CaseOfflinePlanner, OfflinePlanner
from afa.report import render_html
from afa.tools import map_attack

CASE = "examples/sample-case"

PWSH = shutil.which("pwsh") or shutil.which("powershell")
SCRIPT = Path("collector/AfaProcessMemory.ps1").read_text(encoding="utf-8")
COLLECTOR = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8")


class TestTheCollector:
    def test_it_can_only_ask_and_read(self):
        code = "\n".join(x.split("#")[0] for x in SCRIPT.splitlines())
        opened = re.findall(r"::Open(Process|Thread)\(\[uint32\](0x[0-9a-fA-F]+)", code)
        assert sorted(set(opened)) == [("Process", "0x1000"), ("Process", "0x410"), ("Thread", "0x40")]
        assert len(opened) == len(re.findall(r"::Open(?:Process|Thread)\(", code))
        assert set(re.findall(r"n = '(\w+)'; r = ", code)) == {
            "OpenProcess", "OpenThread", "CloseHandle", "VirtualQueryEx", "ReadProcessMemory", "QueryFullProcessImageNameW", "GetMappedFileNameW",
            "QueryWorkingSetEx", "EnumProcessModulesEx", "NtQueryInformationThread", "NtQueryInformationProcess", "GetProcessTimes"}
        assert "Add-Type" not in code and code.count("::ReadProcessMemory(") == 1      # one place reads, so every read is counted

    def test_lsass_is_read_under_its_own_rule_only(self):
        # the rule stands inside the one function that reads, and it is on for whatever may be LSASS
        body = SCRIPT[SCRIPT.index("function Read-Memory("):SCRIPT.index("function Get-AddressOwner(")]
        assert body.index("$c.code_only -and -not (Test-CodePage $m $address $n)") < body.index("::ReadProcessMemory(")
        assert "code_only = [bool]$isLsass; withheld" in SCRIPT and SCRIPT.count("LsaIso holds credentials for LSASS: its memory is never read") == 1
        # a cast without its own parentheses is passed on as the text "[bool]False", which counts as true
        assert not re.search(r"[, ]\[bool\]\$NoLsassRead", COLLECTOR.replace("no_lsass_read = [bool]$NoLsassRead", ""))
        assert "[switch]$NoLsassRead" in COLLECTOR and "no_lsass_read = [bool]$NoLsassRead" in COLLECTOR

    def test_off_unless_asked_and_only_beside_the_live_tier(self):
        assert "[int]$ProcessMemorySeconds = 0" in COLLECTOR and "if ($ProcessMemorySeconds -le 0) { Add-Source 'process memory' 'running processes' 'skipped'" in COLLECTOR
        assert "$ProcessMemorySeconds -gt 0 -and $LiveMemorySeconds -le 0) { throw" in COLLECTOR
        assert '`n$ProcessMemoryCode`n$SweepCheckCode`n$MemoryCaptureCode"' in COLLECTOR and "process_memory_sha256" in COLLECTOR and "process_memory_seconds = $ProcessMemorySeconds" in COLLECTOR

    @pytest.mark.skipif(not PWSH, reason="PowerShell is not installed")
    def test_against_a_stand_in_for_windows(self, tmp_path):
        out = tmp_path / "pm.json"
        r = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-File", "tests/process_memory_functions.ps1", "-OutFile", str(out)], capture_output=True, text=True, timeout=240)
        assert r.returncode == 0 and "FAIL" not in r.stdout, f"{r.stdout}\n{r.stderr}"
        # what the collector writes is what the analyzer reads
        ev = Evidence(host_name="H", process_memory=json.loads(out.read_text(encoding="utf-8-sig")))
        items = process_memory(ev)["items"]
        assert [(i["pid"], i["technique"]) for i in items if i["level"] == "finding"] == [(13, "T1055.012")]
        assert [t["id"] for t in map_attack(ev)["techniques"]] == ["T1055.012"]
        assert not [i for i in items if i["pid"] in (10, 16)]
        # what hides: a header in a page of its own, unreadable code, other content under a shared name, a file with no name
        ev = Evidence(host_name="H", process_memory=json.loads(Path(f"{out}.2").read_text(encoding="utf-8-sig")))
        r = process_memory(ev)
        by = {(i["pid"], i["kind"]): i["level"] for i in r["items"]}
        assert by[(34, OWN)] == "finding" and by[(36, OWN)] == "lead" and by[(31, SHUT)] == "lead" and by[(32, CODE)] == "lead" and by[(35, OTHER)] == "lead"
        hidden = next(i for i in r["items"] if i["kind"] == HIDDEN)
        assert "app.exe (30)" in hidden["statement"] and "app.exe (37)" in hidden["statement"] and "header at 0x500000" in " ".join(hidden["evidence"])
        assert "1 refused: csrss.exe (5)" in r["note"] and "matched its files" not in r["quiet"] and "started like" not in r["quiet"]
        # LSASS, from its code and file headers
        ev = Evidence(host_name="H", process_memory=json.loads(Path(f"{out}.3").read_text(encoding="utf-8-sig")))
        r = process_memory(ev)
        kinds = {i["kind"] for i in r["items"]}
        assert r["lsass_read"] and {CODE, HIDDEN, IN_LSASS, START} <= kinds and "1 of its threads start outside" in next(i["statement"] for i in r["items"] if i["kind"] == IN_LSASS)
        assert "sha256" not in json.dumps(ev.process_memory).replace('"sha256": ""', "") and "never its data" in r["note"]


AT = "2026-05-02T10:00:00Z"
W = "C:\\Windows\\System32\\"


def run(rva=0x1100, length=5, function="NtOpenProcess", into=""):
    return {"rva": hex(rva), "address": hex(0x7FF900000000 + rva), "length": length, "bytes": length, "function": function,
            "jumps_to": "0x7ff800001000" if into else "", "jumps_to_file": into}


def changed(path=W + "ntdll.dll", runs=(), threads=(), **kw):
    return {"path": path, "base": "0x7ff900000000", "main": False, "header": "same", "header_differs": [], "pages_changed": len(runs), "pages_compared": len(runs),
            "longest": max([r["length"] for r in runs] or [0]), "changes": len(runs), "described": len(runs), "windows_own": True, "runs": list(runs), "threads": list(threads), "runnable_data": [], "complete": True, "note": "", **kw}


def proc(pid=10, name="plain.exe", path="C:\\Tools\\plain.exe", **kw):
    return {"pid": pid, "name": name, "path": path, "created": "2026-05-02T09:00:00Z", "complete": True, "regions": [], "thread_starts": [], "changed": [], "files_loaded": 9,
            "files_compared": 9, "reads_refused": 0, "threads_unread": 0, "main": {"state": "its own file", "address": "0x400000", "holds": path, "starts_like": ""}, **kw}


def host(*procs, live=None, **kw):
    return Evidence(host_name="H", live_memory=live or {}, process_memory={
        "read_at": AT, "processes_listed": len(procs), "processes_read": len(procs), "processes": list(procs), "not_read": [], "files_not_compared": [],
        "totals": {"reads": 40, "bytes_read": 200000}, **kw})


def shown(ev):
    return [(i["kind"], i["level"], i["technique"]) for i in process_memory(ev)["items"]]


INSIDE = {"tid": 7, "start": "0x7ff900001110", "changed": 505, "of": 512}


class TestFindings:
    def test_another_program_in_the_place_of_its_own(self):
        ev = host(proc(main={"state": "not a program file", "address": "0x400000", "holds": "private memory", "starts_like": "program file"},
                       regions=[{"base": "0x400000", "size": 4096, "starts_like": "program file", "protect": "execute/read/write", "sha256": "a" * 64, "read": 4096}]))
        assert shown(ev) == [(OWN, "finding", "T1055.012")]                 # and the same memory is not told twice
        t = map_attack(ev)["techniques"]
        assert [x["id"] for x in t] == ["T1055.012"] and "process_memory.json" in t[0]["evidence"][0]

    def test_replaced_windows_code_with_a_thread_in_it(self):
        ev = host(proc(changed=[changed(runs=[run(length=1500)], threads=[INSIDE])]))
        assert shown(ev) == [(CODE, "finding", "T1055")] and [x["id"] for x in map_attack(ev)["techniques"]] == ["T1055"]

    def test_a_touched_header_byte_does_not_hide_it_and_another_file_is_not_it(self):
        f = changed(runs=[run(length=1500)], threads=[INSIDE], header="differs", header_differs=["other bytes"])
        assert (CODE, "finding", "T1055") in shown(host(proc(changed=[f])))
        assert not map_attack(host(proc(changed=[{**f, "header_differs": ["build stamp"]}])))["techniques"]

    def test_the_time_it_was_seen_never_dates_the_activity(self):
        ev = host(proc(changed=[changed(runs=[run(length=1500)], threads=[INSIDE])]))
        assert map_attack(ev)["techniques"][0]["first_seen"] == "" and "seen at " + AT in process_memory(ev)["items"][0]["evidence"][0]
        assert "When any of this was done is not known" in process_memory(ev)["note"]

    @pytest.mark.parametrize("f", [
        changed(runs=[run(length=1500)]),                                                                     # no thread starts there
        changed(path="C:\\Program Files\\Game\\game.dll", runs=[run(length=1500)], threads=[INSIDE]),          # a protector unpacks itself
        changed(path="C:\\Windows\\Temp\\x.dll", runs=[run(length=1500)], threads=[INSIDE]),
        changed(runs=[run(length=1500)], threads=[INSIDE], main=True),
        changed(path=W + "spool\\drivers\\x64\\3\\vendor.dll", runs=[run(length=1500)], threads=[INSIDE], windows_own=False),   # another maker's file in Windows' folder
        changed(runs=[run(length=1500)], threads=[INSIDE], windows_own=None),                                 # its signature was not checked
        changed(runs=[run(length=12)], threads=[{**INSIDE, "changed": 12}]),                                   # a hook on a function where a thread starts
    ])
    def test_anything_less_is_a_lead(self, f):
        ev = host(proc(changed=[f]))
        assert shown(ev) == [(CODE, "lead", "")] and not map_attack(ev)["techniques"]
        assert all(i["needs"] and i["caveat"] for i in process_memory(ev)["items"])

    def test_a_program_cleared_from_its_place_is_a_lead(self):
        assert shown(host(proc(main={"state": "not a program file", "address": "0x400000", "holds": "private memory", "starts_like": "other"}))) == [(OWN, "lead", "")]
        assert shown(host(proc(main={"state": "another file", "address": "0x400000", "holds": "C:\\Tools\\old.exe"}))) == [(OWN, "lead", "")]


class TestPatches:
    def test_a_security_products_hooks_are_listed_and_not_counted(self):
        shield = "C:\\Program Files\\Shield\\hook.dll"
        ev = host(*[proc(pid=i, changed=[changed(runs=[run(into=shield), run(0x1200, function="NtWriteVirtualMemory", into=shield)])]) for i in range(10, 50)])
        r = process_memory(ev)
        assert not r["items"] and r["patches"][0]["processes"] == 40 and r["patches"][0]["functions"] == ["NtOpenProcess", "NtWriteVirtualMemory"]
        assert "Patched the way security products do it" in r["note"] and "apart from the changes named above" in r["quiet"]

    @pytest.mark.parametrize("into", ["C:\\Users\\Public\\hook.dll", W + "ntdll.dll", "private memory", ""])
    def test_a_patch_to_anywhere_else_is_one_lead_for_all_processes(self, into):
        r = process_memory(host(*[proc(pid=i, changed=[changed(runs=[run(into=into)])]) for i in range(10, 30)]))
        assert r["count"] == 1 and "and 15 more" in r["items"][0]["statement"] and "NtOpenProcess" in r["items"][0]["statement"]

    def test_a_silenced_watcher_is_said_and_comes_first(self):
        r = process_memory(host(proc(changed=[changed(runs=[run()]), changed(path=W + "amsi.dll", runs=[run(length=6, function="AmsiScanBuffer")])])))
        assert "can silence the antimalware scan of scripts" in r["items"][0]["statement"] and r["items"][0]["level"] == "lead" and len(r["items"]) == 2

    @pytest.mark.parametrize("runs, more", [
        ([run(length=6, function="AmsiScanBuffer", into="C:\\Program Files\\Shield\\hook.dll")], {}),              # a watcher is never passed over
        ([run(length=200, into="C:\\Program Files\\Shield\\hook.dll")], {}),                                         # too long for a jump
        ([run(into="C:\\Program Files\\Shield\\hook.dll")], {"threads": [{**INSIDE, "changed": 5}]}),
        ([run(into="C:\\Program Files\\Shield\\hook.dll")], {"pages_changed": 90, "described": 64}),
    ])
    def test_what_is_more_than_a_products_jump_is_counted(self, runs, more):
        assert shown(host(proc(changed=[changed(runs=runs, **more)]))) == [(CODE, "lead", "")]

    def test_changes_that_were_not_all_described_are_never_called_patches(self):
        f = changed(runs=[run(into="C:\\Program Files\\Shield\\hook.dll")])
        assert shown(host(proc(changed=[{**f, "changes": 400}]))) == [(CODE, "lead", "")]


class TestDotNet:
    CLR = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll"

    def test_what_the_runtime_does_to_itself_everywhere_is_not_counted(self):
        f = changed(path=self.CLR, runs=[run(0x18E4E3, 63, ""), run(0x190838, 1, "")])
        live = {"modules": [{"path": self.CLR, "pids": [10, 11]}]}
        r = process_memory(host(proc(changed=[f]), proc(pid=11, changed=[f]), live=live))
        assert not r["items"] and r["runtime"][0]["processes"] == 2 and "Changed by .NET itself" in r["note"]
        # one process that differs from the rest stands out, and so does a lone one
        odd = changed(path=self.CLR, runs=[*f["runs"], run(0x5000, 6, "")])
        assert process_memory(host(proc(changed=[f]), proc(pid=11, changed=[odd]), live=live))["count"] == 2 and process_memory(host(proc(changed=[f])))["count"] == 1
        # the same foreign jump in two of them, or a change that not every one has, is no habit of .NET
        jump = changed(path=self.CLR, runs=[run(0x5000, 14, "", into="private memory")])
        assert process_memory(host(proc(changed=[jump]), proc(pid=11, changed=[jump]), live=live))["count"] == 1
        three = {"modules": [{"path": self.CLR, "pids": [10, 11, 12]}]}
        assert process_memory(host(proc(changed=[f]), proc(pid=11, changed=[f]), proc(pid=12), live=three))["count"] == 1
        # the name alone excuses nothing
        assert process_memory(host(*[proc(pid=i, changed=[{**f, "path": "C:\\Users\\Public\\clr.dll"}]) for i in (1, 2)]))["count"] == 1


class TestLeads:
    def test_a_program_in_memory_no_file_explains(self):
        region = {"base": "0x500000", "size": 65536, "protect": "execute/read", "starts_like": "program file, first mark erased", "sha256": "b" * 64, "read": 65536}
        thread = {"tid": 3, "start": "0x500010", "state": "read", "looks": "code", "reads_process_block": True}
        r = process_memory(host(proc(regions=[region], thread_starts=[thread])))
        assert [(i["kind"], i["level"]) for i in r["items"]] == [(HIDDEN, "lead"), (START, "lead")]
        assert "first mark erased; 1 thread(s) start in it" in r["items"][0]["statement"] and "b" * 64 in r["items"][0]["evidence"][0]
        clr = {"modules": [{"path": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll", "pids": [10]}]}
        assert ".NET" in process_memory(host(proc(regions=[region]), live=clr))["items"][0]["caveat"]
        assert not process_memory(host(proc(regions=[{**region, "starts_like": "other"}])))["items"]

    def test_a_stub_that_jumps_into_a_file_is_only_described(self):
        t = {"tid": 3, "start": "0x500010", "state": "read", "looks": "a jump", "jumps_to": "0x7ff1", "jumps_to_file": "C:\\Python\\libffi-8.dll", "reads_process_block": False}
        r = process_memory(host(proc(thread_starts=[t])))
        assert not r["items"] and "jump to C:\\Python\\libffi-8.dll" in r["starts"][0]["looks"]

    def test_another_file_than_the_one_on_disk_and_data_that_runs(self):
        r = process_memory(host(proc(changed=[changed(header="differs", header_differs=["build stamp"])]), proc(pid=11, changed=[changed(path="C:\\Tools\\p.exe", runnable_data=[{"section": "UPX0", "size": 9000}])])))
        assert [(i["kind"], i["level"]) for i in r["items"]] == [(OTHER, "lead"), (DATA, "lead")]


class TestWhatItCannotSay:
    def test_a_host_that_was_not_asked_is_never_clean(self):
        r = process_memory(Evidence(host_name="H"))
        assert not r["present"] and "not a clean result" in r["note"] and not r["quiet"]
        ev = Evidence(host_name="H", coverage={"sources": [{"source": "process memory", "state": "denied", "detail": "blocked by the antivirus"}]})
        assert "did not happen (denied: blocked by the antivirus)" in process_memory(ev)["note"]

    def test_a_quiet_host_says_what_was_read_and_what_was_not(self):
        ev = host(proc(), proc(pid=11, reads_refused=3), not_read=[{"pid": 5, "name": "shield.exe", "state": "denied"}, {"pid": 6, "name": "late.exe", "state": "time"}],
                  files_not_compared=[{"path": "\\\\srv\\x.dll", "why": "not on a local drive"}])
        r = process_memory(ev)
        assert not r["items"] and "the code that was compared matched its files on disk" in r["quiet"]
        for words in ("1 refused: shield.exe (5)", "1 not reached in the time given: late.exe (6)", "1 process(es) were read only in part", "not on a local drive", "LSASS was not read"):
            assert words in r["note"]

    @pytest.mark.parametrize("damage", [{"processes": [proc(changed=["x"], regions=7, thread_starts=None, main="?"), "y"]}, {"processes": {"pid": 1}}, {"totals": []}, {"not_read": "x"},
                                        {"files_not_compared": 7}, {"processes": [proc(changed=[{"runs": 3, "pages_changed": "x", "threads": "y"}])]},
                                        {"processes": [proc(pid=[1], regions=[{"starts_like": "program file", "base": "0x1", "size": 9}])]}])
    def test_a_damaged_file_never_stops_the_analysis(self, damage):
        ev = host(proc())
        ev.process_memory.update(damage)
        assert process_memory(ev)["present"] and isinstance(map_attack(ev)["techniques"], list) and isinstance(rows_of("process_memory", ev), list)

    def test_loaded_files_with_no_name_and_nothing_compared(self):
        r = process_memory(host(proc(files_unnamed=1)))
        assert "can give no name for" in r["items"][0]["statement"] and "matched its files" not in r["quiet"]
        r = process_memory(host(proc(files_compared=0, error="it broke")))
        assert "matched its files" not in r["quiet"] and "The read broke off in plain.exe (10): it broke" in r["note"]

    def test_a_damaged_row_takes_the_quiet_sentence_away(self):
        r = process_memory(host(proc(changed=["x"])))
        assert not r["quiet"] and "1 damaged row(s)" in r["note"]

    def test_many_regions_and_threads_do_not_stall(self):
        regions = [{"base": hex(0x10000 * i), "size": 4096, "starts_like": "program file"} for i in range(1, 6000)]
        starts = [{"tid": i, "start": hex(0x10000 * i + 8), "state": "read", "looks": "code"} for i in range(1, 6000)]
        began = time.monotonic()
        assert "5999 thread(s) start in it" in process_memory(host(proc(regions=regions, thread_starts=starts)))["items"][0]["statement"]
        assert time.monotonic() - began < 5

    def test_what_was_left_alone_ended_or_not_compared_is_all_named(self):
        files = [{"path": f"C:\\A{i}.dll", "why": "locked"} for i in range(9)] + [{"path": "C:\\Users\\Public\\evil.dll", "why": "locked"}]
        r = process_memory(host(proc(regions_total=9, regions_looked_at=4), files_not_compared=files, not_read=[
            {"pid": 5, "name": "LsaIso.exe", "state": "skipped"}, {"pid": 6, "name": "over.exe", "state": "gone"}]))
        assert "left alone on purpose: LsaIso.exe (5)" in r["note"] and "ended before they were read: over.exe (6)" in r["note"] and "C:\\Users\\Public\\evil.dll" in r["note"]
        assert len(r["files_not_compared"]) == 10 and "5 region(s) were not looked at" in r["quiet"]


def inside(**kw):
    return proc(pid=612, name="lsass.exe", path=W + "lsass.exe", code_only=True, listed_whole=True, regions_total=len(kw.get("regions", [])), regions_looked_at=len(kw.get("regions", [])), **kw)


def held(name, signature="Valid", microsoft=True, folder=W):
    return {"path": folder + name, "signature": signature, "signer": "O=Example" if not microsoft else "CN=Microsoft Windows", "microsoft": microsoft}


class TestTheLoadersList:
    def test_a_file_taken_off_the_list(self):
        loose = {"path": "C:\\Users\\Public\\x.dll", "base": "0x7ff900000000", "runnable": True}
        ev = host(proc(files_unlisted=[loose], list_read=True), proc(pid=11, files_unlisted=[{**loose, "path": W + "en-US\\x.mui", "runnable": False}, {**loose, "path": W + "a.dll"}], list_read=True))
        r = process_memory(ev)
        assert shown(ev) == [(UNLISTED, "lead", "")] and "plain.exe (10)" in r["items"][0]["statement"] and "2 other mapped file(s)" in r["note"] and "own list of loaded files" not in r["quiet"]

    def test_an_agreeing_list_and_one_that_was_not_read(self):
        assert "own list of loaded files" in process_memory(host(proc(files_unlisted=[], list_read=True)))["quiet"]
        assert "own list of loaded files" not in process_memory(host(proc()))["quiet"]


class TestLsass:
    def test_a_clean_one_is_quiet_and_says_what_was_read(self):
        r = process_memory(host(proc(), inside(loaded_files=[held("lsasrv.dll")])))
        assert not r["items"] and r["lsass_read"] and "In the code of LSASS that was compared, nothing was changed," in r["quiet"] and "never its data" in r["note"]
        assert any("never a data page" in x and "hether credentials were taken does not show" in x for x in r["limits"]) and "LSASS was not read" not in r["note"] + " ".join(r["limits"])

    def test_in_part_is_never_said_as_all(self):
        r = process_memory(host({**inside(), "complete": False}))
        assert "Not all of it could be read" in r["quiet"] and "nothing was changed" not in r["quiet"]
        for part in ({"threads_unread": 3}, {"files_compared": 8}, {"left_out": [{"path": "C:\\gone.dll", "why": "not found"}], "complete": False}):
            r = process_memory(host({**inside(), **part}))
            assert "nothing was changed" not in r["quiet"], part
        assert "Not compared in LSASS: C:\\gone.dll (not found)" in r["note"]

    def test_a_lead_shared_with_another_process_is_not_quiet_here(self):
        hook = changed(runs=[run(into="C:\\ProgramData\\evil.dll")])
        r = process_memory(host(proc(changed=[hook]), inside(changed=[dict(hook)])))
        assert len(r["items"]) == 1 and "lsass.exe (612)" in r["items"][0]["statement"] and "LSASS" not in r["quiet"]

    def test_a_security_products_patch_is_named_not_hidden(self):
        r = process_memory(host(inside(changed=[changed(runs=[run(into="C:\\Program Files\\EDR\\h.dll")])])))
        assert not r["items"] and r["patches"] and "apart from the patches named above" in r["quiet"]

    def test_code_that_cannot_run_is_a_lead(self):
        ev = host(inside(changed=[changed(odd_protection=[{"section": ".text", "protect": "read/write", "size": 8192}])]))
        assert shown(ev) == [(SLEEPS, "lead", "")] and "LSASS" not in process_memory(ev)["quiet"]

    def test_a_list_that_is_not_whole_supports_no_absence(self):
        for part in ({"files_unnamed": 3}, {"listed_whole": False}, {"error": "it broke"}):
            ev = host({**inside(loaded_files=[held("lsasrv.dll")]), **part})
            ev.registry = [lsa("sso", microsoft=False)]
            r = lsa_packages(ev)
            assert "did not have" not in str(r["items"]) and "Every file" not in r["quiet"] and "not all of them" in r["note"], part

    def test_refused_is_not_clean(self):
        r = process_memory(host(proc(), not_read=[{"pid": 612, "name": "lsass.exe", "state": "denied"}]))
        assert not r["lsass_read"] and "LSASS was not read" in r["note"] and "1 refused: lsass.exe (612)" in r["note"] and "LSASS" not in r["quiet"]
        assert any("LSASS was not read" in x for x in r["limits"])

    def test_code_no_file_explains_is_a_lead_and_maps_to_nothing(self):
        ev = host(inside(regions=[{"base": "0x500000", "size": 4096, "type": "private", "protect": "execute/read/write", "starts_like": "other"}],
                         thread_starts=[{"tid": 9, "start": "0x500010", "state": "read", "looks": "code"}]))
        assert shown(ev) == [(IN_LSASS, "lead", "")] and not map_attack(ev)["techniques"]
        assert "1 of its threads start outside" in process_memory(ev)["items"][0]["statement"] and "LSASS" not in process_memory(ev)["quiet"]

    def test_replaced_code_with_a_thread_in_it_is_the_same_finding_as_elsewhere(self):
        assert shown(host(inside(changed=[changed(W + "lsasrv.dll", runs=[run(length=1500)], threads=[INSIDE])]))) == [(CODE, "finding", "T1055")]

    def test_its_own_program_not_loaded(self):
        assert shown(host({**inside(), "main": {"state": "not loaded"}})) == [(OWN, "lead", "")]

    def test_what_it_has_loaded_and_who_signed_it(self):
        ev = host(inside(loaded_files=[held("lsasrv.dll"), held("sso.dll", microsoft=False), held("odd.dll", "NotSigned", False, "C:\\ProgramData\\"), held("late.dll", "not reached", False)]))
        ev.registry = [lsa("sso", microsoft=False), lsa("gone", microsoft=False), lsa("lsasrv")]
        r = lsa_packages(ev)
        say = " ".join(i["statement"] for i in r["items"])
        assert len(r["items"]) == 3 and "C:\\ProgramData\\odd.dll loaded, whose signature is NotSigned. None of the lists" in say and "lsasrv" not in say and not r["quiet"]
        assert "LSASS has this file loaded" in str(r["items"]) and "did not have this file loaded" in str(r["items"]) and "The signature of 1 of them was not checked" in r["note"]
        assert not map_attack(ev)["techniques"] and any(x["what"] == "loaded into lsass.exe (612)" for x in rows_of("process_memory", ev))

    def test_loaded_files_without_the_lists(self):
        r = lsa_packages(host(inside(loaded_files=[held("lsasrv.dll")])))
        assert r["present"] and not r["items"] and "only what was loaded is judged" in r["note"] and r["quiet"] == "Every file LSASS had loaded is signed as part of Windows."

    @pytest.mark.parametrize("damage", [{"loaded_files": 7}, {"loaded_files": ["x", {"path": None}]}, {"thread_starts": 3}, {"regions": {"base": 1}}, {"pid": "x"}])
    def test_damage_stops_nothing(self, damage):
        ev = host({**inside(), **damage})
        assert process_memory(ev)["present"] and isinstance(lsa_packages(ev)["items"], list) and isinstance(rows_of("process_memory", ev), list)


class TestAcrossTheTool:
    def test_question_case_sweep_report_and_console(self):
        ev, _ = load_package(f"{CASE}/web-01")
        a = OfflinePlanner().investigate("Was code changed in memory?", ev)
        assert [c.name for c in a.tool_calls] == ["process_memory"] and "AmsiScanBuffer" in a.text and "What this cannot show" in a.text
        page = render_html([a], ev)
        assert "Code in process memory, compared with the files on disk" in page and "compared with the files on disk" not in render_html([a], load_package(f"{CASE}/dc-01")[0])
        case = open_case(CASE)
        r = case_process_memory(case)
        assert r["read_on"] == ["WEB-01"] and r["not_read_on"] == ["DB-02", "DC-01"] and all(i["package"] for i in r["items"])
        q = CaseOfflinePlanner().investigate("Which hosts have code that was changed in memory?", case)
        assert [c.name for c in q.tool_calls] == ["case_process_memory"] and "DC-01: Process memory was not read" in q.text
        assert any(h["artifact"] == "process_memory.json" for h in case_find_indicator(case, "amsi.dll")["items"])
        m = TestClient(create_app({"packages": CASE})).get("/api/host/WEB-01").json()["memory"]
        assert m["code"]["present"] and m["code"]["starts"] and m["code"]["lsass_read"] and len(m["lsa"]["files_loaded"]) == 4 and not m["lsa"]["items"]

    @pytest.mark.parametrize("question, tool", [
        ("Were files overwritten or encrypted?", "encryption_activity"), ("Was the event log overwritten?", "detect_antiforensics"),
        ("Were any functions hooked?", "process_memory"), ("Does the loaded code match the file on disk?", "process_memory"), ("Are any APIs hooked?", "process_memory"), ("Is the code in memory replaced?", "process_memory"), ("Is any process hollowed?", "process_memory")])
    def test_only_questions_about_code_go_here(self, question, tool):
        assert tool in [c.name for c in OfflinePlanner().investigate(question, load_package(f"{CASE}/dc-01")[0]).tool_calls]

    @pytest.mark.parametrize("question", ["Was the source code overwritten?", "Was the web server module patched last month?"])
    def test_other_code_is_another_question(self, question):
        assert "process_memory" not in [c.name for c in OfflinePlanner().investigate(question, load_package(f"{CASE}/web-01")[0]).tool_calls]

    def test_a_run_that_was_refused_and_the_lsa_packages_are_in_the_report(self):
        ev = Evidence(host_name="H", registry=[lsa("sso", microsoft=False)], coverage={"sources": [{"source": "process memory", "state": "denied", "detail": "blocked"}]})
        page = render_html([OfflinePlanner().investigate("What ran?", ev)], ev)
        assert "asked for and did not happen (denied: blocked)" in page and "Windows is told to load sso into LSASS" in page

    def test_the_host_clock_is_corrected(self):
        ev = corrected_evidence(host(proc()), {"measured": True, "applied_seconds": 3600})
        assert ev.process_memory["read_at"] == "2026-05-02T09:00:00Z"


def lsa(name, list_="Security Packages", path=None, signature="Valid", microsoft=True, signer="O=Microsoft Corporation"):
    return {"hive": "HKLM", "key": "SYSTEM\\CurrentControlSet\\Control\\Lsa", "value_name": list_, "value_data": name, "last_write": "", "category": "lsa",
            "path": W + name + ".dll" if path is None else path, "signature": signature, "signer": signer, "microsoft": microsoft}


class TestLsaPackages:
    def test_windows_own_packages_are_quiet(self):
        r = lsa_packages(Evidence(host_name="H", registry=[lsa("msv1_0"), lsa("scecli", "Notification Packages"), {"category": "lsa_setting", "value_name": "RunAsPPL", "value_data": "1"}]))
        assert r["present"] and not r["items"] and "All 2 packages are Windows' own" in r["quiet"] and "protected process (RunAsPPL = 1)" in r["note"]

    @pytest.mark.parametrize("row, words", [
        (lsa("filter", "Notification Packages", signature="NotSigned", microsoft=False, signer=""), "a password filter, which sees every new password, whose signature is NotSigned"),
        (lsa("sso", microsoft=False, signer="O=Contoso"), "signed by O=Contoso, not as part of Windows"),
        (lsa("gone", path="", signature="", signer=""), "whose file was not found"),
        (lsa("evil", path="C:\\Users\\Public\\evil.dll"), "from outside the Windows folder"),
    ])
    def test_any_other_is_a_lead_and_maps_to_nothing(self, row, words):
        ev = Evidence(host_name="H", registry=[lsa("msv1_0"), row])
        r = lsa_packages(ev)
        assert r["count"] == 1 and r["items"][0]["level"] == "lead" and words in r["items"][0]["statement"] and not r["quiet"] and not map_attack(ev)["techniques"]

    def test_the_worst_come_first_and_the_rest_are_counted(self):
        ev = Evidence(host_name="H", registry=[lsa(f"sso{i:02}", microsoft=False, signer="O=Contoso") for i in range(14)] + [lsa("zzevil", signature="NotSigned", microsoft=False, signer="")])
        text = OfflinePlanner().investigate("Which security packages are loaded into LSASS?", ev).text
        assert "zzevil into LSASS" in text.split("Lead only:")[1] and "Not shown here: 3 more lead(s)" in text

    def test_not_collected_is_not_clean(self):
        r = lsa_packages(Evidence(host_name="H"))
        assert not r["present"] and "nothing is said about them" in r["note"]
        a = OfflinePlanner().investigate("Which password filters are loaded into LSASS?", Evidence(host_name="H"))
        assert [c.name for c in a.tool_calls] == ["lsa_packages"]
