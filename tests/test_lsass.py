"""v2.15: was LSASS dumped? One answer from every source, its harmless twins, and never a bare no."""

import json

import pytest
from fastapi.testclient import TestClient

from afa.case_tools import case_lsass
from afa.clock import corrected_evidence
from afa.correlate import open_case
from afa.gui import create_app
from afa.loader import Evidence
from afa.lsass import COMMAND, CRASH, DUMPED, FILE, MADE, NAMED, OPENED, READ, RULE, SETTING, SIGNS, STOPPED, UNSEEN, lsass_dump
from afa.package import load_package
from afa.providers import CaseOfflinePlanner, OfflinePlanner
from afa.report import render_html
from afa.sysmon import process_injection
from afa.tools import map_attack

CASE = "examples/sample-case"
LSASS = "C:\\Windows\\System32\\lsass.exe"
EVIL, T = "C:\\Users\\Public\\x.exe", "2026-05-02T10:00:00Z"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
KERNEL = "{0CCE921F-69AE-11D9-BED3-505054503030}"


def signed(path, status="Valid", microsoft=True, signer="O=Microsoft Corporation"):
    return {"path": path, "on_disk": True, "signature": status, "microsoft": microsoft, "signer": signer}


def opened(path=EVIL, access="0x1010", ts=T, trace="C:\\Windows\\System32\\ntdll.dll+9d", **kw):
    return {"event_id": 10, "ts": ts, "source_image": path, "target_image": LSASS, "granted_access": access, "call_trace": trace, "detail": f"ProcessAccess: {path} -> lsass.exe", **kw}


def wrote(path, ts=T, by=EVIL, eid=11):
    return {"event_id": eid, "ts": ts, "image": by, "target_filename": path, "detail": "file"}


def dump(path="D:\\temp\\report.docx", lsass=True, **kw):
    return {"path": path, "size": 52428800, "created": T, "modified": T, "sha256": "A" * 64, "kind": "process dump", "written": "2026-05-02T09:59:00Z", "modules": 90, "lsass": lsass,
            "first_module": LSASS if lsass else "C:\\Tools\\app.exe", "note": "", **kw}


def ev(sysmon=(), events=(), dumps=(), readers=(), guard=None, search=None, **kw):
    cov = {"sysmon_present": True, "audit_policy": [{"guid": KERNEL, "setting": "Success", "value": "1"}], "sources": [{"source": "file scan", "state": "read"}],
           "lsass_guard": {"settings": [], "asr_rules": [{"id": RULE, "action": "1"}], "security_services_running": [], "readers": list(readers), **(guard or {})}}
    return Evidence(host_name="H", coverage=cov, sysmon=list(sysmon), events=[{**BLANK, **x} for x in events],
                    file_scan={"dumps": {"candidates": 9, "opened": 9, "not_reached": 0, "failed": 0, "kept_elsewhere": 0, "found": list(dumps), **(search or {})}},
                    **{"journal": {"journal": {"records": 5}}, **kw})


BLANK = dict.fromkeys(("ts", "channel", "computer", "user", "process", "parent_process", "cmdline", "dst_ip", "detail", "src_ip", "src_host", "logon_type", "target_info", "properties", "status", "provider", "target_file"), "")


def answer(e):
    r = lsass_dump(e)
    return r["answer"], [(i["kind"], i["level"]) for i in r["items"]]


def techniques(e):
    return [t["id"] for t in map_attack(e)["techniques"]]


class TestTheFourAnswers:
    def test_a_dump_on_disk_whatever_it_is_called(self):
        e = ev(dumps=[dump()])
        assert answer(e) == (DUMPED, [(FILE, "finding")]) and techniques(e) == ["T1003.001"]
        i = lsass_dump(e)["items"][0]
        assert "report.docx" in i["statement"] and "SHA-256" in i["evidence"][0] and "Secure it" in i["caveat"] and "not copied into the package" in i["caveat"]

    def test_a_file_time_never_dates_it(self):
        t = map_attack(ev(dumps=[dump(written="")]))["techniques"][0]
        assert t["first_seen"] == ""
        assert map_attack(ev(dumps=[dump()]))["techniques"][0]["first_seen"] == "2026-05-02T09:59:00Z"        # its own header does

    def test_a_dump_that_is_gone(self):
        e = ev([opened(), wrote("C:\\Users\\Public\\debug.dmp"), wrote("C:\\Users\\Public\\debug.dmp", "2026-05-02T10:04:00Z", eid=23)])
        a, items = answer(e)
        assert a == DUMPED and (MADE, "finding") in items and sum(k == MADE for k, _ in items) == 1
        j = {"journal": {"records": 9, "dumps": [{"ts": "2026-05-02T10:03:00Z", "path": "C:\\Users\\Public\\lsass.dmp", "what": "deleted", "source": "raw/UsnJrnl_C.bin, USN 9"}]}}
        assert answer(ev([opened()], journal=j))[0] == DUMPED

    def test_memory_was_read(self):
        a, items = answer(ev([opened()]))
        assert (a, items) == (READ, [(OPENED, "finding")]) and "Whether its memory was copied is not recorded" in lsass_dump(ev([opened()]))["text"]

    def test_signs_only(self):
        for e, kind in ((ev([wrote("C:\\Temp\\lsass.dmp")]), NAMED), (ev(events=[asr()]), STOPPED),
                        (ev(guard={"settings": [{"key": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit\\lsass.exe", "values": {"ReportingMode": "2", "LocalDumpFolder": "C:\\Temp"}}]}), SETTING),
                        (ev(guard={"settings": [{"key": "HKLM\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps\\lsass.exe", "values": {"DumpType": "2"}}]}), SETTING),
                        (ev(events=[{"event_id": 1000, "ts": T, "channel": "Application", "process": "lsass.exe", "detail": "LSASS crashed"}]), CRASH)):
            assert answer(e) == (SIGNS, [(kind, "lead")]) and techniques(e) == [], kind

    def test_a_command_shows_the_attempt(self):
        cmd = {"event_id": 4688, "ts": T, "cmdline": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 612 C:\\Users\\Public\\a.dmp full", "user": "jdoe", "process": "rundll32.exe"}
        e = ev(events=[cmd], processes=[{"pid": 612, "name": "lsass.exe", "path": LSASS}])
        assert answer(e) == (SIGNS, [(COMMAND, "finding")]) and "612, is LSASS's" in lsass_dump(e)["items"][0]["statement"]
        e.sysmon = [wrote("C:\\Users\\Public\\a.dmp", "2026-05-02T10:00:03Z", "C:\\Windows\\System32\\rundll32.exe")]
        assert answer(e)[0] == DUMPED

    def test_nothing_seen_is_never_a_no(self):
        r = lsass_dump(Evidence(host_name="H"))
        assert r["answer"] == UNSEEN and "not proof that it was not" in r["text"] and len(r["missing"]) >= 5 and not r["accounts_at_risk"]
        r = lsass_dump(ev([opened("C:\\Windows\\System32\\csrss.exe", "0x1fffff")], readers=[signed("C:\\Windows\\System32\\csrss.exe")]))
        assert r["answer"] == UNSEEN and r["missing"] == [] and "not proof that it was not" in r["text"] and any("sent straight out" in x for x in r["limits"])


def asr(prog=EVIL, eid=1121, rule=RULE.upper()):
    return {"event_id": eid, "ts": T, "channel": DEFENDER, "target_info": rule, "properties": f"Rule={rule}; Program={prog}; Path={LSASS}", "detail": f"rule {prog}"}


class TestTwins:
    def test_a_dump_of_another_program(self):
        e = ev(dumps=[dump("C:\\Users\\it\\AppData\\Local\\Temp\\app.DMP", lsass=False)])
        r = lsass_dump(e)
        assert r["answer"] == UNSEEN and not r["items"] and r["other_dumps"][0]["of"] == "C:\\Tools\\app.exe" and techniques(e) == []

    def test_a_dump_that_does_not_say_whose_it_is(self):
        r = lsass_dump(ev(dumps=[dump("C:\\Windows\\MEMORY.DMP", lsass=None, kind="system memory")]))
        assert r["answer"] == UNSEEN and "C:\\Windows\\MEMORY.DMP" in r["text"]

    def test_a_dump_windows_made_after_a_crash(self):
        e = ev(dumps=[dump("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\CrashDumps\\lsass.exe.612.dmp")])
        assert answer(e) == (DUMPED, [(FILE, "lead")]) and techniques(e) == []

    @pytest.mark.parametrize("path, reader, trace, level", [
        ("C:\\Windows\\System32\\svchost.exe", signed("C:\\Windows\\System32\\svchost.exe"), "", None),
        ("C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", signed("C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"), "", None),
        ("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe", signed("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe", microsoft=False, signer="CN=Microsoft Windows Publisher, O=Microsoft Corporation"), "", None),
        # the name, the folder and the signature: each one missing makes it a lead or more
        ("C:\\Windows\\System32\\svchost.exe", None, "", "lead"),
        ("C:\\Windows\\System32\\svchost.exe", signed("C:\\Windows\\System32\\svchost.exe", "NotSigned", False, ""), "", "finding"),
        ("C:\\Windows\\Temp\\svchost.exe", None, "", "finding"),
        ("C:\\Windows\\System32\\Taskmgr.exe", signed("C:\\Windows\\System32\\Taskmgr.exe"), "", "lead"),
        ("C:\\Program Files\\Sensor\\sensor.exe", signed("C:\\Program Files\\Sensor\\sensor.exe", microsoft=False, signer="O=Example Security"), "", "lead"),
        ("C:\\Users\\it\\AppData\\Local\\Chat\\chat.exe", signed("C:\\Users\\it\\AppData\\Local\\Chat\\chat.exe", microsoft=False, signer="O=Example Chat"), "", "lead"),
        # whoever it is, when the part of Windows that writes dumps is at work in it
        ("C:\\Windows\\System32\\Taskmgr.exe", signed("C:\\Windows\\System32\\Taskmgr.exe"), "C:\\Windows\\System32\\dbgcore.dll+1", "finding"),
        ("C:\\Windows\\System32\\svchost.exe", signed("C:\\Windows\\System32\\svchost.exe"), "UNKNOWN(00000195)", "lead"),
        # updaters, agents and Windows' own crash reporter
        ("C:\\Program Files (x86)\\Google\\Temp\\GUM1.tmp\\GoogleUpdate.exe", None, "", "lead"), ("C:\\Users\\it\\AppData\\Local\\Google\\Update\\1.3\\GoogleUpdate.exe", None, "", "lead"),
        ("C:\\Program Files\\Zabbix Agent\\agent.exe", signed("C:\\Program Files\\Zabbix Agent\\agent.exe", "NotSigned", False, ""), "", "lead"),
        ("C:\\Program Files\\A\\a.exe", signed("C:\\Program Files\\A\\a.exe", "UnknownError", False, ""), "", "lead"),
        ("C:\\Program Files\\A\\a.exe", signed("C:\\Program Files\\A\\a.exe", "HashMismatch", False, ""), "", "finding"),
        ("C:\\ProgramData\\u\\u.exe", signed("C:\\ProgramData\\u\\u.exe", "NotSigned", False, ""), "", "finding"),
        ("C:\\Windows\\System32\\WerFault.exe", signed("C:\\Windows\\System32\\WerFault.exe"), "C:\\Windows\\System32\\dbgcore.dll+1", "lead")])
    def test_who_opened_it(self, path, reader, trace, level):
        e = ev([opened(path, trace=trace)], readers=[reader] if reader else [])
        assert answer(e) == ((UNSEEN, []) if level is None else (READ, [(OPENED, level)]))
        assert ("T1003.001" in techniques(e)) == (level == "finding")
        assert bool(process_injection(e)["lsass_access"]) == (level == "finding")
        if level is None:
            assert lsass_dump(e)["ordinary"][0]["path"] == path and any(o["id"] == "T1003.001" for o in map_attack(e)["ordinary"])

    def test_a_dump_of_another_program_by_one_that_also_opened_lsass(self):
        task, edr = "C:\\Windows\\System32\\Taskmgr.exe", "C:\\Program Files\\EDR\\s.exe"
        chrome = "C:\\Users\\it\\AppData\\Local\\Temp\\chrome.DMP"
        for rows, disk in (([opened(task, "0x1410"), wrote(chrome, by=task)], [dump(chrome, lsass=False)]), ([opened(task, "0x1410"), wrote(chrome, by=task)], []), ([opened(edr), wrote("C:\\ProgramData\\EDR\\crash.dmp", by=edr)], [])):
            e = ev(rows, dumps=disk, readers=[signed(task), signed(edr, microsoft=False, signer="O=EDR")])
            assert answer(e) == (READ, [(OPENED, "lead")]) and "T1003.001" not in techniques(e)
        # and even a program that is a finding, when the file says whose dump it is
        assert answer(ev([opened(), wrote(chrome)], dumps=[dump(chrome, lsass=False)]))[0] == READ

    def test_a_crash_of_lsass(self):
        wer, out = "C:\\Windows\\System32\\WerFault.exe", "C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\CrashDumps\\lsass.exe.612.dmp"
        e = ev([opened(wer, "0x1fffff", trace="C:\\Windows\\System32\\dbgcore.dll+1"), wrote(out, by=wer)], readers=[signed(wer)])
        assert answer(e)[0] == DUMPED and {level for _, level in answer(e)[1]} == {"lead"} and techniques(e) == []

    def test_a_dump_only_the_journal_shows(self):
        j = {"journal": {"records": 9, "dumps": [{"ts": "2026-05-02T10:00:05Z", "path": "C:\\Users\\Public\\debug.dmp", "what": "deleted", "source": "USN 9"}]}}
        r = lsass_dump(ev([opened()], journal=j))
        assert r["answer"] == READ and any(i["kind"] == NAMED and "debug.dmp" in i["statement"] for i in r["items"]) and "No dump was found" not in r["text"]

    def test_the_first_record_dates_it(self):
        t = map_attack(ev([opened(ts="2026-05-02T12:00:00Z"), opened(ts="2026-05-01T08:00:00Z")]))["techniques"]
        assert [x["first_seen"] for x in t if x["id"] == "T1003.001"] == ["2026-05-01T08:00:00Z"]

    def test_a_lead_is_not_shown_as_ordinary(self):
        path = "C:\\Windows\\System32\\svchost.exe"
        assert not any(o["id"] == "T1003.001" for o in map_attack(ev([opened(path, trace="UNKNOWN(1)")], readers=[signed(path)]))["ordinary"])

    def test_defenders_own_detection(self):
        assert answer(ev(events=[{"event_id": 1116, "ts": T, "channel": DEFENDER, "target_info": "Behavior:Win32/LsassDump.A", "detail": "x"}])) == (SIGNS, [(STOPPED, "lead")])

    def test_a_flag_that_does_nothing(self):
        key = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\lsass.exe"
        assert answer(ev(guard={"settings": [{"key": key, "values": {"GlobalFlag": "0", "AuditLevel": "8"}}]})) == (UNSEEN, []) and answer(ev(guard={"settings": [{"key": key, "values": {"GlobalFlag": "512"}}]}))[0] == SIGNS

    def test_asking_for_less_than_reading_is_nothing(self):
        assert answer(ev([opened(access="0x1000")])) == (UNSEEN, [])

    def test_windows_own_audit(self):
        row = {"event_id": 4656, "ts": T, "channel": "Security", "target_info": "\\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe", "properties": f"AccessMask=0x1010; Program={EVIL}", "status": "granted", "detail": "x"}
        assert answer(ev(events=[row]))[0] == READ
        assert answer(ev(events=[{**row, "status": "refused"}])) == (SIGNS, [(STOPPED, "lead")]) and answer(ev(events=[{**row, "target_info": "C:\\Windows\\explorer.exe"}]))[0] == UNSEEN

    def test_the_rule_of_another_kind_and_the_usual_reader_it_noted(self):
        svchost = "C:\\Windows\\System32\\svchost.exe"
        assert answer(ev(events=[asr(rule="d4f940ab-401b-4efc-aadc-ad5f3c50688a")])) == (UNSEEN, [])
        assert answer(ev(events=[asr(svchost, 1122)], readers=[signed(svchost)])) == (UNSEEN, [])

    def test_the_same_numbers_from_other_programs_are_nothing(self):
        rows = [{"event_id": n, "ts": T, "channel": "Application", "process": "other.exe", "detail": "x"} for n in (1000, 1001, 3000)] + [{"event_id": 12, "ts": T, "channel": "System", "provider": "Microsoft-Windows-Kernel-General", "detail": "x"}]
        r = lsass_dump(ev(events=rows))
        assert not r["items"] and not any("Windows started LSASS as a protected" in p for p in r["protection"])

    def test_a_handle_open_at_collection_is_never_a_finding(self):
        live = {"lsass": {"holders": [{"pid": 9, "name": "x.exe", "path": EVIL, "access": ["0x1010"]}, {"pid": 5, "name": "csrss.exe", "path": "C:\\Windows\\System32\\csrss.exe", "access": ["0x1fffff"]}]}}
        e = ev(live_memory=live)
        assert answer(e) == (READ, [(OPENED, "lead")]) and "T1003.001" not in techniques(e)


class TestWhatWasMissing:
    @pytest.mark.parametrize("change, words", [
        ({"sysmon_present": False}, "Sysmon did not run"), ({}, "recorded no event 10"), ({"audit_policy": [{"guid": KERNEL, "setting": "No Auditing", "value": "0"}]}, "was off at collection"),
        ({"audit_policy": []}, "is not known"), ({"lsass_guard": {}}, "was not collected"), ({"lsass_guard": {"asr_rules": [{"id": RULE, "action": "0"}]}}, "rule against credential theft from LSASS was not on"),
        ({"audit_policy": [{"guid": KERNEL, "setting": "Failure", "value": "2"}]}, "only refused requests"), ({"events": [{"log": "Security", "event_id": 4663, "state": "denied"}]}, "event 4663 (denied)"),
        ({"events": [{"log": "Security", "event_id": 4656, "complete": False, "complete_since": T, "first_of_combination": 3, "repeats_not_kept": 5}]}, "Not every record was kept")])
    def test_each_gap_is_named(self, change, words):
        e = ev()
        e.coverage.update(change)
        assert words in " ".join(lsass_dump(e)["missing"])

    def test_the_search_for_dumps(self):
        assert "7 not reached" in " ".join(lsass_dump(ev(search={"not_reached": 7}))["missing"])
        e = ev()
        e.file_scan = {}
        assert "No search for dump files was made" in " ".join(lsass_dump(e)["missing"])
        assert "could not be read" in " ".join(lsass_dump(ev(search={"places_refused": ["C:\\Windows: denied"]}))["missing"]) and "was cleared" in " ".join(lsass_dump(ev(events=[{"event_id": 1102, "channel": "Security", "ts": T}]))["missing"])
        assert "no event 10 for LSASS" in " ".join(lsass_dump(ev([{**opened(), "target_image": "C:\\a.exe"}]))["missing"])
        assert "no change journal" in " ".join(lsass_dump(ev(journal={}))["missing"])

    def test_protection_says_what_was_possible(self):
        g = {"settings": [{"key": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "values": {"RunAsPPL": "1"}}, {"key": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", "values": {"UseLogonCredential": "1"}}], "security_services_running": [1]}
        r = lsass_dump(ev(guard=g, events=[{"event_id": 12, "ts": T, "channel": "System", "provider": "Microsoft-Windows-Wininit", "detail": "x"}]))
        say = " ".join(r["protection"])
        assert "started LSASS as a protected process" in say and "Credential Guard was running" in say and "clear text" in say and r["answer"] == UNSEEN

    @pytest.mark.parametrize("damage", [{"file_scan": {"dumps": 7}}, {"file_scan": {"dumps": {"found": ["x", {"path": 5}, {}]}}}, {"coverage": {"lsass_guard": [1], "audit_policy": 3}}, {"coverage": {"lsass_guard": {"settings": [1, {"key": None, "values": 3}], "readers": "x", "asr_rules": [None]}}},
                                        {"live_memory": {"lsass": {"holders": [{"access": 5}, 3]}}}, {"journal": {"journal": {"dumps": [{"ts": None}]}}}, {"sysmon": [{"event_id": 10, "target_image": LSASS, "granted_access": None}, {"event_id": "11"}]},
                                        {"events": [{"event_id": 4656, "target_info": LSASS, "properties": None}, {"event_id": 1121, "channel": None}]}])
    def test_damage_stops_nothing(self, damage):
        e = ev()
        for k, v in damage.items():
            setattr(e, k, v)
        assert lsass_dump(e)["answer"] in (DUMPED, READ, SIGNS, UNSEEN)

    def test_a_program_name_made_to_stall(self):
        import time
        began = time.monotonic()
        lsass_dump(ev([opened("C:\\" + "lsass" * 20000 + ".exe", trace="UNKNOWN(" * 20000), wrote("C:\\" + "lsass." * 20000)], [asr("a;" * 50000)]))
        assert time.monotonic() - began < 5


class TestAccountsAtRisk:
    LOGONS = [{"event_id": 4624, "ts": "2026-05-02T08:00:00Z", "user": "admin1", "logon_type": "10", "detail": "logon"}, {"event_id": 4624, "ts": "2026-05-02T09:00:00Z", "user": "web_user", "logon_type": "3", "detail": "logon"},
              {"event_id": 4624, "ts": "2026-05-02T11:00:00Z", "user": "late", "logon_type": "2", "detail": "logon"}, {"event_id": 4624, "ts": "2026-05-02T08:00:00Z", "user": "H$", "logon_type": "5", "detail": "logon"},
              {"event_id": 4624, "ts": "2026-04-28T08:00:00Z", "user": "before_boot", "logon_type": "2", "detail": "logon"}]

    def test_who_was_logged_on_then(self):
        r = lsass_dump(ev([opened()], self.LOGONS, services=[{"name": "sql", "state": "Running", "account": "CORP\\svc_sql"}, {"name": "x", "state": "Running", "account": "LocalSystem"}, {"name": "y", "state": "Stopped", "account": "CORP\\old"}],
                          host_meta={"boot_time": "2026-05-01T00:00:00Z"}))
        assert [a["account"] for a in r["accounts_at_risk"]] == ["admin1", "svc_sql"]          # not a network logon, not one after it, not one before the start

    def test_nobody_is_at_risk_without_a_dump_or_a_reader(self):
        assert not lsass_dump(ev(events=self.LOGONS))["accounts_at_risk"]


class TestAcrossTheTool:
    def test_question_report_console_and_case(self):
        e, _ = load_package(f"{CASE}/web-01")
        a = OfflinePlanner().investigate("Was LSASS dumped on this host?", e)
        assert [c.name for c in a.tool_calls] == ["lsass_dump"] and a.text.startswith("Memory was read.") and "What this cannot show" in a.text
        page = render_html([a], e)
        assert "Was LSASS dumped?" in page and "Reset them" in page and "What was missing here" in page
        case = open_case(CASE)
        r = case_lsass(case)
        assert [h["host"] for h in r["hosts"]][0] == "WEB-01" and {h["answer"] for h in r["hosts"][1:]} == {UNSEEN} and all(h["package"] for h in r["hosts"])
        q = CaseOfflinePlanner().investigate("Were credentials dumped on any host?", case)
        assert [c.name for c in q.tool_calls] == ["case_lsass"] and "DC-01" in q.text and "not proof that it was not" in q.text
        shown = TestClient(create_app({"packages": CASE})).get("/api/host/WEB-01").json()["lsass"]
        assert shown["answer"] == READ and shown["accounts_at_risk"]

    def test_an_account_used_elsewhere_afterwards(self):
        case = open_case(CASE)
        case.evidence["DC-01"].events.append({"event_id": 4624, "ts": "2026-05-02T12:00:00Z", "user": "jdoe", "logon_type": "3", "src_ip": "192.0.2.77", "detail": "logon", "computer": "DC-01"})
        used = case_lsass(case)["used_later"]
        assert any(u["account"] == "jdoe" and u["dumped_on"] == "WEB-01" and u["used_on"] == "DC-01" and u["from"] == "192.0.2.77" for u in used)

    @pytest.mark.parametrize("q", ["Which security packages are loaded into LSASS?", "Who held a handle to LSASS?", "Which account logged on last?"])
    def test_other_questions_stay_elsewhere(self, q):
        assert "lsass_dump" not in [c.name for c in OfflinePlanner().investigate(q, load_package(f"{CASE}/web-01")[0]).tool_calls]

    def test_the_boot_time_follows_the_clock_too(self):
        assert corrected_evidence(ev(host_meta={"boot_time": T}), {"measured": True, "applied_seconds": 3600}).host_meta["boot_time"] == "2026-05-02T09:00:00Z"

    def test_afterwards_counts_from_the_dump(self):
        r = lsass_dump(ev([opened("C:\\Program Files\\S\\s.exe", ts="2026-04-20T10:00:00Z")], dumps=[dump()], readers=[signed("C:\\Program Files\\S\\s.exe", microsoft=False, signer="O=S")]))
        assert r["when"] == ["2026-05-02T09:59:00Z"] and r["reset"]

    def test_the_times_follow_the_clock(self):
        e = corrected_evidence(ev(dumps=[dump()]), {"measured": True, "applied_seconds": 3600})
        assert e.file_scan["dumps"]["found"][0]["written"] == "2026-05-02T08:59:00Z" and json.dumps(lsass_dump(e))


def test_the_sample_case_shows_a_whole_answer_and_no_line_names_a_version():
    from pathlib import Path

    from afa.correlate import open_case
    for case in (open_case("examples/sample-case"), open_case("examples/sample-case", velociraptor="examples/sample-velociraptor")):
        for host, e in case.evidence.items():
            r = lsass_dump(e)
            assert r["protection"] and not [m for m in r["missing"] if m.startswith("How LSASS was protected") or "No search for dump" in m], host
            assert not [m for m in r["missing"] if "was not read whole" in m], host
    text = "".join(Path(f"afa/{n}.py").read_text(encoding="utf-8") for n in ("lsass", "lsa", "volatile", "journal", "livemem", "procmem"))
    assert "or later reads" not in text and "or later makes" not in text


def test_a_drive_that_nobody_read_stays_said(tmp_path):
    """A collection beside the package covers C: only, and the package could not read D:."""
    from afa.package import load_package
    e = load_package("examples/sample-case/db-02")[0]
    e.coverage["sources"] = [s for s in e.coverage["sources"] if s["source"] != "change journal"] + [{"source": "change journal", "location": d, "state": s, "detail": ""} for d, s in (("C:", "read"), ("D:", "denied"))]
    for drives, said in ((["C:"], True), (["C:", "D:"], False)):
        e.journal = {"journal": {"records": 5, "dumps": [], "drives": [{"drive": d} for d in drives]}}
        assert any("not read whole on every drive" in m for m in lsass_dump(e)["missing"]) is said, drives
