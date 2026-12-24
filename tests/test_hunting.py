"""v2.18: hunting without an indicator. Each rule, its everyday twin, and what it does not claim."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from afa.case_tools import case_hunt, gather_case_indicators
from afa.cli import app
from afa.correlate import open_case
from afa.gui import create_app
from afa.hunting import BYTES, COMMAND, FAILED, HOURS, SPREAD, TIMING, hunt_fleet, hunt_host
from afa.loader import Evidence
from afa.package import load_package
from afa.providers import CaseOfflinePlanner, OfflinePlanner
from afa.report import render_case_html, render_html
from afa.tools import map_attack

FLEET, CASE = "examples/sample-fleet", "examples/sample-case"
T0 = datetime(2026, 5, 2, tzinfo=timezone.utc)
UPD, EVIL = "C:\\Program Files\\Updater\\upd.exe", "C:\\ProgramData\\x\\x.exe"


def iso(seconds):
    return (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def net(times, image=UPD, ip="203.0.113.9", **kw):
    return [{"event_id": 3, "ts": iso(t), "image": image, "dest_ip": ip, "dest_port": "443", "initiated": "true", "detail": "x", **kw} for t in times]


def srum(hours, path=UPD):
    return [{"kind": "network", "ts": iso(3600 * h), "program": path.split("\\")[-1], "path": path, "bytes_sent": b, "bytes_received": 1} for h, b in hours.items()]


def failed(times, ip="192.0.2.50", user="a"):
    return [{"event_id": 4625, "ts": iso(t), "channel": "Security", "computer": "H", "user": user, "src_ip": ip, "detail": "failed"} for t in times]


def ran(cmd, t=0):
    return {"event_id": 4688, "ts": iso(t), "channel": "Security", "computer": "H", "cmdline": cmd, "process": "x.exe", "detail": cmd}


def host(name="H", role=3, **kw):
    return Evidence(host_name=name, host_meta={"domain_role": role}, coverage={"sysmon_present": bool(kw.get("sysmon")), "sources": [{"source": "srum", "state": "read" if kw.get("srum") else "absent"}], **kw.pop("coverage", {})}, **kw)


def kinds(r):
    assert all(i["level"] == "lead" and not i["technique"] and i["needs"] and i["evidence"] and i["caveat"] for i in r["items"])
    return [i["kind"] for i in r["items"]]


class TestTiming:
    def test_an_even_beat_is_a_lead_and_an_uneven_one_is_not(self):
        assert kinds(hunt_host(host(sysmon=net(range(0, 6000, 300))))) == [TIMING]
        jitter = [300 * n + (n * 37) % 60 for n in range(20)]
        assert kinds(hunt_host(host(sysmon=net(jitter)))) == [TIMING]
        people = [0, 20, 400, 410, 2000, 2030, 2100, 5000, 5400, 5410, 7000, 9000, 9010, 12000]
        assert kinds(hunt_host(host(sysmon=net(people)))) == []

    def test_inside_addresses_few_or_quick_connections_are_nothing(self):
        assert kinds(hunt_host(host(sysmon=net(range(0, 6000, 300), ip="10.0.0.5")))) == []
        assert kinds(hunt_host(host(sysmon=net(range(0, 3000, 300))))) == [] and kinds(hunt_host(host(sysmon=net(range(0, 60, 3))))) == []
        assert kinds(hunt_host(host(sysmon=net(range(0, 6000, 300), initiated="false")))) == []

    def test_one_missing_and_one_double_connection_do_not_hide_it(self):
        times = [t for t in range(0, 9000, 300) if t != 1500] + [601]
        assert kinds(hunt_host(host(sysmon=net(sorted(times))))) == [TIMING]

    def test_where_the_log_was_capped_only_the_whole_part_counts(self):
        # past the cap only the first record of each combination is kept: their rhythm means nothing
        cov = {"events": [{"log": "Microsoft-Windows-Sysmon/Operational", "event_id": 3, "complete": False, "complete_since": iso(5000), "first_of_combination": 9, "repeats_not_kept": 90}]}
        r = hunt_host(host(sysmon=net(range(0, 6000, 300)), coverage=cov))
        assert kinds(r) == [] and "complete only back to" in r["reach"][0]["text"]

    def test_names_asked_for(self):
        rows = [{"event_id": 22, "ts": iso(t), "image": EVIL, "query_name": "c2.example.net", "detail": "x"} for t in range(0, 6000, 300)]
        assert kinds(hunt_host(host(sysmon=rows))) == [TIMING] and "c2.example.net" in hunt_host(host(sysmon=rows))["items"][0]["statement"]

    def test_hourly_traffic_needs_a_second_sign(self):
        every = {h: 5000 for h in range(48)}
        assert kinds(hunt_host(host(srum=srum(every)))) == []
        assert kinds(hunt_host(host(srum=srum(every, EVIL)))) == [HOURS]
        assert kinds(hunt_host(host(srum=srum({**{h: 5000 for h in range(20)}, 47: 1}, EVIL)))) == []        # too few hours to judge

    def test_a_steady_beat_with_nothing_beside_it_comes_last(self):
        r = hunt_host(host(sysmon=net(range(0, 6000, 300)) + net(range(7, 6000, 300), image=EVIL), srum=srum({**{h: 1000 for h in range(48)}, 9: 9 << 30})))
        assert kinds(r) == [TIMING, BYTES, TIMING] and r["items"][0]["path"] == EVIL and r["items"][2]["path"] == UPD


class TestNumbers:
    def test_far_above_its_own_hours(self):
        r = hunt_host(host(srum=srum({**{h: 1 << 20 for h in range(48)}, 30: 5 << 30})))
        assert kinds(r) == [BYTES] and "5.0 GiB" in r["items"][0]["value"] and "usually 1.0 MiB" in r["items"][0]["own"]

    @pytest.mark.parametrize("hours", [{h: 1 << 20 for h in range(48)}, {**{h: 1000 for h in range(48)}, 5: 20 << 20}, {h: (100 << 20) * (1 + h % 5) for h in range(48)}])
    def test_ordinary_hours_are_nothing(self, hours):
        assert kinds(hunt_host(host(srum=srum(hours)))) == []

    def test_a_nightly_job_is_said_to_be_one(self):
        i = hunt_host(host(srum=srum({**{h: 1000 for h in range(96)}, **{h: 4 << 30 for h in (1, 25, 49, 73)}})))["items"][0]
        assert "same hour on 3 other day(s)" in i["caveat"]

    def test_failed_logons(self):
        r = hunt_host(host(events=failed(range(0, 900, 30)) + failed([5, 4000], "192.0.2.51")))
        assert kinds(r) == [FAILED] and "30 logons from 192.0.2.50" in r["items"][0]["statement"]
        assert kinds(hunt_host(host(events=failed(range(0, 90000, 3000))))) == []                       # thirty, over a day

    def test_far_more_than_its_peers(self):
        fleet = {f"S{n}": host(f"S{n}", srum=srum({**{h: 0 for h in range(48)}, 5: (6 << 30) if n == 2 else 3 << 20})) for n in range(6)}
        r = hunt_fleet(fleet)
        assert kinds(r) == [BYTES] and r["items"][0]["host"] == "S2" and "far more than its peers" in r["items"][0]["statement"] and "at most 3.0 MiB" in r["items"][0]["peers"]

    def test_too_few_peers_are_not_compared(self):
        fleet = {f"S{n}": host(f"S{n}", srum=srum({**{h: 0 for h in range(48)}, 5: (6 << 30) if n == 2 else 3 << 20})) for n in range(3)}
        r = hunt_fleet(fleet)
        assert kinds(r) == [BYTES] and "far more than its peers" not in r["items"][0]["statement"] and "too few to compare" in r["note"]


def logon(user, t, ltype="3", ip="192.0.2.9"):
    return {"event_id": 4624, "ts": iso(t), "channel": "Security", "computer": "H", "user": user, "logon_type": ltype, "src_ip": ip, "detail": f"logon {user}"}


class TestSpread:
    def test_one_account_on_many_hosts_within_an_hour(self):
        fleet = {f"S{n}": host(f"S{n}", events=[logon("svc_x", 86400 + 300 * n), logon("backup", 60 * n), logon("backup", 86400 * 2 + 60 * n), logon("SYSTEM", n), logon("H$", n), logon("slow", 7200 * n)]) for n in range(6)}
        r = hunt_fleet(fleet)
        assert kinds(r) == [SPREAD, SPREAD]
        assert [i["account"] for i in r["items"]] == ["svc_x", "backup"] and "on no other day" in r["items"][0]["caveat"] and "1 other day(s)" in r["items"][1]["caveat"]        # the habit comes second

    def test_a_console_logon_is_not_spread(self):
        assert kinds(hunt_fleet({f"S{n}": host(f"S{n}", events=[logon("admin", n, "2")]) for n in range(6)})) == []


class TestCommands:
    def test_once_on_one_host_and_the_telling_one_first(self):
        usual = [ran(f"C:\\Windows\\System32\\a{n % 4}.exe -k", n) for n in range(120)]
        r = hunt_host(host(events=usual + [ran("C:\\Windows\\System32\\ipconfig.exe /flushdns"), ran("C:\\Users\\Public\\r.exe -a 203.0.113.5")]))
        assert kinds(r) == [COMMAND, COMMAND] and "r.exe" in r["items"][0]["statement"] and "203.0.113.5" in r["items"][0]["statement"]

    def test_too_few_commands_say_nothing(self):
        r = hunt_host(host(events=[ran("whoami.exe"), ran("C:\\Users\\Public\\r.exe")]))
        assert not r["items"] and "too few to say" in r["note"] and not r["quiet"] and "not a clean result" in r["note"]

    def test_across_hosts_by_stackings_rule(self):
        fleet = {f"S{n}": host(f"S{n}", events=[ran(f"C:\\Program Files\\A\\a.exe --node S{n}"), ran("C:\\Windows\\System32\\b.exe")] + ([ran("C:\\Windows\\System32\\once.exe")] if n == 1 else []) + ([ran("C:\\Temp\\b.exe")] if n == 2 else [])) for n in range(6)}
        r = hunt_fleet(fleet)
        assert kinds(r) == [COMMAND, COMMAND] and "runs from <windows>\\system32\\b.exe" in r["items"][0]["statement"] and "1 of 6" in r["items"][1]["peers"]

    def test_a_host_whose_log_was_full_is_left_out_by_name(self):
        cov = {"events": [{"log": "Security", "event_id": 4688, "complete": False, "complete_since": iso(0), "first_of_combination": 9, "repeats_not_kept": 90}]}
        fleet = {f"S{n}": host(f"S{n}", events=[ran("a.exe")], coverage=cov if n == 5 else {}) for n in range(6)}
        r = hunt_fleet(fleet)
        assert "S5 (the log was too full" in r["note"] and next(g for g in r["groups"])["commands"] == ["S0", "S1", "S2", "S3", "S4"]


class TestWhatItCannotSay:
    def test_a_host_with_neither_source_is_a_gap(self):
        r = hunt_host(Evidence(host_name="H"))
        assert not r["items"] and not r["quiet"] and "gap, not a clean result" in r["note"] and "did not record enough" in r["note"]

    def test_a_quiet_host_with_enough_records(self):
        r = hunt_host(host(srum=srum({h: 1000 for h in range(48)})))
        assert r["quiet"] == "Nothing stood out in what was compared." and "No other host was compared" in r["note"] and "SRUM for 48 hours" in r["reach"][0]["text"]

    def test_a_case_names_who_the_quiet_sentence_covers(self):
        r = hunt_fleet({"A": host("A", srum=srum({h: 1000 for h in range(48)})), "B": host("B")})
        assert r["quiet"].endswith("That covers A only.")

    def test_the_same_packages_always_give_the_same_answer(self):
        ev = open_case(FLEET).evidence
        assert json.dumps(hunt_fleet(ev)) == json.dumps(hunt_fleet(dict(ev)))

    @pytest.mark.parametrize("damage", [{"sysmon": [{"event_id": 3, "ts": None, "dest_ip": None}]}, {"sysmon": net(range(0, 6000, 300), ts="never")}, {"srum": [{"kind": "network", "ts": "x", "bytes_sent": None}]}, {"events": [{"event_id": 4625, "ts": ""}, {"event_id": 4688, "cmdline": "\"" * 9}]},
                                        {"events": [{"event_id": 4624, "ts": "never", "user": "a", "logon_type": "3", "src_ip": None}, {"event_id": 4625, "ts": "never", "user": 5, "src_ip": 7}, {"event_id": 4688, "ts": 5, "cmdline": 77}]},
                                        {"sysmon": [{"event_id": 1, "ts": None, "image": 3, "command_line": 5}, {"event_id": 22, "ts": 1, "query_name": 5}]}, {"srum": [{"kind": "network", "ts": iso(0), "path": None, "bytes_sent": "many"}]}])
    def test_damage_stops_nothing(self, damage):
        assert hunt_host(host(**damage))["present"] and hunt_fleet({"A": host("A", **damage)})["present"]

    def test_a_big_host_is_quick(self):
        import time
        ev = host(sysmon=net([n * 7 for n in range(20000)]), events=[ran(f"C:\\a{n}.exe " + "x" * 200, n) for n in range(20000)] + failed([n % 86400 for n in range(20000)]))
        began = time.monotonic()
        r = hunt_host(ev)
        assert r["count"] > 20000 and len(r["items"]) == 102 and "more lead(s) of the kind 'command seen once'" in r["note"] and time.monotonic() - began < 30
        assert FAILED in kinds(r) and TIMING in kinds(r)         # one kind's flood never takes another's place

    def test_a_busy_hour_on_many_hosts_is_quick_and_small(self):
        import time
        import tracemalloc
        fleet = {f"S{n}": host(f"S{n}", events=[logon("svc", s) for s in range(0, 3000, 3)] + failed(range(500))) for n in range(10)}
        tracemalloc.start()
        began = time.monotonic()
        r = hunt_fleet(fleet)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        assert sorted(kinds(r)) == sorted([SPREAD, FAILED]) and time.monotonic() - began < 60 and peak < 200 << 20


class TestTheSampleFleet:
    def test_each_plant_before_its_twin(self):
        r = case_hunt(open_case(FLEET))
        say = [i["statement"] for i in r["items"]]

        def at(*words):
            return next(n for n, s in enumerate(say) if all(w in s for w in words))
        assert at("wpnhost.exe connected") < at("upd.exe connected") == len(say) - 1              # the updater's schedule is last
        assert at("svc_deploy logged onto 6 hosts") < at("svc_backup logged onto 8 hosts")
        assert at("inv.exe sent") < at("agent.exe sent") and "far more than its peers" in say[at("inv.exe sent")]
        assert at("C:\\Users\\Public\\r.bat") < at("ipconfig.exe /flushdns")
        assert "APP-16: neither Sysmon nor SRUM" in r["note"] and len(say) == 19

    def test_a_single_host_still_gets_its_own_history(self):
        ev, _ = load_package(f"{FLEET}/app-15")
        r = hunt_host(ev)
        assert {TIMING, BYTES, COMMAND} <= set(kinds(r)) and "No other host was compared" in r["note"]

    def test_it_changes_nothing_else(self):
        case = open_case(FLEET)
        before = json.dumps(case.campaign, default=str)
        r = case_hunt(case)
        assert json.dumps(case.campaign, default=str) == before and r["count"]
        assert "203.0.113.77" not in json.dumps(gather_case_indicators(case))                        # a lead never seeds the sweep
        assert not any("hunt" in json.dumps(map_attack(ev)["techniques"]) for ev in case.evidence.values())

    def test_question_command_report_and_console(self):
        case = open_case(FLEET)
        q = CaseOfflinePlanner().investigate("Does any program call out at a steady interval?", case)
        assert [c.name for c in q.tool_calls] == ["case_hunt"] and "wpnhost.exe" in q.text and "What this cannot show" in q.text
        ev, _ = load_package(f"{FLEET}/app-15")
        a = OfflinePlanner().investigate("Is anything beaconing on this host?", ev)
        assert [c.name for c in a.tool_calls] == ["hunt_host"] and "wpnhost.exe" in a.text
        assert "Hunting without an indicator" in render_html([a], ev) and "Hunting without an indicator" in render_case_html({**case.campaign, "hunt": case_hunt(case)})
        client = TestClient(create_app({"packages": FLEET}))
        assert client.get("/api/hunt").json()["count"] == case_hunt(case)["count"] and client.get("/api/host/APP-15").json()["hunt"]["count"]

    def test_the_command_line(self, tmp_path):
        run = CliRunner().invoke(app, ["hunt", "--packages", FLEET, "--out", str(tmp_path / "h.json"), "--host", "APP-15"])
        assert run.exit_code == 0 and "wpnhost.exe" in run.output and json.loads((tmp_path / "h.json").read_text())["items"]
        assert CliRunner().invoke(app, ["hunt", "--package", f"{FLEET}/app-15"]).exit_code == 0 and CliRunner().invoke(app, ["hunt"]).exit_code == 2

    @pytest.mark.parametrize("q", ["Hunt the fleet for these indicators", "What is rare on this fleet?", "Any anomalous process lineage?"])
    def test_other_questions_stay_elsewhere(self, q):
        assert "case_hunt" not in [c.name for c in CaseOfflinePlanner().investigate(q, open_case(CASE)).tool_calls]


def capped(eid, since, log="Security"):
    return {"events": [{"log": log, "event_id": eid, "complete": False, "complete_since": iso(since), "first_of_combination": 9, "repeats_not_kept": 90}]}


class TestWhatTheReviewFound:
    """Each of these hid something, or said more than the records show."""

    def test_a_spray_from_many_addresses_does_not_hide_itself(self):
        fleet = {f"S{n}": host(f"S{n}", events=[e for a in range(3) for e in failed(range(0, 900, 30), f"192.0.2.{a}")]) for n in range(6)}
        r = hunt_fleet(fleet)
        assert kinds(r) == [FAILED] * 3 and all(len(i["hosts"]) == 6 and "It tried 6 hosts" in i["statement"] and i["value"].startswith("180") for i in r["items"])        # one lead per address, not per host

    def test_a_slow_spray_over_many_accounts(self):
        slow = [e for n in range(12) for e in failed([7200 * n], user=f"user{n}")]
        r = hunt_host(host(events=slow))
        assert kinds(r) == [FAILED] and "12 different accounts" in r["items"][0]["statement"]
        assert not kinds(hunt_host(host(events=[e for n in range(12) for e in failed([7200 * n], user=f"user{n % 3}")])))

    def test_failed_logons_past_the_cap_are_a_minimum_and_the_host_is_no_peer(self):
        fleet = {f"S{n}": host(f"S{n}", events=failed(range(0, 900, 30)) if n == 0 else failed([5], f"192.0.2.{n}"), coverage=capped(4625, 600) if n in (0, 5) else {}) for n in range(7)}
        r = hunt_fleet(fleet)
        assert r["items"][0]["statement"].startswith("At least 30 logons") and r["items"][0]["peers"].startswith("5 other hosts") and "S5 (kept in full only back to" in r["note"]

    def test_commands_that_differ_only_in_numbers_are_one_lead(self):
        usual = [ran("C:\\Windows\\System32\\a.exe", n) for n in range(120)]
        noise = [ran(f"C:\\Windows\\System32\\conhost.exe 0xffff{n:04x} -h {n}", n) for n in range(300)]
        r = hunt_host(host(events=usual + noise + [ran("C:\\Windows\\System32\\x.exe 203.0.113.5"), ran("C:\\Windows\\System32\\x.exe 203.0.113.6")]))
        assert kinds(r) == [COMMAND] * 3 and "300 commands like this one" in r["items"][-1]["statement"] and "conhost" in r["items"][-1]["statement"]        # two addresses stay two leads
        r = hunt_host(host(events=usual + [ran("C:\\Windows\\System32\\a1.exe"), ran("C:\\Windows\\System32\\a2.exe")]))
        assert len(kinds(r)) == 2                                                                                                                        # two programs are two leads

    def test_one_hosts_leads_are_not_cut_for_anothers(self):
        many = [ran(f"C:\\Users\\Public\\p{'abcdefghij'[n % 10]}{'abcdefghij'[n // 10 % 10]}{'abcdefghij'[n // 100]}.exe") for n in range(400)]
        usual = [ran("C:\\Windows\\System32\\a.exe", n) for n in range(120)]
        r = hunt_fleet({"A": host("A", events=many), "B": host("B", events=usual + [ran("C:\\Windows\\System32\\once.exe")])}, "B")
        assert kinds(r) == [COMMAND] and r["count"] == 1 and not r["quiet"] and [x["host"] for x in r["reach"]] == ["B"]

    def test_the_two_records_of_one_start_are_one(self):
        cmd = "C:\\Windows\\System32\\once.exe /a"
        both = {"events": [ran("C:\\Windows\\System32\\a.exe", n) for n in range(120)] + [ran(cmd, 10)], "sysmon": [{"event_id": 1, "ts": iso(11), "image": cmd[:-3], "command_line": cmd}]}
        assert kinds(hunt_host(host(**both))) == [COMMAND]
        both["sysmon"][0]["ts"] = iso(900)
        assert not kinds(hunt_host(host(**both)))                       # two starts, a quarter of an hour apart

    def test_once_is_not_said_about_what_the_cap_thinned_out(self):
        usual = [ran("C:\\Windows\\System32\\a.exe", 5000 + n) for n in range(120)]
        r = hunt_host(host(events=usual + [ran("C:\\Windows\\System32\\old.exe", 10), ran("C:\\Windows\\System32\\new.exe", 6000)], coverage=capped(4688, 4000)))
        assert kinds(r) == [COMMAND] and "new.exe" in r["items"][0]["statement"] and "1 command(s) from before" in r["note"]

    def test_a_host_left_out_of_the_peers_keeps_its_own_history(self):
        usual = [ran("C:\\Windows\\System32\\a.exe", 5000 + n) for n in range(120)]
        fleet = {f"S{n}": host(f"S{n}", events=usual + ([ran("C:\\Windows\\System32\\new.exe", 6000)] if n == 5 else []), coverage=capped(4688, 4000) if n == 5 else {}) for n in range(6)}
        r = hunt_fleet(fleet)
        assert kinds(r) == [COMMAND] and r["items"][0]["host"] == "S5" and "ran once here" in r["items"][0]["statement"]

    def test_logons_past_the_cap_still_count_and_are_said_to_be_incomplete(self):
        r = hunt_fleet({f"S{n}": host(f"S{n}", events=[logon("svc_x", 60 * n)], coverage=capped(4624, 9000)) for n in range(5)})
        assert kinds(r) == [SPREAD] and "were not all kept" in r["note"] and "logons complete only back to" in r["reach"][0]["text"]

    def test_a_nightly_job_does_not_hide_the_same_account_at_noon(self):
        night = lambda n: [logon("backup", 86400 * d + 7200 + 60 * n, ip="192.0.2.10") for d in range(4)]       # noqa: E731
        fleet = {f"S{n}": host(f"S{n}", events=night(n) + ([logon("backup", 86400 + 43200 + 60 * n, ip="192.0.2.10")] if n < 5 else [])) for n in range(8)}
        r = hunt_fleet(fleet)
        assert [len(i["hosts"]) for i in r["items"]] == [5, 8] and "on no other day" in r["items"][0]["caveat"] and "3 other day(s)" in r["items"][1]["caveat"]
        fleet = {f"S{n}": host(f"S{n}", events=night(n) + ([logon("backup", 86400 + 7200 + 60 * n, ip=f"192.0.2.{20 + n}")] if n < 5 else [])) for n in range(8)}
        r = hunt_fleet(fleet)
        assert [len(i["hosts"]) for i in r["items"]] == [5, 8] and "from more than one address" in r["items"][0]["statement"]        # from host to host, at the job's own hour

    def test_the_order_goes_by_the_sign_and_not_by_a_word_in_it(self):
        usual = [ran("C:\\Windows\\System32\\a.exe", n) for n in range(120)]
        r = hunt_host(host(events=usual + [ran("C:\\Windows\\System32\\net.exe use \\\\192.0.2.7\\c$"), ran("C:\\Users\\Public\\r.exe"), ran("C:\\Temp\\svchost.exe")]))
        assert [next(w for w in ("svchost", "r.exe", "net.exe") if w in i["statement"]) for i in r["items"]] == ["svchost", "r.exe", "net.exe"]

    @pytest.mark.parametrize("path", ["\\??\\C:\\Windows\\System32\\conhost.exe", "%SystemRoot%\\System32\\svchost.exe", "%windir%\\system32\\cmd.exe", "\\SystemRoot\\System32\\smss.exe", "\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe"])
    def test_windows_own_ways_to_write_a_path_are_no_sign(self, path):
        from afa.hunting import _signs
        assert not _signs(path) and _signs(path.replace("ystem32", "ystem33"))

    def test_a_beacon_that_takes_its_addresses_in_turn(self):
        turn = [r for n in range(40) for r in net([300 * n + (n * 7919) % 11], ip=f"203.0.113.{[3, 1, 6, 2, 5, 4][(n * 7919 % 101) % 6]}")]
        r = hunt_host(host(sysmon=turn))
        assert kinds(r) == [TIMING] and "outside addresses in turn" in r["items"][0]["to"]

    def test_a_check_in_of_several_connections(self):
        r = hunt_host(host(sysmon=net(sorted(300 * n + k for n in range(20) for k in (0, 3, 6, 9)))))
        assert kinds(r) == [TIMING] and "20 times, about every 5.0 minutes" in r["items"][0]["statement"]

    def test_how_uneven_a_wait_may_be(self):
        import random
        rnd = random.Random(7)

        def beat(low, high):
            t, out = 0.0, []
            for _ in range(200):
                out.append(int(t))
                t += rnd.uniform(low, high)
            return kinds(hunt_host(host(sysmon=net(out))))
        assert beat(300, 600) == [TIMING] and beat(120, 1080) == []           # shortened at random by up to half; and by far more

    def test_only_the_hosts_own_domain_is_left_out(self):
        rows = lambda q: [{"event_id": 22, "ts": iso(t), "image": UPD, "query_name": q, "detail": "x"} for t in range(0, 6000, 300)]       # noqa: E731
        for q, want in (("dc.corp.example", []), ("corp.example", []), ("evilcorp.example", [TIMING])):
            ev = host(sysmon=rows(q))
            ev.host_meta["domain"] = "corp.example"
            assert kinds(hunt_host(ev)) == want

    def test_hours_say_only_what_was_there(self):
        s = hunt_host(host(srum=srum({h: 5000 for h in range(24)}, EVIL)))["items"][0]["statement"]          # 2 May 2026 is a Saturday
        assert "24 of them on a weekend (UTC)" in s and "night" not in s
        s = hunt_host(host(srum=srum({h: 5000 for h in list(range(60, 80)) + list(range(90, 100))}, EVIL)))["items"][0]["statement"]
        assert "weekend" not in s and "For 10 hour(s) in between SRUM has nothing" in s

    def test_only_hosts_with_enough_of_srum_are_peers(self):
        fleet = {f"S{n}": host(f"S{n}", srum=srum({h: 1 << 20 for h in range(48 if n < 5 else 3)})) for n in range(6)}
        fleet["S7"] = host("S7", srum=srum({h: 1 << 20 for h in range(48)}), coverage={"sources": [{"source": "srum", "state": "partial"}]})
        r = hunt_fleet(fleet)
        assert r["groups"][0]["bytes"] == ["S0", "S1", "S2", "S3", "S4"] and "S5 (SRUM covers 3 hours)" in r["note"] and "S7 (SRUM: partial)" in r["note"]

    def test_rare_among_its_peers_is_a_second_sign(self):
        odd, every = "C:\\Program Files\\Odd\\odd.exe", {h: 5000 for h in range(48)}
        proc = lambda p: [{"name": p.split("\\")[-1], "path": p, "pid": 5, "command_line": p}]       # noqa: E731
        fleet = {f"S{n}": host(f"S{n}", processes=proc(odd if n == 1 else UPD), srum=srum(every, odd if n == 1 else UPD), sysmon=net(range(0, 6000, 300), odd) if n == 1 else [],
                               coverage={"sources": [{"source": "srum", "state": "read"}, {"source": "processes", "state": "read"}]}) for n in range(6)}
        r = hunt_fleet(fleet)
        assert kinds(r) == [TIMING, HOURS] and all("rare among its peers" in i["signs"] and i["host"] == "S1" for i in r["items"])

    def test_a_host_that_recorded_neither_is_a_gap_in_the_report_and_never_quiet(self):
        from afa.report import render_hunt_section
        assert "gap, not a clean result" in render_hunt_section(hunt_host(host(sysmon=[]))) and render_hunt_section(hunt_host(Evidence(host_name="H"))) == ""
        r = hunt_fleet({"A": host("A", srum=srum({h: 1000 for h in range(48)})), "B": host("B", events=[ran("a.exe")])}, "B")
        assert not r["quiet"] and "did not record enough" in r["note"]


class TestTheSecondReview:
    USUAL = [ran("C:\\Windows\\System32\\a.exe", n) for n in range(120)]

    def test_a_service_install_does_not_make_a_host_a_peer_for_commands(self):
        svc = {"event_id": 7045, "ts": iso(0), "channel": "System", "cmdline": "C:\\Windows\\System32\\s.exe", "detail": "s"}
        fleet = {f"S{n}": host(f"S{n}", events=[svc] + ([ran(f"C:\\Windows\\System32\\{c}.exe") for c in "abcdefgh"] if n == 0 else [])) for n in range(6)}
        r = hunt_fleet(fleet)
        assert not r["items"] and not r["quiet"] and "S1 (no command lines recorded)" in r["note"]
        fleet["S2"].events.append({**svc, "cmdline": "C:\\Windows\\System32\\odd.exe"})
        assert ["1 of 6"] == [i["peers"] for i in hunt_fleet(fleet)["items"]]

    def test_the_largest_transfer_leads_and_each_host_keeps_its_amount(self):
        fleet = {f"S{n}": host(f"S{n}", srum=srum({**{h: 0 for h in range(48)}, 5: mib << 20})) for n, mib in enumerate((60, 921600, 70))}
        i = hunt_fleet(fleet)["items"][0]
        assert i["host"] == "S1" and "S1 (900.0 GiB), S2 (70.0 MiB), S0 (60.0 MiB)" in i["statement"]
        one = hunt_fleet(fleet, "S0")["items"]
        assert [(x["host"], x["value"]) for x in one] == [("S0", "60.0 MiB")]

    def test_two_users_programs_on_one_host_stay_two(self):
        al, bo = "C:\\Users\\al\\AppData\\r.exe", "C:\\Users\\bo\\AppData\\r.exe"
        rows = lambda p, mib: srum({**{h: 0 for h in range(48)}, 5: mib << 20}, p)       # noqa: E731
        r = hunt_host(host(srum=rows(al, 60) + rows(bo, 921600)))
        assert {i["value"] for i in r["items"]} == {"60.0 MiB", "900.0 GiB"}
        for order in (1, -1):
            two = [srum({h: 900 << 30 for h in range(48)}, al), srum({h: 1000 for h in range(48)}, bo)][::order]
            fleet = {f"S{n}": host(f"S{n}", srum=two[0] + two[1] if n == 2 else srum({h: 1000 for h in range(48)})) for n in range(6)}
            assert [i["value"] for i in hunt_fleet(fleet)["items"] if i["kind"] == BYTES] == ["900.0 GiB"]

    def test_the_same_command_on_two_hosts_is_not_moved_down(self):
        fleet = {f"S{n}": host(f"S{n}", events=[ran("C:\\Windows\\System32\\a.exe")] + ([ran("C:\\Users\\Public\\e.exe go")] if n < 2 else [ran("C:\\ProgramData\\adm.exe go")] if n == 3 else [])) for n in range(8)}
        first = hunt_fleet(fleet)["items"][0]
        assert "same command on 2 hosts: S0, S1" in first["statement"] and "differ only" not in first["statement"]

    @pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "::ffff:127.0.0.1"])
    def test_a_host_that_reaches_itself_is_not_one_address_everywhere(self, ip):
        fleet = {f"S{n}": host(f"S{n}", events=failed([1, 2, 3, 4], ip) + [logon("svc", n, ip=ip)]) for n in range(6)}
        assert not hunt_fleet(fleet)["items"]
        assert "from h itself" in hunt_host(host(events=failed(range(30), ip)))["items"][0]["statement"].lower()

    def test_a_steady_address_does_not_hide_the_ones_in_turn(self):
        turn = [r for n in range(60) for r in net([300 * n + 40], EVIL, f"203.0.113.{100 + (n * 7919 % 101) % 20}")]
        r = hunt_host(host(sysmon=net(range(0, 36000, 1800), EVIL) + turn))
        assert len(r["items"]) == 2 and any("in turn" in i["to"] for i in r["items"])

    def test_a_start_that_one_log_kept_in_full_counts(self):
        cmd = "C:\\Users\\Public\\r.exe"
        ev = host(events=self.USUAL + [ran(cmd, 300)], sysmon=[{"event_id": 1, "ts": iso(300), "image": cmd, "command_line": cmd}], coverage=capped(1, 5000, "Microsoft-Windows-Sysmon/Operational"))
        assert kinds(hunt_host(ev)) == [COMMAND]

    def test_nothing_judged_is_never_quiet(self):
        r = hunt_host(host(sysmon=net(range(0, 5800, 290)), coverage=capped(3, 5900, "Microsoft-Windows-Sysmon/Operational")))
        assert not r["items"] and not r["quiet"] and "did not record enough" in r["note"]

    def test_a_spray_is_not_called_an_old_password(self):
        spray = [e for n in range(300) for e in failed([5000 + 400 * n], user=f"u{n}")]
        i = hunt_host(host(events=failed(range(0, 1200, 60), user="svc") + spray))["items"][0]
        assert "301 different accounts" in i["statement"] and "old password" not in i["caveat"]

    def test_odd_rows_and_big_numbers(self):
        ev = host(srum=[None, 5] + srum({5: 10 ** 400, **{h: 1 for h in range(10, 60)}}), sysmon=[None, "x"], events=[None], coverage={"events": [{"log": None, "event_id": 3, "complete": False, "repeats_not_kept": 5}], "sources": []})
        assert hunt_host(ev)["present"]
