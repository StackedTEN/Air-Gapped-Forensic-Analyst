"""v2.16: which hosts to collect next, from the case's own records. Each source, its order, and what never becomes a target."""

import json
import shutil

import pytest
from fastapi.testclient import TestClient
from test_console_navigation import _serve, browser  # noqa: F401  (browser is a fixture)
from typer.testing import CliRunner

from afa.case_tools import case_targets, seed_indicators
from afa.cli import app
from afa.correlate import Case, open_case
from afa.gui import create_app
from afa.intel import parse_intel
from afa.loader import Evidence
from afa.providers import CaseOfflinePlanner
from afa.report import render_case_html, render_targets_terminal
from afa.targets import CAME, NAMED, REACHED, find_targets, write_files

CASE = "examples/sample-case"
WEB, DB, DC = (f"{CASE}/{h}" for h in ("web-01", "db-02", "dc-01"))
T = "2026-05-02T10:00:00Z"


def case(events=(), bad=False, host="H1", path=(), others=(), since="2026-05-02T09:00:00Z", **kw):
    """A case of H1 (10.0.0.1), compromised from 09:00 when `bad`, and whatever else is given."""
    evs = {host: Evidence(host_name=host, host_meta={"ips": ["10.0.0.1"], "domain": "corp.example", "netbios_domain": "CORP"}, events=list(events), **kw)}
    evs.update({h: Evidence(host_name=h, host_meta={"ips": ips}) for h, ips in others})
    hosts = [{"host": h, "ips": [], "c2": [], "compromised": bad and h == host, "attack_start": since} for h in evs]
    return Case({"hosts": hosts, "directed_edges": list(path), "rejected": []}, evs, {h: f"pkg/{h}" for h in evs})


def ev(eid, ts=T, channel="Security", **kw):
    return {"event_id": eid, "ts": ts, "channel": channel, "computer": "H1", "detail": f"event {eid}", **kw}


def got(c):
    r = find_targets(c)
    assert all(t["records"] and t["why"] and all(x["evidence"] and x["package"] for x in t["records"]) for t in r["items"])
    return [(t["target"], t["tier"]) for t in r["items"]]


class TestTheSampleCase:
    def test_each_round_names_the_next_host_from_its_own_records(self):
        first = case_targets(open_case([WEB]))
        assert first["items"][0]["target"] == "db-02" and first["items"][0]["named_by"] == ["WEB-01"] and first["items"][0]["tier"] == REACHED
        second = case_targets(open_case([WEB, DB]))
        assert [t["target"] for t in second["items"]] == ["dc-01"] and "DB-02" in second["items"][0]["named_by"]
        third = case_targets(open_case(CASE))
        assert [t["target"] for t in third["items"]] == ["fs-03"] and "asked for a ticket" in third["items"][0]["records"][0]["text"]

    def test_it_changes_nothing_else(self):
        c = open_case(CASE)
        before = json.dumps(c.campaign, default=str)
        case_targets(c)
        assert json.dumps(c.campaign, default=str) == before and json.dumps(case_targets(c)) == json.dumps(case_targets(c))

    def test_question_report_console_and_command(self, tmp_path):
        c = open_case([WEB])
        for q in ("Which hosts should we collect next?", "Which machines have not been collected?", "What should I collect next?"):
            a = CaseOfflinePlanner().investigate(q, c)
            assert [x.name for x in a.tool_calls] == ["case_targets"] and "1. db-02" in a.text and "What this cannot show" in a.text
        assert "Hosts to collect next" in render_case_html({**c.campaign, "targets": case_targets(c)})
        assert TestClient(create_app({"packages": CASE})).get("/api/targets").json()["items"][0]["target"] == "fs-03"
        run = CliRunner().invoke(app, ["targets", "--packages", WEB, "--ioc", "updates.example.net", "--out", str(tmp_path / "o")])
        assert run.exit_code == 0 and "1. db-02" in run.output
        assert (tmp_path / "o/targets.txt").read_text() == "db-02\ndc-01\n"
        assert json.loads((tmp_path / "o/targets.json").read_text())["items"][0]["records"]
        lines = parse_intel(str(tmp_path / "o/indicators.txt"))
        assert {i["value"] for i in lines} == {i["value"] for i in seed_indicators(c, ["updates.example.net"], True)} and "203.0.113.45" in {i["value"] for i in lines}

    @pytest.mark.parametrize("q", ["Which host should I work on first?", "Sweep the fleet", "What was not collected on DC-01's event log?"])
    def test_other_questions_stay_elsewhere(self, q):
        assert "case_targets" not in [x.name for x in CaseOfflinePlanner().investigate(q, open_case([WEB])).tool_calls]


class TestEachSource:
    @pytest.mark.parametrize("e, want", [
        (ev(4624, src_host="PC-7", src_ip="10.0.0.7", user="a"), ("pc-7", NAMED)),
        (ev(4625, src_host="-", src_ip="10.0.0.7", user="a"), ("10.0.0.7", NAMED)),
        (ev(5140, src_ip="10.0.0.7", user="a"), ("10.0.0.7", NAMED)),
        (ev(5145, src_ip="::ffff:10.0.0.7", user="a"), ("10.0.0.7", NAMED)),
        (ev(4648, target_host="SRV-2.corp.example", net_address="10.0.0.2", user="a"), ("srv-2.corp.example", NAMED)),
        (ev(1024, channel="Microsoft-Windows-TerminalServices-RDPClient/Operational", target_host="SRV-2"), ("srv-2", NAMED)),
        (ev(1102, channel="Microsoft-Windows-TerminalServices-RDPClient/Operational", net_address="10.0.0.2"), ("10.0.0.2", NAMED))])
    def test_a_record_names_a_machine(self, e, want):
        assert got(case([e])) == [want]

    def test_connections_on_admin_ports(self):
        net = [{"local": "10.0.0.1:50000", "remote": "10.0.0.2:445", "state": "Established"}, {"local": "10.0.0.1:3389", "remote": "10.0.0.3:50001"}, {"local": "10.0.0.1:50002", "remote": "10.0.0.4:443"}]
        sm = [{"event_id": 3, "ts": T, "dest_ip": "10.0.0.5", "dest_port": "5985", "source_ip": "10.0.0.1"}, {"event_id": 3, "ts": T, "dest_ip": "10.0.0.1", "dest_port": 445, "source_ip": "10.0.0.6", "initiated": "false"}]
        assert dict(got(case(network=net, sysmon=sm))) == {f"10.0.0.{n}": NAMED for n in (2, 3, 5, 6)}

    def test_a_ticket_counts_only_for_an_account_on_the_path(self):
        e = [ev(4769, user="bob@CORP.EXAMPLE", target_info="FS-3$", src_ip="10.0.0.2", status="0x0"), ev(4769, user="bob", target_info="svc_sql", status="0x0"), ev(4769, user="eve", target_info="FS-4$", status="0x0"), ev(4769, user="bob", target_info="FS-5$", status="0x1b")]
        hop = {"source": "H2", "dest": "H1", "account": "bob", "ts": T, "on_attack_path": True}
        assert got(case(e, path=[hop], others=[("H2", ["10.0.0.2"])])) == [("fs-3", REACHED)] and got(case(e)) == []

    def test_the_security_logs_own_1102_names_nothing(self):
        assert got(case([ev(1102, net_address="10.0.0.2")])) == []


class TestTheOrder:
    def test_reached_then_came_then_the_rest(self):
        e = [ev(4648, target_host="LATE", ts="2026-05-02T12:00:00Z"), ev(4648, target_host="SOON", ts="2026-05-02T11:00:00Z"), ev(4648, target_host="BEFORE", ts="2026-05-02T08:00:00Z"), ev(4624, src_host="VISITOR", ts="2026-05-01T08:00:00Z")]
        assert got(case(e, bad=True)) == [("soon", REACHED), ("late", REACHED), ("visitor", CAME), ("before", NAMED)]
        assert {t for _, t in got(case(e))} == {NAMED}                      # nothing is known to be compromised

    def test_an_account_the_path_used_is_enough(self):
        hop = {"source": "H2", "dest": "H3", "account": "bob", "ts": T, "on_attack_path": True}
        assert dict(got(case([ev(4648, target_host="A", user="CORP\\bob", ts="2026-05-01T00:00:00Z"), ev(4648, target_host="B", user="eve", ts="2026-05-01T00:00:00Z")], path=[hop], others=[("H2", []), ("H3", [])]))) == {"a": REACHED, "b": NAMED}

    def test_an_open_connection_from_a_compromised_host_was_open_after_it(self):
        assert got(case(bad=True, network=[{"local": "10.0.0.1:50000", "remote": "10.0.0.2:445"}])) == [("10.0.0.2", REACHED)]


class TestNamesAndAddresses:
    def test_hosts_with_a_package_are_no_targets(self):
        e = [ev(4624, src_host="H2", src_ip="10.0.0.2"), ev(4624, src_host="H2.corp.example"), ev(4624, src_ip="10.0.0.2"), ev(4624, src_host="H1", src_ip="127.0.0.1"), ev(4648, target_host="localhost", net_address="-"), ev(4648, target_host="corp.example"), ev(4624, src_host="-", src_ip="fe80::1")]
        r = find_targets(case(e, others=[("H2", ["10.0.0.2"])]))
        assert not r["items"] and r["quiet"].startswith("The records of H1, H2 name no machine")

    def test_one_machine_with_a_name_and_an_address_is_one_target(self):
        e = [ev(4624, src_ip="10.0.0.7"), ev(4624, src_host="PC-7", src_ip="10.0.0.7"), ev(4648, target_host="pc-7.corp.example")]
        r = find_targets(case(e))
        assert [(t["target"], t["addresses"], t["count"]) for t in r["items"]] == [("pc-7.corp.example", ["10.0.0.7"], 3)]

    def test_an_address_two_names_were_given_for_stays_an_address(self):
        e = [ev(4624, src_ip="10.0.0.7"), ev(4624, src_host="PC-7", src_ip="10.0.0.7"), ev(4624, src_host="PC-8", src_ip="10.0.0.7")]
        assert {t for t, _ in got(case(e))} == {"10.0.0.7", "pc-7", "pc-8"}

    def test_the_callers_own_address_is_not_the_targets(self):
        r = find_targets(case([ev(4648, target_host="SRV-2", net_address="10.0.0.1")]))
        assert [(t["target"], t["addresses"]) for t in r["items"]] == [("srv-2", [])]

    def test_a_machine_that_calls_itself_a_host_of_the_case(self):
        r = find_targets(case([ev(4624, src_host="H2", src_ip="10.0.0.66")], others=[("H2", ["10.0.0.2"])]))
        assert [t["target"] for t in r["items"]] == ["10.0.0.66"] and "It called itself H2" in r["items"][0]["records"][0]["text"]

    def test_an_address_outside_the_network_is_shown_and_never_a_target(self):
        r = find_targets(case([ev(4625, src_host="KALI", src_ip="198.51.100.7"), ev(4625, src_ip="198.51.100.7")]))
        assert not r["items"] and [(o["address"], o["names"], o["count"]) for o in r["outside"]] == [("198.51.100.7", ["KALI"], 2)]
        assert got(case([ev(4625, src_ip="198.51.100.7")], others=[("H2", ["198.51.100.9"])])) == [("198.51.100.7", NAMED)]        # a company with public addresses inside

    @pytest.mark.parametrize("name", ["$(calc)", "a;b", "-ComputerName", "PC 7", "a\nb", "@{x=1}", "a" * 300, "a..b", "PC-7\u202e", "1234", "0xc6336407", "0xc6.0x33.100.7", "pc.7", "\u017frv-1", "DE\u212a-1"])
    def test_a_made_up_name_never_reaches_the_list(self, name, tmp_path):
        r = find_targets(case([ev(4624, src_host=name), ev(4624, src_host=name, src_ip="10.0.0.7")]))
        assert [t["target"] for t in r["items"]] == ["10.0.0.7"] and r["unusable"][0]["count"] == 2
        write_files(tmp_path, r, [])
        assert (tmp_path / "targets.txt").read_text() == "10.0.0.7\n"
        assert "\n" not in r["unusable"][0]["written"] and "\u202e" not in render_targets_terminal(r)

    def test_an_indicator_that_does_not_fit_a_line_is_said(self, tmp_path):
        left = write_files(tmp_path, find_targets(case()), [{"value": "a.exe", "origins": ["x\ny"]}, {"value": "a\nb", "origins": ["x"]}, {"value": "#c", "origins": ["x"]}])
        assert left == ["a\nb", "#c"] and [i["value"] for i in parse_intel(str(tmp_path / "indicators.txt"))] == ["a.exe"]


class TestWhatItCannotSay:
    def test_a_full_log_and_a_missing_one_are_named(self):
        cov = {"events": [{"log": "Security", "event_id": 4624, "complete": False, "complete_since": T, "first_of_combination": 3, "repeats_not_kept": 4}]}
        r = find_targets(case([ev(4624, src_host="PC-7")], coverage=cov, others=[("H2", [])]))
        assert "H1: event 4624 was kept in full only back to" in r["note"] and "H2: no logon was recorded" in r["note"]

    def test_a_rejected_package_is_said(self, tmp_path):
        shutil.copytree(WEB, tmp_path / "web-01")
        shutil.copytree(DB, tmp_path / "db-02")
        (tmp_path / "db-02/processes.json").write_text("[]")
        r = case_targets(open_case(str(tmp_path)))
        assert "db-02" in [t["target"] for t in r["items"]] and "was not used" in r["note"]

    @pytest.mark.parametrize("bad", [{"events": [None, ev(4624, src_host=5, src_ip=7, user=9, ts=3), ev(4648, target_host=None), ev(4769, user=None, target_info=5)]}, {"network": [None, {"local": None, "remote": "x:445"}, {"remote": 5}]}, {"sysmon": [None, {"event_id": 3, "dest_port": None}, {"event_id": 3, "dest_port": "445", "dest_ip": "x"}]}])
    def test_damage_stops_nothing(self, bad):
        assert isinstance(find_targets(case(**bad))["items"], list)

    def test_many_records_are_quick(self):
        import time
        e = [ev(4624, src_host=f"PC-{n % 5000}", src_ip=f"10.1.{n % 5000 // 250}.{n % 250 + 1}") for n in range(60000)]
        began = time.monotonic()
        assert find_targets(case(e))["count"] == 5000 and time.monotonic() - began < 30


class TestWhatTheReviewFound:
    @pytest.mark.parametrize("n", [("0.0.0.0:445", "0.0.0.0:0", "Listen"), (":::445", ":::0", "Listen"), ("127.0.0.1:50000", "127.0.0.1:445", "Established"), ("[fe80::1]:50000", "[fe80::2]:445", "Established")])
    def test_a_listening_port_names_nobody(self, n, tmp_path):
        r = find_targets(case([ev(4624, src_host="PC-7")], bad=True, network=[dict(zip(("local", "remote", "state"), n))]))
        write_files(tmp_path, r, [])
        assert (tmp_path / "targets.txt").read_text() == "pc-7\n"

    @pytest.mark.parametrize("name", ["H1", "CORP", "corp.example"])
    def test_a_machine_cannot_hide_behind_the_name_it_sends(self, name):
        r = find_targets(case([ev(4624, src_host=name, src_ip="10.0.0.66")]))
        assert [t["target"] for t in r["items"]] == ["10.0.0.66"] and "It called itself" in r["items"][0]["records"][0]["text"]

    def test_a_name_from_a_collected_hosts_address_is_kept(self):
        two = [("H2", ["10.0.0.2"])]
        for e in (ev(4624, src_host="PC-7", src_ip="10.0.0.2"), ev(4624, src_host="PC-7", src_ip="10.0.0.1")):
            r = find_targets(case([e], others=two))
            assert [(t["target"], t["addresses"]) for t in r["items"]] == [("pc-7", [])]
        assert "an address of H1" in r["items"][0]["records"][0]["text"]

    def test_names_cut_to_fifteen_characters(self):
        long = "finance-server-0012.corp.example"
        r = find_targets(case([ev(4648, target_host=long)], others=[("FINANCE-SERVER-", [])]))
        assert not r["items"] and "was taken as FINANCE-SERVER-" in r["note"]
        assert not find_targets(case([ev(4624, src_host="FINANCE-SERVER-")], others=[(long, [])]))["items"]
        r = find_targets(case([ev(4624, src_host="FINANCE-SERVER-"), ev(4648, target_host=long)]))
        assert [t["count"] for t in r["items"]] == [2] and "finance-server- was taken as finance-server-0012" in r["note"]

    def test_the_same_name_in_another_domain_is_another_machine(self):
        assert got(case([ev(4648, target_host="H1.other.example"), ev(4648, target_host="H1.corp.example")])) == [("h1.other.example", NAMED)]

    def test_more_records_that_name_a_machine(self):
        e = [ev(1149, channel="Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", src_ip="10.0.0.7"), ev(4776, src_host="PC-9", user="a")]
        assert dict(got(case(e, bad=True, volatile={"smb_sessions": [{"client": "10.0.0.8", "user": "CORP\\PC-8$"}, None, {"client": "PC-6"}]}))) == {"10.0.0.7": CAME, "pc-9": NAMED, "10.0.0.8": CAME, "pc-6": CAME}
        hop = {"source": "H2", "dest": "H1", "account": "bob", "ts": T, "on_attack_path": True}
        assert dict(got(case([ev(4769, user="bob", target_info="svc_x", src_ip="10.0.0.9"), ev(4776, src_host="PC-9", user="bob", status="0x0")], path=[hop], others=[("H2", [])]))) == {"10.0.0.9": REACHED, "pc-9": REACHED}

    def test_computer_accounts_that_were_only_counted_are_said(self):
        r = find_targets(case(coverage={"events": [None, {"log": "Security", "event_id": 4624, "computer_accounts_counted": 900}]}))
        assert "900 logon(s) by computer accounts" in r["note"]

    def test_the_companys_own_ipv6_network(self):
        c = case([ev(4624, src_host="PC-7", src_ip="2001:db8:1::6"), ev(4624, src_ip="2001:db8:2::6")])
        c.evidence["H1"].host_meta["ips"].append("2001:db8:1::5")
        r = find_targets(c)
        assert [t["target"] for t in r["items"]] == ["pc-7"] and [o["address"] for o in r["outside"]] == ["2001:db8:2::6"]

    def test_a_port_in_a_remote_desktop_name(self):
        ch = "Microsoft-Windows-TerminalServices-RDPClient/Operational"
        assert {t for t, _ in got(case([ev(1024, channel=ch, target_host="SRV-2:3390"), ev(1024, channel=ch, target_host="10.0.0.9:3390")]))} == {"srv-2", "10.0.0.9"}

    @pytest.mark.parametrize("bad", [{"sysmon": [{"event_id": 3, "dest_port": "\u00b2", "dest_ip": "10.0.0.3"}]}, {"network": [{"local": "10.0.0.1:\u00b2", "remote": "10.0.0.3:\u00b2"}]}, {"volatile": {"smb_sessions": 5}}, {"volatile": {"smb_sessions": [5]}}])
    def test_more_damage(self, bad):
        assert find_targets(case(**bad))["items"] == []

    @pytest.mark.parametrize("q, mine", [("Which host did the attacker look at next?", False), ("Which machine did the attacker investigate next?", False), ("On which hosts was the Security log not collected?", False), ("Which hosts have Sysmon not collected?", False),
                                         ("On which hosts was memory never collected?", False), ("What machines haven't been collected yet?", True), ("Which hosts still need to be collected?", True)])
    def test_whose_question_it_is(self, q, mine):
        assert ("case_targets" in [x.name for x in CaseOfflinePlanner().investigate(q, open_case([WEB])).tool_calls]) == mine

    def test_a_mistyped_list_is_an_error(self):
        assert CliRunner().invoke(app, ["targets", "--packages", WEB, "--iocs", "/nope/missing.txt"]).exit_code == 2

    def test_the_address_of_a_4648_is_not_taken_for_the_targets(self):
        for name in ("localhost", "H1", "H2", ""):
            r = find_targets(case([ev(4648, target_host=name, net_address="10.0.0.7")], bad=True, others=[("H2", ["10.0.0.2"])]))
            assert [(t["target"], t["tier"]) for t in r["items"]] == [("10.0.0.7", NAMED)] and "called itself" not in r["items"][0]["records"][0]["text"]
        r = find_targets(case([ev(4648, target_host="SRV-2", net_address="10.0.0.7"), ev(5140, src_ip="10.0.0.7")]))
        assert [(t["target"], t["addresses"]) for t in r["items"]] == [("10.0.0.7", ["10.0.0.7"]), ("srv-2", [])] and "also gives the address 10.0.0.7" in r["items"][1]["records"][0]["text"]

    def test_two_names_of_nearly_the_same_length_stay_two(self):
        a, b = "SRV-PRODUCTION1", "SRV-PRODUCTION10"
        assert len(got(case([ev(4624, src_host=a, src_ip="10.0.0.21"), ev(4624, src_host=b, src_ip="10.0.0.30")]))) == 2
        assert got(case([ev(4648, target_host=f"{a}.corp.example")], others=[(b, [])])) == [(f"{a}.corp.example".lower(), NAMED)]
        assert got(case([ev(4648, target_host=f"{b}.corp.example")], others=[(f"{a}.corp.example", [])])) == [(f"{b}.corp.example".lower(), NAMED)]

    def test_two_collected_hosts_with_one_short_name(self):
        two = [("srv.a.example", []), ("srv.b.example", [])]
        assert got(case([ev(4648, target_host=n) for n in ("srv.a.example", "srv.b.example", "SRV")], others=two)) == []

    def test_a_refused_password_is_no_use_of_the_account(self):
        hop = {"source": "H2", "dest": "H3", "account": "bob", "ts": T, "on_attack_path": True}
        c = case([ev(4776, src_host="PC-8", user="bob", status="0xc000006a"), ev(4624, src_host="PC-9", user="bob"), ev(4625, src_host="PC-7", user="bob")], path=[hop], others=[("H2", []), ("H3", [])])
        assert dict(got(c)) == {"pc-9": REACHED, "pc-8": NAMED, "pc-7": NAMED} and "wrong or refused" in str(find_targets(c)["items"])

    def test_a_manifest_with_odd_addresses(self):
        c = case([ev(4624, src_host="PC-7")])
        c.evidence["H1"].host_meta["ips"] = 7
        assert got(c) == [("pc-7", NAMED)]

    def test_many_hosts_are_quick(self):
        import time
        c = case([ev(4624, src_host=f"LONG-MACHINE-NAME-{n}") for n in range(20000)], others=[(f"SRV-{n}", []) for n in range(1000)])
        began = time.monotonic()
        assert find_targets(c)["count"] == 20000 and time.monotonic() - began < 40


class TestTheWayToALinuxServer:
    """SSH from a Windows machine: its servers stand in a list of their own, because no WinRM reaches them."""

    @pytest.mark.parametrize("line, want", [
        (r'"C:\Windows\System32\OpenSSH\ssh.exe" -i C:\k\id -p 2222 root@db-7 uptime', [("ssh", "db-7")]), ("ssh -o StrictHostKeyChecking=no admin@10.0.0.7", [("ssh", "10.0.0.7")]),
        (r"scp.exe C:\Users\bob\a.zip backup@nas-1:/srv/", [("scp", "nas-1")]), (r'plink.exe -ssh -P 22 -pw hunter2 root@app-5 "id"', [("plink", "app-5")]), ("putty -load office", []), ("putty.exe -ssh ops@app-5 22", [("putty", "app-5")]),
        (r"pscp -pw hunter2 C:\a.zip root@app-5:/tmp/", [("pscp", "app-5")]), (r'"C:\Program Files (x86)\WinSCP\WinSCP.com" /command "open sftp://root:hunter2@app-5:22/" "put C:\a"', [("winscp", "app-5")]),
        (r'cmd.exe /c "ssh root@db-7"', [("ssh", "db-7")]), ("Set-Location C:\\x; ssh root@db-7", [("ssh", "db-7")]), ("ssh git@git.corp.example \"git-upload-pack 'x'\"", []), ("ssh git@github.com", []), ("ssh git@git.corp.example \"git-lfs-authenticate x\"", []),
        # a password must never pass for a machine
        ("kitty.exe -ssh -pass hunter2 root@app-5", [("kitty", "app-5")]), ("putty -unknown hunter2 root@app-5", []), ('plink -pw "a;ssh hunter2" root@app-5', [("plink", "app-5")]), ('plink -pw "a&b" root@app-5', [("plink", "app-5")]),
        ('winscp.com /command "open sftp://root:p@ssw0rd@app-5/"', []), ('winscp.com /command "open sftp://martin:secret;fingerprint=ssh-rsa-x@app-5/"', [("winscp", "app-5")]), ('winscp.com /command "open sftp://root@app-5/home/a@b/"', []),
        # options of each program
        ("pscp -r root@app-5:/etc C:\\x", [("pscp", "app-5")]), ("pscp -p root@app-5:/etc/x C:\\x", [("pscp", "app-5")]), ("plink -D 1080 root@app-5", [("plink", "app-5")]), ("psftp -b C:\\s.txt root@app-5", [("psftp", "app-5")]),
        ("sftp -P 22 root@app-5", [("sftp", "app-5")]), ("sftp root@app-5:/srv", [("sftp", "app-5")]), ("ssh -p2222 -vvo X=y root@db-7 ls", [("ssh", "db-7")]), ("ssh ssh://root@app-5:22", [("ssh", "app-5")]), ("scp scp://root@app-5/x .", [("scp", "app-5")]),
        ("ssh root@fd00::7", [("ssh", "fd00::7")]), ("scp a [fd00::7]:/x", [("scp", "fd00::7")]), ("scp C:\\a.txt D:\\b.txt", []),
        # another way than SSH, and a saved session
        ("putty -serial COM3", []), ("putty -telnet old-switch 23", []), ("putty @office", []),
        ('powershell.exe -NoProfile -Command "ssh root@db-7"', [("ssh", "db-7")]), (r"C:\Program Files\Git\usr\bin\ssh.exe root@db-7", [("ssh", "db-7")]), ("plink root@app-5. id", [("plink", "app-5")]), ("notepad ssh root@db-7", []), ("ssh-keygen -t ed25519", [])])
    def test_what_a_command_line_reaches(self, line, want):
        from afa.targets import ssh_to
        assert ssh_to(line) == want

    def made(self, **kw):
        return case([{"event_id": 4688, "ts": T, "user": "CORP\\bob", "process": "plink.exe", "cmdline": "plink.exe -ssh -pw hunter2 root@app-5 id", "detail": "x"}], bad=True,
                    network=[{"local": "10.0.0.1:50000", "remote": "10.0.0.7:22", "state": "Established", "process": "ssh.exe"}, {"local": "10.0.0.1:22", "remote": "10.0.0.8:50000", "state": "Established"}], **kw)

    def test_they_are_a_list_of_their_own(self, tmp_path):
        r = find_targets(self.made())
        assert [(t["target"], t["tier"]) for t in r["servers"]] == [("app-5", REACHED), ("10.0.0.7", REACHED)] and not r["items"]
        assert "hunter2" not in str(r) and "went there by SSH, as bob" in r["servers"][0]["records"][0]["text"] and r["servers"][0]["records"][0]["evidence"] == f"{T} H1 [event 4688]: plink was started for app-5"
        write_files(tmp_path, r, [])
        assert (tmp_path / "servers.txt").read_text() == "app-5\n10.0.0.7\n" and (tmp_path / "targets.txt").read_text() == ""
        assert "SERVERS REACHED OVER SSH ONLY" in render_targets_terminal(r) and "app-5" in render_targets_terminal(r)

    def test_one_that_windows_records_name_too_stays_with_the_machines(self):
        c = case([{"event_id": 4688, "ts": T, "user": "bob", "process": "ssh.exe", "cmdline": "ssh root@fs-1", "detail": "x"}, {"event_id": 4648, "ts": T, "user": "bob", "target_host": "fs-1", "detail": "x"}], bad=True)
        r = find_targets(c)
        assert [t["target"] for t in r["items"]] == ["fs-1"] and not r["servers"]

    def test_a_name_under_another_domain_is_in_no_list(self, tmp_path):
        line = lambda h: {"event_id": 4688, "ts": T, "user": "bob", "process": "ssh.exe", "cmdline": f"ssh root@{h}", "detail": "x"}          # noqa: E731
        r = find_targets(case([line("evil.example"), line("app-5.corp.example")], bad=True))
        assert [t["target"] for t in r["servers"]] == ["app-5.corp.example"] and [t["target"] for t in r["servers_far"]] == ["evil.example"]
        write_files(tmp_path, r, [])
        assert "evil" not in (tmp_path / "servers.txt").read_text() and "PERHAPS OUTSIDE" in render_targets_terminal(r)

    def test_an_older_list_does_not_stay(self, tmp_path):
        write_files(tmp_path, find_targets(self.made()), [])
        write_files(tmp_path, find_targets(case()), [])
        assert (tmp_path / "servers.txt").read_text().startswith("# No server")

    def test_the_exclusions_hold_for_them(self):
        from afa.results import targets_of
        r, _ = targets_of(self.made(), {"answers": {"exclude": {"value": ["app-*"]}}})
        assert "app-5" not in [t["target"] for t in r["servers"]] and "app-5" in [x["target"] for x in r["left_out"]]
        r, first = targets_of(self.made(), {"answers": {}})
        assert first and not r["servers"]

    def test_is_it_complete_asks_for_them(self):
        from afa.complete import _named
        said, because, _ = _named(self.made(), {})
        assert said == "no" and any(x.startswith("app-5: reached from a compromised host") for x in because)

    def test_the_page_leads_on_to_the_page_for_servers(self, browser, tmp_path, monkeypatch):
        import json
        monkeypatch.setenv("AFA_STATE_DIR", str(tmp_path))
        server, url = _serve({"packages": CASE})
        page = browser.new_page()
        page.on("pageerror", lambda e: pytest.fail(str(e)))
        more = find_targets(self.made())["servers"]

        def answer(route):
            got = route.fetch()
            route.fulfill(response=got, body=json.dumps({**got.json(), "servers": more}))
        try:
            page.route("**/api/targets", answer)
            page.goto(url + "#c_targets")
            page.click("#tg-servers")
            page.wait_for_selector("#au-linux")
            page.wait_for_function("document.querySelector('#au-linux').value!==''")
            assert page.input_value("#au-linux") == "app-5\n10.0.0.7" and page.input_value("#au-smem") == "" and not page.is_checked("#au-spack")
        finally:
            page.close()
            server.should_exit = True
