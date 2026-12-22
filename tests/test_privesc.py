"""v2.9: privilege escalation rules and Kerberos on the attack path. Every rule is shown to
fire on the real thing, to hold back on its ordinary lookalike, and to say so when the log
that would show it was not read."""

import shutil

import pytest

from afa.case_tools import case_lateral_movement
from afa.correlate import correlate_case, open_case
from afa.kerberos import corroborate_hop
from afa.loader import Evidence
from afa.normalize import EVENT_KEYS
from afa.package import load_package
from afa.privesc import privilege_escalation
from afa.providers import CaseOfflinePlanner, OfflinePlanner
from afa.tools import map_attack

CASE_DIR = "examples/sample-case"
ALL = "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"
CHANGES = "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"


def row(eid, ts="2026-05-02T09:00:00Z", **kw):
    r = {k: "" for k in EVENT_KEYS}
    r.update(event_id=eid, ts=ts, channel="Security", computer="DC-01", detail=f"event {eid}")
    r.update(kw)
    return r


def dc(events=(), **kw):
    return Evidence(events=list(events), host_name="DC-01", host_meta={"computer": "DC-01", "domain_role": 5}, **kw)


def kinds(ev, level):
    return [i["kind"] for i in privilege_escalation(ev)["items"] if i["level"] == level]


def techs(ev):
    return {t["id"] for t in map_attack(ev)["techniques"]}


def tgs(svc, ts, enc="0x17", acct="jdoe@CORP.EXAMPLE", ip="192.0.2.11", status="0x0"):
    return row(4769, ts, user=acct, target_info=svc, encryption_type=enc, src_ip=ip, status=status)


class TestAdminGroupAdd:
    def test_by_rid_when_the_group_name_is_localized(self):
        ev = dc([row(4728, user="CORP\\x", target_info="Domänen-Admins", subject_user="y",
                     properties="TargetSid=S-1-5-21-1-2-3-512")])
        assert kinds(ev, "finding") == ["admin_group_add"] and "T1098.007" in techs(ev)

    def test_an_ordinary_group_is_quiet(self):
        ev = dc([row(4728, user="CORP\\x", target_info="Printers", properties="TargetSid=S-1-5-21-1-2-3-1190")])
        assert not kinds(ev, "finding") and "T1098.007" not in techs(ev)

    def test_a_local_group_on_a_member_server_is_named_as_one(self):
        ev = Evidence(events=[row(4732, user="CORP\\x", target_info="Administrators", subject_user="y",
                                  properties="TargetSid=S-1-5-32-544")],
                      host_name="DB-02", host_meta={"computer": "DB-02", "domain_role": 3})
        assert "a local group on DB-02" in privilege_escalation(ev)["findings"][0]["statement"]


class TestDcsync:
    def _req(self, who, props=CHANGES + ALL, **kw):
        return row(4662, subject_user=who, user=who, properties=props, subject_logon_id="0x99", **kw)

    def test_a_user_account_replicating_secrets(self):
        ev = dc([row(4624, logon_id="0x99", src_host="DB-02", user="svc"), self._req("svc")])
        f = privilege_escalation(ev)["findings"][0]
        assert f["technique"] == "T1003.006" and f["source"] == "DB-02" and len(f["support"]) == 1
        assert "T1003.006" in techs(ev)

    @pytest.mark.parametrize("who, props", [("DC-02$", CHANGES + ALL), ("svc", CHANGES), ("svc", "{other}"),
                                            ("SYSTEM", CHANGES + ALL)])
    def test_controllers_and_lesser_rights_are_quiet(self, who, props):
        ev = dc([self._req(who, props)])
        assert privilege_escalation(ev)["count"] == 0 and "T1003.006" not in techs(ev)

    def test_the_sync_account_is_a_lead(self):
        ev = dc([self._req("MSOL_0123456789ab")])
        assert kinds(ev, "lead") == ["dcsync"] and "T1003.006" not in techs(ev)
        assert "Entra Connect" in privilege_escalation(ev)["leads"][0]["caveat"]


class TestNtds:
    @pytest.mark.parametrize("cmd", [
        'ntdsutil "ac i ntds" "ifm" "create full c:\\temp\\x" q q',
        "cmd.exe /c copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\Windows\\NTDS\\ntds.dit C:\\x\\n.dit",
        "esentutl.exe /y /vss c:\\windows\\ntds\\ntds.dit /d c:\\x\\n.dit",
        "robocopy /b C:\\Windows\\NTDS\\ C:\\x"])
    def test_commands_that_copy_the_database(self, cmd):
        ev = dc([row(4688, process="cmd.exe", cmdline=cmd)])
        assert kinds(ev, "finding") == ["ntds_theft"] and "T1003.003" in techs(ev)

    @pytest.mark.parametrize("cmd", ["ntdsutil roles", "esentutl /g c:\\windows\\ntds\\ntds.dit",
                                     "findstr /s ntds.dit *.log", "vssadmin list shadows"])
    def test_upkeep_is_quiet(self, cmd):
        assert privilege_escalation(dc([row(4688, process="x.exe", cmdline=cmd)]))["count"] == 0

    def test_a_shadow_copy_on_a_controller_is_only_a_lead_and_elsewhere_nothing(self):
        e = [row(4688, process="vssadmin.exe", cmdline="vssadmin create shadow /for=C:")]
        assert kinds(dc(e), "lead") == ["ntds_theft"] and "T1003.003" not in techs(dc(e))
        assert privilege_escalation(Evidence(events=e, host_meta={"domain_role": 3}))["count"] == 0

    def test_a_copy_on_disk_or_over_a_share(self):
        ev = dc([row(5145, user="x", src_ip="192.0.2.12", target_info="\\\\*\\C$", target_file="temp\\ntds.dit")],
                filesystem=[{"path": "C:\\Temp\\Active Directory\\ntds.dit", "created": "2026-05-02T09:00:00Z", "size": 9},
                            {"path": "C:\\Windows\\NTDS\\ntds.dit", "created": "2024-01-01T00:00:00Z", "size": 9}])
        f = privilege_escalation(ev)["findings"]
        assert len(f) == 2 and any(i.get("path", "").startswith("C:\\Temp") for i in f)

    def test_a_long_script_that_mentions_it_is_a_lead(self):
        ev = dc([row(4104, channel="Microsoft-Windows-PowerShell/Operational",
                     detail="ntdsutil ifm create full " + "x" * 5000)])
        assert kinds(ev, "lead") == ["ntds_theft"] and not kinds(ev, "finding")


class TestKerberoasting:
    BURST = [tgs(f"svc_{c}", f"2026-05-02T09:00:0{i}Z") for i, c in enumerate("abcdef")]

    def test_rc4_alone_is_a_lead_that_says_what_it_needs(self):
        ev = dc([tgs("svc_a", "2026-05-02T09:00:00Z")])
        lead = privilege_escalation(ev)["leads"][0]
        assert lead["technique"] == "" and len(lead["needs"]) == 2 and "T1558.003" not in techs(ev)

    def test_a_burst_alone_is_still_a_lead(self):
        assert kinds(dc(self.BURST), "lead") == ["kerberoasting"] and "T1558.003" not in techs(dc(self.BURST))

    def test_a_burst_that_asked_for_rc4_is_a_finding(self):
        ev = dc(self.BURST + [tgs("svc_b", "2026-05-01T09:00:00Z", enc="0x12", acct="app")])
        assert kinds(ev, "finding") == ["kerberoasting"] and "T1558.003" in techs(ev)

    def test_a_burst_with_the_command_is_a_finding(self):
        ev = dc(self.BURST + [row(4688, process="setspn.exe", cmdline="setspn -T corp -Q */*")])
        assert kinds(ev, "finding") == ["kerberoasting"]

    def test_slow_computer_failed_and_aes_requests_do_not_count(self):
        slow = [tgs(f"svc_{c}", f"2026-05-02T{9 + i:02d}:00:00Z") for i, c in enumerate("abcdef")]
        assert privilege_escalation(dc(slow))["finding_count"] == 0
        quiet = [tgs(f"HOST{c}$", "2026-05-02T09:00:00Z") for c in "abcdef"]
        quiet += [tgs(f"svc_{c}", "2026-05-02T09:00:00Z", status="0x1b") for c in "abcdef"]
        quiet += [tgs(f"svc_{c}", "2026-05-02T09:00:00Z", enc="0x12") for c in "abcdef"]
        assert privilege_escalation(dc(quiet))["count"] == 0


class TestQuietIsQualified:
    def test_unread_logs_are_named(self):
        cov = {"events": [{"log": "Security", "event_id": i, "state": "denied", "error": "x"}
                          for i in (4728, 4732, 4756, 4662, 4769, 4688)]}
        r = privilege_escalation(dc(coverage=cov))
        assert r["count"] == 0 and any("refused" in x for x in r["limits"])
        a = OfflinePlanner().investigate("Any privilege escalation?", dc(coverage=cov))
        assert "not everything that would show it could be checked" in a.text

    def test_a_controller_without_directory_auditing_says_so(self):
        cov = {"events": [{"log": "Security", "event_id": 4662, "state": "read", "error": ""}]}
        assert any("Directory Service Access" in x for x in privilege_escalation(dc(coverage=cov))["limits"])


class TestSampleController:
    def test_the_three_findings_and_their_technique_ids(self):
        ev, _ = load_package(f"{CASE_DIR}/dc-01")
        assert {"T1098.007", "T1003.006", "T1558.003"} <= techs(ev)
        assert privilege_escalation(ev)["finding_count"] == 3
        for host in ("web-01", "db-02"):
            assert privilege_escalation(load_package(f"{CASE_DIR}/{host}")[0])["count"] == 0

    def test_supporting_rows_never_date_the_activity(self):
        # svc_sql's ordinary AES ticket at 08:02 supports the finding; the roast began at 09:22
        ev, _ = load_package(f"{CASE_DIR}/dc-01")
        t = next(t for t in map_attack(ev)["techniques"] if t["id"] == "T1558.003")
        assert t["first_seen"] == "2026-05-02T09:22:04Z"
        roast = next(i for i in privilege_escalation(ev)["findings"] if i["kind"] == "kerberoasting")
        assert "08:02:00Z" in roast["support"][0]

    def test_planner_routes(self):
        ev, _ = load_package(f"{CASE_DIR}/dc-01")
        for q in ("Was there Kerberoasting?", "Any sign of DCSync?", "Was the NTDS database stolen?"):
            a = OfflinePlanner().investigate(q, ev)
            assert a.tool_calls[0].name == "privilege_escalation", q


class TestKerberosOnThePath:
    def setup_method(self):
        self.c = correlate_case(CASE_DIR)
        self.hops = {s["to"]: s for s in self.c["pivot_chain"] if s["kind"] == "pivot"}

    def test_the_controller_confirms_the_kerberos_hop(self):
        s = self.hops["DC-01"]
        assert s["kerberos"]["state"] == "confirmed"
        k = next(x for x in s["corroboration"] if x["kind"] == "kerberos")
        assert "1s before the logon" in k["text"] and "4769" in k["evidence"] and k["side"] == "domain controller"

    def test_an_ntlm_hop_expects_no_ticket(self):
        assert self.hops["DB-02"]["kerberos"]["state"] == "not kerberos"
        assert not any(x["kind"] == "kerberos" for x in self.hops["DB-02"]["corroboration"])

    def test_a_ticket_never_becomes_a_pivot(self, tmp_path):
        assert [s["to"] for s in self.c["pivot_chain"]] == ["WEB-01", "DB-02", "DC-01"]
        t = self.c["tickets_beyond"]
        assert [x["service"] for x in t] == ["fs-03$"] and "a host to collect" in t[0]["reason"]
        assert any("fs-03$" in n and "a lead, not a pivot" in n for n in self.c["notes"])
        assert "FS-03" not in str(self.c["pivot_chain"]) and "FS-03" not in [h["host"] for h in self.c["hosts"]]

    def test_without_the_controller_the_hop_stands_and_says_why(self, tmp_path):
        for h in ("web-01", "db-02"):
            shutil.copytree(f"{CASE_DIR}/{h}", tmp_path / h)
        c = correlate_case(tmp_path)
        assert [s["to"] for s in c["pivot_chain"]] == ["WEB-01", "DB-02"] and c["tickets_beyond"] == []

    def _hop(self, rows, **kw):
        edge = {"source": "A", "dest": "B", "account": "u", "ts": "2026-05-02T10:00:00Z", "auth_package": "Kerberos", **kw}
        base = {"dc": "DC", "package": "p", "event_id": 4769, "account": "u", "service": "b$", "src_ip": "192.0.2.1",
                "source": "A", "host": "B", "evidence": "e", "ts": "2026-05-02T09:59:00Z"}
        return corroborate_hop(edge, [{**base, **r} for r in rows], {})[1]["state"]

    def test_only_this_account_source_and_server_within_a_ticket_lifetime(self):
        assert self._hop([{}]) == "confirmed"
        assert self._hop([{"account": "other"}]) == "not seen"
        assert self._hop([{"source": "C"}]) == "not seen"
        assert self._hop([{"host": "C"}]) == "not seen"
        assert self._hop([{"ts": "2026-05-01T09:00:00Z"}]) == "not seen"        # expired long before
        assert self._hop([{"ts": "2026-05-02T10:05:00Z"}]) == "not seen"        # asked for after the logon
        assert self._hop([]) == "no controller log"
        assert self._hop([{}], account_scope={"scope": "local"}) == "not kerberos"

    def test_the_case_answers_with_it(self):
        case = open_case(CASE_DIR)
        assert case_lateral_movement(case)["tickets_beyond"][0]["account"] == "svc_backup"
        a = CaseOfflinePlanner().investigate("How did the attacker move between hosts?", case)
        assert "DC-01 issued svc_backup a Kerberos ticket" in a.text and "fs-03$" in a.text
