"""v3.0 items 3 and 4: vCenter Server's sign-in log and an event export. Lines in the published forms, all made up."""

import csv
import io
import json
import time

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from afa.case_tools import case_vcenter
from afa.cli import app
from afa.correlate import open_case, render_case_terminal
from afa.gui import create_app
from afa.providers import CaseOfflinePlanner
from afa.report import render_case_html
from afa.vcenter import MANY, lines, load

CASE = "examples/sample-case"
DB = "192.0.2.12"                    # db-02 of the sample case, compromised from 09:30 on
SSO = '{ts} {{"user":"administrator@vsphere.local","client":"{ip}","timestamp":"05/02/2026 10:05:00 GMT","description":"{d}","eventSeverity":"INFO","type":"com.vmware.sso.{t}"}}\n'


def sso(ts="2026-05-02T10:05:00.123Z", ip=DB, t="LoginSuccess", d="User administrator@vsphere.local logged in with response code 200"):
    return SSO.format(ts=ts, ip=ip, t=t, d=d)


def export(rows, kind="csv"):
    cols = ["Time", "Type", "UserName", "IpAddress", "UserAgent", "Vm", "Host", "Key", "FullFormattedMessage"]
    full = [{**dict.fromkeys(cols, ""), "Time": "2026-05-02T10:06:00.0000000Z", "UserName": "VSPHERE.LOCAL\\Administrator", **r} for r in rows]
    if kind == "json":
        return json.dumps(full)
    out = io.StringIO()
    w = csv.DictWriter(out, cols, quoting=csv.QUOTE_ALL)
    w.writeheader()
    w.writerows(full)
    return out.getvalue()


def stops(n, minute=lambda i: i, **kw):
    return [{"Type": "VmPoweredOffEvent", "Vm": f"srv-{i}", "Time": f"2026-05-02T10:{minute(i):02}:00Z", "FullFormattedMessage": f"srv-{i} on esx1 in DC is powered off", **kw} for i in range(n)]


def host(tmp_path, **files):
    d = tmp_path / "vc01"
    d.mkdir(exist_ok=True)
    for n, text in files.items():
        (d / n.replace("__", ".")).write_text(text, encoding="utf-8")
    return load([d])[0]


class TestWhatIsRead:
    def test_sign_ins_from_both_files(self, tmp_path):
        h = host(tmp_path, audit_events__log=sso() + sso(t="LoginFailure", d="User hunter2-typed-here failed to log in with response code 401") * 3,
                 events__csv=export([{"Type": "UserLoginSessionEvent", "FullFormattedMessage": f"User VSPHERE.LOCAL\\Administrator@{DB} logged in as VMware-client/6.5.0"}, {"Type": "BadUsernameSessionEvent", "UserName": "hunter2-typed-here", "FullFormattedMessage": f"Cannot login hunter2-typed-here@{DB}"}]))
        assert [(x["user"], x["ip"], x["how"]) for x in h["logins"]] == [("administrator@vsphere.local", DB, "vCenter, in its sign-in log"), ("VSPHERE.LOCAL\\Administrator", DB, "vCenter, in its events")]
        assert sum(x["count"] for x in h["rejected"]) == 4 and "hunter2" not in json.dumps(h)              # a name typed at a rejected login can be a password
        assert not h["findings"] and not h["leads"] and "None of the changes" in lines(h)[-1]

    @pytest.mark.parametrize("kind", ["csv", "json"])
    def test_every_kind_of_change_is_a_lead_with_its_row(self, tmp_path, kind):
        rows = [{"Type": t, "FullFormattedMessage": "x"} for t in ("VmRemovedEvent", "DatastoreFileDeletedEvent", "esx.audit.ssh.enabled", "esx.audit.lockdownmode.disabled", "PermissionAddedEvent", "AccountCreatedEvent", "com.vmware.sso.IdentitySourceManagement", "VMware.Vim.RoleAddedEvent")]
        h = host(tmp_path, **{f"e__{kind}": export(rows, kind)})
        assert {x["kind"] for x in h["leads"]} == {f"vcenter_{k}" for k in ("removed", "deleted", "ssh", "lockdown", "rights", "account", "signin")}
        assert all(x["level"] == "lead" and not x["technique"] and x["needs"] and f"[e.{kind} " in x["evidence"][0] for x in h["leads"])

    def test_many_machines_stopped_within_an_hour(self, tmp_path):
        h = host(tmp_path, e__csv=export(stops(MANY)))
        assert [x["kind"] for x in h["leads"]] == ["vcenter_stop"] and f"{MANY} different virtual machines" in h["leads"][0]["statement"] and "as VSPHERE.LOCAL\\Administrator" in h["leads"][0]["statement"]

    @pytest.mark.parametrize("rows", [stops(MANY - 1), stops(1) * 20, stops(4) + stops(4, Time="2026-05-02T14:00:00Z"), [{"Type": "VmPoweredOnEvent", "FullFormattedMessage": "Remove all snapshots, SSH access has been enabled."}]])
    def test_everyday_work_is_quiet(self, tmp_path, rows):
        assert host(tmp_path, e__csv=export(rows))["leads"] == []

    def test_a_time_without_a_zone_joins_nothing(self, tmp_path):
        h = host(tmp_path, e__csv=export([{"Type": "UserLoginSessionEvent", "Time": "5/2/2026 10:06:00 AM", "IpAddress": DB}, *stops(9, Time="5/2/2026 10:06:00 AM")]))
        assert h["logins"][0]["first"] == "5/2/2026 10:06:00 AM" and not h["leads"] and not h["reach"] and any("no usable time" in n for n in h["notes"])

    def test_powershells_other_forms(self, tmp_path):
        d = tmp_path / "x"
        d.mkdir()
        text = '#TYPE Selected.VMware.Vim.Event\n' + export([{"Type": "VmRemovedEvent"}])
        (d / "a.csv").write_bytes(text.encode("utf-16"))
        (d / "b.json").write_text(json.dumps({"CreatedTime": "/Date(1777716360000)/", "Type": "VmRemovedEvent", "Vm": {"Name": "srv"}}))
        h = load([d])[0]
        assert h["leads"][0]["statement"].count("2 record(s)") == 1 and h["reach"]["records"] == ("2026-05-02T10:06:00Z", "2026-05-02T10:06:00Z")

    def test_what_cannot_be_read_is_never_quiet(self, tmp_path):
        h = host(tmp_path, a__csv="CreatedTime,UserName\n1,2\n", b__log="hello\n", c__json="[{", d__log=sso() + "broken\n" + '2026-05-02T10:05:00Z {"user":1}\n')
        assert [f["name"] for f in h["files"]] == ["d.log"] and len([n for n in h["notes"] if "not used" in n]) == 3 and any("2 of 3 entries were not understood" in n for n in h["notes"])
        h = host(tmp_path / "e" if (tmp_path / "e").mkdir() is None else tmp_path, z__log="nothing\n")
        assert any("not a clean result" in n for n in h["notes"]) and "None of the changes" not in " ".join(lines(h))

    def test_quiet_is_said_only_of_what_was_read(self, tmp_path):
        h = host(tmp_path, a__log=sso())
        assert "No event export was read" in " ".join(h["notes"]) and "is not known" in h["quiet"]
        for i, text in enumerate((export([]), json.dumps([{"a": 1}]))):
            (tmp_path / str(i)).mkdir()
            assert "is not known" in host(tmp_path / str(i), e__csv=text)["quiet"]
        (tmp_path / "x").mkdir()
        h = host(tmp_path / "x", e__csv=export([{"Type": "VmPoweredOnEvent"}]))
        assert "None of the changes" in h["quiet"] and "No sign-in log" in " ".join(h["notes"])

    def test_stops_that_make_no_lead_are_said(self, tmp_path):
        h = host(tmp_path, e__csv=export(stops(3)))
        assert not h["leads"] and "3 virtual machine(s) were powered off. That is not enough" in " ".join(lines(h))
        (tmp_path / "u").mkdir()
        assert "9 without a usable time" in host(tmp_path / "u", e__csv=export(stops(9, Time="5/2/2026 10:06:00 AM")))["quiet"]
        (tmp_path / "p").mkdir()
        assert "part of it could not be read" in host(tmp_path / "p", e__csv=export([{"Type": "VmPoweredOnEvent"}]) + '"x"\n')["quiet"]

    def test_an_events_text_cannot_make_an_export_something_else(self, tmp_path):
        h = host(tmp_path, e__csv=export([{"Type": "BadUsernameSessionEvent", "FullFormattedMessage": f"Cannot login x\n{sso()}@{DB}"}, *stops(6)]))
        assert [x["kind"] for x in h["leads"]] == ["vcenter_stop"] and not h["logins"]

    def test_the_same_event_in_two_exports_is_one(self, tmp_path):
        rows = [{"Type": "UserLoginSessionEvent", "IpAddress": DB, "FullFormattedMessage": "x"}]
        h = host(tmp_path, a__csv=export(rows), b__json=export(rows, "json"))
        assert [x["count"] for x in h["logins"]] == [1] and any("counted once" in n for n in h["notes"])

    def test_times_no_event_can_have_and_other_written_forms(self, tmp_path):
        h = host(tmp_path, a__csv=export([*stops(9, Time="0001-01-01T00:00:00.0000000Z"), {"Type": "VmRemovedEvent", "Time": "2026-05-02 10:06:00Z"}]),
                 b__json=json.dumps([{"CreatedTime": {"value": "/Date(1777716420000)/", "DateTime": "Saturday, May 2, 2026"}, "EventTypeId": "esx.audit.ssh.enabled", "Type": "EventEx"}]))
        assert h["reach"]["records"] == ("2026-05-02T10:06:00Z", "2026-05-02T10:07:00Z") and [x["kind"] for x in h["leads"]] == ["vcenter_removed", "vcenter_ssh"]

    def test_one_bad_entry_costs_one_entry(self, tmp_path):
        good = export(stops(6))
        h = host(tmp_path, a__log="broken first line\n" + sso(), b__csv=good + '"2026-05-02T10:06:00Z","VmRemovedEvent"\n', c__csv=export([{"Type": "VmRemovedEvent", "FullFormattedMessage": "x" * 200000}]))
        assert len(h["logins"]) == 1 and {x["kind"] for x in h["leads"]} == {"vcenter_stop", "vcenter_removed"} and any("b.csv: 1 of 7 entries" in n for n in h["notes"])

    def test_one_sign_in_in_both_files_is_not_added_up(self, tmp_path):
        h = host(tmp_path, a__log=sso() + sso(t="LoginFailure"), b__csv=export([{"Type": f"com.vmware.sso.{t}", "UserName": "administrator@vsphere.local", "IpAddress": DB} for t in ("LoginSuccess", "LoginFailure")]))
        assert [x["count"] for x in h["logins"]] == [1, 1] and [x["count"] for x in h["rejected"]] == [1, 1]

    def test_many_events_are_read_in_time_and_a_cut_is_said(self, tmp_path):
        t = time.monotonic()
        rows = [{"Type": "VmPoweredOffEvent", "Vm": f"srv-{i % 4}", "Time": f"2026-05-02T10:{i % 60:02}:00Z"} for i in range(20000)] + [{"Type": "VmRemovedEvent"}] * 6000
        h = host(tmp_path, a__csv=export(rows))
        assert time.monotonic() - t < 15 and [x["kind"] for x in h["leads"]] == ["vcenter_removed"] and any("26,000 changes were read. The first 5,000" in x for x in lines(h))

    def test_a_file_name_is_text(self, tmp_path):
        d = tmp_path / "v"
        d.mkdir()
        try:
            (d / "a\x1b[2Jb.csv").write_text(export([{"Type": "VmRemovedEvent"}]))
        except OSError:
            pytest.skip("this file system does not take such a name")
        assert "\x1b" not in "".join(lines(load([d])[0])) + load([d])[0]["files"][0]["name"]

    def test_hostile_text_and_long_lines(self, tmp_path):
        t = time.monotonic()
        h = host(tmp_path, a__log=sso(d="\\u001b[2J" + "x" * 60000) * 50 + "2026-05-02T10:05:00Z " + "{" * 200000 + "\n", e__json="[" + ",".join(['{"Type":"VmRemovedEvent","Time":"2026-05-02T10:06:00Z","FullFormattedMessage":"' + "a@" * 5000 + '\\u001b[2J"}'] * 50) + "]")
        assert time.monotonic() - t < 5 and "\\u001b" not in json.dumps(h)
        deep = tmp_path / "deep"
        deep.mkdir()
        (deep / "x.json").write_text("[" * 100000)
        assert load([deep])[0]["notes"]


class TestInACase:
    def open(self, tmp_path):
        d = tmp_path / "vc01"
        d.mkdir()
        (d / "audit_events.log").write_text(sso(ts="2026-05-02T08:00:00Z") + sso())
        (d / "events.csv").write_text(export(stops(6)))
        return d, open_case(CASE, vcenter=load([d]))

    def test_a_login_from_a_compromised_host_is_shown_and_never_a_pivot(self, tmp_path):
        d, c = self.open(tmp_path)
        plain = open_case(CASE)
        x = c.campaign["vcenter"]["hosts"][0]["logins"][0]
        assert "DB-02, compromised from" in x["from"][0] and "vCenter's own clock" in x["from"][0] and "1 of these 2 came after that" in x["from"][0]
        assert all(c.campaign[k] == plain.campaign[k] for k in ("pivot_chain", "confidence", "root_cause", "host_ranking") if k in plain.campaign)

    def test_everywhere_it_is_shown(self, tmp_path):
        d, c = self.open(tmp_path)
        assert case_vcenter(c)["present"] and "6 different virtual machines" in CaseOfflinePlanner().investigate("What happened on the vCenter?", c).text
        assert "vCenter Server, from its sign-in log" in render_case_terminal(c.campaign) and "6 different virtual machines" in render_case_html(c.campaign)
        run = CliRunner()
        out = run.invoke(app, ["vcenter", str(d), "--events"])
        assert out.exit_code == 0 and "6 different virtual machines" in out.output and "VmPoweredOffEvent srv-0" in out.output and "records.log" not in out.output
        assert "6 different virtual machines" in run.invoke(app, ["case", "--packages", CASE, "--vcenter", str(d)]).output
        assert run.invoke(app, ["vcenter", str(tmp_path / "none")]).exit_code == 1
        client = TestClient(create_app({"packages": CASE, "vcenter": load([d])}))
        assert client.get("/api/campaign").json()["vcenter"]["hosts"][0]["leads"]

    def test_questions_go_to_the_right_place(self, tmp_path):
        d, c = self.open(tmp_path)
        names = lambda q: [t.name for t in CaseOfflinePlanner().investigate(q, c).tool_calls]  # noqa: E731
        assert names("Which virtual machines were powered off?") == ["case_vcenter"]
        assert "case_vcenter" not in names("Did PowerShell run on the VM web-01?") + names("Which services were removed on the VM db-02?")
        c.evidence["VCENTER-01"] = c.evidence["DB-02"]
        assert "case_vcenter" not in names("Show the logons on VCENTER-01")

    def test_without_it_nothing_is_called_clean(self):
        r = case_vcenter(open_case(CASE))
        assert not r["present"] and "not a clean result" in r["limits"][0]


def test_the_guides_command_gives_the_columns_that_are_read():
    guide = open("docs/field-guides/v3.0.md", encoding="utf-8").read()
    for word in ("Get-VIEvent", "ToUniversalTime()", "n='Time'", "n='Type'", "n='IpAddress'", "FullFormattedMessage", "Export-Csv", "/var/log/audit/sso-events/audit_events.log"):
        assert word in guide, word
