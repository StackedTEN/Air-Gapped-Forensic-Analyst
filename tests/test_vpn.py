"""v3.0 item 1: VPN logs, in the vendors' documented forms, and the Windows logons behind them. All made up; addresses are documentation space."""

import gzip
import json
import time

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from afa.cli import app
from afa.correlate import open_case
from afa.gui import create_app
from afa.providers import CaseOfflinePlanner
from afa.report import render_case_html
from afa.timeutil import seconds_between
from afa.vpn import join, load, relate, sentence, zone_of

CASE = "examples/sample-case"
OUT, IN = "198.51.100.77", "192.0.2.201"


def asa(ts, msg, pri=6):
    return f"<166>{ts} fw-01 : %ASA-{pri}-{msg}"


def took(start, end):
    s = int(seconds_between(end, start))
    return f"{s // 3600}h:{s // 60 % 60:02d}m:{s % 60:02d}s"


def asa_session(start="2026-05-02T08:40:00Z", end="2026-05-02T12:00:00Z", user="jdoe", ip=OUT, inside=IN):
    out = [asa(start, f"113039: Group <GP_ALL> User <{user}> IP <{ip}> AnyConnect parent session started."),
           asa(start[:-2] + "2Z", f"722051: Group <GP_ALL> User <{user}> IP <{ip}> IPv4 Address <{inside}> IPv6 address <::> assigned to session")]
    if end:
        out.append(asa(end, f"113019: Group = GP_ALL, Username = {user}, IP = {ip}, Session disconnected. Session Type: SSL, Duration: {took(start, end)}, "
                            "Bytes xmt: 1024, Bytes rcv: 2048, Reason: User Requested", 4))
    return out


def forti(action, when="date=2026-05-02 time=03:40:00 eventtime=1777711200000000000 tz=\"-0500\"", **kw):
    f = {"user": "jdoe", "group": "VPN", "remip": OUT, "tunnelid": "680321789", **kw}
    return f'{when} devname="FG1" logid="0101039947" type="event" subtype="vpn" level="information" action="{action}" ' + " ".join(f'{k}="{v}"' for k, v in f.items())


def gp(event, status="success", private=IN, stage="tunnel", gen="2026/05/02 08:40:00", high="", user="corp\\jdoe"):
    f = [""] * 50
    f[0], f[1], f[2], f[3], f[4], f[6] = "1", gen, "0011", "GLOBALPROTECT", "0", gen
    f[8], f[9], f[12], f[14], f[15], f[17], f[28], f[36], f[47] = event, stage, user, "LAPTOP-7", OUT, private, status, high, "pa-01"
    return "<14>May  2 08:40:01 pa-01 " + ",".join(f)


def sonic(m, msg, when="2026-05-02 08:40:00 UTC", src=f"{OUT}:51000:X1", **kw):
    extra = " ".join(f'{k}="{v}"' for k, v in kw.items())
    return f'<134> id=firewall sn=0017C5000000 time="{when}" fw=203.0.113.1 pri=6 c=16 m={m} msg="{msg}" n=1 usr="jdoe" src={src} {extra}'


def netscaler(kind, session=20, when="05/02/2026:08:40:00 GMT", nat=f'"{IN}"', rest=""):
    return (f"May  2 08:40:00 <local0.info> 203.0.113.5 {when} ns01 0-PPE-0 : default SSLVPN {kind} 209310 0 : Context jdoe@{OUT} - SessionId: {session} - User jdoe - "
            f"Client_ip {OUT} - Nat_ip {nat} - Vserver 203.0.113.5:443 {rest}")


def read(tmp_path, lines, name="vpn.log", **kw):
    p = tmp_path / name
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return load(p, **kw)


class TestEachVendor:
    @pytest.mark.parametrize("vendor, lines, end", [
        ("Cisco ASA", asa_session(), "2026-05-02T12:00:00Z"),
        ("FortiGate", [forti("tunnel-up", tunneltype="ssl-web", reason="login successfully"), forti("tunnel-up", tunneltype="ssl-tunnel", tunnelip=IN),
                       forti("tunnel-down", when="eventtime=1777723200000000000", tunneltype="ssl-tunnel", tunnelip=IN)], "2026-05-02T12:00:00Z"),
        ("GlobalProtect", [gp("gateway-auth", private="", stage="login", high="2026-05-02T03:39:58.000-05:00"), gp("gateway-connected", high="2026-05-02T03:40:00.123-05:00"),
                           gp("gateway-logout", high="2026-05-02T07:00:00.000-05:00")], "2026-05-02T12:00:00Z"),
        ("NetScaler", [netscaler("LOGIN"), netscaler("LOGOUT", when="05/02/2026:12:00:00 GMT", rest='- Start_time "05/02/2026:08:40:00 GMT"')], "2026-05-02T12:00:00Z"),
    ])
    def test_one_login_is_one_session_with_its_address_and_end(self, tmp_path, vendor, lines, end):
        s = read(tmp_path, lines)["sessions"]
        assert len(s) == 1, s
        s = s[0]
        assert (s["vendor"], s["public_ip"], s["assigned_ip"], s["end"]) == (vendor, OUT, IN, end) and s["user"].endswith("jdoe")
        assert s["start"].startswith("2026-05-02T08:") and s["sources"][0] == "vpn.log line 1"

    def test_sonicwall_logins_are_listed_and_the_missing_address_is_said(self, tmp_path):
        v = read(tmp_path, [sonic(1080, "SSL VPN zone remote user login allowed"), sonic(263, "User logged out - logged out by user", "2026-05-02 12:00:00 UTC", sess="sslvpnc", dur="12000")])
        assert [(s["start"], s["end"], s["assigned_ip"]) for s in v["sessions"]] == [("2026-05-02T08:40:00Z", "2026-05-02T12:00:00Z", "")]
        assert any("no message that ties a user to the inside address" in n for n in v["notes"])
        named = read(tmp_path, [sonic(1080, "SSL VPN zone remote user login allowed"), sonic(1110, f"Assigned IP address {IN}")])
        assert named["sessions"][0]["assigned_ip"] == IN and not any("no message that ties" in n for n in named["notes"])

    @pytest.mark.parametrize("line", [
        asa("2026-05-02T08:00:00Z", f"113005: AAA user authentication Rejected : reason = AAA failure : server = 192.0.2.5 : user = jdoe : user IP = {OUT}"),
        asa("2026-05-02T08:00:00Z", f"113015: AAA user authentication Rejected : reason = Invalid password : local database : user = jdoe: : user IP = {OUT}"),
        asa("2026-05-02T08:00:00Z", f"716039: Group <GP> User <jdoe> IP <{OUT}> Authentication: rejected, Session Type: WebVPN."),
        forti("ssl-login-fail", reason="sslvpn_login_permission_denied"), gp("gateway-auth", status="failure", private="", high="2026-05-02T03:40:00-05:00"),
        sonic(32, "User login denied due to bad credentials"), sonic(140, "XAUTH Failed with VPN X, Authentication failure"),
        f'May  2 08:40:00 <local0.warn> 203.0.113.5 05/02/2026:08:40:00 GMT ns01 0-PPE-0 : default AAA LOGIN_FAILED 207028 0 : User jdoe - Client_ip {OUT} - Failure_reason "External authentication server denied access"'])
    def test_a_rejected_login_is_counted_and_never_a_session(self, tmp_path, line):
        v = read(tmp_path, [line] * 3)
        assert not v["sessions"] and [(f["public_ip"], f["count"], f["user_count"]) for f in v["failed"]] == [(OUT, 3, 1)]

    def test_netscaler_without_an_address_of_its_own(self, tmp_path):
        assert read(tmp_path, [netscaler("LOGIN", nat='"Mapped Ip"')])["sessions"][0]["assigned_ip"] == ""

    def test_other_lines_and_files_are_never_read_as_clean(self, tmp_path):
        v = read(tmp_path, [asa("2026-05-02T08:00:00Z", "302013: Built inbound TCP connection 1 for outside:198.51.100.7/1 to inside:192.0.2.1/443"), "hello"])
        assert not v["events"] and any("none of its 2 lines is a VPN login that AFA knows" in n and "not a clean result" in n for n in v["notes"])


class TestTimesAreNeverGuessed:
    OLD = f"113039: Group <G> User <jdoe> IP <{OUT}> AnyConnect parent session started."

    def test_without_a_zone_or_a_year_the_line_is_shown_and_not_dated(self, tmp_path):
        v = read(tmp_path, [f"May 02 2026 08:40:00: %ASA-6-{self.OLD}", f"May  2 08:41:00 fw %ASA-6-{self.OLD.replace('jdoe', 'other')}"])
        assert [s["start"] for s in v["sessions"]] == ["", ""] and {s["stated"] for s in v["sessions"]} == {"2026-05-02 08:40:00", "05-02 08:41:00"}
        assert any("1 line(s) give a time without a zone" in n for n in v["notes"]) and any("1 line(s) give a time without a year" in n for n in v["notes"])

    def test_the_operators_zone_and_year_are_used_and_named(self, tmp_path):
        v = read(tmp_path, [f"May 02 2026 08:40:00: %ASA-6-{self.OLD}", f"May  2 08:41:00 fw %ASA-6-{self.OLD.replace('jdoe', 'other')}"], zone="-05:00", year=2026)
        assert [s["start"] for s in v["sessions"]] == ["2026-05-02T13:40:00Z", "2026-05-02T13:41:00Z"]
        assert any("the zone -05:00 and the year (2026) of each file's first line is the operator's statement" in n for n in v["notes"])

    def test_a_zone_in_the_line_wins(self, tmp_path):
        assert read(tmp_path, [asa("2026-05-02T08:40:00.123456+02:00", self.OLD)], zone="-05:00")["sessions"][0]["start"] == "2026-05-02T06:40:00Z"
        # a relay's own header stands before the device's time
        assert read(tmp_path, [f"May  9 01:00:00 relay 2026-05-02T08:40:00Z fw : %ASA-6-{self.OLD}"], zone="-05:00")["sessions"][0]["start"] == "2026-05-02T08:40:00Z"

    def test_zones(self):
        assert zone_of("") is None and zone_of("UTC") and zone_of("+0530").utcoffset(None).total_seconds() == 19800
        for bad in ("CST6", "+99:00", "Mars/Base"):
            with pytest.raises(ValueError):
                zone_of(bad)


def logon(ts, user="CORP\\jdoe", ip=IN, eid=4624, **kw):
    return {"ts": ts, "event_id": eid, "user": user, "src_ip": ip, "logon_type": "3", "detail": "logon", **kw}


class TestTheJoin:
    def joined(self, tmp_path, *events, lines=None):
        return join(read(tmp_path, lines or asa_session()), [("H", "p", list(events))])

    def test_a_logon_from_the_address_while_the_session_held_it(self, tmp_path):
        r = self.joined(tmp_path, logon("2026-05-02T09:00:00Z"), logon("2026-05-02T09:30:00Z"))
        assert len(r) == 1 and r[0]["logons"] == 2 and r[0]["same_name"] and not r[0]["outside"] and r[0]["public_ip"] == OUT
        assert "an account of the same name (jdoe) logged on to H 2 time(s), first at 2026-05-02T09:00:00Z" in sentence(r[0])

    @pytest.mark.parametrize("event", [
        logon("2026-05-02T08:00:00Z"), logon("2026-05-02T12:30:00Z"), logon("2026-05-02T09:00:00Z", ip="192.0.2.20"), logon("2026-05-02T09:00:00Z", eid=4625),
        logon("2026-05-02T09:00:00Z", user="WEB-01$"), logon("", )])
    def test_no_other_logon_is_joined(self, tmp_path, event):
        assert not self.joined(tmp_path, event)

    def test_a_little_outside_is_said(self, tmp_path):
        assert "within five minutes outside" in sentence(self.joined(tmp_path, logon("2026-05-02T12:03:00Z"))[0])

    def test_an_address_handed_on_belongs_to_the_new_holder(self, tmp_path):
        lines = asa_session(end="") + asa_session(start="2026-05-02T10:00:00Z", user="mia", ip="198.51.100.90")
        r = self.joined(tmp_path, logon("2026-05-02T11:00:00Z", user="mia"), lines=lines)
        assert [x["user"] for x in r] == ["mia"]
        assert self.joined(tmp_path, logon("2026-05-02T09:00:00Z"), lines=lines)[0]["end_known"] == "the address then went to another login"

    def test_a_session_without_an_end_is_followed_for_a_day_and_says_so(self, tmp_path):
        r = self.joined(tmp_path, logon("2026-05-03T08:00:00Z"), lines=asa_session(end=""))
        assert "no end is in the log" in sentence(r[0]) and not self.joined(tmp_path, logon("2026-05-03T09:00:00Z"), lines=asa_session(end=""))

    def test_a_session_without_a_usable_time_joins_nothing(self, tmp_path):
        lines = [x.replace("2026-05-02T08:40:00Z", "May 02 2026 08:40:00").replace("2026-05-02T08:40:02Z", "May 02 2026 08:40:02") for x in asa_session()]
        assert not self.joined(tmp_path, logon("2026-05-02T09:00:00Z"), lines=lines)


class TestTheStart:
    CAMPAIGN = {"entry_host": "H", "entry_ts": "2026-05-02T09:30:00Z", "pivot_chain": [{"kind": "pivot", "account": "svc_backup", "ts": "2026-05-02T09:40:00Z"}]}

    def test_only_a_logon_that_fits_the_intrusion_may_be_its_start(self, tmp_path):
        v = read(tmp_path, asa_session() + asa_session(start="2026-05-02T07:00:00Z", user="svc_scan", inside="192.0.2.202"))
        rows = [("H", "p", [logon("2026-05-02T09:00:00Z")]), ("OTHER", "p", [logon("2026-05-02T09:00:00Z", user="svc_backup"), logon("2026-05-02T09:00:00Z", user="mia", ip="192.0.2.202")])]
        r = relate(v, self.CAMPAIGN, join(v, rows))
        assert [(s["host"], s["account"]) for s in r["starts"]] == [("H", "jdoe"), ("OTHER", "svc_backup")] and r["count"] == 3
        assert "30m 00s before the first activity there" in r["starts"][0]["why"][0]
        assert [o["user"] for o in r["starts"][0]["others"]] == ["svc_scan"] and any("clock was not measured" in x for x in r["limits"])

    def test_a_logon_long_before_or_after_is_not(self, tmp_path):
        v = read(tmp_path, asa_session())
        for ts in ("2026-05-04T09:00:00Z", "2026-05-02T08:50:00Z"):
            assert not relate(v, {**self.CAMPAIGN, "entry_ts": ts, "pivot_chain": []}, join(v, [("H", "p", [logon("2026-05-02T09:00:00Z")])]))["starts"]


@pytest.fixture
def case(tmp_path):
    """The sample case, whose own pivot DB-02 -> DC-01 comes from 192.0.2.12; here a VPN client held an address that reached DC-01."""
    c = open_case(CASE)
    ev = next(e for e in c.evidence["DB-02"].events if e["event_id"] == 4624 and e.get("src_ip"))
    log = tmp_path / "vpn.log"
    log.write_text("\n".join(asa_session(start="2026-05-02T09:00:00Z", user=ev["user"].split("\\")[-1], inside=ev["src_ip"]) + [
        asa("2026-05-02T08:00:00Z", f"113005: AAA user authentication Rejected : reason = AAA failure : server = 192.0.2.5 : user = root : user IP = {OUT}")]))
    return log


class TestAcrossTheTool:
    def test_the_case_its_report_its_answers_and_the_console(self, case):
        c = open_case(CASE, vpn=load(case))
        v = c.campaign["vpn"]
        assert v["starts"] and v["starts"][0]["rejected"] == 1 and "svc_backup" in v["starts"][0]["why"][0]
        assert "WEB-01 had this address when it was collected, so the logon may have come from there" in v["starts"][0]["note"]
        a = CaseOfflinePlanner().investigate("Did they come in through the VPN?", c)
        assert [x.name for x in a.tool_calls] == ["case_vpn"] and "This may be how the intrusion began" in a.text and "Rejected VPN logins" in a.text
        page = render_case_html(c.campaign)
        assert "VPN logins behind the logons" in page and "May be how it began." in page
        body = TestClient(create_app({"packages": CASE, "vpn": load(case)})).get("/api/campaign").json()
        assert json.dumps(body["vpn"]) and body["vpn"]["starts"]

    def test_without_a_log_nothing_is_said_to_be_clean(self):
        c = open_case(CASE)
        a = CaseOfflinePlanner().investigate("Did they come in through the VPN?", c)
        assert "No VPN log was given" in a.text and "not a clean result" in a.text and "VPN logins behind" not in render_case_html(c.campaign)

    def test_the_command_line(self, tmp_path, case):
        run = CliRunner().invoke
        ok = run(app, ["vpn", str(case)])
        assert ok.exit_code == 0 and OUT in ok.output and "rejected:" in ok.output
        assert "may be how it began" in run(app, ["case", "--packages", CASE, "--vpn", str(case)]).output
        assert run(app, ["vpn", str(tmp_path / "none")]).exit_code == 1 and run(app, ["vpn", str(case), "--vpn-zone", "Mars"]).exit_code == 1
        assert run(app, ["gui", "--package", f"{CASE}/db-02", "--vpn", str(case)]).exit_code == 1

    def test_packed_logs_strange_bytes_and_long_lines(self, tmp_path):
        p = tmp_path / "a.log.gz"
        p.write_bytes(gzip.compress(b"\xff\xfe\x00junk\n" + ("\n".join(asa_session()) + "\n").encode()))
        assert len(load(p)["sessions"]) == 1
        (tmp_path / "b.gz").write_bytes(p.read_bytes()[:60])
        assert load(tmp_path / "b.gz")["files"][0]["error"]

    @pytest.mark.parametrize("line", ["%ASA-6-722051: " + "Group User IP " * 4000, "subtype=vpn " + "a=" * 30000, "id=firewall sn=1 m=1080 usr=a " + "a=\"" * 20000,
                                      "SSLVPN LOGIN 1 0 : Context" + " " * 30000, "SSLVPN LOGIN 1 0 : " + "x Nat_ip " * 7000, "%ASA-6-113005: reason = a" + " " * 30000,
                                      "%ASA-6-113005: " + "user = user IP = " * 3500, "%ASA-6-113019: Group " + "User " * 12000, "%ASA-6-751025: Local:" + "1" * 60000,
                                      "Duration: 1d " * 5000 + "%ASA-6-113019: Group = a, Username = b, IP = 192.0.2.1, " + "Duration: " * 4000, "x " * 30000 + "1-PPE-0 SSLVPN LOGIN 1 0 : ",
                                      ",GLOBALPROTECT," * 4000, "SSLVPN LOGIN 1 0 : " + "Context " * 8000, "May 2 " * 10000 + "%ASA-6-113039: x"])
    def test_no_line_can_stall_it(self, tmp_path, line):
        start = time.perf_counter()
        read(tmp_path, [line] * 5)
        assert time.perf_counter() - start < 2


class TestWhatTheReviewFound:
    """Each of these once gave a wrong attribution, a silent loss or a crash."""

    def logout(self, ts, duration, user="jdoe", ip=OUT):
        return asa(ts, f"113019: Group = G, Username = {user}, IP = {ip}, Session disconnected. Session Type: SSL, Duration: {duration}, Bytes xmt: 1, Bytes rcv: 2, Reason: User Requested", 4)

    def held(self, tmp_path, lines, *events, **kw):
        return join(read(tmp_path, lines, **kw), [("H", "p", list(events))])

    @pytest.mark.parametrize("stamp, utc", [("2026-05-02T08:00:00Z:", "08"), ("2026-05-02T08:00:00+02:00:", "06"), ("2026-05-02T08:00:00.123-0500:", "13"), ("May 02 2026 08:00:00 UTC:", "08"),
                                            ("May 02 2026 08:00:00:", "14"), ("Oct 30 2024 16:04:15 FWVPN01 :", "22")])
    def test_a_zone_before_a_colon_is_the_devices_own(self, tmp_path, stamp, utc):
        v = read(tmp_path, [f"<166>{stamp} %ASA-6-113039: Group <G> User <jdoe> IP <{OUT}> AnyConnect parent session started."], zone="-06:00")
        assert v["sessions"][0]["start"][11:13] == utc

    def test_two_devices_of_one_user_keep_their_own_ends(self, tmp_path):
        two = asa_session("2026-05-02T08:00:00Z", "", inside="192.0.2.5") + asa_session("2026-05-02T09:00:00Z", "", inside="192.0.2.6")
        v = read(tmp_path, two + [self.logout("2026-05-02T10:00:00Z", "2h:00m:00s"), self.logout("2026-05-02T18:00:00Z", "9h:00m:00s")])
        assert [(s["assigned_ip"], s["end"][11:13]) for s in v["sessions"]] == [("192.0.2.5", "10"), ("192.0.2.6", "18")]
        unsure = self.held(tmp_path, two + [asa("2026-05-02T10:00:00Z", f"716002: Group <GP_ALL> User <jdoe> IP <{OUT}> WebVPN session terminated: User requested.")], logon("2026-05-02T11:00:00Z", ip="192.0.2.6"))
        assert "one of this user's open sessions ended at 2026-05-02T10:00:00Z and the log does not say which" in sentence(unsure[0])

    def test_a_lost_logout_does_not_swallow_the_next_login(self, tmp_path):
        r = self.held(tmp_path, asa_session("2026-05-02T08:00:00Z", "") + asa_session("2026-05-06T08:00:00Z", ""), logon("2026-05-06T09:00:00Z"), logon("2026-05-04T09:00:00Z"))
        assert [x["vpn_login"] for x in r] == ["2026-05-06T08:00:00Z"]

    def test_an_address_given_out_again_weeks_later_does_not_stretch_the_first_session(self, tmp_path):
        assert not self.held(tmp_path, asa_session("2026-05-01T08:00:00Z", "", user="bob") + asa_session("2026-05-20T08:00:00Z", "", user="eve"), logon("2026-05-15T08:00:00Z"))

    def test_a_logon_after_the_intrusion_is_never_its_start(self, tmp_path):
        v = read(tmp_path, asa_session("2026-05-20T08:40:00Z", "2026-05-20T12:00:00Z"))
        r = relate(v, TestTheStart.CAMPAIGN, join(v, [("OTHER", "p", [logon("2026-05-20T09:00:00Z", user="svc_backup")])]))
        assert r["count"] == 1 and not r["starts"]

    def test_each_logon_goes_to_one_session(self, tmp_path):
        lines = asa_session("2026-05-02T08:00:00Z", "2026-05-02T10:00:00Z", user="bob") + asa_session("2026-05-02T10:01:00Z", "", user="eve")
        r = self.held(tmp_path, lines, logon("2026-05-02T09:00:00Z", user="x"), logon("2026-05-02T10:03:00Z", user="x"), logon("2026-05-02T10:00:20Z", user="x"))
        assert [(x["user"], x["logons"], x["outside"]) for x in r] == [("bob", 2, 1), ("eve", 1, 0)] and "1 of them within five minutes outside" in sentence(r[0])

    def test_the_start_is_shown_first_however_many_others_there_are(self, tmp_path):
        v = read(tmp_path, [x for i in range(90) for x in asa_session("2026-05-02T05:00:00Z", "", user=f"u{i}", inside=f"192.0.2.{i + 1}")] + asa_session())
        joined = join(v, [("H", "p", [logon("2026-05-02T05:10:00Z", user=f"u{i}", ip=f"192.0.2.{i + 1}", eid=4624) for i in range(90)])]) + join(v, [("H", "p", [logon("2026-05-02T09:29:00Z")])])
        c = open_case(CASE).campaign
        for x in joined[:90]:
            x["host"] = "ELSEWHERE"
        c["vpn"] = relate(v, TestTheStart.CAMPAIGN, joined)
        assert len(c["vpn"]["starts"]) == 1 and c["vpn"]["items"][0]["user"] == "jdoe"
        page = render_case_html(c)
        assert "May be how it began." in page and "31 more joined logon(s) are not listed" in page

    def test_the_same_tunnel_number_on_two_firewalls_is_two_sessions(self, tmp_path):
        up = forti("tunnel-up", tunnelip=IN, user="bob", tunnelid="77")
        down = forti("tunnel-down", when="eventtime=1777712400000000000", tunnelip="192.0.2.9", user="eve", tunnelid="77")
        for other in (down.replace("FG1", "FG2"), down):
            assert not read(tmp_path, [up, other])["sessions"][0]["ended"]

    def test_globalprotect_reads_named_events_only(self, tmp_path):
        at = "2026-05-02T10:00:0%s-00:00"
        v = read(tmp_path, [gp("gateway-connected", high="2026-05-02T08:00:00+00:00"), gp("gateway-hip-check", status="failure", high="2026-05-02T09:00:00+00:00"),
                            gp("gateway-logout", high=(at % 0).replace("-00:00", "+00:00")), gp("gateway-config-release", high=(at % 1).replace("-00:00", "+00:00")), gp("gateway-tunnel-latency", high="2026-05-02T10:00:02+00:00")])
        assert [(s["start"][11:16], s["end"][11:16]) for s in v["sessions"]] == [("08:00", "10:00")] and not v["failed"] and not any("no login in the log" in n for n in v["notes"])

    def test_a_bad_line_or_file_costs_only_itself(self, tmp_path):
        v = read(tmp_path, [asa("2026-05-02T08:00:00+99:99", TestTimesAreNeverGuessed.OLD)] + asa_session())
        assert any(s["assigned_ip"] == IN for s in v["sessions"]) and any("no time that can be read" in n for n in v["notes"])
        packed = bytearray(gzip.compress("\n".join(asa_session() * 50).encode()))
        for i in range(20, len(packed), 7):
            packed[i] ^= 0x5A
            (tmp_path / "bad.log.gz").write_bytes(packed)
            load(tmp_path / "bad.log.gz")

    def test_a_user_name_cannot_set_the_address(self, tmp_path):
        v = read(tmp_path, [asa("2026-05-02T08:00:00Z", f"113015: AAA user authentication Rejected : reason = Invalid password : local database : user = x: user IP = 192.0.2.99: user IP = {OUT}"),
                            forti("ssl-login-fail", user='a" remip="192.0.2.98'), asa("2026-05-02T08:00:00Z", f"716039: Group <G> User <x> IP <192.0.2.97> IP <{OUT}> Authentication: rejected")])
        assert {f["public_ip"] for f in v["failed"]} <= {OUT, ""}

    def test_what_has_no_other_half_is_said(self, tmp_path):
        v = read(tmp_path, [self.logout("2026-05-02T12:00:00Z", "1d 0h:20m:00s"), asa("2026-05-02T13:00:00Z", f"716002: Group <G> User <mia> IP <{OUT}> WebVPN session terminated: User requested.")])
        assert v["sessions"][0]["start"] == "2026-05-01T11:40:00Z" and "its login is not in the log" in v["sessions"][0]["note"]
        assert any("1 logout(s) have no login" in n for n in v["notes"]) and any("run from 2026-05-02T12:00:00Z to 2026-05-02T13:00:00Z" in n for n in v["notes"])
        down = forti("tunnel-down", when="eventtime=1777723200000000000", tunnelip=IN, duration="12000")
        assert "the start is the logout less its duration" in sentence(self.held(tmp_path, [down], logon("2026-05-02T09:00:00Z"))[0])
        (tmp_path / "empty").mkdir()
        assert "no VPN log was read" in load(tmp_path / "empty")["notes"][0]

    def test_an_undated_end_is_shown_as_written(self, tmp_path):
        p = tmp_path / "v.log"
        p.write_text(asa_session(end="")[1] + "\n" + self.logout("X", "3h:20m:00s").replace("X", "May  2 12:00:00") + "\n")
        out = CliRunner().invoke(app, ["vpn", str(p)]).output
        assert "until 05-02 12:00:00 (as written)" in out

    def test_ikev1_ikev2_and_ipsec_dialup(self, tmp_path):
        v = read(tmp_path, [f"<134>May 02 2026 08:00:00 UTC: %ASA-6-713228: Group = g, Username = ann, IP = {OUT}, Assigned private IP address 192.0.2.31 to remote user",
                            f"<167>May 02 2026 08:01:00 UTC: %ASA-7-751025: Local:203.0.113.1:4500 Remote:{OUT}:56494 Username:ben Group:G IPv4 Address=192.0.2.32 IPv6 address=invalid-addr-2-0.0.0.0 assigned to session",
                            forti("tunnel-up", user="N/A", xauthuser="cal", assignip="192.0.2.33")])
        assert {(s["user"], s["assigned_ip"], s["public_ip"]) for s in v["sessions"]} == {("ann", "192.0.2.31", OUT), ("ben", "192.0.2.32", OUT), ("cal", "192.0.2.33", OUT)}

    def test_an_unknown_outside_address_borrows_no_rejections(self, tmp_path):
        v = read(tmp_path, asa_session() + [forti("ssl-login-fail", remip="")])
        for s in v["sessions"]:
            s["public_ip"] = ""
        assert relate(v, TestTheStart.CAMPAIGN, join(v, [("H", "p", [logon("2026-05-02T09:00:00Z")])]))["starts"][0]["rejected"] == 0

    @pytest.mark.parametrize("first, second, month, note", [("05/06/2026", "05/20/2026", "05", ""), ("05/06/2026", "20/06/2026", "06", "day first"), ("05/06/2026", "05/07/2026", "05", "read month first"),
                                                            ("2026/06/05", "2026/06/20", "06", "")])
    def test_netscaler_dates_follow_what_the_file_shows(self, tmp_path, first, second, month, note):
        v = read(tmp_path, [netscaler("LOGIN", when=f"{first}:08:40:00 GMT"), netscaler("LOGIN", session=21, when=f"{second}:08:40:00 GMT")])
        assert v["sessions"][0]["start"][5:7] == month and (any(note in n for n in v["notes"]) if note else not any("first" in n and "dates" in n for n in v["notes"]))

    @pytest.mark.parametrize("turned", [False, True])
    def test_new_years_eve(self, tmp_path, turned):
        lines = [f"Dec 31 08:00:00 fw-01 %ASA-6-722051: Group <G> User <jdoe> IP <{OUT}> IPv4 Address <{IN}> IPv6 address <::> assigned to session", self.logout("Y", "24h:00m:00s").replace("Y", "Jan  1 08:00:00")]
        v = read(tmp_path, lines[::-1] if turned else lines, zone="UTC", year=2027 if turned else 2026)
        assert [(s["start"], s["end"]) for s in v["sessions"]] == [("2026-12-31T08:00:00Z", "2027-01-01T08:00:00Z")]

    def test_an_export_with_the_newest_line_first(self, tmp_path):
        lines = asa_session("2026-05-02T08:00:00Z", "2026-05-02T10:00:02Z")[1:] + asa_session("2026-05-02T10:00:00Z", "")[1:]
        assert [(s["start"][11:], s["ended"]) for s in read(tmp_path, lines[::-1])["sessions"]] == [("08:00:02Z", True), ("10:00:02Z", False)]

    def test_the_same_log_twice_counts_once(self, tmp_path):
        for d in ("a", "b"):
            (tmp_path / "logs" / d).mkdir(parents=True)
            (tmp_path / "logs" / d / "vpn.log").write_text("\n".join(asa_session()) + "\n")
        (tmp_path / "logs" / "b" / "vpn.log.1").write_text(asa("2026-05-01T08:00:00Z", TestTimesAreNeverGuessed.OLD))
        v = load(tmp_path / "logs")
        assert len(v["sessions"]) == 2 and any("b/vpn.log is the same file as a/vpn.log" in n for n in v["notes"]) and v["sessions"][0]["sources"][0] == "b/vpn.log.1 line 1"

    @pytest.mark.parametrize("q, vpn", [("Which remote access tools ran, such as AnyDesk?", False), ("Was RDP remote access used between hosts?", False), ("is there persistence through fortinet client service?", False),
                                        ("Who logged in through GlobalProtect?", True), ("Show the VPN sessions", True)])
    def test_only_a_vpn_question_goes_to_the_vpn_log(self, q, vpn):
        assert ("case_vpn" in [t.name for t in CaseOfflinePlanner().investigate(q, open_case(CASE)).tool_calls]) == vpn

    def test_options_without_a_log_are_refused(self):
        assert CliRunner().invoke(app, ["case", "--packages", CASE, "--vpn-zone", "UTC"]).exit_code == 1

    def test_a_large_case_is_quick(self, tmp_path):
        v = {"sessions": [{"user": f"u{i}", "vendor": "v", "public_ip": OUT, "assigned_ip": f"192.0.2.{i % 250}", "start": z, "held_from": z, "end": "", "ended": False, "unsure": "", "cut": "", "device": "", "note": "", "machine": "",
                           "sources": [f"l{i}"]} for i in range(20000) for z in [f"2026-05-{i % 28 + 1:02d}T{i % 24:02d}:{i % 60:02d}:00Z"]]}
        start = time.perf_counter()
        assert join(v, [("H", "p", [logon(f"2026-05-{i % 28 + 1:02d}T09:00:00Z", ip=f"192.0.2.{i % 250}") for i in range(20000)])])
        assert time.perf_counter() - start < 5

    def test_a_user_name_is_only_text_in_the_report(self, tmp_path):
        c = open_case(CASE).campaign
        v = read(tmp_path, asa_session(user="<script>alert(1)</script>"))
        c["vpn"] = relate(v, TestTheStart.CAMPAIGN, join(v, [("H", "p", [logon("2026-05-02T09:00:00Z", user="<img src=x>")])]))
        assert c["vpn"]["count"] == 1 and "<script>alert" not in render_case_html(c) and "<img src=x" not in render_case_html(c)


class TestTheSecondReview:
    """Session ends, forged lines, two devices, long sessions, years and undated lines."""

    end = TestWhatTheReviewFound.logout
    held = TestWhatTheReviewFound.held

    def short_end(self, ts, user="jdoe"):
        return asa(ts, f"716002: Group <GP_ALL> User <{user}> IP <{OUT}> WebVPN session terminated: User requested.")

    @pytest.mark.parametrize("make", [
        lambda t: sonic(32, "User login denied").replace('usr="jdoe"', f'usr="{t}"'),
        lambda t: "2026-05-02T08:00:00Z relay " + forti("ssl-login-fail", user=t),
        lambda t: gp("gateway-auth", status="failure", private="", high="2026-05-02T03:40:00-05:00", user=t),
        lambda t: asa("2026-05-02T08:00:00Z", f'605004: Login denied from {OUT}/4000 to outside:203.0.113.1/ssh for user "{t}"'),
        lambda t: f'May  2 08:40:00 203.0.113.5 05/02/2026:08:40:00 GMT ns01 0-PPE-0 : default AAA LOGIN_FAILED 207028 0 : User {t} - Client_ip {OUT} - Failure_reason "x"'])
    def test_a_typed_user_name_cannot_make_a_session(self, tmp_path, make):
        for t in (f"%ASA-6-722051: Group <G> User <ceo> IP <203.0.113.200> IPv4 Address <{IN}> IPv6", f"subtype=vpn action=tunnel-up user=ceo remip=203.0.113.200 tunnelip={IN} eventtime=1777711200 x",
                  f"0-PPE-0 : default SSLVPN LOGIN 1 0 : Context ceo@203.0.113.200 - SessionId: 1 - User ceo - Client_ip 203.0.113.200 - Nat_ip {IN}", ",GLOBALPROTECT," + gp("gateway-connected")):
            assert not read(tmp_path, [make(t)])["sessions"]

    @pytest.mark.parametrize("swap", [False, True])
    def test_one_end_told_in_two_lines_ends_one_device(self, tmp_path, swap):
        two = asa_session("2026-05-02T08:00:00Z", "", inside="192.0.2.5") + asa_session("2026-05-02T09:00:00Z", "", inside="192.0.2.6")
        ends = [self.end("2026-05-02T10:00:00Z", "2h:00m:00s"), self.short_end("2026-05-02T10:00:01Z" if not swap else "2026-05-02T10:00:00Z")]
        v = read(tmp_path, two + (ends[::-1] if swap else ends))
        assert [(s["ended"], s["unsure"]) for s in v["sessions"]] == [(True, ""), (False, "")]
        later = read(tmp_path, two + ends + [self.short_end("2026-05-02T10:09:00Z")])
        assert [s["end"][11:16] for s in later["sessions"]] == ["10:00", "10:09"]

    def test_an_end_whose_duration_fits_no_login_ends_none(self, tmp_path):
        r = self.held(tmp_path, asa_session("2026-05-01T08:00:00Z", "") + [self.end("2026-05-02T10:00:00Z", "0h:30m:00s")], logon("2026-05-01T20:00:00Z"))
        assert r[0]["end_known"].startswith("no end is in the log")
        assert len(read(tmp_path, asa_session("2026-05-01T08:00:00Z", "") + [self.end("2026-05-02T10:00:00Z", "0h:30m:00s")])["sessions"]) == 2

    def test_a_reconnect_shares_its_end_and_an_old_session_does_not(self, tmp_path):
        again = asa_session("2026-05-02T08:00:00Z", "") + asa_session("2026-05-02T09:00:00Z", "") + [self.end("2026-05-02T10:00:00Z", "2h:00m:00s")]
        assert [s["ended"] for s in read(tmp_path, again)["sessions"]] == [True, True]
        old = asa_session("2026-05-02T08:00:00Z", "") + asa_session("2026-05-08T08:00:00Z", "") + [self.end("2026-05-08T10:00:00Z", "2h:00m:00s")]
        assert [s["ended"] for s in read(tmp_path, old)["sessions"]] == [False, True] and not self.held(tmp_path, old, logon("2026-05-05T08:00:00Z"))

    def test_two_addresses_with_one_end_and_no_duration(self, tmp_path):
        same = asa_session("2026-05-02T08:00:00Z", "") + asa_session("2026-05-02T09:00:00Z", "") + [self.short_end("2026-05-02T10:00:00Z")]
        assert [s["ended"] for s in read(tmp_path, same)["sessions"]] == [True, True]

    def test_a_lost_logout_does_not_blur_the_next_days(self, tmp_path):
        def g(event, d, h, ip=""):
            return gp(event, private=ip, high=f"2026-05-0{d}T{h}:00+00:00")
        v = read(tmp_path, [g("gateway-connected", 2, "08:00", "192.0.2.5"), g("gateway-connected", 4, "08:00", "192.0.2.6"), g("gateway-getconfig", 4, "08:30"), g("gateway-logout", 4, "10:00"),
                            g("gateway-connected", 5, "08:00", "192.0.2.7"), g("gateway-logout", 5, "10:00")])
        assert [(s["assigned_ip"][-1], s["end"][:13]) for s in v["sessions"]] == [("5", ""), ("6", "2026-05-04T10"), ("7", "2026-05-05T10")]
        soon = read(tmp_path, [g("gateway-connected", 2, "08:00", "192.0.2.5"), g("gateway-connected", 2, "12:00", "192.0.2.6")])
        assert not join(soon, [("H", "p", [logon("2026-05-02T13:00:00Z", ip="192.0.2.5")])])
        lost = asa_session("2026-05-02T08:00:00Z", "", inside="192.0.2.5") + asa_session("2026-05-04T08:00:00Z", "", inside="192.0.2.6") + [self.short_end("2026-05-04T10:00:00Z")]
        assert [s["ended"] for s in read(tmp_path, lost)["sessions"]] == [False, True]

    def test_an_address_that_comes_hours_after_the_login_belongs_to_it(self, tmp_path):
        up = [forti("tunnel-up", when=f"eventtime={1777711200 + 7200 * i}000000000", **({"tunnelip": IN} if i else {})) for i in range(2)]
        s = read(tmp_path, up)["sessions"]
        assert len(s) == 1 and (s[0]["start"][11:13], s[0]["held_from"][11:13]) == ("08", "10")

    def test_two_firewalls_with_one_pool_are_both_named(self, tmp_path):
        lines = asa_session("2026-05-02T08:00:00Z", "", user="ann") + [x.replace("fw-01", "fw-02") for x in asa_session("2026-05-02T09:00:00Z", "2026-05-02T09:30:00Z", user="bob")]
        r = self.held(tmp_path, lines, logon("2026-05-02T09:10:00Z", user="x"))
        assert {x["user"] for x in r} == {"ann", "bob"} and all("one of ann (fw-01) and bob (fw-02)" in x["note"] for x in r)
        assert [x["user"] for x in self.held(tmp_path, lines, logon("2026-05-02T09:40:00Z", user="x"))] == ["ann"]

    def test_the_last_logon_before_the_event_counts(self, tmp_path):
        v = read(tmp_path, asa_session("2026-05-02T08:00:00Z", "2026-05-06T18:00:00Z"))
        c = {"entry_host": "H", "entry_ts": "2026-05-06T09:30:00Z", "pivot_chain": []}
        r = relate(v, c, join(v, [("H", "p", [logon("2026-05-02T09:00:00Z"), logon("2026-05-06T09:20:00Z"), logon("2026-05-06T11:00:00Z")])]))
        assert "10m 00s before the first activity" in r["starts"][0]["why"][0] and "times" not in r["items"][0]
        assert not relate(v, c, join(v, [("H", "p", [logon("2026-05-06T09:31:00Z")])]))["starts"]

    def test_an_account_seen_weeks_before_it_moved_is_not_a_start(self, tmp_path):
        v = read(tmp_path, asa_session("2026-05-02T08:00:00Z", "2026-05-02T18:00:00Z"))
        for ts, n in (("2026-05-08T09:00:00Z", 1), ("2026-05-12T09:00:00Z", 0)):
            c = {"entry_host": "Z", "entry_ts": ts, "pivot_chain": [{"kind": "pivot", "account": "jdoe", "ts": ts}]}
            assert len(relate(v, c, join(v, [("H", "p", [logon("2026-05-02T09:00:00Z")])]))["starts"]) == n

    def old(self, *days):
        return [f"{d} 08:00:00 fw-01 %ASA-6-113039: Group <G> User <u{i}> IP <{OUT}> AnyConnect parent session started." for i, d in enumerate(days)]

    def test_years(self, tmp_path):
        def years(*days):
            v = read(tmp_path, self.old(*days), zone="UTC", year="2026")
            assert any("Check that this is right" in n for n in v["notes"])
            return {s["user"]: s["start"][:7] for s in v["sessions"]}
        assert years("Jan 10", "Jul 10") == {"u0": "2026-01", "u1": "2026-07"}
        assert years("Nov 10", "Dec 10", "Jan 10", "Feb 10") == {"u0": "2026-11", "u1": "2026-12", "u2": "2027-01", "u3": "2027-02"}
        assert years("Feb 10", "Jan 10", "Dec 10") == {"u0": "2026-02", "u1": "2026-01", "u2": "2025-12"}

    def test_each_file_can_have_its_year(self, tmp_path):
        d = tmp_path / "logs"
        d.mkdir()
        (d / "vpn-20261231.log").write_text(self.old("Dec 31")[0])
        (d / "vpn-20270101.log").write_text(self.old("Jan 01")[0].replace("u0", "v0"))
        assert {s["start"][:10] for s in load(d, "UTC", "2026,vpn-2027*=2027")["sessions"]} == {"2026-12-31", "2027-01-01"}
        assert any("lie more than half a year apart" in n for n in load(d, "UTC", "2026")["notes"])
        with pytest.raises(ValueError):
            load(d, "UTC", "26")

    def test_odd_digits_cost_one_line(self, tmp_path):
        bad = [forti("tunnel-down", when="eventtime=\u00b2\u00b2\u00b2\u00b2\u00b2\u00b2\u00b2\u00b2\u00b2\u00b2", duration="\u00b2\u00b2"), sonic(263, "User logged out", dur="\u00b3")]
        assert any(s["assigned_ip"] == IN for s in read(tmp_path, bad + asa_session())["sessions"])

    def test_two_outside_addresses_in_one_netscaler_line_are_none(self, tmp_path):
        line = f'x 05/02/2026:08:40:00 GMT ns01 0-PPE-0 : default AAA LOGIN_FAILED 207028 0 : User x - Client_ip 192.0.2.99 - Client_ip {OUT} - Failure_reason "x"'
        assert read(tmp_path, [line])["failed"][0]["public_ip"] == ""

    def test_undated_lines_are_kept_apart(self, tmp_path):
        up = [f"May {d} 2026 08:00:00 fw-01 : %ASA-6-722051: Group <G> User <jdoe> IP <{OUT}> IPv4 Address <{IN}> IPv6 address <::> assigned to session" for d in ("02", "09")]
        assert [s["stated"][:10] for s in read(tmp_path, up)["sessions"]] == ["2026-05-02", "2026-05-09"]
        down = self.end("X", "1h:00m:00s").replace("X", "May 02 2026 09:00:00")
        for lines in ([up[0], down], [down, up[0]]):
            v = read(tmp_path, lines)
            assert v["sessions"][0]["ended"] and not any("no login" in n for n in v["notes"])

    def test_overlapping_files_count_a_line_once(self, tmp_path):
        d = tmp_path / "logs"
        d.mkdir()
        no = [asa(f"2026-05-02T08:00:0{i // 2}Z", f"113005: AAA user authentication Rejected : reason = AAA failure : server = 192.0.2.5 : user = root : user IP = {OUT}") for i in range(4)]
        (d / "a.log").write_text("\n".join(no))
        (d / "b.log").write_text("\n".join(no + asa_session()))
        v = load(d)
        assert v["failed"][0]["count"] == 4 and any("4 line(s) are in more than one file" in n for n in v["notes"])
