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
from afa.vpn import join, load, relate, sentence, zone_of

CASE = "examples/sample-case"
OUT, IN = "198.51.100.77", "192.0.2.201"


def asa(ts, msg, pri=6):
    return f"<166>{ts} fw-01 : %ASA-{pri}-{msg}"


def asa_session(start="2026-05-02T08:40:00Z", end="2026-05-02T12:00:00Z", user="jdoe", ip=OUT, inside=IN):
    out = [asa(start, f"113039: Group <GP_ALL> User <{user}> IP <{ip}> AnyConnect parent session started."),
           asa(start[:-2] + "2Z", f"722051: Group <GP_ALL> User <{user}> IP <{ip}> IPv4 Address <{inside}> IPv6 address <::> assigned to session")]
    if end:
        out.append(asa(end, f"113019: Group = GP_ALL, Username = {user}, IP = {ip}, Session disconnected. Session Type: SSL, Duration: 3h:20m:00s, "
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
        assert any("the zone -05:00 and the year 2026 is the operator's statement" in n for n in v["notes"])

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
        assert len(r) == 1 and r[0]["logons"] == 2 and r[0]["same_account"] and not r[0]["edge"] and r[0]["public_ip"] == OUT
        assert "the same account logged on to H 2 time(s), first at 2026-05-02T09:00:00Z" in sentence(r[0])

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
        assert self.joined(tmp_path, logon("2026-05-02T09:00:00Z"), lines=lines)[0]["end_known"].startswith("the address went to")

    def test_a_session_without_an_end_is_followed_for_a_day_and_says_so(self, tmp_path):
        r = self.joined(tmp_path, logon("2026-05-03T08:00:00Z"), lines=asa_session(end=""))
        assert "no end is in the log" in sentence(r[0]) and not self.joined(tmp_path, logon("2026-05-03T09:00:00Z"), lines=asa_session(end=""))

    def test_a_session_without_a_usable_time_joins_nothing(self, tmp_path):
        lines = [x.replace("2026-05-02T08:40:00Z", "May 02 2026 08:40:00").replace("2026-05-02T08:40:02Z", "May 02 2026 08:40:02") for x in asa_session()]
        assert not self.joined(tmp_path, logon("2026-05-02T09:00:00Z"), lines=lines)


class TestTheStart:
    CAMPAIGN = {"entry_host": "H", "entry_ts": "2026-05-02T09:30:00Z", "pivot_chain": [{"kind": "pivot", "account": "svc_backup"}]}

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
        assert v["starts"] and v["starts"][0]["failed_before"] == 1 and "svc_backup" in v["starts"][0]["why"][0]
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
                                      ",GLOBALPROTECT," * 4000, "SSLVPN LOGIN 1 0 : " + "Context " * 8000, "May 2 " * 10000 + "%ASA-6-113039: x"])
    def test_no_line_can_stall_it(self, tmp_path, line):
        start = time.perf_counter()
        read(tmp_path, [line] * 5)
        assert time.perf_counter() - start < 2
