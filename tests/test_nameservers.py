"""v2.16 item 7: a DHCP server's audit log and a DNS server's debug log. Lines in the vendors' published form, made up."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from afa.case_tools import case_name_records
from afa.cli import app
from afa.correlate import Case, load_case, open_case
from afa.loader import Evidence
from afa.nameservers import _confirm, _local, _offsets, _order, _utc, asked_for, dns_name, holder, read_dhcp, read_dns, records
from afa.providers import CaseOfflinePlanner
from afa.targets import ASKED, MANY, find_targets

CASE = Path("examples/sample-case")
CHICAGO = [{"from": "2026-03-08T08:00:00.0000000Z", "minutes": -300}, {"from": "2026-11-01T07:00:00Z", "minutes": -360}]
META = {"utc_offsets": CHICAGO, "time_zone": "Central Standard Time", "short_date": "M/d/yyyy"}
HEAD = "\t\tMicrosoft DHCP Service Activity Log\n\nEvent ID  Meaning\n00\tThe log was started.\n16\tA lease was deleted.\n\nID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name, TransactionID\n"
DHCP = HEAD + """00,05/02/26,00:00:01,Started,,,,,0,6,,,
10,05/02/26,04:00:00,Assign,192.0.2.50,PC-7.corp.example,0050560000A7,,11,0,,,
11,05/02/26,05:10:00,Renew,192.0.2.51,PC-8,0050560000A8,,12,0,,,
12,05/02/26,05:20:00,Release,192.0.2.51,PC-8,0050560000A8,,13,0,,,
10,05/02/26,06:00:00,Assign,192.0.2.50,PC-9,0050560000A9,,14,0,,,
"""
DNS = """DNS Server log file creation at 5/2/2026 12:00:01 AM
Message logging key (for packets - other items use a subset of these fields):
\tField #  Information         Values

5/2/2026 4:29:58 AM 0E70 PACKET  000001D1B80209E0 UDP Rcv 192.0.2.50     5b47   Q [0001   D   NOERROR] A      (6)beacon(6)evilc2(7)example(0)
5/2/2026 4:29:58 AM 0E70 PACKET  000001D1B80209E0 UDP Snd 203.0.113.9    1b47   Q [0001   D   NOERROR] A      (6)beacon(6)evilc2(7)example(0)
5/2/2026 4:29:58 AM 0E70 PACKET  000001D1B80209E0 UDP Rcv 203.0.113.9    1b47 R Q [8081   DR  NOERROR] A      (6)beacon(6)evilc2(7)example(0)
5/2/2026 4:39:58 AM 0E70 PACKET  000001D1B80209E1 UDP Rcv 192.0.2.50     5b48   Q [0001   D   NOERROR] A      (6)beacon(6)evilc2(7)example(0)
5/2/2026 4:40:00 AM 0E70 PACKET  000001D1B80209E2 TCP Rcv 192.0.2.77     5b49   Q [0001   D   NOERROR] AAAA   (3)www(9)notevilc2(7)example(0)
5/2/2026 4:41:00 AM 0E70 EVENT   The DNS server has started.
"""


def files(tmp_path, **texts):
    out = []
    for name, (text, written) in texts.items():
        (tmp_path / f"{name}.log").write_text(text, encoding="utf-8")
        out.append((f"raw/{name}.log", tmp_path / f"{name}.log", written))
    return out


@pytest.fixture
def dhcp(tmp_path):
    return read_dhcp(files(tmp_path, sat=(DHCP, "2026-05-02T11:00:02Z")), META)


@pytest.fixture
def dns(tmp_path):
    return read_dns(files(tmp_path, dns=(DNS, "2026-05-02T09:41:00Z")), META)


def case(**logs):
    ev = {"SRV": Evidence(host_name="SRV", host_meta={"ips": ["192.0.2.2"]}, **logs),
          "WEB": Evidence(host_name="WEB", host_meta={"ips": ["192.0.2.11"]}, events=[{"event_id": 4624, "ts": t, "channel": "Security", "computer": "WEB", "user": "jdoe", "src_ip": ip, "src_host": "", "detail": "x"}
                                                                                      for ip, t in (("192.0.2.50", "2026-05-02T10:00:00Z"), ("192.0.2.51", "2026-05-02T10:30:00Z"))])}
    return Case({"hosts": [{"host": h, "ips": [], "c2": [], "compromised": False, "attack_start": ""} for h in ev], "directed_edges": [], "rejected": [], "shared_indicators": {}}, ev, {h: f"pkg/{h}" for h in ev})


class TestTimes:
    def test_a_time_that_exists_twice_or_never_is_no_time(self):
        o = _offsets({"utc_offsets": [{"from": "2026-03-08T08:00:00Z", "minutes": -300}, {"from": "2026-11-01T07:00:00Z", "minutes": -360}, {"from": "2027-03-14T08:00:00Z", "minutes": -300}]})
        assert _utc(_local("11/01/26", "00:30:00", "mdy"), o) == "2026-11-01T05:30:00Z"
        assert _utc(_local("11/01/26", "01:30:00", "mdy"), o) == ""                  # this hour came twice
        assert _utc(_local("03/14/27", "02:30:00", "mdy"), o) == ""                  # and this one never
        assert _utc(_local("01/01/26", "02:30:00", "mdy"), o) == ""                  # before what is known
        assert _utc(None, o) == "" and _offsets({"utc_offsets": [3, {"from": "x"}, {"from": "2026-01-01T00:00:00Z", "minutes": 9999}]}) == []

    def test_every_published_date_form(self):
        want = _local("5/2/2026", "4:29:58 PM", "mdy")
        assert want.hour == 16
        for d, c, o in (("02.05.2026", "16:29:58", "dmy"), ("2026-05-02", "16:29:58", "ymd"), ("02/05/2026", "16.29.58", "dmy"), ("05/02/26", "16:29:58", "mdy")):
            assert _local(d, c, o) == want
        assert _local("31/12/2026", "1:00:00", "mdy") is None and _local("5/2/2026", "13:00:00 PM", "mdy") is None
        assert [_order(p) for p in ("M/d/yyyy", "dd.MM.yyyy", "yyyy-MM-dd", "", "x")] == ["mdy", "dmy", "ymd", "", ""]

    def test_the_last_write_settles_the_order_and_nothing_is_guessed(self):
        o = _offsets(META)
        assert _confirm({"f": ("5/2/2026", "4:41:00 AM")}, {"f": "2026-05-02T09:41:10Z"}, ["mdy", "dmy", "ymd"], o) == ("mdy", "f")
        assert _confirm({"f": ("5/2/2026", "4:41:00 AM")}, {"f": "2026-05-02T04:41:00Z"}, ["mdy", "dmy"], o) == ("", "")      # another zone than the server's
        assert _confirm({"f": ("5/2/2026", "4:41:00 AM")}, {}, ["mdy"], o) == ("", "")

    def test_unconfirmed_times_join_nothing(self, tmp_path):
        r = read_dhcp(files(tmp_path, sat=(DHCP, "2026-05-02T20:00:00Z")), META)
        assert not r["confirmed"] and all(not x["ts"] for x in r["rows"]) and len(r["rows"]) == 4
        assert holder({"SRV": Evidence(dhcp=r)}, "192.0.2.50", "2026-05-02T10:00:00Z") == {}
        said = records({"SRV": Evidence(dhcp=r)}, "192.0.2.50")
        assert said["lease_count"] == 2 and "could not be confirmed" in said["notes"][0]


class TestLeases:
    def test_who_held_an_address_depends_on_the_moment(self, dhcp):
        ev = {"SRV": Evidence(dhcp=dhcp)}
        who = lambda ip, t: holder(ev, ip, f"2026-05-02T{t}Z").get("name", "")  # noqa: E731
        assert who("192.0.2.50", "10:00:00") == "PC-7.corp.example" and who("192.0.2.50", "11:00:00") == "PC-9"
        assert who("192.0.2.50", "08:59:00") == ""                                  # before the first lease
        assert who("192.0.2.51", "10:15:00") == "PC-8" and who("192.0.2.51", "10:30:00") == ""      # released
        assert holder(ev, "192.0.2.50", "2026-05-02T12:30:00Z") == {} and holder(ev, "192.0.2.50", "") == {}

    def test_no_name_where_the_logs_leave_room_for_another(self, tmp_path):
        day = lambda d, rows: "".join(f"{i},05/0{d}/26,{t},x,{ip},{n},{m},\n" for i, t, ip, n, m in rows)  # noqa: E731
        lease, idle = ("10", "09:00:00", "192.0.2.60", "PC-A", "AA"), ("24", "22:00:00", "", "", "")
        fri, sat, sun = day(1, [lease, idle]), day(2, [("24", "01:00:00", "", "", ""), idle]), day(3, [("24", "01:00:00", "", "", ""), idle])
        w = {"fri": "2026-05-02T03:00:00Z", "sat": "2026-05-03T03:00:00Z", "sun": "2026-05-04T03:00:00Z"}
        def who(ts="2026-05-03T12:00:00Z", more=None, **texts):
            ev = {"S": Evidence(dhcp=read_dhcp(files(tmp_path, **{k: (v, w[k]) for k, v in texts.items()}), META)), **({"T": more} if more else {})}
            return holder(ev, "192.0.2.60", ts).get("name", "")
        assert who(fri=fri, sat=sat, sun=sun) == "PC-A"
        assert who(fri=fri, sun=sun) == ""                                         # Saturday's file is missing
        assert who("2026-05-08T12:00:00Z", fri=fri, sat=sat, sun=sun) == ""        # after the log ends
        assert who(fri=fri, sat=sat + day(2, [("02", "23:00:00", "", "", "")]), sun=sun) == ""        # the log was paused
        freed = Evidence(dhcp=read_dhcp(files(tmp_path, t=(day(2, [("12", "02:00:00", "192.0.2.60", "PC-A", "AA")]) + day(3, [idle]), w["sun"])), META))
        assert who(more=freed, fri=fri, sat=sat, sun=sun) == ""                    # the other server let it go

    def test_a_record_without_a_usable_time_leaves_no_answer(self, tmp_path):
        line = "{},{},{},x,192.0.2.70,{},{},\n"
        night = "".join(line.format(*x) for x in (("10", "11/01/26", "00:10:00", "OLD", "AA"), ("12", "11/01/26", "01:20:00", "OLD", "AA"), ("10", "11/01/26", "01:30:00", "NEW", "BB"))) + "24,11/01/26,12:00:00,x,,,,\n"
        one = read_dhcp(files(tmp_path, n=(night, "2026-11-01T18:00:00Z")), META)
        assert one["confirmed"] and holder({"A": Evidence(dhcp=one)}, "192.0.2.70", "2026-11-01T14:00:00Z") == {}        # the hour that came twice
        assert holder({"A": Evidence(dhcp=one)}, "192.0.2.70", "2026-11-01T05:15:00Z") == {}
        sure = read_dhcp(files(tmp_path, a=(line.format("10", "05/02/26", "04:00:00", "OLD", "AA") + "24,05/02/26,06:00:00,x,,,,\n", "2026-05-02T11:00:00Z")), META)
        assert holder({"A": Evidence(dhcp=sure)}, "192.0.2.70", "2026-05-02T10:30:00Z")["name"] == "OLD"
        other = read_dhcp(files(tmp_path, b=(line.format("10", "05/02/26", "05:00:00", "NEW", "BB"), "2026-05-09T11:00:00Z")), META)
        assert not other["confirmed"] and holder({"A": Evidence(dhcp=sure), "B": Evidence(dhcp=other)}, "192.0.2.70", "2026-05-02T10:30:00Z") == {}

    def test_a_busy_server_does_not_push_another_out_of_sight(self, tmp_path):
        busy = "".join(f"11,05/02/26,05:{m:02}:00,x,192.0.2.71,OLD,AA,\n" for m in range(60)) + "24,05/02/26,06:30:00,x,,,,\n"
        a = read_dhcp(files(tmp_path, a=(busy, "2026-05-02T11:30:00Z")), META)
        b = read_dhcp(files(tmp_path, b=("10,05/02/26,04:00:00,x,192.0.2.71,NEW,BB,\n24,05/02/26,06:30:00,x,,,,\n", "2026-05-02T11:30:00Z")), META)
        assert holder({"A": Evidence(dhcp=a), "B": Evidence(dhcp=b)}, "192.0.2.71", "2026-05-02T11:00:00Z") == {}
        assert holder({"A": Evidence(dhcp=a)}, "192.0.2.71", "2026-05-02T11:00:00Z")["name"] == "OLD"

    def test_past_the_cap_the_newest_stay(self, tmp_path, monkeypatch):
        import afa.nameservers as ns
        monkeypatch.setattr(ns, "KEEP", 2)
        r = read_dhcp(files(tmp_path, sat=(DHCP, "2026-05-02T11:00:02Z")), META)
        assert r["cut"] == 2 and holder({"S": Evidence(dhcp=r)}, "192.0.2.50", "2026-05-02T11:00:00Z")["name"] == "PC-9"
        assert holder({"S": Evidence(dhcp=r)}, "192.0.2.50", "2026-05-02T10:00:00Z") == {}

    def test_a_lease_names_one_moment_and_never_a_collected_host(self, dhcp):
        c = case(dhcp=dhcp)
        c.evidence["WEB"].events += [{"event_id": 5140, "ts": "2026-05-02T10:40:00Z", "channel": "Security", "computer": "WEB", "user": "x", "src_ip": "192.0.2.50", "detail": "x"},
                                     {"event_id": 5140, "ts": "2026-05-02T10:15:00Z", "channel": "Security", "computer": "WEB", "user": "x", "src_ip": "192.0.2.51", "detail": "x"}]
        assert {x["target"] for x in find_targets(c)["items"]} == {"pc-7.corp.example", "pc-8", "192.0.2.51"}
        c.evidence["WEB"].host_meta["ips"] = ["192.0.2.50"]                         # the address is a collected host's: its lease name is a note
        r = find_targets(c)
        assert not any("pc-7" in x["target"] for x in r["items"]) and any("now an address of WEB, was held by PC-7" in n for n in r["notes"])

    def test_two_servers_that_disagree_settle_nothing(self, dhcp, tmp_path):
        other = read_dhcp(files(tmp_path, b=(DHCP.replace("0050560000A7", "0050560000FF"), "2026-05-02T11:00:02Z")), META)
        assert holder({"A": Evidence(dhcp=dhcp), "B": Evidence(dhcp=other)}, "192.0.2.50", "2026-05-02T10:00:00Z") == {}

    def test_a_target_gets_the_name_its_address_had_then(self, dhcp):
        t = {x["target"]: x for x in find_targets(case(dhcp=dhcp))["items"]}
        assert set(t) == {"pc-7.corp.example", "192.0.2.51"}                        # the second address was free again by then
        assert "held by PC-7.corp.example then: SRV raw/sat.log line 9" in t["pc-7.corp.example"]["records"][0]["text"]
        assert {x["target"] for x in find_targets(case())["items"]} == {"192.0.2.50", "192.0.2.51"}

    def test_a_client_cannot_vanish_by_calling_itself_a_collected_host(self, tmp_path):
        lie = read_dhcp(files(tmp_path, a=(DHCP.replace("PC-7.corp.example", "WEB"), "2026-05-02T11:00:02Z")), META)
        t = {x["target"]: x for x in find_targets(case(dhcp=lie))["items"]}
        assert "192.0.2.50" in t and "called itself WEB" in t["192.0.2.50"]["records"][0]["text"]

    def test_hostile_and_broken_lines(self, tmp_path):
        r = read_dhcp(files(tmp_path, a=("10,05/02/26,04:00:00,Assign,192.0.2.50,\x1b[2Jx" + "y" * 9000 + ",AA,\n10,x\n10,99/99/99,1:1:1,A,1.2.3,b,c\n" + "10," * 3000 + "\n", "2026-05-02T09:00:00Z")), META)
        assert "\x1b" not in json.dumps(r) and "\\u001b" not in json.dumps(r) and len(r["rows"]) <= 1


class TestNames:
    def test_names_as_the_server_writes_them(self):
        assert dns_name("(3)www(7)example(3)com(0)") == "www.example.com" and dns_name(".www.Example.com.") == "www.example.com"
        assert [dns_name(x) for x in ("(4)www(0)", "(3)www", "(0)", "(3)www(0)x", "(9)a")] == [""] * 5
        assert dns_name("(5)a(b)c(3)com(0)") == "a(b)c.com"

    def test_only_a_client_that_asked_counts(self, dns):
        assert dns["confirmed"] and dns["queries"] == 3
        assert [(r["client"], r["name"], r["count"]) for r in dns["rows"]] == [("192.0.2.50", "beacon.evilc2.example", 2), ("192.0.2.77", "www.notevilc2.example", 1)]
        got = asked_for({"SRV": Evidence(dns_server=dns)}, ["evilc2.example"])
        assert len(got) == 1 and got[0]["first"] == "2026-05-02T09:29:58Z" and got[0]["last"] == "2026-05-02T09:39:58Z"
        assert asked_for({"SRV": Evidence(dns_server=dns)}, ["example", ""]) == []         # a top-level name is no indicator

    def test_the_client_becomes_a_target_by_the_name_it_had(self, dns, dhcp):
        t = find_targets(case(dns_server=dns, dhcp=dhcp), ["evilc2.example"])["items"]
        assert t[0]["target"] == "pc-7.corp.example" and t[0]["tier"] == ASKED and any("asked SRV for beacon.evilc2.example, 2 time(s)" in r["text"] for r in t[0]["records"])
        assert not any(x["tier"] == ASKED for x in find_targets(case(dns_server=dns, dhcp=dhcp))["items"])     # nothing in this case names it

    def test_a_client_that_changed_hands_within_the_hour_keeps_its_address(self, dns, tmp_path):
        moved = read_dhcp(files(tmp_path, m=(DHCP.replace("06:00:00", "04:35:00"), "2026-05-02T10:20:02Z")), META)
        assert {x["target"] for x in find_targets(case(dns_server=dns, dhcp=moved), ["evilc2.example"])["items"] if x["tier"] == ASKED} == {"192.0.2.50"}

    def test_a_name_everyone_asks_for_names_nobody(self, tmp_path):
        line = "5/2/2026 4:41:00 AM 0E70 PACKET  000001D1B80209E0 UDP Rcv 10.0.0.{}     5b47   Q [0001   D   NOERROR] A      (6)evilc2(7)example(0)\n"
        d = read_dns(files(tmp_path, d=("".join(line.format(i) for i in range(1, MANY + 3)), "2026-05-02T09:41:00Z")), META)
        r = find_targets(case(dns_server=d), ["evilc2.example"])
        assert not any(x["tier"] == ASKED for x in r["items"]) and any(f"{MANY + 2} clients asked for evilc2.example" in n for n in r["notes"])

    def test_a_line_cannot_stall_it(self, tmp_path):
        import time
        bad = "5/2/2026 4:41:00 AM 0E70 PACKET " + " " * 3000 + "\n" + "5/2/2026 4:41:00 AM 0E70 PACKET  UDP Rcv 192.0.2.1 5b47   Q [" + "[" * 3000 + "\n" + "(1)a" * 900 + " PACKET \n"
        t = time.monotonic()
        r = read_dns(files(tmp_path, d=(bad * 200, "")), META)
        assert time.monotonic() - t < 5 and r["unread"] >= 200 and not r["rows"]


def with_logs(tmp_path):
    """The sample case, whose domain controller also gives out addresses and answers names."""
    root = tmp_path / "case"
    shutil.copytree(CASE, root)
    dc = root / "dc-01"
    m = json.loads((dc / "manifest.json").read_text(encoding="utf-8"))
    m["host"].update(META)
    (dc / "raw").mkdir(exist_ok=True)
    m.setdefault("raw_files", [])
    for name, source, text, written in (("dhcp-DhcpSrvLog-Sat.log", "DHCP server log", DHCP, "2026-05-02T11:00:02Z"), ("dns-dns.log", "DNS server log", DNS, "2026-05-02T09:41:00Z")):
        (dc / "raw" / name).write_text(text, encoding="utf-8", newline="\n")
        sha = hashlib.sha256((dc / "raw" / name).read_bytes()).hexdigest().upper()
        m["files"].append({"name": f"raw/{name}", "sha256": sha, "count": 0, "raw": True})
        m["raw_files"].append({"name": f"raw/{name}", "source": source, "sha256": sha, "error": "", "path": name, "last_written": written})
    (dc / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    return root


class TestInACase:
    def test_question_tool_and_command(self, tmp_path):
        root = with_logs(tmp_path)
        c = open_case(str(root))
        r = case_name_records(c, address="192.0.2.50")
        assert r["lease_count"] == 2 and r["asked_count"] == 1 and r["servers"] == ["DC-01"] and r["leases"][0]["package"].endswith("dc-01")
        a = CaseOfflinePlanner().investigate("Who had the DHCP lease for 192.0.2.50?", c)
        assert "PC-7.corp.example" in a.text and a.tool_calls[0].name == "case_name_records"
        out = CliRunner().invoke(app, ["targets", "--packages", str(root), "--ioc", "evilc2.example", "--top", "50"])
        assert out.exit_code == 0 and "asked DC-01 for beacon.evilc2.example" in out.output and "pc-7.corp.example" in out.output

    def test_every_example_of_the_guide_reaches_the_tool(self, tmp_path):
        c = open_case(str(with_logs(tmp_path)))
        for q, want in (("Which clients asked the DNS server for evilc2.example?", "beacon.evilc2.example"), ("Which address did PC-8 have in the DHCP log?", "192.0.2.51"), ("Who had the DHCP lease for 192.0.2.50?", "PC-7")):
            a = CaseOfflinePlanner().investigate(q, c)
            assert a.tool_calls[0].name == "case_name_records" and want in a.text, q
        r = case_name_records(c, name="pc-8.corp.example")
        assert not r["leases"] and any("PC-8 without a domain" in n for n in r["notes"])

    def test_a_correction_of_the_clock_moves_the_reach_too(self, tmp_path):
        root = with_logs(tmp_path)
        f = root / "dc-01/manifest.json"
        m = json.loads(f.read_text(encoding="utf-8"))
        m["clock"] = {"method": "winrm-roundtrip", "reference": "x", "offset_seconds": 3600.0, "uncertainty_seconds": 0.01}
        f.write_text(json.dumps(m), encoding="utf-8")
        ev = open_case(str(root)).evidence["DC-01"]
        assert ev.dns_server["days"][0]["at"] == "2026-05-02T08:29:58Z" == ev.dns_server["rows"][0]["first"] and ev.dhcp["days"][0]["at"] == "2026-05-02T04:00:01Z"

    def test_nothing_else_in_the_case_changes(self, tmp_path):
        root = with_logs(tmp_path)
        a, b = open_case(str(CASE)).campaign, open_case(str(root)).campaign
        for k in ("root_cause", "confidence", "pivot_chain", "shared_indicators"):
            assert json.dumps(a[k], default=str) == json.dumps(b[k], default=str).replace(json.dumps(str(root))[1:-1], json.dumps(str(CASE))[1:-1])

    def test_a_changed_log_blocks_the_package(self, tmp_path):
        root = with_logs(tmp_path)
        f = root / "dc-01/raw/dns-dns.log"
        f.write_text(f.read_text().replace("192.0.2.50", "192.0.2.51"))
        assert any("dc-01" in r["package"] for r in load_case(str(root))[1])

    def test_a_file_that_was_lost_is_said(self, tmp_path):
        root = with_logs(tmp_path)
        f = root / "dc-01/manifest.json"
        m = json.loads(f.read_text(encoding="utf-8"))
        m["raw_files"].append({"name": "raw/dhcp-DhcpSrvLog-Fri.log", "path": "C:\\x\\DhcpSrvLog-Fri.log", "source": "DHCP server log", "sha256": "", "error": "copy failed"})
        f.write_text(json.dumps(m), encoding="utf-8")
        assert any("1 file(s) of its DHCP server log did not arrive" in n for n in case_name_records(open_case(str(root)), address="192.0.2.99")["notes"])

    def test_a_date_beyond_time_stops_nothing(self, tmp_path):
        assert read_dhcp(files(tmp_path, a=("10,12/31/9999,23:00:00,Assign,192.0.2.50,x,AA,\n", "2026-05-02T09:00:00Z")), META)["rows"]

    def test_other_questions_go_where_they_went(self):
        c = open_case(str(CASE))
        for q in ("Who used 203.0.113.45?", "Which host had 203.0.113.45 in its logs?", "Which account asked for a ticket from 192.0.2.11?"):
            assert "case_name_records" not in [t.name for t in CaseOfflinePlanner().investigate(q, c).tool_calls], q

    def test_without_the_logs_it_says_so(self):
        r = case_name_records(open_case(str(CASE)), name="evilc2.example")
        assert not r["leases"] and not r["asked"] and "No package in this case holds" in r["notes"][0]
        assert "error" in case_name_records(open_case(str(CASE))) and "error" in case_name_records(open_case(str(CASE)), address="x")
