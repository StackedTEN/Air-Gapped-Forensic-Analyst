"""Logins between the hosts of a case with a Linux server at one end, held against what the other end recorded (plan, v3.4 item 8)."""

import pytest
from test_servers import CASE, server

from afa import linux
from afa.bothends import between
from afa.case_tools import case_linux
from afa.correlate import open_case
from afa.loader import Evidence
from afa.providers import CaseOfflinePlanner
from afa.report import render_case_html

LOGIN = "2026-05-02T09:41:00.123456+00:00 web-9 sshd[812]: Accepted {how} for {user} from {ip} port 40022 ssh2\n"
WAY = {"event_id": 4688, "ts": "2026-05-02T09:40:40Z", "user": "CORP\\bob", "process": "ssh.exe", "cmdline": "ssh.exe -i C:\\k root@web-9", "detail": "x"}


def one(tmp_path, name="web-9", ip="10.0.0.1", history="ls\n", addresses=(), **how):
    h, = linux.load(server(tmp_path / name, name=name, history=history, log=LOGIN.format(**{"how": "password", "user": "root", "ip": ip, **how}).replace("web-9", name)))
    return {**h, "as": name, "addresses": list(addresses)}


def windows(*events, host="H1", ips=("10.0.0.1",), **kw):
    return {"host": host, "ips": list(ips), "ev": Evidence(host_name=host, events=list(events), **kw)}


class TestFromWindowsToLinux:
    def test_both_ends_recorded_it(self, tmp_path):
        x, = between([one(tmp_path)], [windows(WAY)])["items"]
        assert (x["from"], x["to"], x["state"], x["ts"]) == ("H1", "web-9", "both ends", "2026-05-02T09:41:00Z") and "recorded the way out 20 second(s) apart" in x["text"]
        assert "/var/log/auth.log line 1" in x["evidence"][0] and x["evidence"][1] == "2026-05-02T09:40:40Z H1 [event 4688]: ssh was started for web-9"

    @pytest.mark.parametrize("event, state", [({**WAY, "ts": "2026-05-02T08:00:00Z"}, "named"), ({**WAY, "ts": "2026-05-02T09:41:30Z"}, "named"), ({**WAY, "cmdline": "ssh root@db-7"}, "one end"), ({**WAY, "cmdline": "ssh root@web-91"}, "one end")])
    def test_what_does_not_fit_is_not_called_both(self, tmp_path, event, state):
        x, = between([one(tmp_path)], [windows(event)])["items"]
        assert x["state"] == state

    def test_a_connection_that_sysmon_saw_counts_by_address(self, tmp_path):
        row = {"event_id": 3, "ts": "2026-05-02T09:40:59Z", "dest_ip": "10.0.0.9", "dest_port": "22", "initiated": "true", "image": "C:\\x\\plink.exe", "user": "CORP\\bob"}
        assert between([one(tmp_path, addresses=["10.0.0.9"])], [windows(sysmon=[row])])["items"][0]["state"] == "both ends"
        assert between([one(tmp_path)], [windows(sysmon=[row])])["items"][0]["state"] == "one end"          # nobody knows whose address that is

    def test_an_address_of_two_hosts_or_of_nobody_says_nothing(self, tmp_path):
        r = between([one(tmp_path)], [windows(WAY), windows(host="H2")])
        assert not r["items"] and "1 address(es) belonged to more than one host" in r["note"]
        assert between([one(tmp_path, ip="10.0.0.77")], [windows(WAY)]) == {"items": [], "count": 0, "note": ""}

    def test_no_password_of_the_command_is_shown(self, tmp_path):
        r = between([one(tmp_path)], [windows({**WAY, "cmdline": "plink.exe -pw hunter2 root@web-9"})])
        assert r["items"][0]["state"] == "both ends" and "hunter2" not in str(r)


class TestTheOtherWays:
    def test_from_linux_to_linux(self, tmp_path):
        a = one(tmp_path, "web-9", ip="203.0.113.7", history="#1777714850\nssh deploy@db-7\n", addresses=["10.0.0.9"])
        b = one(tmp_path, "db-7", ip="10.0.0.9", user="deploy")
        x, = between([a, b], [])["items"]
        assert (x["from"], x["to"], x["user"], x["state"]) == ("web-9", "db-7", "deploy", "both ends")

    def test_a_history_without_times_only_names_the_place(self, tmp_path):
        a = one(tmp_path, "web-9", ip="203.0.113.7", history="ssh deploy@db-7\n", addresses=["10.0.0.9"])
        x, = between([a, one(tmp_path, "db-7", ip="10.0.0.9")], [])["items"]
        assert x["state"] == "named" and "without a time" in x["text"]

    def test_from_linux_to_windows(self, tmp_path):
        logons = [{"event_id": 4624, "ts": f"2026-05-02T09:5{n}:00Z", "user": u, "src_ip": "10.0.0.9", "logon_type": 3} for n, u in enumerate(("CORP\\svc", "CORP\\svc", "CORP\\X$"))]
        x, = between([one(tmp_path, ip="203.0.113.7", addresses=["10.0.0.9"])], [windows(*logons)])["items"]
        assert (x["from"], x["to"], x["user"], x["count"], x["state"]) == ("web-9", "H1", "svc", 2, "one end") and "Windows logon type 3, 2 time(s), first at 2026-05-02T09:50:00Z" in x["text"]


class TestInACase:
    def test_it_is_shown_everywhere_and_moves_nothing(self, tmp_path):
        plain = open_case(CASE)
        web = next(h for h in plain.campaign["hosts"] if h["ips"])
        case = open_case(CASE, linux=linux.load(server(tmp_path, log=LOGIN.format(how="publickey", user="root", ip=web["ips"][0]))))
        x, = case.campaign["linux"]["steps"]["items"]
        assert x["from"] == web["host"] and x["to"] == "web-9" and "trips" not in case.campaign["linux"]["hosts"][0]
        for k in ("pivot_chain", "entry_host", "root_cause", "confidence", "attack", "hosts"):
            assert case.campaign[k] == plain.campaign[k]
        assert case_linux(case)["steps"]["count"] == 1 and x["text"] in render_case_html(case.campaign).replace("&#x27;", "'")
        assert x["text"] in str(CaseOfflinePlanner().investigate("What do the Linux hosts show?", case))
