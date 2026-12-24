"""The statistics of the hunt (afa/measures.py): each finds what was made for it, leaves its everyday twin alone or below, and says when it had too little."""

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from test_hunting import host

from afa import measures as M
from afa.correlate import open_case
from afa.hunting import follow, hunt_fleet, hunt_host, look_for

FLEET = Path(__file__).resolve().parent.parent / "examples" / "sample-fleet"
T0 = datetime(2026, 5, 4, tzinfo=timezone.utc)
at = lambda **k: (T0 + timedelta(**k)).strftime("%Y-%m-%dT%H:%M:%SZ")      # noqa: E731


def start(ts, text, parent="", n=0):
    return {"ts": ts, "event_id": 4688, "channel": "Security", "process": text.split()[0].split("\\")[-1], "cmdline": text, "parent_process": parent, "record_id": n, "detail": text}


def logon(ts, user, src="192.0.2.40", kind="10"):
    return {"ts": ts, "event_id": 4624, "channel": "Security", "user": user, "target_domain": "CORP", "logon_type": kind, "src_ip": src, "detail": f"logon {user}"}


def lookup(ts, image, name, status="0"):
    return {"ts": ts, "event_id": 22, "image": image, "query_name": name, "query_status": status}


def drawn(n):
    return hashlib.sha256(str(n).encode()).hexdigest()


def of(r, kind):
    return [i for i in r["items"] if i["kind"] == kind]


def row(r, name):
    return next(t for t in r["tests"] if t["name"] == name)


class TestTimeSeries:
    def quiet(self, hours=60):
        return [start(at(hours=h, minutes=5), "C:\\Windows\\System32\\taskhostw.exe", n=h) for h in range(hours)]

    def test_a_burst_and_an_ordinary_day(self):
        many = [start(at(hours=30, seconds=20 * n), "C:\\Windows\\System32\\net.exe view", n=900 + n) for n in range(50)]
        (i,) = of(hunt_host(host(events=self.quiet() + many)), M.BURST)
        assert "51 programs were started" in i["statement"] and "usually 1" in i["statement"] and "net.exe (50)" in i["statement"]
        r = hunt_host(host(events=self.quiet()))
        assert not of(r, M.BURST) and row(r, "Sudden bursts")["state"] == "quiet"
        assert row(hunt_host(host(events=many)), "Sudden bursts")["state"] == "thin"                   # one hour has no other hours beside it

    def test_a_logon_at_a_new_hour_and_from_a_new_place(self):
        days = [logon(at(days=d, hours=h), "adm.a") for d in range(7) for h in (9, 13, 16)]
        r = hunt_host(host(events=days + [logon(at(days=3, hours=2, minutes=50), "adm.a", "192.0.2.99")]))
        (i,) = of(r, M.NEW_HOUR)
        assert "02:50 UTC" in i["statement"] and "6 hours away" in i["statement"] and i["signs"] == [M.NEW_PLACE]
        assert of(hunt_host(host(events=days + [logon(at(days=3, hours=2, minutes=50), "adm.a")])), M.NEW_HOUR)[0]["signs"] == []
        assert not of(hunt_host(host(events=days + [logon(at(days=3, hours=18), "adm.a")])), M.NEW_HOUR)

    def test_midnight_is_no_distance(self):
        days = [logon(at(days=d, hours=h, minutes=30), "svc.a") for d in range(7) for h in (22, 23, 21)]
        assert not of(hunt_host(host(events=days + [logon(at(days=3, hours=0, minutes=40), "svc.a")])), M.NEW_HOUR)

    def test_an_account_seen_too_little_has_no_hours(self):
        r = hunt_host(host(events=[logon(at(days=d, hours=9), "adm.a") for d in range(4)] + [logon(at(days=3, hours=2), "adm.a")]))
        assert not of(r, M.NEW_HOUR) and row(r, "Logons at a new hour")["state"] == "thin"


class TestAnomalies:
    @pytest.mark.parametrize("text, least, most", [("backup", 2.2, 2.8), ("aaaaaaaa", 0, 0), (drawn(1)[:32], 3.2, 4.0), ("", 0, 0)])
    def test_entropy(self, text, least, most):
        assert least <= M.bits(text) <= most

    def test_long_random_names_below_one_domain(self):
        odd = "C:\\Users\\Public\\o.exe"
        (i,) = of(hunt_host(host(sysmon=[lookup(at(minutes=n * n % 700), odd, f"{drawn(n)[:36]}.t.example") for n in range(50)])), M.RANDOM)
        assert "50 different names below t.example" in i["statement"] and i["signs"] and look_for(i) == ["t.example", odd]
        words = [lookup(at(minutes=n), odd, f"static-content-server-number-{n}.t.example".replace("static", "aaaaaaaaaaaaaaaaaaaa")) for n in range(50)]
        r = hunt_host(host(sysmon=[lookup(at(minutes=n), odd, f"www{n}.t.example") for n in range(50)]))
        assert not of(r, M.RANDOM) and row(r, "Random names")["state"] == "quiet" and words

    def test_domains_drawn_at_random(self):
        names = [f"{drawn(n)[:14]}.test" for n in range(20)]
        (i,) = of(hunt_host(host(sysmon=[lookup(at(minutes=3 * n), "C:\\Users\\Public\\o.exe", x, "9003") for n, x in enumerate(names)])), M.RANDOM)
        assert int(i["value"].split()[0]) >= M.MIN_DOMAINS and "of them do not exist" in i["statement"]
        plain = [f"{a}{b}.example" for a in ("northwind", "southgate", "riverside", "oldtown") for b in ("bakery", "garden", "printing", "library")]
        assert not of(hunt_host(host(sysmon=[lookup(at(minutes=n), "C:\\b.exe", x) for n, x in enumerate(plain)])), M.RANDOM)

    def test_several_numbers_at_once(self):
        base = lambda n, k: host(f"S{n}", events=[logon(at(hours=h), f"u{h % k}", f"192.0.2.{h % k + 1}") for h in range(20 * k)] + [start(at(hours=h % 40, minutes=h), f"C:\\p\\t{h}.exe", n=h) for h in range(4 * k * k)])      # noqa: E731
        r = hunt_fleet({f"S{n}": base(n, 12 if n == 3 else 2) for n in range(6)})
        (i,) = of(r, M.NUMBERS)
        assert i["host"] == "S3" and "3 numbers at once" in i["statement"] and "S3" in next(x for x in r["numbers"][0]["rows"] if x["name"] == "accounts that logged on")["far"]


class TestClustering:
    def test_commands_that_share_their_words_are_one_group(self):
        g = M.groups_of(["robocopy D:\\a E:\\a /mir /r:1", "robocopy D:\\b E:\\b /mir /r:1", "robocopy D:\\a E:\\a /mir /r:2", "whoami /all"])
        one = {v[0] for k, v in g.items() if k.startswith("robocopy D:\\a")}
        assert len(one) == 1 and g["whoami /all"][0] not in one and g["whoami /all"][1] == 0
        assert M.groups_of(["b c", "a b"]) == M.groups_of(["a b", "b c"])

    def test_the_host_that_has_nothing_in_common(self):
        svc = lambda *n: [{"name": x, "path": f"C:\\Windows\\System32\\{x}.exe"} for x in n]      # noqa: E731
        usual, other = [f"s{n}" for n in range(30)], [f"x{n}" for n in range(30)]
        fleet = {f"S{n}": host(f"S{n}", services=svc(*(other if n == 4 else usual)), coverage={"sources": [{"source": "services", "state": "read"}]}) for n in range(6)}
        r = hunt_fleet(fleet)
        (i,) = of(r, M.UNLIKE)
        assert i["host"] == "S4" and "0% in common" in i["value"] and "S4 is the least like" in row(r, "Hosts that are alike")["on"]
        assert row(hunt_fleet({k: v for k, v in fleet.items() if k in ("S0", "S1")}), "Hosts that are alike")["state"] == "thin"


@pytest.fixture(scope="module")
def r():
    return hunt_fleet(open_case(str(FLEET)).evidence)


class TestTheSampleFleet:
    def test_every_strong_lead_is_a_plant_and_no_twin_is(self, r):
        strong = [i for i in r["items"] if i["signs"]]
        assert len(strong) == 8 and r["items"][:8] == strong
        assert {(i["host"], i["kind"]) for i in strong} >= {("APP-15", M.RANDOM), ("WEB-14", M.PAIR), ("WEB-14", M.NEW_HOUR), ("FILE-12", M.DIRECTION)}
        assert not {"SQL-17", "BKP-18"} & {i["host"] for i in strong} and not any("MsMpEng" in i["path"] or "agent.exe" in i["path"] for i in strong)

    def test_what_is_followed_would_not_collect_everybody(self, r):
        f = follow(r)
        assert {h["host"] for h in f["hosts"]} == {"APP-15", "FILE-12", "WEB-14"}
        assert {i["value"] for i in f["indicators"]} == {"C:\\ProgramData\\Microsoft\\WpnHost\\wpnhost.exe", "cdn-metrics.example", "203.0.113.77"}      # not inv.exe, which every server has

    def test_every_test_says_what_it_came_to(self, r):
        assert len(r["tests"]) == 14 and {t["family"] for t in r["tests"]} == {"Frequency", "Time series", "Anomaly detection", "Clustering"}
        assert all(t["state"] == ("leads" if t["leads"] else t["state"]) and t["what"] and t["on"] for t in r["tests"])
        assert sum(t["leads"] for t in r["tests"]) == r["count"] and all(i["family"] for i in r["items"])
        small = hunt_fleet(open_case(str(FLEET.parent / "sample-case")).evidence)
        assert {t["state"] for t in small["tests"]} == {"thin", "quiet"} and all(t["needs"] for t in small["tests"] if t["state"] == "thin")

    def test_two_tests_are_a_second_sign_only_on_different_records(self, r):
        assert any(M.ALSO in i["signs"] and "steady connections" in i["statement"] for i in of(r, M.RANDOM) if i["host"] == "APP-15")
        assert not any(M.ALSO in i["signs"] for i in r["items"] if "MsMpEng" in i["path"])                   # its lookups are even as well: the same records

    def test_the_same_answer_twice(self, r):
        assert hunt_fleet(open_case(str(FLEET)).evidence) == r


def test_odd_rows_stop_nothing():
    junk = [None, 5, {"event_id": 22}, {"event_id": 22, "query_name": 7, "ts": "x"}, {"event_id": 1, "parent_image": [], "image": {}}]
    r = hunt_fleet({f"S{n}": host(f"S{n}", events=[None, {"event_id": 4624, "user": None, "ts": 5}, {"event_id": 4688, "cmdline": 5, "parent_process": 5, "process": 7}], sysmon=junk, srum=[{"kind": "network", "bytes_sent": "x"}]) for n in range(6)})
    assert len(r["tests"]) == 14
