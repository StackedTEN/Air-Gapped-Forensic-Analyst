"""Which hosts are collected once more, and how far back (plan, v3.3 item 5): afa/further.py. The loop itself is in test_sweep.py."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from afa.cli import app
from afa.complete import judge
from afa.correlate import open_case
from afa.further import again

CASE = Path("examples/sample-case").resolve()
OLD = "2026-01-01T00:00:00Z"


@pytest.fixture
def web():
    """The sample case, and a way to say how web-01's log was read. The attack shows there from
    2026-05-02T09:10:00Z on the case's clock. The host's own, in which its coverage is written, was 1h 00m 07s ahead."""
    case = open_case(CASE)

    def read(oldest=OLD, days=7, max_events=2000, **row):
        cover = case.evidence["WEB-01"].coverage
        cover.update(window_days=days, max_events=max_events, logs=[{"log": "Security", "oldest_record": oldest}] if oldest else [], events=[
            {"log": "Security", "event_id": 4624, "window_start": "2026-04-25T10:30:00Z", "complete": True, "complete_since": "", "read": 10, "kept": 10, "oldest_read": "2026-04-25T11:00:00Z", **row}])
        r = again(case)
        return ([x for x in r["again"] if x["host"] == "WEB-01"] or [None])[0], ([x for x in r["cannot"] if x["host"] == "WEB-01"] or [None])[0]
    read.case = case
    return read


def test_whole_logs_ask_for_nothing(web):
    assert web() == (None, None)


def test_too_few_days(web):
    more, cannot = web(window_start="2026-05-02T11:00:07Z", oldest_read="2026-05-02T11:00:08Z")
    assert more["since"] == "2026-04-30T09:10:00Z" and more["max_events"] == 2000 and not cannot        # two days before the attack shows
    assert "logons were read whole only from 2026-05-02T10:00:00Z" in more["reason"]


def test_a_busy_log_gets_room_for_what_it_holds(web):
    more, _ = web(complete=False, complete_since="2026-05-02T11:00:07Z", read=50000, kept=2000)
    assert 50000 < more["max_events"] < 100000
    more, _ = web(complete=False, complete_since="2026-05-02T11:00:07Z", read=50000, kept=2000, days=1, window_start="2026-05-02T10:50:00Z")
    assert more["max_events"] > 120000                                           # the window grows, and the log with it


def test_the_log_itself_begins_later(web):
    more, cannot = web(oldest="2026-05-02T11:00:07Z", oldest_read="2026-05-02T11:00:07Z")
    assert more is None and "itself begins later than the attack" in cannot["reason"]


def test_a_rare_record_says_nothing_about_the_log(web):
    assert web(oldest_read="2026-05-02T11:00:07Z") == (None, None)               # the log reaches back, and this record was not written before


def test_without_the_logs_own_beginning_its_first_record_counts(web):
    more, cannot = web(oldest="", oldest_read="2026-05-02T11:00:07Z")
    assert more is None and cannot


def test_a_rare_kind_never_speaks_for_a_log_whose_beginning_was_not_noted(web):
    assert web(oldest="", event_id=7045, oldest_read="2026-05-02T11:00:07Z") == (None, None)


def test_the_clock_of_the_host_counts(web):
    # 09:50 on the host is 08:49:53 on the case's clock: before the attack
    assert web(oldest="2026-05-02T09:50:00Z", window_start="2026-05-02T09:50:00Z", oldest_read="2026-05-02T09:50:00Z") == (None, None)
    more, _ = web(window_start="2026-05-02T10:12:00Z", oldest_read="2026-05-02T10:12:00Z")
    assert more and "from 2026-05-02T09:11:53Z" in more["reason"]


def test_a_log_that_was_refused_is_no_yes(web):
    more, cannot = web(error="Access is denied", complete=True, read=0, kept=0, oldest_read="")
    assert more is None and "could not be read" in cannot["reason"]
    said = {q["id"]: q for q in judge(web.case)["questions"]}["reach"]
    assert said["state"] == "no" and "could not be read" in said["because"][0]


def test_only_the_collectors_own_words_say_that_there_is_no_log(web):
    assert "could not be read" in web(error="Element not found.", state="failed", read=0, oldest_read="")[1]["reason"]
    assert web(error="log not found on this host", read=0, oldest_read="") == (None, None)


def test_a_second_pass_that_failed_leaves_what_the_first_one_read(web):
    more, _ = web(error="second pass: it ended", complete=False, complete_since="2026-05-02T11:00:07Z", read=5000)
    assert more and more["max_events"] > 5000
    assert web(error="second pass: it ended", complete=False, complete_since="2026-05-02T08:00:00Z", read=5000)[0] is None


def test_no_reading_can_hold_it(web):
    more, cannot = web(complete=False, complete_since="2026-05-02T11:00:07Z", read=9_000_000, max_events=1_000_000)
    assert more is None and "the most a collection keeps" in cannot["reason"]


def test_a_quiet_fleet_asks_for_nothing():
    assert again(open_case("examples/sample-fleet"))["again"] == []


def test_odd_values_never_stop_it(web):
    for row in ({"read": "many"}, {"window_start": 5}, {"oldest_read": None}, {"complete_since": "0001-01-01T00:00:00Z", "complete": False}, {"kept": []}, {"error": 5}, {"event_id": [4624]}, {"log": None}, {"state": {}}, {"note": 7}):
        web(**row)
    for whole in ({"logs": 5}, {"events": 5}, {"logs": [5]}, {"events": [5]}):
        web.case.evidence["WEB-01"].coverage.update(whole)
        again(web.case)
        judge(web.case)
    web(days="x", max_events="y", complete=False, complete_since="2026-05-02T11:00:07Z")


def test_the_list_for_the_loop(tmp_path):
    assert CliRunner().invoke(app, ["targets", "--packages", str(CASE), "--out", str(tmp_path)]).exit_code == 0
    got = json.loads((tmp_path / "targets.json").read_text())
    assert got["further"] == {"again": [], "cannot": []} and all(c["collections"] == 1 for c in got["collected"])
