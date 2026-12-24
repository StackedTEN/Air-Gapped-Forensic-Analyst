"""Which hosts are collected once more, and how far back (plan, v3.3 item 5): afa/further.py. The loop itself is in test_sweep.py."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from afa.cli import app
from afa.correlate import open_case
from afa.further import again

CASE = Path("examples/sample-case").resolve()
OLD = "2026-01-01T00:00:00Z"


@pytest.fixture
def web():
    """The sample case, and a way to say how web-01's log was read. The attack shows there from 2026-05-02T09:10:00Z."""
    case = open_case(CASE)

    def read(oldest=OLD, days=7, max_events=2000, **row):
        cover = case.evidence["WEB-01"].coverage
        cover.update(window_days=days, max_events=max_events, logs=[{"log": "Security", "oldest_record": oldest}] if oldest else [], events=[
            {"log": "Security", "event_id": 4624, "window_start": "2026-04-25T10:30:00Z", "complete": True, "complete_since": "", "read": 10, "kept": 10, "oldest_read": "2026-04-25T11:00:00Z", **row}])
        r = again(case)
        return ([x for x in r["again"] if x["host"] == "WEB-01"] or [None])[0], ([x for x in r["cannot"] if x["host"] == "WEB-01"] or [None])[0]
    return read


def test_whole_logs_ask_for_nothing(web):
    assert web() == (None, None)


def test_too_few_days(web):
    more, cannot = web(window_start="2026-05-02T10:00:00Z", oldest_read="2026-05-02T10:00:01Z")
    assert more["since"] == "2026-04-30T09:10:00Z" and more["max_events"] == 2000 and not cannot        # two days before the attack shows
    assert "logons were read whole only from 2026-05-02T10:00:00Z" in more["reason"]


def test_a_busy_log_gets_room_for_what_it_holds(web):
    more, _ = web(complete=False, complete_since="2026-05-02T10:00:00Z", read=50000, kept=2000)
    assert 50000 < more["max_events"] < 100000
    more, _ = web(complete=False, complete_since="2026-05-02T10:00:00Z", read=50000, kept=2000, days=1, window_start="2026-05-02T09:50:00Z")
    assert more["max_events"] > 130000                                           # the window grows, and the log with it


def test_the_log_itself_begins_later(web):
    more, cannot = web(oldest="2026-05-02T10:00:00Z", oldest_read="2026-05-02T10:00:00Z")
    assert more is None and "itself begins later than the attack" in cannot["reason"]


def test_a_rare_record_says_nothing_about_the_log(web):
    assert web(oldest_read="2026-05-02T10:00:00Z") == (None, None)               # the log reaches back, and this record was not written before


def test_without_the_logs_own_beginning_its_first_record_counts(web):
    more, cannot = web(oldest="", oldest_read="2026-05-02T10:00:00Z")
    assert more is None and cannot


def test_no_reading_can_hold_it(web):
    more, cannot = web(complete=False, complete_since="2026-05-02T10:00:00Z", read=9_000_000, max_events=1_000_000)
    assert more is None and "the most a collection keeps" in cannot["reason"]


def test_a_quiet_fleet_asks_for_nothing():
    assert again(open_case("examples/sample-fleet"))["again"] == []


def test_odd_values_never_stop_it(web):
    for row in ({"read": "many"}, {"window_start": 5}, {"oldest_read": None}, {"complete_since": "0001-01-01T00:00:00Z", "complete": False}, {"kept": []}):
        web(**row)
    web(days="x", max_events="y", complete=False, complete_since="2026-05-02T10:00:00Z")


def test_the_list_for_the_loop(tmp_path):
    assert CliRunner().invoke(app, ["targets", "--packages", str(CASE), "--out", str(tmp_path)]).exit_code == 0
    got = json.loads((tmp_path / "targets.json").read_text())
    assert got["further"] == {"again": [], "cannot": []} and all(c["collections"] == 1 for c in got["collected"])
