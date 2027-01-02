"""Which hosts are collected once more, and how far back (plan, v3.3 item 5): afa/further.py. The loop itself is in test_sweep.py."""

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from afa.cli import app
from afa.complete import judge
from afa.correlate import open_case
from afa.further import again, before_the_beginning

CASE = Path("examples/sample-case").resolve()
OLD = "2026-01-01T00:00:00Z"


@pytest.fixture
def web():
    """The sample case, and a way to say how web-01's log was read. The attack shows there from
    2026-05-02T09:10:00Z on the case's clock. The host's own, in which its coverage is written, was 1h 00m 07s ahead.
    Unless a test says otherwise the log was read from 38 days before that: more than the 30 days of whole records that count as quiet."""
    case = open_case(CASE)

    def read(oldest=OLD, days=38, max_events=2000, **row):
        cover = case.evidence["WEB-01"].coverage
        cover.update(window_days=days, max_events=max_events, logs=[{"log": "Security", "oldest_record": oldest}] if oldest else [], events=[
            {"log": "Security", "event_id": 4624, "window_start": "2026-03-25T10:30:00Z", "complete": True, "complete_since": "", "read": 10, "kept": 10, "oldest_read": "2026-04-25T11:00:00Z", **row}])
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
    assert web(error="second pass: it ended", complete=False, complete_since="2026-03-28T08:00:00Z", read=5000)[0] is None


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
    # the domain controller of the sample case was read seven days back: too little before the first record of the attack there.
    # web-01 was read 365 days back, to where its own log begins, so a new collection cannot bring more
    assert [(x["host"], x["key"], x["far"]) for x in got["further"]["again"]] == [("DC-01", "domain controller", True)]
    assert got["further"]["cannot"] == [] and all(c["collections"] == 1 for c in got["collected"])


# ---- the first record is not the beginning when too little was read before it ----

def test_patient_zero_with_too_little_before_the_attack_is_read_as_far_back_as_a_collection_goes(web):
    more, cannot = web(window_start="2026-04-25T10:30:00Z", days=7)               # six days before the first record of the attack
    assert more["key"] == "patient zero" and more["far"] is True and not cannot
    assert "has less than 30 days of complete logs before it (logons complete from 2026-04-25T09:29:53Z), so the attack there may be older" in more["reason"] and "It is patient zero" in more["reason"]


def test_thirty_days_before_it_are_enough(web):
    assert web(window_start="2026-04-02T10:00:00Z") == (None, None)               # 08:59:53 on the case's clock: 30 days and ten minutes
    assert web(window_start="2026-04-02T12:00:00Z")[0]["far"] is True             # two hours less


def test_a_log_that_itself_begins_there_is_not_asked_again_and_says_so(web):
    assert web(oldest="2026-04-20T00:00:00Z", oldest_read="2026-04-20T00:00:00Z") == (None, None)
    h = next(h for h in web.case.campaign["hosts"] if h["host"] == "WEB-01")
    b = before_the_beginning(web.case.evidence["WEB-01"], h["attack_start"], h["clock"])
    assert b == {"days": 12, "begins": "2026-04-19T22:59:53Z", "kinds": ["logons"], "more": False}


def test_a_busy_log_of_patient_zero_gets_more_events_and_keeps_its_days(web):
    more, _ = web(complete=False, complete_since="2026-05-02T08:00:00Z", read=5000)       # whole only from two hours before the attack
    assert more["far"] is False and more["max_events"] > 5000 and "It is patient zero" not in more["reason"]


def test_what_was_read_365_days_back_is_not_asked_for_more_days(web):
    assert web(days=365, window_start="2026-04-25T10:30:00Z") == (None, None)
    more, cannot = web(days=365, window_start="2026-05-02T11:00:07Z", oldest_read="2026-05-02T11:00:08Z")
    assert more is None and "365 days back at most, it was read that far already" in cannot["reason"]


def test_only_patient_zero_and_a_domain_controller_are_asked_for_that(tmp_path):
    case = _case_with_web(tmp_path, "2026-04-18T02:00:00Z", "2026-04-25T10:30:00Z", 7)       # all three read seven days back, and db-02 is a host like any other
    assert [(x["host"], x["key"]) for x in again(case)["again"]] == [("DC-01", "domain controller"), ("WEB-01", "patient zero")]
    dc = next(x for x in again(case)["again"] if x["host"] == "DC-01")
    assert "It is a domain controller" in dc["reason"] and dc["max_events"] > 5000      # its logons were cut at 5,000: room for what a year holds


def test_the_case_says_that_the_first_record_on_patient_zero_may_not_be_the_beginning():
    """The sample case: web-01 was read 365 days back, and its own log holds 14 days before the first record of the attack."""
    case = open_case(CASE)
    c = case.campaign
    assert c["entry_coverage"] == {"days": 14, "begins": "2026-04-18T00:59:53Z", "kinds": ["started programs", "installed services"], "more": False}
    note, = [n for n in c["notes"] if "patient zero" in n]
    assert all(w in note for w in ("WEB-01 is patient zero", "14 days of complete log coverage before it", "AFA looks for 30 days", "the intrusion may be older", "The host's own log begins there"))
    q = {q["id"]: q for q in judge(case)["questions"]}
    assert q["beginning"]["state"] == "unsure" and "may only be the first record" in q["beginning"]["because"][0]
    assert q["beginning"]["next"] == ["WEB-01's own log begins there. Ask for a backup of the host or for the central log store (SIEM)."]
    assert q["reach"]["state"] == "yes"                                            # the logs do go back to before the attack: that is another question
    # a caveat and never a finding: patient zero, its time, the root cause's confidence and the path stay what the records make them
    assert (c["entry_host"], c["entry_ts"], c["confidence"]) == ("WEB-01", "2026-05-02T09:10:00Z", "high") and [e["to"] for e in c["pivot_chain"]] == ["WEB-01", "DB-02", "DC-01"]


def _case_with_web(tmp_path, oldest, start="2025-05-02T11:30:00Z", days=365):
    from test_joined import again as copy
    for h in ("db-02", "dc-01"):
        shutil.copytree(CASE / h, tmp_path / h)

    def deep(f):
        f["coverage.json"].update(window_days=days, window_start=start)
        for r in f["coverage.json"]["events"]:
            r.update(window_start=start)
        for log in f["coverage.json"]["logs"]:
            log["oldest_record"] = oldest
    copy(CASE / "web-01", tmp_path / "web-01", "2026-05-02T11:30:00Z", deep)
    return open_case(tmp_path)


def test_read_too_few_days_back_the_case_asks_for_a_longer_lookback_period(tmp_path):
    case = _case_with_web(tmp_path, "2026-04-18T02:00:00Z", "2026-04-25T10:30:00Z", 7)
    note, = [n for n in case.campaign["notes"] if "patient zero" in n]
    q = {q["id"]: q for q in judge(case)["questions"]}["beginning"]
    assert case.campaign["entry_coverage"] == {"days": 6, "begins": "2026-04-25T09:29:53Z", "kinds": ["started programs", "installed services"], "more": True}
    assert "6 days of complete log coverage before it" in note and "Collect the host again with a longer lookback period to find out." in note
    assert q["state"] == "unsure" and q["next"] == ["Collect WEB-01 again with a longer lookback period."]


def test_with_enough_read_before_it_the_case_says_where_it_began(tmp_path):
    case = _case_with_web(tmp_path, "2026-03-01T00:00:00Z")
    q = {q["id"]: q for q in judge(case)["questions"]}["beginning"]
    assert case.campaign["entry_coverage"] == {} and not [n for n in case.campaign["notes"] if "patient zero" in n]
    assert q["state"] == "yes" and q["because"][0].startswith("It began on WEB-01 at 2026-05-02T09:10:00Z.")


def test_when_the_hosts_own_log_begins_there_it_points_to_a_backup_or_a_log_store(tmp_path):
    case = _case_with_web(tmp_path, "2026-04-18T02:00:00Z")
    note, = [n for n in case.campaign["notes"] if "patient zero" in n]
    q = {q["id"]: q for q in judge(case)["questions"]}["beginning"]
    assert case.campaign["entry_coverage"]["more"] is False and case.campaign["entry_coverage"]["days"] == 14
    assert "The host's own log begins there" in note and "central log store (SIEM)" in note and "longer lookback" not in note
    assert q["state"] == "unsure" and q["next"] == ["WEB-01's own log begins there. Ask for a backup of the host or for the central log store (SIEM)."]
    assert not [x for x in again(case)["again"] if x["host"] == "WEB-01"]


def test_one_number_says_how_much_before_the_first_sign_is_enough():
    from afa import engagement, further
    assert further.QUIET == engagement.LOOK_BACK == 30 and further.LONGEST == engagement.LONGEST == engagement.FIRST == 365
    sweep, collector = (Path(f"collector/{n}").read_text(encoding="utf-8") for n in ("Invoke-AfaSweep.ps1", "Invoke-AfaCollect.ps1"))
    assert "[ValidateRange(1, 365)] [int]$FirstDays = 365" in sweep and "[ValidateRange(0, 5)] [int]$FurtherTimes = 2" in sweep and "{ 5 } else { $FurtherTimes }" in sweep
    assert "[ValidateRange(1, 365)] [int]$Days" in collector
