"""Two collections of one host are one host (plan, v3.3 item 4): afa/joined.py."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest
from test_add_evidence import add, desk  # noqa: F401  (desk is a fixture)
from test_console_navigation import _open, _serve, browser  # noqa: F401  (browser is a fixture)
from test_start_page import own_memory  # noqa: F401  (a fixture that desk needs)

from afa import casebook, complete, coverage, joined, sysmon
from afa.case_tools import case_dispatch
from afa.correlate import open_case, render_case_terminal
from afa.report import render_case_html, render_sources_section
from afa.stacking import stack
from afa.tools import _REGISTRY, corroborated_c2, detect_lineage_anomalies, dispatch, map_attack

CASE = Path("examples/sample-case").resolve()
FIRST, LATER = "2026-05-02T10:30:00Z", "2026-05-05T10:30:00Z"


def again(src: Path, dst: Path, when: str, change=None, manifest=None) -> Path:
    """A later collection of the same host: a copy with other contents, whose hashes are right again."""
    shutil.copytree(src, dst)
    m = json.loads((dst / "manifest.json").read_text())
    m["collected_at"] = m["host"]["collected_at"] = when
    files = {}
    for f in m["files"]:
        p = dst / f["name"]
        files[f["name"]] = json.loads(p.read_text()) if p.suffix == ".json" else None
    if change:
        change(files)
    listed = []
    for name, data in files.items():
        p = dst / name
        if data is not None:
            p.write_text(json.dumps(data))
        elif p.suffix == ".json":
            p.unlink()
            continue
        listed.append({**next((f for f in m["files"] if f["name"] == name), {"name": name}), "sha256": hashlib.sha256(p.read_bytes()).hexdigest().upper()})
    m["files"] = listed
    if manifest:
        manifest(m)
    (dst / "manifest.json").write_text(json.dumps(m))
    return dst


@pytest.fixture
def two(tmp_path):
    """twice(change) opens the sample case with web-01 collected a second time."""
    def make(change=None, manifest=None, when=LATER, host="web-01", first=None):
        shutil.copytree(CASE, tmp_path / "case")
        if first:
            shutil.rmtree(tmp_path / "case" / host)
            again(CASE / host, tmp_path / "case" / host, FIRST, first)
        again(CASE / host, tmp_path / "case" / f"{host}-later", when, change, manifest)
        return open_case(tmp_path / "case")
    make.folder = tmp_path / "case"
    return make


def event(n, ts, **more):
    return {**dict.fromkeys(("user", "process", "parent_process", "cmdline", "dst_ip", "logon_type", "src_ip", "src_host"), ""), "ts": ts, "event_id": 4624, "channel": "Security", "computer": "WEB-01", "detail": f"logon {n}", "record_id": n, **more}


class TestOneHost:
    def test_the_same_records_again_change_nothing(self, two):
        once, twice = open_case(CASE), two()
        a, b = once.campaign, twice.campaign
        assert (b["host_count"], len(b["timeline"]), b["root_cause"], b["confidence"], b["entry_host"]) == (3, len(a["timeline"]), a["root_cause"], a["confidence"], a["entry_host"])
        assert [(t["id"], t["count"]) for t in b["attack"]["techniques"]] == [(t["id"], t["count"]) for t in a["attack"]["techniques"]]
        assert b["notes"] == a["notes"] and [e["evidence"] for e in b["directed_edges"]] == [e["evidence"] for e in a["directed_edges"]]
        args = {"query_registry": {"pattern": "run"}, "find_indicator": {"value": "203.0.113.45"}, "event_source": {"record_id": 48224}}
        for name in _REGISTRY:
            x, y = (dispatch(name, args.get(name, {}), c.evidence["WEB-01"]) for c in (once, twice))
            assert {k: len(v) if isinstance(v, list) else v for k, v in x.items() if isinstance(v, (list, int))} == {
                k: len(v) if isinstance(v, list) else v for k, v in y.items() if isinstance(v, (list, int)) and k != "collections"}, name

    def test_reviews_hold_and_a_sign_off_does_not(self, two, tmp_path):
        once, twice = open_case(CASE), two()
        a, b = casebook.register_of(once), casebook.register_of(twice)
        x, y = ({f["id"]: f for f in r["items"]} for r in (a, b))
        assert x.keys() == y.keys() and a["state"] != b["state"]
        # a log record that was read again is nothing new; a setting that is still there is, and has to be looked at again
        for i, f in x.items():
            state = any("(collected " in e for e in y[i]["evidence"])
            assert (f["digest"] == y[i]["digest"]) != state, f["statement"]
        assert 5 < sum(f["digest"] == y[i]["digest"] for i, f in x.items()) < len(x)

    def test_a_file_behind_the_case_is_part_of_what_is_signed(self, two):
        # the list of the files' hashes was never handed to the sign-off before
        def other(files):
            files["users.json"].append({"name": "nobody-looks-here", "groups": ""})
        a, b = two(), None
        shutil.rmtree(two.folder)
        b = two(other)
        assert casebook.register_of(a)["state"] != casebook.register_of(b)["state"]

    def test_every_row_names_its_collection_and_its_package(self, two):
        case = two(lambda f: f["events.json"].append(event(990001, "2026-05-04T08:00:00Z", src_ip="198.51.100.9")))
        ev = case.evidence["WEB-01"]
        new = next(e for e in ev.events if e.get("record_id") == 990001)
        old = next(e for e in ev.events if e.get("record_id") == 48224)
        assert new["collection"] == LATER and old["collection"] == f"{FIRST}, {LATER}"
        rows = {r["detail"]: r for r in case.campaign["timeline"] if r["host"] == "WEB-01"}
        assert rows["logon 990001"]["package"].endswith("web-01-later") and rows["encoded PowerShell"]["package"].endswith("web-01")
        for name in joined.STATE:
            assert all(r["collection"] for r in getattr(ev, name)), name
        found = case_dispatch("case_find_indicator", {"value": "198.51.100.9"}, case)
        assert [i["package"].endswith("web-01-later") for i in found["items"]] == [True] and found["host_count"] == 1
        assert case_dispatch("case_event_source", {"record_id": 990001}, case)["items"][0]["package"].endswith("web-01-later")

    def test_each_package_keeps_its_own_custody(self, two):
        case = two()
        mine = [c for c in case.campaign["custody"] if c["host"] == "WEB-01"]
        assert [Path(c["package"]).name for c in mine] == ["web-01", "web-01-later"] and all(c["ok"] and c["files"] for c in mine)
        assert case.packages_of("WEB-01") == [c["package"] for c in mine] and len(case.every_package()) == 4
        assert "web-01-later" in render_case_html(case.campaign) and f"WEB-01: {FIRST}, {LATER}" in render_case_terminal(case.campaign)
        method = render_sources_section(case.evidence["WEB-01"])
        assert f"the collection of {FIRST}" in method and f"the collection of {LATER}" in method

    def test_a_changed_second_package_is_refused_and_the_first_stands(self, two):
        two()
        (two.folder / "web-01-later" / "users.json").write_text("[]")
        case = open_case(two.folder)
        assert case.campaign["host_count"] == 3 and "users.json" in case.campaign["rejected"][0]["reason"] and not case.evidence["WEB-01"].collections

    def test_the_very_same_package_is_read_once(self, two):
        two()
        shutil.rmtree(two.folder / "web-01-later")
        shutil.copytree(two.folder / "web-01", two.folder / "web-01-copy")
        case = open_case(two.folder)
        assert not case.evidence["WEB-01"].collections and not case.campaign["rejected"]
        assert any("web-01-copy is the same collection as" in n for n in case.campaign["notes"])

    def test_two_machines_of_one_name_are_never_joined(self, two):
        case = two(manifest=lambda m: m["host"].update(domain="other.example", netbios_domain="OTHER"))
        assert case.campaign["host_count"] == 3 and not case.evidence["WEB-01"].collections
        assert "another machine" in case.campaign["rejected"][0]["reason"] and "other.example" in case.campaign["rejected"][0]["reason"]

    def test_stacking_and_the_sweep_count_it_once(self, two):
        case = two()
        r = stack(case.evidence)
        assert not any(n.count("WEB-01") > 1 for n in map(str, r.get("roles", [])))
        for row in r["items"]:
            assert len(row["evidence"]) == len({e["host"] for e in row["evidence"]})


class TestRecords:
    def test_equal_rows_of_one_collection_stay_two(self, two):
        def twin(files):
            files["events.json"] += [{k: v for k, v in event("x", "2026-05-02T09:00:00Z", record_id="").items()}] * 2
        rows = [e for e in two(twin, first=twin).evidence["WEB-01"].events if e["detail"] == "logon x"]
        assert len(rows) == 2 and all(e["collection"] == f"{FIRST}, {LATER}" for e in rows)

    def test_a_record_without_its_number_is_known_by_what_it_says(self, two):
        def bare(files):
            for e in files["events.json"]:
                e.pop("record_id", None)
        ev = two(first=bare).evidence["WEB-01"]
        assert len(ev.events) == len(open_case(CASE).evidence["WEB-01"].events)
        assert next(e for e in ev.events if e["detail"] == "encoded PowerShell")["record_id"] == 48224        # the copy that has one is cited

    def test_records_that_differ_anywhere_stay_apart(self, two):
        def rows(ip):
            return lambda f: f["events.json"].append(event("x", "2026-05-02T09:00:00Z", record_id="", src_ip=ip))
        assert len([e for e in two(rows("192.0.2.5"), first=rows("192.0.2.6")).evidence["WEB-01"].events if e["detail"] == "logon x"]) == 2

    def test_one_time_with_more_digits_is_the_same_time(self, two):
        def longer(files):
            for e in files["events.json"]:
                e["ts"] = e["ts"].replace("Z", ".0000000Z")
        case = two(longer)
        assert len(case.evidence["WEB-01"].events) == len(open_case(CASE).evidence["WEB-01"].events) and not any("different records" in n for n in case.campaign["notes"])

    def test_a_number_that_was_given_out_again(self, two):
        def reset(files):
            files["events.json"] = [event(48224, "2026-05-04T08:00:00Z")]
        case = two(reset)
        assert sum(e.get("record_id") == 48224 for e in case.evidence["WEB-01"].events) == 2
        assert any("stand for different records" in n for n in case.campaign["notes"])


class TestReach:
    def rows(self, **more):
        return [{"log": "Security", "event_id": 4624, "window_start": "2026-04-25T10:30:00Z", "complete": True, "complete_since": "", "read": 5, "kept": 5, "oldest_read": "2026-04-25T11:00:00Z", "error": "", "repeats": [], **more}]

    def join(self, two, first, later):
        def put(rows):
            return lambda f: f["coverage.json"].update(events=rows, logs=[])
        case = two(put(later), first=put(first))
        return case, coverage.event_rows(case.evidence["WEB-01"])[0]

    def test_stretches_that_touch_are_one(self, two):
        case, r = self.join(two, self.rows(), self.rows(window_start="2026-05-01T00:00:00Z", oldest_read="2026-05-01T01:00:00Z"))
        assert r["complete"] and r["complete_back_to"] == "2026-04-25T10:30:00Z" and r["oldest_read"] == "2026-04-25T11:00:00Z"
        assert not any("ends at" in n for n in case.campaign["notes"])

    def test_a_gap_between_them_is_said_and_never_whole(self, two):
        case, r = self.join(two, self.rows(), self.rows(complete=False, complete_since="2026-05-04T00:00:00Z", first_of_combination=3, repeats_not_kept=9))
        assert not r["complete"] and r["complete_back_to"] == "2026-05-04T00:00:00Z"
        assert any("collection of 2026-05-02T10:30:00Z ends at" in n and "4624" in n for n in case.campaign["notes"])

    def test_further_back_from_the_later_one_alone(self, two):
        _, r = self.join(two, self.rows(complete=False, complete_since="2026-05-02T08:00:00Z", repeats_not_kept=4), self.rows(window_start="2026-04-01T00:00:00Z"))
        assert r["complete"] and r["complete_back_to"] == "2026-04-01T00:00:00Z"

    def test_what_the_newest_could_not_read_is_read_in_part(self, two):
        case, r = self.join(two, self.rows(), self.rows(error="access denied", state="denied", kept=0, read=0))
        raw = next(x for x in case.evidence["WEB-01"].coverage["events"] if x["event_id"] == 4624)
        assert raw["state"] == "partial" and "access denied" in raw["note"] and r["complete_back_to"] == "2026-04-25T10:30:00Z"
        assert coverage.describe_event(r).endswith(f"Nothing after {FIRST} was read.") and any("4624: read last in the collection of" in n for n in case.campaign["notes"])

    def test_a_log_that_rolled_over_in_between_leaves_a_gap(self, two):
        # the later one asked for more days than the log still held
        late = self.rows(window_start="2026-04-05T00:00:00Z", oldest_read="2026-05-04T00:00:00Z")
        case, r = self.join(two, self.rows(), late)
        assert r["oldest_read"] == "2026-05-04T00:00:00Z" and any("may be missing" in n for n in case.campaign["notes"])
        assert "WEB-01: the attack shows from" in json.dumps(complete.judge(case, {}))

    def test_a_rare_event_is_no_gap_when_the_log_says_how_far_it_reaches(self, two):
        def put(rows, oldest):
            return lambda f: f["coverage.json"].update(events=rows, logs=[{"log": "Security", "oldest_record": oldest}])
        case = two(put(self.rows(oldest_read="2026-05-04T00:00:00Z"), "2026-04-20T00:00:00Z"), first=put(self.rows(), "2026-04-18T00:00:00Z"))
        assert not any("may be missing" in n for n in case.campaign["notes"])

    def test_the_rhythm_behind_a_gap_is_not_judged(self, two):
        from afa.hunting import _from
        capped = self.rows(complete=False, complete_since="2026-05-02T08:00:00Z", repeats_not_kept=4)
        case, _ = self.join(two, capped, self.rows(window_start="2026-05-04T00:00:00Z", oldest_read="2026-05-04T00:00:00Z"))
        assert _from(case.evidence["WEB-01"], 4624, False) == "2026-05-04T00:00:00Z"

    def test_three_collections(self, two):
        def put(f):
            f["coverage.json"].update(events=self.rows())
        two(put, first=put)
        again(CASE / "web-01", two.folder / "third", "2026-05-09T10:30:00Z", lambda f: f["coverage.json"].update(events=self.rows(window_start="2026-05-03T00:00:00Z", oldest_read="2026-05-03T00:00:00Z")))
        case = open_case(two.folder)
        r = coverage.event_rows(case.evidence["WEB-01"])[0]
        assert len(case.packages_of("WEB-01")) == 3 and r["complete_back_to"] == "2026-04-25T10:30:00Z" and not any("may be missing" in n for n in case.campaign["notes"])

    def test_is_it_complete_reads_the_joined_reach(self, two):
        short, long = self.rows(window_start="2026-05-02T10:20:00Z", oldest_read="2026-05-02T10:20:00Z"), self.rows()
        case, _ = self.join(two, short, short)
        said = json.dumps(complete.judge(case, {}))
        shutil.rmtree(two.folder)
        case, _ = self.join(two, short, long)
        assert "WEB-01: the attack shows from" in said and "WEB-01: the attack shows from" not in json.dumps(complete.judge(case, {}))

    def test_a_source_that_one_of_them_read(self, two):
        def state(s, detail=""):
            return lambda f: f["coverage.json"].update(sources=[{"source": "prefetch", "location": "C:\\Windows\\Prefetch", "state": s, "count": 1, "detail": detail}])
        ev = two(state("denied", "Access is denied."), first=state("read")).evidence["WEB-01"]
        row, = [r for r in coverage.source_rows(ev) if r["source"] == "prefetch"]
        assert row["state"] == "partial" and f"collection of {LATER}: denied (Access is denied)" in row["detail"] and coverage.source_notes(ev)
        shutil.rmtree(two.folder)
        row, = [r for r in coverage.source_rows(two(state("skipped"), first=state("read")).evidence["WEB-01"]) if r["source"] == "prefetch"]
        assert row["state"] == "read"               # a light collection did not try, so it was refused nothing
        shutil.rmtree(two.folder)
        row, = [r for r in coverage.source_rows(two(state("read"), first=state("denied")).evidence["WEB-01"]) if r["source"] == "prefetch"]
        assert row["state"] == "read"
        shutil.rmtree(two.folder)
        ev = two(state("denied"), first=state("denied")).evidence["WEB-01"]
        assert coverage.source_state(ev, "prefetch") == "denied" and coverage.unread_sources(ev)

    def test_a_sysmon_that_came_later(self, two):
        def none(files):
            files["sysmon.json"] = None
            files["coverage.json"]["sysmon_present"] = False
        ev = two(first=none).evidence["WEB-01"]
        assert sysmon.present(ev) and ev.sysmon and all(r["collection"] == LATER for r in ev.sysmon)


OFFICE = {"pid": 500, "ppid": 4, "name": "winword.exe", "path": "C:\\Program Files\\winword.exe", "cmdline": "winword.exe", "user": "", "created": "2026-05-02T08:00:00Z"}
SHELL = {"pid": 900, "ppid": 500, "name": "cmd.exe", "path": "C:\\Windows\\System32\\cmd.exe", "cmdline": "cmd.exe /c dir", "user": "", "created": "2026-05-05T08:00:00Z"}


class TestPictures:
    """Process numbers, and what a running host shows, are of one moment."""

    @staticmethod
    def only(*rows, **more):
        return lambda f: f.update({"processes.json": list(rows), "events.json": [], "sysmon.json": [], **more})

    def test_a_number_that_was_given_out_again_makes_no_parent(self, two):
        ev = two(self.only(SHELL), first=self.only(OFFICE)).evidence["WEB-01"]
        assert len(ev.processes) == 2 and not detect_lineage_anomalies(ev)["items"]

    def test_and_in_one_collection_it_does(self, two):
        ev = two(self.only(OFFICE, SHELL), first=self.only(OFFICE)).evidence["WEB-01"]
        item, = detect_lineage_anomalies(ev)["items"]
        assert "winword.exe" in item["reason"] and LATER in json.dumps(item)

    def test_a_name_from_another_week_is_no_c2(self, two):
        bad = {**OFFICE, "name": "updater.exe", "path": "C:\\Users\\Public\\updater.exe"}
        good = {**SHELL, "name": "updater.exe", "path": "C:\\Program Files\\Vendor\\updater.exe"}
        out = [{"process": "updater.exe", "local": "192.0.2.11:5000", "remote": "198.51.100.7:443", "state": "ESTABLISHED"}]
        quiet = two(self.only(good, **{"network.json": out}), first=self.only(bad, **{"network.json": []})).evidence["WEB-01"]
        assert not corroborated_c2(quiet)
        shutil.rmtree(two.folder)
        loud = two(self.only(good, **{"network.json": []}), first=self.only(bad, **{"network.json": out})).evidence["WEB-01"]
        assert [c["endpoint"] for c in corroborated_c2(loud)] == ["198.51.100.7:443"]

    def test_one_running_process_is_one_and_a_changed_service_is_two(self, two):
        def hashed(files):
            files["processes.json"] = [{**OFFICE, "hash": "A" * 64}]
            files["services.json"] = [{"name": "svc", "path": "C:\\b.exe", "account": ""}]
        ev = two(hashed, first=self.only(OFFICE, **{"services.json": [{"name": "svc", "path": "C:\\a.exe", "account": ""}]})).evidence["WEB-01"]
        assert [(p["hash"], p["collection"]) for p in ev.processes] == [("A" * 64, f"{FIRST}, {LATER}")]
        assert [(s["path"], s["collection"]) for s in ev.services] == [("C:\\a.exe", FIRST), ("C:\\b.exe", LATER)]

    def test_what_memory_showed_first_is_not_taken_away_by_a_later_look(self, two):
        def clean(files):
            m = files["live_memory.json"]
            m.update({k: [] for k, v in m.items() if isinstance(v, list)}, processes=[{**p, **{k: [] for k, v in p.items() if isinstance(v, list)}} for p in m["processes"][:1]])
        whole = dispatch("live_memory", {}, open_case(CASE).evidence["WEB-01"])
        r = dispatch("live_memory", {}, two(clean).evidence["WEB-01"])
        assert whole["count"] and {i["statement"] for i in r["items"]} >= {i["statement"] for i in whole["items"]}
        assert not r["quiet"] and r["collections"] == [FIRST, LATER] and all(FIRST in i["collection"] for i in r["items"] if i["statement"] in {x["statement"] for x in whole["items"]})
        assert all("(collected " in line for i in r["items"] for line in i["evidence"])

    def test_a_light_second_collection_leaves_the_first_ones_checks(self, two):
        def light(files):
            for f in ("live_memory.json", "process_memory.json", "volatile.json", "file_scan.json", "journal.json"):
                files[f] = None
        once, ev = open_case(CASE).evidence["WEB-01"], two(light).evidence["WEB-01"]
        for tool in ("live_memory", "process_memory", "volatile_state", "file_journal", "encryption_activity", "lsass_dump"):
            a, b = dispatch(tool, {}, once), dispatch(tool, {}, ev)
            assert (a["count"], a["present"] if "present" in a else 0) == (b["count"], b["present"] if "present" in b else 0), tool
        assert dispatch("lsass_dump", {}, ev)["answer"] == dispatch("lsass_dump", {}, once)["answer"]

    def test_techniques_name_the_collection(self, two):
        def run(files):
            files["registry.json"].append({"hive": "HKLM", "key": "Software\\Run", "value_name": "x", "value_data": "C:\\Users\\Public\\x.exe", "last_write": "", "category": "run"})
        rows = [e for t in map_attack(two(run).evidence["WEB-01"], 500)["techniques"] for e in t["evidence"] if "Software\\Run :: x=" in e]
        assert rows and all(e.endswith(f"(collected {LATER})") for e in rows)


    def test_one_act_that_both_saw_is_one_finding(self, two):
        def burst(n):
            def change(files):
                start = "2026-05-02T10:0{}:00Z"
                files["file_scan.json"].update(appended_extensions=[{"extension": "k7sample", "count": n, "folders": 60, "bytes": 1, "samples": ["D:\\a.xlsx.k7sample"], "first_modified": start.format(0), "last_modified": start.format(5),
                                                                     "minutes": [{"minute": start.format(1)[:16] + "Z", "count": n}]}])
            return change
        case = two(burst(450), first=burst(500))
        items = dispatch("encryption_activity", {}, case.evidence["WEB-01"])["items"]
        assert len(items) == 1 and "500 files" in items[0]["statement"] and any("450 files" in s and LATER in s for s in items[0]["support"])

    def test_gaps_with_other_numbers_are_the_same_gap(self, two):
        def missed(n):
            return lambda f: f["file_scan.json"].setdefault("dumps", {}).update(not_reached=n, failed=0, kept_elsewhere=0)
        r = dispatch("lsass_dump", {}, two(missed(9), first=missed(7)).evidence["WEB-01"])
        assert "7 not reached" in " ".join(r["missing"]) and "9 not reached" in " ".join(r["missing"])

    def test_sessions_and_services_of_the_older_one_are_not_lost(self, two):
        def session(files):
            files["volatile.json"]["smb_sessions"] = [{"client": "192.0.2.99", "user": "CORP\\x"}]

        def none(files):
            files["volatile.json"]["smb_sessions"] = []
        case = two(none, first=session)
        assert "192.0.2.99" in json.dumps(case_dispatch("case_targets", {}, case))

    def test_srum_totals_keep_their_period(self):
        row = {"kind": "resource", "program": "a.exe", "path": "C:\\a.exe", "sid": "S", "records": 500, "disk_read": 1}
        april, may = {**row, "first": "2026-04-01T00:00:00Z", "last": "2026-04-30T00:00:00Z", "collection": "A"}, {**row, "first": "2026-05-01T00:00:00Z", "last": "2026-05-30T00:00:00Z", "records": 400, "collection": "B"}
        assert joined._join_srum([april, may]) == [april, may]
        both = {**row, "first": "2026-04-01T00:00:00Z", "last": "2026-05-30T00:00:00Z", "records": 900, "collection": "B"}
        assert joined._join_srum([april, both]) == [both]


class TestStacking:
    def test_what_only_an_older_collection_has_is_apart(self, tmp_path):
        fleet = Path("examples/sample-fleet").resolve()
        shutil.copytree(fleet, tmp_path / "f")
        one = sorted(p.name for p in fleet.iterdir() if (p / "manifest.json").exists())[0]
        shutil.rmtree(tmp_path / "f" / one)

        def old(files):
            files["services.json"].append({"name": "OldAgent", "path": "C:\\Program Files\\Old\\agent.exe", "account": ""})
        when = json.loads((fleet / one / "manifest.json").read_text())["collected_at"]
        again(fleet / one, tmp_path / "f" / one, "2026-01-02T00:00:00Z", old)
        again(fleet / one, tmp_path / "f" / "later", when)
        r = stack(open_case(tmp_path / "f").evidence)
        before = stack(open_case(fleet).evidence)
        assert [i["statement"] for i in r["items"]] == [i["statement"] for i in before["items"]]
        gone, = [a for a in r["apart"] if a["name"] == "OldAgent"]
        assert "it was there when collected 2026-01-02T00:00:00Z" in gone["why"]


class TestWhoseAddress:
    def test_an_address_that_moved_makes_no_pivot(self, two):
        """WEB-01 had 192.0.2.77 once. When DB-02 was logged on to from there, DC-01 had it."""
        def net(ip):
            return lambda f: f.update({"network.json": [{"process": "x", "local": f"{ip}:5000", "remote": "192.0.2.200:80", "state": "ESTABLISHED"}]})
        two(net("192.0.2.78"), first=net("192.0.2.77"))
        logon = event(990009, "2026-05-05T09:00:00Z", src_ip="192.0.2.77", logon_type="3", user="CORP\\svc_backup", computer="DB-02")
        shutil.rmtree(two.folder / "db-02")
        again(CASE / "db-02", two.folder / "db-02", LATER, lambda f: f["events.json"].append(logon))
        edges = [e for e in open_case(two.folder).campaign["directed_edges"] if e["src_ip"] == "192.0.2.77"]
        assert not edges                        # nobody else claims it, and WEB-01 had another one by then
        shutil.rmtree(two.folder / "dc-01")
        again(CASE / "dc-01", two.folder / "dc-01", LATER, net("192.0.2.77"))
        c = open_case(two.folder).campaign
        assert not [e for e in c["directed_edges"] if e["src_ip"] == "192.0.2.77"] and any("192.0.2.77 was an address of DC-01 and of WEB-01" in n for n in c["notes"])
        assert any("192.0.2.77" in h["ips"] for h in c["hosts"])        # exclusions and the block list still know it


class TestOddPackages:
    def test_a_package_without_a_name_joins_nothing(self, two):
        def nameless(m):
            m["host"].pop("computer")
        case = two(lambda f: f.update({"events.json": []}), nameless)
        assert case.campaign["host_count"] == 4

    def test_it_is_compared_with_every_other_one(self, two):
        def domain(name):
            return lambda m: m["host"].update(domain=name, netbios_domain="")
        two(manifest=domain("a.example"))
        shutil.rmtree(two.folder / "web-01")
        again(CASE / "web-01", two.folder / "web-01", FIRST, manifest=domain(""))
        again(CASE / "web-01", two.folder / "zz", "2026-05-06T00:00:00Z", manifest=domain("b.example"))
        c = open_case(two.folder).campaign
        assert any("b.example" in r["reason"] for r in c["rejected"]) and any("only the name WEB-01" in n for n in c["notes"])

    def test_odd_fields_never_stop_the_case(self, two):
        def odd(files):
            files["coverage.json"]["events"] = [{"log": "Security", "event_id": 4624, "read": "many", "kept": None}, 5]
        assert two(odd, lambda m: m["host"].update(ips=5)).campaign["host_count"] == 3

    def test_what_cannot_be_joined_is_named(self, two, monkeypatch):
        monkeypatch.setattr(joined, "join", lambda parts: 1 / 0)
        c = two().campaign
        assert c["host_count"] == 3 and "could not be read together" in c["rejected"][0]["reason"] and c["rejected"][0]["package"].endswith("web-01")

    def test_a_label_in_the_package_is_not_ours(self, two):
        def crafted(files):
            files["processes.json"] = [{**OFFICE, "collection": "a"}, {**SHELL, "collection": "b"}]
        two(crafted)
        shutil.rmtree(two.folder / "web-01")
        assert detect_lineage_anomalies(open_case(two.folder).evidence["WEB-01"])["items"]


class TestClocks:
    def test_each_record_by_the_first_measurement_after_it(self, two):
        def moved(m):
            m["clock"].update(offset_seconds=2.0)
        case = two(lambda f: f["events.json"].append(event(990001, "2026-05-04T08:00:02Z")), moved)
        at = {e.get("record_id"): e for e in case.evidence["WEB-01"].events}
        assert at[990001]["ts"] == "2026-05-04T08:00:00Z" and at[990001]["ts_host"] == "2026-05-04T08:00:02Z"
        assert at[48224]["ts"] == "2026-05-02T09:12:00Z"            # still by the first one: an hour and seven seconds
        clock = next(h for h in case.campaign["hosts"] if h["host"] == "WEB-01")["clock"]
        assert clock["tolerance_seconds"] > 3600 and any("The clock moved by 1h 00m 05s" in n for n in case.campaign["notes"])
        assert any(e["order_uncertain"] for e in case.campaign["directed_edges"] if e["source"] == "WEB-01")

    def test_a_clock_that_was_measured_once_counts_for_both(self, two):
        case = two(manifest=lambda m: m.pop("clock"))
        assert {e["ts"] for e in case.evidence["WEB-01"].events} == {e["ts"] for e in open_case(CASE).evidence["WEB-01"].events}


class TestFold:
    def test_shapes(self):
        a = {"count": 1, "items": [{"a": 1}], "text": "x", "on": False, "at": FIRST, "n": 5, "deep": {"k": ["v"]}}
        b = {"count": 2, "items": [{"a": 1}, {"a": 2}], "text": "y", "on": True, "at": LATER, "n": 3, "deep": {"k": ["v", "w"]}}
        r = joined.fold([("A", a), ("B", b)])
        assert r == {"count": 2, "items": [{"a": 1, "collection": "A, B"}, {"a": 2, "collection": "B"}], "text": "Collection of A: x Collection of B: y", "on": True, "at": LATER, "n": 5, "deep": {"k": ["v", "w"]}}

    def test_a_label_is_taken_off_and_nothing_else(self):
        for text in ("a [Security.evtx #5]", "x (y)", "x"):
            for label in (FIRST, f"{FIRST}, {LATER}", f"{FIRST} (2)"):
                assert joined.unlabeled(text + joined.seen_in({"collection": label})) == text
        assert joined.unlabeled(f"a [Security.evtx #5, collected {FIRST}] b") == "a [Security.evtx #5] b"
        assert joined.unlabeled("x (collected by hand)") == "x (collected by hand)"

    def test_nothing_stalls_it(self):
        import time
        t = time.time()
        joined.unlabeled((", collected " + FIRST) * 20000 + " (collected " * 20000)
        assert time.time() - t < 2


class TestFromThePage:
    def test_a_second_collection_joins_its_host(self, desk, tmp_path):  # noqa: F811
        again(CASE / "web-01", tmp_path / "again", LATER)
        assert add(desk, "packages", tmp_path / "again")["state"] == "done"
        c = desk.get("/api/campaign").json()
        web = next(h for h in c["hosts"] if h["host"] == "WEB-01")
        assert c["host_count"] == 2 and [x["label"] for x in web["collections"]] == [FIRST, LATER]
        page = desk.get("/api/host/WEB-01").json()
        assert [x["ok"] for x in page["collections"]] == [True, True] and page["custody"]["ok"]
        job = desk.post("/api/verify", json={})
        assert job.status_code == 200

    def test_the_same_package_again_brings_nothing(self, desk, tmp_path):  # noqa: F811
        shutil.copytree(CASE / "web-01", tmp_path / "copy")
        job = add(desk, "packages", tmp_path / "copy")
        assert job["state"] == "failed" and "is the same collection as" in job["detail"] and desk.get("/api/campaign").json()["host_count"] == 2

    @pytest.mark.parametrize("width", [1280, 390])
    def test_the_pages_say_so(self, browser, two, width):  # noqa: F811
        two(lambda f: f["services.json"].append({"name": "newcomer", "path": "C:\\x.exe", "account": ""}))
        server, url = _serve({"packages": two.folder})
        page = _open(browser, url, width)
        assert "collected 2 times" in page.inner_text(".hgrid")
        page.evaluate("openHost('WEB-01')")
        page.wait_for_selector("#collections-note")
        assert "was collected 2 times" in page.inner_text("#collections-note")
        for view, word in (("processes", "COLLECTED"), ("custody", "COLLECTIONS OF THIS HOST"), ("events", "COLLECTED"), ("memory", "")):
            page.evaluate("v => show(v)", view)
            assert word in page.inner_text("#main .view").upper()
            assert page.evaluate("document.documentElement.scrollWidth") <= width + 1, view
        assert not page.errors
        page.close()
        server.should_exit = True
