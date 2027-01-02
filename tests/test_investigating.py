"""One press, and the machines are picked, collected and analyzed by themselves (plan, v3.3, items 1 to 3)."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_console_navigation import _menu, _open, _serve, browser  # noqa: F401  (browser is a fixture)
from test_sweep import FAKE, PWSH, deeper, needs_pwsh

from afa import engagement as eng
from afa import adding, investigating, opening
from afa.collecting import Refused
from afa.complete import judge
from afa.correlate import open_case
from afa.gui import create_app
from afa.investigating import Investigations, asked, entries

ROOT = Path(__file__).resolve().parent.parent
CASE, FLEET = ROOT / "examples/sample-case", ROOT / "examples/sample-fleet"
OK = {"kind": "investigate", "first": "host", "host": "web-01", "scope": "web-01, db-02\ndc-01", "exclude": "hmi-*", "by": "A. Analyst"}


@pytest.fixture(autouse=True)
def own_memory(tmp_path, monkeypatch):
    monkeypatch.setenv("AFA_STATE_DIR", str(tmp_path / "state"))


_DEEPER = []


def launcher(tmp_path, hits="", stop=False, case=None):
    """The real runner and the real loop, with the sweep's stand-in for the collector. The domain controller of the sample case is
    collected once more, 365 days back, and the stand-in brings what that would: its own log begins on 2026-04-18."""
    if case is None:
        if not _DEEPER:
            import tempfile
            _DEEPER.append(deeper(tempfile.mkdtemp(prefix="afa-deeper-")))
        case = _DEEPER[0]
    fake = tmp_path / "fake.ps1"
    fake.write_text(FAKE, encoding="utf-8")
    env = {**os.environ, "FAKE_LOG": str(tmp_path / "log"), "FAKE_CASE": str(case), "FAKE_FLEET": str(FLEET), "FAKE_HITS": hits, "FAKE_STOP": "1" if stop else ""}
    return lambda job, elevated: subprocess.Popen([PWSH, "-NoProfile", "-NonInteractive", "-File", str(ROOT / "collector/Invoke-AfaInvestigateRun.ps1"), "-Job", str(job), "-Collector", str(fake)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait(inv, run, limit=240):
    until = time.monotonic() + limit
    while (s := inv.state(run))["state"] in ("starting", "account", "running") and time.monotonic() < until:
        time.sleep(0.2)
    return s


class TestWhatWasAsked:
    def test_nothing_starts_without_a_scope_and_an_answer_about_what_to_leave_alone(self):
        for change, words in (({"scope": ""}, "in the authorized scope"), ({"exclude": ""}, "never be touched"), ({"kind": "x"}, "to hunt or to collect"), ({"host": ""}, "first host"), ({"first": "case"}, "No case is open"),
                              ({"first": "indicators"}, "at least one indicator"), ({"by": " "}, "who you are"), ({"domain": "corp"}, "full name"), ({"max_hosts": 0}, "max hosts"), ({"days": "7"}, "days"), ({"host": "10.0.0.0/24"}, "a name or an address"),
                              ({"case_id": "../x"}, "case number"), ({"memory": "all"}, "memory")):
            with pytest.raises(Refused, match=words):
                asked({**OK, **change})
        assert asked({**OK, "exclude": "", "nothing_excluded": True})["exclude"] == []

    def test_an_entry_that_fences_nothing_is_refused_by_name(self):
        for x in ("10.0.4.*", "10.0.4.40-60", "$(calc)", "a;b|c", "10.0.0.0/33"):
            with pytest.raises(Refused):
                entries(x, "Never touch", True)
        with pytest.raises(Refused, match="only where hosts are left out"):
            entries("web-*", "The scope")
        with pytest.raises(Refused, match="1,024"):
            entries("10.0.0.0/16", "The scope")
        assert entries("OU=Servers,DC=corp,DC=example\ndb-02, 10.0.4.0/24 # the lab", "The scope") == ["OU=Servers,DC=corp,DC=example", "db-02", "10.0.4.0/24"]

    def test_the_engagements_own_answer_counts_and_not_the_pages(self):
        s = {"exclude": ["hmi-*"], "domain": "", "case_id": "IR-1"}
        want = asked({**OK, "exclude": "", "nothing_excluded": True, "case_id": "OTHER"}, s)
        assert want["exclude"] == ["hmi-*"] and want["case_id"] == "IR-1"
        with pytest.raises(Refused, match="page Intake questionnaire"):
            asked(OK, {**s, "exclude": eng.UNKNOWN})

    def test_the_lookback_period_comes_from_the_engagement_unless_the_page_gives_one(self):
        """To the day it was noticed and 30 days before it. A number from the page wins, and the engagement's is held to the collector's limits."""
        s = {"exclude": ["hmi-*"], "domain": "", "case_id": "IR-1", "days": 44, "noticed": "2026-04-26"}
        assert asked(OK, s)["days"] == 44 and asked({**OK, "days": 9}, s)["days"] == 9 and asked(OK)["days"] == 30
        for odd in (0, 366, "44", None, 4.5, True):
            assert asked(OK, {**s, "days": odd})["days"] == 30


class TestStartAndFollow:
    def test_it_says_why_it_cannot_start(self, tmp_path):
        inv = Investigations(tmp_path, True)
        if sys.platform != "win32":
            assert "Windows workstation" in inv.why_not()
        with pytest.raises(Refused, match="view-only"):
            Investigations(tmp_path, False).start(asked(OK))

    def test_the_window_that_was_closed_and_the_one_that_never_came(self, tmp_path):
        class Gone:
            def poll(self): return 0
        inv = Investigations(tmp_path, start=lambda j, e: Gone(), ready=lambda: "")
        s = inv.start(asked(OK), "A. Analyst")
        assert s["state"] == "failed" and "window was closed" in s["detail"] and not s["can_open"]
        with pytest.raises(Refused, match="busy"):
            Investigations(tmp_path, start=lambda j, e: Gone(), ready=lambda: "", busy=lambda: "busy").start(asked(OK))

    def test_going_on_from_a_case_copies_it_and_leaves_it_alone(self, tmp_path):
        inv = Investigations(tmp_path / "out", start=lambda j, e: None, ready=lambda: "")
        s = inv.start(asked({**OK, "first": "case"}, None, True), "A. Analyst", [str(CASE / "web-01"), str(CASE / "db-02")])
        job = json.loads((Path(s["folder"]) / "job.json").read_text(encoding="utf-8"))
        assert s["packages"] == 2 and job["copied"] == ["web-01", "db-02"] and inv.new_packages(s["id"]) == []
        with pytest.raises(Refused, match="still running"):
            inv.start(asked(OK))
        assert inv._folder("../x") is None and inv.state("investigate-20260101-000000-zzzzzz") == {}

    def test_a_package_and_its_zip_are_one(self, tmp_path):
        inv = Investigations(tmp_path, start=lambda j, e: None, ready=lambda: "")
        s = inv.start(asked(OK), "A. Analyst")
        for name in ("web-01", "db-02"):
            shutil.copytree(CASE / name, Path(s["folder"]) / "packages" / name)
        shutil.make_archive(str(Path(s["folder"]) / "packages" / "web-01"), "zip", CASE / "web-01")
        shutil.make_archive(str(Path(s["folder"]) / "packages" / "dc-01"), "zip", CASE / "dc-01")
        assert inv.state(s["id"])["packages"] == 3 and [Path(p).name for p in inv.new_packages(s["id"])] == ["db-02", "dc-01.zip", "web-01"]

    def test_a_password_has_no_place_in_the_job(self, tmp_path):
        inv = Investigations(tmp_path, start=lambda j, e: None, ready=lambda: "")
        s = inv.start(asked({**OK, "password": "x-secret", "credential": "x-secret"}), "A. Analyst")
        assert "x-secret" not in (Path(s["folder"]) / "job.json").read_text(encoding="utf-8")


@needs_pwsh
class TestAWholeInvestigation:
    def desk(self, tmp_path, **how):
        inv = Investigations(tmp_path / "out", start=launcher(tmp_path, **how), ready=lambda: "")
        c = TestClient(create_app({"start": True, "out": tmp_path / "out", "investigations": inv}), base_url="http://127.0.0.1", client=("127.0.0.1", 5000))
        c.headers["X-AFA-Token"] = c.get("/api/investigate").json()["token"]
        return inv, c

    def finish(self, c, r):
        r = r.json()
        until = time.monotonic() + 240
        while r.get("state") == "running" and time.monotonic() < until:
            time.sleep(0.1)
            r = c.get("/api/work/" + r["id"]).json()
        return r

    def test_from_a_name_to_a_written_report(self, tmp_path):
        inv, c = self.desk(tmp_path)
        assert c.get("/api/investigate").json()["case"] is None
        r = c.post("/api/investigate", json={**OK, "ask_account": False, "case_id": "IR-7"})
        assert r.status_code == 200, r.text
        s = wait(inv, r.json()["id"])
        assert s["state"] == "done", s
        assert s["first"] == {"asked": ["web-01"], "got": ["web-01"]} and s["packages"] == 4 and {h for x in s["rounds"] for h in x["added"]} == {"db-02", "dc-01"}      # three hosts, and the domain controller once more, 365 days back
        assert [(f["host"], f["days"], f["came"]) for f in s["further"]] == [("dc-01", 365, True)]
        assert any("named by WEB-01" in x["reason"] or "light check" in x["reason"] for x in s["rounds"][0]["collect"]) and s["complete"]["of"] == 8 and s["can_open"]
        got = self.finish(c, c.post(f"/api/investigate/{s['id']}/open", json={}))
        assert got["state"] == "done", got
        assert c.get("/api/mode").json()["engagement"] is True and c.get("/api/campaign").json()["entry_host"] == "WEB-01"
        home = Path(s["folder"]) / "IR-7"
        for name in ("report.docx", "report.pdf", "readout.pdf", "results/campaign.html", "results/sweep.html", "block-list"):
            assert (home / name).exists(), name
        reg = c.get("/api/evidence").json()
        assert reg["register"]["ok"] and reg["register"]["count"] and not reg["unrecorded"] and reg["register"]["rows"][0]["recorded_by"] == "A. Analyst"
        assert eng.scope(home)["answers"]["exclude"]["value"] == ["hmi-*"]                          # what must not be touched stays with the case
        said = {q["id"]: q for q in c.get("/api/complete").json()["questions"]}
        assert said["searched"]["state"] == "yes" and "outside the authorized scope" in " ".join(said["named"]["because"])
        before = (home / "report.pdf").stat().st_mtime_ns
        assert self.finish(c, c.post(f"/api/investigate/{s['id']}/open", json={}))["state"] == "done" and (home / "report.pdf").stat().st_mtime_ns == before
        again = Investigations(tmp_path / "out")                                                      # another start of the console finds it
        assert again.earlier()[0]["id"] == s["id"] and again.earlier()[0]["can_open"] and again.record_for([str(home.parent / "packages" / "web-01")])["finished_at"]

    def test_stop(self, tmp_path):
        inv, c = self.desk(tmp_path, stop=True)
        s = wait(inv, c.post("/api/investigate", json={**OK, "ask_account": False}).json()["id"])
        assert s["state"] == "done" and s["stopped"] == "the operator stopped it" and s["packages"] == 1 and s["can_open"]
        assert (tmp_path / "log").read_text().split() == ["collect20000", "web-01"]

    def test_a_hunt_that_goes_on_by_itself(self, tmp_path):
        inv, c = self.desk(tmp_path, case=FLEET)
        names = ",".join(sorted(p.name for p in FLEET.iterdir() if p.is_dir()))
        s = wait(inv, c.post("/api/investigate", json={"kind": "hunt", "scope": names, "nothing_excluded": True, "follow": True, "by": "A. Analyst", "ask_account": False}).json()["id"])
        assert s["state"] == "done" and s["hunt"]["got"] == 8 and s["hunt"]["leads"] >= 8 and s["can_open_hunt"] and s["can_open"], s
        assert "APP-15" in {h["host"] for h in s["hunt"]["followed"]} and s["first"]["got"]
        assert self.finish(c, c.post(f"/api/investigate/{s['id']}/open", json={"hunt": True}))["state"] == "done"
        assert len(c.get("/api/mode").json()["hosts"]) == 8

    def test_what_comes_back_joins_the_open_engagement(self, tmp_path):
        inv, c = self.desk(tmp_path)
        home = tmp_path / "IR-9"
        eng.start(home, "IR-9")
        self.finish(c, c.post("/api/open", json={"path": str(home)}))
        assert "page Intake questionnaire" in c.post("/api/investigate", json=OK).json()["detail"]
        eng.answer(home, {"exclude": "dc-01"})
        assert (c.get("/api/investigate").json()["engagement"]["days"], c.get("/api/investigate").json()["engagement"]["noticed"]) == (30, "")      # not said yet on which day it was noticed
        eng.answer(home, {"noticed_at": "2026-05-02"})
        e = c.get("/api/investigate").json()["engagement"]
        assert e["noticed"] == "2026-05-02" and e["days"] == eng.look_back(eng.scope(home)) > 30
        s = wait(inv, c.post("/api/investigate", json={**OK, "ask_account": False}).json()["id"])
        assert s["limits"]["days"] == e["days"]                                               # the run reads as far back as the engagement says
        assert "dc-01" not in (tmp_path / "log").read_text() and s["case_id"] == "IR-9" and s["packages"] == 2           # the engagement's answer counts, not the page's
        got = self.finish(c, c.post(f"/api/investigate/{s['id']}/open", json={}))
        assert got["state"] == "done" and got["result"]["added"] == 2, got
        assert c.get("/api/mode").json()["hosts"] == ["DB-02", "WEB-01"] and len(json.loads((home / "sources.json").read_text())["packages"]) == 2


class TestOnlyTheChosenOnes:
    """v3.3, item 6: machines that somebody chose, without the loop."""
    ASK = {"kind": "collect", "first": "host", "host": "web-01\ndb-02, evil-1\nhmi-1\noff-7", "scope": "web-01\ndb-02\ndc-01\nhmi-1\noff-7", "exclude": "hmi-*", "by": "A. Analyst", "case_id": "IR-9", "ask_account": False}

    def test_what_was_asked(self):
        for body, word in (({**self.ASK, "host": ""}, "at least one host"), ({**self.ASK, "host": "10.0.0.0/24"}, "belongs to the authorized scope"), ({**self.ASK, "scope": ""}, "in the authorized scope"), ({**self.ASK, "first": "case"}, "which hosts"),
                           ({**self.ASK, "exclude": ""}, "never be touched"), ({**self.ASK, "host": "web-01\n$(calc)"}, "calc")):
            with pytest.raises(Refused, match=word):
                asked(body)
        own = asked({**self.ASK, "scope": "", "list_is_scope": True})
        assert own["scope"] == own["start_with"] == ["web-01", "db-02", "evil-1", "hmi-1", "off-7"] and not own["indicators"]
        assert asked({**self.ASK, "first": "scope"})["start_with"] == []

    def test_a_name_out_of_the_evidence_is_never_its_own_scope(self, tmp_path):
        inv, c = TestAWholeInvestigation().desk(tmp_path)
        TestAWholeInvestigation().finish(c, c.post("/api/open", json={"path": str(CASE)}))
        for name in ("fs-03", "FS-03"):
            r = c.post("/api/investigate", json={**self.ASK, "host": f"db-02\n{name}", "scope": "", "list_is_scope": True})
            assert r.status_code == 409 and "The evidence names" in r.json()["detail"], r.text
        assert not (tmp_path / "log").exists()

    def test_a_later_collection_takes_nothing_back(self, tmp_path):
        """What an investigation knew about silent machines stays, and a machine that has a package since is no longer silent."""
        inv, c = TestAWholeInvestigation().desk(tmp_path)
        s = wait(inv, c.post("/api/investigate", json={**OK, "scope": "web-01, db-02, off-9", "case_id": "IR-9", "ask_account": False}).json()["id"])
        packs = [str(p) for p in (Path(s["folder"]) / "packages").iterdir()]
        time.sleep(1.1)
        t = wait(inv, c.post("/api/investigate", json={**self.ASK, "host": "dc-01\noff-7"}).json()["id"])
        both = packs + [str(p) for p in (Path(t["folder"]) / "packages").iterdir()]
        run = inv.record_for(both)
        said = {q["id"]: q for q in judge(open_case(both), run)["questions"]}
        assert said["answered"]["state"] == "no" and {"off-9", "off-7"} == {x.split(":")[0] for x in said["answered"]["because"]}
        assert said["searched"]["state"] == "yes"
        run["not_answering"] = [{"host": "db-02", "reason": "no answer"}]
        assert not any("db-02" in x for x in {q["id"]: q for q in judge(open_case(both), run)["questions"]}["answered"]["because"])

    def test_a_run_that_was_cut_off_collected_nothing(self):
        cut = {"scope": {"only_collect": True}, "first": {"asked": ["a", "b"], "got": []}, "left": [{"host": "evil-1", "reason": "outside the authorized scope"}]}
        q = {x["id"]: x for x in judge(open_case(str(CASE)), cut)["questions"]}["answered"]
        assert q["state"] == "no" and "0 of 2" in q["because"][0] and "did not finish" in q["because"][0] and "evil-1: outside the authorized scope." in q["because"]

    def test_each_one_is_collected_or_named_and_no_other_is_touched(self, tmp_path):
        inv, c = TestAWholeInvestigation().desk(tmp_path)
        s = wait(inv, c.post("/api/investigate", json=self.ASK).json()["id"])
        assert s["state"] == "done" and s["stopped"] == "2 of 3 host(s) brought a package", s
        log = (tmp_path / "log").read_text().split("\n")[:-1]
        assert log == ["collect20000 web-01,db-02,off-7"]                                   # one go, no light check, no further round
        why = {x["host"]: x["reason"] for x in s["left"]}
        assert "outside the authorized scope" in why["evil-1"] and "excluded" in why["hmi-1"] and s["could_not_collect"][0]["host"] == "off-7" and s["rounds"] == []
        first = json.loads((Path(s["folder"]) / "run" / "first.json").read_text())
        assert [x["host"] for x in first["collect"]] == ["web-01", "db-02", "off-7"] and {x["host"] for x in first["left_out"]} == {"evil-1", "hmi-1"}
        got = TestAWholeInvestigation().finish(c, c.post(f"/api/investigate/{s['id']}/open", json={}))
        assert got["state"] == "done" and c.get("/api/mode").json()["hosts"] == ["DB-02", "WEB-01"]
        said = {q["id"]: q for q in c.get("/api/complete").json()["questions"]}
        assert said["answered"]["state"] == "no" and said["searched"]["state"] == "unsure"

    def test_every_machine_of_the_scope_up_to_the_limit(self, tmp_path):
        inv, c = TestAWholeInvestigation().desk(tmp_path)
        s = wait(inv, c.post("/api/investigate", json={**self.ASK, "first": "scope", "scope": "web-01\ndb-02\ndc-01\nhmi-1", "max_hosts": 2}).json()["id"])
        assert s["first"]["got"] == ["web-01", "db-02"] and {x["host"]: x["reason"] for x in s["left"]}["dc-01"] == "the limit of 2 collected host(s)"
        assert (tmp_path / "log").read_text() == "collect20000 web-01,db-02\n"

    def test_nothing_that_may_be_contacted(self, tmp_path):
        inv, c = TestAWholeInvestigation().desk(tmp_path)
        s = wait(inv, c.post("/api/investigate", json={**self.ASK, "host": "hmi-1\nevil-1"}).json()["id"])
        assert not (tmp_path / "log").exists() and s["stopped"] == "none of the chosen hosts may be contacted" and not s["can_open"]

    def test_from_hosts_to_collect_to_a_bigger_case(self, browser, tmp_path):  # noqa: F811
        """The list that the evidence gives goes into the form by itself, and what comes back joins the open engagement."""
        home, pk = tmp_path / "IR-9", tmp_path / "pk"
        shutil.copytree(CASE / "web-01", pk / "web-01")
        eng.start(home, "IR-9")
        eng.answer(home, {"exclude": "none"})
        adding.write_sources(home, {"packages": str(pk)})
        inv = Investigations(tmp_path / "out", start=launcher(tmp_path), ready=lambda: "")
        from afa.opening import open_path
        server, url = _serve({**open_path(home), "out": tmp_path / "out", "investigations": inv})
        try:
            page = _open(browser, url + "#c_targets", 390, 800)
            page.click("#tg-collect")
            page.wait_for_selector("#au-go")
            assert set(page.input_value("#au-host").split("\n")) >= {"db-02", "dc-01"} and not page.query_selector("#au-listscope")      # typed by an attacker, so never a scope
            page.set_input_files("#au-file", files=[{"name": "more.txt", "mimeType": "text/plain", "buffer": b"# leave alone: hmi-1, plc-8\ndb-02 # ours, plc-7 is NOT\noff-9\n"}])
            page.wait_for_function("document.querySelector('#au-host').value.endsWith('off-9')")
            assert "1 host added from more.txt" in page.inner_text("#au-list-say")
            page.set_input_files("#au-file", files=[{"name": "t.csv", "mimeType": "text/csv", "buffer": b"name,owner\nx-1,Finance\n"}])
            page.wait_for_selector("#au-list-say .runbox.bad")
            assert "Finance" not in page.input_value("#au-host") and "plc" not in page.input_value("#au-host")
            page.fill("#au-scope", "db-02\noff-9")
            page.fill("#au-by", "A. Analyst")
            assert page.evaluate("document.documentElement.scrollWidth") <= 391
            page.click("summary:has-text('Advanced options')")
            page.uncheck("#au-account")
            page.click("#au-go")
            page.wait_for_selector("#au-run")
            if shots := os.environ.get("AFA_PICTURES"):
                page.screenshot(path=f"{shots}/collect-running.png", full_page=True)
            page.wait_for_selector("#complete .find", timeout=120000)
            assert page.evaluate("CAMP.hosts.map(h=>h.host).sort().join()") == "DB-02,WEB-01" and "off-9" in page.inner_text("#main")
            page.click("#nav [data-v=s_coll]", force=True) if page.is_visible("#nav [data-v=s_coll]") else page.evaluate("show('s_coll')")
            page.wait_for_selector("#au-run")
            page.wait_for_timeout(300)
            said = page.inner_text("#au-run")
            assert "The collection is done" in said and "1 of 2 host(s) brought a package" in said and not page.errors
            if shots:
                page.screenshot(path=f"{shots}/collect-done.png", full_page=True)
        finally:
            server.should_exit = True


class TestWhoMayPress:
    def test_only_this_page_on_this_computer(self, tmp_path):
        c = TestClient(create_app({"start": True, "out": tmp_path}), base_url="http://127.0.0.1", client=("127.0.0.1", 5000))
        assert c.post("/api/investigate", json=OK).status_code == 403
        far = TestClient(create_app({"start": True, "out": tmp_path}), base_url="http://127.0.0.1", client=("10.0.0.9", 5000))
        assert far.get("/api/investigate").status_code == 403
        c.headers["X-AFA-Token"] = c.get("/api/investigate").json()["token"]
        assert c.post("/api/investigate/investigate-20260101-000000-abcdef/stop").status_code == 404
        if sys.platform != "win32":
            assert "Windows" in c.post("/api/investigate", json=OK).json()["detail"]


class TestWhatIsLookedForElsewhere:
    """A search that goes out to machines and collects where something shows must not go by everyday things."""

    def test_only_files_of_the_attack_and_accounts_that_it_used(self):
        from afa.case_tools import gather_case_indicators
        case = open_case(str(CASE))
        ev = case.evidence["WEB-01"]
        ev.filesystem += [{"path": f"C:\\Users\\jdoe\\AppData\\Local\\Temp\\inst{n}.exe", "created": f"2026-04-{n + 10}T08:00:00Z", "modified": f"2026-04-{n + 10}T08:00:00Z"} for n in range(15)]
        ev.filesystem += [{"path": "C:\\Users\\Public\\late.exe", "created": "2020-01-01T00:00:00Z", "modified": "2026-05-02T09:20:00Z"}]        # its first time was set back
        every, out = ({i["value"] for i in gather_case_indicators(case, p)} for p in (False, True))
        assert any("inst3.exe" in v for v in every) and not any("inst" in v for v in out)
        assert "C:\\Users\\Public\\late.exe" in out and {"203.0.113.45", "C:\\Users\\Public\\svchost.exe", "C:\\Users\\jdoe\\Downloads\\svchost.exe", "svc_backup"} <= out

    def test_a_browser_in_use_on_the_attacked_machine_adds_nothing(self):
        """Seen on a live Windows machine: 200 cache files of a browser, written while the attack ran, became 200 things to look for on every machine."""
        from afa.case_tools import gather_case_indicators
        case = open_case(str(CASE))
        ev, temp = case.evidence["WEB-01"], "C:\\Users\\jdoe\\AppData\\Local\\Temp\\"
        before = {i["value"] for i in gather_case_indicators(case, True)}
        new = [f"profile\\Default\\{n}\\{f}" for n in range(40) for f in ("LOCK", "CURRENT", "000003.log", "index", "Preferences")]
        ev.filesystem += [{"path": temp + n, "created": "2026-05-02T09:30:00Z"} for n in [*new, "loot.7z", "shell.aspx", "out.dat", "secret.dat"]]
        ev.processes.append({"name": "rundll32.exe", "cmdline": "rundll32.exe %TEMP%\\OUT.dat,Start index", "pid": 9, "path": "C:\\Windows\\System32\\rundll32.exe"})
        # an archive, a script, and the file whose name means nothing but which a command started
        assert {i["value"] for i in gather_case_indicators(case, True)} - before == {temp + "loot.7z", temp + "shell.aspx", temp + "out.dat"}

    def test_a_quiet_fleet_gives_nothing_to_chase(self):
        from afa.case_tools import gather_case_indicators
        assert gather_case_indicators(open_case(str(FLEET)), True) == []                       # svc_backup is on every server, because that is its job
        assert {i["type"] for i in gather_case_indicators(open_case(str(FLEET)))} == {"account"}        # and adm.north is no domain

    def test_ordinary_is_only_what_is_weak_and_wide(self):
        from afa.hostcheck import _ordinary
        host = lambda n, *v: {"target": f"h{n}", "values": [x for _, x in v], "hits": [{"type": t, "value": x} for t, x in v]}      # noqa: E731
        c2, path = ("ipv4", "203.0.113.45"), ("path", "C:\\Windows\\Temp\\a.exe")
        hosts = [host(n, c2, path) if n < 2 else host(n, path) if n < 10 else host(n) for n in range(20)]
        assert [(r["value"], r["hosts"], r["of"]) for r in _ordinary(hosts, [])] == [(path[1], 10, 20)] and [h["ordinary_only"] for h in hosts].count(True) == 8
        assert _ordinary([host(n, c2) for n in range(20)], []) == []                              # the attacker's address on every machine is the attack
        assert _ordinary(hosts, [path[1].upper()]) == [] and _ordinary(hosts[:4], []) == []


class TestIsTheTimelineComplete:
    def said(self, run=None, case=CASE):
        r = judge(open_case(str(case)), run)
        return r, {q["id"]: q for q in r["questions"]}

    def test_the_sample_case_says_what_it_lacks(self):
        r, q = self.said()
        assert not r["complete"] and q["reach"]["state"] == q["clocks"]["state"] == "yes"
        assert q["beginning"]["state"] == "unsure" and "14 days of complete log coverage" in q["beginning"]["because"][0]     # web-01's own log begins there: the first record may not be the beginning
        assert q["named"]["state"] == "no" and "fs-03" in q["named"]["because"][0] and "log was cleared" in q["erased"]["because"][0]
        assert q["over"]["state"] == "no" and q["answered"]["state"] == q["searched"]["state"] == "unsure"

    def test_a_silent_machine_a_limit_and_a_run_cut_off_are_never_a_yes(self):
        done = {"finished_at": "x", "stopped": "round 2 names no further host that can be collected", "rounds": [{"indicators": 5}], "scope": {"hosts": 9}}
        assert {k: v["state"] for k, v in self.said(done)[1].items() if k in ("answered", "searched")} == {"answered": "yes", "searched": "yes"}
        assert self.said({**done, "not_answering": {"host": "off-9", "reason": "no answer"}})[1]["answered"]["state"] == "no"       # a list of one, written as the one
        q = self.said({**done, "not_answering": [{"host": "off-9", "reason": "no answer"}], "stopped": "the limit of 3 collected host(s) was reached"})[1]
        assert q["answered"]["state"] == "no" and "off-9: no answer." in q["answered"]["because"] and q["searched"]["state"] == "no"
        assert self.said({**done, "finished_at": ""} | {"stopped": ""})[1]["searched"]["state"] == "no"

    def test_a_log_that_begins_after_the_attack(self, tmp_path):
        case = open_case(str(CASE))
        for r in case.evidence["DB-02"].coverage["events"]:
            if r["event_id"] == 4688:
                r.update(complete=False, complete_since="2026-05-02T09:45:00Z", first_of_combination=3)
        r = {q["id"]: q for q in judge(case)["questions"]}["reach"]
        assert r["state"] == "no" and "started programs are whole only back to 2026-05-02T09:45:00Z" in r["because"][0] and "with more days" in r["next"][0]
        for r in case.evidence["DB-02"].coverage["events"]:
            r["oldest_read"] = "2026-05-02T09:45:00Z"
        case.evidence["DB-02"].coverage["logs"] = [{"log": "Security", "oldest_record": "2026-05-02T09:45:00Z"}]
        assert "a new collection cannot bring more" in " ".join({q["id"]: q for q in judge(case)["questions"]}["reach"]["next"])


@needs_pwsh
class TestThePages:
    def test_from_one_name_to_the_report_with_one_press(self, browser, tmp_path):  # noqa: F811
        """The start page, one machine and a scope: everything after the press happens by itself, up to the answers and the report."""
        inv = Investigations(tmp_path / "out", start=launcher(tmp_path), ready=lambda: "")
        server, url = _serve({"start": True, "out": tmp_path / "out", "investigations": inv})
        try:
            page = _open(browser, url, 1280, 900)
            page.click("text=Investigate from one host")
            page.wait_for_selector("#au-go")
            page.click("#au-go")
            page.wait_for_selector("#au-say .runbox.bad")
            assert "in the authorized scope" in page.inner_text("#au-say")                                    # nothing starts without a scope
            page.fill("#au-host", "web-01")
            page.fill("#au-scope", "web-01\ndb-02\ndc-01\nhmi-1")
            page.click("#au-go")
            page.wait_for_function("document.querySelector('#au-say').innerText.includes('never be touched')")
            page.fill("#au-exclude", "hmi-*")
            page.fill("#au-by", "A. Analyst")
            page.fill("#au-case", "IR-11")
            page.click("summary:has-text('Advanced options')")
            page.uncheck("#au-account")
            page.click("#au-go")
            page.wait_for_selector("#au-run")
            _menu(page, "s_start")                                                # another page meanwhile: the chip leads back
            page.wait_for_function("!document.querySelector('#runchip').hidden&&/Investigating/.test(document.querySelector('#runchip').innerText)", timeout=60000)
            page.click("#runchip")
            page.wait_for_function("document.querySelector('#au-run')&&/named by|light check/.test(document.querySelector('#au-run').innerText)||!!document.querySelector('#complete')", timeout=240000)
            if shots := os.environ.get("AFA_PICTURES"):
                page.screenshot(path=f"{shots}/investigate-running.png", full_page=True)
            page.wait_for_selector("#complete .find", timeout=240000)                          # it opened the case by itself
            said = page.inner_text("#main")
            assert "Its report, readout and IOC blocklist are written" in said and "The earliest record of the intrusion is on WEB-01" in said and "14 days of complete log coverage" in said and "outside the authorized scope" in said
            assert page.evaluate("CAMP.hosts.length") == 3
            _menu(page, "s_results")
            page.wait_for_selector("#res-files .line:has-text('report.pdf')")
            _menu(page, "s_inv")
            page.wait_for_selector("#au-run")
            page.wait_for_timeout(300)
            assert "db-02" in page.inner_text("#au-run") and "Left alone although the evidence names them" in page.inner_text("#au-run")
            if shots:
                page.screenshot(path=f"{shots}/investigate-done.png", full_page=True)
            assert "hmi-1" not in (tmp_path / "log").read_text() and not page.errors
        finally:
            server.should_exit = True

    def test_a_hunt_on_a_phone(self, browser, tmp_path):  # noqa: F811
        inv = Investigations(tmp_path / "out", start=launcher(tmp_path, case=FLEET), ready=lambda: "")
        server, url = _serve({"start": True, "out": tmp_path / "out", "investigations": inv})
        try:
            page = _open(browser, url + "#s_wide", 390, 800)
            page.wait_for_selector("#au-form")
            page.fill("#au-scope", "\n".join(sorted(p.name for p in FLEET.iterdir() if p.is_dir())))
            page.check("#au-none")
            page.uncheck("#au-follow")
            page.fill("#au-by", "A. Analyst")
            page.click("summary:has-text('Advanced options')")
            page.uncheck("#au-account")
            page.click("#au-go")
            page.click("[data-stopauto]")
            page.wait_for_selector("#au-again", timeout=120000)                                # stopped: the form is back with what was typed
            assert page.evaluate("Math.max(...[...document.querySelectorAll('#au-run td')].map(x=>x.getBoundingClientRect().right),0)<=innerWidth")   # the reasons are on the screen
            assert "topped" in page.inner_text("#au-run") and page.input_value("#au-by") == "A. Analyst"
            page.click("#au-again>summary")
            page.click("#au-go")
            page.wait_for_selector("#hunt .find", timeout=240000)                              # it opened the leads by itself
            assert "19 lead(s) to check" in page.inner_text("#hunt") and page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            assert (tmp_path / "log").read_text().count("\n") <= 2 and not page.errors
        finally:
            server.should_exit = True
