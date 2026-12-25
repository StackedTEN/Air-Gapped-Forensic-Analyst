"""Adding evidence to an open case from the page (plan, v3.2, item 3): register first, then check, then read the case again."""

import json
import shutil
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_console_navigation import _open, _serve, browser  # noqa: F401  (browser is a fixture)
from test_memory import malfind
from test_start_page import finish, own_memory  # noqa: F401  (own_memory is a fixture)
from typer.testing import CliRunner

from afa import adding
from afa import engagement as eng
from afa.cli import app as cli
from afa.correlate import open_case
from afa.gui import create_app
from afa.register import read, verify

CASE, HERE = Path("examples/sample-case").resolve(), "http://127.0.0.1:8420"
ESXI, VELO = Path("examples/sample-esxi").resolve(), Path("examples/sample-velociraptor/Collection-DB-02.zip").resolve()


@pytest.fixture
def desk(tmp_path):
    """An open engagement with two of the sample's hosts, and somebody who works at it."""
    for h in ("web-01", "dc-01"):
        shutil.copytree(CASE / h, tmp_path / "in" / h)
    folder = tmp_path / "ir"
    eng.start(folder, "IR-2026-045", "Example Corp")
    adding.write_sources(folder, {"packages": str(tmp_path / "in")})
    from afa.opening import open_path
    c = TestClient(create_app(open_path(folder)), base_url=HERE, client=("127.0.0.1", 5000))
    c.headers["X-AFA-Token"] = c.get("/api/console").json()["token"]
    assert c.post("/api/person", json={"name": "A. Analyst"}).status_code == 200
    c.folder = folder
    return c


def add(c, kind, *paths, **more):
    r = c.post("/api/evidence", json={"kind": kind, "paths": [str(p) for p in paths], **more})
    return finish(c, r) if r.status_code == 200 else {"state": "refused", "detail": r.json()["detail"]}


def entries(c):
    p = c.folder / "evidence-register.jsonl"
    return read(p) if p.exists() else []


class TestAdding:
    def test_a_package_joins_the_case_and_the_command_sees_the_same(self, desk):
        job = add(desk, "packages", CASE / "db-02", **{"from": "J. Doe, IT", "via": "SFTP", "note": "second batch"})
        assert job["state"] == "done" and job["result"]["open"]
        assert [h["host"] for h in desk.get("/api/campaign").json()["hosts"]].count("DB-02") == 1 and desk.get("/api/campaign").json()["host_count"] == 3
        e = entries(desk)
        assert len(e) == job["result"]["recorded"] == sum(p.is_file() for p in (CASE / "db-02").rglob("*")) and verify(desk.folder / "evidence-register.jsonl")["ok"]
        assert e[0]["received_from"] == "J. Doe, IT" and e[0]["recorded_by"] == "A. Analyst" and "second batch" in e[0]["note"] and e[0]["package_custody"]["ok"]
        by_command = CliRunner().invoke(cli, ["engage", "findings", str(desk.folder)])
        assert by_command.exit_code == 0 and all(f["id"] in by_command.output for f in desk.get("/api/findings").json()["register"]["items"])

    def test_logs_go_to_their_own_page(self, desk):
        assert add(desk, "esxi", ESXI)["state"] == "done"
        assert desk.get("/api/campaign").json()["esxi"]["hosts"][0]["host"] == "esx-01"
        assert desk.get("/api/evidence").json()["sources"]["esxi"] == [str(ESXI)]

    def test_a_velociraptor_collection_needs_its_host_in_the_case(self, desk):
        job = add(desk, "velociraptor", VELO)
        assert job["state"] == "failed" and "DB-02" in job["detail"] and "recorded in the evidence register" in job["detail"]
        assert "velociraptor" not in desk.get("/api/evidence").json()["sources"]
        assert add(desk, "packages", CASE / "db-02")["state"] == "done" and add(desk, "velociraptor", VELO)["state"] == "done"
        assert "Collection-DB-02" in json.dumps(desk.get("/api/host/DB-02").json()["journal"]["file"])

    def test_volatility_output_goes_beside_its_host_on_the_case_clock(self, desk, tmp_path):
        (tmp_path / "vol").mkdir()
        (tmp_path / "vol" / "malfind.json").write_text(json.dumps([malfind()]))
        assert add(desk, "volatility", tmp_path / "vol", host="NOPE")["detail"] == "say which host the memory image is from"
        assert add(desk, "volatility", tmp_path / "vol", host="WEB-01")["state"] == "done"
        assert desk.get("/api/host/WEB-01").json()["memory"]["image"]["present"] and not desk.get("/api/host/DC-01").json()["memory"]["image"]["present"]
        case = open_case(CASE, memory={"web-01": {"files": [{"name": "n", "error": ""}], "rows": {"netscan": [{"_at": "n row 1", "Created": "2026-05-02T10:00:00+00:00"}]}}})
        assert case.evidence["WEB-01"].memory["rows"]["netscan"][0]["Created"] == "2026-05-02T08:59:53+00:00"      # its clock was 1h 00m 07s ahead

    def test_a_finding_in_memory_reaches_the_case(self):
        # the sample's WEB-01 has a Sysmon 8 into lsass.exe, number 612
        load = lambda **kw: {"files": [{"name": "m.json", "error": ""}], "rows": {"malfind": [{**malfind(612, "lsass.exe", mz=True, **kw), "_at": "m.json row 1"}]}}     # noqa: E731
        lines = lambda case: [e for t in case.campaign["attack"]["techniques"] if t["id"] == "T1055" for e in map(str, t["evidence"]) if "memory image" in e]     # noqa: E731
        assert lines(open_case(CASE, memory={"WEB-01": load()})) and not lines(open_case(CASE)) and not lines(open_case(CASE, memory={"DC-01": load()}))

    def test_what_changes_the_memory_files_ends_a_sign_off(self, tmp_path):
        from afa.casebook import _whole, find_all
        one, two = open_case(CASE), open_case(CASE, memory={"WEB-01": {"files": [{"name": "m.json", "sha256": "AB", "error": "x"}], "rows": {}}})
        assert find_all(one) == find_all(two) and _whole(one, [], [], None) != _whole(two, [], [], None)

    def test_a_request_is_settled_by_what_came_for_it(self, desk):
        rid = eng.request(desk.folder, "the ESXi logs")["id"]
        assert [r["id"] for r in desk.get("/api/evidence").json()["requests"]] == [rid]
        assert add(desk, "esxi", ESXI, request=rid)["state"] == "done"
        r = eng.requests(desk.folder)["items"][0]
        assert r["state"] == "received" and len(r["files"]) == len(entries(desk))

    def test_what_cannot_be_used_does_not_settle_it(self, desk, tmp_path):
        rid = eng.request(desk.folder, "the VPN logs")["id"]
        (tmp_path / "notes.log").write_text("nothing of any vendor\n")
        job = add(desk, "vpn", tmp_path / "notes.log", request=rid)
        r = eng.requests(desk.folder)["items"][0]
        assert job["state"] == "failed" and "no line in it" in job["detail"] and r["state"] == "part" and "could not be used" in r["history"][-1]["note"]

    def test_light_checks_have_their_page(self, desk, tmp_path):
        assert desk.get("/api/checks").json() == {"folders": []}
        from test_sweep import answer
        answer(tmp_path / "checks", "web-01", "2026-05-08T00:00:00Z", hits=[{"value": "a\ud800b", "type": "text", "source": "x", "row": {}}])
        answer(tmp_path / "checks", "fs-07", "2026-05-08T00:00:00Z")
        assert add(desk, "checks", tmp_path / "checks")["state"] == "done"
        c, = desk.get("/api/checks").json()["folders"]
        assert {h["target"]: (h["state"], h["collected"]) for h in c["hosts"]} == {"web-01": ("hit", True), "fs-07": ("clean", False)}
        assert any("not checked for" in g for h in c["hosts"] if h["target"] == "fs-07" for g in h["gaps"])


class TestWhatIsRefused:
    def test_a_changed_package_is_recorded_and_not_used(self, desk, tmp_path):
        shutil.copytree(CASE / "db-02", tmp_path / "db-02")
        (tmp_path / "db-02" / "users.json").write_text("[]")
        before = (desk.folder / "sources.json").read_bytes()
        job = add(desk, "packages", tmp_path / "db-02")
        assert job["state"] == "failed" and "users.json" in job["detail"] and "#1 to #" in job["detail"]
        assert desk.get("/api/campaign").json()["host_count"] == 2 and (desk.folder / "sources.json").read_bytes() == before
        assert entries(desk)[0]["package_custody"]["ok"] is False

    def test_a_second_package_of_one_host_is_not_a_second_machine(self, desk, tmp_path):
        shutil.copytree(CASE / "web-01", tmp_path / "again")
        job = add(desk, "packages", tmp_path / "again")
        assert job["state"] == "failed" and "is the same collection as" in job["detail"] and desk.get("/api/campaign").json()["host_count"] == 2

    def test_what_is_wrong_from_the_start_is_not_even_recorded(self, desk, tmp_path):
        (tmp_path / "empty").mkdir()
        (tmp_path / "photos").mkdir()
        (tmp_path / "photos" / "a.jpg").write_text("x")
        for kind, path, word in (("packages", tmp_path / "gone", "not there"), ("vpn", tmp_path / "empty", "no file"), ("packages", tmp_path / "photos", "no collection package"), ("nonsense", ESXI, "what kind"),
                                 ("vpn", tmp_path, "lie in each other"), ("vpn", desk.folder / "scope.json", "lie in each other"), ("packages", tmp_path / "in", "already part")):
            job = add(desk, kind, path)
            assert job["state"] == "refused" and word in job["detail"], (kind, path, job)
        assert not entries(desk)

    def test_too_many_files_are_the_wrong_folder(self, desk, tmp_path, monkeypatch):
        monkeypatch.setattr(adding, "MOST", 3)
        assert "more than 3" in add(desk, "esxi", CASE)["detail"] and not entries(desk)

    def test_nobody_without_a_name(self, desk):
        c = TestClient(create_app({"packages": str(CASE), "engagement": desk.folder}), base_url=HERE, client=("127.0.0.1", 5000))
        c.headers["X-AFA-Token"] = c.get("/api/console").json()["token"]
        assert "Say who you are" in add(c, "esxi", ESXI)["detail"] and c.post("/api/person", json={"name": "  "}).status_code == 409

    def test_a_register_that_somebody_changed_takes_nothing(self, desk):
        assert add(desk, "esxi", ESXI)["state"] == "done"
        p = desk.folder / "evidence-register.jsonl"
        p.write_text(p.read_text().replace("A. Analyst", "B. Analyst", 1))
        assert desk.get("/api/evidence").json()["register"]["ok"] is False
        job = add(desk, "packages", CASE / "db-02")
        assert job["state"] == "failed" and "was changed after" in job["detail"]

    def test_a_case_without_an_engagement_begins_one_first(self, tmp_path):
        c = TestClient(create_app({"packages": str(CASE), "spec": {"packages": str(CASE), "esxi": [str(ESXI)]}}), base_url=HERE, client=("127.0.0.1", 5000))
        c.headers["X-AFA-Token"] = c.get("/api/console").json()["token"]
        assert add(c, "esxi", ESXI)["state"] == "refused"
        assert finish(c, c.post("/api/engage", json={"folder": str(tmp_path), "case": "IR-2026-045"}))["state"] == "done"
        assert c.get("/api/mode").json()["engagement"] and json.loads((tmp_path / "IR-2026-045" / "sources.json").read_text())["esxi"] == [str(ESXI)]
        assert c.post("/api/engage", json={"folder": str(tmp_path), "case": "IR-2"}).status_code == 409


class TestNothingGetsLost:
    """The list of evidence is written anew with each addition, so it must never be written from less than there is."""

    def again(self, folder):
        from afa.opening import open_path
        c = TestClient(create_app(open_path(folder)), base_url=HERE, client=("127.0.0.1", 5000))
        c.headers["X-AFA-Token"] = c.get("/api/console").json()["token"]
        c.post("/api/person", json={"name": "A"})
        c.folder = folder
        return c

    def test_logs_that_came_before_the_first_package_survive_a_restart(self, tmp_path):
        eng.start(tmp_path / "ir", "IR-1")
        assert add(self.again(tmp_path / "ir"), "esxi", ESXI)["state"] == "done"
        c = self.again(tmp_path / "ir")
        assert c.get("/api/evidence").json()["sources"] == {"esxi": [str(ESXI)]}
        assert add(c, "packages", CASE)["state"] == "done" and c.get("/api/campaign").json()["esxi"]["hosts"]

    def test_nothing_is_added_while_the_evidence_cannot_be_read(self, desk, tmp_path):
        (tmp_path / "in").rename(tmp_path / "away")
        c, before = self.again(desk.folder), (desk.folder / "sources.json").read_bytes()
        assert c.get("/api/evidence").json()["problem"] and "could not be read" in add(c, "packages", CASE / "db-02")["detail"]
        assert (desk.folder / "sources.json").read_bytes() == before and not entries(desk)

    def test_what_is_open_has_to_be_what_the_engagement_names(self, desk):
        adding.write_sources(desk.folder, {"packages": "/somewhere/else", "esxi": ["/x"]})        # by `afa engage use`, or in another window
        before = (desk.folder / "sources.json").read_bytes()
        assert "names other evidence" in add(desk, "esxi", ESXI)["detail"] and (desk.folder / "sources.json").read_bytes() == before and not entries(desk)

    def test_a_host_that_fails_its_check_now_is_said(self, desk, tmp_path):
        (tmp_path / "in" / "dc-01" / "users.json").write_text("[]")
        job = add(desk, "esxi", ESXI)
        assert job["state"] == "failed" and "DC-01 was in this case" in job["detail"] and desk.get("/api/campaign").json()["host_count"] == 2
        c = self.again(desk.folder)                                       # opened after the change: it is left out, and the check says so
        r = finish(c, c.post("/api/verify", json={}))["result"]
        assert not r["ok"] and [p["left_out"] for p in r["packages"] if "left_out" in p][0].startswith("chain-of-custody")


class TestWhatIsOnlyRecorded:
    def test_what_afa_does_not_read_settles_its_request(self, desk, tmp_path):
        rid = eng.request(desk.folder, "sign-in logs of the cloud directory")["id"]
        (tmp_path / "signins.csv").write_text("a,b\n")
        opened = desk.get("/api/mode").json()["opened"]
        assert add(desk, "other", tmp_path / "signins.csv", request=rid)["result"] == {"entries": "#1", "recorded": 1, "only_recorded": True}
        assert eng.requests(desk.folder)["items"][0]["state"] == "received" and desk.get("/api/mode").json()["opened"] == opened
        assert "other" not in json.loads((desk.folder / "sources.json").read_text())

    def test_a_machines_memory_is_recorded_and_not_read(self, desk, tmp_path):
        """Plan v3.5, item 4: path, size and hash, marked as sensitive, and which tool reads it. The case stays as it is."""
        snap = tmp_path / "snap"
        snap.mkdir()
        with (snap / "db-02-Snapshot1.vmem").open("wb") as f:
            f.truncate(adding.POINTER)
        w = add(desk, "image", snap)
        assert w["result"]["only_recorded"] and any("needs the .vmsn" in x for x in w["result"]["next"]) and any("Volatility 3" in x for x in w["result"]["next"]) and "passwords" in w["result"]["next"][0]
        e = entries(desk)[0]
        assert e["size"] == adding.POINTER and len(e["sha256"]) == 64 and "SENSITIVE" in e["note"] and "image" not in json.loads((desk.folder / "sources.json").read_text())
        (snap / "db-02-Snapshot1.vmsn").write_bytes(b"x")
        assert not any("ask for it" in x for x in adding.next_for(list(snap.iterdir())))

    @pytest.mark.parametrize("name,why", [("a.vmdk", "is a disk"), ("a.zip", "Unpack"), ("a.vmem", "pointer"), ("report.docx", "not named like")])
    def test_what_is_no_memory(self, desk, tmp_path, name, why):
        (tmp_path / name).write_bytes(b"x" * 100)
        assert why in add(desk, "image", tmp_path / name)["detail"] and not entries(desk)

    def test_what_was_open_before_the_register_can_go_into_it(self, desk):
        assert desk.get("/api/evidence").json()["unrecorded"]
        assert finish(desk, desk.post("/api/evidence/record", json={}))["result"]["recorded"] > 10
        assert desk.get("/api/evidence").json()["unrecorded"] == [] and entries(desk)[0]["package_custody"]["ok"] is True
        assert finish(desk, desk.post("/api/evidence/record", json={}))["result"]["recorded"] == 0

    def test_hashing_holds_nobody_up(self, desk, monkeypatch):
        import threading
        from afa import register as reg
        hold, real = threading.Event(), reg._sha256
        monkeypatch.setattr(reg, "_sha256", lambda p, tick=None: hold.wait(20) and real(p) or real(p))
        r = desk.post("/api/evidence", json={"kind": "esxi", "paths": [str(ESXI)]})
        began = time.monotonic()
        assert desk.post("/api/scope", json={"answers": {"exclude": "none"}}).status_code == 200 and time.monotonic() - began < 5
        hold.set()
        assert finish(desk, r)["state"] == "done" and verify(desk.folder / "evidence-register.jsonl")["ok"]


class TestTheRegisterCheck:
    def test_it_hashes_every_file_again(self, desk, tmp_path):
        shutil.copytree(ESXI, tmp_path / "esx")
        assert add(desk, "esxi", tmp_path / "esx")["state"] == "done"
        ask = lambda: finish(desk, desk.post("/api/register/check", json={"rehash": True}))["result"]     # noqa: E731
        assert ask()["ok"] and not ask()["files_missing"]
        f = next(p for p in (tmp_path / "esx").rglob("*") if p.is_file())
        f.write_text("changed")
        assert not ask()["ok"] and ask()["files_changed"] == [str(f)]


class TestBeforeThereIsAPackage:
    def test_logs_wait_for_the_first_package(self, tmp_path):
        eng.start(tmp_path / "ir", "IR-1")
        from afa.opening import open_path
        c = TestClient(create_app(open_path(tmp_path / "ir")), base_url=HERE, client=("127.0.0.1", 5000))
        c.headers["X-AFA-Token"] = c.get("/api/console").json()["token"]
        c.post("/api/person", json={"name": "A"})
        from test_sweep import answer
        answer(tmp_path / "checks", "web-01", "2026-05-08T00:00:00Z")
        assert add(c, "checks", tmp_path / "checks")["result"]["open"] is False and c.get("/api/mode").json()["mode"] == "engagement"
        assert add(c, "esxi", ESXI)["result"]["open"] is True and c.get("/api/mode").json()["servers"]         # an ESXi host is a case by itself
        assert add(c, "packages", CASE)["result"]["open"] is True and c.get("/api/campaign").json()["esxi"]["hosts"]

    def test_the_command_keeps_what_only_the_page_can_add(self, tmp_path):
        eng.start(tmp_path / "ir", "IR-1")
        adding.write_sources(tmp_path / "ir", {"packages": "x", "checks": ["/c"]})
        assert CliRunner().invoke(cli, ["engage", "use", str(tmp_path / "ir"), "--packages", str(CASE)]).exit_code == 1      # /c is not there: said, and the old list stays
        assert json.loads((tmp_path / "ir" / "sources.json").read_text()) == {"packages": "x", "checks": ["/c"]}


class TestInABrowser:
    @pytest.mark.parametrize("width, phone", [(390, True), (1280, False)])
    def test_from_a_case_to_a_register_with_the_mouse(self, browser, tmp_path, width, phone):  # noqa: F811
        server, url = _serve({"packages": str(CASE)})
        try:
            page = _open(browser, url + "#c_esxi", width, phone=phone)
            page.click("text=Add ESXi hosts")
            page.wait_for_selector("#engage-this [data-place]")
            page.evaluate("p => { document.querySelector('#engage-this [data-place]').dataset.place = p; }", str(tmp_path))
            page.click("#engage-this [data-place]")
            page.click("#engage-this [data-take]")
            page.click("#engage-this [data-go-new]")
            page.wait_for_selector("#add-kind", timeout=20000)
            page.select_option("#add-kind", "esxi")
            page.evaluate("p => { document.querySelector('#adding [data-place]').dataset.place = p; }", str(ESXI.parent))
            page.click("#adding [data-place]")
            page.click("#add-pick [data-go$='sample-esxi']")
            page.wait_for_function("() => /sample-esxi$/.test(document.querySelector('#add-pick .at b').textContent)")
            page.click("#add-pick [data-take]")
            page.fill("#who", "A. Analyst")
            page.wait_for_selector("#add-go:not([disabled])")
            assert page.evaluate("document.documentElement.scrollWidth") <= width
            page.click("#add-go")
            page.wait_for_function("() => /recorded as #1/.test((document.querySelector('#add-done')||{}).textContent)", timeout=30000)
            assert page.query_selector("#who") is None and page.inner_text("#register .custody").endswith("whole")
            assert page.evaluate("document.documentElement.scrollWidth") <= width
            page.click("#rehash")
            page.wait_for_function("() => /Every file is unchanged/.test(document.querySelector('#rehash-say').textContent)", timeout=20000)
            page.evaluate("show('c_esxi')")
            assert "esx-01" in page.inner_text("#main") and not page.errors
            time.sleep(0.1)
        finally:
            server.should_exit = True
