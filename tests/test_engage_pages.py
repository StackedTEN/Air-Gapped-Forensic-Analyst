"""The engagement, the reports and the rest of the analysis from the pages (plan, v3.2, items 4 to 6): the same steps as the
commands, the same files, and one whole case done with the mouse only."""

import json
import re
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_add_evidence import CASE, ESXI, HERE, desk  # noqa: F401  (desk is a fixture)
from test_console_navigation import _menu, _open, _serve, browser  # noqa: F401  (browser is a fixture)
from test_start_page import finish, own_memory  # noqa: F401  (own_memory is a fixture)
from typer.testing import CliRunner

from afa import adding, results
from afa import engagement as eng
from afa.casebook import register_of
from afa.cli import app as cli
from afa.correlate import open_case
from afa.gui import create_app
from afa.register import read, verify

PAGE = Path("afa/static/index.html").read_text(encoding="utf-8")


@pytest.fixture
def whole(tmp_path):
    """An engagement with the whole sample case."""
    folder = tmp_path / "ir"
    eng.start(folder, "IR-2026-045", "Example Corp")
    adding.write_sources(folder, {"packages": str(CASE)})
    return at(folder)


def at(folder, name="A. Analyst", source=None):
    from afa.opening import open_path
    c = TestClient(create_app(source or open_path(folder)), base_url=HERE, client=("127.0.0.1", 5000))
    c.headers["X-AFA-Token"] = c.get("/api/console").json()["token"]
    if name:
        assert c.post("/api/person", json={"name": name}).status_code == 200
    c.folder = Path(folder) if folder else None
    return c


def write(c, kind, **more):
    r = c.post("/api/results", json={"id": kind, **more})
    return finish(c, r) if r.status_code == 200 else {"state": "refused", "detail": r.json()["detail"]}


class TestTheMenus:
    def test_every_page_can_be_reached(self):
        menus = PAGE.split("const NAV_GROUPS=[", 1)[1].split("// which pages there are", 1)[0]
        drawn = set(re.findall(r"^  ([es]_\w+)\(\)\{", PAGE, flags=re.M))
        assert drawn and drawn == set(re.findall(r'\["([es]_\w+)"', menus))

    def test_no_page_has_a_field_for_a_password(self):
        assert not re.search(r'type="?password', PAGE)


class TestQuestionsAndPlan:
    def test_answers_are_the_commands_answers(self, whole):
        r = whole.post("/api/scope", json={"answers": {"exclude": "none", "esxi": "yes", "affected": "fs01, web01"}})
        assert r.status_code == 200
        a = eng.scope(whole.folder)["answers"]
        assert a["exclude"]["value"] == [] and a["affected"] == {"value": ["fs01", "web01"], "by": "A. Analyst", "at": a["affected"]["at"]}

    def test_one_wrong_answer_changes_nothing(self, whole):
        r = whole.post("/api/scope", json={"answers": {"esxi": "yes", "affected": "x'; calc"}})
        assert r.status_code == 409 and "not a host name" in r.json()["detail"] and eng.scope(whole.folder)["answers"] == {}
        assert whole.post("/api/scope", json={"answers": {"nonsense": "1"}}).status_code == 409

    def test_the_plan_is_the_commands_plan(self, whole):
        whole.post("/api/scope", json={"answers": {"exclude": "fs01", "affected": "fs01, web01"}})
        p, own = whole.get("/api/plan").json(), eng.make_plan(eng._load(whole.folder))
        assert [s["title"] for s in p["steps"]] == [s["title"] for s in own["steps"]] and p["days"] == own["days"]
        assert "fs01" not in json.dumps([s["commands"] for s in p["steps"]])

    def test_the_pages_for_the_customer(self, whole):
        names = [p["name"] for p in whole.get("/api/pages").json()["pages"]]
        assert names == eng.runbook_names() and all(whole.get(f"/api/pages/{n}").json()["blocks"] for n in names)
        assert whole.get("/api/pages/..%2f..%2fREADME").status_code == 404 and whole.get("/api/pages/nope").status_code == 404


class TestRequests:
    def test_from_the_plan_to_an_answer(self, whole):
        assert write(whole, "plan")["state"] == "done"
        r = whole.get("/api/requests").json()
        assert r["count"] == len([s for s in eng.make_plan(eng._load(whole.folder))["steps"] if s["request"]]) and r["waiting"] == r["count"]
        assert whole.post("/api/requests", json={"id": "R-01", "action": "asked", "to": "J. Doe", "due": "2026-01-02"}).status_code == 200
        assert whole.post("/api/requests", json={"id": "R-02", "action": "unavailable"}).status_code == 409         # why?
        assert whole.post("/api/requests", json={"id": "R-02", "action": "unavailable", "note": "it was never switched on"}).status_code == 200
        r = {x["id"]: x for x in whole.get("/api/requests").json()["items"]}
        assert r["R-01"]["overdue"] and r["R-01"]["asked_of"] == "J. Doe" and r["R-02"]["state"] == "unavailable"
        assert write(whole, "plan")["result"]["exists"] and write(whole, "plan", replace=True)["state"] == "done" and whole.get("/api/requests").json()["count"] == len(r)

    def test_leave_them_makes_no_request_either(self, whole):
        (whole.folder / "plan.pdf").write_text("mine")
        assert write(whole, "plan")["result"] == {"exists": ["plan.pdf"]} and whole.get("/api/requests").json()["count"] == 0

    def test_a_request_can_name_its_page(self, whole):
        assert whole.post("/api/requests", json={"what": "x", "runbook": "nope"}).status_code == 409
        whole.post("/api/requests", json={"what": "x", "runbook": "vpn-firewall"})
        assert whole.get("/api/requests").json()["items"][0]["runbook"] == "vpn-firewall"
        assert [f["name"] for f in write(whole, "page", page="vpn-firewall")["result"]["files"]] == ["for-the-customer/vpn-firewall.docx", "for-the-customer/vpn-firewall.pdf"]
        assert write(whole, "page", page="../x")["state"] == "failed"

    def test_a_word_that_something_came_settles_nothing(self, whole):
        whole.post("/api/requests", json={"what": "the proxy log"})
        for a in ("received", "part"):
            r = whole.post("/api/requests", json={"id": "R-01", "action": a})
            assert r.status_code == 409 and "settled by files" in r.json()["detail"]
        assert whole.post("/api/requests", json={"what": "  "}).status_code == 409


class TestReviews:
    def test_a_review_stands_with_the_name_and_the_digest(self, whole):
        f = whole.get("/api/findings").json()["register"]["items"][0]
        assert whole.post("/api/review", json={"finding": f["id"], "digest": "of another day", "decision": "confirmed"}).status_code == 409
        assert whole.post("/api/review", json={"finding": f["id"], "digest": f["digest"], "decision": "dismissed"}).status_code == 409     # why?
        assert whole.post("/api/review", json={"finding": f["id"], "digest": f["digest"], "decision": "confirmed"}).status_code == 200
        row, = read(whole.folder / "reviews.jsonl")
        assert row["by"] == "A. Analyst" and row["digest"] == f["digest"]
        assert whole.get("/api/findings").json()["register"]["items"][0]["status"] == "true positive by A. Analyst"

    def test_nothing_is_signed_unread(self, whole):
        assert "say that you did" in whole.post("/api/sign-off", json={}).json()["detail"]
        state = lambda: whole.get("/api/findings").json()["register"]["state"]     # noqa: E731
        assert "not reviewed yet" in whole.post("/api/sign-off", json={"understood": True, "state": state()}).json()["detail"]
        for f in whole.get("/api/findings").json()["register"]["items"]:
            assert whole.post("/api/review", json={"finding": f["id"], "digest": f["digest"], "decision": "confirmed", "reason": "read"}).status_code == 200
        assert whole.post("/api/sign-off", json={"understood": "yes"}).status_code == 409
        assert whole.post("/api/sign-off", json={"understood": True, "note": "done", "state": state()}).status_code == 200
        assert whole.get("/api/findings").json()["register"]["signed"]["by"] == "A. Analyst"
        assert "signed off" in " ".join(write(whole, "report")["result"]["said"])

    def test_a_sign_off_is_for_what_was_on_the_screen(self, whole):
        reg = lambda: whole.get("/api/findings").json()["register"]     # noqa: E731
        for f in reg()["items"]:
            whole.post("/api/review", json={"finding": f["id"], "digest": f["digest"], "decision": "confirmed", "reason": "read"})
        old, f = reg(), reg()["items"][0]
        whole.post("/api/review", json={"finding": f["id"], "digest": f["digest"], "decision": "dismissed", "reason": "another tab"})
        for state in (old["state"], "", None):
            r = whole.post("/api/sign-off", json={"understood": True, "state": state})
            assert r.status_code == 409 and "changed since" in r.json()["detail"]
        now = reg()["state"]
        (whole.folder / "known-good.txt").write_text("203.0.113.45\n")
        assert whole.post("/api/sign-off", json={"understood": True, "state": now}).status_code == 409
        assert whole.post("/api/sign-off", json={"understood": True, "state": reg()["state"]}).status_code == 200

    def test_nobody_without_a_name_or_an_engagement(self, whole):
        c = at(whole.folder, name="")
        for path, body in (("/api/review", {"finding": "x"}), ("/api/sign-off", {"understood": True}), ("/api/scope", {"answers": {"esxi": "yes"}}), ("/api/requests", {"what": "x"})):
            assert "Say who you are" in c.post(path, json=body).json()["detail"]
        c = at(None, source={"packages": str(CASE)})
        for path in ("/api/review", "/api/sign-off", "/api/scope", "/api/requests"):
            assert "Begin an engagement" in c.post(path, json={}).json()["detail"]
        assert not [p for p in whole.folder.iterdir() if p.suffix == ".jsonl"]

    def test_two_at_once_keep_the_chain(self, whole):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(8) as pool:
            assert {r.status_code for r in pool.map(lambda n: whole.post("/api/requests", json={"what": f"thing {n}"}), range(24))} == {200}
        assert verify(whole.folder / "requests.jsonl")["ok"] and whole.get("/api/requests").json()["count"] == 24


class TestFiles:
    def same(self, a, b):
        """Equal where no time of making is in them. A .docx is a .zip: its parts are compared."""
        cut = lambda t: re.sub(rb"20\d\d-\d\d-\d\d[T ]\d\d:\d\d(:\d\d)?(Z| UTC)?", b"", t)     # noqa: E731
        if a.suffix == ".docx":
            with zipfile.ZipFile(a) as x, zipfile.ZipFile(b) as y:
                return x.namelist() == y.namelist() and all(cut(x.read(n)) == cut(y.read(n)) for n in x.namelist())
        return cut(a.read_bytes()) == cut(b.read_bytes())

    def test_the_page_and_the_command_write_the_same(self, whole, tmp_path):
        other = tmp_path / "cmd"
        eng.start(other, "IR-2026-045", "Example Corp")
        for f in (whole.folder, other):
            eng.answer(f, {"exclude": "none", "domain": "corp.example"})
        s = json.loads((whole.folder / "scope.json").read_text())
        (other / "scope.json").write_text(json.dumps(s))
        adding.write_sources(other, {"packages": str(CASE)})
        for args, kind in ((["plan", "--by", "A. Analyst"], "plan"), (["readout"], "readout"), (["report"], "report"), (["blocklist"], "blocklist"), (["targets"], "targets")):
            r = CliRunner().invoke(cli, ["engage", args[0], str(other), *args[1:]])
            assert r.exit_code == 0, r.output
            assert write(whole, kind)["state"] == "done"
        names = {p.relative_to(other).as_posix() for d in (".", "for-the-customer", "block-list", "next") for p in (other / d).glob("*") if p.is_file() and p.suffix not in (".jsonl",) and p.name not in ("scope.json", "sources.json")}
        assert len(names) > 20
        for n in names:
            if not n.endswith(".pdf"):                      # its text is packed; the blocks are those of the .docx
                assert self.same(whole.folder / n, other / n), n
            assert (whole.folder / n).stat().st_size > 0 or n.startswith("block-list/")

    def test_the_other_commands_too(self, whole, tmp_path):
        run = lambda *a: CliRunner().invoke(cli, list(a))     # noqa: E731
        (tmp_path / "iocs.txt").write_text("203.0.113.45\nclean.example\n")
        assert run("case", "--packages", str(CASE), "--out", str(tmp_path / "campaign.html")).exit_code == 0
        assert run("sweep", "--packages", str(CASE), "--iocs", str(tmp_path / "iocs.txt"), "--out", str(tmp_path / "sweep.html")).exit_code == 0
        assert run("stack", "--packages", str(CASE), "--out", str(tmp_path / "rare-items.html")).exit_code == 0
        assert run("hunt", "--packages", str(CASE), "--out", str(tmp_path / "hunt.json")).exit_code == 0
        assert run("engage", "findings", str(whole.folder), "--out", str(tmp_path / "findings.json")).exit_code == 0
        for kind, name, more in (("campaign", "campaign.html", {}), ("sweep", "sweep.html", {"indicators": "203.0.113.45\nclean.example\n"}), ("stack", "rare-items.html", {}), ("hunt", "hunt.json", {}), ("findings", "findings.json", {})):
            assert write(whole, kind, **more)["state"] == "done", kind
            assert self.same(whole.folder / "results" / name, tmp_path / name), name

    def test_one_hosts_files(self, tmp_path):
        assert CliRunner().invoke(cli, ["report", "--package", str(CASE / "db-02"), "--out", str(tmp_path / "r.html")]).exit_code == 0
        c = at(None, source={"package": str(CASE / "db-02")})
        for kind in ("host-report", "host-attack", "host-brief"):
            assert write(c, kind, folder=str(tmp_path))["state"] == "done"
        assert self.same(tmp_path / "results" / "DB-02-report.html", tmp_path / "r.html") and (tmp_path / "results" / "DB-02-brief.pdf").read_bytes()[:4] == b"%PDF"
        listed = c.get("/api/results").json()
        assert len(listed["files"]) == 5 and c.get("/api/results/file", params={"name": "x", "from": listed["files"][0]["from"], "opened": c.get("/api/mode").json()["opened"]}).status_code == 200
        assert {r["id"] for r in listed["results"]} == {"host-report", "host-attack", "host-brief"}

    def test_nothing_is_replaced_without_a_yes(self, whole):
        (whole.folder / "readout.pdf").write_text("mine")
        job = write(whole, "readout")
        assert job["result"] == {"exists": ["readout.pdf"]} and (whole.folder / "readout.pdf").read_text() == "mine" and not (whole.folder / "readout.docx").exists()
        assert write(whole, "readout", replace=True)["result"]["files"] and (whole.folder / "readout.pdf").read_bytes()[:4] == b"%PDF"
        assert not [p for p in whole.folder.iterdir() if p.name.startswith(".afa-")]

    def test_all_the_files_or_none(self, whole, monkeypatch):
        import os
        assert write(whole, "readout")["state"] == "done"
        before = {n: (whole.folder / n).read_bytes() for n in ("readout.docx", "readout.pdf")}
        real = os.replace

        def held(a, b):                                         # as Windows does while Word has it open
            if str(a) == str(whole.folder / "readout.pdf"):
                raise PermissionError(13, "in use")
            real(a, b)
        monkeypatch.setattr(results.os, "replace", held)
        eng.answer(whole.folder, {"decider": "somebody else"})
        job = write(whole, "readout", replace=True, zone="America/Chicago")
        assert job["state"] == "failed" and "close it there" in job["detail"] and {n: (whole.folder / n).read_bytes() for n in before} == before

    def test_only_results_are_shown_and_never_with_the_consoles_rights(self, whole, tmp_path):
        assert write(whole, "campaign")["state"] == "done"
        now = whole.get("/api/mode").json()["opened"]
        assert whole.get("/api/results/file", params={"name": "results/campaign.html"}).status_code == 409          # a link from another case's page
        r = whole.get("/api/results/file", params={"name": "results/campaign.html", "opened": now})
        assert r.status_code == 200 and "sandbox" in r.headers["content-security-policy"] and "allow-scripts" not in r.headers["content-security-policy"] and r.headers["x-content-type-options"] == "nosniff"
        (tmp_path / "secret.txt").write_text("x")
        (whole.folder / "notes.txt").write_text("x")
        for n in ("scope.json", "sources.json", "notes.txt", "../secret.txt", "results/../scope.json", str(tmp_path / "secret.txt"), ""):
            assert whole.get("/api/results/file", params={"name": n, "opened": now}).status_code == 404, n
        assert whole.get("/api/results/file", params={"name": "x", "from": "f0", "opened": now}).status_code == 404
        evil = TestClient(whole.app, base_url="http://evil.example", client=("127.0.0.1", 5000))
        assert evil.get("/api/results/file", params={"name": "results/campaign.html"}).status_code == 403

    def test_a_result_that_cannot_be_made_says_why(self, whole, tmp_path):
        for kind, more, word in (("nope", {}, "no such result"), ("checks", {}, "no light checks"), ("host-report", {"host": "NOPE"}, "which host"), ("targets", {}, "never be touched"), ("report", {"zone": "Mars/Phobos"}, "")):
            job = write(whole, kind, **more)
            assert job["state"] == "failed" and word in job["detail"], (kind, job)
        c = at(None, source={"packages": str(CASE)})
        assert "engagement" in write(c, "report", folder=str(tmp_path))["detail"] and write(c, "campaign")["state"] == "refused"

    def test_a_hosts_name_cannot_choose_the_place(self):
        assert results._name("..\\..\\x/y") == "x_y" and results._name("...") == "host" and results._name("WEB-01") == "WEB-01"


class TestTheRest:
    def test_a_sweep_with_ones_own_indicators(self, whole):
        r = finish(whole, whole.post("/api/sweep", json={"indicators": "203.0.113.45 # theirs\nclean.example", "from_analysis": False}))["result"]
        assert {x["value"]: x["hit"] for x in r["results"]} == {"203.0.113.45": True, "clean.example": False}
        assert finish(whole, whole.post("/api/sweep", json={"from_analysis": True}))["result"]["ioc_count"] > 5
        assert whole.post("/api/sweep", json={"indicators": " ", "from_analysis": False}).status_code == 409
        assert whole.post("/api/sweep", json={"indicators": "x" * 2_000_001}).status_code == 409

    def test_the_packages_are_hashed_again(self, desk, tmp_path):  # noqa: F811
        ask = lambda **b: finish(desk, desk.post("/api/verify", json=b))     # noqa: E731
        assert ask()["result"]["ok"] and [p["host"] for p in ask()["result"]["packages"]] == ["DC-01", "WEB-01"]
        (tmp_path / "image.dmp").write_text("not one of ours")
        assert ask(image=str(tmp_path / "image.dmp"))["result"]["image"]["ok"] is False
        (tmp_path / "in" / "dc-01" / "users.json").write_text("[]")
        r = ask()["result"]
        assert not r["ok"] and [p["bad"] for p in r["packages"] if p["host"] == "DC-01"] == [["users.json"]]
        assert ask(image=str(tmp_path / "gone"))["state"] == "failed"

    def test_excluded_hosts_leave_the_list_as_soon_as_the_answer_is_there(self, whole):
        t = whole.get("/api/targets").json()
        assert t["first"] and t["items"]
        name = t["items"][0]["target"]
        whole.post("/api/scope", json={"answers": {"exclude": name}})
        t = whole.get("/api/targets").json()
        assert t["first"] == "" and name not in [x["target"] for x in t["items"]] and name in [x["target"] for x in t["left_out"]]


    def test_the_hunt_and_the_rare_items_of_one_host(self, whole):
        from afa.case_tools import case_hunt, case_rare_items
        case = open_case(CASE)
        assert whole.get("/api/hunt", params={"host": "WEB-01"}).json()["count"] == case_hunt(case, host="WEB-01")["count"]
        assert whole.get("/api/stack", params={"kind": "service", "host": "DB-02"}).json()["items"] == json.loads(json.dumps(case_rare_items(case, kind="service", host="DB-02")["items"]))
        for path in ("/api/hunt?host=NOPE", "/api/stack?kind=nonsense"):
            assert whole.get(path).status_code == 404

    def test_known_good_things_leave_the_block_list(self, whole):
        blocked = [x["value"] for x in whole.get("/api/findings").json()["blocks"]["block"]]
        assert blocked and whole.post("/api/known-good", json={"text": blocked[0]}).status_code == 200
        assert whole.get("/api/known-good").json()["text"] == blocked[0] + "\n" and blocked[0] not in [x["value"] for x in whole.get("/api/findings").json()["blocks"]["block"]]
        assert whole.post("/api/known-good", json={"text": ""}).json() == {"text": ""} and not (whole.folder / "known-good.txt").exists()

    def test_what_is_no_known_good_thing_is_named(self, whole):
        for bad in ("203.0.113.45,203.0.113.99", "svc_backup", "# only a comment", "10.0.0.0/8\nbackup.exe"):
            r = whole.post("/api/known-good", json={"text": bad})
            assert r.status_code == 409 and "one hash, address, network or site" in r.json()["detail"], bad
        assert not (whole.folder / "known-good.txt").exists() and whole.post("/api/known-good", json={"text": "10.0.0.0/8\n2001:db8::/32\nour.example  # ours"}).status_code == 200

    def test_a_change_of_that_list_ends_a_sign_off(self, whole):
        reg = lambda: whole.get("/api/findings").json()["register"]     # noqa: E731
        for f in reg()["items"]:
            whole.post("/api/review", json={"finding": f["id"], "digest": f["digest"], "decision": "confirmed", "reason": "read"})
        assert whole.post("/api/sign-off", json={"understood": True, "state": reg()["state"]}).status_code == 200 and reg()["signed"]
        whole.post("/api/known-good", json={"text": "198.51.100.7"})
        assert not reg()["signed"]

    def test_ones_own_domains_find_more_hosts(self, whole):
        ask = lambda text: whole.post("/api/targets", json={"indicators": text}).json()     # noqa: E731
        assert "not a clean result" in ask("own-intel.example")["looked"] and "no domain among them" in ask("203.0.113.9")["looked"]
        case = open_case(CASE)
        case.evidence["DC-01"].dns_server = {"rows": [{"name": "www.own-intel.example", "client": "192.0.2.77", "first": "2026-05-02T09:00:00Z", "last": "2026-05-02T09:00:00Z", "count": 2, "ref": "dns.log line 1",
                                                       "file": "dns.log", "line": 1, "type": "A"}], "days": [], "files": ["dns.log"], "confirmed": True, "unread": 0, "cut": 0, "queries": 1}
        c = at(None, source={"packages": str(CASE), "case": case})
        before = {t["target"] for t in c.get("/api/targets").json()["items"]}
        r = c.post("/api/targets", json={"indicators": "own-intel.example"}).json()
        assert "192.0.2.77" not in before and "192.0.2.77" in {t["target"] for t in r["items"]} and "log of DC-01" in r["looked"]
        whole.post("/api/scope", json={"answers": {"exclude": "none"}})
        assert write(whole, "targets", indicators="own-intel.example")["state"] == "done"
        assert "own-intel.example" in (whole.folder / "next" / "indicators.txt").read_text()

    def test_every_vpn_session_is_there(self, desk, tmp_path):  # noqa: F811
        from test_vpn import asa_session
        assert desk.get("/api/vpn").json() == {"count": 0, "rows": []}
        (tmp_path / "asa.log").write_text("\n".join(asa_session()) + "\n")
        assert finish(desk, desk.post("/api/evidence", json={"kind": "vpn", "paths": [str(tmp_path / "asa.log")], "zone": "UTC", "year": "2026"}))["state"] == "done"
        r = desk.get("/api/vpn").json()
        assert r["count"] == len(r["rows"]) > 0 and all(x["user"] and "asa.log line" in x["source"] for x in r["rows"])


class TestTheLatestChoiceCounts:
    def test_a_slow_answer_never_stands_under_another_hosts_name(self, browser):  # noqa: F811
        server, url = _serve({"packages": str(CASE)})
        try:
            page = _open(browser, url, 1280)
            held = []
            for what, box, pick in (("hunt", "#hunt", "#hunt-host"), ("stack", "#rare", "#rare-host")):
                page.route(re.compile(rf"/api/{what}\?.*host=WEB-01"), lambda route: held.append(route))
                _menu(page, 'c_hunt' if what == 'hunt' else 'c_rare')
                page.wait_for_selector(f"{box} .callout")
                page.select_option(pick, "WEB-01")
                page.wait_for_timeout(200)
                page.select_option(pick, "DC-01")
                page.wait_for_selector(f"{box} .callout")
                page.evaluate("s => { document.querySelector(s).firstElementChild.id = 'drawn-for-dc'; }", box)
                assert len(held) == 1
                with page.expect_response(re.compile("host=WEB-01")):
                    held.pop().continue_()
                page.wait_for_timeout(400)
                assert page.query_selector("#drawn-for-dc") and page.input_value(pick) == "DC-01", what        # nothing was drawn over it
            assert not page.errors
        finally:
            server.should_exit = True


class TestHuntFromThePage:
    """The page says how to hunt, never ends in nothing to do, and a lead leads on to the sweep."""

    FLEET = CASE.parent / "sample-fleet"

    def test_a_lead_is_looked_for_on_every_machine(self, browser):  # noqa: F811
        server, url = _serve({"packages": str(self.FLEET)})
        try:
            page = _open(browser, url, 1280)
            _menu(page, "c_hunt")
            page.wait_for_selector("#hunt .find")
            assert "19 lead(s) to check" in page.inner_text("#hunt") and not page.evaluate("document.querySelector('#how-to-hunt').open")
            asked = page.evaluate("[...document.querySelectorAll('#hunt [data-look]')].map(b=>b.dataset.look)")
            assert "203.0.113.77\nC:\\ProgramData\\Microsoft\\WpnHost\\wpnhost.exe" in asked and "account:svc_deploy" in asked and "inv.exe" in asked
            assert not any("ipconfig" in a or a == "cmd.exe" for a in asked)              # Windows' own programs are on every machine
            page.click("#hunt [data-look^='203.0.113.77']")
            page.wait_for_selector("#sw-out .find")
            said = page.inner_text("#sw-out")
            assert "203.0.113.77" in said and "APP-15" in said and not page.is_checked("#sw-own")
            _menu(page, "c_rare")                                             # it is asked for once, not on each visit
            _menu(page, "c_sweep")
            page.wait_for_selector("#sw-list")
            assert page.input_value("#sw-list").startswith("203.0.113.77")
            page.click("#nav [data-host='APP-15']")                                        # and from the host's own page
            _menu(page, "hunt")
            page.click("#main [data-look^='203.0.113.77']")
            page.wait_for_selector("#sw-out .find")
            assert not page.errors
        finally:
            server.should_exit = True

    def test_too_little_to_compare_says_what_to_do_next(self, browser):  # noqa: F811
        server, url = _serve({"packages": str(CASE)})
        try:
            page = _open(browser, url, 1280)
            _menu(page, "c_hunt")
            page.wait_for_selector("#hunt .callout")
            said = page.inner_text("#hunt")
            assert "Insufficient data to compare" in said and "not a clean result" in said and "Five or more hosts" in said
            for name in ("Leave memory out", "Lookback period (days)", "Events kept in full for each event number"):
                assert f'"{name}"' in said and PAGE.count(name) >= 2                       # the control has the name that the steps use
            page.click("text=See which hosts to collect next")
            page.wait_for_selector("#targets")
            _menu(page, "c_hunt")
            page.click("text=Collect again with more history")
            page.wait_for_function("document.querySelector('#main h1').innerText.includes('Memory')")
            _menu(page, "hunt")                                               # one machine's own page
            assert "This host recorded too little" in page.inner_text("#main")
            page.click("text=Collect it again with more history")
            page.wait_for_function("document.querySelector('#main h1').innerText.includes('Memory')")
            _menu(page, "hunt")
            page.click("text=Compare it with the other hosts")
            page.wait_for_selector("#hunt .callout")
            assert not page.errors
        finally:
            server.should_exit = True


class TestAWholeCaseWithTheMouse:
    def test_from_the_start_page_to_a_signed_report(self, browser, tmp_path):  # noqa: F811
        """Only clicks and typing into fields: no command, no path on a command line, no script beside the page's own."""
        server, url = _serve({"start": True})
        try:
            page = _open(browser, url, 1280, 900)
            menu = lambda v: _menu(page, v)     # noqa: E731

            def go(box, path):
                """The place buttons show this computer's own folders. The test points one at its folder, then clicks it."""
                page.wait_for_selector(f"{box} [data-place]")
                page.evaluate("([b, p]) => { document.querySelector(b + ' [data-place]').dataset.place = p; }", [box, str(path)])
                page.click(f"{box} [data-place]")
            go("#begin", tmp_path)
            page.click("#begin [data-take]")
            page.fill("#begin [data-num]", "IR-2026-045")
            page.fill("#begin [data-customer]", "Example Corp")
            page.click("#begin [data-go-new]")
            page.wait_for_function("() => typeof MODE !== 'undefined' && MODE === 'engagement'", timeout=20000)

            menu("e_scope")
            page.fill("[data-q=exclude] [data-a]", "none")
            page.select_option("[data-q=esxi] [data-a]", "yes")
            page.fill("[data-q=noticed_at] [data-a]", "2026-05-02")
            page.fill("#who", "A. Analyst")
            page.click("#scope-go")
            page.wait_for_function("() => /Saved/.test(document.querySelector('#scope-say').textContent)")
            said = page.inner_text("#main")
            assert page.inner_text("#main .view h1").strip() == "Intake questionnaire"
            assert all(w in said for w in ("Required before collection", "Environment and incident details", "The latest date the intrusion could have begun. Logs are read from at least 30 days before it."))

            # the launch pages start from the engagement's lookback period, and say "authorized scope" for what may be contacted
            menu("s_inv")
            page.wait_for_selector("#au-form")
            back = page.evaluate("apiJson('/api/investigate').then(s => s.engagement.days)")
            assert back > 30 and page.input_value("#au-form [data-n=days]") == str(back)
            page.click("summary:has-text('Advanced options')")
            form = page.inner_text("#au-form")
            assert all(w in form for w in ("2. Authorized scope", "Lookback period (days)", "to the day it was noticed (2026-05-02) and 30 days before it", "The first host is read 365 days back"))
            assert not page.evaluate("[...document.querySelectorAll('#au-form h2')].some(h => /\\. Scope$/.test(h.textContent))")

            menu("e_plan")
            page.click("#plan-go")
            page.click("#plan-say >> text=See the requests")
            page.wait_for_selector("[data-r=R-01] [data-do=asked]")
            page.click("[data-r=R-01] [data-do=asked]")
            page.fill("[data-r=R-01] [data-k=to]", "J. Doe")
            page.click("[data-r=R-01] [data-save]")
            page.wait_for_function("() => /Requested from: J. Doe/.test(document.querySelector('[data-r=R-01]').textContent)")

            for kind, path in (("packages", CASE), ("esxi", ESXI)):
                menu("s_add")
                page.wait_for_selector("#add-kind")
                page.select_option("#add-kind", kind)
                go("#adding", path)
                page.wait_for_function("p => document.querySelector('#add-pick .at b')?.textContent === p", arg=str(path))
                page.click("#add-pick [data-take]")
                page.wait_for_selector("#add-go:not([disabled])")
                page.click("#add-go")
                page.wait_for_function("() => /recorded as/.test((document.querySelector('#add-done')||{}).textContent)", timeout=60000)

            menu("c_findings")
            page.wait_for_selector("#findings .review", state="attached")
            assert page.query_selector("#sign-go") is None
            ids = page.evaluate("[...document.querySelectorAll('#findings .review')].map(x => x.dataset.f)")
            assert len(ids) >= len(register_of(open_case(CASE))["items"]) > 40
            for n, f in enumerate(ids):
                page.click(f"[id='{f}'] summary")
                page.fill(f"[data-f='{f}'] [data-why]", "read with its records")
                page.click(f"[data-f='{f}'] [data-say-it={'dismissed' if n == len(ids) - 1 else 'confirmed'}]")
                page.wait_for_function("f => /by A. Analyst/.test(document.getElementById(f)?.textContent)", arg=f, timeout=15000)
            page.check("#sign-ok")
            page.click("#sign-go")
            page.wait_for_function("() => /Signed off by A. Analyst/.test((document.querySelector('#sign')||{}).textContent)", timeout=15000)

            menu("s_results")
            page.click("[data-res=report]")
            page.wait_for_selector("[data-said=report] a", timeout=30000)
            assert "signed off" in page.inner_text("[data-said=report]")
            with page.expect_popup() as shown:
                page.click("[data-said=report] a >> nth=1")
            assert shown.value
            folder = tmp_path / "IR-2026-045"
            assert (folder / "report.docx").exists() and (folder / "report.pdf").read_bytes()[:4] == b"%PDF" and verify(folder / "evidence-register.jsonl", rehash=True)["ok"]
            assert not page.errors
        finally:
            server.should_exit = True
