"""Starting without a command (plan, v3.2): the map of every command, the start page, who may press, and the files to double-click."""

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_console_navigation import _open, _serve, browser  # noqa: F401  (browser is a fixture)
from typer.testing import CliRunner

from afa import engagement as eng
from afa import opening, start
from afa.cli import app as cli
from afa.console_map import MAP, STATES, commands
from afa.gate import Gate
from afa.gui import create_app
from afa.work import Busy, Work

CASE, PKG, HERE = "examples/sample-case", "examples/sample-collection", "http://127.0.0.1:8420"
PAGE = Path("afa/static/index.html").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def own_memory(tmp_path, monkeypatch):
    monkeypatch.setenv("AFA_STATE_DIR", str(tmp_path / "state"))


def client(source=None, base=HERE, peer="127.0.0.1"):
    return TestClient(create_app(source if source is not None else {"start": True}), base_url=base, client=(peer, 5000))


def token(c):
    return {"X-AFA-Token": c.get("/api/console").json()["token"]}


def finish(c, r):
    assert r.status_code == 200, r.text
    job = r.json()
    until = time.monotonic() + 60
    while job["state"] == "running" and time.monotonic() < until:
        time.sleep(0.02)
        job = c.get(f"/api/work/{job['id']}").json()
    return job


class TestTheMap:
    def test_every_command_is_in_it_once(self):
        there, listed = commands(cli), [m[0] for m in MAP]
        assert "engage sign-off" in there and "case-ask" in there and len(there) > 35
        assert sorted(there) == sorted(listed)

    def test_a_new_command_would_be_missed(self):
        import typer
        extra = typer.Typer()
        extra.command("brand-new")(lambda: None)
        assert set(commands(extra)) - {m[0] for m in MAP} == {"brand-new"}

    def test_every_page_it_names_is_there_and_every_gap_has_its_reason(self):
        drawn = set(re.findall(r"^  (\w+)\(\)\{", PAGE, flags=re.M))
        for command, page, state, why in MAP:
            assert state in STATES, command
            assert bool(page) == (state in ("yes", "part")) and (not page or page in drawn), command
            assert bool(why) == (state in ("part", "no")), command


# every request that changes, opens or lists something, taken from the app itself: a new one is tested without being named here
def posts():
    return sorted(r.path for r in create_app({"start": True}).routes if "POST" in (getattr(r, "methods", None) or ()) and r.path != "/api/ask")


class TestWhoMayPress:
    def test_the_list_is_not_empty(self):
        assert {"/api/collect", "/api/open", "/api/new", "/api/folder", "/api/forget"} <= set(posts())

    @pytest.mark.parametrize("path", posts())
    def test_only_this_page_on_this_computer(self, path):
        c = client()
        body = {"path": str(Path(CASE).resolve())}
        assert c.post(path, json=body).status_code == 403
        assert c.post(path, json=body, headers={"X-AFA-Token": "x"}).status_code == 403
        good = token(c)
        for origin in ("https://evil.example", "null", "http://127.0.0.1:9999"):
            assert c.post(path, json=body, headers={**good, "Origin": origin}).status_code == 403
        app = c.app
        for base, peer in (("http://evil.example:8420", "127.0.0.1"), (HERE, "192.0.2.40")):
            other = TestClient(app, base_url=base, client=(peer, 5000))
            assert other.post(path, json=body, headers=good).status_code == 403
            assert other.get("/api/console").status_code == 403

    @pytest.mark.parametrize("path", [p for p in posts() if p != "/api/collect"])       # that one has its own words, tested in test_collecting.py
    def test_view_only_turns_it_off(self, path):
        c = client({"packages": CASE, "collect": False})
        r = c.post(path, json={"path": str(Path(CASE).resolve())}, headers=token(c))
        assert r.status_code == 409 and "--view-only" in r.json()["detail"]
        assert c.get("/api/console").json()["places"] == []

    def test_every_get_that_is_not_a_page_of_the_case_is_guarded_too(self):
        app = client().app
        assert TestClient(app, base_url="http://evil.example", client=("127.0.0.1", 1)).get("/api/work/x").status_code == 403

    def test_the_gate_has_the_token_of_this_start(self):
        assert Gate("a").allowed and client().get("/api/console").json()["token"] != client().get("/api/console").json()["token"]


class TestLooking:
    def test_names_and_what_they_are(self, tmp_path):
        shutil.copytree(PKG, tmp_path / "web")
        eng.start(tmp_path / "ir", "IR-1")
        (tmp_path / "plain").mkdir()
        (tmp_path / ".hidden").mkdir()
        (tmp_path / "secret.txt").write_text("x")
        (tmp_path / "check").mkdir()
        (tmp_path / "check" / "manifest.json").write_text('{"kind": "light check", "files": []}')
        with zipfile.ZipFile(tmp_path / "pkg.zip", "w") as z:
            z.writestr("a\\manifest.json", '{"files": [{"name": "x", "sha256": "0"}]}')
        with zipfile.ZipFile(tmp_path / "browser-extension.zip", "w") as z:
            z.writestr("manifest.json", '{"manifest_version": 3}')
        with zipfile.ZipFile(tmp_path / "photos.zip", "w") as z:
            z.writestr("a.jpg", "")
        shutil.copytree(CASE, tmp_path / "whole")
        d = opening.look(tmp_path)
        assert {f["name"]: f["is"] for f in d["folders"]} == {"web": "package", "ir": "engagement", "plain": "", "check": "", "whole": "case"}
        assert [f["name"] for f in d["files"]] == ["pkg.zip"] and d["is"] == "case" and d["packages"] == 2 and d["hidden"] == 1
        assert "secret.txt" in [f["name"] for f in opening.look(tmp_path, files=True)["files"]]

    def test_a_folder_and_its_own_zip_are_one_package(self, tmp_path):
        shutil.copytree(PKG, tmp_path / "web")
        shutil.make_archive(str(tmp_path / "web"), "zip", PKG)
        assert opening.look(tmp_path)["packages"] == 1

    def test_long_folders_are_cut_and_the_cut_is_said(self, tmp_path, monkeypatch):
        monkeypatch.setattr(opening, "ROWS", 3)
        for i in range(5):
            (tmp_path / f"d{i}").mkdir()
        d = opening.look(tmp_path)
        assert len(d["folders"]) == 3 and d["more"] == 2

    @pytest.mark.parametrize("bad", ["", None, "relative/path", "~nobody-by-this-name/x", "a\0b", "/no/such/folder/here", ["x"]])
    def test_what_is_no_folder_is_said(self, bad):
        c = client()
        r = c.post("/api/folder", json={"path": bad}, headers=token(c))
        assert r.status_code == 409 and r.json()["detail"]

    def test_zips_that_were_not_looked_into_are_counted(self, tmp_path, monkeypatch):
        monkeypatch.setattr(opening, "PEEK", 1)
        for n in "abc":
            shutil.make_archive(str(tmp_path / n), "zip", PKG)
        d = opening.look(tmp_path)
        assert d["packages"] == 1 and d["not_looked_into"] == 2

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
    def test_a_pipe_that_calls_itself_a_zip_holds_nothing_up(self, tmp_path):
        os.mkfifo(tmp_path / "x.zip")
        (tmp_path / "in").mkdir()
        os.mkfifo(tmp_path / "in" / "x.zip")
        assert opening.look(tmp_path)["is"] == ""

    @pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such folder names")
    def test_a_name_that_ends_with_a_space_can_be_entered(self, tmp_path):
        (tmp_path / "odd ").mkdir()
        c = client()
        assert c.post("/api/folder", json={"path": opening.look(tmp_path)["folders"][0]["path"]}, headers=token(c)).status_code == 200

    @pytest.mark.skipif(sys.platform == "win32" or not hasattr(os, "geteuid"), reason="names that are no text exist on Linux only")
    def test_a_name_that_is_no_text_is_counted_and_does_no_harm(self, tmp_path):
        try:
            os.mkdir(os.fsencode(tmp_path) + b"/\xff\xfe")
        except OSError:
            pytest.skip("this file system takes no such name")
        c = client()
        assert c.post("/api/folder", json={"path": str(tmp_path)}, headers=token(c)).json()["hidden"] == 1


class TestOpening:
    def test_from_the_start_page_to_a_case(self):
        c = client()
        assert c.get("/api/mode").json()["mode"] == "start"
        for path in ("/api/case", "/api/campaign", "/api/findings", "/api/engagement"):
            assert c.get(path).status_code == 404
        assert c.post("/api/ask", json={"question": "x"}).status_code == 404
        job = finish(c, c.post("/api/open", json={"path": str(Path(CASE).resolve())}, headers=token(c)))
        assert job["state"] == "done" and job["result"]["kind"] == "case"
        assert c.get("/api/mode").json()["mode"] == "case" and c.get("/api/campaign").json()["host_count"] == 3
        by_command = TestClient(create_app({"packages": str(Path(CASE))})).get("/api/campaign").json()
        same = lambda d: json.dumps(d).replace(json.dumps(str(Path(CASE).resolve()) + os.sep)[1:-1], json.dumps(str(Path(CASE)) + os.sep)[1:-1])
        assert same(c.get("/api/campaign").json()) == same(by_command)

    def test_one_package_opens_as_a_case_of_one_host(self, tmp_path):
        shutil.make_archive(str(tmp_path / "web"), "zip", PKG)
        for p in (Path(PKG).resolve(), tmp_path / "web.zip"):
            c = client()
            assert finish(c, c.post("/api/open", json={"path": str(p)}, headers=token(c)))["result"]["kind"] == "package"
            assert c.get("/api/mode").json()["hosts"] == ["WEB-03"]

    def test_a_page_of_what_was_open_before_gets_no_answer(self):
        c = client({"packages": CASE})
        old = {"X-AFA-Opened": c.get("/api/mode").json()["opened"]}
        assert c.get("/api/campaign", headers=old).status_code == 200
        finish(c, c.post("/api/open", json={"path": str(Path(PKG).resolve())}, headers=token(c)))
        for path in ("/api/campaign", "/api/host/DB-02", "/api/findings", "/api/hunt", "/api/console"):
            r = c.get(path, headers=old)
            assert r.status_code == 409 and r.headers["X-AFA-Stale"] == "1", path
        assert c.post("/api/ask", json={"question": "What is the root cause?"}, headers=old).status_code == 409
        assert c.get("/api/campaign", headers={"X-AFA-Opened": c.get("/api/mode").json()["opened"]}).json()["host_count"] == 1

    def test_a_broken_package_is_named_and_what_was_open_stays(self, tmp_path):
        shutil.copytree(PKG, tmp_path / "web")
        (tmp_path / "web" / "users.json").write_text("[]")
        c = client({"packages": CASE})
        job = finish(c, c.post("/api/open", json={"path": str(tmp_path / "web")}, headers=token(c)))
        assert job["state"] == "failed" and "chain-of-custody" in job["detail"] and "users.json" in job["detail"]
        assert c.get("/api/campaign").json()["host_count"] == 3 and opening.recent() == []

    @pytest.mark.parametrize("make", [lambda p: None, lambda p: p.mkdir(), lambda p: p.write_text("x")])
    def test_what_is_nothing_of_ours_is_refused(self, tmp_path, make):
        make(tmp_path / "thing")
        c = client()
        assert finish(c, c.post("/api/open", json={"path": str(tmp_path / "thing")}, headers=token(c)))["state"] == "failed"
        assert c.get("/api/mode").json()["mode"] == "start"

    def test_a_manifest_that_names_no_files_is_no_package(self, tmp_path):
        from afa.package import verify_package
        (tmp_path / "x").mkdir()
        for text in ('{"manifest_version": 3}', '{"files": []}', "[]"):
            (tmp_path / "x" / "manifest.json").write_text(text)
            with pytest.raises(ValueError, match="names no files"):
                verify_package(tmp_path / "x")
            assert opening.look(tmp_path)["is"] == ""

    def test_a_collection_of_another_case_is_not_shown_in_this_one(self, tmp_path):
        run = tmp_path / "out" / "console-1"
        shutil.copytree(PKG, run / "pkg")
        (run / "state.json").write_text('{"state": "done", "detail": "pkg"}')
        c = client({"package": PKG, "out": tmp_path / "out"})
        for case_id, there in (("OTHER-CASE", 404), (json.loads((Path(PKG) / "manifest.json").read_text())["case_id"], 200)):
            (run / "job.json").write_text(json.dumps({"host": "WEB-03", "case_id": case_id}))
            assert c.get("/api/collect/console-1/host/WEB-03").status_code == there

    def test_one_that_still_runs_for_another_case_is_said_and_not_followed(self, tmp_path):
        from test_collecting import LINE, by_hand
        runs, _ = by_hand(tmp_path)
        c = client({"package": PKG, "runs": runs})
        runs.start({**LINE, "host": "WEB-03", "target": "WEB-03"}, "map")
        assert c.get("/api/collect?host=WEB-03").json()["running"] == {"other_case": True, "host": "WEB-03"}

    def test_an_engagement_brings_its_case_and_its_logs(self, tmp_path):
        eng.start(tmp_path / "ir", "IR-1", "Example Corp")
        assert CliRunner().invoke(cli, ["engage", "use", str(tmp_path / "ir"), "--packages", CASE, "--esxi", "examples/sample-esxi"]).exit_code == 0
        c = client()
        assert finish(c, c.post("/api/open", json={"path": str(tmp_path / "ir")}, headers=token(c)))["result"]["kind"] == "engagement"
        m = c.get("/api/mode").json()
        assert m["mode"] == "case" and m["engagement"] and c.get("/api/campaign").json()["esxi"]["hosts"] and c.get("/api/findings").json()["engagement"]
        assert c.get("/api/engagement").json()["customer"] == "Example Corp"

    def test_an_engagement_opens_when_its_evidence_is_not_there(self, tmp_path):
        eng.start(tmp_path / "ir", "IR-1")
        (tmp_path / "ir" / "sources.json").write_text(json.dumps({"packages": str(tmp_path / "gone")}))
        c = client()
        assert finish(c, c.post("/api/open", json={"path": str(tmp_path / "ir")}, headers=token(c)))["state"] == "done"
        assert c.get("/api/mode").json()["mode"] == "engagement" and "could not be read" in c.get("/api/engagement").json()["problem"]

    def test_a_new_engagement(self, tmp_path):
        c = client()
        job = finish(c, c.post("/api/new", json={"folder": str(tmp_path), "case": "IR-2026-045", "customer": "Example Corp"}, headers=token(c)))
        assert job["state"] == "done" and (tmp_path / "IR-2026-045" / "scope.json").exists() and c.get("/api/mode").json()["mode"] == "engagement"
        before = (tmp_path / "IR-2026-045" / "scope.json").read_bytes()
        for body in ({"folder": str(tmp_path), "case": "IR-2026-045"}, {"folder": str(tmp_path), "case": "../x"}, {"folder": str(tmp_path / "no"), "case": "IR-2"}, {"folder": str(tmp_path), "case": ""}):
            assert finish(c, c.post("/api/new", json=body, headers=token(c)))["state"] == "failed"
        assert (tmp_path / "IR-2026-045" / "scope.json").read_bytes() == before and sorted(p.name for p in tmp_path.iterdir() if p.name != "state") == ["IR-2026-045"]

    def test_opened_lately_is_remembered_and_cleared(self, tmp_path):
        c = client()
        finish(c, c.post("/api/open", json={"path": str(Path(PKG).resolve())}, headers=token(c)))
        r = c.get("/api/console").json()["recent"]
        assert [x["path"] for x in r] == [str(Path(PKG).resolve())] and r[0]["kind"] == "package"
        assert set(r[0]) == {"path", "kind", "case_id", "at"}
        assert c.post("/api/forget", json={}, headers=token(c)).json() == {"recent": []} and not (tmp_path / "state" / "recent.json").exists()

    def test_a_damaged_list_is_an_empty_one(self, tmp_path):
        (tmp_path / "state").mkdir()
        for text in ("{", "3", '[1, {"path": 3}]', '{"a": 1}'):
            (tmp_path / "state" / "recent.json").write_text(text)
            assert opening.recent() == []


class TestServing:
    def test_on_this_computer_only_no_other_name_reads_anything(self):
        app = create_app({"packages": CASE, "loopback": True})
        for name, code in (("evil.example", 403), ("evil.example:8420", 403), ("127.0.0.1:8420", 200), ("localhost", 200), ("[::1]:8420", 200)):
            assert TestClient(app).get("/api/campaign", headers={"Host": name}).status_code == code, name

    @pytest.mark.parametrize("host, says", [("127.0.0.1", "http://127.0.0.1:"), ("0.0.0.0", "http://127.0.0.1:")])
    def test_the_address_can_be_opened_and_stopping_is_no_fault(self, monkeypatch, capsys, host, says):
        import uvicorn
        import webbrowser
        from afa.gui import serve
        opened = []

        def stop(self, sockets):
            sockets[0].close()
            raise KeyboardInterrupt
        monkeypatch.setattr(uvicorn.Server, "run", stop)
        monkeypatch.setattr(webbrowser, "open", opened.append)
        serve({"start": True}, host=host, port=0, open_page=True)
        until = time.monotonic() + 5
        while not opened and time.monotonic() < until:
            time.sleep(0.01)
        assert opened[0].startswith(says) and opened[0] in capsys.readouterr().out


class TestWork:
    def test_one_at_a_time_and_how_it_ends(self):
        w, hold = Work(), threading.Event()
        job = w.start("Reading", lambda say: (say("half"), hold.wait(20), {"n": 1})[-1])
        with pytest.raises(Busy, match="Reading is still running"):
            w.start("More", lambda say: {})
        hold.set()
        until = time.monotonic() + 10
        while w.state(job["id"])["state"] == "running" and time.monotonic() < until:
            time.sleep(0.01)
        assert w.state(job["id"])["result"] == {"n": 1} and w.state("nope") == {}

    def test_a_fault_is_an_end_too(self):
        w = Work()
        job = w.start("x", lambda say: 1 / 0)
        until = time.monotonic() + 10
        while (s := w.state(job["id"]))["state"] == "running" and time.monotonic() < until:
            time.sleep(0.01)
        assert s["state"] == "failed" and "ZeroDivisionError" in s["detail"]
        assert w.start("y", lambda say: {})["id"] != job["id"]


class TestTheCommand:
    def served(self, monkeypatch, *args):
        got = {}
        monkeypatch.setattr("afa.gui.serve", lambda src, **kw: got.update(src=src, **kw))
        r = CliRunner().invoke(cli, ["gui", *args])
        return r, got

    def test_with_nothing_it_shows_the_start_page(self, monkeypatch):
        r, got = self.served(monkeypatch)
        assert r.exit_code == 0 and got["src"]["start"] and got["open_page"] is False
        assert TestClient(create_app(got["src"])).get("/api/mode").json()["mode"] == "start"

    def test_view_only_needs_something_to_view(self, monkeypatch):
        r, got = self.served(monkeypatch, "--view-only")
        assert r.exit_code == 1 and not got

    def test_an_engagement_alone_opens_its_own_case(self, monkeypatch, tmp_path):
        eng.start(tmp_path / "ir", "IR-1")
        assert CliRunner().invoke(cli, ["engage", "use", str(tmp_path / "ir"), "--packages", CASE]).exit_code == 0
        r, got = self.served(monkeypatch, "--engagement", str(tmp_path / "ir"))
        assert r.exit_code == 0 and TestClient(create_app(got["src"])).get("/api/mode").json()["mode"] == "case"
        (tmp_path / "no").mkdir()
        assert self.served(monkeypatch, "--engagement", str(tmp_path / "no"))[0].exit_code == 1


class TestTheStartFiles:
    def test_the_line_endings_each_system_needs(self):
        cmd = Path("Start-AFA.cmd").read_bytes()
        assert cmd.count(b"\r\n") == cmd.count(b"\n") > 10
        for f in ("start-afa.sh", "Start-AFA.command"):
            assert b"\r" not in Path(f).read_bytes() and (sys.platform == "win32" or os.access(f, os.X_OK))

    def test_what_is_missing_is_said_and_nothing_is_fetched_without_a_yes(self, monkeypatch, capsys):
        monkeypatch.setattr(start, "missing", lambda: ["fastapi"])
        monkeypatch.setattr(start, "put_in", lambda: pytest.fail("nobody said yes"))
        monkeypatch.setattr(start.subprocess, "call", lambda *a, **k: pytest.fail("nothing may start"))

        def nobody(_):
            raise EOFError
        for answer in (lambda _: "", lambda _: "n", nobody):
            assert start.main([], ask=answer) == 1
        assert "fastapi" in capsys.readouterr().out

    def test_with_a_yes_it_starts_from_its_own_folder(self, monkeypatch):
        ran = []
        monkeypatch.setattr(start, "missing", lambda: ["fastapi"])
        monkeypatch.setattr(start, "put_in", lambda: True)
        monkeypatch.setattr(start.subprocess, "call", lambda a, **k: ran.append((a, k)) or 0)
        assert start.main(["--port", "0"], ask=lambda _: "y") == 0
        (args, kw), = ran
        assert args[0] == str(start.own_python()) and args[-2:] == ["--port", "0"] and args[args.index("--out") + 1] == str(start.HERE / "afa-collections")
        assert kw["env"]["PYTHONPATH"].split(os.pathsep)[0] == str(start.HERE)

    def test_a_half_made_folder_is_made_again(self, monkeypatch, tmp_path):
        python = start.own_python(tmp_path)
        python.parent.mkdir(parents=True)
        python.write_text("")
        ran = []

        def call(a, **k):
            ran.append(a)
            return 1 if "--version" in a and not any("--clear" in x for x in ran) else 0
        monkeypatch.setattr(start.subprocess, "call", call)
        assert start.put_in(tmp_path) and [a for a in ran if "--clear" in a][0][0] != str(python) and "-r" in ran[-1]

    def test_an_old_python_is_named(self, monkeypatch, capsys):
        monkeypatch.setattr(start.sys, "version_info", (3, 9, 1))
        assert start.main([]) == 1 and "3.10" in capsys.readouterr().out

    def test_what_it_asks_for_is_what_afa_requires(self):
        for f in ("Start-AFA.cmd", "start-afa.sh"):         # they look for a Python that has these already
            assert all(n in Path(f).read_text() for n in start.NEEDS if n != "tzdata" or f.endswith(".cmd")), f
        listed = {re.split(r"[><=; ]", x)[0] for x in Path("requirements.txt").read_text().split("\n") if x.strip()}
        assert set(start.NEEDS) | {"tzdata"} == listed

    @pytest.mark.skipif(sys.platform == "win32", reason="the Windows workflow starts Start-AFA.cmd")
    @pytest.mark.parametrize("file", ["start-afa.sh", "Start-AFA.command"])
    def test_it_brings_up_the_page_from_any_folder(self, file, tmp_path):
        import urllib.request
        # a folder with everything in its name that a shell could trip over
        home = tmp_path / "AFA (1) & Co! $x"
        home.symlink_to(Path.cwd(), target_is_directory=True)
        shutil.copytree(CASE, tmp_path / "my case")
        bin_ = tmp_path / "bin"
        bin_.mkdir()
        (bin_ / "python3").symlink_to(sys.executable)
        env = {**os.environ, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}", "BROWSER": "true", "PYTHONPATH": os.pathsep.join(p for p in sys.path if "site-packages" in p)}
        p = subprocess.Popen([str(home / file), "--port", "0", "--packages", "my case"], cwd=tmp_path, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, start_new_session=True)
        try:
            address = next(m[0] for line in p.stdout if (m := re.search(r"http://127\.0\.0\.1:\d+/", line)))
            assert json.load(urllib.request.urlopen(address + "api/mode", timeout=30))["mode"] == "case"
        finally:
            os.killpg(p.pid, 15)
            p.wait(20)


class TestInABrowser:
    @pytest.mark.parametrize("width, phone", [(390, True), (1280, False)])
    def test_open_the_sample_and_come_back(self, browser, tmp_path, width, phone):  # noqa: F811
        server, url = _serve({"start": True})
        try:
            page = _open(browser, url, width, phone=phone)
            page.fill("#start-path", str(Path("examples").resolve()))
            page.press("#start-path", "Enter")
            page.click("#start-pick [data-go$='sample-case']")
            page.wait_for_function("() => /3 packages/.test(document.querySelector('#start-pick .foot').textContent)")
            assert page.evaluate("document.documentElement.scrollWidth") <= width
            other = _open(browser, url, 1280)
            page.click("#start-pick [data-take]")
            page.wait_for_function("() => MODE === 'case' && document.querySelector('#where').textContent === 'Overview'", timeout=30000)
            assert "IR-2026" in page.inner_text("#meta")
            other.click("#start [data-place]")                       # a tab from before
            other.wait_for_selector("#stale:not([hidden])")
            other.click("#stale button")
            other.wait_for_function("() => MODE === 'case'", timeout=30000)
            if phone:
                page.click("#menubtn")
            page.click("#nav [data-v=s_start]")
            page.wait_for_selector("#start [data-place]")
            assert not page.query_selector("#lately")                # the sample is no case of anybody's
            assert not page.errors and not other.errors
        finally:
            server.should_exit = True

    def test_begin_an_engagement_with_the_mouse(self, browser, tmp_path):  # noqa: F811
        server, url = _serve({"start": True})
        try:
            page = _open(browser, url, 1280)
            page.wait_for_selector("#new-go")
            assert page.is_disabled("#new-go")
            page.fill("#new-case", "IR-2026-045")
            page.evaluate("p => { const b = document.querySelector('#new-pick').parentElement.querySelector('[data-place]'); b.dataset.place = p; }", str(tmp_path))
            page.click("#new-pick >> xpath=.. >> [data-place]")
            page.click("#new-pick [data-take]")
            page.click("#new-go")
            page.wait_for_function("() => MODE === 'engagement' && /IR-2026-045/.test(document.querySelector('h1#e-title').textContent)", timeout=20000)
            assert (tmp_path / "IR-2026-045" / "scope.json").exists() and not page.errors
        finally:
            server.should_exit = True
