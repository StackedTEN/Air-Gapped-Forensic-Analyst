"""One place for everything that runs, stopping it, and which answerer the Ask pages use (plan, v3.2, items 7 and 8)."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient
from test_add_evidence import CASE, ESXI, HERE, add, desk, entries  # noqa: F401  (desk is a fixture)
from test_collecting import LINE, by_hand, say
from test_console_navigation import _open, _serve, browser  # noqa: F401  (browser is a fixture)
from test_start_page import finish, own_memory  # noqa: F401  (own_memory is a fixture)

from afa import engagement as eng
from afa import providers
from afa.collecting import Runs
from afa.gui import create_app
from afa.work import Work


def ends(w, job, limit=10):
    until = time.monotonic() + limit
    while (s := w.state(job["id"]))["state"] == "running" and time.monotonic() < until:
        time.sleep(0.01)
    return s


class TestStopping:
    def test_a_stop_takes_effect_at_the_next_step(self):
        w, at, go = Work(), threading.Event(), threading.Event()
        done = []

        def do(say):
            say("first")
            at.set()
            go.wait(10)
            say("second")
            done.append(1)
        job = w.start("Reading", do, "A. Analyst")
        at.wait(10)
        assert w.stop(job["id"])["stopping"]
        go.set()
        s = ends(w, job)
        assert s["state"] == "stopped" and not done and s["by"] == "A. Analyst" and w.stop("nope") == {}
        assert ends(w, w.start("Again", lambda say: {}))["state"] == "done"

    def test_hashing_can_be_stopped_and_records_nothing(self, desk, monkeypatch):  # noqa: F811
        from afa import register
        at, go, real = threading.Event(), threading.Event(), register._sha256

        def slow(path, tick=None):
            at.set()
            go.wait(20)
            return real(path, tick)
        monkeypatch.setattr(register, "_sha256", slow)
        rid = eng.request(desk.folder, "the ESXi logs")["id"]
        r = desk.post("/api/evidence", json={"kind": "esxi", "paths": [str(ESXI)], "request": rid})
        at.wait(20)
        assert desk.post(f"/api/work/{r.json()['id']}/stop").json()["stopping"]
        go.set()
        assert finish(desk, r)["state"] == "stopped" and not entries(desk) and eng.requests(desk.folder)["items"][0]["state"] == "open"
        assert "esxi" not in desk.get("/api/evidence").json()["sources"]

    def test_once_it_is_recorded_a_stop_says_so(self, desk, monkeypatch):  # noqa: F811
        from afa import adding
        at, go, real = threading.Event(), threading.Event(), adding._alone

        def slow(*a):
            at.set()
            go.wait(20)
            return real(*a)
        monkeypatch.setattr(adding, "_alone", slow)
        r = desk.post("/api/evidence", json={"kind": "esxi", "paths": [str(ESXI)]})
        at.wait(20)
        desk.post(f"/api/work/{r.json()['id']}/stop")
        go.set()
        job = finish(desk, r)
        assert job["state"] == "failed" and "stopped before it was read" in job["detail"] and "recorded in the evidence register" in job["detail"] and entries(desk)
        assert "esxi" not in desk.get("/api/evidence").json()["sources"]


    def test_a_plan_is_stopped_before_it_asks_for_anything(self, tmp_path):
        from afa import results
        from afa.work import Stopped
        eng.start(tmp_path / "e", "IR-1")

        def no(text=""):
            raise Stopped
        with pytest.raises(Stopped):
            results.write("plan", results.Desk(engagement=tmp_path / "e"), tmp_path / "e", say=no)
        assert eng.requests(tmp_path / "e")["count"] == 0 and [p.name for p in (tmp_path / "e").iterdir()] == ["scope.json"]


class TestTheList:
    def test_work_and_collections_with_who_and_how(self, tmp_path):
        runs, seen = by_hand(tmp_path)
        c = TestClient(create_app({"packages": str(CASE), "runs": runs}), base_url=HERE, client=("127.0.0.1", 5000))
        c.headers["X-AFA-Token"] = c.get("/api/console").json()["token"]
        c.post("/api/person", json={"name": "A. Analyst"})
        finish(c, c.post("/api/verify", json={}))
        runs.start(LINE, "map")
        s = c.get("/api/runs").json()
        assert [(w["title"], w["state"], w["by"]) for w in s["work"]] == [("Hashing every package again", "done", "A. Analyst")] and "result" not in s["work"][0]
        assert [(r["host"], r["state"], r["case_id"]) for r in s["collections"]] == [("DB-02", "starting", "IR-1")] and s["earlier"] == []
        say(seen[0][0], "failed", "no account")
        later = TestClient(create_app({"start": True, "out": tmp_path / "out"}), base_url=HERE, client=("127.0.0.1", 5000)).get("/api/runs").json()      # the console was started again
        assert [(r["host"], r["state"], r["detail"]) for r in later["earlier"]] == [("DB-02", "failed", "no account")]

    def test_a_run_whose_console_ended_is_not_called_running(self, tmp_path):
        runs, seen = by_hand(tmp_path)
        runs.start(LINE, "map")
        say(seen[0][0], "running")
        assert Runs(tmp_path / "out").earlier()[0]["state"] == "not finished"


class Ollama(BaseHTTPRequestHandler):
    """Stands in for a model on this computer: it asks for one tool, then answers."""

    asked: list = []
    elsewhere = ""

    def _say(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._say({"models": [{"name": "small:1b"}, {"name": "large:8b"}, {}, 3, {"name": "huge:120b-cloud"}, {"name": "alias:latest", "remote_model": "huge:120b", "remote_host": "https://models.example"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.elsewhere:
            self.send_response(307)
            self.send_header("Location", self.elsewhere)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.asked.append(body["model"])
        self._say({"message": {"role": "assistant", "content": "The model says so."}} if any(m["role"] == "tool" for m in body["messages"]) else
                  {"message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": body["tools"][0]["function"]["name"], "arguments": {}}}]}})

    def log_message(self, *a):
        pass


@pytest.fixture
def ollama(monkeypatch):
    server = HTTPServer(("127.0.0.1", 0), Ollama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{server.server_port}"
    real_list, real_init = providers.local_models, providers.LocalOllamaProvider.__init__
    monkeypatch.setattr(providers, "local_models", lambda: real_list(address))
    monkeypatch.setattr(providers.LocalOllamaProvider, "__init__", lambda self, model="llama3.1", host=address, max_steps=6: real_init(self, model, address, max_steps))
    # a proxy for everything, as many companies set one: the evidence must not go there
    for k in ("HTTP_PROXY", "http_proxy", "ALL_PROXY"):
        monkeypatch.setenv(k, "http://127.0.0.1:9")
    for k in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(k, raising=False)
    Ollama.asked = []
    yield server
    server.shutdown()


class TestWhoAnswers:
    def page(self, **source):
        c = TestClient(create_app({"packages": str(CASE), **source}), base_url=HERE, client=("127.0.0.1", 5000))
        c.headers["X-AFA-Token"] = c.get("/api/console").json()["token"]
        return c

    def test_the_rules_unless_somebody_chooses(self, monkeypatch):
        monkeypatch.setattr(providers, "local_models", lambda: [])
        c = self.page()
        s = c.get("/api/answerer").json()
        assert s["mode"] == "offline" and s["models"] == []
        assert c.post("/api/answerer", json={"mode": "local", "model": "large:8b"}).status_code == 409
        assert c.post("/api/ask", json={"question": "What is the root cause?"}).json()["by"] == "the fixed rules"

    def test_a_local_model_and_never_through_a_proxy(self, ollama):
        c = self.page()
        assert c.get("/api/answerer").json()["models"] == ["large:8b", "small:1b"]
        assert c.post("/api/answerer", json={"mode": "local", "model": "small:1b"}).status_code == 200
        for more in ({}, {"host": "DB-02"}):
            r = c.post("/api/ask", json={"question": "What happened?", **more}).json()
            assert r["text"].startswith("The model says so.") and r["tool_calls"] and r["by"] == "small:1b, on this computer"
        assert set(Ollama.asked) == {"small:1b"}
        assert finish(c, c.post("/api/open", json={"path": str(CASE / "db-02")}))["state"] == "done" and c.get("/api/answerer").json()["model"] == "small:1b"      # another case, the same answerer

    def test_a_model_that_is_gone_says_so(self, ollama):
        c = self.page(mode="local", model="small:1b")
        ollama.shutdown()
        ollama.server_close()
        r = c.post("/api/ask", json={"question": "What happened?"})
        assert r.status_code == 409 and "did not answer" in r.json()["detail"]

    @pytest.mark.parametrize("model", ["huge:120b-cloud", "alias:latest", "alias", "not-listed:cloud"])
    def test_a_model_that_only_looks_local_gets_nothing(self, ollama, model):
        """Ollama lists the models of its cloud beside its own and hands the questions on."""
        c = self.page()
        assert not {"huge:120b-cloud", "alias:latest"} & set(c.get("/api/answerer").json()["models"])
        assert c.post("/api/answerer", json={"mode": "local", "model": model}).status_code == 409
        r = self.page(mode="local", model=model).post("/api/ask", json={"question": "What happened?"})      # chosen at the start
        assert r.status_code == 409 and "does not run on this computer" in r.json()["detail"] and Ollama.asked == []

    def test_a_redirect_is_not_followed(self, ollama, monkeypatch):
        got = []

        class Other(Ollama):
            def do_POST(self):
                got.append(1)
                self._say({})
        other = HTTPServer(("127.0.0.1", 0), Other)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        monkeypatch.setattr(Ollama, "elsewhere", f"http://127.0.0.1:{other.server_port}/api/chat")
        r = self.page(mode="local", model="small:1b").post("/api/ask", json={"question": "What happened?"})
        other.shutdown()
        assert r.status_code == 409 and "points somewhere else" in r.json()["detail"] and not got

    def test_the_page_never_switches_the_cloud_on(self):
        c = self.page()
        r = c.post("/api/answerer", json={"mode": "cloud", "model": "x"})
        assert r.status_code == 409 and "sends evidence out" in r.json()["detail"] and c.get("/api/answerer").json()["mode"] == "offline"


class TestInABrowser:
    def test_choose_a_model_ask_and_see_what_ran(self, browser, ollama):  # noqa: F811
        server, url = _serve({"packages": str(CASE)})
        try:
            page = _open(browser, url + "#c_ask", 1280)
            page.wait_for_selector("#who-answers")
            page.select_option("#who-answers", label="small:1b, on this computer")
            page.wait_for_function("() => /small:1b answers here/.test(document.querySelector('#answerer').textContent)")
            page.fill("#q", "What happened?")
            page.press("#q", "Enter")
            page.wait_for_function("() => /by small:1b, on this computer/.test(document.querySelector('#answers').textContent)")
            page.click("#nav [data-v=c_custody]")
            page.click("#ver-go")
            page.wait_for_function("() => /Nothing changed since/.test(document.querySelector('#ver-say').textContent)", timeout=30000)
            page.click("#nav [data-v=s_runs]")
            page.wait_for_function("() => /Hashing every package again/.test(document.querySelector('#runs').textContent)")
            assert not page.errors
        finally:
            server.should_exit = True
