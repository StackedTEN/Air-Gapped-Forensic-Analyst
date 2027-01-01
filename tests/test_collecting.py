"""The console's Collect memory button: who may press it, what it hands over, how it ends, and what the page does then.

The collector is a stand-in (tests/lab/stand_in_collector.ps1) that contacts nothing. The runner script is the real one. The
Windows workflow presses the button for the real collector (tests/live_console_button.py)."""

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_console_navigation import (  # noqa: F401  (browser is a fixture)
    _open,
    _reachable,
    browser,
)

from afa import collecting
from afa import engagement as eng
from afa.collecting import CLOSED, Refused, Runs
from afa.gui import create_app
from afa.memory_line import memory_lines

CASE, HERE = "examples/sample-case", "http://127.0.0.1:8420"
SHELL = shutil.which("powershell") or shutil.which("pwsh")
needs_shell = pytest.mark.skipif(not SHELL, reason="no PowerShell here")
LINE = {"host": "DB-02", "target": "DB-02.corp.example", "case_id": "IR-1", "days": 9, "profile": "quick", "why_not": ""}


class Handle:
    """A window that ends when the test says so."""

    def __init__(self):
        self.ended = None

    def poll(self):
        return self.ended


@pytest.fixture
def package(tmp_path):
    """The sample's WEB-01 with its memory files, as if DB-02 had said it."""
    p = tmp_path / "made" / "pkg"
    shutil.copytree(f"{CASE}/web-01", p)
    m = json.loads((p / "manifest.json").read_text())
    m["host"]["computer"] = "DB-02"
    (p / "manifest.json").write_text(json.dumps(m))
    return p


def by_hand(tmp_path, allowed=True):
    seen = []

    def start(job, elevated):
        seen.append((job, elevated, Handle()))
        return seen[-1][2]
    return Runs(tmp_path / "out", allowed, start=start, ready=lambda: ""), seen


def by_script(tmp_path, monkeypatch, package=None, wait=0, **env):
    """The real runner script around the stand-in collector."""
    for k, v in {"AFA_TEST_PACKAGE": package or "", "AFA_TEST_WAIT": wait, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": 1, **env}.items():
        monkeypatch.setenv(k, str(v))

    def start(job, elevated):
        return subprocess.Popen([SHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(collecting.COLLECTOR / collecting.RUNNER), "-Job", str(job), "-Collector", str(Path("tests/lab/stand_in_collector.ps1").resolve())],
                                env=collecting.windows_environment(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return Runs(tmp_path / "out", start=start, ready=lambda: "")


def end(runs, run, limit=90):
    until = time.monotonic() + limit
    while (s := runs.state(run))["state"] in collecting.OPEN and time.monotonic() < until:
        time.sleep(0.1)
    return s


def say(job, state, detail=""):
    (job.parent / "state.json").write_text(json.dumps({"state": state, "detail": detail}))


class TestWhatIsHandedOver:
    def test_the_values_go_into_a_file_and_only_its_path_to_the_script(self, tmp_path):
        runs, seen = by_hand(tmp_path)
        runs.start(LINE, "read_not_lsass", True, local=False)
        job = json.loads(seen[0][0].read_text())
        assert {k: job[k] for k in ("computer", "case_id", "days", "local", "ask_account", "live_memory_seconds", "process_memory_seconds", "no_lsass_read")} == {
            "computer": "DB-02.corp.example", "case_id": "IR-1", "days": 9, "local": False, "ask_account": True, "live_memory_seconds": 120, "process_memory_seconds": 300, "no_lsass_read": True}

    def test_this_computer_is_asked_without_the_network_and_with_administrator_rights(self, tmp_path, monkeypatch):
        monkeypatch.setattr(collecting.socket, "gethostname", lambda: "db-02")
        monkeypatch.setattr(collecting, "is_administrator", lambda: False)
        runs, seen = by_hand(tmp_path)
        assert runs.start(LINE, "map")["local"] is True
        assert seen[0][1] is True and json.loads(seen[0][0].read_text())["ask_account"] is False
        monkeypatch.setattr(collecting, "is_administrator", lambda: True)
        seen[0][2].ended = 0
        runs.start(LINE, "map")
        assert seen[1][1] is False                       # already has them

    def test_windows_powershell_does_not_get_the_modules_of_powershell_7(self, monkeypatch, tmp_path):
        got = {}
        monkeypatch.setenv("PSModulePath", "C:\\Program Files\\PowerShell\\7\\Modules")
        monkeypatch.setattr(collecting, "powershell", lambda: "C:\\p.exe")
        monkeypatch.setattr(collecting.subprocess, "Popen", lambda args, **kw: got.update(args=args, **kw))
        collecting.launch(tmp_path / "job.json", False)
        assert not [k for k in got["env"] if k.upper() == "PSMODULEPATH"] and got["args"][-2:] == ["-Job", str(tmp_path / "job.json")]

    @pytest.mark.parametrize("line, check", [({**LINE, "why_not": "never"}, "read"), ({**LINE, "target": ""}, "read"), (LINE, ""), (LINE, "all; calc")])
    def test_what_starts_nothing(self, tmp_path, line, check):
        runs, seen = by_hand(tmp_path)
        with pytest.raises(Refused):
            runs.start(line, check)
        assert not seen and not (tmp_path / "out").exists()

    def test_one_at_a_time(self, tmp_path):
        runs, seen = by_hand(tmp_path)
        runs.start(LINE, "read")
        with pytest.raises(Refused, match="still running"):
            runs.start({**LINE, "host": "DC-01"}, "read")
        say(seen[0][0], "failed", "x")
        runs.start({**LINE, "host": "DC-01"}, "read")
        assert len(seen) == 2

    def test_where_it_cannot_run_it_says_why(self, tmp_path, monkeypatch):
        assert "--view-only" in Runs(tmp_path, allowed=False).why_not()
        monkeypatch.setattr(collecting.sys, "platform", "linux")
        assert "Windows" in Runs(tmp_path).why_not()
        monkeypatch.setattr(collecting.sys, "platform", "win32")
        monkeypatch.setattr(collecting, "powershell", lambda: "C:\\p.exe")
        assert Runs(tmp_path).why_not() == ""
        monkeypatch.setattr(collecting, "COLLECTOR", tmp_path)
        assert "Invoke-AfaCollect.ps1" in Runs(tmp_path).why_not()


class TestHowItEnds:
    def test_a_window_that_was_closed_is_not_a_result(self, tmp_path):
        runs, seen = by_hand(tmp_path)
        run = runs.start(LINE, "read")["id"]
        assert runs.state(run)["state"] == "starting"
        say(seen[0][0], "running")
        assert runs.state(run)["state"] == "running"
        seen[0][2].ended = 1
        assert (runs.state(run)["state"], runs.state(run)["detail"]) == ("failed", CLOSED)

    def test_a_window_that_never_came(self, tmp_path, monkeypatch):
        runs, _ = by_hand(tmp_path)
        run = runs.start(LINE, "read")["id"]
        monkeypatch.setattr(collecting, "START_LIMIT", -1)
        assert runs.state(run)["state"] == "failed" and "did not start" in runs.state(run)["detail"]

    def test_another_machine_that_answers_is_not_shown_as_this_host(self, tmp_path, package):
        runs, seen = by_hand(tmp_path)
        run = runs.start({**LINE, "host": "DC-01"}, "read")["id"]
        shutil.copytree(package, seen[0][0].parent / "pkg")
        say(seen[0][0], "done", "pkg")
        s = runs.state(run)
        assert s["state"] == "failed" and "calls itself DB-02, not DC-01" in s["detail"]
        assert runs.package(run, "DC-01") is None and runs.package(run, "DB-02") is None and runs.finished("DC-01", "IR-1") == []

    def test_a_finished_one_is_found_again_by_the_next_console(self, tmp_path, package):
        runs, seen = by_hand(tmp_path)
        run = runs.start(LINE, "read")["id"]
        shutil.copytree(package, seen[0][0].parent / "pkg")
        say(seen[0][0], "done", "pkg")
        later = Runs(tmp_path / "out")
        assert [r["id"] for r in later.finished("DB-02", "IR-1")] == [run]
        assert later.finished("DB-02", "IR-2") == [] and later.finished("WEB-01", "IR-1") == []

    @pytest.mark.parametrize("run", ["..", "console-/../x", "console-..", "x", "console-a\\b", "console-c:x", ""])
    def test_no_way_out_of_the_folder(self, tmp_path, run):
        assert Runs(tmp_path).package(run, "DB-02") is None

    @pytest.mark.parametrize("detail", ["..", "../made/pkg", "", "a/b"])
    def test_nor_through_the_name_of_the_package(self, tmp_path, package, detail):
        runs, seen = by_hand(tmp_path)
        run = runs.start(LINE, "read")["id"]
        say(seen[0][0], "done", detail)
        assert runs.package(run, "DB-02") is None and runs.state(run)["state"] == "failed"


@needs_shell
class TestTheRunner:
    def test_it_brings_a_package_and_passes_every_value_on(self, tmp_path, monkeypatch, package):
        runs = by_script(tmp_path, monkeypatch, package)
        s = end(runs, runs.start(LINE, "read", False, local=False)["id"])
        assert s["state"] == "done", s
        given = json.loads((Path(s["folder"]) / "given.json").read_text())
        assert given == {"computer": "DB-02.corp.example", "count": 1, "case_id": "IR-1", "days": 9, "profile": "quick", "live": 120, "process": 300, "no_lsass": False, "account": ""}
        assert any("collected DB-02" in x for x in s["lines"]) and runs.package(s["id"], "DB-02")

    def test_on_this_computer_it_names_none(self, tmp_path, monkeypatch, package):
        runs = by_script(tmp_path, monkeypatch, package)
        s = end(runs, runs.start({**LINE, "case_id": ""}, "map", local=True)["id"])
        given = json.loads((Path(s["folder"]) / "given.json").read_text())
        assert s["state"] == "done" and given["computer"] == "" and given["process"] == 0 and given["case_id"] == "IR-OWN"

    def test_a_value_is_never_run(self, tmp_path, monkeypatch, package):
        """Even one that memory_line would have refused."""
        runs, mark = by_script(tmp_path, monkeypatch, package), tmp_path / "mark"
        nasty = f"x'; Set-Content '{mark}' 1; $(Set-Content '{mark}' 1) #"
        s = end(runs, runs.start({**LINE, "target": nasty, "case_id": nasty}, "map", False, local=False)["id"])
        given = json.loads((Path(s["folder"]) / "given.json").read_text())
        assert given["computer"] == nasty and given["case_id"] == nasty and not mark.exists()

    def test_it_finds_the_collector_beside_itself(self, tmp_path, monkeypatch, package):
        """As the console starts it: without being told where the collector is."""
        beside = tmp_path / "collector"
        beside.mkdir()
        shutil.copy(collecting.COLLECTOR / collecting.RUNNER, beside)
        shutil.copy("tests/lab/stand_in_collector.ps1", beside / "Invoke-AfaCollect.ps1")
        by_script(tmp_path, monkeypatch, package)
        monkeypatch.setattr(collecting, "COLLECTOR", beside)
        monkeypatch.setattr(collecting, "powershell", lambda: SHELL)
        runs = Runs(tmp_path / "out", ready=lambda: "")
        s = end(runs, runs.start(LINE, "map", False, local=False)["id"])
        assert s["state"] == "done", s

    def test_what_the_collector_warns_of_is_the_reason(self, tmp_path, monkeypatch):
        runs = by_script(tmp_path, monkeypatch, AFA_TEST_FAILS=1)
        s = end(runs, runs.start(LINE, "read", False, local=False)["id"])
        assert s["state"] == "failed" and s["detail"].startswith("could not open a session")

    def test_a_collector_that_breaks_is_said(self, tmp_path, monkeypatch):
        runs = by_script(tmp_path, monkeypatch, AFA_TEST_THROWS=1)
        s = end(runs, runs.start(LINE, "read", False, local=False)["id"])
        assert s["state"] == "failed" and "a broken collector" in s["detail"]

    @pytest.mark.parametrize("answer, state", [("$null", "failed"), ("throw 'cancelled'", "failed"),
                                               ("New-Object System.Management.Automation.PSCredential('CORP\\ir', (ConvertTo-SecureString 'Hidden-Word-1' -AsPlainText -Force))", "done")])
    def test_the_account_is_asked_for_by_windows_and_stays_there(self, tmp_path, monkeypatch, package, answer, state):
        runs, seen = by_hand(tmp_path)
        by_script(tmp_path, monkeypatch, package)
        run = runs.start(LINE, "read", True, local=False)["id"]
        job = seen[0][0]
        script = (f"function Get-Credential {{ param($Message) Copy-Item '{job.parent / 'state.json'}' '{job.parent / 'asked.json'}'; {answer} }}; "
                  f"& '{collecting.COLLECTOR / collecting.RUNNER}' -Job '{job}' -Collector '{Path('tests/lab/stand_in_collector.ps1').resolve()}'")
        subprocess.run([SHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], env=collecting.windows_environment(), capture_output=True, timeout=90, check=False)
        s = runs.state(run)
        assert json.loads((job.parent / "asked.json").read_text(encoding="utf-8-sig"))["state"] == "account" and s["state"] == state, s
        if state == "failed":
            assert "No account" in s["detail"] and not (job.parent / "given.json").exists()
        else:
            assert json.loads((job.parent / "given.json").read_text())["account"] == "CORP\\ir"
        written = [p for p in job.parent.rglob("*") if p.is_file() and p.parent == job.parent]
        assert written and not any(b"Hidden-Word-1" in p.read_bytes() for p in written)


class TestWhoMayPress:
    @pytest.fixture
    def console(self, tmp_path):
        runs, seen = by_hand(tmp_path)
        app = create_app({"packages": CASE, "runs": runs})
        return lambda base=HERE, peer="127.0.0.1", **kw: TestClient(app, base_url=base, client=(peer, 5000), **kw), runs, seen

    def _press(self, c, token, **headers):
        return c.post("/api/collect", json={"host": "DB-02", "check": "read"}, headers={"X-AFA-Token": token, **headers})

    def test_this_page_on_this_computer(self, console):
        c, runs, seen = console
        s = c().get("/api/collect", params={"host": "DB-02"}).json()
        assert s["target"] == "DB-02.corp.example" and s["why_not"] == "" and s["running"] is None
        r = self._press(c(), s["token"], Origin=HERE)
        assert r.status_code == 200 and r.json()["state"] == "starting" and len(seen) == 1
        assert c().get(f"/api/collect/{r.json()['id']}").json()["host"] == "DB-02"
        assert c().get("/api/collect", params={"host": "DC-01"}).json()["running"]["host"] == "DB-02"
        assert self._press(c(), s["token"]).status_code == 409 and len(seen) == 1

    def test_nobody_without_the_token(self, console):
        c, runs, seen = console
        for t in ("", "x", runs.token[:-1], "\u00e9"):
            assert self._press(c(), t.encode("latin-1")).status_code == 403
        assert c().post("/api/collect", json={"host": "DB-02", "check": "read"}).status_code == 403 and not seen

    @pytest.mark.parametrize("base, peer, origin", [("http://evil.example:8420", "127.0.0.1", None), ("http://127.0.0.1.evil.example", "127.0.0.1", None), (HERE, "192.0.2.40", None),
                                                    (HERE, "127.0.0.1", "https://evil.example"), (HERE, "127.0.0.1", "null"), (HERE, "127.0.0.1", "http://127.0.0.1:9999")])
    def test_no_other_site_name_or_computer(self, console, base, peer, origin):
        c, runs, seen = console
        h = {"Origin": origin} if origin else {}
        assert self._press(c(base, peer), runs.token, **h).status_code == 403 and not seen
        for path in ("/api/collect?host=DB-02", "/api/collect/console-x", "/api/collect/console-x/host/DB-02"):      # nor read the token or a result
            assert c(base, peer).get(path, headers=h).status_code == 403

    def test_only_a_host_of_the_case_and_only_the_checks_there_are(self, console):
        c, runs, seen = console
        for body in ({"host": "FS-03", "check": "read"}, {"host": "DB-02.evil.example", "check": "read"}, {"check": "read"}):
            assert c().post("/api/collect", json=body, headers={"X-AFA-Token": runs.token}).status_code == 404
        assert c().post("/api/collect", json={"host": "DB-02", "check": "-Sweep x"}, headers={"X-AFA-Token": runs.token}).status_code == 409
        r = c().post("/api/collect", json={"host": "DB-02", "check": "map", "target": "evil.example", "computer": "evil.example"}, headers={"X-AFA-Token": runs.token})
        assert r.json()["computer"] == "DB-02.corp.example" and json.loads(seen[0][0].read_text())["computer"] == "DB-02.corp.example"

    def test_what_the_customer_excluded_is_refused_at_the_press(self, tmp_path):
        folder = tmp_path / "e"
        eng.start(folder, "IR-2026-045", "Example Corp")
        runs, seen = by_hand(tmp_path)
        c = TestClient(create_app({"packages": CASE, "engagement": folder, "runs": runs}), base_url=HERE, client=("127.0.0.1", 5000))
        r = self._press(c, runs.token)
        assert r.status_code == 409 and "Nobody has asked" in r.json()["detail"]
        eng.answer(folder, {"exclude": "db-02"})
        r = self._press(c, runs.token)
        assert r.status_code == 409 and "never be touched" in r.json()["detail"] and not seen
        eng.answer(folder, {"exclude": "none"})
        assert self._press(c, runs.token).status_code == 200 and len(seen) == 1

    def test_view_only_starts_nothing(self, tmp_path):
        c = TestClient(create_app({"packages": CASE, "collect": False, "out": tmp_path}), base_url=HERE, client=("127.0.0.1", 5000))
        s = c.get("/api/collect", params={"host": "DB-02"}).json()
        assert "--view-only" in s["why_not"]
        assert "--view-only" in self._press(c, s["token"]).json()["detail"]

    def test_the_result_is_a_whole_host_and_a_broken_seal_shows(self, console, package):
        c, runs, seen = console
        run = self._press(c(), runs.token).json()["id"]
        shutil.copytree(package, seen[0][0].parent / "pkg")
        say(seen[0][0], "done", "pkg")
        r = c().get(f"/api/collect/{run}/host/DB-02").json()
        assert r["host"] == "DB-02" and r["memory"]["code"]["present"] and r["run"]["id"] == run and r["custody"]["ok"] and r["collect_memory"]["target"] == "DB-02.corp.example"
        assert c().get(f"/api/collect/{run}/host/DC-01").status_code == 404
        assert not c().get("/api/host/DB-02").json()["memory"]["code"]["present"]          # the case itself is as it was


def _console(tmp_path, runs, **source):
    import test_console_navigation as nav
    return nav._serve({"packages": CASE, "runs": runs, **source})


@needs_shell
class TestInABrowser:
    @pytest.mark.parametrize("width, phone", [(1280, False), (390, True)])
    def test_press_wait_and_the_result_is_there(self, browser, tmp_path, monkeypatch, package, width, phone):  # noqa: F811
        runs = by_script(tmp_path, monkeypatch, package, wait=3500)
        server, url = _console(tmp_path, runs)
        try:
            page = _open(browser, url + "#host/DB-02/memory", width, phone=phone)
            page.wait_for_selector("#cm-go:not([disabled])")
            assert page.inner_text("#cm-go") == "Collect memory from DB-02.corp.example"
            assert not page.query_selector(".clocknote.shown")
            page.click("label:has(#cm-ask)")
            page.click("#cm-go")
            page.wait_for_selector(".runbox .spin")
            assert page.is_disabled("#cm-go")
            page.wait_for_selector(".clocknote.shown", timeout=60000)                      # by itself
            assert "starts like a program file" in page.inner_text("#main") and page.inner_text("#where") == "DB-02 \u203a Memory"
            assert max(page.evaluate("[document.documentElement.scrollWidth, innerWidth]")) <= width
            page.evaluate("show('attack')")
            assert "what was collected from DB-02" in page.inner_text("#main")
            page.click(".shown button >> text=Add it to the case")
            page.wait_for_selector("#engage-this")                                           # the register lives in an engagement, which comes first
            assert "ir_package_1" in page.evaluate("sessionStorage.getItem('afa-add')").lower()
            page.go_back()
            page.wait_for_selector(".view")
            page.evaluate("openHost('DB-02','memory')")
            page.wait_for_function("() => !document.querySelector('.shown') && document.querySelector('.runs button')")
            page.reload()                                                                    # still offered afterwards
            page.click(".runs button")
            page.wait_for_selector(".clocknote.shown")
            assert json.loads(next((tmp_path / "out").glob("*/given.json")).read_text())["account"] == "" and not page.errors
        finally:
            server.should_exit = True

    def test_on_another_page_the_bar_tells_and_opens_it(self, browser, tmp_path, monkeypatch, package):  # noqa: F811
        runs = by_script(tmp_path, monkeypatch, package, wait=3000)
        server, url = _console(tmp_path, runs)
        try:
            page = _open(browser, url + "#host/DB-02/memory", 390, phone=True)
            page.wait_for_selector("#cm-go:not([disabled])")
            page.click("label:has(#cm-ask)")
            page.click("#cm-go")
            page.wait_for_selector(".runbox .spin")
            page.click("#homebtn")
            page.wait_for_selector("#runchip:not([hidden])")
            assert "collecting" in page.inner_text("#runchip") and _reachable(page, "#homebtn") and _reachable(page, "#runchip")
            assert max(page.evaluate("[document.documentElement.scrollWidth, innerWidth]")) <= 390
            page.wait_for_function("() => document.querySelector('#runchip').textContent.includes('memory collected')", timeout=60000)
            assert page.inner_text("#where") == page.evaluate("CAMP.case_id")                                  # nobody is taken off the page they read
            page.click("#runchip")
            page.wait_for_selector(".clocknote.shown")
            assert page.is_hidden("#runchip") and not page.errors
        finally:
            server.should_exit = True

    def test_a_failure_says_what_to_do_and_can_be_tried_again(self, browser, tmp_path, monkeypatch):  # noqa: F811
        runs = by_script(tmp_path, monkeypatch, AFA_TEST_FAILS=1)
        server, url = _console(tmp_path, runs)
        try:
            page = _open(browser, url + "#host/DB-02/memory", 1280)
            page.wait_for_selector("#cm-go:not([disabled])")
            page.click("label:has(#cm-ask)")
            page.click("#cm-go")
            page.wait_for_selector(".runbox.bad", timeout=60000)
            said = page.inner_text(".runbox.bad")
            assert "could not open a session" in said and "WinRM" in said and page.is_enabled("#cm-go")
        finally:
            server.should_exit = True

    def test_the_ticks_and_the_reason_when_it_is_off(self, browser, tmp_path):  # noqa: F811
        runs, seen = by_hand(tmp_path)
        server, url = _console(tmp_path, runs)
        try:
            page = _open(browser, url + "#host/DC-01/memory", 1280)
            page.wait_for_selector("#cm-go:not([disabled])")
            assert "domain controller" in page.inner_text("#cm-box")
            page.click("label:has(#cm-map)")
            assert page.is_disabled("#cm-go") and page.is_disabled("#cm-read") and page.is_disabled("#cm-skip")
            page.click("label:has(#cm-map)")
            page.click("label:has(#cm-skip)")
            page.click("#cm-go")
            page.wait_for_selector(".runbox .spin")
            job = json.loads(seen[0][0].read_text())
            assert job["no_lsass_read"] and job["ask_account"] and job["process_memory_seconds"] == 300
        finally:
            server.should_exit = True
        server, url = _console(tmp_path, None or Runs(tmp_path, allowed=False))
        try:
            page = _open(browser, url + "#host/DC-01/memory", 1280)
            page.wait_for_function("() => document.querySelector('#cm-say').textContent.includes('--view-only')")
            assert page.is_disabled("#cm-go")
        finally:
            server.should_exit = True


def test_the_memory_line_gives_the_button_what_it_needs():
    r = memory_lines("WEB-01", {"case_id": "IR-1", "profile": "full", "host": {"domain": "corp.example", "domain_joined": True}, "collection": {"parameters": {"days": 14}}})
    assert (r["target"], r["case_id"], r["days"], r["profile"]) == ("WEB-01.corp.example", "IR-1", 14, "full")
    assert set(collecting.CHECKS) - {"none"} == set(r["lines"])


def test_the_runner_names_only_switches_that_the_collector_has():
    assert os.path.exists(collecting.COLLECTOR / collecting.RUNNER)
    runner, collector = ((collecting.COLLECTOR / n).read_text(encoding="utf-8-sig") for n in (collecting.RUNNER, "Invoke-AfaCollect.ps1"))
    for name in ("CollectionProfile", "Days", "OutputPath", "LiveMemorySeconds", "ProcessMemorySeconds", "CaseId", "NoLsassRead", "ComputerName", "Credential"):
        assert name in runner and f"${name}" in collector
    runner.encode("ascii")                               # Windows PowerShell 5.1 reads a file without a mark in the machine's own code page
