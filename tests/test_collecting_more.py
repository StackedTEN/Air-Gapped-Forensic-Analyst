"""What else the collection button can do (plan, v3.2, item 9): several hosts in one run, every choice the collector has, a memory
image of this computer, and stopping."""

import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_collecting import CASE, HERE, LINE, _console, by_hand, by_script, end, needs_shell, package, say  # noqa: F401  (package is a fixture)
from test_console_navigation import _open, browser  # noqa: F401  (browser is a fixture)

from afa import collecting
from afa import engagement as eng
from afa.collecting import NUMBERS, Refused, Runs, capture_of, chosen
from afa.gui import create_app

DC = {**LINE, "host": "DC-01", "target": "DC-01.corp.example"}
IMAGE = {"way": "Tool", "place": "E:\\images", "tool": "E:\\t\\c.exe", "sha256": "a" * 64, "arguments": "{image}"}


def folder_of(package, tmp_path, host):  # noqa: F811
    p = tmp_path / "made" / host
    shutil.copytree(package, p)
    m = json.loads((p / "manifest.json").read_text())
    m["host"]["computer"] = host
    (p / "manifest.json").write_text(json.dumps(m))
    return p


class TestTheChoices:
    def test_the_usual_ones_are_the_collectors_own(self):
        text = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8-sig")
        names = {"days": "Days", "file_scan_seconds": "FileScanSeconds", "journal_seconds": "JournalSeconds", "max_events": "MaxEvents", "host_timeout_seconds": "HostTimeoutSeconds",
                 "live_memory_seconds": "LiveMemorySeconds", "process_memory_seconds": "ProcessMemorySeconds"}
        assert set(names) == set(NUMBERS)
        for k, n in names.items():
            least, most, usual = re.search(rf"\[ValidateRange\((\d+), (\d+)\)\] \[int\]\${n} = (\d+)", text).groups()
            assert int(least) <= NUMBERS[k][0] and NUMBERS[k][1] <= int(most), k
            assert k.endswith("memory_seconds") or NUMBERS[k][2] == int(usual), k

    @pytest.mark.parametrize("bad", [{"days": 0}, {"days": 366}, {"days": "9; calc"}, {"days": True}, {"days": 1.5}, {"file_scan_seconds": -1}, {"profile": "all"}, {"Credential": "x"}, {"computer": "evil"}])
    def test_what_is_no_choice_is_refused(self, tmp_path, bad):
        runs, seen = by_hand(tmp_path)
        with pytest.raises(Refused):
            runs.start(LINE, "read", options=bad)
        assert not seen

    def test_nothing_chosen_is_as_before(self):
        assert chosen(None, LINE) == {"days": 9, "file_scan_seconds": 120, "journal_seconds": 120, "live_memory_seconds": 120, "process_memory_seconds": 300, "max_events": 2000, "host_timeout_seconds": 0,
                                      "hash_all": False, "no_raw_logs": False, "profile": "quick"}


class TestSeveralHosts:
    def test_each_is_held_against_the_exclusions(self, tmp_path):
        eng.start(tmp_path / "e", "IR-1")
        eng.answer(tmp_path / "e", {"exclude": "dc-01"})
        runs, seen = by_hand(tmp_path)
        c = TestClient(create_app({"packages": CASE, "engagement": tmp_path / "e", "runs": runs}), base_url=HERE, client=("127.0.0.1", 5000))
        ask = lambda *others: c.post("/api/collect", json={"host": "DB-02", "check": "map", "others": list(others)}, headers={"X-AFA-Token": runs.token})     # noqa: E731
        r = ask("DC-01")
        assert r.status_code == 409 and "DC-01" in r.json()["detail"] and "never be touched" in r.json()["detail"]
        assert ask("FS-07").status_code == 404 and ask("db-02").status_code == 409 and not seen
        assert ask("WEB-01").status_code == 200
        assert [h["computer"] for h in json.loads(seen[0][0].read_text())["hosts"]] == ["DB-02.corp.example", "WEB-01.corp.example"]

    def test_this_computer_is_not_among_them(self, tmp_path, monkeypatch):
        monkeypatch.setattr(collecting.socket, "gethostname", lambda: "dc-01")
        runs, seen = by_hand(tmp_path)
        with pytest.raises(Refused, match="collected by itself"):
            runs.start(LINE, "map", others=[DC])
        assert not seen

    def test_one_that_failed_is_named_and_the_other_is_there(self, tmp_path, package):  # noqa: F811
        runs, seen = by_hand(tmp_path)
        run = runs.start(LINE, "map", others=[DC], local=False)["id"]
        job = seen[0][0].parent
        (job / "run.log").write_text("collecting\nWARNING:   could not open a session: [DC-01.corp.example] refused\n")
        say(seen[0][0], "running")
        assert [(h["host"], h["state"]) for h in runs.state(run)["hosts"]] == [("DB-02", "running"), ("DC-01", "running")]
        shutil.copytree(package, job / "p1")
        say(seen[0][0], "done", "p1")
        s = runs.state(run)
        assert s["state"] == "done" and [(h["host"], h["state"]) for h in s["hosts"]] == [("DB-02", "done"), ("DC-01", "failed")] and "refused" in s["hosts"][1]["detail"]
        assert runs.package(run, "DB-02") and runs.package(run, "DC-01") is None and [r["id"] for r in Runs(tmp_path / "out").finished("DB-02", "IR-1")] == [run]

    def test_the_same_is_said_after_the_console_was_started_again(self, tmp_path, package):  # noqa: F811
        runs, seen = by_hand(tmp_path)
        run = runs.start(LINE, "map", others=[DC], local=False)["id"]
        shutil.copytree(package, seen[0][0].parent / "p1")
        say(seen[0][0], "done", "p1")
        later, = Runs(tmp_path / "out").earlier()
        assert later["state"] == "done" and [(h["host"], h["state"]) for h in later["hosts"]] == [("DB-02", "done"), ("DC-01", "failed")]
        m = seen[0][0].parent / "p1" / "manifest.json"
        m.write_text(m.read_text().replace("DB-02", "XX-02"))
        assert Runs(tmp_path / "out").earlier()[0]["state"] == "failed" == runs.state(run)["state"]

    def test_each_host_keeps_the_case_it_came_from(self, tmp_path, package):  # noqa: F811
        runs, seen = by_hand(tmp_path)
        run = runs.start({**LINE, "host": "WEB-01", "target": "WEB-01"}, "map", others=[{**LINE, "case_id": "IR-20260502-101500"}], local=False)["id"]
        shutil.copytree(package, seen[0][0].parent / "p1")
        say(seen[0][0], "done", "p1")
        assert runs.package(run, "DB-02", "IR-20260502-101500") and runs.package(run, "DB-02", "IR-1") is None
        assert [r["id"] for r in runs.finished("DB-02", "IR-20260502-101500")] == [run]

    def test_names_that_cannot_be_told_apart(self, tmp_path, package):  # noqa: F811
        runs, seen = by_hand(tmp_path)
        with pytest.raises(Refused, match="same short name"):
            runs.start({**LINE, "host": "DB-02.a.example"}, "map", others=[{**LINE, "host": "DB-02.b.example"}], local=False)
        run = runs.start({**LINE, "target": "DB-02.other.example"}, "map", local=False)["id"]        # the package is from corp.example
        shutil.copytree(package, seen[0][0].parent / "p1")
        say(seen[0][0], "done", "p1")
        assert runs.state(run)["state"] == "failed" and "not of other.example" in runs.state(run)["detail"]

    def test_a_reason_goes_to_its_own_host(self, tmp_path):
        runs, seen = by_hand(tmp_path)
        run = runs.start({**LINE, "host": "web-1", "target": "web-1"}, "map", others=[{**LINE, "host": "web-10", "target": "web-10"}], local=False)["id"]
        (seen[0][0].parent / "run.log").write_text("WARNING:   web-10 failed: refused\n")
        say(seen[0][0], "failed", "x")
        assert [h["detail"] for h in runs.state(run)["hosts"]] == ["No package came from it.", "web-10 failed: refused"]

    def test_what_may_still_lie_on_a_host_is_said(self, tmp_path, package):  # noqa: F811
        runs, seen = by_hand(tmp_path)
        run = runs.start(LINE, "map", others=[DC], local=False)["id"]
        shutil.copytree(package, seen[0][0].parent / "p1")
        (seen[0][0].parent / "run.log").write_text("WARNING:   DC-01.corp.example: given up, it was stopped by the operator\nWARNING:   DC-01.corp.example: copies of its logs may still be in %SystemRoot%\\Temp\\AFA-0123456789ab. Delete that folder there.\n"
                                                   "WARNING:   DB-02.corp.example: the staging folder C:\\Windows\\Temp\\AFA-0123456789ab is still on the target\n")
        say(seen[0][0], "done", "p1")
        one, two = runs.state(run)["hosts"]
        assert one["state"] == "done" and "still on the target" in one["left"][0] and "stopped by the operator" in two["detail"] and "Delete that folder there" in two["detail"]

    def test_only_strangers_answered(self, tmp_path, package):  # noqa: F811
        runs, seen = by_hand(tmp_path)
        run = runs.start({**LINE, "host": "WEB-01"}, "map", others=[DC], local=False)["id"]
        shutil.copytree(package, seen[0][0].parent / "p1")            # it calls itself DB-02
        say(seen[0][0], "done", "p1")
        assert runs.state(run)["state"] == "failed" and "WEB-01: No package came from it" in runs.state(run)["detail"]


class TestTheImage:
    @pytest.mark.parametrize("bad", [{"way": "Driver"}, {"way": "Windows", "place": "E:\\x"}, {"way": "Windows", "host_disk": True}, {**IMAGE, "sha256": "abc"}, {**IMAGE, "arguments": "-o out"}, {**IMAGE, "tool": ""}, "Windows"])
    def test_what_is_missing_is_said_first(self, bad):
        with pytest.raises(Refused):
            capture_of(bad)

    def test_only_of_this_computer_and_never_stopped_half_way(self, tmp_path):
        runs, seen = by_hand(tmp_path)
        with pytest.raises(Refused, match="on which the console runs"):
            runs.start(LINE, "map", local=False, capture=IMAGE)
        run = runs.start(LINE, "map", local=True, capture=IMAGE)["id"]
        say(seen[0][0], "running")
        with pytest.raises(Refused, match="driver"):
            runs.stop(run)
        assert runs.state(run)["can_stop"] is False and not (seen[0][0].parent / "stop").exists() and json.loads(seen[0][0].read_text())["capture"]["sha256"] == "a" * 64


    def test_how_the_image_went_is_on_the_page(self, tmp_path, package):  # noqa: F811
        runs, seen = by_hand(tmp_path)
        run = runs.start(LINE, "none", local=True, capture=IMAGE)["id"]
        shutil.copytree(package, seen[0][0].parent / "p1")
        say(seen[0][0], "done", "p1")
        assert "do not count on one" in runs.state(run)["image"][0][1]
        p = seen[0][0].parent / "p1" / "manifest.json"
        m = json.loads(p.read_text())
        m["memory_capture"] = {"way": "Tool", "state": "refused", "detail": "the driver was blocked", "order": "before the collection", "left_behind": ["a service named x"]}
        p.write_text(json.dumps(m))
        said = json.dumps(runs.state(run)["image"])
        assert "No memory image was captured" in said and "he driver was blocked" in said and "a service named x" in said
        c = TestClient(create_app({"package": seen[0][0].parent / "p1", "runs": runs}))
        assert c.get("/api/case").json()["memory"]["capture"][0][0] == "Memory capture"


@needs_shell
class TestTheRunner:
    def given(self, s):
        return json.loads((Path(s["folder"]) / "given-more.json").read_text())

    def test_every_choice_arrives(self, tmp_path, monkeypatch, package):  # noqa: F811
        runs = by_script(tmp_path, monkeypatch, package)
        opts = {"days": 30, "file_scan_seconds": 600, "journal_seconds": 0, "max_events": 5000, "host_timeout_seconds": 1800, "hash_all": True, "no_raw_logs": True, "profile": "full", "live_memory_seconds": 240}
        s = end(runs, runs.start(LINE, "map", False, local=False, options=opts)["id"])
        g, first = self.given(s), json.loads((Path(s["folder"]) / "given.json").read_text())
        assert s["state"] == "done" and (first["days"], first["profile"], first["live"], first["process"]) == (30, "full", 240, 0)
        assert {k: g[k] for k in ("names", "file_scan", "journal", "max_events", "timeout", "hash_all", "no_raw", "capture")} == {"names": ["DB-02.corp.example"], "file_scan": 600, "journal": 0, "max_events": 5000, "timeout": 1800, "hash_all": True, "no_raw": True, "capture": ""}

    def test_the_image_too_and_only_here(self, tmp_path, monkeypatch, package):  # noqa: F811
        runs = by_script(tmp_path, monkeypatch, package)
        nasty = {**IMAGE, "place": "E:\\a'; $(calc) b", "arguments": "/x \"{image}\"; calc"}
        g = self.given(end(runs, runs.start(LINE, "none", local=True, capture=nasty)["id"]))
        assert (g["capture"], g["place"], g["tool"], g["sha256"], g["arguments"], g["host_disk"]) == ("Tool", nasty["place"], nasty["tool"], nasty["sha256"], nasty["arguments"], False)

    def test_two_of_three_hosts(self, tmp_path, monkeypatch, package):  # noqa: F811
        web = {**LINE, "host": "WEB-01", "target": "WEB-01.corp.example"}
        made = [folder_of(package, tmp_path, h) for h in ("DB-02", "WEB-01")]
        runs = by_script(tmp_path, monkeypatch, package, AFA_TEST_PACKAGES="|".join(map(str, made)))
        s = end(runs, runs.start(LINE, "map", False, local=False, others=[web, DC])["id"])
        assert self.given(s)["names"] == ["DB-02.corp.example", "WEB-01.corp.example", "DC-01.corp.example"]
        assert [(h["host"], h["state"]) for h in s["hosts"]] == [("DB-02", "done"), ("WEB-01", "done"), ("DC-01", "failed")] and "could not open a session" in s["hosts"][2]["detail"]
        assert all(runs.package(s["id"], h) for h in ("DB-02", "WEB-01"))

    def test_a_folder_that_stayed_on_the_host_is_said_after_a_stop(self, tmp_path, monkeypatch, package):  # noqa: F811
        runs = by_script(tmp_path, monkeypatch, package, wait=60000, AFA_TEST_LEAVES=1)
        run = runs.start(LINE, "map", False, local=False)["id"]
        until = time.monotonic() + 60
        while not (tmp_path / "out" / run / "given-more.json").exists() and time.monotonic() < until:
            time.sleep(0.1)
        runs.stop(run)
        s = end(runs, run)
        assert s["state"] == "failed" and "Stopped from the console" in s["detail"] and "Delete that folder there" in s["detail"]

    @pytest.mark.parametrize("local", [False, True])
    def test_stop_ends_it_soon_and_is_no_result(self, tmp_path, monkeypatch, package, local):  # noqa: F811
        runs = by_script(tmp_path, monkeypatch, package, wait=60000)
        run = runs.start(LINE, "map", False, local=local)["id"]
        until = time.monotonic() + 60
        while not (tmp_path / "out" / run / "given-more.json").exists() and time.monotonic() < until:
            time.sleep(0.1)
        began = time.monotonic()
        assert runs.stop(run)["stopping"]
        s = end(runs, run)
        assert s["state"] == "failed" and ("Stopped from the console" in s["detail"] or "stopped by the operator" in s["detail"]), s
        assert time.monotonic() - began < 30 and runs.package(run, "DB-02") is None
        runs.start(LINE, "map", False, local=False)                 # and the next one can start


class TestTheCollectorsPart:
    """The loop that waits for the hosts, taken out of the collector and run against jobs that never end."""

    @needs_shell
    def test_it_gives_up_when_the_file_appears(self, tmp_path):
        from test_collecting import SHELL
        text = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8-sig")
        loop = text[text.index("    $most = $(if ($HostTimeoutSeconds)"):text.index("    foreach ($child in @($job.ChildJobs)) {")]
        stop = tmp_path / "stop"
        script = f"""$StopFile = '{stop}'; $HostTimeoutSeconds = 0; $ThrottleLimit = 16; $sessions = @(1)
$inner = Start-Job {{ Start-Sleep 120 }}; $job = [pscustomobject]@{{ ChildJobs = $inner.ChildJobs }}
$t = [System.Diagnostics.Stopwatch]::StartNew()
Start-Job {{ Start-Sleep 2; Set-Content '{stop}' '' }} | Out-Null
{loop}
"$ended|$([int]$t.Elapsed.TotalSeconds)"; Get-Job | Stop-Job"""
        r = subprocess.run([SHELL, "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=110, env={**__import__("os").environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"}, check=False)
        said, seconds = r.stdout.strip().splitlines()[-1].split("|")
        assert said == "was stopped by the operator" and int(seconds) < 60, r.stderr

    def test_a_host_that_was_given_up_loses_the_staging_folder(self):
        text = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8-sig")
        line = next(x for x in text.splitlines() if "given up, it $ended" in x)
        assert "Stop-Job" in line and "Remove-Staging $cn $stageName" in line


@needs_shell
class TestInABrowser:
    def test_three_hosts_and_one_that_cannot_be_reached(self, browser, tmp_path, monkeypatch, package):  # noqa: F811
        made = [folder_of(package, tmp_path, h) for h in ("DB-02", "WEB-01")]
        runs = by_script(tmp_path, monkeypatch, package, wait=1500, AFA_TEST_PACKAGES="|".join(map(str, made)))
        server, url = _console(tmp_path, runs)
        try:
            page = _open(browser, url + "#host/DB-02/memory", 390, phone=True)
            page.wait_for_selector("#cm-go:not([disabled])")
            page.click("#cm-more summary")
            for h in ("WEB-01", "DC-01"):
                page.click(f"#co-hosts label:has(input[value='{h}'])")
            page.fill("#co-days", "30")
            page.fill("#co-files", "10")
            page.click("label:has(#cm-ask)")
            assert page.inner_text("#cm-go") == "Collect memory from 3 hosts" and page.evaluate("document.documentElement.scrollWidth") <= 390
            page.click("#cm-go")
            page.wait_for_function("() => /Not every host was collected/.test(document.querySelector('#cm-say').textContent)", timeout=60000)
            said = page.inner_text("#cm-say")
            assert "WEB-01: collected" in said and "DC-01: not collected" in said and "could not open a session" in said
            job = json.loads(next((tmp_path / "out").glob("*/job.json")).read_text())
            assert job["days"] == 30 and job["file_scan_seconds"] == 600
            page.evaluate("openHost('WEB-01','memory')")
            page.click(".runs button")
            page.wait_for_selector(".clocknote.shown")
            assert page.inner_text("#where").startswith("WEB-01") and not page.errors
        finally:
            server.should_exit = True

    def test_stop_from_the_list_of_what_runs(self, browser, tmp_path, monkeypatch, package):  # noqa: F811
        runs = by_script(tmp_path, monkeypatch, package, wait=60000)
        server, url = _console(tmp_path, runs)
        try:
            page = _open(browser, url + "#host/DB-02/memory", 1280)
            page.wait_for_selector("#cm-go:not([disabled])")
            page.click("#cm-more summary")
            page.click("label:has(#co-plain)")
            assert page.inner_text("#cm-go") == "Collect from DB-02.corp.example" and page.is_disabled("#cm-map")
            page.click("label:has(#cm-ask)")
            page.click("#cm-go")
            page.click("#homebtn")
            page.click("#runchip:not([hidden])")
            page.wait_for_function("() => /Collection from DB-02 *running/.test(document.querySelector('#runs')?.textContent)", timeout=60000)
            page.click("[data-stoprun]")
            page.wait_for_function("() => /failed/.test(document.querySelector('#runs')?.textContent)", timeout=60000)
            assert not page.errors and json.loads(next((tmp_path / "out").glob("*/given.json")).read_text())["live"] == 0
        finally:
            server.should_exit = True
