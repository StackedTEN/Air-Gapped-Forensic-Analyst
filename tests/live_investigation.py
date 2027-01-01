"""Runs the pages Automated investigation and Enterprise threat hunt on a real Windows host, with the real collector over WinRM (Windows workflow only).

    python tests/live_investigation.py <another name of this computer> [<folder for pictures>]

The loop never contacts the workstation it runs on, by name or by address. The workflow gives this computer a second name, which
stands for the other machine here. A second machine that does not exist stands for one that is silent.

  1. from the page, in a browser: one name, a scope and one press, up to the case, its answers and its report
  2. an excluded first machine is never contacted
  3. Stop ends a run and leaves nothing behind on the machine
  4. a hunt collects lightly: SRUM comes along, the event log files stay
"""

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from afa.investigating import Investigations, asked
from afa.package import load_package, verify_package

bad = 0


def check(what: str, ok, more: str = "") -> None:
    global bad
    bad += not ok
    print(("ok   " if ok else "FAIL ") + what + ("" if ok or not more else f"\n       {more}"), flush=True)


def wait(inv, run, states=("done", "failed"), limit=1500):
    until = time.monotonic() + limit
    while (s := inv.state(run))["state"] not in states and time.monotonic() < until:
        time.sleep(1)
    return s


def show(folder):
    for name in ("run.log", "state.json", "run/sweep-run.json"):
        p = Path(folder) / name
        if p.exists():
            print(f"--- {name}\n" + p.read_text(encoding="utf-8", errors="replace")[-5000:], flush=True)


def main(other: str, pictures: str) -> int:
    out, shots, host = Path("out-investigate").resolve(), Path(pictures), socket.gethostname()
    shots.mkdir(exist_ok=True)
    want = {"kind": "investigate", "first": "host", "host": other, "scope": f"{other}\noff-9", "exclude": "hmi-*", "indicators": "203.0.113.45", "by": "CI", "ask_account": False, "memory": "none", "days": 1, "max_events": 500, "case_id": "CI-INV"}
    inv = Investigations(out)
    check("it may run here", inv.why_not() == "", inv.why_not())

    # 1. from the page
    from playwright.sync_api import sync_playwright
    console = subprocess.Popen([sys.executable, "-m", "afa.cli", "gui", "--out", str(out), "--port", "8433"], env={**os.environ, "AFA_STATE_DIR": str(out / "state")})
    try:
        with sync_playwright() as p:
            page = p.chromium.launch().new_page(viewport={"width": 1280, "height": 1000})
            for _ in range(60):
                try:
                    page.goto("http://127.0.0.1:8433/#s_inv")
                    break
                except Exception:
                    time.sleep(1)
            page.wait_for_selector("#au-go:not([disabled])", timeout=60000)
            page.check("[name=au-first][value=indicators]")
            page.fill("#au-iocs", "203.0.113.45")                       # looked for on every machine beside what the analysis finds
            page.check("[name=au-first][value=host]")
            page.fill("#au-host", other)
            page.fill("#au-scope", f"{other}\noff-9")
            page.fill("#au-exclude", "hmi-*")
            page.fill("#au-by", "CI")
            page.fill("#au-case", "CI-INV")
            page.click("summary:has-text('Advanced options')")
            page.select_option("#au-memory", "none")
            page.uncheck("#au-account")
            page.fill("[data-n=days]", "1")
            page.fill("[data-n=max_events]", "500")
            page.click("#au-go")
            page.wait_for_selector("#au-run, #au-say .runbox.bad", timeout=60000)
            page.screenshot(path=shots / "4-investigating.png")
            try:
                page.wait_for_selector("#complete .find", timeout=1500000)
            except Exception:
                check("the page opened the case by itself", False, page.inner_text("#main")[:2500])
            page.screenshot(path=shots / "5-complete.png", full_page=True)
            said = page.inner_text("#main")
            check("the page opened the case by itself and answers the questions", "Is it known where and how it began?" in said and "written: see Reports and exports" in said, said[:1500])
            page.evaluate("show('s_inv')")
            page.wait_for_selector("#au-run")
            page.wait_for_timeout(500)
            page.screenshot(path=shots / "6-rounds.png", full_page=True)
    finally:
        console.terminate()
    done = [e for e in Investigations(out).earlier() if e["kind"] == "investigate"]
    check("one investigation was made", len(done) == 1, json.dumps(done)[:1000])
    if done:
        s = Investigations(out).state(done[0]["id"])
        if s["state"] != "done" or s["packages"] != 1:
            show(s["folder"])
        check("it ended by itself, with the first machine collected", s["state"] == "done" and s["first"]["got"] == [other] and s["packages"] == 1, json.dumps(s)[:2500])
        found = (Path(s["folder"]) / "run/round-01/indicators.txt").read_text(encoding="utf-8", errors="replace").splitlines()
        print("       what an ordinary machine gives to look for elsewhere:", len(found), *[f"\n         {x[:200]}" for x in found[:12]], flush=True)
        check("an ordinary machine gives few indicators", len(found) < 60, str(len(found)))
        check("the silent machine is named and not called clean", any(x["host"] == "off-9" for x in s["not_answering"]), json.dumps(s["not_answering"]))
        home = Path(s["folder"]) / "CI-INV"
        check("its report is written", (home / "report.pdf").exists() and (home / "readout.docx").exists(), str(list(home.glob("*")))[:800])
        for q in inv.new_packages(done[0]["id"]):
            ev, m = load_package(q)
            check("the package came over WinRM, sealed, and is this machine's", verify_package(q)["ok"] and m["collection"]["method"] == "winrm" and m["host"]["computer"].lower() == host.lower() and len(ev.events) > 10)

    # 2. what is excluded
    s = wait(inv, inv.start(asked({**want, "exclude": other}), "CI")["id"])
    check("an excluded first machine is never contacted", s["packages"] == 0 and any(x["host"] == other and "excluded" in x["reason"] for x in s["left"]) and "Collecting" not in " ".join(s["lines"]), json.dumps(s)[:1500])

    # 3. Stop
    staged = lambda: [x.name for x in (Path(os.environ["SystemRoot"]) / "Temp").glob("AFA-*")]     # noqa: E731
    run = inv.start(asked({**want, "memory": "read", "days": 30, "max_events": 20000}), "CI")["id"]
    until = time.monotonic() + 240
    while not staged() and inv.state(run)["state"] in ("starting", "running") and time.monotonic() < until:
        time.sleep(0.5)
    check("a run is under way", staged(), json.dumps(inv.state(run))[:800])
    inv.stop(run)
    s = wait(inv, run, limit=400)
    time.sleep(2)
    check("Stop ends it, and nothing stays behind", s["state"] == "done" and s["stopped"] == "the operator stopped it" and not staged(), json.dumps(s)[:1500] + str(staged()))

    # 4. the hunt
    s = wait(inv, inv.start(asked({"kind": "hunt", "scope": f"{other}\noff-9", "nothing_excluded": True, "by": "CI", "ask_account": False, "days": 2, "max_events": 1000}), "CI")["id"])
    if s["state"] != "done" or s["hunt_packages"] != 1:
        show(s["folder"])
    check("the hunt collected the machine lightly and compared", s["state"] == "done" and s["hunt"]["got"] == 1 and s["hunt"]["no_package"] == ["off-9"] and s["stopped"] == "the hunt is done", json.dumps(s)[:2000])
    for q in (Path(s["folder"]) / "run/hunt/packages").glob("*/"):
        ev, m = load_package(q)
        check("SRUM or Amcache came along, and no event log file", (q / "raw").is_dir() and any((q / "raw").iterdir()) and not list(q.rglob("*.evtx")) and m["collection"]["parameters"]["event_log_files"] is False and len(ev.events) > 10,
              str([x.name for x in q.rglob("*")])[:800])
    print("all as expected" if not bad else f"{bad} not as expected", flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "out-pictures"))
