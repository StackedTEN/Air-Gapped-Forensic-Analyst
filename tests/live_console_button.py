"""Presses the console's Collect memory button on a real Windows host, for the real collector (Windows workflow only).

    python tests/live_console_button.py <a package of this computer> [<folder for pictures>]

  1. the button itself, in a browser, for this computer: the page has to open the new result by itself
  2. the same runner over WinRM with the account that is signed in
  3. over WinRM with another account, which a stand-in for Windows' question hands over
  4. the start with Windows' own question for administrator rights (the runner answers it with yes by its settings)
  5. Windows' real question for an account: it has to be on the screen, and closing the window has to be said
"""

import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from afa import collecting
from afa.package import load_package, verify_package

bad = 0


def check(what: str, ok, more: str = "") -> None:
    global bad
    bad += not ok
    print(("ok   " if ok else "FAIL ") + what + ("" if ok or not more else f"\n       {more}"), flush=True)


def wait(runs, run, states=("done", "failed"), limit=1500):
    until = time.monotonic() + limit
    while (s := runs.state(run))["state"] not in states and time.monotonic() < until:
        time.sleep(1)
    return s


def judge(what, runs, s, host, process=True):
    path = runs.package(s["id"], host)
    check(f"{what}: finished in {s['seconds']} s", s["state"] == "done" and path, json.dumps(s)[:1500])
    if not path:
        return
    ev, m = load_package(path)
    check(f"{what}: the seal holds, and it is this host", verify_package(path)["ok"] and m["host"]["computer"].lower() == host.lower())
    check(f"{what}: memory was mapped" + (" and read" if process else ""), len(ev.live_memory.get("processes") or []) > 20 and (not process or len(ev.process_memory.get("processes") or []) > 20))
    p = m["collection"]
    print(f"       {p['method']} as {p['account']}, {len(ev.events)} events; case {m['case_id']}", flush=True)
    return p


def judge_choices(runs, s, host):
    path = runs.package(s["id"], host)
    check("a collection without memory", s["state"] == "done" and path, json.dumps(s)[:1500])
    return (load_package(path)[1]["collection"]["parameters"] if path else None)


def main(package: str, pictures: str) -> int:
    host, out, shots = socket.gethostname(), Path("out-button").resolve(), Path(pictures)
    shots.mkdir(exist_ok=True)
    line = {"host": host, "target": "localhost", "case_id": "CI-BUTTON", "days": 1, "profile": "quick", "why_not": ""}
    check("the button is offered on Windows", collecting.Runs(out).why_not() == "", collecting.Runs(out).why_not())

    # 1. the button in a browser
    from playwright.sync_api import sync_playwright
    console = subprocess.Popen([sys.executable, "-m", "afa.cli", "gui", "--package", package, "--out", str(out), "--port", "8431"])
    try:
        with sync_playwright() as p:
            page = p.chromium.launch().new_page(viewport={"width": 1280, "height": 900})
            for _ in range(60):
                try:
                    page.goto("http://127.0.0.1:8431/#memory")
                    break
                except Exception:
                    time.sleep(1)
            page.wait_for_selector("#cm-go:not([disabled])", timeout=60000)
            check("it says that it is for this computer", page.inner_text("#cm-go") == "Collect memory from this computer", page.inner_text("#cm-go"))
            page.click("#cm-go")
            try:
                page.wait_for_function("() => document.querySelector('.runbox .cmd')", timeout=60000)
            except Exception:
                page.screenshot(path=shots / "1-stuck.png")
                check("the collector's window reports in", False, page.inner_text("#cm-say"))
                for f in out.rglob("*"):
                    print("      ", f, f.read_text(encoding="utf-8", errors="replace")[:1500] if f.is_file() and f.suffix in (".json", ".log") and f.parent.parent == out else "", flush=True)
                subprocess.run([collecting.powershell(), "-NoProfile", "-Command", "Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'powershell|consent|conhost|python' } | Format-List ProcessId, ParentProcessId, Name, CommandLine; 'administrator: "
                                + str(collecting.is_administrator()) + "'"], check=False)
                return 1
            page.screenshot(path=shots / "1-running.png")
            print("       the page while it runs:", " | ".join(page.inner_text(".runbox").splitlines()), flush=True)
            page.wait_for_selector(".clocknote.shown, .runbox.bad", timeout=1500000)
            page.wait_for_timeout(600)
            page.screenshot(path=shots / "2-result.png")
            check("the page opened the new result by itself", page.query_selector(".clocknote.shown"), page.inner_text("#main")[:1500])
            check("and shows what the memory held", "processes were read" in page.inner_text("#main"))
    finally:
        console.terminate()
    runs = collecting.Runs(out)
    found = [p.name for p in out.glob("console-*")]
    check("one collection was made", len(found) == 1, str(found))
    for f in found:
        path = runs.package(f, host)
        check("its package is this host's, sealed, with memory", path and verify_package(path)["ok"] and len(load_package(path)[0].process_memory.get("processes") or []) > 20)

    # 2. over WinRM, as whoever is signed in
    s = wait(runs, runs.start(line, "map", False, local=False)["id"])
    p = judge("over WinRM", runs, s, host, process=False)
    check("over WinRM: it went over WinRM", p and p["method"] == "winrm")

    # 3. over WinRM with another account
    user, word = "afa-ci-admin", "Aa1!" + secrets.token_hex(5)       # `net user` asks a question above 14 characters
    check("a second administrator for the check", subprocess.run(["net", "user", user, word, "/add"], check=False, capture_output=True).returncode == 0)
    try:
        subprocess.run(["net", "localgroup", "Administrators", user, "/add"], check=True, capture_output=True)
        os.environ["AFA_CI_WORD"] = word

        def ask(job, elevated):
            script = (f"function Get-Credential {{ param($Message) New-Object System.Management.Automation.PSCredential('{host}\\{user}', (ConvertTo-SecureString $env:AFA_CI_WORD -AsPlainText -Force)) }}; "
                      f"& '{collecting.COLLECTOR / collecting.RUNNER}' -Job '{job}'")
            return subprocess.Popen([collecting.powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], env=collecting.windows_environment(), creationflags=subprocess.CREATE_NEW_CONSOLE)
        other = collecting.Runs(out, start=ask)
        s = wait(other, other.start(line, "map", True, local=False)["id"])
        p = judge("with another account", other, s, host, process=False)
        check("with another account: that account did it", p and user in p["account"])
        check("with another account: the password is in no file of the run", not any(word.encode() in f.read_bytes() for f in Path(s["folder"]).rglob("*") if f.is_file() and f.suffix in (".json", ".log")))
    finally:
        os.environ.pop("AFA_CI_WORD", None)
        subprocess.run(["net", "user", user, "/delete"], check=False, capture_output=True)

    # 4. started with Windows' question for administrator rights
    raised = collecting.Runs(out, start=lambda job, elevated: collecting.launch(job, True))
    judge("started as administrator", raised, wait(raised, raised.start(line, "map", False, local=True)["id"]), host, process=False)

    # 5. the real question for an account
    started = []
    real = collecting.Runs(out, start=lambda job, elevated: started.append(collecting.launch(job, elevated)) or started[-1])
    run = real.start(line, "map", True, local=False)["id"]
    s = wait(real, run, ("account", "done", "failed"), 120)
    check("Windows asks for the account", s["state"] == "account", str(s))
    time.sleep(6)
    subprocess.run([collecting.powershell(), "-NoProfile", "-Command", "Add-Type -AssemblyName System.Windows.Forms, System.Drawing; $b = [System.Windows.Forms.SystemInformation]::VirtualScreen; "
                    f"$i = New-Object System.Drawing.Bitmap $b.Width, $b.Height; [System.Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size); $i.Save('{(shots / '3-account.png').resolve()}'); "
                    "Get-Process | Where-Object MainWindowTitle | ForEach-Object { '       window: ' + $_.ProcessName + ' | ' + $_.MainWindowTitle }"], check=False)
    check("and waits for the answer", real.state(run)["state"] == "account", str(real.state(run)))
    started[0].kill()
    s = wait(real, run, limit=20)
    check("closing the window is said", s["state"] == "failed" and s["detail"] == collecting.CLOSED, str(s))

    # 6. every choice reaches the collector, and Stop ends it on the host and takes its staging folder away
    picked = {"days": 2, "file_scan_seconds": 0, "journal_seconds": 0, "max_events": 500, "hash_all": True, "no_raw_logs": True}
    s = wait(runs, runs.start(line, "none", False, local=False, options=picked)["id"])
    p = judge_choices(runs, s, host)
    check("the choices are in the package", p and (p["days"], p["file_scan_seconds"], p["journal_seconds"], p["max_events"], p["hash_all"], p["raw_logs"], p["live_memory_seconds"]) == (2, 0, 0, 500, True, False, 0), str(p))
    staged = lambda: [x.name for x in (Path(os.environ["SystemRoot"]) / "Temp").glob("AFA-*")]     # noqa: E731
    for local in (False, True):
        what = "on this computer" if local else "over WinRM"
        run = runs.start(line, "read", False, local=local)["id"]
        s = wait(runs, run, ("running", "done", "failed"), 180)
        until = time.monotonic() + 120
        while not local and not staged() and "collecting from" not in " ".join(runs.state(run)["lines"]) and time.monotonic() < until:
            time.sleep(0.5)
        time.sleep(4)
        check(f"stop {what}: it was still running", runs.state(run)["state"] == "running", str(runs.state(run)))
        runs.stop(run)
        s = wait(runs, run, limit=150)
        check(f"stop {what}: it ended in words", s["state"] == "failed" and "topped" in s["detail"], str(s))
        check(f"stop {what}: nothing of ours stays in the Windows folder", not staged(), str(staged()))
        check(f"stop {what}: no package is shown", runs.package(run, host) is None)
    print("FAILED" if bad else "all good")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "out-pictures"))
