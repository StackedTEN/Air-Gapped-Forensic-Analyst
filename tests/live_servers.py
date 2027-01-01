"""Presses the button of the page "Collect Linux, macOS and VMware" for real: a real window, the computer's own ssh, real SSH servers.

    sh tests/lab/servers.sh start lab                             (five Linux distributions and a stand-in for ESXi, as containers)
    python tests/live_servers.py lab [<folder for pictures>]      (needs a screen: on a build machine, under xvfb-run)

<lab>/servers.txt has one line for each server: its name, linux or esxi, its address. <lab>/key opens the account ir there, and root on
ESXi. Each Linux server's history leads to the one before it in the list, so one name typed on the page has to bring them all.
<lab>/<name>.pub is each server's own key. They go into this account's known_hosts, as an operator would do who got them from the customer.

  1. one name, a scope and one press: AFA follows the trail through all of them, and the ESXi host comes along
  2. what is excluded is never contacted, also when the trail leads there
  3. the case that opens has what was planted, and the report is written
  4. the USB drive's own file, started inside each distribution: once with that server excluded, once not (only where docker is)
"""

import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from afa.investigating import Investigations, asked

bad = 0


def check(what: str, ok, more="") -> None:
    global bad
    bad += not ok
    print(("ok   " if ok else "FAIL ") + what + ("" if ok or not more else f"\n       {more}"), flush=True)


def drive(linux: list[list[str]]) -> None:
    from afa import engagement as eng
    from afa import usbkit
    if not shutil.which("docker") or sys.platform == "win32":
        return
    home = Path("out-usb").resolve()
    ir, place = home / "ir", home / "usb"
    place.mkdir(parents=True)
    eng.start(ir, "CI-USB", "Example Corp")
    network = linux[0][2].rsplit(".", 1)[0] + ".0/24"
    eng.answer(ir, {"exclude": network})
    kit = usbkit.write(ir, place, "none", {"days": 1}, "CI")

    def go(name: str):
        box = f"afa-{name}"
        subprocess.run(["docker", "exec", box, "rm", "-rf", "/mnt/kit"], check=True)
        subprocess.run(["docker", "cp", "-q", str(kit), f"{box}:/mnt/kit"], check=True)
        subprocess.run(["docker", "exec", box, "chown", "-R", "ir", "/mnt/kit"], check=True)
        return subprocess.run(["docker", "exec", "-u", "ir", "-e", "AFA_NO_PAUSE=1", box, "sh", f"/mnt/kit/{usbkit.START_LINUX}"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
    for name, *_ in linux:
        r = go(name)
        check(f"{name}: the drive leaves it alone when its network is excluded", r.returncode == 3 and f"is in {network}" in r.stdout, r.stdout + r.stderr)
    eng.answer(ir, {"exclude": "med-*, 198.51.100.0/24"})
    usbkit.renew(ir, str(kit))
    for name, *_ in linux:
        r = go(name)
        check(f"{name}: and collects it when it is not", r.returncode == 0 and "Done:" in r.stdout, r.stdout + r.stderr)
        subprocess.run(["docker", "cp", "-q", f"afa-{name}:/mnt/kit/collections", str(kit)], check=True)
    got = usbkit.take(ir, {}, str(kit), "CI", print)
    check("what the drive brought is a case", sorted(got["taken"]) == sorted(r[0] for r in linux) and not got["left"], (got["taken"], got["left"]))


def main(lab: str, pictures: str) -> int:
    lab, shots, out = Path(lab).resolve(), Path(pictures), Path("out-servers").resolve()
    shots.mkdir(exist_ok=True)
    rows = [x.split() for x in (lab / "servers.txt").read_text(encoding="utf-8").splitlines()]
    linux, esxi = [r for r in rows if r[1] == "linux"], [r for r in rows if r[1] == "esxi"]
    known = Path.home() / ".ssh" / "known_hosts"
    known.parent.mkdir(mode=0o700, exist_ok=True)
    for name, _, at in rows:
        host, _, port = at.partition(":")
        with known.open("a", encoding="utf-8", newline="\n") as f:
            f.write(f"{f'[{host}]:{port}' if port else host} {' '.join((lab / f'{name}.pub').read_text(encoding='utf-8').split()[:2])}\n")
        with socket.create_connection((host, int(port or 22)), 10) as s:
            check(f"{name} answers", s.recv(20).startswith(b"SSH-2.0"))
    inv = Investigations(out)
    check("it may run here", inv.why_not("servers") == "", inv.why_not("servers"))
    addresses = [at for *_, at in linux]
    from playwright.sync_api import sync_playwright
    console = subprocess.Popen([sys.executable, "-m", "afa.cli", "gui", "--out", str(out), "--port", "8434"], env={**os.environ, "AFA_STATE_DIR": str(out / "state")})
    try:
        with sync_playwright() as p:
            page = p.chromium.launch().new_page(viewport={"width": 1280, "height": 1000})
            for _ in range(60):
                try:
                    page.goto("http://127.0.0.1:8434/#s_srv")
                    break
                except Exception:
                    time.sleep(1)
            page.wait_for_selector("#au-go:not([disabled])", timeout=60000)
            page.fill("#au-linux", "ir@" + addresses[-1])
            page.fill("#au-lacc", "ir")
            page.fill("#au-esxi", "\n".join(at for *_, at in esxi))
            page.fill("#au-key", str(lab / "key"))
            page.fill("#au-sdays", "3")
            page.select_option("#au-smem", "code")
            page.check("#au-spack")
            if len(linux) > 1:
                page.check("#au-onward")
                page.fill("#au-sscope", "\n".join(addresses))
            page.fill("#au-exclude", "10.9.0.0/16")
            page.fill("#au-by", "CI")
            page.fill("#au-case", "CI-SRV")
            page.click("#au-go")
            try:
                page.wait_for_selector("#au-run [data-servers]", timeout=60000)
            except Exception:
                check("the run starts", False, page.inner_text("#auto")[-1500:])
                return 1
            time.sleep(1.5)
            page.screenshot(path=str(shots / "servers-running.png"), full_page=True)
            page.wait_for_selector("#complete .find", timeout=900000)               # it opened the case by itself
            servers = page.evaluate("CAMP.servers")
            check("every server is in the case", len(servers) == len(rows), servers)
            page.evaluate("show('c_overview')")
            page.wait_for_timeout(700)
            page.screenshot(path=str(shots / "servers-overview.png"), full_page=True)
            page.evaluate("show('s_srv')")
            page.wait_for_selector("#au-run [data-servers]")
            page.wait_for_timeout(700)
            page.screenshot(path=str(shots / "servers-done.png"), full_page=True)
            said = page.inner_text("#au-run").lower()
            check("the trail led from one to the next", said.count("ir went there by ssh") >= len(linux) - 1, said)
            camp = page.evaluate("CAMP")
    finally:
        console.terminate()
    for h in (camp.get("linux") or {}).get("hosts") or []:
        kinds = {x["kind"] for x in h["leads"]}
        want = {"download and run", "runs by itself", "guessed login", "runs from memory", "odd place", "program in an odd place"}
        check(f"{h['host']} ({h['live'].get('release')}): what was planted is found", {"download and run", "runs by itself", "guessed login"} <= kinds and any("/tmp/.cache-x/upd" in str(x) for x in h["leads"]), kinds & want or kinds)
        check(f"{h['host']}: it came back whole", not any("cut off" in n or "no form that is read" in n for n in h["notes"]), h["notes"])
        check(f"{h['host']}: the memory checks ran", h["live"].get("memory") == "code" and any("changed code was compared" in x for x in h["live"]["facts"]) and not any("get through everything" in n for n in h["notes"]), (h["live"].get("memory"), h["notes"]))
        check(f"{h['host']}: nothing else stands out", len(h["leads"]) == 4, [x["statement"] for x in h["leads"]])
    for h in (camp.get("esxi") or {}).get("hosts") or []:
        kinds = {x["kind"] for x in h["leads"]}
        check(f"{h['host']}: ESXi's lists and logs", len(h["findings"]) == 2 and {"esxi_hidden_machine", "esxi_odd_place", "esxi_package", "esxi_key"} <= kinds and h["live"]["processes"], (len(h["findings"]), kinds))
    run = next(iter(inv.earlier()), {})
    home = out / run.get("id", "?") / "CI-SRV"
    check("the reports are written", list(home.rglob("*.docx")) and (home / "evidence-register.jsonl").exists(), [str(p) for p in home.rglob("*")][:20])
    check("no password and no key is in what AFA kept", not any(b"PRIVATE KEY" in p.read_bytes() for p in out.rglob("*") if p.is_file()))

    # 2. the trail leads to an excluded one
    if len(linux) > 2:
        left = addresses[-2]
        s = inv.start(asked({"kind": "servers", "linux": "ir@" + addresses[-1], "linux_account": "ir", "identity": str(lab / "key"), "server_days": 1, "onward": True, "server_scope": "\n".join(addresses), "exclude": left, "by": "CI"}), "CI")
        until = time.monotonic() + 300
        while (s := inv.state(s["id"]))["state"] in ("starting", "running") and time.monotonic() < until:
            time.sleep(0.5)
        state = {r["host"]: r["state"] for r in s["servers"]["rows"]}
        check("an excluded server is left alone when the trail leads there", state == {addresses[-1]: "done", left: "left"}, state)
    drive(linux)
    print("ALL OK" if not bad else f"{bad} problem(s)")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "out-pictures"))
