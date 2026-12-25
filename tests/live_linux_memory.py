"""A clean Linux machine with everyday programs that compile code as they run: the memory checks have to stay quiet on it.

    python tests/live_linux_memory.py [<folder for the collection>]       (as root, or with sudo that asks nothing)

Starts what this machine has of Java, Node, .NET (PowerShell), Chrome, Python with a callback, grep with a compiled pattern, PHP, Ruby and
Perl, collects with the memory checks, and stops them again. Whatever stands out is printed. Programs from a home folder are named
and not counted: AFA does not call anything ordinary that lies where an account can write (the build machine's own runner does).
"""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from afa import linux

SCRIPT = Path(__file__).resolve().parent.parent / "collector" / "afa-collect-linux.sh"
JAVA = "public class Busy { public static void main(String[] a) throws Exception { long s = 0; for (int i = 0; i < 90000000; i++) s += i % 7; System.out.println(s); Thread.sleep(600000); } }"
BUSY = "function f(n){return n<2?n:f(n-1)+f(n-2)} f(30); setTimeout(()=>{},600000)"
CALLBACK = "import ctypes,time; f=ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 1); f(); time.sleep(600)"
KINDS = {"program loaded by hand", "code without a file", "code that can be written", "library from memory", "library removed", "hidden behind an ended thread", "library from an odd place", "breakpoint in code", "changed code"}


def main(folder: str) -> int:
    here = Path(folder)
    here.mkdir(exist_ok=True)
    (here / "Busy.java").write_text(JAVA)
    wanted = {"java": ["java", str(here / "Busy.java")], "node": ["node", "-e", BUSY], "pwsh": ["pwsh", "-NoProfile", "-c", "1..100000 | % { $_ } | Out-Null; Start-Sleep 600"],
              "google-chrome": ["google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", f"--user-data-dir={here / 'chrome'}", "--remote-debugging-port=0", "data:text/html,<script>let s=0;for(let i=0;i<1e8;i++)s+=i%7</script>"],
              "python3": ["/usr/bin/python3", "-c", CALLBACK], "grep": ["grep", "-P", "a(?=b)|c+d"], "php": ["php", "-r", "preg_match('/a(?=b)|c+d/', 'xx'); sleep(600);"],
              "ruby": ["ruby", "-e", "sleep 600"], "perl": ["perl", "-e", "sleep 600"]}
    running = {n: subprocess.Popen(c, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True) for n, c in wanted.items() if shutil.which(c[0])}
    time.sleep(20)
    alive = [n for n, p in running.items() if p.poll() is None]
    try:
        out = here / "clean.afa"
        with out.open("wb") as f:
            began = time.monotonic()
            subprocess.run([*([] if os.geteuid() == 0 else ["sudo", "-n"]), "sh", str(SCRIPT), "1", "1000000", "code"], stdout=f, check=True, timeout=900)
    finally:
        for p in running.values():
            try:
                os.killpg(p.pid, 9)
            except OSError:
                pass
            p.wait()
    h, = linux.load(out)
    print(f"{h['live']['processes']} processes in {time.monotonic() - began:.0f} s, among them {', '.join(alive)}")
    for x in h["live"]["facts"] + h["notes"]:
        print("  fact or note:", x)
    bad = 0
    for x in h["leads"]:
        if x["kind"] in KINDS:
            own = "/home/" in x["statement"] or str(here.resolve()) in x["statement"]
            bad += not own
            print("  " + ("from a home folder" if own else "STANDS OUT") + f": {x['kind']}: {x['statement']}\n      " + "\n      ".join(x["evidence"]))
    if h["live"]["memory"] != "code" or any("get through everything" in n or "could not be read" in n and "memory checks" in n for n in h["notes"]):
        bad += 1
        print("  the memory checks did not finish")
    print("ALL OK" if not bad else f"{bad} problem(s)")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "out-linux-memory"))
