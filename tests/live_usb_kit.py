"""On a Windows machine: write a drive, start its file, take what it made, and check that an excluded computer is left alone."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from afa import adding, usbkit  # noqa: E402
from afa import engagement as eng  # noqa: E402

QUICK = {"days": 1, "file_scan_seconds": 0, "journal_seconds": 0}
# started with the quotes that a double click in Explorer gives it
for exclude, code in (("med-*, 10.99.0.0/24", 0), (os.environ["COMPUTERNAME"], 3)):
    t = Path(tempfile.mkdtemp()) / "a drive (with) spaces & more"
    t.mkdir()
    eng.start(t / "ir", "CI-USB", "Example Corp")
    eng.answer(t / "ir", {"exclude": exclude})
    kit = usbkit.write(t / "ir", t, "map", QUICK, "CI")
    r = subprocess.run(f'"{os.environ["COMSPEC"]}" /s /c ""{kit / usbkit.START}""', env={**os.environ, "AFA_NO_PAUSE": "1"}, stdin=subprocess.DEVNULL, timeout=900)
    if r.returncode != code:
        sys.exit(f"with {exclude!r} excluded it ended with {r.returncode}, not {code}")
    if code:
        if (kit / "collections").exists():
            sys.exit("an excluded computer was collected")
        continue
    got = usbkit.take(t / "ir", {}, str(kit), "CI", print)
    if len(got["taken"]) != 1 or not adding.sources_of(t / "ir"):
        sys.exit(f"nothing was taken: {got['taken']}, {got['left']}")
    # the branch that asks for administrator rights, without the asking: do the quotes hold in a folder like this one?
    line = next(x for x in usbkit._CMD.splitlines() if "-Verb RunAs" in x).strip().replace("-Verb RunAs", "-Wait").replace(" -Hold", "")
    before = len(list((kit / "collections").iterdir()))
    probe = t / "probe.cmd"
    probe.write_text(f"@echo off\r\nset PSModulePath=\r\n{line}\r\n", newline="")
    subprocess.run(f'"{os.environ["COMSPEC"]}" /s /c ""{probe}""', env={**os.environ, "AFA_KIT": str(kit) + os.sep}, stdin=subprocess.DEVNULL, timeout=900)
    if len(list((kit / "collections").iterdir())) <= before:
        sys.exit("the line that asks for administrator rights does not start the collector")
print("all good")
