"""v2.17: memory captured before anything else, two ways, both only when asked for. No memory is captured in these tests."""

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from afa.capture import check_image, from_manifest, rows
from afa.cli import app
from afa.package import load_package
from afa.report import render_sources_section

PWSH = shutil.which("pwsh") or shutil.which("powershell")
needs_pwsh = pytest.mark.skipif(not PWSH, reason="PowerShell is not installed")
SCRIPT, COLLECTOR = Path("collector/AfaMemoryCapture.ps1"), Path("collector/Invoke-AfaCollect.ps1")
SAMPLE = Path("examples/sample-case/db-02")


@needs_pwsh
def test_the_capture_against_stand_ins():
    r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", "tests/memory_capture_functions.ps1"], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0 and "FAIL" not in r.stdout and r.stdout.count("ok ") >= 13, r.stdout + r.stderr


@needs_pwsh
@pytest.mark.parametrize("args,why", [
    ("-CaptureMemory Windows", "needs -MemoryPath"), ("-CaptureMemory Windows -MemoryPath C:\\x -ComputerName a", "for the host the collector runs on"),
    ("-CaptureMemory Other -MemoryPath C:\\x", "Windows,Tool"), ("-CaptureMemory Tool -MemoryPath \\\\192.0.2.9\\x", "needs -MemoryTool"), ("-CaptureMemory Windows -MemoryPath \\\\192.0.2.9\\x", "system drive first")])
def test_a_request_that_is_not_complete_starts_nothing(tmp_path, args, why):
    r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", f"& ./{COLLECTOR} {args} -OutputPath '{tmp_path}/out'"], capture_output=True, text=True, timeout=120)
    assert r.returncode != 0 and why in re.sub(r"\s+", " ", re.sub(r"\x1b\[[0-9;]*m|\n\s*\|", "", r.stdout + r.stderr)), r.stdout + r.stderr
    assert not (tmp_path / "out").exists()


def test_off_unless_asked_and_first_when_asked():
    code = COLLECTOR.read_text(encoding="utf-8")
    assert "[ValidateSet('Windows', 'Tool')] [string]$CaptureMemory," in code                # no default
    assert code.index("$MemoryCapture = Invoke-MemoryCapture") < code.index("$res = & $CollectCore")
    core = code[code.index("$CollectCore = {"):code.index("# ---- clock offset of a target")]
    assert re.findall(r"\$?\w*MemoryCapture\w*", core) == ["$MemoryCaptureCode"] * 2      # its text, to recognize script blocks; never run there


def test_the_script_holds_nothing_it_must_not():
    raw = SCRIPT.read_bytes()
    assert raw.isascii()
    code = "\n".join(re.sub(r"(^|\s)#.*", "", x) for x in raw.decode().splitlines()).lower()
    for word in ("Invoke-WebRequest", "Invoke-RestMethod", "WebClient", "Start-BitsTransfer", "Invoke-Expression", "bcdedit", "testsigning", "Set-MpPreference", "Add-MpPreference", "sc.exe", "New-Service", "CreateService", "NtLoadDriver",
                 "DeviceIoControl", "NtSystemDebugControl", "MiniDumpWriteDump", "OpenProcess", "ReadProcessMemory", "Set-ItemProperty", "Remove-Item", "lsass"):
        if word == "lsass":
            assert code.count("lsass") == 1             # the sentence that says what a full image holds
        else:
            assert word.lower() not in code, word


def record(**kw):
    return {"way": "Tool", "state": "captured", "detail": "it ended with code 0", "contains": "whatever the tool wrote", "note": "", "order": "before anything else was collected", "place": "E:\\ir", "place_kind": "external drive",
            "started_at": "2026-05-03T00:00:00Z", "finished_at": "2026-05-03T00:10:00Z", "header": None, "drivers_added": [], "left_behind": [], "files": [{"path": "E:\\ir\\memory.img", "size": 5, "sha256": hashlib.sha256(b"image").hexdigest()}],
            "tool": {"file": "E:\\t.exe", "sha256": "AA", "expected_sha256": "AA", "signature": "Valid", "signer": "CN=Example", "command_line": "t.exe x", "exit_code": 0, "started_at": "a", "ended_at": "b"}, **kw}


def package(tmp_path, rec):
    root = tmp_path / "p"
    shutil.copytree(SAMPLE, root)
    m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    m["memory_capture"] = rec
    (root / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    return root


class TestReadBack:
    def test_it_is_in_the_report_and_in_verify(self, tmp_path):
        root = package(tmp_path, record(left_behind=["a driver that was not loaded before: x"]))
        ev, _ = load_package(root)
        page = render_sources_section(ev)
        for text in ("A memory image was captured", "E:\\ir\\memory.img", "Treat it as holding passwords", "a driver that was not loaded before: x", "AFA does not read an image"):
            assert text in page
        good, bad = tmp_path / "good.img", tmp_path / "bad.img"
        good.write_bytes(b"image")
        bad.write_bytes(b"other")
        run = CliRunner()
        r = run.invoke(app, ["verify", str(root), "--memory-image", str(good)])
        assert r.exit_code == 0 and "is the image recorded as" in r.output and "A memory image was captured" in r.output
        assert run.invoke(app, ["verify", str(root), "--memory-image", str(bad)]).exit_code == 1

    def test_a_package_without_a_capture_says_nothing(self):
        ev, m = load_package(SAMPLE)
        assert ev.memory_capture == {} and rows(from_manifest(m)) == [] and "Memory capture" not in render_sources_section(ev)

    @pytest.mark.parametrize("state", ["not available", "not started", "blocked", "failed"])
    def test_what_did_not_work_is_never_called_an_image(self, state):
        said = " ".join(t for _, t in rows(from_manifest({"memory_capture": record(state=state, files=[], tool=None)})))
        assert said.startswith("No memory image was captured") and state in said and "AFA does not read" not in said

    def test_a_failure_that_left_files_says_so(self):
        c = from_manifest({"memory_capture": record(state="failed", files=[{"path": "E:\\x", "size": 9, "sha256": "", "note": "no hash was taken: in use"}])})
        said = " ".join(t for _, t in rows(c))
        assert "left files that may hold memory" in said and "no hash was taken" in said and "Treat it as holding passwords" in said

    def test_the_operators_own_driver_is_shown_and_not_counted(self, tmp_path):
        from afa.loader import Evidence
        from afa.tools import map_attack
        c = from_manifest({"memory_capture": record(drivers_seen=["pmem (C:\\Users\\ir\\AppData\\Local\\Temp\\pmem.sys)"], tool={"started_at": "2026-05-03T00:00:00Z", "ended_at": "2026-05-03T00:09:00Z"})})
        def ids(ts, path="\\??\\C:\\Users\\ir\\AppData\\Local\\Temp\\pmem.sys"):
            e = {"event_id": 7045, "ts": ts, "channel": "System", "computer": "H", "process": "", "service_name": "pmem", "cmdline": path, "detail": "a service was installed", "user": "", "target": ""}
            r = map_attack(Evidence(host_name="H", events=[e], memory_capture=c))
            return "T1543.003" in {t["id"] for t in r["techniques"]}
        assert not ids("2026-05-03T00:01:00Z")
        from afa.sysmon import _drivers
        load = [{"event_id": 6, "ts": "2026-05-03T00:01:00Z", "image_loaded": f"C:\\Users\\ir\\AppData\\Local\\Temp\\{n}.sys", "signed": "true", "signature_status": "Expired"} for n in ("pmem", "other")]
        assert [d["image_loaded"][-9:] for d in _drivers(Evidence(host_name="H", sysmon=load, memory_capture=c))] == ["other.sys"]
        c["drivers_seen"].append("rk (C:\\Users\\Public\\rk.sys)")               # two new drivers: neither can be told to be the tool's
        assert ids("2026-05-03T00:01:00Z")
        c["drivers_seen"].pop()
        assert ids("2026-05-02T00:01:00Z") and ids("2026-05-03T00:01:00Z", "C:\\Users\\ir\\AppData\\Local\\Temp\\other.sys")      # another time, another file

    def test_a_wrong_hash_is_loud_and_hostile_text_is_text(self, tmp_path):
        rec = record(detail="<script>\x1b[2J")
        rec["tool"]["sha256"] = "BB"
        assert any("NOT the expected AA" in t for _, t in rows(from_manifest({"memory_capture": rec})))
        ev, _ = load_package(package(tmp_path, rec))
        assert "<script>" not in render_sources_section(ev) and "\x1b" not in render_sources_section(ev)

    @pytest.mark.parametrize("bad", [[], "x", {"files": [3, {"size": "x"}], "tool": 3, "header": [], "left_behind": "y"}, {"files": {"path": "p"}}])
    def test_damage_stops_nothing(self, bad, tmp_path):
        c = from_manifest({"memory_capture": bad})
        rows(c)
        (tmp_path / "f").write_bytes(b"")
        assert not check_image(c, tmp_path / "f")["ok"]
