"""v2.13: reading process memory. What each check found, as findings and leads; never the memory itself."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from afa.loader import Evidence
from afa.procmem import process_memory
from afa.tools import map_attack

PWSH = shutil.which("pwsh") or shutil.which("powershell")
SCRIPT = Path("collector/AfaProcessMemory.ps1").read_text(encoding="utf-8")
COLLECTOR = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8")


class TestTheCollector:
    def test_it_can_only_ask_and_read(self):
        code = "\n".join(x.split("#")[0] for x in SCRIPT.splitlines())
        opened = re.findall(r"::Open(Process|Thread)\(\[uint32\](0x[0-9a-fA-F]+)", code)
        assert sorted(set(opened)) == [("Process", "0x1000"), ("Process", "0x410"), ("Thread", "0x40")]
        assert len(opened) == len(re.findall(r"::Open(?:Process|Thread)\(", code))
        assert set(re.findall(r"n = '(\w+)'; r = ", code)) == {
            "OpenProcess", "OpenThread", "CloseHandle", "VirtualQueryEx", "ReadProcessMemory", "QueryFullProcessImageNameW", "GetMappedFileNameW",
            "QueryWorkingSetEx", "NtQueryInformationThread", "NtQueryInformationProcess"}
        assert "Add-Type" not in code and code.count("::ReadProcessMemory(") == 1      # one place reads, so every read is counted

    def test_off_unless_asked_and_only_beside_the_live_tier(self):
        assert "[int]$ProcessMemorySeconds = 0" in COLLECTOR and "if ($ProcessMemorySeconds -le 0) { Add-Source 'process memory' 'running processes' 'skipped'" in COLLECTOR
        assert "$ProcessMemorySeconds -gt 0 -and $LiveMemorySeconds -le 0) { throw" in COLLECTOR
        assert '`n$ProcessMemoryCode"' in COLLECTOR and "process_memory_sha256" in COLLECTOR and "process_memory_seconds = $ProcessMemorySeconds" in COLLECTOR

    @pytest.mark.skipif(not PWSH, reason="PowerShell is not installed")
    def test_against_a_stand_in_for_windows(self, tmp_path):
        out = tmp_path / "pm.json"
        r = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-File", "tests/process_memory_functions.ps1", "-OutFile", str(out)], capture_output=True, text=True, timeout=240)
        assert r.returncode == 0 and "FAIL" not in r.stdout, f"{r.stdout}\n{r.stderr}"
        # what the collector writes is what the analyzer reads
        ev = Evidence(host_name="H", process_memory=json.loads(out.read_text(encoding="utf-8-sig")))
        items = process_memory(ev)["items"]
        assert [(i["pid"], i["technique"]) for i in items if i["level"] == "finding"] == [(13, "T1055.012")]
        assert [t["id"] for t in map_attack(ev)["techniques"]] == ["T1055.012"]
        assert not [i for i in items if i["pid"] in (10, 16)]
