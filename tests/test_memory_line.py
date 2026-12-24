"""The Memory page's box: the line it writes, and the lines it must never write."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from afa import engagement as eng
from afa.gui import create_app
from afa.memory_line import memory_lines

CASE = "examples/sample-case"
SWITCHES = Path("collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8-sig").split("[CmdletBinding()]")[1].split("\n)\n")[0]


def _m(**kw):
    host = {"computer": "WEB-01", "domain": "corp.example", "domain_joined": True, "domain_role": 3, **kw.pop("host", {})}
    return {"case_id": "IR-2026-014", "profile": "quick", "host": host, "collection": {"parameters": {"days": 14}}, **kw}


class TestLines:
    def test_each_choice_has_its_switches(self):
        lines = memory_lines("WEB-01", _m())["lines"]
        assert lines["map"]["network"] == (".\\collector\\Invoke-AfaCollect.ps1 -ComputerName 'WEB-01.corp.example' -CaseId 'IR-2026-014' -Days 14 "
                                           "-LiveMemorySeconds 120 -Credential (Get-Credential)")
        assert lines["read"]["local"] == ("powershell -ExecutionPolicy Bypass -File .\\collector\\Invoke-AfaCollect.ps1 -CaseId IR-2026-014 -Days 14 "
                                          "-LiveMemorySeconds 120 -ProcessMemorySeconds 300")
        assert "-NoLsassRead" in lines["read_not_lsass"]["network"] and "-NoLsassRead" not in lines["read"]["network"]
        assert all("-ProcessMemorySeconds" not in x for x in lines["map"].values())

    def test_the_collector_knows_every_switch(self):
        for by_place in memory_lines("WEB-01", _m(profile="full"))["lines"].values():
            for line in by_place.values():
                for name in re.findall(r" -([A-Z][A-Za-z]+)", line.split("Invoke-AfaCollect.ps1")[1].replace("(Get-Credential)", "")):
                    assert re.search(rf"\${name}\b|Alias\('{name}'\)", SWITCHES), name

    def test_powershell_reads_each_line_as_one_call_of_the_collector(self):
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if not shell:
            pytest.skip("no PowerShell here")
        for by_place in memory_lines("WEB-01", _m())["lines"].values():
            for line in by_place.values():
                script = ("$e = $null; $a = [System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$null, [ref]$e); "
                          "\"$($e.Count) $(@($a.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() }) -join ',')\"")
                got = subprocess.run([shell, "-NoProfile", "-Command", script], input=line, capture_output=True, text=True, timeout=60, check=False).stdout.strip()
                assert got in ("0 .\\collector\\Invoke-AfaCollect.ps1,Get-Credential", "0 powershell"), got

    @pytest.mark.parametrize("bad", ["web01'; calc #", "web01;calc", "$(calc)", "web 01", "-Credential", "web01\ncalc", "web`01", "web\u2019; calc", "", "web,01", "w\u0435b01", "web01-"])
    def test_a_name_that_is_no_name_gives_no_line(self, bad):
        r = memory_lines(bad, _m(host={"domain_joined": False}))
        assert r["lines"] == {} and "no line" in r["why_not"]

    @pytest.mark.parametrize("bad", ["corp.example; calc", "corp.example'", "$(x).y"])
    def test_nor_does_such_a_domain(self, bad):
        assert memory_lines("WEB-01", _m(host={"domain": bad}))["lines"] == {}

    @pytest.mark.parametrize("bad", ["IR'; calc", "$(calc)", "a b", "-Sweep", "x\u2019y", "", None, "IR-1\n"])
    def test_such_a_case_id_is_left_out_and_said(self, bad):
        r = memory_lines("WEB-01", _m(case_id=bad))
        assert all("-CaseId" not in x and "calc" not in x for p in r["lines"].values() for x in p.values())
        assert any("-CaseId" in n for n in r["notes"])

    @pytest.mark.parametrize("days", ["7; calc", True, 0, 9999, None, 7.5, [7]])
    def test_a_strange_number_of_days_is_left_out(self, days):
        r = memory_lines("WEB-01", _m(collection={"parameters": {"days": days}}))
        assert all("-Days" not in x and "calc" not in x for p in r["lines"].values() for x in p.values())

    def test_a_package_that_says_nothing_or_nonsense_does_not_break_it(self):
        for m in (None, {}, [], {"host": [], "collection": "x", "case_id": {}}, {"host": {"domain": ["a"]}, "collection": {"parameters": []}}):
            assert memory_lines("WEB-01", m)["lines"]["map"]["network"].split()[2] == "'WEB-01'"

    def test_a_host_outside_a_domain_goes_by_its_own_name(self):
        assert "'WEB-01' " in memory_lines("WEB-01", _m(host={"domain_joined": False, "domain": "work.group"}))["lines"]["map"]["network"]

    @pytest.mark.parametrize("said", ["yes", "unsure", "not asked"])
    def test_no_line_for_what_must_not_be_touched(self, said):
        r = memory_lines("WEB-01", _m(), said)
        assert r["lines"] == {} and "no line" in r["why_not"]

    def test_a_domain_controller_is_named_as_one(self):
        assert any("domain controller" in n for n in memory_lines("DC-01", _m(host={"domain_role": 5}))["notes"])
        assert not any("domain controller" in n for n in memory_lines("WEB-01", _m())["notes"])


class TestConsole:
    def test_every_host_of_a_case_has_its_own_line(self):
        c = TestClient(create_app({"packages": CASE}))
        for h in ("WEB-01", "DB-02", "DC-01"):
            r = c.get(f"/api/host/{h}").json()["collect_memory"]
            assert f"-ComputerName '{h}.corp.example'" in r["lines"]["read"]["network"]
            assert len(r["before"]) == (2 if h == "WEB-01" else 0)
        assert c.get("/api/case").json()["collect_memory"]["host"] == "WEB-01"

    def test_one_package_has_it_too(self):
        r = TestClient(create_app({"package": "examples/sample-collection"})).get("/api/case").json()["collect_memory"]
        assert r["host"] == "WEB-03" and r["lines"]["map"]["local"]

    def test_the_engagement_decides_and_its_answer_is_read_each_time(self, tmp_path):
        folder = tmp_path / "e"
        eng.start(folder, "IR-2026-045", "Example Corp")
        c = TestClient(create_app({"packages": CASE, "engagement": folder}))
        get = lambda h: c.get(f"/api/host/{h}").json()["collect_memory"]
        assert not get("DB-02")["lines"] and "Nobody has asked" in get("DB-02")["why_not"]
        eng.answer(folder, {"exclude": "db-02"})
        assert not get("DB-02")["lines"] and "never be touched" in get("DB-02")["why_not"] and get("WEB-01")["lines"]
        eng.answer(folder, {"exclude": "none"})
        assert get("DB-02")["lines"]

    def test_the_console_still_has_no_way_to_start_a_collection(self):
        posts = [r.path for r in create_app({"packages": CASE}).routes if "POST" in (getattr(r, "methods", None) or ())]
        assert posts == ["/api/ask"]
