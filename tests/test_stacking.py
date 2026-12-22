"""v2.10: frequency stacking. Rare is a lead; a small fleet and an unread listing are never clean."""

import copy
import shutil

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from afa.case_tools import case_rare_items
from afa.cli import app
from afa.correlate import open_case, resolve_packages
from afa.gui import create_app
from afa.loader import Evidence
from afa.providers import CaseOfflinePlanner
from afa.report import render_stack_html
from afa.stacking import MIN_HOSTS, level, role_of, stack

FLEET = "examples/sample-fleet"
READ = [{"source": s, "location": s, "state": "read", "count": 1} for s in
        ("services", "drivers", "scheduled tasks", "run keys", "processes")]


@pytest.fixture(scope="module")
def case():
    return open_case(FLEET)


def host(name, role=3, services=(), **kw):
    rows = [{"name": n, "path": p} for n, p in (("Spooler", "C:\\Windows\\System32\\spoolsv.exe"), *services)]
    return Evidence(host_name=name, services=rows, coverage={"sources": copy.deepcopy(READ)}, host_meta={"domain_role": role}, **kw)


def fleet(n=8, **odd):
    return {f"SRV-{i}": host(f"SRV-{i}", **(odd if i == 1 else {})) for i in range(1, n + 1)}


class TestSampleFleet:
    def test_the_planted_outlier_is_first_with_its_hosts_n_and_record(self, case):
        r = case_rare_items(case)
        top = r["items"][0]
        assert (top["kind"], top["name"], top["hosts"], top["count"], top["n"]) == ("service", "WpnHostSvc", ["APP-15"], 1, 7)
        assert top["same_file"] == ["process"] and top["evidence"][0]["file"] == "services.json"
        assert "event 7045" in top["evidence"][0]["records"][0] and "#20417" in top["evidence"][0]["records"][0]
        assert top["evidence"][0]["package"].endswith("app-15")

    def test_harmless_differences_are_leveled(self, case):
        names = {i["name"] for i in case_rare_items(case)["items"]}
        # the suffix, the patch folder, the host name, the user and the SID differ on every host
        assert not any(n.startswith(("CDPUserSvc", "WinDefend", "ExampleBackupAgent", "User_Feed", "HTTP")) for n in names)
        assert names == {"WpnHostSvc", "wpnhost.exe", "MSSQLSERVER", "sqlservr.exe", "ExampleBackupServer", "server.exe",
                         "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\PrintQueueMonitor"}

    def test_a_refused_listing_leaves_the_host_out_of_that_n_only(self, case):
        r = case_rare_items(case)
        n = {s["kind"]: next(g["n"] for g in s["groups"] if g["role"] == "server") for s in r["kinds"]}
        assert n == {"service": 7, "driver": 7, "task": 6, "autorun": 7, "process": 7}
        assert any("APP-16 (denied)" in x for x in r["notes"])

    def test_the_lone_domain_controller_is_set_apart_not_called_rare(self, case):
        r = case_rare_items(case)
        assert {"NTDS", "DNS", "Kdc"} <= {i["name"] for i in r["own_role"]}
        assert not any("DC-11" in i["hosts"] for i in r["items"])
        assert any("domain controller (1)" in x for x in r["notes"])

    def test_it_never_becomes_a_technique_or_a_compromise(self, case):
        # APP-15's one technique is the older rule for any service install, from its own 7045; the
        # hosts with rare items and no such record have none
        assert {h["host"]: h["attack_techniques"] for h in case.campaign["hosts"] if h["attack_techniques"]} == {"APP-15": 1}
        assert all("technique" not in i for i in case_rare_items(case)["items"])


class TestRules:
    def test_a_small_fleet_is_not_stacked_and_not_clean(self):
        r = stack(fleet(MIN_HOSTS - 1, services=[("Odd", "C:\\x\\odd.exe")]))
        assert not r["stacked"] and not r["items"] and not r["own_role"] and "not a clean result" in r["notes"][0]

    def test_rare_is_one_below_eight_hosts_and_two_from_eight(self):
        for n, want in ((7, 0), (8, 1)):
            f = fleet(n)
            for h in ("SRV-1", "SRV-2"):
                f[h] = host(h, services=[("Odd", "C:\\x\\odd.exe")])
            assert stack(f, "service")["count"] == want

    def test_an_identical_fleet_has_nothing_rare(self):
        r = stack(fleet())
        assert r["stacked"] and r["count"] == 0

    def test_a_usual_name_with_another_path_comes_first_and_says_what_is_usual(self):
        f = fleet()
        f["SRV-1"] = host("SRV-1", services=[("Aaa", "C:\\ProgramData\\a.exe")])
        f["SRV-3"].services = [{"name": "Spooler", "path": "C:\\Windows\\spoolsv.exe"}]
        top = stack(f, "service")["items"][0]
        assert top["hosts"] == ["SRV-3"] and top["usual"] == {"runs": "C:\\Windows\\System32\\spoolsv.exe", "count": 7}

    def test_roles_are_compared_apart(self):
        f = {**fleet(6), **{f"PC-{i}": host(f"PC-{i}", role=1, services=[("Audio", "C:\\w\\a.exe")]) for i in range(6)}}
        r = stack(f, "service")
        assert set(r["roles"]) == {"server", "workstation"} and r["count"] == 0
        assert role_of({"domain_role": 5}) == "domain controller" and role_of({"os": "Windows Server 2019"}) == "server"
        assert role_of({}) == "role not recorded"

    def test_drivers_from_an_older_collector_are_not_collected_not_clean(self):
        f = fleet()
        for ev in f.values():
            ev.coverage["sources"] = [s for s in ev.coverage["sources"] if s["source"] != "drivers"]
        r = stack(f, "driver")
        assert not r["stacked"] and len(r["kinds"][0]["left_out"]) == 8

    def test_a_rare_row_on_a_partly_read_host_is_not_counted_but_is_named(self):
        f = fleet()
        f["SRV-1"].coverage["sources"][0]["state"] = "partial"
        r = stack(f, "service")
        assert r["kinds"][0]["groups"][0]["n"] == 7 and any("SRV-1 (read only in part)" in x for x in r["notes"])

    @pytest.mark.parametrize("a, b", [
        ("\\??\\C:\\Windows\\System32\\drivers\\x.sys", "\\SystemRoot\\System32\\drivers\\x.sys"),
        ("System32\\drivers\\x.sys", "D:\\Windows\\system32\\drivers\\X.SYS"),
        ('"C:\\Users\\ann\\a.exe" -s S-1-5-21-1-2-3-1001', "C:\\Users\\bob\\a.exe -s S-1-5-21-9-8-7-500"),
        ("C:\\A\\1.2.3\\x.exe {0CCE9211-69AE-11D9-BED3-505054503030}", "C:\\A\\1.2.44-1\\x.exe 1CCE9211-69AE-11D9-BED3-505054503031"),
    ])
    def test_leveling(self, a, b):
        assert level(a) == level(b)

    def test_leveling_keeps_what_matters(self):
        assert level("C:\\Users\\Public\\a.exe") != level("C:\\Users\\ann\\a.exe")
        assert level("C:\\x\\WEB-1\\a.exe", "WEB-1") == level("C:\\x\\WEB-2\\a.exe", "WEB-2")
        assert level("C:\\x\\web-10.exe", "WEB-1") == "c:\\x\\web-10.exe"


class TestSurfaces:
    def test_cli_report_and_bad_input(self, tmp_path):
        out = tmp_path / "s.html"
        r = CliRunner().invoke(app, ["stack", "--packages", FLEET, "--out", str(out)])
        assert r.exit_code == 0 and "WpnHostSvc is on 1 of 7 servers: APP-15." in r.output
        page = out.read_text(encoding="utf-8")
        assert "http" not in page.replace("http-equiv", "") and "1 of 7 servers" in page
        assert CliRunner().invoke(app, ["stack", "--packages", FLEET, "--kind", "dll"]).exit_code == 1

    def test_html_escapes_what_a_host_wrote(self):
        page = render_stack_html(stack(fleet(services=[("<script>x</script>", "C:\\x\\<b>.exe")])))
        assert "<script>" not in page and "&lt;script&gt;" in page

    def test_questions(self, case):
        a = CaseOfflinePlanner().investigate("Which services are rare across the fleet?", case)
        assert a.tool_calls[0].name == "case_rare_items" and a.tool_calls[0].args == {"kind": "service"}
        assert "WpnHostSvc" in a.text and "not a verdict" in a.text
        assert case_rare_items(case, host="NOPE-1")["error"]

    def test_console(self):
        c = TestClient(create_app({"packages": FLEET}))
        assert c.get("/api/stack").json()["items"][0]["name"] == "WpnHostSvc" and "c_rare" in c.get("/").text
        assert TestClient(create_app({"package": f"{FLEET}/app-15"})).get("/api/stack").status_code == 404


def test_a_folder_and_its_zip_are_one_host(tmp_path):
    for h in ("app-15", "web-13"):
        shutil.copytree(f"{FLEET}/{h}", tmp_path / h)
        shutil.make_archive(str(tmp_path / h), "zip", tmp_path / h)
    shutil.make_archive(str(tmp_path / "sql-17"), "zip", f"{FLEET}/sql-17")
    assert [p.name for p in resolve_packages(tmp_path)] == ["app-15", "sql-17.zip", "web-13"]
    assert open_case(str(tmp_path)).campaign["host_count"] == 3
