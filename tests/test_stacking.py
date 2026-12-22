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
        assert {"NTDS", "DNS", "Kdc"} <= {i["name"] for i in r["apart"]}
        assert not any("DC-11" in i["hosts"] for i in r["items"])
        assert any("1 domain controller (it takes" in x for x in r["notes"])

    def test_it_never_becomes_a_technique_or_a_compromise(self, case):
        # APP-15's one technique is the older rule for any service install, from its own 7045; the
        # hosts with rare items and no such record have none
        assert {h["host"]: h["attack_techniques"] for h in case.campaign["hosts"] if h["attack_techniques"]} == {"APP-15": 1}
        assert all("technique" not in i for i in case_rare_items(case)["items"])


class TestRules:
    def test_a_small_fleet_is_not_stacked_and_not_clean(self):
        r = stack(fleet(MIN_HOSTS - 1, services=[("Odd", "C:\\x\\odd.exe")]))
        assert not r["stacked"] and not r["items"] and not r["apart"] and "not a clean result" in r["notes"][0]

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
        ("System32\\drivers\\x.sys", "C:\\Windows\\system32\\drivers\\X.SYS"),
        ('"C:\\Users\\ann\\a.exe" -s S-1-5-21-1-2-3-1001', "C:\\Users\\bob\\a.exe -s S-1-5-21-9-8-7-500"),
        ("C:\\A\\1.2.3\\x.exe {0CCE9211-69AE-11D9-BED3-505054503030}", "C:\\A\\1.2.44-1\\x.exe 1CCE9211-69AE-11D9-BED3-505054503031"),
    ])
    def test_leveling(self, a, b):
        assert level(a) == level(b)

    def test_leveling_keeps_what_matters(self):
        assert level("C:\\Users\\Public\\a.exe") != level("C:\\Users\\ann\\a.exe")
        assert level("C:\\x\\WEB-1\\a.exe", "WEB-1") == level("C:\\x\\WEB-2\\a.exe", "WEB-2")
        assert level("C:\\x\\web-10.exe", "WEB-1") == "c:\\x\\web-10.exe"


class TestReviewCases:
    EVIL = ("Evil", "C:\\ProgramData\\evil.exe")

    def test_an_address_in_a_command_is_never_leveled_as_a_version(self):
        f = fleet()
        for i, h in enumerate(f):
            f[h].tasks = [{"path": "\\", "name": "Agent", "action": f"C:\\Agent\\a.exe -server {'203.0.113.45' if i == 0 else '192.0.2.5'}"}]
        r = stack(f, "task")
        assert [i["hosts"] for i in r["items"]] == [["SRV-1"]] and r["items"][0]["usual"]["count"] == 7
        assert level("\\\\192.0.2.5\\s\\a.exe") != level("\\\\192.0.2.6\\s\\a.exe")

    def test_windows_on_another_drive_is_not_windows(self):
        assert level("D:\\Windows\\a.exe") != level("C:\\Windows\\a.exe")

    def test_the_quiet_answer_says_only_what_was_compared(self):
        f = fleet(6)
        for h in ("SRV-1", "SRV-2"):
            f[h] = host(h, services=[self.EVIL])
        assert "something on two of them is not listed" in stack(f, "service")["quiet"]
        f = fleet(services=[self.EVIL])
        assert stack(f, host="SRV-2")["quiet"].startswith("Nothing on SRV-2 is rare")
        f["SRV-1"].coverage["sources"][0]["state"] = "partial"
        r = stack(f, "service", "SRV-1")
        assert "was not compared" in r["quiet"] and [i["name"] for i in r["apart"]] == ["Evil"]

    def test_what_only_uncounted_hosts_have_is_always_listed_apart(self):
        f = {**fleet(), "DC": host("DC", 5, [self.EVIL]), "PC": host("PC", 1, [self.EVIL])}
        r = stack(f, "service")
        assert not r["items"] and r["apart"][0]["hosts"] == ["DC", "PC"]
        f["SRV-1"] = host("SRV-1", services=[self.EVIL])
        assert stack(f, host="DC")["items"][0]["also_on"][0]["host"] == "DC"

    def test_an_incomplete_listing_is_not_called_another_role(self):
        f = fleet()
        f["SRV-1"], f["SRV-2"] = host("SRV-1", services=[self.EVIL]), host("SRV-2", services=[self.EVIL])
        f["SRV-2"].coverage["sources"][0]["state"] = "partial"
        r = stack(f, "service")["items"][0]
        assert r["hosts"] == ["SRV-1"] and "SRV-2 (read only in part)" in r["statement"]

    def test_a_process_without_a_path_is_read_from_its_command_line(self):
        f = fleet()
        for ev in f.values():
            ev.processes = [{"name": "a.exe", "path": "C:\\w\\a.exe"}, {"name": "b.exe", "path": "C:\\w\\b.exe"}]
        f["SRV-3"].processes += [{"name": "evil.exe", "path": None, "cmdline": '"C:\\Users\\Public\\evil.exe" -c'}, {"name": "System", "path": ""}]
        r = stack(f, "process")
        assert r["items"][0]["hosts"] == ["SRV-3"] and any("SRV-3 (1)" in n for n in r["notes"])
        f["SRV-4"].processes = [{"name": "x", "path": ""}] * 3
        assert {"host": "SRV-4", "reason": "most rows have no path"} in stack(f, "process")["kinds"][0]["left_out"]

    def test_a_missing_listing_is_not_blamed_on_the_role(self):
        f = fleet()
        for i, ev in enumerate(f.values()):
            if i > 1:
                ev.coverage["sources"] = [s for s in ev.coverage["sources"] if s["source"] != "drivers"]
        n = stack(f)["notes"]
        assert any(x.startswith("driver: only 2 of 8 servers") for x in n) and not any("their role" in x for x in n)

    def test_a_host_named_like_a_word(self):
        f = fleet(7)
        for name in ("BACKUP", "WINDOWS", "USERS"):
            f[name] = host(name)
        for ev in f.values():
            ev.services.append({"name": "Backup", "path": f"C:\\Program Files\\Backup\\b.exe --node {ev.host}"})
            ev.services.append({"name": "Vss", "path": "C:\\Program Files\\Backup\\Users\\v.exe"})
        assert stack(f, "service")["count"] == 0

    def test_hosts_without_a_role_read_as_words(self):
        f = fleet(services=[self.EVIL])
        for ev in f.values():
            ev.host_meta = {}
        assert "1 of 8 hosts of unrecorded role: SRV-1." in stack(f)["items"][0]["statement"]

    def test_a_large_fleet_is_quick(self):
        import time
        f = {f"H{i}": host(f"H{i}", services=[(f"s{i}-{k}", f"C:\\p\\{i}\\{k}.exe") for k in range(400)]) for i in range(60)}
        t = time.monotonic()
        assert stack(f, "service")["count"] == 24000 and time.monotonic() - t < 20

    @pytest.mark.parametrize("q", ["Any unusual logons between hosts?", "Did anything unusual inject into lsass?", "unusual techniques ATT&CK",
                                   "What stacks up on the timeline?", "Is the clock on web-01 an outlier?", "When did the unusual activity start?"])
    def test_other_questions_keep_their_tools(self, case, q):
        assert CaseOfflinePlanner().investigate(q, case).tool_calls[0].name != "case_rare_items"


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


def test_a_changed_folder_does_not_hide_its_intact_zip(tmp_path):
    shutil.copytree(f"{FLEET}/app-15", tmp_path / "app-15")
    shutil.make_archive(str(tmp_path / "app-15"), "zip", tmp_path / "app-15")
    with open(tmp_path / "app-15" / "services.json", "a") as fh:
        fh.write(" ")
    c = open_case(str(tmp_path)).campaign
    assert [h["package"][-10:] for h in c["hosts"]] == ["app-15.zip"] and len(c["rejected"]) == 1
    (tmp_path / "app-15" / "manifest.json").write_text("{}")       # not the same package: both are read
    assert len(resolve_packages(tmp_path)) == 2


def test_a_quiet_fleet_names_no_entry_host():
    page = TestClient(create_app({"packages": FLEET})).get("/").text
    assert 'c.hosts.some(h=>h.compromised)&&c.entry_host' in page and "CAMP.entry_host&&h.compromised" in page
