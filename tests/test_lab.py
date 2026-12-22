"""The lab check (docs/lab-check.md): the checker against the sample case standing in for a lab run,
and the activity script parsed and run under PowerShell with its remoting replaced by stand-ins.
Neither is a lab run: that needs real hosts, and only the owner can do it."""

import copy
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.lab.check_lab_run import FAIL, NOT_SEEN, PASS, REVIEW, LabRun, main

CASE = Path("examples/sample-case")
SCRIPT = Path("tests/lab/Start-LabActivity.ps1")
PWSH = shutil.which("pwsh") or shutil.which("powershell")
needs_pwsh = pytest.mark.skipif(not PWSH, reason="PowerShell is not installed")


def action(kind, source, target, started, finished, ok=True):
    return {"kind": kind, "source": source, "target": target, "started": started, "finished": finished, "ok": ok, "error": ""}


# WEB-01 is the first host, and its clock runs 1h 00m 07s ahead: an action it timed at 10:30:06
# is a logon DB-02 stamped 09:30:00. PSEXESVC stands in for the lab service.
ACTIVITY = {
    "format": "afa-lab-activity/1", "runner": "WEB-01", "account": "CORP\\svc_backup", "lab_name": "PSEXESVC",
    "hosts": [{"used": "WEB-01", "computer": "WEB-01", "addresses": ["192.0.2.11"]},
              {"used": "db-02.corp.example", "computer": "DB-02", "addresses": ["192.0.2.12", "fe80::1"]},
              {"used": "dc-01", "computer": "DC-01", "addresses": ["192.0.2.13"]}],
    "actions": [action("winrm-command", "WEB-01", "db-02.corp.example", "2026-05-02T10:30:06.1234567Z", "2026-05-02T10:30:08.5Z"),
                action("service", "WEB-01", "db-02.corp.example", "2026-05-02T10:30:06.5Z", "2026-05-02T10:30:10Z"),
                action("smb-list", "db-02.corp.example", "dc-01", "2026-05-02T10:50:06Z", "2026-05-02T10:50:09Z")],
    "cleanup": [{"host": "dc-01", "removed": True, "error": ""}],
}


@pytest.fixture
def act():
    return copy.deepcopy(ACTIVITY)


@pytest.fixture
def case(tmp_path):
    shutil.copytree(CASE, tmp_path / "case")
    return tmp_path / "case"


def rewrite(pkg: Path, name: str, change):
    """Change one JSON file of a package and re-seal it, as the collector would have written it."""
    data = json.loads((pkg / name).read_text())
    data = change(data) or data
    raw = json.dumps(data).encode()
    (pkg / name).write_bytes(raw)
    m = json.loads((pkg / "manifest.json").read_text())
    next(f for f in m["files"] if f["name"] == name)["sha256"] = hashlib.sha256(raw).hexdigest().upper()
    (pkg / "manifest.json").write_text(json.dumps(m))


def lines(act, folder, status=None, text=""):
    return [t for s, t, _ in LabRun(act, folder).run().rows if status in (None, s) and text in t]


class TestChecker:
    def test_the_sample_case_passes(self, act):
        r = LabRun(act, CASE).run()
        assert r.count(FAIL) == 0, r.text(private=True)
        got = [t for s, t, _ in r.rows if s == PASS]
        for want in ("HOST-1 -> HOST-2 winrm-command: logon 4624 found by source address",
                     "HOST-1 -> HOST-2 winrm-command: AFA links the two hosts",
                     "HOST-1 -> HOST-2 service: service install, event 7045",
                     "HOST-2 -> HOST-3 smb-list: logon 4624 found", "HOST-1: clock measured, +3607.012 s, uncertainty 0.018 s",
                     "HOST-3: custody", "HOST-3: the lab task and service are gone"):
            assert any(t.startswith(want) for t in got), want
        assert r.count(REVIEW) == 3      # the sample is an intrusion: shown for reading, never a failure

    def test_an_action_with_no_matching_logon_fails(self, act):
        act["actions"] = [action("winrm-command", "WEB-01", "dc-01", "2026-05-02T10:35:16Z", "2026-05-02T10:35:18Z")]
        assert lines(act, CASE, FAIL) == ["HOST-1 -> HOST-2 winrm-command: no matching logon 4624"]

    def test_a_logon_from_the_wrong_host_or_outside_the_tolerance_fails(self, act):
        a = act["actions"][0]
        act["actions"] = [{**a, "source": "dc-01"}]
        assert "came from another source" in lines(act, CASE, FAIL)[0]
        # 100 ms outside is caught: both clocks' tolerance here is 45 ms
        act["actions"] = [{**a, "started": "2026-05-02T10:30:07.1Z"}]
        assert len(lines(act, CASE, FAIL)) == 1
        act["actions"] = [{**a, "started": "2026-05-02T10:30:07.04Z"}]
        assert not lines(act, CASE, FAIL)

    def test_one_logon_never_proves_two_actions(self, act):
        act["actions"] = [action("winrm-command", "WEB-01", "db-02.corp.example", "2026-05-02T10:30:06Z", "2026-05-02T10:30:07.03Z"),
                          action("smb-list", "WEB-01", "db-02.corp.example", "2026-05-02T10:30:07.03Z", "2026-05-02T10:30:07.2Z")]
        got = lines(act, CASE)
        assert sum("logon 4624 found" in x for x in got) == 1 and any("smb-list: the only matching logon 4624 cannot be told" in x for x in got)
        act["actions"].reverse()            # whichever comes first in the file, the record goes to the action it falls inside
        assert any("winrm-command: logon 4624 found" in x for x in lines(act, CASE, PASS))

    def test_another_account_is_not_the_lab_logon(self, act):
        act["account"] = "someone.else@corp.example"
        assert len(lines(act, CASE, FAIL, "no matching logon")) == 3
        act["account"] = "SVC_BACKUP@corp.example"
        assert not lines(act, CASE, FAIL)

    @pytest.mark.parametrize("change,why", [
        (lambda c: c.update(events=[r for r in c["events"] if r["event_id"] != 4624]), "was not collected"),
        (lambda c: next(r for r in c["events"] if r["event_id"] == 4624).update(error="Access is denied."), "could not be read"),
        (lambda c: next(r for r in c["events"] if r["event_id"] == 4624).update(
            complete=False, complete_since="2026-05-02T10:00:00Z"), "not collected that far back"),
        (lambda c: c["audit_policy"][0].update(value="0"), "is not audited there"),
    ])
    def test_not_seen_when_the_log_could_not_show_it(self, act, case, change, why):
        rewrite(case / "db-02", "events.json", lambda ev: [e for e in ev if e["event_id"] != 4624])
        assert lines(act, case, FAIL, "no matching logon")          # read in full: its absence is a failure
        rewrite(case / "db-02", "coverage.json", change)
        assert not lines(act, case, FAIL)
        assert len(lines(act, case, NOT_SEEN, why)) == 2

    def test_a_logon_that_names_no_source_is_not_seen_and_not_a_pass(self, act, case):
        def blank(ev):
            for e in ev:
                if e["event_id"] == 4624:
                    e.update(src_ip="", src_host="")
        rewrite(case / "db-02", "events.json", blank)
        assert len(lines(act, case, NOT_SEEN, "names no source")) == 2 and not lines(act, case, PASS, "winrm-command")

    def test_a_missing_service_event_fails_and_an_uncollected_task_is_not_seen(self, act, case):
        act["actions"].append({**act["actions"][1], "kind": "scheduled-task"})
        assert lines(act, case, NOT_SEEN, "scheduled task created: event 4698 was not collected, event 106 was not collected")
        rewrite(case / "db-02", "events.json", lambda ev: [e for e in ev if e.get("service_name") != "PSEXESVC"])
        assert lines(act, case, FAIL) == ["HOST-1 -> HOST-2 service: service install: no event, though the log was read (event 7045, 4697)"]

    def test_custody_clock_and_missing_packages(self, act, case):
        m = json.loads((case / "dc-01" / "manifest.json").read_text())
        m["clock"] = {"method": "none"}
        (case / "dc-01" / "manifest.json").write_text(json.dumps(m))
        assert lines(act, case, FAIL) == ["HOST-3: clock has no measured offset with an uncertainty"]
        assert lines(act, case, NOT_SEEN, "a clock was not measured")
        shutil.rmtree(case / "dc-01")
        assert lines(act, case, NOT_SEEN, "HOST-3: no package") and not lines(act, case, FAIL)
        (case / "db-02" / "events.json").write_text("[]")
        assert lines(act, case, FAIL)[0].startswith("HOST-2: custody, 14 of 15")

    def test_raw_logs(self, act, case):
        pkg = case / "db-02"
        (pkg / "evtx").mkdir()
        (pkg / "evtx" / "Security.evtx").write_bytes(b"synthetic")
        sha = hashlib.sha256(b"synthetic").hexdigest().upper()
        m = json.loads((pkg / "manifest.json").read_text())
        m["raw_logs"] = [{"channel": "Security", "name": "evtx/Security.evtx", "sha256": sha, "match": True, "error": ""}]
        m["raw_logs_staging"] = {"mode": "remote-temp", "removed": True}
        m["files"].append({"name": "evtx/Security.evtx", "sha256": sha, "raw": True})
        (pkg / "manifest.json").write_text(json.dumps(m))
        assert lines(act, case, PASS, "raw event logs, 1 of 1 verified") and len(lines(act, case, NOT_SEEN, "raw event logs")) == 2
        m["raw_logs"][0]["match"] = False
        m["raw_logs_staging"]["removed"] = False
        (pkg / "manifest.json").write_text(json.dumps(m))
        assert "staging folder was not removed" in lines(act, case, FAIL, "0 of 1 verified")[0]

    def test_the_collectors_folder_and_zip_count_once_and_two_runs_are_refused(self, act, case):
        shutil.make_archive(str(case / "db-02"), "zip", case / "db-02")
        assert not lines(act, case, FAIL) and len(lines(act, case, PASS, "custody")) == 3
        shutil.copytree(case / "db-02", case / "db-02-again")
        assert lines(act, case, FAIL, "2 packages in the folder")

    def test_failed_actions_empty_runs_and_leftovers(self, act, tmp_path):
        act["actions"][0]["ok"] = False
        act["cleanup"][0]["removed"] = False
        assert lines(act, CASE, NOT_SEEN, "the action itself failed")
        assert lines(act, CASE, FAIL) == ["HOST-3: the lab task and service are not confirmed gone"]
        act["actions"] = []
        assert lines(act, CASE, FAIL, "no action") and lines(act, tmp_path, FAIL, "none found")

    def test_the_summary_can_be_shared_and_the_exit_code_tells(self, act, case, tmp_path, capsys):
        f, out = tmp_path / "a.json", tmp_path / "s.txt"
        for broken in (False, True):
            if broken:      # error texts and evidence are where names would slip through
                act["actions"][0].update(ok=False, error="cannot reach DB-02 at 192.0.2.12 as CORP\\svc_backup")
                act["actions"][2]["source"] = "WEB-01"
                act["actions"][1]["kind"] = "WEB-01"
                act["cleanup"][0].update(removed=False, error="DC-01 refused svc_backup")
                (case / "db-02" / "events.json").write_text("[]")
            f.write_text("\ufeff" + json.dumps(act), encoding="utf-8")
            assert main([str(f), str(case), "--summary", str(out)]) == int(broken)
            screen, text = capsys.readouterr().out, out.read_text()
            assert "HOST-1 = web-01" in screen and "HOST-2" in text and " PASS, " in text
            low = text.lower()
            for secret in ("web-01", "db-02", "dc-01", "svc_backup", "corp", "t.nelson", "ops-ws", "ir-2026", "psexesvc"):
                assert secret not in low, secret
            assert not re.search(r"\d+\.\d+\.\d+\.\d+|[A-Za-z]:\\", text)


# Remoting and the network cmdlets as stand-ins: functions win over cmdlets of the same name.
MOCK = r"""
$env:COMPUTERNAME = 'LAB-A'; function global:Start-Sleep { }; $global:calls = @()
function global:Get-NetIPAddress { [pscustomobject]@{ IPAddress = '192.0.2.10' } }
function global:New-PSDrive { } ; function global:Remove-PSDrive { } ; function global:Get-ChildItem { 'x' }
function global:Invoke-Command { param($ComputerName, $Credential, $ScriptBlock, $ArgumentList, $ErrorAction)
  $what = switch -Regex ("$ScriptBlock") { 'whoami = ' { 'about'; break } 'listed with Stop' { 'remove'; break } 'Register-Sched' { 'task'; break }
                                           'New-Service' { 'service'; break } 'New-PSDrive' { 'smb'; break } 'using:to' { 'hop'; break } default { '?' } }
  $global:calls += "$what $ComputerName"
  if ($what -eq 'about') { return [pscustomobject]@{ computer = $ComputerName; whoami = 'x'; addresses = @('192.0.2.20') } }
  if ($what -eq 'service') { throw 'made to fail' }
  if ($what -eq 'remove') { return $true } }
$cred = [pscredential]::new('LAB\tester', (ConvertTo-SecureString 'not-a-real-password' -AsPlainText -Force))
"""


def pwsh(code):
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", code], capture_output=True, text=True, timeout=120)


@needs_pwsh
class TestActivityScript:
    def test_it_parses(self):
        r = pwsh(f"$e=$null; [void][Management.Automation.Language.Parser]::ParseFile((Resolve-Path '{SCRIPT}'),[ref]$null,[ref]$e); $e.Count; $e")
        assert r.stdout.strip() == "0", r.stdout + r.stderr

    @pytest.mark.parametrize("args", ["-ComputerName LAB-B -Credential $cred", "-ComputerName LAB-B -Credential $cred -CleanupOnly",
                                      "-ConfirmLab", "-ComputerName lab-a.example,LAB-B -Credential $cred -ConfirmLab"])
    def test_it_does_nothing_unless_confirmed_and_complete(self, tmp_path, args):
        out = tmp_path / "a.json"
        r = pwsh(f"{MOCK}; & './{SCRIPT}' {args} -OutputPath '{out}'; \"exit=$LASTEXITCODE calls=$($global:calls.Count)\"")
        assert "exit=2 calls=0" in r.stdout and "Nothing was done" in r.stdout + r.stderr, r.stdout + r.stderr
        assert not out.exists()

    def test_it_records_each_action_and_always_cleans_up(self, tmp_path):
        out = tmp_path / "a.json"
        r = pwsh(f"{MOCK}; & './{SCRIPT}' -ComputerName LAB-B,LAB-C -Credential $cred -ConfirmLab -OutputPath '{out}'; "
                 "\"exit=$LASTEXITCODE\"; $global:calls -join '|'")
        assert "exit=1" in r.stdout, r.stdout + r.stderr          # a failed action is not a clean run
        per = "about {0}|task {0}|service {0}"
        assert "|".join([per.format("LAB-B"), per.format("LAB-C"), "hop LAB-B|smb LAB-B|remove LAB-B|remove LAB-C"]) in r.stdout
        raw = out.read_bytes()
        d = json.loads(raw)                                        # no byte order mark
        assert b"not-a-real-password" not in raw and d["account"] == "LAB\\tester" and d["runner"] == "LAB-A"
        assert [(a["kind"], a["source"], a["target"], a["ok"]) for a in d["actions"]] == [
            (k, "LAB-A", t, k != "service") for t in ("LAB-B", "LAB-C")
            for k in ("winrm-command", "smb-list", "scheduled-task", "service")] + [
            ("winrm-command", "LAB-B", "LAB-C", True), ("smb-list", "LAB-B", "LAB-C", True)]
        assert all(re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:.]+Z", a["started"]) for a in d["actions"])
        assert [h["computer"] for h in d["hosts"]] == ["LAB-A", "LAB-B", "LAB-C"] and all(c["removed"] for c in d["cleanup"])

    def test_a_refused_task_query_is_never_read_as_gone(self):
        code = SCRIPT.read_text()
        block = code[code.index("$RemoveLab = {"):code.index("$MakeTask = {")]
        r = pwsh("function Get-ScheduledTask { [CmdletBinding()] param($TaskName) Write-Error 'Access is denied' -ErrorAction $ErrorActionPreference }\n"
                 f"function Get-CimInstance {{ [CmdletBinding()] param($Class, $Filter) }}\n{block}\ntry {{ & $RemoveLab X Y }} catch {{ 'refused' }}")
        assert "refused" in r.stdout and "True" not in r.stdout

    def test_cleanup_only_touches_nothing_else(self, tmp_path):
        out = tmp_path / "a.json"
        r = pwsh(f"{MOCK}; & './{SCRIPT}' -ComputerName LAB-B -Credential $cred -ConfirmLab -CleanupOnly -OutputPath '{out}'; "
                 "\"exit=$LASTEXITCODE\"; $global:calls -join '|'")
        assert "exit=0\nremove LAB-B" in r.stdout.replace("\r", "") and not out.exists()


def test_the_script_holds_nothing_it_must_not():
    assert SCRIPT.read_bytes().isascii()      # Windows PowerShell 5.1 reads a file without a BOM as ANSI
    code = SCRIPT.read_text().split("#>", 1)[1]
    code = "\n".join(re.sub(r"(^|\s)#.*", "", x) for x in code.splitlines())
    for word in ("Invoke-WebRequest", "Invoke-RestMethod", "WebClient", "Start-BitsTransfer", "Clear-EventLog", "wevtutil", "auditpol",
                 "GetNetworkCredential", "ConvertFrom-SecureString", "Export-Clixml", "CredSSP", "TrustedHosts", "Start-Service",
                 "Start-ScheduledTask", "New-ScheduledTaskTrigger", "-Persist"):
        assert word.lower() not in code.lower(), word


def test_the_guide_uses_parameters_that_exist():
    guide = Path("docs/lab-check.md").read_text(encoding="utf-8")
    assert "\u2014" not in guide
    for name, path in (("Invoke-AfaCollect.ps1", "collector/Invoke-AfaCollect.ps1"), ("Start-LabActivity.ps1", SCRIPT)):
        src = Path(path).read_text(encoding="utf-8")
        have = set(re.findall(r"\$(\w+)", src[src.index("param("):][:1600]))
        calls = [m for m in re.findall(rf"^\s*\.\\\S*{re.escape(name)}(.*)$", guide, re.M)]
        used = {p for c in calls for p in re.findall(r"\s-(\w+)", c)}
        assert calls and used <= have, used - have
