"""v2.11 item 4: an existing Volatility 3 run, read offline. Rows follow the plugins' own columns."""

import json

import pytest
from typer.testing import CliRunner

from afa import memory
from afa.cli import app
from afa.loader import Evidence
from afa.providers import OfflinePlanner
from afa.tools import map_attack

PKG = "examples/sample-case/db-02"


def malfind(pid=5210, name="svchost.exe", mz=False, start=0x1A0000):
    return {"__children": [], "PID": pid, "Process": name, "Start VPN": start, "End VPN": start + 0xFFF, "Tag": "VadS",
            "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 1, "PrivateMemory": 1, "File output": "Disabled",
            "Notes": "MZ header" if mz else None, "Hexdump": "4d 5a 90 00" if mz else "00 00 11 22", "Disasm": "\"\""}


def ldr(pid=5210, name="svchost.exe", listed=False, base=0x7FF000000, path="\\Users\\Public\\x.dll"):
    return {"__children": [], "Pid": pid, "Process": name, "Base": base, "InLoad": listed, "InInit": listed, "InMem": listed, "MappedPath": path}


def net(addr="203.0.113.45", pid=5210, owner="svchost.exe"):
    return {"__children": [], "Offset": 1, "Proto": "TCPv4", "LocalAddr": "192.0.2.12", "LocalPort": 50112, "ForeignAddr": addr,
            "ForeignPort": 443, "State": "ESTABLISHED", "PID": pid, "Owner": owner, "Created": "2026-05-02T09:31:05+00:00"}


def run(tmp_path, processes=(), sysmon=(), **plugins):
    for name, rows in plugins.items():
        (tmp_path / f"{name}.json").write_text("\n" + json.dumps(rows, indent=2) + "\n")
    return Evidence(host_name="H", processes=list(processes), sysmon=list(sysmon), memory=memory.load([tmp_path]))


def levels(ev):
    return [(i["kind"], i["level"]) for i in memory.memory_analysis(ev)["items"]]


def test_executable_memory_alone_is_a_lead_and_maps_to_nothing(tmp_path):
    ev = run(tmp_path, malfind=[malfind(), malfind(mz=True, pid=8, name="b.exe")], ldrmodules=[ldr(listed=True)], netscan=[])
    assert levels(ev) == [("injected code", "lead")] * 2
    assert "T1055" not in {t["id"] for t in map_attack(ev)["techniques"]}
    assert ".NET" in memory.memory_analysis(ev)["items"][0]["caveat"]


def test_a_program_in_private_memory_with_a_second_sign_is_a_finding(tmp_path):
    ev = run(tmp_path, malfind=[malfind(mz=True)], ldrmodules=[ldr()], netscan=[net()])
    r = memory.memory_analysis(ev)
    top = r["items"][0]
    assert (top["level"], top["technique"], top["pid"]) == ("finding", "T1055", 5210) and "malfind.json row 1" in top["evidence"][0]
    assert "ldrmodules.json row 1" in top["support"][0]
    t = next(t for t in map_attack(ev)["techniques"] if t["id"] == "T1055")
    assert "malfind.json row 1" in t["evidence"][0]
    assert [(c["remote"], c["in_package"]) for c in r["connections"]] == [("203.0.113.45:443", False)]


def test_the_same_region_seen_by_two_plugins_is_one_sign(tmp_path):
    ev = run(tmp_path, malfind=[malfind(mz=True)], ldrmodules=[ldr(base=0x1A0000, path=None)])
    assert ("injected code", "lead") in levels(ev) and ("injected code", "finding") not in levels(ev)


def test_sysmon_counts_only_for_the_same_process(tmp_path):
    s = {"event_id": 8, "target_pid": "5210", "target_image": "C:\\Windows\\System32\\svchost.exe", "detail": "CreateRemoteThread"}
    assert ("injected code", "finding") in levels(run(tmp_path, malfind=[malfind(mz=True)], sysmon=[s]))
    # the number was used again by another program: not the same process
    assert ("injected code", "finding") not in levels(run(tmp_path, malfind=[malfind(mz=True, name="other.exe")], sysmon=[s]))


def test_ran_and_found_nothing_is_not_the_same_as_not_given(tmp_path):
    r = memory.memory_analysis(run(tmp_path, malfind=[]))
    assert r["present"] and not r["items"] and "Not given: ldrmodules, netscan" in r["note"]
    r = memory.memory_analysis(Evidence(host_name="H"))
    assert not r["present"] and "not a clean result" in r["note"]


def test_files_that_cannot_be_used_are_named(tmp_path):
    (tmp_path / "malfind.json").write_text("")
    (tmp_path / "a.json").write_text("[]")
    (tmp_path / "pslist.json").write_text('[{"PID": 4, "PPID": 0}]')
    (tmp_path / "b.json").write_text("not json")
    f = {x["name"]: x["error"] for x in memory.load([tmp_path])["files"]}
    assert "empty" in f["malfind.json"] and "does not say which plugin" in f["a.json"]
    assert "not the output of" in f["pslist.json"] and "could not be read" in f["b.json"]
    with pytest.raises(FileNotFoundError):
        memory.load([tmp_path / "none.json"])


def test_powershell_utf16_and_jsonl(tmp_path):
    (tmp_path / "x.json").write_bytes(json.dumps([malfind()]).encode("utf-16"))
    (tmp_path / "y.jsonl").write_text(json.dumps(net()) + "\n" + json.dumps(net("198.51.100.7")) + "\n")
    rows = memory.load([tmp_path])["rows"]
    assert len(rows["malfind"]) == 1 and [r["_at"] for r in rows["netscan"]] == ["y.jsonl row 1", "y.jsonl row 2"]


def test_the_host_is_the_operators_word(tmp_path):
    r = memory.memory_analysis(run(tmp_path, processes=[{"pid": 5210, "name": "svchost.exe"}], malfind=[malfind(), malfind(pid=1)]))
    assert r["same_host"]["in_both"] == 1 and "operator's statement" in r["same_host"]["text"]
    assert "None agree" in memory.memory_analysis(run(tmp_path, malfind=[malfind()]))["same_host"]["text"]


def test_listeners_and_inside_addresses_are_not_outside_connections(tmp_path):
    ev = run(tmp_path, netscan=[net("*"), net("0.0.0.0"), net("10.0.0.4"), net("::"), net(None)])
    assert memory.memory_analysis(ev)["connections"] == []


def test_cli_and_questions(tmp_path):
    ev = run(tmp_path, malfind=[malfind(mz=True)], ldrmodules=[ldr()])
    assert OfflinePlanner().investigate("What did malfind find?", ev).tool_calls[0].name == "memory_analysis"
    reg = tmp_path / "reg" / "register.jsonl"
    r = CliRunner().invoke(app, ["memory", "--package", PKG, "--vol", str(tmp_path), "--register", str(reg)])
    assert r.exit_code == 0 and "2 file(s) recorded" in r.output and "malfind.json" in r.output and len(reg.read_text().splitlines()) == 2
    assert CliRunner().invoke(app, ["memory", "--package", PKG, "--vol", "nope"]).exit_code == 1
