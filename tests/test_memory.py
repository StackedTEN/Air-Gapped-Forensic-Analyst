"""v2.11 item 4: an existing Volatility 3 run, read offline. Rows follow the plugins' own columns."""

import json

import pytest
from typer.testing import CliRunner

from afa import memory
from afa.cli import app
from afa.loader import Evidence
from afa.package import load_package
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


def test_what_the_kernel_hides(tmp_path):
    def ps(pid, name, listed=True, ended=""):
        return {"__children": [], "Offset(Virtual)": 1, "Name": name, "PID": pid, "pslist": listed, "psscan": True, "thrdscan": True, "csrss": listed, "Exit Time": ended}
    drv = {"__children": [], "Offset": 4096, "Known Exception": False, "Driver Name": "\\Driver\\odd", "Service Key": "odd", "Alternative Name": None}
    cb = {"__children": [], "Type": "PspCreateProcessNotifyRoutine", "Callback": 4096, "Module": "tcpip", "Symbol": None, "Detail": None}
    sys = {"__children": [], "Index": 0, "Address": 4096, "Module": "ntoskrnl", "Symbol": "NtOpenProcess"}
    clean = memory.memory_analysis(run(tmp_path, psxview=[ps(4, "System"), ps(9, "old.exe", False, "2026-05-02 09:00:00")], drivermodule=[{**drv, "Known Exception": True}], callbacks=[cb], ssdt=[sys, {**sys, "Index": 1, "Module": "win32k"}]))
    assert not clean["items"] and clean["ended"][0]["process"] == "old.exe" and all(w in clean["quiet"] for w in ("psxview ran", "drivermodule ran", "callbacks ran", "ssdt ran"))
    for f in tmp_path.iterdir():
        f.unlink()
    ev = run(tmp_path, psxview=[ps(66, "ghost.exe", False)], drivermodule=[drv], callbacks=[{**cb, "Module": None}], ssdt=[{**sys, "Module": "odd"}])
    r = memory.memory_analysis(ev)
    assert sorted(i["kind"] for i in r["items"]) == ["driver without a module", "hidden process", "kernel hook", "kernel hook"] and {i["level"] for i in r["items"]} == {"lead"}
    assert not map_attack(ev)["techniques"] and " ran and lists" not in r["quiet"] and "Not given, or not usable: malfind, ldrmodules, netscan" in r["note"]


def test_a_gap_in_the_system_calls_and_rows_that_are_not_clear(tmp_path):
    calls = [{"Index": n, "Address": 1, "Module": "ntoskrnl", "Symbol": None} for n in (0, 1, 3)]
    ps = {"Name": "g.exe", "PID": 5, "pslist": False, "psscan": False, "thrdscan": False, "csrss": True, "Exit Time": ""}
    r = memory.memory_analysis(run(tmp_path, ssdt=calls, psxview=[ps]))
    assert sorted(i["kind"] for i in r["items"]) == ["hidden process", "kernel hook"] and "numbers 2" in str(r["items"]) and "ssdt ran and lists" not in r["quiet"]
    r = memory.memory_analysis(run(tmp_path, ssdt=[], psxview=[{**ps, "pslist": None}]))
    assert "psxview ran and lists" not in r["quiet"] and "1 psxview row(s)" in r["note"]


def test_one_hook_does_not_silence_or_speak_for_the_other_plugin(tmp_path):
    cb = {"Type": "x", "Callback": 1, "Module": "tcpip", "Symbol": None, "Detail": None}
    r = memory.memory_analysis(run(tmp_path, callbacks=[cb], ssdt=[{"Index": 0, "Address": 4096, "Module": "odd", "Symbol": None}]))
    assert "callbacks ran and lists no kernel callback" in r["quiet"] and "ssdt ran and lists" not in r["quiet"]


S8 = {"event_id": 8, "ts": "2026-05-02T09:32:00Z", "target_pid": "5210", "target_image": "C:\\Windows\\System32\\svchost.exe",
      "detail": "CreateRemoteThread"}


def test_a_program_in_private_memory_and_a_remote_thread_is_a_finding(tmp_path):
    ev = run(tmp_path, sysmon=[S8], malfind=[malfind(mz=True)], netscan=[net()])
    r = memory.memory_analysis(ev)
    top = r["items"][0]
    assert (top["level"], top["technique"], top["pid"]) == ("finding", "T1055", 5210) and "malfind.json row 1" in top["evidence"][0]
    assert "Sysmon 8" in top["support"][0]
    t = next(t for t in map_attack(ev)["techniques"] if t["id"] == "T1055")
    assert any("malfind.json row 1" in x for x in t["evidence"])
    assert [(c["remote"], c["in_package"]) for c in r["connections"]] == [("203.0.113.45:443", False)]
    # the number was used again by another program: not the same process
    assert ("injected code", "finding") not in levels(run(tmp_path, malfind=[malfind(mz=True, name="other.exe")], sysmon=[S8]))


def test_an_unlisted_mapped_file_never_makes_a_finding(tmp_path):
    # ordinary in .NET: native images and language files are mapped and in no list
    ev = run(tmp_path, malfind=[malfind(mz=True, name="powershell.exe")],
             ldrmodules=[ldr(name="powershell.exe", path="\\Windows\\assembly\\NativeImages_v4.0.30319_64\\System\\System.ni.dll")])
    assert {x[1] for x in levels(ev)} == {"lead"} and "T1055" not in {t["id"] for t in map_attack(ev)["techniques"]}


def test_quiet_answers_say_only_what_ran(tmp_path):
    def text(name, **files):
        d = tmp_path / name
        d.mkdir()
        for k, v in files.items():
            (d / f"{k}.json").write_text(v)
        ev = Evidence(host_name="H", memory=memory.load([d]))
        return OfflinePlanner().investigate("volatility", ev).text
    assert "not a clean result" in text("a", malfind="{bad", ldrmodules="") and "ran and lists no" not in text("a2", malfind="{bad")
    assert "ran and lists no" not in text("b", netscan="[]")
    c = text("c", malfind="", ldrmodules="[]")
    assert "ldrmodules ran" in c and "malfind ran" not in c and "Not given, or not usable: malfind" in c
    assert "another of its files could not be used" in text("d", malfind1="[]", malfind2="{bad")
    ev = run(tmp_path, ldrmodules=[{**ldr(), "InLoad": None}])
    r = memory.memory_analysis(ev)
    assert not r["quiet"] and "1 ldrmodules row(s) have flags that could not be read" in r["note"]


def test_odd_values_do_not_crash_or_mislead(tmp_path):
    (tmp_path / "malfind.json").write_text('[{"PID": 1e400, "Process": null, "Start VPN": null, "End VPN": "N/A", "Protection": null}]')
    (tmp_path / "ldrmodules.json").write_text("[" * 200000)
    r = memory.memory_analysis(Evidence(host_name="H", memory=memory.load([tmp_path])))
    assert "with no name recorded (no process number recorded)" in r["items"][0]["statement"] and "ldrmodules.json could not be read" in r["note"]


def test_the_strongest_come_first_and_the_rest_are_counted(tmp_path):
    ev = run(tmp_path, malfind=[malfind(pid=i, name=f"p{i}.exe") for i in range(1, 30)] + [malfind(pid=500, mz=True)])
    assert memory.memory_analysis(ev)["items"][0]["pid"] == 500
    assert "0 more finding(s) and 18 more lead(s)" in OfflinePlanner().investigate("malfind", ev).text


def test_the_same_file_twice_is_counted_once(tmp_path):
    for n in ("netscan.json", "netscan-copy.json"):
        (tmp_path / n).write_text(json.dumps([net()]))
    r = memory.memory_analysis(Evidence(host_name="H", memory=memory.load([tmp_path])))
    assert len(r["connections"]) == 1 and "counted once" in r["note"]


def test_a_register_in_the_same_folder_is_not_evidence(tmp_path):
    from afa.register import verify
    run(tmp_path, malfind=[])
    reg = tmp_path / "evidence.jsonl"
    for _ in range(2):
        assert CliRunner().invoke(app, ["memory", "--package", PKG, "--vol", str(tmp_path), "--register", str(reg)]).exit_code == 0
    assert verify(reg, rehash=True)["ok"] and len(reg.read_text().splitlines()) == 2


@pytest.mark.parametrize("q, tool", [("Was code injected in memory?", "process_injection"), ("What network connections were in memory?", "network_connections")])
def test_questions_about_memory_keep_their_tools_without_an_image(q, tool):
    assert tool in [c.name for c in OfflinePlanner().investigate(q, load_package(PKG)[0]).tool_calls]


def test_ran_and_found_nothing_is_not_the_same_as_not_given(tmp_path):
    r = memory.memory_analysis(run(tmp_path, malfind=[]))
    assert r["present"] and not r["items"] and "Not given, or not usable: ldrmodules, netscan" in r["note"]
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
