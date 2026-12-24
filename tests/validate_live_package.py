"""Validate a package the collector produced on a real Windows host.

Run after Invoke-AfaCollect.ps1 on a live host (see .github/workflows/collector-live.yml):
it loads every package under a folder with the analyzer, verifies custody, and checks that
the live run produced the shape and fields the analyzer expects — the collector's own
"it ran end to end on Windows PowerShell 5.1" check. It asserts structure, never specific
attacker content (the host is a clean CI runner), so it is a correctness test of a
read-only collector, not a detection test.

    python tests/validate_live_package.py <folder-with-packages> [--expect-winrm] [--expect-sysmon] [--expect-task NAME] [--expect-service NAME]

Exit 0 on success; prints one line per check and a non-zero exit on the first failure.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from afa import coverage as cov                     # noqa: E402
from afa.normalize import EVENT_KEYS                # noqa: E402
from afa.package import load_package, verify_package  # noqa: E402

FAILS = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global FAILS
    print(f"{'ok  ' if ok else 'FAIL'} {name}{(' — ' + detail) if detail else ''}")
    if not ok:
        FAILS += 1


def find_packages(root: Path) -> list[Path]:
    pkgs = []
    for p in sorted(root.rglob("manifest.json")):
        pkgs.append(p.parent)
    for z in sorted(root.rglob("*.zip")):
        pkgs.append(z)
    # de-dup: a zip and its extracted dir are the same package; prefer the dir
    seen, out = set(), []
    for p in pkgs:
        key = p.stem if p.suffix == ".zip" else p.name
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def validate(pkg: Path, args) -> None:
    print(f"\n== {pkg} ==")
    custody = verify_package(pkg)
    check("custody verifies (every SHA-256 matches the manifest)", custody["ok"],
          "" if custody["ok"] else str([f["name"] for f in custody["files"] if not f["ok"]]))
    ev, manifest = load_package(pkg)

    check("collector version is 2.18.x", str(manifest.get("collector_version", "")).startswith("2.18."),
          manifest.get("collector_version", ""))
    # v2.8: the method is recorded (the collector's own hash and the settings it ran with)
    check("manifest records the collector's SHA-256 and its settings",
          len(str(manifest.get("collector_sha256", ""))) == 64 and bool(manifest.get("collection", {}).get("parameters")),
          str(manifest.get("collector_sha256", ""))[:16])
    host = manifest.get("host", {})
    check("manifest records the host name", bool(host.get("computer")), host.get("computer", ""))
    check("manifest records domain membership",
          ("domain_joined" in host and host.get("netbios_domain") is not None),
          f"joined={host.get('domain_joined')} netbios={host.get('netbios_domain')!r}")
    check("manifest records who collected", bool(manifest.get("collection", {}).get("account")),
          manifest.get("collection", {}).get("method", ""))

    # every event row carries the full, stable key set (old and new fields)
    missing = [k for e in ev.events for k in EVENT_KEYS if k not in e]
    check("every event row has the full field set", not missing and bool(ev.events),
          f"{len(ev.events)} events" + (f"; missing {set(missing)}" if missing else ""))

    # v2.8: every row carries its EventRecordID, and the raw logs are custody-checked files
    rids = [e.get("record_id") for e in ev.events]
    check("every event row carries its EventRecordID",
          bool(rids) and all(isinstance(r, int) and r > 0 for r in rids),
          f"{sum(isinstance(r, int) and r > 0 for r in rids)}/{len(rids)}")
    raw = manifest.get("raw_logs") or []
    ok_raw = [r for r in raw if r.get("sha256") and not r.get("error")]
    check("raw .evtx exported (the Security log at least)", any(r.get("channel") == "Security" for r in ok_raw),
          f"{len(ok_raw)} exported, {len(raw) - len(ok_raw)} not: "
          + "; ".join(f"{r.get('channel')}: {r.get('error')}" for r in raw if r.get("error"))[:300])
    listed = {f["name"] for f in custody["files"]}
    check("every raw export is in the custody list and matches the hash taken on the target",
          all(r["name"] in listed and r.get("match") for r in ok_raw), f"{len(ok_raw)} raw file(s)")
    check("events cite their record in a raw log",
          any(e.get("source_file") and e.get("reproduce", "").startswith("Get-WinEvent -Path") for e in ev.events))
    staging = manifest.get("raw_logs_staging") or {}
    if args.expect_winrm:
        check("the target's staging folder was removed after the copy",
              staging.get("mode") == "remote-temp" and staging.get("removed") is True, str(staging))
    else:
        check("a local run exports straight into the package", staging.get("mode") == "package", str(staging))
    logs = {r.get("log") for r in (ev.coverage or {}).get("events", [])}
    want = {"Microsoft-Windows-Windows Defender/Operational", "Windows PowerShell",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"}
    check("the v2.8 logs were read (or reported absent)", want <= logs, str(sorted(want - logs)))

    # v2.9: every source states what happened to it, in coverage and in the manifest
    states = (ev.coverage or {}).get("sources") or []
    for r in states:
        print(f"   source {r.get('source')} [{r.get('location')}]: {r.get('state')} count={r.get('count')} "
              f"{r.get('method') or ''} {r.get('detail') or ''}"[:400])
    names = {r.get("source") for r in states}
    want = {"processes", "network connections", "services", "drivers", "scheduled tasks", "prefetch", "file listing",
            "event log", "file scan", "transfer tool settings", "amcache", "srum", "shimcache", "WMI subscriptions", "local users", "run keys", "LSA packages", "change journal", "file record times"}
    check("every source records its state", want <= names, str(sorted(want - names)))
    check("the manifest carries the same source states", (manifest.get("sources") or []) == states)
    # a clean host has to read as one. Only the runner's own agent stands out here: its task and its program in Temp.
    # (The other job's PowerShell log holds the attack text of the collector's own unit tests.)
    from afa.rootcause import build_reconstruction
    from afa.tools import map_attack
    attack, recon = map_attack(ev), build_reconstruction(ev)
    print(f"   techniques: {[(t['id'], t['count'], t['evidence'][0][:160]) for t in attack['techniques']]}")
    print(f"   not counted: {[(o['id'], o['count']) for o in attack['ordinary']]}; {recon['summary'][:200]}")
    if args.expect_sysmon:
        check("a clean host has no technique of its own and no confirmed compromise", {t["id"] for t in attack["techniques"]} <= {"T1053.005", "T1071.001"}
              and recon["malicious_basis"] != "evidence", recon["summary"][:200])
    # v2.11: the live memory tier, off unless asked for
    live = next((r for r in states if r.get("source") == "live memory"), {})
    if args.expect_live_memory:
        from afa.livemem import live_memory
        m, r = ev.live_memory, live_memory(ev)
        print(f"   live memory: {({k: v for k, v in m.items() if not isinstance(v, (list, dict))})}")
        print(f"   not read: {[(x['name'], x['pid'], x['state'], x['detail']) for x in m.get('not_read', [])]}")
        print(f"   lsass: {m.get('lsass')}")
        for i in r["items"]:
            print(f"   {i['level']}: {i['statement']}\n      {i['evidence'][0]}")
        print(f"   engines: {[(e['process'], e['engine'], e['regions']) for e in r['engines']]}")
        check("the live memory tier ran", live.get("state") in ("read", "partial") and m.get("processes_read", 0) > 20, str(live)[:300])
        check("it finished inside its budget", m.get("complete") is True, f"{m.get('seconds')} s of {m.get('asked_seconds')}")
        check("every process read has ntdll.dll mapped", all(any(p["pid"] in x["pids"] for x in m["modules"] if x["path"].lower().endswith("\\ntdll.dll"))
                                                             for p in m["processes"]))
        check("mapped files carry drive letters and are on disk", sum(x["path"][1:3] == ":\\" and x["on_disk"] is True for x in m["modules"]) > 0.95 * len(m["modules"]),
              f"{len(m['modules'])} files; not: {[x['path'] for x in m['modules'] if x['on_disk'] is not True][:8]}")
        check("threads were read, nearly all of them starting in a program file", sum(p["threads_read"] for p in m["processes"]) > 100
              and sum(len(p["odd_threads"]) for p in m["processes"]) < 20)
        check("refusals say access was denied", all(x["state"] in ("denied", "gone", "skipped") for x in m["not_read"]),
              str([x for x in m["not_read"] if x["state"] not in ("denied", "skipped")])[:600])
        check("LSASS was not mapped", any(x["name"].lower() == "lsass.exe" and x["state"] == "skipped" for x in m["not_read"])
              and not any(p["name"].lower() == "lsass.exe" for p in m["processes"]))
        check("the handle table names who holds LSASS", m["lsass"]["state"] == "read" and any(h["name"].lower() == "csrss.exe" for h in m["lsass"]["holders"]))
        check("the manifest names the script that ran", len(str(manifest.get("live_memory_sha256", ""))) == 64)
        check("on this clean host nothing is a finding, and only Windows and Defender can reach LSASS's memory",
              not [i for i in r["items"] if i["level"] == "finding"] and not [h for h in r["holders"] if h["can_read"] and not h["usual"]])
        check("the threads of every process read were listed", all(p["threads_listed"] is not None for p in m["processes"]))
        if args.expect_odd_thread:
            mine = [i for i in r["items"] if i["pid"] == args.expect_odd_thread]
            check("a harmless program with a thread outside every program file is a lead, not a finding",
                  bool(mine) and mine[0]["threads"] >= 1 and mine[0]["level"] == "lead", str(mine)[:600])
    else:
        check("the live memory tier did not run unasked", live.get("state") == "skipped" and not ev.live_memory and "live_memory.json" not in listed)
    # v2.14: the change journal, read by the collector itself
    import time
    from afa.journal import UNKNOWN, file_journal
    from afa.tools import detect_timestomping
    began = time.monotonic()
    load_package(pkg)
    j = file_journal(ev)
    print(f"   journal ({time.monotonic() - began:.1f} s to load the package): {j['note']}")
    print(f"   {j.get('totals')}; not listed whole: {ev.journal.get('journal', {}).get('not_listed')}; extensions: {[(a['extension'], a['how'], a['count'], a['folders']) for a in j['appended']][:8]}")
    check("the change journal of the system drive was read", j["present"] and any(d["drive"] == "C:" and d["records"] > 1000 for d in j["drives"]), str(j["drives"]))
    if not args.expect_sysmon:
        check("a renamed and a deleted program are there with their folder", any(r["path"].endswith("\\Public\\afa-journal-check\\before.exe") and r["new_path"].endswith("\\after.exe") for r in j["renames"])
              and any(r["path"].endswith("\\Public\\afa-journal-check\\gone.exe") for r in j["deletions"]), str((j["renames"][-3:], j["deletions"][-3:]))[:900])
    unknown = sum(UNKNOWN in r["path"] for k in ("deletions", "renames", "creations") for r in j[k])
    check("nearly every listed path is whole", unknown <= 0.05 * max(1, j["count"]), f"{unknown} of {j['count']}")
    from afa.ransom import encryption_activity
    # the first job runs the collector's own unit tests before this, and one of them imitates an encryption (.xyz1)
    burst = encryption_activity(ev)["findings"]
    check("no encryption is seen but the one the unit tests imitate", all(".xyz1" in i["statement"] for i in burst), str(burst)[:600])
    if not args.expect_sysmon:
        check("the imitated encryption is found and dated from the journal", any("The change journal records" in i["statement"] for i in burst), str(burst)[:600])
    timed, stomp = [f for f in ev.filesystem if f.get("fn_created")], detect_timestomping(ev)
    print(f"   record times: {len(timed)} of {len(ev.filesystem)} listed files; counted {[i['provenance'][:300] for i in stomp['items']]}; ordinary {len(stomp['ordinary'])}")
    check("the second set of times was read for program files", len(timed) > 2)
    check("no file of a clean host counts as timestomped", not stomp["items"], str(stomp["items"])[:900])
    # v2.18: hunting without an indicator, one host against its own history
    from afa.hunting import COMMAND, HOURS, TIMING, hunt_host
    hunt = hunt_host(ev)
    print(f"   hunt: {hunt['count']} leads; {hunt['note']} {hunt['quiet']} {[r['text'] for r in hunt['reach']]}")
    for i in [i for i in hunt["items"] if i["kind"] != COMMAND][:20] + [i for i in hunt["items"] if i["kind"] == COMMAND][:12]:
        print(f"   {i['kind']}: {i['statement'][:260]}")
    alone = [n for n, i in enumerate(hunt["items"]) if i["kind"] in (TIMING, HOURS) and not i["signs"]]
    check("a timing lead with nothing beside it comes last", alone == list(range(len(hunt["items"]) - len(alone), len(hunt["items"]))) or hunt["count"] > len(hunt["items"]))
    check("steady connections on a clean host belong to Windows or the runner's own agent", all(any(x in i["path"].lower() for x in ("\\windows\\", "runner", "waagent", "windowsazure", "guestagent", "windows defender", "provisioner")) for i in hunt["items"] if i["kind"] == TIMING), str([i["statement"] for i in hunt["items"] if i["kind"] == TIMING])[:900])
    check("the hunt says that no peers were compared", "No other host was compared" in hunt["note"])
    # v2.16: which hosts to collect next. A real host lists many listening ports, which name nobody
    from afa.correlate import open_case
    from afa.targets import _address, _valid, find_targets
    aim = find_targets(open_case([str(pkg)]))
    print(f"   targets: {[(t['target'], t['tier'], t['count'], t['records'][0]['text']) for t in aim['items'][:15]]}; outside {[o['address'] for o in aim['outside'][:10]]}; unusable {[u['written'] for u in aim['unusable'][:10]]}; {aim['note'][:500]}")
    check("every target is a machine name or an address, and none is this host", all((_address(t["target"]) or _valid(t["target"])) and t["target"].split(".")[0] != ev.host.lower() for t in aim["items"]))
    check("nothing the runner wrote is taken for a machine name that cannot be one", not aim["unusable"], str(aim["unusable"])[:400])
    # v2.15: what a reboot erases, read before anything slow
    from afa.volatile import DRIVER, volatile_state
    v = volatile_state(ev)
    raw = ev.volatile
    print(f"   volatile: {v['note']} {v['quiet']}\n   order: {[(o['what'], o['at'][11:23]) for o in v['read_order']]}")
    print(f"   lists: {({k: x for k, x in raw['lists'].items() if not isinstance(x, list)}) if raw.get('lists') else None}; pipes {len(v['pipes'])}, udp {len(v['udp'])}, neighbors {v['neighbors'][:4]}, smb {len(v['smb_sessions'])}, sessions {[(s['user'], s['logon_type']) for s in v['logon_sessions']][:12]}")
    print(f"   drivers: {v['drivers_loaded']}; without a file: {[d['raw'] for d in raw['drivers'] if not d['on_disk']]}; not signed by Microsoft: {[(d['path'], d['signature'], d['signer'][:60]) for d in raw['drivers'] if d['on_disk'] and not d['microsoft']][:12]}")
    for i in v["items"]:
        print(f"   {i['level']}: {i['statement']}\n      {i['evidence'][0]}")
    check("processes and threads were asked for in more than one way and agree", raw["lists"]["complete"] is True and raw["lists"]["processes_listed"] > 40 and raw["lists"]["control_answered"] > 0.9 * raw["lists"]["control_asked"] > 50 and raw["lists"]["wmi_compared"] and "agree with what answered" in v["quiet"]
          and not raw["lists"]["processes"] and not raw["lists"]["threads"], str(raw["lists"])[:700])
    check("the kernel's own list of drivers was read, with files and signatures", v["drivers_loaded"] > 80 and sum(d["signature"] == "Valid" for d in raw["drivers"]) > 0.8 * v["drivers_loaded"])
    check("no driver of a clean host stands out", not [i for i in v["items"] if i["kind"] == DRIVER], str([i["statement"] for i in v["items"] if i["kind"] == DRIVER])[:900])
    check("pipes, UDP endpoints and logon sessions were read", "lsass" in v["pipes"] and v["udp"] and v["logon_sessions"])
    # v2.15: was LSASS dumped
    from afa.lsass import DUMPED, lsass_dump
    d = lsass_dump(ev)
    guard = ev.coverage.get("lsass_guard") or {}
    print(f"   LSASS: {d['answer']}: {d['text']}\n   missing: {d['missing']}\n   protection: {d['protection']}\n   ordinary: {d['ordinary']}\n   dumps: {ev.file_scan.get('dumps')}")
    for i in d["items"]:
        print(f"   {i['level']}: {i['statement']}\n      " + "\n      ".join(i["evidence"][:3]))
    print(f"   guard: {guard}")
    print(f"   coverage: {[(r['log'].split('/')[0][-20:], r['event_id'], r['read'], r['kept'], r.get('others_counted'), r.get('self_skipped'), r['error']) for r in ev.coverage['events'] if r['event_id'] in (4656, 4663, 1121, 1122, 1000, 1001, 3000, 3001, 3033, 3063, 3065, 3066, 4610, 4614, 4622, 12)]}")
    check("no clean host says that LSASS was dumped, and nothing there is a finding", d["answer"] != DUMPED and not [i for i in d["items"] if i["level"] == "finding"], str(d["items"])[:900])
    check("how LSASS was protected was read", len(guard.get("settings") or []) == 7 and len(d["protection"]) >= 2 and all(s["state"] in ("read", "absent") for s in guard["settings"]), str(guard)[:600])
    check("the search for dumps opened files", d["searched"].get("opened", 0) > 50, str(d["searched"]))
    if not args.expect_sysmon:
        mine = [o for o in d["other_dumps"] if o["path"].lower().endswith("\\public\\afa-notes.bin")]
        check("a harmless program's own dump is found by its first bytes and named as not LSASS", len(mine) == 1 and mine[0]["lsass"] is False and "python" in mine[0]["of"].lower() and mine[0]["written"], str(d["other_dumps"])[:600])
        check("Windows' own audit of LSASS is known to be on", not any("Audit Kernel Object" in x for x in d["missing"]), str(d["missing"]))
    else:
        check("Sysmon's record of who opens LSASS was read", any(r.get("event_id") == 10 for r in ev.sysmon) or "recorded no event 10" in " ".join(d["missing"]))
    # v2.13: reading process memory, off unless asked for
    tier = next((r for r in states if r.get("source") == "process memory"), {})
    if args.expect_changed_memory:
        from afa.procmem import process_memory
        m, r, mine = ev.process_memory, process_memory(ev), args.expect_changed_memory
        print(f"   process memory: {({k: v for k, v in m.items() if not isinstance(v, (list, dict))})} {m.get('totals')}")
        print(f"   not read: {[(x['name'], x['pid'], x['state'], x['detail']) for x in m.get('not_read', [])]}")
        for i in r["items"]:
            print(f"   {i['level']}: {i['statement']}\n      " + "\n      ".join(i["evidence"][:4]))
        print(f"   patches: {r['patches']}\n   starts: {r['starts']}\n   {r['note']}\n   {r['quiet']}")
        print(f"   in part: {[(p['name'], p['pid'], p['files_in_part'], p['reads_refused'], p['threads_unread']) for p in m['processes'] if not p['complete'] or p['reads_refused']]}")
        print(f"   main: {sorted({p['main']['state'] for p in m['processes']})}; .NET and other headers: {[(p['name'], f['path'], f['header'], f['header_differs']) for p in m['processes'] for f in p['changed'] if f['header'] != 'same'][:20]}")
        check("process memory was read", tier.get("state") in ("read", "partial") and m.get("processes_read", 0) > 20, str(tier)[:400])
        check("it finished inside its budget", not [x for x in m["not_read"] if x["state"] == "time"], f"{m.get('seconds')} s of {m.get('asked_seconds')}")
        check("nearly every loaded file was compared", sum(p["files_compared"] for p in m["processes"]) > 0.95 * sum(p["files_loaded"] for p in m["processes"]), str(m["files_not_compared"])[:600])
        check("no process failed on the way", not [p["error"] for p in m["processes"] if p["error"]], str([p["error"] for p in m["processes"] if p["error"]])[:400])
        from afa.lsa import lsa_packages
        lsa = lsa_packages(ev)
        print(f"   LSA packages: {[(x['name'], x['path'], x['signature'], x['windows']) for x in lsa['packages']]}; {lsa['note']}")
        check("a clean host loads only Windows' own packages and files into LSASS", lsa["present"] and not lsa["items"], str(lsa["items"])[:900])
        # LSASS: its code and file headers, or a refusal that is recorded
        inside = [p for p in m["processes"] if p.get("code_only")]
        refused = [x for x in m["not_read"] if x["name"].lower() == "lsass.exe"]
        for p in inside:
            print(f"   LSASS: {({k: v for k, v in p.items() if not isinstance(v, list)})}; {[(x['path'], x['signature'], x['microsoft']) for x in p['loaded_files']][:200]}")
            print(f"   LSASS changed: {p['changed']}; regions: {p['regions']}; starts: {p['thread_starts']}")
        if inside:
            check("LSASS's code was compared with its files", len(inside) == 1 and inside[0]["files_compared"] > 30 and inside[0]["files_compared"] == inside[0]["files_loaded"] and not inside[0]["error"])
            check("nothing in the LSASS of a clean host stands out", not inside[0]["changed"] and not inside[0]["regions_total"] and not inside[0]["thread_starts"] and not inside[0]["threads_unread"]
                  and "In the code of LSASS that was compared, nothing was changed," in r["quiet"], r["quiet"])
            check("the files LSASS has loaded are listed with who signed them", len(lsa["files_loaded"]) > 30 and all(x["signature"] == "Valid" and x["microsoft"] and x["signer"] for x in lsa["files_loaded"])
                  and "Every file LSASS had loaded is signed" in lsa["quiet"], str([x for x in lsa["files_loaded"] if x["signature"] != "Valid"])[:900])
            check("the source row says what was read in LSASS", "in LSASS code and file headers only" in tier.get("detail", ""), tier.get("detail", ""))
        else:
            check("LSASS refused, and that is recorded", len(refused) == 1 and refused[0]["state"] == "denied" and "LSASS was not read" in tier.get("detail", ""), str(refused))
        check("the manifest names the script that read", len(str(manifest.get("process_memory_sha256", ""))) == 64)
        own = [i for i in r["items"] if i["pid"] == mine]
        check("replaced code with a thread in it is a finding", any(i["technique"] == "T1055" and "version.dll" in i["statement"] for i in own), str(own)[:900])
        check("a program file in memory no file explains is a lead", any(i["level"] == "lead" and "starts like a program file" in i["statement"] for i in own))
        check("a patched function is named with where it goes", any("timeGetTime" in i["statement"] and "winmm.dll" in i["statement"].lower() and "now jump to" in i["statement"] for i in own))
        check("nothing else on this clean host is a finding", not [i for i in r["items"] if i["level"] == "finding" and i["pid"] != mine])
        check("beside the test program, this clean host has at most two leads", len([i for i in r["items"] if i["pid"] != mine]) <= 2, str([i["statement"] for i in r["items"] if i["pid"] != mine])[:900])
        check("no file on this clean host looks like another than the one on disk", not [i for i in r["items"] if i["kind"] == "another program than the file on disk"])
        check("nothing else on this clean host has a long stretch of changed code", not [i for i in r["items"] if i["pid"] != mine and "bytes in one place" in i["statement"]])
    else:
        check("process memory was not read unasked", tier.get("state") == "skipped" and not ev.process_memory and "process_memory.json" not in listed)
    known = {"read", "partial", "off", "absent", "denied", "locked", "failed", "skipped"}
    check("source states are the documented ones", all(r.get("state") in known for r in states))
    check("nothing on this clean, elevated host was refused",
          not [r for r in states if r.get("state") in ("denied", "failed")],
          "; ".join(f"{r.get('source')} {r.get('location')}: {r.get('detail')}" for r in states
                    if r.get("state") in ("denied", "failed"))[:500])
    # v2.10: the driver list, and whether real paths level to one form for stacking
    from afa.stacking import _rows, level, stack
    rows, _ = _rows("driver", ev)
    odd = [r[1] for r in rows if not level(r[1]).startswith("<windows>")]
    check("the drivers were listed and their paths level to the Windows folder", len(rows) > 50 and len(odd) <= len(rows) // 10,
          f"{len(rows)} drivers; other forms: {odd[:8]}")
    alone = stack({ev.host: ev})
    check("one host is never stacked", not alone["stacked"] and not alone["items"])
    twins = {f"{ev.host}-{i}": ev for i in range(8)}
    check("eight copies of one real host have nothing rare", stack(twins)["count"] == 0 and stack(twins)["stacked"])
    files = manifest.get("raw_files") or []
    for r in files:
        print(f"   raw file {r.get('name')}: {r.get('size')} bytes, {r.get('method')}, match={r.get('match')} "
              f"{r.get('error') or ''} {r.get('note') or ''}")
    good = [r for r in files if r.get("sha256") and not r.get("error")]
    check("every copied file is in the custody list and matches the hash taken at the source",
          all(r["name"] in listed and r.get("match") for r in good), f"{len(good)} file(s)")
    have = {r.get("name") for r in good}
    check("Amcache.hve, SRUDB.dat and the shimcache value were collected",
          {"raw/Amcache.hve", "raw/SRUDB.dat", "raw/AppCompatCache.bin"} <= have, str(sorted(have)))

    # the collector ran before on this machine (its tests, the local run): its own code is
    # recognized by exact text and set aside
    own = [e for e in ev.events if e.get("event_id") == 4104 and "function ConvertTo-AfaSysmonEvent" in (e.get("cmdline") or "")]
    check("the collector's own script blocks are set aside", not own, f"{len(own)} left; "
          f"{[r.get('self_skipped') for r in (ev.coverage or {}).get('events', []) if r.get('event_id') == 4104]} skipped")

    # v2.9: the file scan walked the real drives inside its budget
    scan = ev.file_scan
    print(f"   file scan: {({k: v for k, v in scan.items() if not isinstance(v, list)})}")
    print(f"   appended: {[(a['extension'], a['count'], a['folders']) for a in scan.get('appended_extensions', [])]}")
    print(f"   repeated: {[(n['name'], n['folders']) for n in scan.get('repeated_files', [])][:8]}")
    print(f"   named: {[n['path'] for n in scan.get('named', [])][:20]}; {scan.get('archive_count')} archive(s)")
    print(f"   transfer tools: {[(t['tool'], t['kind'], t['path']) for t in ev.transfer_tools]}")
    check("the file scan read real files", scan.get("files", 0) > 1000, f"{scan.get('files')} files")
    check("the file scan kept to its budget", scan.get("seconds", 1e9) <= scan.get("budget_seconds", 0) + 60)

    # v2.9: the analyzer reads the real files (its test fixtures are synthetic, so this is
    # where the readers meet what Windows itself wrote)
    about = ev.parsed_files
    for key, info in about.items():
        print(f"   parsed {key}: {info}")
    check("Amcache, SRUM and shimcache all parse", {"amcache", "srum", "shimcache"} <= set(about)
          and all(i.get("parsed") for i in about.values()))
    check("Amcache names files with SHA-1 values", sum(bool(r["sha1"]) for r in ev.amcache) > 100,
          f"{len(ev.amcache)} rows, {about.get('amcache', {}).get('damaged_cells')} damaged cells")
    ran = [r for r in ev.srum if r["kind"] == "resource"]
    check("SRUM shows Windows' own programs running", any(r["program"].lower() == "svchost.exe" for r in ran),
          f"{len(ran)} program/account pairs, {about.get('srum', {}).get('damaged_pages')} damaged pages")
    check("SRUM times are real dates", all(r["first"].startswith("20") for r in ran))
    check("the shimcache has entries with dates", sum(r["last_modified"].startswith("20") for r in ev.shimcache) > 50,
          f"{len(ev.shimcache)} entries")
    from afa.regf import log_entries
    folder = pkg if pkg.is_dir() else None
    if folder and (folder / "raw" / "Amcache.hve.LOG1").is_file():
        n = sum(len(log_entries((folder / "raw" / f).read_bytes())) for f in ("Amcache.hve.LOG1", "Amcache.hve.LOG2")
                if (folder / "raw" / f).is_file())
        check("real transaction log entries pass their checksums", n > 0, f"{n} entries")

    # coverage was recorded and parses
    check("coverage.json present and parses", cov.has_coverage(ev),
          f"{len(cov.event_rows(ev))} event IDs recorded")
    if cov.has_coverage(ev):
        w = cov.window(ev)
        check("coverage records the window", bool(w.get("days") and w.get("max_events")),
              f"{w.get('days')}d, cap {w.get('max_events')}")

    # the clock block is present and well-formed
    clock = manifest.get("clock", {})
    check("clock block present", bool(clock.get("method")), clock.get("method", ""))

    ids = {e.get("event_id") for e in ev.events}
    print(f"   event IDs collected: {sorted(i for i in ids if i)}")

    if args.expect_task:
        task = next((e for e in ev.events if e.get("event_id") == 4698
                     and args.expect_task.lower() in (e.get("task_name", "") or "").lower()), None)
        check(f"scheduled task 4698 '{args.expect_task}' collected with its fields",
              bool(task) and bool(task.get("task_name")),
              (f"task_name={task.get('task_name')!r} runs={task.get('cmdline')!r} "
               f"rpc_locality={task.get('rpc_locality')!r}") if task else "not found")

    if args.expect_service:
        svc = next((e for e in ev.events if e.get("event_id") in (7045, 4697)
                    and args.expect_service.lower() in (e.get("service_name", "") or "").lower()), None)
        check(f"service install (7045/4697) '{args.expect_service}' collected",
              bool(svc) and bool(svc.get("service_name")),
              (f"service={svc.get('service_name')!r} image={svc.get('cmdline')!r}") if svc else "not found")

    if args.expect_winrm:
        check("clock measured over the WinRM session", clock.get("method") == "winrm-roundtrip",
              f"method={clock.get('method')!r} offset={clock.get('offset_seconds')!r}")
        check("collection method is winrm", manifest.get("collection", {}).get("method") == "winrm")

    covmeta = ev.coverage or {}
    if args.expect_sysmon:
        check("coverage records Sysmon present", bool(covmeta.get("sysmon_present")),
              f"sysmon_present={covmeta.get('sysmon_present')!r} collected={covmeta.get('sysmon_events_collected')!r}")
        check("sysmon.json carries events with the channel tag", bool(ev.sysmon)
              and all(str(s.get("channel")) == "sysmon" for s in ev.sysmon),
              f"{len(ev.sysmon)} sysmon rows")
    else:
        # even when not expected, if Sysmon rows exist they must be well-formed (channel + event id)
        check("any Sysmon rows are well-formed", all(
            str(s.get("channel")) == "sysmon" and s.get("event_id") for s in ev.sysmon),
            f"{len(ev.sysmon)} sysmon rows")


def validate_sweep(quiet: str, hit: str) -> int:
    """Two light checks of the runner itself (v2.16): before and after a harmless file and task were put there."""
    from afa.hostcheck import load
    before, after = load(Path(quiet) / "checks"), load(Path(hit) / "checks")
    for name, r in (("before", before), ("after", after)):
        for h in r["hosts"]:
            print(f"  {name}: {h['target']} {h['state']}")
            for s in h["sources"]:
                print(f"    {s['source']:<34} {s['state']:<8} {s['count']:>6}  {s['detail'][:110]}  {s['back_to']}")
            for x in h["hits"]:
                print(f"    HIT {x['value']} in {x['source']}: {x['what'][:140]}")
        print(f"  {name}: not reached {r['not_reached']} rejected {r['rejected']}")
    check("without the planted indicator the host is clean in what was read", len(before["hosts"]) == 1 and before["hosts"][0]["state"] == "clean", f"{before['hosts'] and before['hosts'][0]['hits'][:3]}")
    state = {s["source"]: s for s in (before["hosts"] or [{"sources": []}])[0]["sources"]}
    for name in ("network connections", "DNS cache", "running processes", "services", "scheduled tasks", "run keys", "named paths", "service installs (7045)", "process starts (4688)", "logons (4624)"):
        check(f"{name} was read", state.get(name, {}).get("state") in ("read", "partial"), str(state.get(name)))
    check("programs were hashed", int(state.get("files of running processes", {}).get("count") or 0) >= 10, str(state.get("files of running processes")))
    check("process starts and logons are there", all(int(state.get(n, {}).get("count") or 0) for n in ("process starts (4688)", "logons (4624)")))
    got = {(x["value"][-24:], x["source"]) for h in after["hosts"] for x in h["hits"]}
    check("the planted file is found by its path, and its hash is right", any(s == "named paths" and v.endswith("afa-sweep-check.txt") for v, s in got) and any(s == "named paths" and len(v) == 24 and v.isalnum() for v, s in got), str(got))
    check("the planted task is found", ("afa-planted-task", "scheduled tasks") in got, str(got))
    check("nothing else is", len(got) == 3, str(got))
    check("the address that never answers is not reached, with a reason", [n["target"] for n in after["not_reached"]] == ["192.0.2.1"] and len(after["not_reached"][0]["reason"]) > 20, str(after["not_reached"]))
    print(f"\n{'PASS' if not FAILS else 'FAIL'}: {FAILS} failed check(s)")
    return 1 if FAILS else 0


def validate_memory(dump: str, tool: str, wrong: str) -> int:
    """Both ways of capturing memory (v2.17), on this runner."""
    from afa.capture import check_image, rows
    got = {}
    for name, folder in (("dump", dump), ("tool", tool), ("wrong", wrong)):
        pkg = find_packages(Path(folder))[0]
        ev, manifest = load_package(pkg)
        c = got[name] = ev.memory_capture
        print(f"-- {name}\n   " + "\n   ".join(f"{k}: {v}" for k, v in rows(c)))
        check(f"{name}: the capture ended before the collection began", bool(c["finished_at"]) and c["finished_at"] <= manifest["host"]["collected_at"], f"{c['finished_at']} / {manifest['host']['collected_at']}")
        check(f"{name}: no image is in the package", not [f["name"] for f in manifest["files"] if "dmp" in f["name"].lower() or "memory.img" in f["name"]])
    d = got["dump"]
    check("Windows made a whole live dump", d["state"] == "captured" and d["header"].get("complete") == "True" and d["header"].get("bugcheck") == "0x161", str(d))
    check("nothing of it was left in the staging folder", not d["left_behind"] and not Path(r"C:\Windows\Temp\StorageLogs\LiveDump.dmp").exists(), str(d["left_behind"]))
    image = next((f for f in d["files"] if f["path"].lower().endswith(".dmp")), None)
    check("its hash is the recorded one", bool(image) and check_image(d, image["path"])["ok"])
    t = got["tool"]
    check("the stand-in ran, was checked, left no driver, and is not taken for a whole image", t["state"] == "incomplete" and "far smaller" in t["detail"] and not t["left_behind"] and t["tool"]["sha256"] == t["tool"]["expected_sha256"] and t["tool"]["signature"] == "Valid" and len(t["files"]) == 1, str(t))
    w = got["wrong"]
    check("a file with another hash is not started", w["state"] == "not started" and not w["files"] and not w["tool"].get("started_at"), str(w))
    print(f"\n{'PASS' if not FAILS else 'FAIL'}: {FAILS} failed check(s)")
    return 1 if FAILS else 0


def validate_names(folder: str) -> int:
    """A runner that is a DNS and a DHCP server (v2.16): lines that Windows wrote, read and dated."""
    ev, manifest = load_package(find_packages(Path(folder))[0])
    print(f"   zone {ev.host_meta.get('time_zone')} {ev.host_meta.get('utc_offsets')} dates {ev.host_meta.get('short_date')}")
    for s in ("DHCP server log", "DNS server log"):
        rows = [r for r in cov.source_rows(ev) if r["source"] == s]
        check(f"{s}: read", bool(rows) and rows[0]["state"] == "read", str(rows))
    for name, got in (("DHCP", ev.dhcp), ("DNS", ev.dns_server)):
        print(f"   {name}: { {k: v for k, v in got.items() if k != 'rows'} } {got.get('rows', [])[:5]}")
        check(f"{name}: the times agree with the last write", bool(got) and got["confirmed"], str([(r["name"], r.get("last_written")) for r in ev.raw_files if "server log" in str(r.get("source"))]))
        check(f"{name}: no line was left unread", bool(got) and not got["unread"], str(got.get("unread")))
    asked = [r for r in ev.dns_server.get("rows", []) if r["name"] == "beacon.afa-check.example"]
    check("the lookups are there, from this machine", bool(asked) and asked[0]["client"] == "127.0.0.1" and asked[0]["count"] >= 3, str(asked))
    from afa import timeutil
    gap = timeutil.seconds_between(manifest["collected_at"], asked[0]["last"]) if asked and asked[0]["last"] else None
    check("and their time is right in UTC", gap is not None and 0 <= gap < 1800, f"{gap} s before the collection ended")
    print(f"\n{'PASS' if not FAILS else 'FAIL'}: {FAILS} failed check(s)")
    return 1 if FAILS else 0


def main() -> int:
    if sys.argv[1:2] == ["--memory"]:
        return validate_memory(*sys.argv[2:5])
    if sys.argv[1:2] == ["--names"]:
        return validate_names(sys.argv[2])
    if sys.argv[1:2] == ["--sweep"]:
        return validate_sweep(*sys.argv[2:4])
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--expect-winrm", action="store_true")
    ap.add_argument("--expect-sysmon", action="store_true")
    ap.add_argument("--expect-live-memory", action="store_true")
    ap.add_argument("--expect-odd-thread", type=int, default=0, metavar="PID")
    ap.add_argument("--expect-changed-memory", type=int, default=0, metavar="PID")
    ap.add_argument("--expect-task", default="")
    ap.add_argument("--expect-service", default="")
    args = ap.parse_args()
    root = Path(args.folder)
    pkgs = find_packages(root)
    check(f"at least one package was produced under {root}", bool(pkgs), f"{len(pkgs)} found")
    for pkg in pkgs:
        validate(pkg, args)
    print(f"\n{'PASS' if not FAILS else 'FAIL'}: {FAILS} failed check(s)")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
