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

    check("collector version is 2.4.x", str(manifest.get("collector_version", "")).startswith("2.4"),
          manifest.get("collector_version", ""))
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--expect-winrm", action="store_true")
    ap.add_argument("--expect-sysmon", action="store_true")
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
