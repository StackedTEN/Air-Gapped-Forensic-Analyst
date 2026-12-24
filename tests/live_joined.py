"""Two real collections of one real Windows host, read as one (Windows workflow only).

    python tests/live_joined.py <folder of a collection> <folder of another one of the same host>
"""

import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from afa import coverage
from afa.case_tools import case_find_indicator
from afa.correlate import open_case, resolve_packages
from afa.further import again
from afa.gui import host_payload

bad = 0


def check(what: str, ok, more: str = "") -> None:
    global bad
    bad += not ok
    print(("ok   " if ok else "FAIL ") + what + ("" if ok or not more else f"\n       {more}"), flush=True)


def main(*folders: str) -> int:
    alone = [open_case([p]) for f in folders for p in resolve_packages(f)]
    check("there are two collections", len(alone) == 2, str(folders))
    one = [next(iter(c.evidence.values())) for c in alone]
    t = time.time()
    case = open_case([p for c in alone for p in c.every_package()])
    print(f"       opened together in {time.time() - t:.1f} s; events {len(one[0].events)} and {len(one[1].events)}", flush=True)
    for n in case.campaign["notes"]:
        print("       note:", n.encode("ascii", "replace").decode()[:300])
    ev = next(iter(case.evidence.values()))
    check("they are one host with two collections", case.campaign["host_count"] == 1 and len(ev.collections) == 2 and not case.campaign["rejected"], str(case.campaign["rejected"])[:500])
    numbered = [{(e["channel"].lower(), e["record_id"]) for e in x.events if e.get("record_id") not in (None, "")} for x in one]
    both, joined = numbered[0] & numbered[1], Counter((e["channel"].lower(), e["record_id"]) for e in ev.events if e.get("record_id") not in (None, ""))
    print(f"       {len(both)} record(s) are in both", flush=True)
    check("records that both read are there once, and none is lost", both and set(joined) == numbered[0] | numbered[1] and max(joined.values()) == 1, str([k for k, n in joined.items() if n > 1][:5]))
    check("no record number is said to stand for two records", not any("different records" in n for n in case.campaign["notes"]))
    check("every row names its collection", all(r.get("collection") for k in ("events", "processes", "services", "registry", "network", "tasks") for r in getattr(ev, k)))
    services = {s["name"] for x in one for s in x.services}
    check("every service of either is there", {s["name"] for s in ev.services} == services and services)
    check("a service that did not change is one row", sum(", " in s["collection"] for s in ev.services) > len(services) / 2, str(len(ev.services)))
    check("the coverage was joined", bool(coverage.event_rows(ev)))
    check("what a process maps is judged for each collection", len(ev.parts) == 2)
    check("the pages have what they show", host_payload(ev, None, None)["counts"]["events"] == len(ev.events))
    print("       once more, further back:", str(again(case)).encode("ascii", "replace").decode()[:800])
    check("a search names the package of its row", all(Path(i["package"]).exists() for i in case_find_indicator(case, "AFA-LiveCheck")["items"]))
    print(f"\n{bad} failed" if bad else "\nALL OK")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
