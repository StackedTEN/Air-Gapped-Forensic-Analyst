"""Check a lab run: did the collector and the analyzer see what the lab activity really did?

Reads the activity file Start-LabActivity.ps1 wrote and the folder of packages the collector
wrote afterwards (docs/lab-check.md), and prints one line per expectation:

    PASS      the packages show it
    FAIL      the source was read, and what it shows is missing or wrong
    NOT SEEN  it could not be judged: the log was not collected, auditing was off, the action
              did not run, or the record names no source. Never counted as a pass
    REVIEW    something for you to read and explain; never a failure

    python tests/lab/check_lab_run.py afa-lab-activity.json <folder-with-packages> [--summary lab-summary.txt]

Exit 1 on any FAIL. The screen output names your hosts. The summary file does not: every line is
written from aliases (HOST-1, HOST-2) and fixed words, so it is the only file meant for sharing.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from afa import timeutil                                      # noqa: E402
from afa.correlate import open_case, resolve_packages         # noqa: E402
from afa.coverage import event_rows                           # noqa: E402
from afa.package import verify_package                        # noqa: E402
from afa.tools import map_attack                              # noqa: E402

PASS, FAIL, NOT_SEEN, REVIEW = "PASS", "FAIL", "NOT SEEN", "REVIEW"
# the audit subcategory (by GUID, the same in every language) behind each Security event
AUDIT = {4624: "{0CCE9215-69AE-11D9-BED3-505054503030}", 4698: "{0CCE9227-69AE-11D9-BED3-505054503030}",
         4697: "{0CCE9211-69AE-11D9-BED3-505054503030}"}
MADE = {"service": ("service install", (7045, 4697), "service_name"),
        "scheduled-task": ("scheduled task created", (4698, 106), "task_name")}
KINDS = {"winrm-command", "smb-list", *MADE}


def short(name) -> str:
    return str(name or "").strip().lower().split(".")[0]


def bare(account) -> str:
    """An account without its domain, written either way (DOMAIN\\name or name@domain)."""
    return str(account or "").split("\\")[-1].split("@")[0].strip().lower()


def ip_of(value) -> str:
    return re.sub(r"^::ffff:", "", str(value or "").strip().lower()).split("%")[0]


@dataclass
class Report:
    """Lines whose text holds only aliases and fixed words. `private` is for the screen alone."""
    rows: list = field(default_factory=list)

    def add(self, status: str, text: str, private: str = "") -> None:
        self.rows.append((status, text, private))

    def count(self, status: str) -> int:
        return sum(r[0] == status for r in self.rows)

    def text(self, private: bool = False) -> str:
        out = [f"{s:<8}  {t}" + (f"  [{p}]" if private and p else "") for s, t, p in self.rows]
        c = Counter(r[0] for r in self.rows)
        return "\n".join([*out, "", ", ".join(f"{c[s]} {s}" for s in (PASS, FAIL, NOT_SEEN, REVIEW))])


def find_packages(folder) -> list[Path]:
    """Every package once: the collector leaves a folder and a zip of the same package."""
    found = resolve_packages(folder)
    return [p for p in found if p.is_dir() or p.with_suffix("") not in found]


class LabRun:
    def __init__(self, activity: dict, folder):
        self.act, self.r, self.alias, self.used = activity, Report(), {}, set()
        # every name an action may use for a host -> that host's own computer name
        self.names, self.addresses = {}, {}
        for h in activity.get("hosts", []):
            real = short(h.get("computer") or h.get("used"))
            self.names[str(h.get("used") or "").strip().lower()] = self.names[short(h.get("used"))] = real
            self.addresses[real] = {ip_of(a) for a in h.get("addresses") or []} - {""}
        self.runner = self.host(activity.get("runner"))
        for a in activity.get("actions", []):
            for n in (a.get("source"), a.get("target")):
                self.label(self.host(n))
        self.paths = find_packages(folder)

    def host(self, name) -> str:
        return self.names.get(str(name or "").strip().lower()) or self.names.get(short(name)) or short(name)

    def label(self, host: str) -> str:
        return self.alias.setdefault(host, f"HOST-{len(self.alias) + 1}")

    # ---- the packages ----
    def check_packages(self) -> bool:
        if not self.paths:
            self.r.add(FAIL, "packages: none found in the folder")
            return False
        good, seen, self.manifests, self.custody = [], Counter(), {}, {}
        for p in self.paths:
            try:
                c = verify_package(p)
            except Exception as exc:   # not readable as a package
                self.r.add(FAIL, "custody: a package could not be read", f"{p}: {exc}")
                continue
            name = short((c["manifest"].get("host") or {}).get("computer"))
            bad = [f["name"] for f in c["files"] if not f["ok"]]
            self.r.add(PASS if c["ok"] and c["files"] else FAIL,
                       f"{self.label(name)}: custody, {len(c['files']) - len(bad)} of {len(c['files'])} files match the manifest",
                       ", ".join(bad))
            seen[name] += 1
            if c["ok"] and c["files"]:
                good.append(p)
                self.manifests[name], self.custody[name] = c["manifest"], c["files"]
        for name, n in seen.items():
            if n > 1:
                self.r.add(FAIL, f"{self.label(name)}: {n} packages in the folder; give the folder of one collector run")
        if not good or max(seen.values()) > 1:
            return False
        self.case = open_case([str(p) for p in good])
        self.ev = {short(h): ev for h, ev in self.case.evidence.items()}
        self.view = {short(h["host"]): h for h in self.case.campaign["hosts"]}
        for name in list(self.alias):
            if name not in seen:
                self.r.add(NOT_SEEN, f"{self.label(name)}: no package for this host")
        return True

    def check_clocks(self) -> None:
        for name, h in self.view.items():
            c = h["clock"]
            m = (self.manifests[name].get("clock") or {}).get("uncertainty_seconds")
            if c.get("measured") and isinstance(m, (int, float)):
                self.r.add(PASS, f"{self.label(name)}: clock measured, {c['offset_seconds']:+.3f} s, uncertainty {m:.3f} s")
            else:
                self.r.add(FAIL, f"{self.label(name)}: clock has no measured offset with an uncertainty")

    def check_raw_logs(self) -> None:
        for name, m in self.manifests.items():
            rows, who = m.get("raw_logs") or [], self.label(name)
            if not rows:
                self.r.add(NOT_SEEN, f"{who}: raw event logs were not collected")
                continue
            held = {f["name"] for f in self.custody[name] if f["ok"]}
            bad = [r for r in rows if r.get("error") or not r.get("sha256") or not r.get("match") or r.get("name") not in held]
            security = any(r.get("channel") == "Security" for r in rows if r not in bad)
            stage = m.get("raw_logs_staging") or {}
            left = stage.get("mode") == "remote-temp" and stage.get("removed") is not True
            self.r.add(FAIL if bad or not security or left else PASS,
                       f"{who}: raw event logs, {len(rows) - len(bad)} of {len(rows)} verified"
                       + ("" if security else "; the Security log is not among them")
                       + ("; the staging folder was not removed" if left else ""),
                       "; ".join(f"{r.get('channel')}: {r.get('error') or 'hash or custody'}" for r in bad))

    # ---- the activity ----
    def _window(self, a: dict, target: str):
        """The action's start and end on the reference clock, and the slack both clocks need."""
        dest, run = self.view[target]["clock"], (self.view.get(self.runner) or {}).get("clock")
        if run is None:   # the first host was not collected: usable only if it IS the reference
            ref = str(dest.get("reference") or "").split(" ")[0]
            run = {"measured": True, "applied_seconds": 0, "tolerance_seconds": 0.0} if short(ref) == self.runner else {}
        if not dest.get("measured") or not run.get("measured"):
            return None
        n = -int(run["applied_seconds"])
        start, end = timeutil.shift(a.get("started"), n), timeutil.shift(a.get("finished"), n)
        if timeutil.parse(start) is None or timeutil.parse(end) is None:
            return None
        return start, end, dest["tolerance_seconds"] + run["tolerance_seconds"]

    def _others(self, src: str, dst: str, w) -> list:
        """The windows of the other actions that ran between the same two hosts."""
        out = [self._window(a, dst) for a in self.act.get("actions") or []
               if a.get("ok") and self.host(a.get("source")) == src and self.host(a.get("target")) == dst]
        return [o for o in out if o and o[:2] != w[:2]]

    def _inside(self, e: dict, w) -> bool:
        before, after = timeutil.seconds_between(w[0], e.get("ts")), timeutil.seconds_between(e.get("ts"), w[1])
        return before is not None and after is not None and before <= w[2] and after <= w[2]

    def _unread(self, target: str, eid: int, start) -> str:
        """Why an absent event proves nothing on this host; '' when its absence means something."""
        ev = self.ev[target]
        row = next((r for r in event_rows(ev) if r["event_id"] == eid), None)
        if row is None:
            return "was not collected"
        if row["error"]:
            return "could not be read or does not exist there"
        info = next((x for x in ev.coverage.get("logs") or [] if x.get("log") == row["log"]), {})
        if info.get("enabled") is False:
            return "is in a log that is turned off there"
        # coverage times are the host's own clock; the action's time is on the reference clock
        host_time = timeutil.shift(start, int(self.view[target]["clock"].get("applied_seconds") or 0))
        gap = timeutil.seconds_between(host_time, row["complete_back_to"] or row["window_start"])
        if gap is not None and gap < 0:
            return "was not collected that far back"
        if eid in AUDIT:
            aud = next((x for x in ev.coverage.get("audit_policy") or []
                        if str(x.get("guid", "")).upper() == AUDIT[eid]), None)
            if aud and str(aud.get("value")) not in ("1", "3"):
                return "is not audited there"
        return ""

    def check_actions(self) -> None:
        actions = self.act.get("actions") or []
        if not actions:
            self.r.add(FAIL, "activity: the file records no action")
        for a in actions:
            src, dst, kind = self.host(a.get("source")), self.host(a.get("target")), a.get("kind")
            kind = kind if kind in KINDS else "other action"
            what = f"{self.label(src)} -> {self.label(dst)} {kind}"
            if not a.get("ok"):
                self.r.add(NOT_SEEN, f"{what}: the action itself failed", str(a.get("error") or ""))
                continue
            if dst not in self.ev:
                self.r.add(NOT_SEEN, f"{what}: the target has no usable package")
                continue
            w = self._window(a, dst)
            if not w:
                self.r.add(NOT_SEEN, f"{what}: a clock was not measured, so times cannot be compared")
                continue
            self._logon(what, src, dst, w)
            if kind in MADE:
                self._made(what, dst, w, *MADE[kind])

    def _logon(self, what: str, src: str, dst: str, w) -> None:
        near = [e for e in self.ev[dst].events if e.get("event_id") == 4624 and self._inside(e, w)
                and bare(e.get("user")) == bare(self.act.get("account"))]
        ips = self.addresses.get(src, set()) | {ip_of(i) for i in (self.view.get(src) or {}).get("ips", [])}
        ips |= {ip_of(i) for i in ((self.view.get(src) or {}).get("host_meta") or {}).get("ips") or []}
        hits = [e for e in near if ip_of(e.get("src_ip")) in ips - {""} or (short(e.get("src_host")) == src and src)]
        # one record shows one action. Prefer a record inside the action's own start and end; one that
        # is only within the clocks' slack may belong to the action before or after it
        free = [e for e in hits if (dst, e.get("ts"), e.get("record_id")) not in self.used]
        strict = [e for e in free if self._inside(e, (w[0], w[1], 0))]
        loose = [e for e in free if not any(self._inside(e, (o[0], o[1], 0)) for o in self._others(src, dst, w))]
        hits, spare = strict or loose, hits
        if hits:
            e = hits[0]
            self.used.add((dst, e.get("ts"), e.get("record_id")))
            by = "address" if ip_of(e.get("src_ip")) in ips else "name"
            self.r.add(PASS, f"{what}: logon 4624 found by source {by}, inside the clock tolerance",
                       f"{e.get('ts')} record {e.get('record_id')}")
            # and the case itself must read that record as a logon between these two hosts
            stamps = {e.get("ts")}
            linked = any(short(x["source"]) == src and short(x["dest"]) == dst and x["ts"] in stamps
                         for x in self.case.campaign["directed_edges"])
            if src in self.view:
                self.r.add(PASS if linked else FAIL, f"{what}: AFA "
                           + ("links the two hosts by it" if linked else "did not link the two hosts by it"))
            else:
                self.r.add(NOT_SEEN, f"{what}: AFA cannot link the hosts, the source has no usable package")
        elif spare:
            self.r.add(NOT_SEEN, f"{what}: the only matching logon 4624 cannot be told apart from another action's")
        elif near and not any(ip_of(e.get("src_ip")) not in ("", "-") or e.get("src_host") for e in near):
            self.r.add(NOT_SEEN, f"{what}: a logon 4624 by the lab account is there, but it names no source")
        elif why := self._unread(dst, 4624, w[0]):
            self.r.add(NOT_SEEN, f"{what}: logon 4624 {why}")
        else:
            self.r.add(FAIL, f"{what}: no matching logon 4624"
                       + (f" ({len(near)} by the lab account at that time came from another source)" if near else ""),
                       "; ".join(f"{e.get('ts')} from {e.get('src_ip') or e.get('src_host')}" for e in near))

    def _made(self, what: str, dst: str, w, label: str, ids: tuple, key: str) -> None:
        name = str(self.act.get("lab_name") or "").lower()
        hit = next((e for e in self.ev[dst].events if e.get("event_id") in ids and name and self._inside(e, w)
                    and str(e.get(key) or "").strip("\\").lower() == name), None)
        if hit:
            self.r.add(PASS, f"{what}: {label}, event {hit['event_id']}", f"record {hit.get('record_id')}")
            return
        whys = [self._unread(dst, i, w[0]) for i in ids]
        if all(whys):
            self.r.add(NOT_SEEN, f"{what}: {label}: " + ", ".join(f"event {i} {y}" for i, y in zip(ids, whys)))
        else:
            self.r.add(FAIL, f"{what}: {label}: no event, though the log was read (event "
                       + ", ".join(str(i) for i, y in zip(ids, whys) if not y) + ")")

    def check_cleanup(self) -> None:
        for c in self.act.get("cleanup") or []:
            who = self.label(self.host(c.get("host")))
            self.r.add(PASS if c.get("removed") else FAIL, f"{who}: the lab task and service are "
                       + ("gone" if c.get("removed") else "not confirmed gone"), str(c.get("error") or ""))

    def check_findings(self) -> None:
        """What AFA says of each host beyond the lab's own names: for reading, never a failure."""
        name = str(self.act.get("lab_name") or "").lower()
        for host, ev in self.ev.items():
            other = []
            for t in map_attack(ev)["techniques"]:
                rows = [e for e in t["evidence"] if not name or name not in str(e).lower()]
                if rows:
                    other.append((t["id"], str(rows[0])[:200]))
            comp, who = self.view[host]["compromised"], self.label(host)
            if not comp and not other:
                self.r.add(PASS, f"{who}: not called compromised, and no finding beyond the lab activity")
            else:
                self.r.add(REVIEW, f"{who}: {'called compromised' if comp else 'not called compromised'}; "
                           f"techniques beyond the lab activity: {', '.join(i for i, _ in other) or 'none'}",
                           "; ".join(f"{i}: {e}" for i, e in other))

    def run(self) -> Report:
        if self.check_packages():
            self.check_clocks()
            self.check_raw_logs()
            self.check_actions()
            self.check_findings()
        self.check_cleanup()
        return self.r


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Check an AFA lab run (docs/lab-check.md).")
    ap.add_argument("activity", help="the JSON file Start-LabActivity.ps1 wrote")
    ap.add_argument("packages", help="the collector's output folder")
    ap.add_argument("--summary", default="lab-summary.txt", help="where to write the shareable summary")
    args = ap.parse_args(argv)
    run = LabRun(json.loads(Path(args.activity).read_text(encoding="utf-8-sig")), args.packages)
    report = run.run()
    print("Private: " + ", ".join(f"{a} = {h}" for h, a in run.alias.items()) + "\n")
    print(report.text(private=True))
    Path(args.summary).write_text("AFA lab check, shareable summary (hosts are aliased)\n\n" + report.text() + "\n",
                                  encoding="utf-8")
    print(f"\nShareable summary: {args.summary}. Everything else from this run stays private.")
    return 1 if report.count(FAIL) else 0


if __name__ == "__main__":
    raise SystemExit(main())
