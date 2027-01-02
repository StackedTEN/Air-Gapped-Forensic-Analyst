"""Results as files, for the console and the command line alike, so that both write the same bytes.

`make()` writes one result into a folder. The commands call it with the folder they were given. The console lets it write into
an empty folder first and moves the files to their place only when nothing is there yet, or when the person said that the old
ones may go.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import engagement as eng

# id, title, what it is, what it needs: "engagement", "case" (an open case) or "host" (one host's evidence)
RESULTS = [
    ("plan", "First collection plan", "The plan as Word and PDF, the pages for the customer's staff, and the list of what they have to send.", ("engagement",)),
    ("requests", "Evidence requests", "The list of open requests for the customer, as Word and PDF.", ("engagement",)),
    ("readout", "Readout", "A few pages for the people who decide: what happened, what is open, what to decide. Word and PDF.", ("engagement", "case")),
    ("report", "Incident report", "A summary in plain English, every finding with its records, the advice, the gaps, the method and the evidence register. Word and PDF.", ("engagement", "case")),
    ("blocklist", "IOC blocklist", "What can be blocked, what is held for review and why, and the hunt-only IOCs. CSV and plain lists.", ("engagement", "case")),
    ("targets", "Pending collection", "The names, one on a line, each with its reason, and the case's indicators for a sweep.", ("case",)),
    ("campaign", "Campaign report", "The attack across every host on one HTML page.", ("case",)),
    ("findings", "Findings register", "Every finding and lead with all its records, as JSON.", ("case",)),
    ("sweep", "IOC sweep", "Where each indicator is, and which came back clean, as an HTML page.", ("case",)),
    ("stack", "Frequency analysis (stacking)", "What only one or two hosts of a kind have, as an HTML page.", ("case",)),
    ("hunt", "Threat hunt results", "Every lead of the hunt, as JSON.", ("case",)),
    ("attack-map", "MITRE ATT&CK map", "Every technique with its tactics, hosts and first time, as CSV.", ("case",)),
    ("checks", "IOC triage results", "The answer for every host, as JSON.", ("case", "checks")),
    ("host-report", "Host report", "The standard questions with their answers, the attack chain and every technique, as an HTML page.", ("host",)),
    ("host-attack", "Host MITRE ATT&CK map", "One host's techniques with their records, as an HTML page.", ("host",)),
    ("host-brief", "Host brief", "What happened on one host in plain English, as Word, PDF and text.", ("host",)),
]
PAGE = ("page", "Page for the customer's staff", "One page as Word and PDF.", ())      # written from its own page, not from the list
TITLES = {r[0]: r[1] for r in (*RESULTS, PAGE)}
# where an engagement keeps them, so that they can be shown again later
_PLACES = ("plan.*", "readout.*", "report.*", "for-the-customer/*", "block-list/*", "next/*", "results/*")
SHOWN = {".html": "text/html; charset=utf-8", ".pdf": "application/pdf", ".txt": "text/plain; charset=utf-8", ".csv": "text/csv; charset=utf-8", ".json": "application/json",
         ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}


@dataclass
class Desk:
    """What a result can be made from."""

    case: object = None
    engagement: Path | None = None
    host: str = ""                      # for one host's results
    evidence: object = None             # that host's evidence
    zone: str = ""
    rehash: bool = False
    by: str = ""
    indicators: list = field(default_factory=list)
    from_analysis: bool = True
    checks: list = field(default_factory=list)
    page: str = ""                      # which page for the customer's staff
    said: list = field(default_factory=list)            # what the person should read beside the files


def _doc(out: Path, name: str, blocks: list, title: str, banner: str = "", footer: str = "", desk: Desk | None = None, kinds=(".docx", ".pdf")) -> None:
    from .document import write
    for k in kinds:
        write(out / f"{name}{k}", blocks, title, banner, footer)
    if desk is not None and ".pdf" in kinds and (odd := sum(1 for b in blocks for x in _texts(b) for c in x if ord(c) > 255 and not c.encode("cp1252", "ignore") and c not in "→↔")):
        desk.said.append(f"{odd} character(s) of another script stand as numbers in {name}.pdf. The Word file has them as they are.")


def _texts(block: tuple):
    for x in block[1:]:
        if isinstance(x, str):
            yield x
        elif isinstance(x, list):
            yield from (str(c) for row in x for c in (row if isinstance(row, list) else [row]))


def _put(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _name(host: str) -> str:
    """A host's name comes out of a package. As a file name it keeps letters, digits, dot, dash and underscore."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", host).strip("._") or "host"


def own_domain(s: dict) -> str:
    v = (s["answers"].get("domain") or {}).get("value", "")
    return "" if v == eng.UNKNOWN else v


def targets_of(case, s: dict | None, domains=()) -> tuple[dict, str]:
    """The hosts to collect next, without what the customer excluded, and what has to be asked before a list may be written."""
    from .targets import find_targets
    r = find_targets(case, list(domains))
    if s is None:
        return r, ""
    rules = (s["answers"].get("exclude") or {}).get("value", eng.UNKNOWN)
    if rules == eng.UNKNOWN:
        return {**r, "servers": [], "servers_far": []}, "Nobody has asked the customer yet what must never be touched. Ask, and write it into the intake questionnaire. 'none' is an answer too."
    keep, out = [], []
    for t in r["items"]:
        said = eng.off_limits(t["target"], t["addresses"], rules)
        (out if said else keep).append((t, "excluded" if said == "yes" else "cannot be told from an excluded one here"))
    servers, far = [], []
    for t in (*r["servers"], *r["servers_far"]):
        said = eng.off_limits(t["target"], t["addresses"], rules)
        out.append((t, "excluded" if said == "yes" else "cannot be told from an excluded one here")) if said else (far if t in r["servers_far"] else servers).append(t)
    return {**r, "items": [t for t, _ in keep], "count": len(keep), "servers": servers, "servers_far": far, "left_out": [{"target": t["target"], "why": why} for t, why in out]}, ""


def make(kind: str, d: Desk, out: Path) -> None:
    """Write one result into `out`. ValueError says what is missing."""
    needs = next((r[3] for r in (*RESULTS, PAGE) if r[0] == kind), None)
    if needs is None:
        raise ValueError(f"no such result: {kind}")
    for n, have in (("engagement", d.engagement), ("case", d.case), ("host", d.evidence), ("checks", d.checks)):
        if n in needs and not have:
            raise ValueError({"engagement": "This needs an engagement.", "case": "This needs an open case with evidence.", "host": "Say which host.", "checks": "There are no light checks in this case."}[n])
    _MAKE[kind](d, out)


def _plan(d: Desk, out: Path) -> None:
    from .document import from_markdown
    p = eng.make_plan(eng._load(d.engagement))
    eng.request_from_plan(d.engagement, p, d.by)
    _doc(out, "plan", eng.plan_blocks(p), f"First collection plan, case {p['case_id']}", footer=f"Case {p['case_id']}", desk=d)
    for name in p["runbooks"]:
        _doc(out / "for-the-customer", name, from_markdown(eng.runbook(name)), eng.runbook_title(name), desk=d)
    _requests(d, out)


def _page(d: Desk, out: Path) -> None:
    from .document import from_markdown
    _doc(out / "for-the-customer", d.page, from_markdown(eng.runbook(d.page)), eng.runbook_title(d.page), desk=d)


def _requests(d: Desk, out: Path) -> None:
    case_id = eng._load(d.engagement)["case_id"]
    _doc(out / "for-the-customer", "what-we-need", eng.requests_blocks(eng.requests(d.engagement), case_id), f"What we need from you, case {case_id}", desk=d)


def _basis(d: Desk) -> tuple[dict, dict, dict, dict]:
    from .advice import advise
    from .casebook import register_of
    s = eng.scope(d.engagement)
    reg = register_of(d.case, d.engagement)
    return s, reg, advise(d.case, reg, eng.kept_off(s, d.case.campaign)), eng.requests(d.engagement)


def _good(d: Desk) -> Path | None:
    p = Path(d.engagement) / "known-good.txt"
    return p if p.exists() else None


def _readout(d: Desk, out: Path) -> None:
    from .casereport import checks, draft, readout_blocks
    s, reg, advice, req = _basis(d)
    _doc(out, "readout", readout_blocks(d.case, reg, advice, req, s, d.zone), f"Where we stand, case {s['case_id']}", draft(reg, checks(d.engagement, reg, req)[0]), f"Case {s['case_id']}, confidential", desk=d)


def _report(d: Desk, out: Path) -> None:
    from .blocklist import build
    from .casereport import report_blocks
    s, reg, advice, req = _basis(d)
    blocks, banner = report_blocks(d.case, reg, advice, build(d.case, reg, _good(d), own_domain(s)), d.engagement, req, s, d.zone, "", d.rehash)
    _doc(out, "report", blocks, f"Incident report, case {s['case_id']}", banner, f"Case {s['case_id']}, confidential", desk=d)
    d.said.append(banner or "every finding was reviewed, and the case is signed off")


def _blocklist(d: Desk, out: Path) -> None:
    from .blocklist import build, write
    s, reg, _, _ = _basis(d)
    b = build(d.case, reg, _good(d), own_domain(s))
    write(out / "block-list", b)
    d.said.append(b["limit"])


def _targets(d: Desk, out: Path) -> None:
    from .case_tools import seed_indicators
    from .targets import write_files
    r, first = targets_of(d.case, eng.scope(d.engagement) if d.engagement else None, [i["value"] for i in d.indicators if i["type"] == "domain"])
    if first:
        raise ValueError(first)
    left = write_files(out / "next", r, seed_indicators(d.case, d.indicators or None, True, pivot=True))
    d.said.append("Read the list before you collect from it: names in it come from log records.")
    d.said += [f"Left out: {x['target']} ({x['why']})." for x in r.get("left_out", [])]
    if left:
        d.said.append(f"{len(left)} indicator(s) do not fit on one line of a list and are only in targets.json.")


def _campaign(d: Desk, out: Path) -> None:
    from .case_tools import case_hunt, case_targets
    from .report import render_case_html
    _put(out / "results" / "campaign.html", render_case_html({**d.case.campaign, "hunt": case_hunt(d.case), "targets": case_targets(d.case)}))


def _findings(d: Desk, out: Path) -> None:
    from .casebook import register_of
    _put(out / "results" / "findings.json", json.dumps(register_of(d.case, d.engagement), indent=1) + "\n")


def sweep(d: Desk) -> dict:
    from .case_tools import case_ioc_sweep
    if not d.indicators and not d.from_analysis:
        raise ValueError("Give indicators, or let the sweep use what the analysis found.")
    result = case_ioc_sweep(d.case, iocs=d.indicators or None, from_analysis=d.from_analysis)
    if d.checks:
        from copy import deepcopy
        from .hostcheck import beside
        each = [beside(deepcopy(c), d.case, [r["value"] for r in result.get("results", [])]) for c in d.checks]
        result["light"] = {**each[0], **{k: sum((c[k] for c in each), type(each[0][k])()) for k in ("asked", "hit", "clean", "no_answer", "hosts", "not_reached", "rejected")}}
    return result


def _sweep(d: Desk, out: Path) -> None:
    from .report import render_sweep_html
    _put(out / "results" / "sweep.html", render_sweep_html(sweep(d), d.case.campaign.get("case_id", "")))


def _stack(d: Desk, out: Path) -> None:
    from .case_tools import case_rare_items
    from .report import render_stack_html
    _put(out / "results" / "rare-items.html", render_stack_html(case_rare_items(d.case), d.case.campaign.get("case_id", "")))


def _hunt(d: Desk, out: Path) -> None:
    from .case_tools import case_hunt
    _put(out / "results" / "hunt.json", json.dumps(case_hunt(d.case), indent=1, default=str))


def _attack_map(d: Desk, out: Path) -> None:
    from .blocklist import _cell
    f = io.StringIO()
    rows = [[t["id"], t["name"], "; ".join(t["tactics"]), "; ".join(t["hosts"]), t["count"], t.get("first_seen") or ""] for t in d.case.campaign["attack"]["techniques"]]
    csv.writer(f, lineterminator="\r\n").writerows([["technique", "name", "tactics", "hosts", "records", "first seen (UTC)"], *[[_cell(c) for c in r] for r in rows]])
    p = out / "results" / "attack-map.csv"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(f.getvalue(), encoding="utf-8-sig", newline="")


def _checks(d: Desk, out: Path) -> None:
    _put(out / "results" / "light-checks.json", json.dumps([{k: v for k, v in c.items() if k != "folder"} for c in d.checks], indent=1) + "\n")


def host_report_html(ev, investigate) -> str:
    from .cli import CASE_QUESTIONS
    from .report import render_html
    from .rootcause import build_reconstruction
    from .tools import map_attack
    return render_html([investigate(q, ev) for q in CASE_QUESTIONS], ev, map_attack(ev), recon=build_reconstruction(ev))


def _host_report(d: Desk, out: Path) -> None:
    from .providers import OfflinePlanner
    _put(out / "results" / f"{_name(d.host)}-report.html", host_report_html(d.evidence, OfflinePlanner().investigate))


def _host_attack(d: Desk, out: Path) -> None:
    from .brief import build_brief, render_brief
    from .report import render_html
    from .tools import map_attack
    _put(out / "results" / f"{_name(d.host)}-attack.html", render_html([], d.evidence, map_attack(d.evidence), render_brief(build_brief(d.evidence))))


def _host_brief(d: Desk, out: Path) -> None:
    from .brief import build_brief, render_brief
    text = render_brief(build_brief(d.evidence))
    blocks = [("title", f"Incident brief, {d.host}")] + [("p", x.strip()) for x in re.split(r"\n\s*\n", text) if x.strip()]
    _doc(out / "results", f"{_name(d.host)}-brief", blocks, f"Incident brief, {d.host}", footer="Confidential", desk=d)
    _put(out / "results" / f"{_name(d.host)}-brief.txt", text + "\n")


_MAKE = {"plan": _plan, "page": _page, "requests": _requests, "readout": _readout, "report": _report, "blocklist": _blocklist, "targets": _targets, "campaign": _campaign, "findings": _findings, "sweep": _sweep,
         "stack": _stack, "hunt": _hunt, "attack-map": _attack_map, "checks": _checks, "host-report": _host_report, "host-attack": _host_attack, "host-brief": _host_brief}


class Exists(Exception):
    """Files of these names are there already, and nobody said that they may be replaced."""

    def __init__(self, names: list[str]):
        super().__init__(", ".join(names))
        self.names = names


def write(kind: str, d: Desk, home: Path, replace: bool = False, say=lambda text="": None) -> list[str]:
    """Make it beside its place first, then move it there. Nothing is replaced unless `replace` says so. Returns the names, below `home`."""
    home = Path(home)
    if not home.is_dir():
        raise ValueError(f"there is no folder {home}")
    if kind == "plan" and not replace and d.engagement:         # making it adds requests, so the question comes first
        names = [f"{n}{k}" for n in ("plan", "for-the-customer/what-we-need", *(f"for-the-customer/{r}" for r in eng.make_plan(eng._load(d.engagement))["runbooks"])) for k in (".docx", ".pdf")]
        if old := sorted(n for n in names if (home / n).exists()):
            raise Exists(old)
    say()                                                   # making the plan adds its requests, so that one is stopped here or not at all
    with tempfile.TemporaryDirectory(prefix=".afa-", dir=home) as both:      # on the same drive, so that moving is one step
        tmp, aside = Path(both) / "new", Path(both) / "old"
        tmp.mkdir()
        make(kind, d, tmp)
        made = sorted(p.relative_to(tmp).as_posix() for p in tmp.rglob("*") if p.is_file())
        there = [n for n in made if (home / n).exists()]
        if there and not replace:
            raise Exists(there)
        if kind != "plan":
            say()                                           # the last moment to stop: from here on it is all or nothing
        moved: list[tuple[Path, Path]] = []                 # all of them, or none: a new report beside an old one would mislead
        try:
            for n in made:
                (home / n).parent.mkdir(parents=True, exist_ok=True)
                for a, b in ([(home / n, aside / n)] if n in there else []) + [(tmp / n, home / n)]:
                    b.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(a, b)
                    moved.append((a, b))
        except OSError as exc:
            for a, b in reversed(moved):
                os.replace(b, a)
            raise ValueError(f"{n} could not be written. If it is open in another program, close it there and do this again. Nothing was changed. ({exc.strerror or exc})") from exc
    return made


def there(home: Path) -> list[dict]:
    """The result files that lie in this folder, newest first. Only these can be shown."""
    home = Path(home)
    rows = []
    for pattern in _PLACES:
        for p in home.glob(pattern):
            if p.is_file() and not p.is_symlink() and p.suffix.lower() in SHOWN:
                st = p.stat()
                rows.append({"name": p.relative_to(home).as_posix(), "size": st.st_size, "at": st.st_mtime})
    return sorted(rows, key=lambda r: (-r["at"], r["name"]))
