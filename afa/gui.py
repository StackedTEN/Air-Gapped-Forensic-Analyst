"""A local web GUI for the air-gapped forensic analyst.

Runs entirely on the analyst's box: FastAPI binds to 127.0.0.1, serves a
single-page app, and exposes the same deterministic engine over JSON. No egress,
no build step, no external assets — consistent with the air-gap posture.

Four things can be open:
  * nothing: `afa gui` alone shows the start page, which opens a case, a package or an engagement (opening.py);
  * an engagement that has no evidence yet;
  * one host:  `afa gui --package <pkg>` (or your own exports with `--events` and the like);
  * a case:    `afa gui --packages <dir|glob>` opens the campaign view (attack path
    with each hop's method, leads, unified timeline, shared indicators, ATT&CK
    rollup, host clocks, custody, questions across the case) and every host's own
    pages, on the case's corrected clock.
"""

from __future__ import annotations

import json
import secrets
import socket
import sys
from functools import cached_property, lru_cache
from pathlib import Path
from urllib.parse import quote

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from . import adding, collecting, investigating, opening, results, usbkit
from .brief import build_brief, render_brief
from .capture import from_manifest
from .capture import rows as capture_rows
from .execution import amcache_entries, execution_evidence, srum_usage
from .exfil import staging_exfiltration
from .gate import LOOPBACK, Gate, loopback_name
from .hunting import hunt_host
from .journal import file_journal
from .livemem import live_memory
from .lsa import lsa_packages
from .lsass import lsass_dump
from .loader import load_evidence
from .memory import memory_analysis
from .memory_line import memory_lines
from .package import load_package, verify_package
from .privesc import privilege_escalation
from .ransom import encryption_activity
from .procmem import process_memory
from .volatile import volatile_state
from .work import Busy, Work
from .register import LOCK
from .rootcause import build_reconstruction
from .sysmon import present as sysmon_present
from .sysmon import sysmon_events, sysmon_findings
from .toolkit import attacker_toolkit
from .tools import (analyze_command_intent, browser_history, collection_coverage, collection_sources,
                    detect_antiforensics, detect_lineage_anomalies, detect_lolbins,
                    detect_timestomping, explicit_credentials, filesystem_timeline, list_autoruns,
                    logon_sessions, map_attack, prefetch_execution, scheduled_tasks,
                    service_installs, shimcache_entries, timeline, wmi_persistence)

STATIC = Path(__file__).parent / "static"
GUI_ROWS = 3000   # rows a table page shows; the page says how many there are in all


def host_payload(ev, manifest: dict | None, custody: dict | None, clock_text: str = "",
                 corrected: bool = False) -> dict:
    """Everything the console shows for one host, from the deterministic tools."""
    recon = build_reconstruction(ev)
    attack = map_attack(ev)
    autoruns = list_autoruns(ev)
    ran, srum = execution_evidence(ev), srum_usage(ev)
    events = timeline(ev)["items"]
    if corrected:   # keep the host's own stamp beside the corrected one
        own = {(e.get("ts"), e.get("event_id"), e.get("detail")): e.get("ts_host", "") for e in ev.events}
        for e in events:
            e["ts_host"] = own.get((e["ts"], e["event_id"], e["detail"]), "")
    return {
        "host": ev.host,
        "manifest": manifest,
        "custody": custody,
        "clock_text": clock_text,
        "corrected": corrected,
        "summary": render_brief(build_brief(ev)),
        "rootcause": recon,
        "attack": attack,
        "counts": {
            "events": len(ev.events), "registry": len(ev.registry),
            "processes": len(ev.processes), "network": len(ev.network),
            "users": len(ev.users), "programs": len(ev.programs),
            "prefetch": len(ev.prefetch), "shimcache": len(ev.shimcache),
            "filesystem": len(ev.filesystem), "browser": len(ev.browser),
            "wmi": len(ev.wmi), "sysmon": len(ev.sysmon),
        },
        "sysmon": {"present": sysmon_present(ev),
                   "by_event_id": sysmon_events(ev)["by_event_id"],
                   "findings": sysmon_findings(ev)["items"],
                   "groups": sorted(sysmon_findings(ev)["groups"])},
        "artifacts": {
            "processes": ev.processes,
            "network": ev.network,
            "users": ev.users,
            "programs": ev.programs,
            "services": ev.services,
            "persistence": autoruns["items"],
            "tasks": scheduled_tasks(ev)["items"],
            "events": events,
            "prefetch": prefetch_execution(ev)["items"],
            "shimcache": shimcache_entries(ev)["items"],
            "filesystem": filesystem_timeline(ev)["items"],
            "browser": browser_history(ev)["items"],
            "wmi": wmi_persistence(ev)["items"],
            "lolbins": detect_lolbins(ev)["items"],
            "command_intent": analyze_command_intent(ev)["items"],
            "lineage": detect_lineage_anomalies(ev)["items"],
            "antiforensics": detect_antiforensics(ev)["items"],
            "timestomp": detect_timestomping(ev),
            "service_installs": service_installs(ev)["items"],
            "explicit_credentials": explicit_credentials(ev)["items"],
            "logons": logon_sessions(ev)["items"],
            "sysmon": ev.sysmon,
            "amcache": ev.amcache[:GUI_ROWS],
            "srum": srum["items"],
            "execution": [{"program": g["program"], "statement": g["statement"], "sources": ", ".join(g["sources"]),
                           "first": g["evidence"][0]["ts"], "path": g["path"]}
                          for g in ran["items"]][:GUI_ROWS],
            "sysmon_findings": sysmon_findings(ev)["items"],
        },
        "coverage": collection_coverage(ev),
        "sources": collection_sources(ev),
        "back_half": {"escalation": privilege_escalation(ev), "exfil": staging_exfiltration(ev),
                      "encryption": encryption_activity(ev), "toolkit": attacker_toolkit(ev)},
        "journal": file_journal(ev),
        "lsass": lsass_dump(ev), "hunt": hunt_host(ev),
        "memory": {"capture": capture_rows(from_manifest(manifest or {})), "live": live_memory(ev), "code": process_memory(ev), "lsa": lsa_packages(ev), "image": memory_analysis(ev), "volatile": volatile_state(ev)},
        "execution": {"blind_spots": ran["blind_spots"], "total": ran["count"], "ran": ran["ran_count"],
                      "amcache_total": len(ev.amcache), "amcache_note": amcache_entries(ev)["note"],
                      "srum": {k: srum[k] for k in ("covers", "limits", "note", "ran_count")}},
    }


class _Json(JSONResponse):
    """A name out of evidence can hold half a character. It must not take the whole page with it."""

    def render(self, content) -> bytes:
        return json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")


class View:
    """What is open: one host, a case, an engagement without evidence, or nothing. It never changes. Opening something else, or
    adding evidence, makes a new one, and the page has to load again: it says with each question which one it is looking at."""

    def __init__(self, source: dict):
        self.source, self.id = source, secrets.token_hex(6)
        self._host_view = lru_cache(maxsize=64)(self._read_host)     # its own, so that it goes when the view goes
        self.stack, self.hunt = lru_cache(maxsize=32)(self._read_stack), lru_cache(maxsize=32)(self._read_hunt)
        self.mode = "case" if source.get("case") or any(source.get(k) for k in opening.BASES) else "engagement" if source.get("engagement") else "start" if source.get("start") else "host"

    # ---- one host -------------------------------------------------------
    @cached_property
    def evidence(self):
        source = self.source
        if source.get("package"):
            ev, manifest = load_package(source["package"])
            ev.memory = source.get("memory") or {}
            if source.get("journal"):
                from .journal import attach
                attach(ev, source["journal"])
            custody = verify_package(source["package"])
            return ev, manifest, {"ok": custody["ok"], "files": custody["files"]}
        ev = load_evidence(source.get("dir"), events_path=source.get("events"),
                           registry_path=source.get("registry"),
                           prefetch_path=source.get("prefetch"), shimcache_path=source.get("shimcache"),
                           mft_path=source.get("mft"), browser_path=source.get("browser"),
                           wmi_path=source.get("wmi"))
        return ev, None, None

    @cached_property
    def single(self) -> dict:
        ev, manifest, custody = self.evidence
        return {**host_payload(ev, manifest, custody), "collect_memory": memory_lines(ev.host, manifest, "", ev.live_memory, ev.process_memory)}

    # ---- a case ---------------------------------------------------------
    @cached_property
    def case(self):
        if self.source.get("case"):
            return self.source["case"]
        from .correlate import open_case
        return open_case(self.source.get("packages") or [], **{k: self.source.get(k) for k in ("velociraptor", "vpn", "esxi", "linux", "vcenter")})

    @cached_property
    def campaign(self) -> dict:
        from .report import _case_graph_svg
        c = self.case.campaign
        if not c["case_id"] and self.source.get("engagement"):            # servers alone name no case
            c["case_id"] = opening.eng.scope(self.source["engagement"])["case_id"]
        return {**c, "graph_svg": _case_graph_svg(c)}

    @cached_property
    def checks(self) -> dict:
        """The light checks beside the case: which hosts have a package since, and what they were never checked for."""
        from copy import deepcopy
        from .case_tools import seed_indicators
        from .hostcheck import beside
        values = [i["value"] for i in seed_indicators(self.case, None, True, pivot=True)]
        return {"folders": [beside(deepcopy(c), self.case, values) for c in self.source.get("checks") or []]}

    @property
    def spec(self) -> dict:
        """What is open, as paths: what `sources.json` holds."""
        s = self.source
        return s.get("spec") or ({"packages": str(Path(s["packages"]).resolve())} if isinstance(s.get("packages"), (str, Path)) else {})

    @cached_property
    def graph(self) -> dict:
        from .case_tools import build_case_graph
        return build_case_graph(self.case)

    def _read_stack(self, kind: str, host: str) -> dict:
        from .case_tools import case_rare_items
        return case_rare_items(self.case, kind=kind or None, host=host or None)

    def _read_hunt(self, host: str) -> dict:
        from .case_tools import case_hunt
        return case_hunt(self.case, host=host or None)

    @cached_property
    def _targets(self) -> dict:
        from .case_tools import case_targets
        return case_targets(self.case)

    def targets(self, domains: tuple = ()) -> dict:
        from .targets import find_targets
        folder, every = self.source.get("engagement"), find_targets(self.case, list(domains)) if domains else self._targets
        if not folder:
            return every
        from .engagement import scope           # read again each time: what must not be touched can change
        r, first = results.targets_of(self.case, scope(folder), domains)
        return {**every, "items": r["items"], "count": r["count"], "servers": r["servers"], "servers_far": r["servers_far"], "left_out": r.get("left_out", []), "first": first}

    def findings(self) -> dict:
        # read again each time: a review can be added while the console is open
        from .advice import advise
        from .blocklist import build
        from .casebook import register_of
        folder, own, good, off = self.source.get("engagement"), "", None, []
        if folder:                      # the same list of known good things, and the same own domain, as the commands use
            from .engagement import UNKNOWN, kept_off, scope
            s = scope(folder)
            off = kept_off(s, self.case.campaign)
            own = (s["answers"].get("domain") or {}).get("value", "")
            own, good = "" if own == UNKNOWN else own, Path(folder) / "known-good.txt"
        reg = register_of(self.case, folder)
        return {"register": reg, "advice": advise(self.case, reg, off), "blocks": build(self.case, reg, good if good and good.exists() else None, own), "engagement": bool(folder)}

    def _read_host(self, name: str):
        case = self.case
        h = case.resolve_host(name)
        if not h:
            return None
        v = verify_package(case.packages[h])
        view = next(x for x in case.campaign["hosts"] if x["host"] == h)
        payload = host_payload(case.evidence[h], v["manifest"], {"ok": v["ok"], "files": v["files"]},
                               view.get("clock_text", ""),
                               corrected=bool(view.get("clock", {}).get("applied_seconds")))
        if seen := case.evidence[h].collections:        # each collection with its own custody, hashed again now
            each = [(c, verify_package(c["package"])) for c in seen]
            payload["collections"] = [{**c, "ok": x["ok"], "files": len(x["files"]), "bad": [f["name"] for f in x["files"] if not f["ok"]], "operator": x["manifest"].get("operator", ""),
                                       "collector_version": x["manifest"].get("collector_version", "")} for c, x in each]
            payload["custody"] = {"ok": all(x["ok"] for _, x in each), "files": [{**f, "name": f"{f['name']} (collected {c['label']})"} for c, x in each for f in x["files"]]}
            payload["manifest"] = {**v["manifest"], "warnings": case.evidence[h].collection_warnings}
            payload["memory"]["capture"] = [r for c, x in each for r in capture_rows(from_manifest(x["manifest"]))]
        return payload

    def host_page(self, name: str):
        # what must never be touched is read again each time: the answer can change while the console is open
        payload = self._host_view(name)
        if payload is None:
            return None
        said, folder, ev = "", self.source.get("engagement"), self.case.evidence[payload["host"]]
        if folder:
            from .engagement import UNKNOWN, kept_off, scope
            s = scope(folder)
            asked = (s["answers"].get("exclude") or {}).get("value", UNKNOWN) != UNKNOWN
            said = kept_off(s, self.case.campaign).get(payload["host"], "") if asked else "not asked"
        return {**payload, "collect_memory": memory_lines(payload["host"], payload["manifest"], said, ev.live_memory, ev.process_memory)}

    def asked_host(self, name: str) -> dict:
        page = self.host_page(name) if self.mode == "case" else self.single if self.mode == "host" else None
        if page is None or name.lower() != str(page["host"]).lower():
            raise HTTPException(status_code=404, detail=f"unknown host: {name}")
        return page["collect_memory"]


def create_app(source: dict | None = None):
    source = source or {}
    app = FastAPI(title="Air-Gapped Forensic Analyst", docs_url=None, redoc_url=None, default_response_class=_Json)
    console = {"view": View(source)}          # replaced as a whole, never changed

    if source.get("loopback"):                 # a web page that points its own name at this computer reads nothing either
        @app.middleware("http")
        async def _names(request: Request, call_next):
            if not loopback_name(request.headers.get("host", "")):
                return JSONResponse({"detail": "This console answers only to its own address."}, status_code=403)
            return await call_next(request)
    runs = source.get("runs") or collecting.Runs(source.get("out") or Path.cwd() / "afa-collections", source.get("collect", True))
    gate, work = Gate(runs.token, runs.allowed), Work()
    answerer = {"mode": source.get("mode") or "offline", "model": source.get("model")}      # who answers on the Ask pages

    def _view(request: Request) -> View:
        """What is open now. A page that still shows what was open before gets no answer: it would stand under the wrong case."""
        view, seen = console["view"], request.headers.get("x-afa-opened", "")
        if seen and seen != view.id:
            raise HTTPException(status_code=409, detail="Something else was opened in this console since this page was loaded. Load the page again.", headers={"X-AFA-Stale": "1"})
        return view

    def _network(v: str) -> bool:
        import ipaddress
        try:
            return "/" in v and bool(ipaddress.ip_network(v, strict=False))
        except ValueError:
            return False

    def _found(r: dict) -> dict:
        if r.get("error"):
            raise HTTPException(status_code=404, detail=str(r["error"]))
        return r

    def _press(request: Request, what: str) -> View:
        gate.change(request, what)
        return _view(request)

    def _need_case(request: Request) -> View:
        if (view := _view(request)).mode != "case":
            raise HTTPException(status_code=404, detail="not a case: open one first")
        return view

    def _show(got: dict) -> None:
        console["view"] = View(got)

    def _begin(title: str, do) -> dict:
        try:
            return work.start(title, do, person["name"])
        except Busy as e:
            raise HTTPException(status_code=409, detail=str(e)) from e

    def _said(fn, *args):
        """An expected failure as an answer in words."""
        try:
            return fn(*args)
        except (ValueError, OSError) as e:
            raise HTTPException(status_code=409, detail=str(e)) from e

    # ---- the start page: opening a case, a package or an engagement (gate.py says who may press) ----
    @app.get("/api/console")
    def console_state(request: Request):
        gate.here(request, "Opening a case")
        view = _view(request)
        return {"token": gate.token, "allowed": gate.allowed, "mode": view.mode, "places": opening.places() if gate.allowed else [], "recent": opening.recent() if gate.allowed else [],
                "sample": str(opening.SAMPLES) if opening.SAMPLES.is_dir() else ""}

    @app.post("/api/folder")
    def folder(request: Request, body: dict = Body(...)):
        _press(request, "Looking into folders")
        return _said(opening.look, body.get("path"), body.get("files") is True)

    def _open(path: str, say, note: bool = True) -> dict:
        got = opening.open_path(path, say)
        if note:
            opening.remember(path, got["kind"], got["case_id"])
        _show(got)
        return {"kind": got["kind"], "case_id": got["case_id"]}

    @app.post("/api/open")
    def open_(request: Request, body: dict = Body(...)):
        _press(request, "Opening a case")
        path = _said(opening._folder, body.get("path"))
        return _begin(f"Opening {path.name or path}", lambda say: _open(str(path), say, path != opening.SAMPLES))

    @app.post("/api/new")
    def new(request: Request, body: dict = Body(...)):
        _press(request, "Beginning an engagement")

        def do(say):
            return _open(str(opening.begin(body.get("folder"), str(body.get("case") or ""), str(body.get("customer") or ""))), say)
        return _begin("Beginning the engagement", do)

    @app.post("/api/forget")
    def forget(request: Request):
        _press(request, "Clearing the list")
        _said(opening.forget)
        return {"recent": opening.recent()}

    @app.get("/api/work/{job}")
    def follow(request: Request, job: str):
        gate.here(request)
        if not (s := work.state(job)):
            raise HTTPException(status_code=404, detail="unknown work")
        return s

    # ---- adding evidence to what is open (adding.py): register first, then check, then read ----
    person = {"name": ""}                       # who works here, asked once for each start; it stands in the register and the report

    def _engaged(request: Request, what: str) -> View:
        view = _press(request, what)
        if not view.source.get("engagement"):
            raise HTTPException(status_code=409, detail="Evidence is recorded in an engagement's register. Begin an engagement for this case first.")
        return view

    @app.post("/api/person")
    def who(request: Request, body: dict = Body(...)):
        _press(request, "Giving a name")
        name = " ".join(str(body.get("name") or "").split())[:100]
        if not name:
            raise HTTPException(status_code=409, detail="write a name")
        person["name"] = name
        return dict(person)

    @app.get("/api/evidence")
    def evidence(request: Request):
        gate.here(request, "The evidence register")
        view = _view(request)
        folder = view.source.get("engagement")
        out = {"engagement": str(folder or ""), "person": person["name"], "allowed": gate.allowed, "kinds": [{"id": k, "name": n, "what": w} for k, n, w in adding.KINDS], "sources": view.spec,
               "hosts": sorted(view.case.evidence) if view.mode == "case" else [], "case_id": str(view.case.campaign["case_id"] or "") if view.mode == "case" else "", "register": None, "requests": []}
        if folder:
            from .engagement import requests
            out["register"] = _said(adding.register, folder)
            out["unrecorded"] = _said(adding.unrecorded, folder, view.spec)
            out["problem"] = view.source.get("problem", "")
            out["requests"] = [{"id": r["id"], "what": r["what"]} for r in _said(requests, folder)["items"] if r["state"] in ("open", "asked", "part")]
        return out

    @app.post("/api/evidence/look")
    def evidence_look(request: Request, body: dict = Body(...)):
        view = _engaged(request, "Adding evidence")
        return _said(adding.look, view.source["engagement"], view.spec, str(body.get("kind") or ""), body.get("paths"))

    @app.post("/api/evidence")
    def evidence_add(request: Request, body: dict = Body(...)):
        view = _engaged(request, "Adding evidence")
        if not person["name"]:
            raise HTTPException(status_code=409, detail="Say who you are first: the name stands in the register.")
        if view.source.get("problem"):
            raise HTTPException(status_code=409, detail="The case behind this engagement could not be read, so nothing is added to it. Connect its evidence and open the engagement again.")
        kind, opts = str(body.get("kind") or ""), {k: str(body.get(k) or "")[:500] for k in ("from", "via", "note", "zone", "year", "host", "request")}
        if kind == "volatility":
            opts["host"] = view.case.resolve_host(opts["host"]) if view.mode == "case" else ""
        _said(adding.look, view.source["engagement"], view.spec, kind, body.get("paths"))

        def do(say):
            got = adding.add(view.source["engagement"], view.spec, kind, body.get("paths"), {**opts, "part": body.get("part") is True, "by": person["name"]}, say, sorted(view.case.evidence) if view.mode == "case" else ())
            if got.get("only_recorded"):
                return {"entries": got["entries"], "recorded": got["recorded"], "only_recorded": True, **({"next": got["next"]} if got.get("next") else {})}
            _show(got)
            return {"entries": got["entries"], "recorded": got["recorded"], "open": bool(got.get("case"))}
        return _begin("Adding evidence", do)

    @app.post("/api/evidence/record")
    def evidence_record(request: Request, body: dict = Body(...)):
        """What the case rests on already, into the register."""
        view = _engaged(request, "Recording evidence")
        if not person["name"]:
            raise HTTPException(status_code=409, detail="Say who you are first: the name stands in the register.")
        return _begin("Recording what is open", lambda say: {"recorded": len(adding.record(view.source["engagement"], view.spec, person["name"], say))})

    @app.post("/api/engage")
    def engage(request: Request, body: dict = Body(...)):
        """An engagement for the case that is open."""
        view = _press(request, "Beginning an engagement")
        if view.mode != "case" or view.source.get("engagement"):
            raise HTTPException(status_code=409, detail="There is no open case without an engagement.")

        def do(say):
            folder = adding.begin_for(body.get("folder"), view.spec, str(body.get("case") or ""), str(body.get("customer") or ""))
            opening.remember(folder, "engagement", folder.name)
            _show({**view.source, "case": view.case, "engagement": folder, "spec": view.spec})
            return {"folder": str(folder)}
        return _begin("Beginning the engagement", do)

    @app.post("/api/register/check")
    def register_check(request: Request, body: dict = Body(...)):
        from .register import verify
        path = Path(_engaged(request, "Checking the register").source["engagement"]) / "evidence-register.jsonl"
        return _begin("Checking the evidence register", lambda say: verify(path, rehash=body.get("rehash") is True, tick=say))

    @app.get("/api/checks")
    def light_checks(request: Request):
        return _need_case(request).checks

    # ---- a USB drive for hosts without a way in over the network (usbkit.py) ----
    @app.get("/api/kits")
    def kits(request: Request):
        folder = _engagement(request)
        view = _view(request)
        from .engagement import UNKNOWN, make_plan, scope
        s = _said(scope, folder)
        return {**_said(usbkit.status, folder, sorted(view.case.evidence) if view.mode == "case" else ()), "days": make_plan(s)["days"], "asked": (s["answers"].get("exclude") or {}).get("value", UNKNOWN) != UNKNOWN,
                "limits": collecting.NUMBERS, "person": person["name"]}

    @app.post("/api/kits")
    def kit_write(request: Request, body: dict = Body(...)):
        return _write(request, "Writing a drive", lambda view, folder: {"path": str(usbkit.write(folder, body.get("folder"), str(body.get("check") or ""), body.get("options"), person["name"], [w for w in usbkit.MAC_LISTS if body.get(f"mac_{w}") is True]))})

    @app.post("/api/kits/list")
    def kit_list(request: Request, body: dict = Body(...)):
        return _write(request, "Writing the list onto a drive", lambda view, folder: usbkit.renew(folder, str(body.get("path") or "")) or {"ok": True})

    @app.post("/api/kits/take")
    def kit_take(request: Request, body: dict = Body(...)):
        view = _engaged(request, "Taking what is on the drive")
        if not person["name"]:
            raise HTTPException(status_code=409, detail="Say who you are first: the name stands in the register.")
        if view.source.get("problem"):
            raise HTTPException(status_code=409, detail="The case behind this engagement could not be read, so nothing is added to it. Connect its evidence and open the engagement again.")

        def do(say):
            got = usbkit.take(view.source["engagement"], view.spec, str(body.get("path") or ""), person["name"], say, sorted(view.case.evidence) if view.mode == "case" else ())
            taken, left = got.pop("taken"), got.pop("left")
            _show(got)
            return {"taken": taken, "left": left, "entries": got["entries"]}
        return _begin("Taking what is on the drive", do)

    # ---- one place for everything that runs ----
    @app.get("/api/runs")
    def everything(request: Request):
        gate.here(request, "Running jobs")
        _view(request)
        live = [{**s, "case_id": runs._live[s["id"]]["job"]["case_id"]} for s in map(runs.state, reversed(list(runs._live)))]
        return {"work": work.all(), "collections": live, "earlier": [e for e in runs.earlier() if e["id"] not in runs._live], "folder": str(runs.out), "allowed": gate.allowed}

    @app.post("/api/work/{job}/stop")
    def work_stop(request: Request, job: str):
        gate.change(request, "Stopping")        # also from a page of an older case: it is the only one that may be left
        if not (s := work.stop(job)):
            raise HTTPException(status_code=404, detail="unknown work")
        return s

    # ---- which answerer the Ask pages use ----
    @app.get("/api/answerer")
    def answerer_(request: Request):
        from .providers import local_models
        gate.here(request, "The answerer")
        return {**answerer, "models": local_models(), "allowed": gate.allowed}

    @app.post("/api/answerer")
    def answerer_set(request: Request, body: dict = Body(...)):
        from .providers import local_models
        _press(request, "Choosing who answers")
        mode, model = str(body.get("mode") or ""), str(body.get("model") or "")
        if mode not in ("offline", "local"):
            raise HTTPException(status_code=409, detail="The page can choose the fixed rules or a model on this computer. Cloud mode sends evidence out, so it is only an option at the start.")
        if mode == "local" and model not in local_models():
            raise HTTPException(status_code=409, detail="That model is not on this computer, or Ollama is not running.")
        answerer.update(mode=mode, model=model if mode == "local" else None)
        return dict(answerer)

    # ---- the engagement, step by step (engagement.py, casebook.py) ----
    def _engagement(request: Request) -> Path:
        gate.here(request, "The engagement")
        if not (folder := _view(request).source.get("engagement")):
            raise HTTPException(status_code=404, detail="no engagement is open")
        return Path(folder)

    def _write(request: Request, what: str, fn):
        """One change to the engagement's lists, by the person who works here."""
        view = _engaged(request, what)
        if not person["name"]:
            raise HTTPException(status_code=409, detail="Say who you are first: the name stands with it.")

        def once():
            with LOCK:
                return fn(view, Path(view.source["engagement"]))
        return _said(once)

    @app.get("/api/scope")
    def scope_(request: Request):
        from .engagement import scope
        return {**_said(scope, _engagement(request)), "person": person["name"]}

    @app.post("/api/scope")
    def scope_answer(request: Request, body: dict = Body(...)):
        from .engagement import answer, scope
        given = body.get("answers") if isinstance(body.get("answers"), dict) else {}
        return _write(request, "Answering", lambda view, folder: (answer(folder, {str(k): v if isinstance(v, str) else str(v) for k, v in given.items()}, person["name"]), scope(folder))[1])

    @app.get("/api/plan")
    def plan(request: Request):
        from .engagement import make_plan, requests, runbook_title, scope
        folder = _engagement(request)
        p = _said(lambda: make_plan(scope(folder)))
        have = {r["key"]: r["id"] for r in _said(requests, folder)["items"] if r["key"]}
        return {**p, "steps": [{**s, "page": runbook_title(s["runbook"]) if s["runbook"] else "", "asked": have.get(s["key"], "")} for s in p["steps"]]}

    @app.get("/api/pages")
    def pages(request: Request):
        from .engagement import runbook_names, runbook_title
        _view(request)
        return {"pages": [{"name": n, "title": runbook_title(n)} for n in runbook_names()]}

    @app.get("/api/pages/{name}")
    def page_(request: Request, name: str):
        from .document import from_markdown
        from .engagement import runbook, runbook_names
        _view(request)
        if name not in runbook_names():
            raise HTTPException(status_code=404, detail="no such page")
        return {"blocks": from_markdown(runbook(name))}

    @app.get("/api/requests")
    def requests_(request: Request):
        from .engagement import requests
        return {**_said(requests, _engagement(request)), "person": person["name"]}

    @app.post("/api/requests")
    def request_add(request: Request, body: dict = Body(...)):
        from . import engagement as eng
        text = lambda k: str(body.get(k) or "").strip()[:2000]     # noqa: E731

        def do(view, folder):
            if text("id"):
                if text("action") in ("received", "part"):
                    raise ValueError("A request is settled by files. Add them as evidence and name the request there.")
                return eng.set_request(folder, text("id"), text("action"), person["name"], text("to"), text("due"), text("note"))
            return eng.request(folder, text("what"), text("why"), text("runbook"), "", person["name"])
        return _write(request, "Changing a request", do)

    @app.post("/api/review")
    def review_(request: Request, body: dict = Body(...)):
        from .casebook import register_of, review
        text = lambda k: str(body.get(k) or "")[:2000]     # noqa: E731

        def do(view, folder):
            if view.mode != "case":
                raise ValueError("There is no evidence to review yet.")
            items = register_of(view.case, folder)["items"]
            f = next((x for x in items if x["id"] == text("finding")), None)
            if f and f["digest"] != text("digest"):         # what the person read is what the person decides about
                raise ValueError("This finding changed since the page was loaded. Load the page again and read it once more.")
            return review(folder, items, text("finding"), text("decision"), person["name"], text("reason"))
        return _write(request, "Reviewing", do)

    @app.post("/api/sign-off")
    def sign_off_(request: Request, body: dict = Body(...)):
        from .casebook import sign_off

        def do(view, folder):
            if view.mode != "case":
                raise ValueError("There is no evidence to sign off yet.")
            if body.get("understood") is not True:
                raise ValueError("Read what a sign-off means, and say that you did.")
            return sign_off(folder, view.case, person["name"], str(body.get("note") or "")[:2000], str(body.get("state") or ""))
        return _write(request, "Signing off", do)

    # ---- results as files (results.py) ----
    written: dict[str, Path] = {}               # what went into a folder outside an engagement, by a name of its own

    @app.get("/api/results")
    def results_(request: Request):
        gate.here(request, "The files")
        view = _view(request)
        folder = view.source.get("engagement")
        have = {"engagement": bool(folder), "case": view.mode == "case", "host": view.mode in ("case", "host"), "checks": bool(view.source.get("checks"))}
        hosts = sorted(view.case.evidence) if view.mode == "case" else [view.evidence[0].host] if view.mode == "host" else []
        rows = [{"id": k, "title": t, "what": w, "host": "host" in needs} for k, t, w, needs in results.RESULTS if all(have[n] for n in needs)]
        files = [{**f, "from": ""} for f in results.there(Path(folder))] if folder else [{"name": p.name, "from": k, "size": p.stat().st_size, "at": p.stat().st_mtime} for k, p in reversed(written.items()) if p.is_file()]
        return {"results": rows, "hosts": hosts, "folder": str(folder or ""), "files": files, "allowed": gate.allowed}

    @app.post("/api/results")
    def results_make(request: Request, body: dict = Body(...)):
        view = _press(request, "Writing a file")
        kind, folder, name = str(body.get("id") or ""), view.source.get("engagement"), str(body.get("host") or "")
        ev = None
        if kind.startswith("host-"):
            if view.mode == "case":
                name = view.case.resolve_host(name)
                ev = view.case.evidence.get(name)
            elif view.mode == "host":
                ev = view.evidence[0]
                name = ev.host
        given = _said(_indicators, body)
        d = results.Desk(case=view.case if view.mode == "case" else None, engagement=Path(folder) if folder else None, host=name, evidence=ev, zone=str(body.get("zone") or "").strip()[:60], rehash=body.get("rehash") is True,
                         by=person["name"], indicators=given, from_analysis=body.get("from_analysis") is not False, checks=view.source.get("checks") or [], page=str(body.get("page") or ""))
        home = Path(folder) if folder else _said(opening._folder, body.get("folder"))

        def do(say):
            say("Writing it")
            try:
                names = results.write(kind, d, home, body.get("replace") is True, say)
            except results.Exists as e:
                return {"exists": e.names}
            out = []
            for n in names:
                key = ""
                if not folder:
                    key = f"f{len(written)}"
                    written[key] = home / n
                out.append({"name": n, "from": key})
            return {"files": out, "folder": str(home), "said": d.said}
        return _begin(results.TITLES.get(kind, "Writing"), do)

    @app.get("/api/results/file")
    def results_file(request: Request, name: str = "", opened: str = "", key: str = Query("", alias="from")):
        gate.here(request, "The files")
        view = _view(request)
        if opened != view.id:                   # a link cannot send the header, so it carries the name of its page's case
            raise HTTPException(status_code=409, detail="Something else was opened in this console since that page was loaded. Load the page again.")
        folder = view.source.get("engagement")
        path = written.get(key) if key else Path(folder) / name if folder and name in {f["name"] for f in results.there(Path(folder))} else None
        if path is None or not path.is_file():
            raise HTTPException(status_code=404, detail="That file is not here.")
        # a report quotes what an attacker wrote: it is shown without scripts and without the console's own rights
        return Response(path.read_bytes(), media_type=results.SHOWN.get(path.suffix.lower(), "application/octet-stream"), headers={
            "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:", "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f"{'attachment' if path.suffix.lower() == '.docx' else 'inline'}; filename*=UTF-8''{quote(path.name)}"})

    def _indicators(body: dict) -> list[dict]:
        from .intel import parse_intel
        text = str(body.get("indicators") or "")
        if len(text) > 2_000_000:
            raise ValueError("That list is too long for the page.")
        return parse_intel(text.splitlines()) if text.strip() else []

    @app.post("/api/sweep")
    def sweep(request: Request, body: dict = Body(...)):
        view = _press(request, "Sweeping")
        if view.mode != "case":
            raise HTTPException(status_code=409, detail="A sweep needs an open case.")
        d = results.Desk(case=view.case, indicators=_said(_indicators, body), from_analysis=body.get("from_analysis") is not False)
        if not d.indicators and not d.from_analysis:
            raise HTTPException(status_code=409, detail="Give indicators, or let the sweep use what the analysis found.")
        return _begin("Sweeping every host", lambda say: results.sweep(d))

    @app.post("/api/verify")
    def verify_(request: Request, body: dict = Body(...)):
        """Every package of what is open, hashed again now, and a memory image held against what the packages recorded."""
        view = _press(request, "Checking the packages")
        if view.mode not in ("case", "host") or view.mode == "host" and not view.source.get("package"):
            raise HTTPException(status_code=409, detail="There is no package to check.")
        packages = [(h, p) for h in view.case.packages for p in view.case.packages_of(h)] if view.mode == "case" else [(view.evidence[0].host, view.source["package"])]
        image = _said(opening._folder, body.get("image")) if body.get("image") else None

        def do(say):
            from .capture import check_image
            if image and not image.is_file():
                raise ValueError(f"{image} is not a file")
            out, taken = [], []
            for host, path in packages:
                say(host)
                v = verify_package(path)
                out.append({"host": host, "ok": v["ok"], "files": len(v["files"]), "bad": [f["name"] for f in v["files"] if not f["ok"]]})
                taken += [{**f, "path": f"{f['path']}, taken from {host}"} for f in from_manifest(v["manifest"]).get("files", [])]
            for r in view.case.campaign["rejected"] if view.mode == "case" else []:
                out.append({"host": Path(r["package"]).name, "ok": False, "files": 0, "bad": [], "left_out": r["reason"]})
            if image:
                say(f"Hashing {image.name}")
            return {"packages": out, "ok": all(r["ok"] for r in out), "image": check_image({"files": taken}, image) if image else None}
        return _begin("Hashing every package again", do)

    # ---- collecting memory at the push of a button (collecting.py says what guards it) ----
    @lru_cache(maxsize=8)
    def _collected(run: str, path: Path):
        v = verify_package(path)
        ev, manifest = load_package(path, verify=False)     # a broken seal is shown, not hidden
        return {**host_payload(ev, manifest, {"ok": v["ok"], "files": v["files"]}), "run": {"id": run, "folder": str(path.parent), "package": str(path), "collected_at": manifest.get("collected_at", "")}}

    # ---- investigating and hunting on its own (investigating.py says what fences it) ----
    def _busy() -> str:
        going = next((r for r in map(runs.state, list(runs._live)) if r["state"] in collecting.OPEN), None)
        return f"A collection from {going['host']} is still running. One at a time." if going else ""

    inv = source.get("investigations") or investigating.Investigations(runs.out, runs.allowed)
    inv._busy = _busy

    def _fence(view: View) -> dict | None:
        """The engagement's own answers, read again each time."""
        if not (folder := view.source.get("engagement")):
            return None
        from .engagement import UNKNOWN, look_back, scope
        s = _said(scope, folder)
        say = lambda k: (s["answers"].get(k) or {}).get("value", UNKNOWN)       # noqa: E731
        return {"case_id": s["case_id"], "exclude": say("exclude"), "domain": "" if say("domain") == UNKNOWN else say("domain"),
                "days": look_back(s), "noticed": "" if say("noticed_at") == UNKNOWN else say("noticed_at")}

    @app.get("/api/investigate")
    def investigate_state(request: Request):
        gate.here(request, "Investigating")
        view = _view(request)
        live = [inv.state(r) for r in reversed(list(inv._live))]
        return {"token": gate.token, "allowed": gate.allowed, "why_not": inv.why_not(), "why_not_servers": inv.why_not("servers"), "runs": live, "earlier": inv.earlier(), "engagement": _fence(view), "folder": str(inv.out), "numbers": investigating.NUMBERS, "computer": socket.gethostname(),
                "case": {"case_id": str(view.case.campaign["case_id"] or ""), "hosts": [*sorted(view.case.evidence), *sorted(view.case.servers)]} if view.mode == "case" else None, "person": person["name"], "sample": source.get("sample") is True}

    @app.post("/api/investigate")
    def investigate_start(request: Request, body: dict = Body(...)):
        view = _press(request, "Investigating")
        try:
            if name := " ".join(str(body.get("by") or "").split())[:100]:
                person["name"] = name
            want = investigating.asked({**body, "by": person["name"]}, _fence(view), view.mode == "case",
                                       [x for t in view.targets()["items"] for x in (t["target"], *t["addresses"])] if view.mode == "case" and body.get("list_is_scope") is True else ())
            if want["start"] == "case" and not want["case_id"]:
                want["case_id"] = str(view.case.campaign["case_id"] or "")
            return inv.start(want, person["name"], sorted(view.case.every_package()) if want["start"] == "case" else [], {k: list(view.spec.get(k) or []) for k in ("linux", "esxi", "vcenter")} if want["start"] == "case" else None)
        except collecting.Refused as e:
            raise HTTPException(status_code=409, detail=str(e)) from e

    @app.get("/api/investigate/{run}")
    def investigate_follow(request: Request, run: str):
        gate.here(request, "Investigating")
        if not (s := inv.state(run)):
            raise HTTPException(status_code=404, detail="unknown run")
        return s

    @app.post("/api/investigate/{run}/stop")
    def investigate_stop(request: Request, run: str):
        gate.change(request, "Stopping")
        if not (s := inv.stop(run)):
            raise HTTPException(status_code=404, detail="unknown run")
        return s

    @app.post("/api/investigate/{run}/open")
    def investigate_open(request: Request, run: str, body: dict = Body(...)):
        """What a run brought, on the screen. In an open engagement of the same case it goes into the register first, like all evidence."""
        view, hunt = _press(request, "Opening a case"), body.get("hunt") is True
        s = inv.state(run)
        if not s or not (s["can_open_hunt"] if hunt else s["can_open"]):
            raise HTTPException(status_code=409, detail="There is nothing to open from that run.")
        spec, folder = inv.spec(run, hunt), view.source.get("engagement")
        into = folder and not hunt and (_fence(view) or {}).get("case_id") == s["case_id"]
        if into and not (person["name"] or s["operator"]):
            raise HTTPException(status_code=409, detail="Say who you are first: the name stands in the evidence register.")

        def do(say):
            if into:
                had = {str(Path(p)).lower() for p in adding.paths_of(view.spec)}
                new = [p for p in inv.new_packages(run) if str(Path(p)).lower() not in had]
                now, got = view.spec, None
                note = {"from": "AFA", "via": "the network, by AFA's own collector", "note": f"Run {run}", "by": person["name"] or s["operator"]}
                fresh = {k: [p for p in v if str(Path(p)).lower() not in had] for k, v in inv.new_servers(run).items()}
                for kind, paths in (("packages", new), *fresh.items(), ("checks", [c for c in spec.get("checks", []) if str(Path(c)).lower() not in had])):
                    if paths:
                        got = adding.add(folder, now, kind, paths, note, say, sorted(view.case.evidence) if view.mode == "case" else ())
                        now = got["spec"]
                if got:
                    _show(got)
                return {"kind": "engagement", "case_id": s["case_id"], "added": len(new) + (s["server_count"] if any(fresh.values()) else 0)}
            if hunt:
                got = {**opening.read_case(spec, say), "kind": "case"}
                opening.remember(spec["packages"], "case", got["case"].campaign["case_id"])
            else:
                got = inv.settle(run, person["name"], say)
                opening.remember(got["engagement"], "engagement", s["case_id"])
                person["name"] = person["name"] or s["operator"]
            _show(got)
            return {"kind": got["kind"], "case_id": got["case"].campaign["case_id"], "added": 0}
        return _begin("Opening the light packages" if hunt else "Putting the case together", do)

    @app.get("/api/complete")
    def complete_(request: Request):
        from .complete import judge
        view = _need_case(request)
        mine = [h.get("collection") for k in ("linux", "esxi", "vcenter") for h in (view.case.campaign.get(k) or {}).get("hosts") or []]
        return judge(view.case, inv.record_for(view.case.every_package()), inv.servers_for(mine))

    @app.get("/api/collect")
    def collect_state(request: Request, host: str):
        gate.here(request, "Collecting")
        line = _view(request).asked_host(host)
        going = next((r for r in map(runs.state, list(runs._live)) if r["state"] in collecting.OPEN), None)
        if going and line["case_id"] not in {h["case_id"] for h in going["hosts"]}:       # said, and not followed on this case's pages
            going = {"other_case": True, "host": going["host"]}
        return {"token": runs.token, "why_not": runs.why_not(), "target": line["target"], "here": runs.on_this_computer(line["host"]),
                "limits": collecting.NUMBERS, "finished": runs.finished(line["host"], line["case_id"]), "running": going}

    @app.post("/api/collect")
    def collect_start(request: Request, body: dict = Body(...)):
        gate.press(request, "Collecting")
        view, more = _view(request), body.get("others") if isinstance(body.get("others"), list) else []
        try:                    # each host is looked up and held against the exclusions by itself
            if going := inv.running():
                raise collecting.Refused(f"{investigating.NAMES[going['kind']]} is still running. One at a time.")
            return runs.start(view.asked_host(str(body.get("host", ""))), str(body.get("check", "")), body.get("ask_account") is not False, options=body.get("options"), capture=body.get("capture"),
                              others=[view.asked_host(str(h)) for h in more[:collecting.MOST_HOSTS]])
        except collecting.Refused as e:
            raise HTTPException(status_code=409, detail=str(e)) from e

    @app.post("/api/collect/{run}/stop")
    def collect_stop(request: Request, run: str):
        gate.change(request, "Stopping")
        try:
            s = runs.stop(run)
        except collecting.Refused as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
        if not s:
            raise HTTPException(status_code=404, detail="unknown collection")
        return s

    @app.get("/api/collect/{run}")
    def collect_follow(request: Request, run: str):
        gate.here(request, "Collecting")
        if not (s := runs.state(run)):
            raise HTTPException(status_code=404, detail="unknown collection")
        return s

    @app.get("/api/collect/{run}/host/{name}")
    def collect_result(request: Request, run: str, name: str):
        gate.here(request, "Collecting")
        line = _view(request).asked_host(name)
        path = runs.package(run, line["host"], line["case_id"])
        if path is None:
            raise HTTPException(status_code=404, detail="That collection has no package of this host.")
        return {**_collected(run, path), "collect_memory": line}

    # ---- routes -----------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def index():
        return (STATIC / "index.html").read_text(encoding="utf-8")

    @app.get("/api/mode")
    def mode():
        view = console["view"]
        out = {"mode": view.mode, "opened": view.id}
        if view.mode == "case":
            c = view.case.campaign
            return {**out, "case_id": c["case_id"], "hosts": [h["host"] for h in c["hosts"]], "servers": [h["host"] for h in c.get("servers") or []],
                    "entry_host": c["entry_host"], "engagement": bool(view.source.get("engagement"))}
        return {**out, "host": view.evidence[0].host} if view.mode == "host" else out

    @app.get("/api/engagement")
    def engagement(request: Request):
        view = _view(request)
        if not (folder := view.source.get("engagement")):
            raise HTTPException(status_code=404, detail="no engagement is open")
        from .engagement import requests, scope
        s, r = _said(scope, folder), _said(requests, folder)
        return {"case_id": s["case_id"], "customer": s["customer"], "started": s.get("started", ""), "folder": str(folder), "questions": len(s["questions"]), "open": s["open"],
                "waiting": r["waiting"], "overdue": r["overdue"], "requests": r["count"], "problems": r["problems"], "problem": view.source.get("problem", "")}

    @app.get("/api/case")
    def case(request: Request):
        view = _view(request)
        if view.mode == "case":   # the entry host's pages; /api/host/<name> for any other host
            c = view.case.campaign
            if not c["hosts"]:
                raise HTTPException(status_code=404, detail="no Windows host is in this case")
            return view.host_page(c["entry_host"] or c["hosts"][0]["host"])
        if view.mode != "host":
            raise HTTPException(status_code=404, detail="nothing is open yet")
        return view.single

    @app.get("/api/campaign")
    def campaign(request: Request):
        return _need_case(request).campaign

    @app.get("/api/graph")
    def graph(request: Request):
        return _need_case(request).graph

    @app.post("/api/targets")
    def targets_with(request: Request, body: dict = Body(...)):
        """The same list, with the domains of the person's own indicators looked for as well. Writes nothing."""
        _press(request, "Looking for hosts")
        given = _said(_indicators, body)
        view, domains = _need_case(request), tuple(i["value"] for i in given if i["type"] == "domain")
        logs = sorted(h for h, ev in view.case.evidence.items() if ev.dns_server)
        said = ("There was no domain among them, so nothing more could be looked for." if not domains else
                f"Looked for {len(domains)} domain(s) in the DNS server log of {', '.join(logs)}." if logs else
                "No host of this case brought a DNS server log, so nobody can say from here who asked for them. That is not a clean result.")
        return {**_said(view.targets, domains), "looked": said}

    @app.get("/api/vpn")
    def vpn_sessions(request: Request):
        rows = (_need_case(request).source.get("vpn") or {}).get("sessions") or []
        keep = ("user", "vendor", "public_ip", "assigned_ip", "start", "stated", "end", "end_stated", "ended", "note")
        return {"count": len(rows), "rows": [{**{k: s.get(k, "") for k in keep}, "source": s["sources"][0]} for s in rows[:2000]]}

    @app.get("/api/known-good")
    def known_good(request: Request):
        p = _engagement(request) / "known-good.txt"
        return {"text": _said(p.read_text, "utf-8") if p.exists() else ""}

    @app.post("/api/known-good")
    def known_good_set(request: Request, body: dict = Body(...)):
        text = str(body.get("text") or "")

        def do(view, folder):
            from .intel import parse_intel
            if len(text) > 2_000_000:
                raise ValueError("That list is too long for the page.")
            odd = [i["value"] for i in parse_intel(text.splitlines()) if i["type"] not in ("ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5") and not _network(i["value"])]
            if odd or text.strip() and not parse_intel(text.splitlines()):
                raise ValueError("Write one hash, address, network or site on a line. This is none: " + (", ".join(x[:60] for x in odd[:5]) or "the whole text"))
            p = folder / "known-good.txt"
            if text.strip():
                p.write_text(text.replace("\r\n", "\n").strip() + "\n", encoding="utf-8", newline="\n")
            else:
                p.unlink(missing_ok=True)
            return {"text": p.read_text("utf-8") if p.exists() else ""}
        return _write(request, "Changing the list of known good things", do)

    @app.get("/api/stack")
    def rare(request: Request, kind: str = "", host: str = ""):
        return _found(_need_case(request).stack(kind, host))

    @app.get("/api/hunt")
    def hunt(request: Request, host: str = ""):
        return _found(_need_case(request).hunt(host))

    @app.get("/api/targets")
    def targets(request: Request):
        return _said(_need_case(request).targets)

    @app.get("/api/findings")
    def findings(request: Request):
        return _need_case(request).findings()

    @app.get("/api/host/{name}")
    def host(request: Request, name: str):
        payload = _need_case(request).host_page(name)
        if payload is None:
            raise HTTPException(status_code=404, detail=f"unknown host: {name}")
        return payload

    @app.post("/api/ask")
    def ask(request: Request, payload: dict):
        view = _view(request)
        question = payload.get("question", "")
        mode, model = answerer["mode"], answerer["model"]
        if view.mode not in ("case", "host"):
            raise HTTPException(status_code=404, detail="nothing is open yet")
        try:
            return _answer(view, question, mode, model, payload)
        except Exception as e:              # a model that stopped, one that is not there, or one that is not on this computer
            if mode == "offline":
                raise
            raise HTTPException(status_code=409, detail=f"The model did not answer: {e}. The fixed rules always do: choose them above.") from e

    def _answer(view: View, question: str, mode: str, model: str | None, payload: dict) -> dict:
        from .providers import CaseOfflinePlanner, LocalOllamaProvider, get_provider
        if view.mode == "case":
            case_ = view.case
            host_name = case_.resolve_host(payload.get("host") or "")
            if mode not in ("offline", "local"):
                return {"text": "Questions about a case run offline or against a local model; "
                                "cloud mode is not offered for a case.", "grounded": False,
                        "tool_calls": []}
            if host_name:   # a question asked on one host's pages is about that host
                provider = get_provider(mode, model)
                ans = provider.investigate(question, case_.evidence[host_name])
            elif mode == "local":
                ans = LocalOllamaProvider(model=model or "llama3.1").investigate_case(
                    question, case_)
            else:
                ans = CaseOfflinePlanner().investigate(question, case_)
        else:
            provider = get_provider(mode, model)
            ans = provider.investigate(question, view.evidence[0])
        return {"text": ans.text, "grounded": ans.grounded, "by": "the fixed rules" if mode == "offline" else f"{model or 'a model'}, {'on this computer' if mode == 'local' else 'in the cloud'}",
                "tool_calls": [{"name": c.name, "args": c.args} for c in ans.tool_calls]}

    return app


def serve(source: dict | None = None, host: str = "127.0.0.1", port: int = 8420, open_page: bool = False):
    """Port 0 takes a free one. With `open_page` the page opens in this computer's browser once the console answers."""
    import socket
    import uvicorn
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    if sys.platform != "win32":             # on Windows this option would let two programs share the port
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, port))
    except OSError:
        if not open_page:
            raise
        sock.bind((host, 0))                # started by a double click: any free port will do
    sock.listen(128)                        # from here on the address answers, so the browser cannot come too early
    port = sock.getsockname()[1]
    here = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)       # "every address" is none that a browser can open
    address = f"http://{f'[{here}]' if ':' in here else here}:{port}/"
    print(f"\n  Air-Gapped Forensic Analyst: {address}\n  Close this window, or press Ctrl+C in it, to stop.\n", flush=True)
    if open_page:
        import threading
        import webbrowser
        threading.Thread(target=webbrowser.open, args=(address,), daemon=True).start()     # a browser in a terminal would not come back
    try:
        uvicorn.Server(uvicorn.Config(create_app({**(source or {}), "loopback": host.lower() in LOOPBACK}), log_level="warning")).run(sockets=[sock])
    except KeyboardInterrupt:               # how a person stops it
        pass
