"""A local web GUI for the air-gapped forensic analyst.

Runs entirely on the analyst's box: FastAPI binds to 127.0.0.1, serves a
single-page app, and exposes the same deterministic engine over JSON. No egress,
no build step, no external assets — consistent with the air-gap posture.

Two modes:
  * one host:  `afa gui --package <pkg>` (or the bundled sample with no arguments);
  * a case:    `afa gui --packages <dir|glob>` opens the campaign view (attack path
    with each hop's method, leads, unified timeline, shared indicators, ATT&CK
    rollup, host clocks, custody, questions across the case) and every host's own
    pages, on the case's corrected clock.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import collecting
from .brief import build_brief, render_brief
from .execution import amcache_entries, execution_evidence, srum_usage
from .exfil import staging_exfiltration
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
        "memory": {"live": live_memory(ev), "code": process_memory(ev), "lsa": lsa_packages(ev), "image": memory_analysis(ev), "volatile": volatile_state(ev)},
        "execution": {"blind_spots": ran["blind_spots"], "total": ran["count"], "ran": ran["ran_count"],
                      "amcache_total": len(ev.amcache), "amcache_note": amcache_entries(ev)["note"],
                      "srum": {k: srum[k] for k in ("covers", "limits", "note", "ran_count")}},
    }


def create_app(source: dict | None = None):
    source = source or {}
    case_mode = bool(source.get("packages"))
    app = FastAPI(title="Air-Gapped Forensic Analyst", docs_url=None, redoc_url=None)

    # ---- one host -------------------------------------------------------
    @lru_cache(maxsize=1)
    def _evidence():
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

    @lru_cache(maxsize=1)
    def _single_payload():
        ev, manifest, custody = _evidence()
        return {**host_payload(ev, manifest, custody), "collect_memory": memory_lines(ev.host, manifest, "", ev.live_memory, ev.process_memory)}

    # ---- a case ---------------------------------------------------------
    @lru_cache(maxsize=1)
    def _case():
        from .correlate import open_case
        return open_case(source["packages"], velociraptor=source.get("velociraptor"), vpn=source.get("vpn"), esxi=source.get("esxi"), linux=source.get("linux"), vcenter=source.get("vcenter"))

    @lru_cache(maxsize=1)
    def _campaign_payload():
        from .report import _case_graph_svg
        c = _case().campaign
        return {**c, "graph_svg": _case_graph_svg(c)}

    @lru_cache(maxsize=1)
    def _graph_payload():
        from .case_tools import build_case_graph
        return build_case_graph(_case())

    @lru_cache(maxsize=1)
    def _stack_payload():
        from .case_tools import case_rare_items
        return case_rare_items(_case())

    @lru_cache(maxsize=1)
    def _hunt_payload():
        from .case_tools import case_hunt
        return case_hunt(_case())

    @lru_cache(maxsize=1)
    def _targets_payload():
        from .case_tools import case_targets
        return case_targets(_case())

    def _findings_payload():
        # read again each time: a review can be added while the console is open
        from .advice import advise
        from .blocklist import build
        from .casebook import register_of
        folder, own, good, off = source.get("engagement"), "", None, []
        if folder:                      # the same list of known good things, and the same own domain, as the commands use
            from .engagement import UNKNOWN, kept_off, scope
            s = scope(folder)
            off = kept_off(s, _case().campaign)
            own = (s["answers"].get("domain") or {}).get("value", "")
            own, good = "" if own == UNKNOWN else own, Path(folder) / "known-good.txt"
        reg = register_of(_case(), folder)
        return {"register": reg, "advice": advise(_case(), reg, off), "blocks": build(_case(), reg, good if good and good.exists() else None, own), "engagement": bool(folder)}

    @lru_cache(maxsize=64)
    def _host_view(name: str):
        case = _case()
        h = case.resolve_host(name)
        if not h:
            return None
        v = verify_package(case.packages[h])
        view = next(x for x in case.campaign["hosts"] if x["host"] == h)
        return host_payload(case.evidence[h], v["manifest"], {"ok": v["ok"], "files": v["files"]},
                            view.get("clock_text", ""),
                            corrected=bool(view.get("clock", {}).get("applied_seconds")))

    def _host_page(name: str):
        # what must never be touched is read again each time: the answer can change while the console is open
        payload = _host_view(name)
        if payload is None:
            return None
        said, folder, ev = "", source.get("engagement"), _case().evidence[payload["host"]]
        if folder:
            from .engagement import UNKNOWN, kept_off, scope
            s = scope(folder)
            asked = (s["answers"].get("exclude") or {}).get("value", UNKNOWN) != UNKNOWN
            said = kept_off(s, _case().campaign).get(payload["host"], "") if asked else "not asked"
        return {**payload, "collect_memory": memory_lines(payload["host"], payload["manifest"], said, ev.live_memory, ev.process_memory)}

    def _need_case():
        if not case_mode:
            raise HTTPException(status_code=404, detail="not a case: start with --packages")

    # ---- collecting memory at the push of a button (collecting.py says what guards it) ----
    runs = source.get("runs") or collecting.Runs(source.get("out") or Path.cwd() / "afa-collections", source.get("collect", True))

    def _only_here(request: Request, press: bool = False):
        host = request.headers.get("host", "")
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 or host.startswith("[") and not host.endswith("]") else host
        origin, peer = request.headers.get("origin"), request.client.host if request.client else ""
        if peer not in ("127.0.0.1", "::1") or name.lower() not in collecting.LOOPBACK or (origin is not None and origin.lower() != f"http://{host}".lower()):
            raise HTTPException(status_code=403, detail="Collecting works only from the computer on which the console runs.")
        if press and not collecting.secrets.compare_digest(request.headers.get("x-afa-token", "").encode(), runs.token.encode()):
            raise HTTPException(status_code=403, detail="This page is from an earlier start of the console. Load it again.")

    def _asked_host(name: str) -> dict:
        page = _host_page(name) if case_mode else _single_payload()
        if page is None or name.lower() != str(page["host"]).lower():
            raise HTTPException(status_code=404, detail=f"unknown host: {name}")
        return page["collect_memory"]

    @lru_cache(maxsize=8)
    def _collected(run: str, host: str):
        path = runs.package(run, host)
        if path is None:
            return None
        v = verify_package(path)
        ev, manifest = load_package(path, verify=False)     # a broken seal is shown, not hidden
        return {**host_payload(ev, manifest, {"ok": v["ok"], "files": v["files"]}), "run": {"id": run, "folder": str(path.parent), "collected_at": manifest.get("collected_at", "")}}

    @app.get("/api/collect")
    def collect_state(request: Request, host: str):
        _only_here(request)
        line = _asked_host(host)
        return {"token": runs.token, "why_not": runs.why_not(), "target": line["target"], "here": runs.on_this_computer(line["host"]),
                "finished": runs.finished(line["host"], line["case_id"]), "running": next((r for r in map(runs.state, list(runs._live)) if r["state"] in collecting.OPEN), None)}

    @app.post("/api/collect")
    def collect_start(request: Request, body: dict = Body(...)):
        _only_here(request, press=True)
        try:
            return runs.start(_asked_host(str(body.get("host", ""))), str(body.get("check", "")), body.get("ask_account") is not False)
        except collecting.Refused as e:
            raise HTTPException(status_code=409, detail=str(e)) from e

    @app.get("/api/collect/{run}")
    def collect_follow(request: Request, run: str):
        _only_here(request)
        if not (s := runs.state(run)):
            raise HTTPException(status_code=404, detail="unknown collection")
        return s

    @app.get("/api/collect/{run}/host/{name}")
    def collect_result(request: Request, run: str, name: str):
        _only_here(request)
        line = _asked_host(name)
        payload = _collected(run, line["host"])
        if payload is None:
            raise HTTPException(status_code=404, detail="That collection has no package of this host.")
        return {**payload, "collect_memory": line}

    # ---- routes -----------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def index():
        return (STATIC / "index.html").read_text(encoding="utf-8")

    @app.get("/api/mode")
    def mode():
        if case_mode:
            c = _case().campaign
            return {"mode": "case", "case_id": c["case_id"], "hosts": [h["host"] for h in c["hosts"]],
                    "entry_host": c["entry_host"]}
        return {"mode": "host", "host": _evidence()[0].host}

    @app.get("/api/case")
    def case():
        if case_mode:   # the entry host's pages; /api/host/<name> for any other host
            c = _case().campaign
            return _host_page(c["entry_host"] or c["hosts"][0]["host"])
        return _single_payload()

    @app.get("/api/campaign")
    def campaign():
        _need_case()
        return _campaign_payload()

    @app.get("/api/graph")
    def graph():
        _need_case()
        return _graph_payload()

    @app.get("/api/stack")
    def rare():
        _need_case()
        return _stack_payload()

    @app.get("/api/hunt")
    def hunt():
        _need_case()
        return _hunt_payload()

    @app.get("/api/targets")
    def targets():
        _need_case()
        return _targets_payload()

    @app.get("/api/findings")
    def findings():
        _need_case()
        return _findings_payload()

    @app.get("/api/host/{name}")
    def host(name: str):
        _need_case()
        payload = _host_page(name)
        if payload is None:
            raise HTTPException(status_code=404, detail=f"unknown host: {name}")
        return payload

    @app.post("/api/ask")
    def ask(payload: dict):
        from .providers import CaseOfflinePlanner, LocalOllamaProvider, get_provider
        question = payload.get("question", "")
        mode = source.get("mode", "offline")
        if case_mode:
            case_ = _case()
            host_name = case_.resolve_host(payload.get("host") or "")
            if mode not in ("offline", "local"):
                return {"text": "Questions about a case run offline or against a local model; "
                                "cloud mode is not offered for a case.", "grounded": False,
                        "tool_calls": []}
            if host_name:   # a question asked on one host's pages is about that host
                provider = get_provider(mode, source.get("model"))
                ans = provider.investigate(question, case_.evidence[host_name])
            elif mode == "local":
                ans = LocalOllamaProvider(model=source.get("model") or "llama3.1").investigate_case(
                    question, case_)
            else:
                ans = CaseOfflinePlanner().investigate(question, case_)
        else:
            ev, _, _ = _evidence()
            provider = get_provider(mode, source.get("model"))
            ans = provider.investigate(question, ev)
        return {"text": ans.text, "grounded": ans.grounded,
                "tool_calls": [{"name": c.name, "args": c.args} for c in ans.tool_calls]}

    return app


def serve(source: dict | None = None, host: str = "127.0.0.1", port: int = 8420):
    import uvicorn
    uvicorn.run(create_app(source), host=host, port=port, log_level="warning")
