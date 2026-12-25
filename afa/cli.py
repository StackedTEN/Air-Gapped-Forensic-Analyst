"""Command-line interface for the air-gapped forensic analyst."""

from __future__ import annotations

from pathlib import Path

import typer

from .brief import build_brief, render_brief
from .egress import EgressBlocked
from .engage_cli import app as engage_app
from .loader import load_evidence
from .package import load_package, verify_package
from .providers import get_provider
from .report import render_attack_terminal, render_html, render_terminal
from .rootcause import build_reconstruction, render_rootcause
from .tools import map_attack, tool_names

app = typer.Typer(add_completion=False, help="An air-gapped, tool-grounded forensic analyst.")
app.add_typer(engage_app, name="engage")

# A standard line of investigative questions, used by the `report` command.
CASE_QUESTIONS = [
    "How did the attacker establish persistence on this host?",
    "What suspicious processes were executed?",
    "Was any external/removable storage device connected?",
    "Is there evidence of command-and-control network activity?",
    "Did the attacker take steps to cover their tracks?",
    "Build a timeline of the compromise.",
    "Map this incident to MITRE ATT&CK.",
]


@app.callback()
def main():
    """Air-gapped forensic analyst: a local LLM grounded in deterministic tools."""


def _build(mode: str, model: str | None):
    """Construct a provider, turning expected failures into clean messages."""
    try:
        return get_provider(mode, model)
    except EgressBlocked as exc:
        typer.secho(f"\n  air-gap guard: {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(2)
    except RuntimeError as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(2)
    except Exception as exc:  # e.g. local model unreachable
        typer.secho(f"\n  could not start provider '{mode}': {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(2)


def _checked_collection(path, package) -> dict:
    if not path:
        return {}
    ev, _ = load_package(package, verify=True)
    _collection(path, ev)               # refused here when it is another host's
    from .journal import load
    return load(path)


def _volatility(paths) -> dict:
    """An existing Volatility 3 run given beside a package ({} when none was)."""
    from .memory import load
    try:
        return load(paths) if paths else {}
    except FileNotFoundError as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)


def _collection(path, ev) -> None:
    """A Velociraptor collection given beside a host's package."""
    from .journal import attach, load
    try:
        attach(ev, load(path))
    except (FileNotFoundError, ValueError) as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)


def _evidence(evidence, events, registry, package=None, prefetch=None, shimcache=None,
              mft=None, browser=None, wmi=None, vol=None, velociraptor=None):
    """Load evidence from a collection package, your own exports, or the bundled sample."""
    if package:
        ev, _ = load_package(package, verify=True)
        ev.memory = _volatility(vol)
        if velociraptor:
            _collection(velociraptor, ev)
        return ev
    if vol or velociraptor:
        typer.secho("\n  --vol and --velociraptor go with --package: they are read beside a host's package\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    return load_evidence(evidence, events_path=events, registry_path=registry,
                         prefetch_path=prefetch, shimcache_path=shimcache, mft_path=mft,
                         browser_path=browser, wmi_path=wmi)


# shared options
_EV = typer.Option(None, help="path to an evidence directory (bundled sample if omitted)")
_EVENTS = typer.Option(None, help="ingest your own events export (.json/.jsonl/.csv)")
_REG = typer.Option(None, help="ingest your own registry export (.json/.reg)")
_PKG = typer.Option(None, help="a collection package from the live collector (folder or .zip)")
_PF = typer.Option(None, help="ingest prefetch export (.json/.csv — e.g. PECmd)")
_SC = typer.Option(None, help="ingest shimcache/amcache export (.json/.csv)")
_MFT = typer.Option(None, help="ingest file-system timeline / $MFT export (.json/.csv — e.g. MFTECmd)")
_BR = typer.Option(None, help="ingest browser history export (.json/.csv — e.g. BrowsingHistoryView)")
_WMI = typer.Option(None, help="ingest WMI subscription export (.json/.csv)")
_VELO = typer.Option(None, "--velociraptor", help="with --package: a Velociraptor collection (.zip or folder) with Windows.Forensics.Usn and Windows.NTFS.MFT results")
_VELOS = typer.Option(None, "--velociraptor", help="a Velociraptor collection, or a folder of them; each goes beside the host it names")
_VPN = typer.Option(None, "--vpn", help="VPN logs of the case: a file (repeatable) or a folder. Cisco ASA, FortiGate, GlobalProtect, SonicWall, NetScaler")
_VPN_ZONE = typer.Option("", "--vpn-zone", help="the zone of VPN lines that give none, e.g. -06:00 or America/Chicago")
_VPN_YEAR = typer.Option("", "--vpn-year", help="the year of VPN lines that give none: the year of each file's first line, e.g. 2026, or 2026,vpn-2027*=2027 for files of different years")
_ESXI = typer.Option(None, "--esxi", help="ESXi logs of the case: a folder per host, or a support bundle (.tgz). Repeatable")
_LINUX = typer.Option(None, "--linux", help="Linux hosts and Macs of the case: a file of AFA's own collector or a UAC archive per host, or a folder of them. Repeatable")
_VCENTER = typer.Option(None, "--vcenter", help="vCenter Server of the case: its audit_events.log and an event export (CSV or JSON), or a folder with them. Repeatable")
_LINUX_ZONE = typer.Option("", "--linux-zone", help="the zone of Linux log lines that give none, when the host's own /etc/timezone was not collected")
_LINUX_YEAR = typer.Option("", "--linux-year", help="the year of Linux log lines that give none: that of each file's first line, e.g. 2026, or 2026,*.log.1=2025")
_VOL = typer.Option(None, "--vol", help="with --package: Volatility 3 JSON output to read beside it, a file (repeatable) or a folder")
_MODE = typer.Option("offline", help="offline | local | cloud")
_MODEL = typer.Option(None, help="model name (local/cloud)")


@app.command()
def ask(
    question: str = typer.Argument(..., help="a natural-language investigative question"),
    mode: str = _MODE, model: str = _MODEL,
    evidence: Path = _EV, events: Path = _EVENTS, registry: Path = _REG, package: Path = _PKG,
    prefetch: Path = _PF, shimcache: Path = _SC, mft: Path = _MFT, browser: Path = _BR, wmi: Path = _WMI,
):
    """Ask one question about the evidence."""
    ev = _evidence(evidence, events, registry, package, prefetch, shimcache, mft, browser, wmi)
    render_terminal(_build(mode, model).investigate(question, ev))


@app.command()
def repl(mode: str = _MODE, model: str = _MODEL,
         evidence: Path = _EV, events: Path = _EVENTS, registry: Path = _REG, package: Path = _PKG,
         prefetch: Path = _PF, shimcache: Path = _SC, mft: Path = _MFT, browser: Path = _BR, wmi: Path = _WMI):
    """Interactive investigation prompt. Type 'exit' to quit."""
    ev = _evidence(evidence, events, registry, package, prefetch, shimcache, mft, browser, wmi)
    provider = _build(mode, model)
    typer.echo(f"  evidence: {ev.host}  ·  provider: {provider.name}  ·  type 'exit' to quit")
    while True:
        try:
            q = input("\nafa> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if q.lower() in ("exit", "quit", ""):
            break
        render_terminal(provider.investigate(q, ev))


@app.command()
def report(mode: str = _MODE, model: str = _MODEL,
           evidence: Path = _EV, events: Path = _EVENTS, registry: Path = _REG, package: Path = _PKG,
           prefetch: Path = _PF, shimcache: Path = _SC, mft: Path = _MFT, browser: Path = _BR, wmi: Path = _WMI,
           vol: list[Path] = _VOL, velociraptor: Path = _VELO,
           out: Path = typer.Option(Path("report.html"), help="HTML report output path")):
    """Run the standard case questions and write an HTML investigation report."""
    ev = _evidence(evidence, events, registry, package, prefetch, shimcache, mft, browser, wmi, vol, velociraptor)
    provider = _build(mode, model)
    from .results import host_report_html
    out.write_text(host_report_html(ev, provider.investigate), encoding="utf-8", newline="\n")
    typer.echo(f"  wrote investigation report -> {out}")


@app.command()
def rootcause(evidence: Path = _EV, events: Path = _EVENTS, registry: Path = _REG, package: Path = _PKG,
              prefetch: Path = _PF, shimcache: Path = _SC, mft: Path = _MFT, browser: Path = _BR, wmi: Path = _WMI,
              out: Path = typer.Option(None, help="optional HTML report output path")):
    """Reconstruct the attack chain and determine the incident's root cause."""
    ev = _evidence(evidence, events, registry, package, prefetch, shimcache, mft, browser, wmi)
    recon = build_reconstruction(ev)
    typer.echo("\n" + render_rootcause(recon) + "\n")
    if out:
        out.write_text(render_html([], ev, map_attack(ev), recon=recon), encoding="utf-8", newline="\n")
        typer.echo(f"  wrote root-cause report -> {out}")


@app.command()
def case(packages: str = typer.Option("", "--packages",
                                      help="a set of collection packages: a directory of packages, "
                                           "a single package, or a glob. Without it, the case is the Linux and ESXi hosts that are given"),
         velociraptor: Path = _VELOS, vpn: list[Path] = _VPN, vpn_zone: str = _VPN_ZONE, vpn_year: str = _VPN_YEAR, esxi: list[Path] = _ESXI, linux: list[Path] = _LINUX, linux_zone: str = _LINUX_ZONE, linux_year: str = _LINUX_YEAR, vcenter: list[Path] = _VCENTER,
         out: Path = typer.Option(None, help="optional self-contained campaign HTML report")):
    """Correlate a SET of packages into one cross-host campaign (v2).

    Verifies custody on every package (rejecting and naming any failure), then
    correlates across hosts: lateral-movement + shared-indicator graph, a unified
    host-tagged timeline, a campaign root cause, and an ATT&CK rollup. Fully local
    and deterministic — the evidence never leaves the host.
    """
    from .correlate import open_case, render_case_terminal
    try:
        whole = open_case(packages or [], velociraptor=velociraptor, vpn=_vpn_logs(vpn, vpn_zone, vpn_year), esxi=_esxi_logs(esxi), linux=_linux_hosts(linux, linux_zone, linux_year), vcenter=_vcenter_logs(vcenter))
        campaign = whole.campaign
    except FileNotFoundError as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    if not campaign["hosts"] and not campaign["rejected"] and not whole.servers:
        typer.secho(f"\n  no collection packages found at: {packages}\n" if packages else "\n  say what the case is: --packages, --linux or --esxi\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    typer.echo("\n" + render_case_terminal(campaign) + "\n")
    if campaign["rejected"]:
        typer.secho(f"  {len(campaign['rejected'])} package(s) rejected for custody failure "
                    "(excluded from the campaign).", fg=typer.colors.RED)
    if out:
        from .case_tools import case_hunt, case_targets
        from .report import render_case_html
        out.write_text(render_case_html({**campaign, "hunt": case_hunt(whole), "targets": case_targets(whole)}), encoding="utf-8", newline="\n")
        typer.echo(f"  wrote campaign report -> {out}")


_CASE_PKGS = typer.Option("", "--packages", help="the case: a directory of packages, a single package, or a glob. Without it, "
                                                 "the case is the Linux and ESXi hosts that are given")
_CASE_MODE = typer.Option("offline", help="offline | local (cross-host questions never leave the host)")


def _vpn_logs(paths, zone: str = "", year: str = "") -> dict | None:
    """VPN logs given beside a case (None when none were)."""
    if not paths:
        if zone or year:
            typer.secho("\n  --vpn-zone and --vpn-year go with --vpn\n", fg=typer.colors.RED)
            raise typer.Exit(1)
        return None
    from .vpn import load
    try:
        return load(paths, zone, year)
    except (FileNotFoundError, ValueError) as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)


def _esxi_logs(paths) -> list | None:
    """ESXi logs given beside a case (None when none were)."""
    if not paths:
        return None
    from .esxi import load
    try:
        return load(paths)
    except FileNotFoundError as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)


def _linux_hosts(paths, zone: str = "", year: str = "") -> list | None:
    """UAC collections given beside a case (None when none were)."""
    if not paths:
        return None
    from .linux import load
    try:
        return load(paths, zone, year)
    except (FileNotFoundError, ValueError) as exc:
        typer.secho(f"\n  {str(exc).replace('--vpn-year', '--linux-year')}\n", fg=typer.colors.RED)
        raise typer.Exit(1)


def _vcenter_logs(paths) -> list | None:
    """vCenter files given beside a case (None when none were)."""
    if not paths:
        return None
    from .vcenter import load
    try:
        return load(paths)
    except FileNotFoundError as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)


def _open_case_or_exit(packages: str, velociraptor=None, vpn=None, esxi=None, linux=None, vcenter=None):
    from .correlate import open_case
    try:
        case = open_case(packages or [], velociraptor=velociraptor, vpn=vpn, esxi=esxi, linux=linux, vcenter=vcenter)
    except FileNotFoundError as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    if not case.campaign["hosts"] and (packages or not case.servers):
        typer.secho(f"\n  no verified collection packages found at: {packages}\n" if packages else "\n  say what the case is: --packages, --linux or --esxi\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    if case.campaign["rejected"]:
        typer.secho(f"  {len(case.campaign['rejected'])} package(s) rejected for custody failure "
                    "(excluded from the case).", fg=typer.colors.RED)
    return case


def _case_answerer(mode: str, model: str | None):
    """offline -> deterministic case planner; local -> local model over the case tools."""
    from .providers import CaseOfflinePlanner
    if mode == "offline":
        return CaseOfflinePlanner().investigate
    if mode == "local":
        return _build("local", model).investigate_case
    typer.secho("\n  cross-host questions run offline or against a local model "
                "(--mode offline | local); cloud mode is not offered for a case.\n",
                fg=typer.colors.RED)
    raise typer.Exit(2)


@app.command("case-ask")
def case_ask(question: str = typer.Argument(..., help="a question about the whole case"),
             packages: str = _CASE_PKGS, velociraptor: Path = _VELOS, vpn: list[Path] = _VPN, vpn_zone: str = _VPN_ZONE, vpn_year: str = _VPN_YEAR, esxi: list[Path] = _ESXI, linux: list[Path] = _LINUX, linux_zone: str = _LINUX_ZONE, linux_year: str = _LINUX_YEAR, vcenter: list[Path] = _VCENTER,
             mode: str = _CASE_MODE, model: str = _MODEL):
    """Ask one question across EVERY host in a case (grounded in the case tools)."""
    answer = _case_answerer(mode, model)
    case = _open_case_or_exit(packages, velociraptor, _vpn_logs(vpn, vpn_zone, vpn_year), _esxi_logs(esxi), _linux_hosts(linux, linux_zone, linux_year), _vcenter_logs(vcenter))
    render_terminal(answer(question, case))


@app.command("case-repl")
def case_repl(packages: str = _CASE_PKGS, mode: str = _CASE_MODE, model: str = _MODEL):
    """Interactive investigation across every host in a case. Type 'exit' to quit."""
    answer = _case_answerer(mode, model)
    case = _open_case_or_exit(packages)
    hosts = ", ".join(sorted(case.evidence))
    typer.echo(f"  case {case.campaign['case_id']}  ·  hosts: {hosts}  ·  type 'exit' to quit")
    while True:
        try:
            q = input("\nafa case> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if q.lower() in ("exit", "quit", ""):
            break
        render_terminal(answer(q, case))


@app.command("case-tools")
def case_tools_cmd():
    """List the case-level tools available for cross-host questions."""
    from .case_tools import case_tool_names
    for n in case_tool_names():
        typer.echo(f"  - {n}")


@app.command()
def sweep(packages: str = _CASE_PKGS, linux: list[Path] = _LINUX, esxi: list[Path] = _ESXI,
          iocs: Path = typer.Option(None, "--iocs", exists=True, dir_okay=False, help="an intel list file (one IOC per line) to merge in"),
          ioc: list[str] = typer.Option(None, "--ioc", help="an IOC value to sweep (repeatable), merged in"),
          from_analysis: bool = typer.Option(
              True, "--from-analysis/--manual-only",
              help="seed the sweep from the indicators the analysis itself surfaced (default); "
                   "--manual-only sweeps only the IOCs you pass"),
          checks: Path = typer.Option(None, "--checks", exists=True, file_okay=False, help="the folder with light checks (the collector's -Sweep): hosts that were only checked, and hosts not reached"),
          out: Path = typer.Option(None, help="optional standalone HTML sweep report")):
    """Sweep indicators across EVERY host in a case: where each hits (grounded), which are clean, and
    the corroboration behind each. By default the sweep is seeded from the forensic analysis's own
    indicators (per-host IOC extraction + cross-host shared indicators); --iocs/--ioc add analyst
    intel on top, and --manual-only sweeps just those."""
    from .case_tools import case_ioc_sweep
    from .intel import parse_intel
    from .report import render_sweep_html, render_sweep_terminal
    items: list[dict] = []
    if iocs:
        items += parse_intel(str(iocs))
    if ioc:
        items += parse_intel(list(ioc))
    if not items and not from_analysis:
        typer.secho("\n  --manual-only needs indicators: pass --iocs <file> and/or --ioc <value>,"
                    "\n  or drop --manual-only to seed from the analysis.\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    case = _open_case_or_exit(packages, linux=_linux_hosts(linux), esxi=_esxi_logs(esxi))
    result = case_ioc_sweep(case, iocs=items or None, from_analysis=from_analysis)
    if checks:
        from .hostcheck import beside, load
        result["light"] = beside(load(checks), case, [r["value"] for r in result.get("results", [])])
    typer.echo("\n" + render_sweep_terminal(result, case.campaign.get("case_id", "")) + "\n")
    if out:
        out.write_text(render_sweep_html(result, case.campaign.get("case_id", "")), encoding="utf-8", newline="\n")
        typer.echo(f"  wrote IOC sweep report -> {out}")


@app.command()
def checks(folder: Path = typer.Argument(..., exists=True, file_okay=False, help="the folder with light checks (checks/ of a sweep)"),
           given: Path = typer.Option(None, "--given", exists=True, dir_okay=False, help="the list a person gave: what is on it is never taken as ordinary"),
           out: Path = typer.Option(None, help="optional JSON file with the answer for every host")):
    """Read the light checks of many hosts (the collector's -Sweep): hit, clean in what was read, or not reached. Contacts nothing."""
    import json
    from .hostcheck import load
    from .intel import parse_intel
    from .report import render_checks_terminal
    result = load(folder, [i["value"] for i in parse_intel(str(given))] if given else [])
    typer.echo("\n" + render_checks_terminal(result) + "\n")
    if out:
        out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")


@app.command()
def targets(packages: str = _CASE_PKGS, linux: list[Path] = _LINUX, esxi: list[Path] = _ESXI,
            iocs: Path = typer.Option(None, "--iocs", exists=True, dir_okay=False, help="an intel list file (one IOC per line) to add to indicators.txt"),
            ioc: list[str] = typer.Option(None, "--ioc", help="an IOC value to add to indicators.txt (repeatable)"),
            top: int = typer.Option(25, help="how many targets to print"),
            out: Path = typer.Option(None, help="a folder for targets.txt, servers.txt (reached over SSH only), targets.json and indicators.txt")):
    """Which hosts to collect next: every machine the case's records name that has no package, each with
    the record that names it. Contacts nothing. With --out, also writes the list for the collector's
    -ComputerName and the case's indicators for the sweep."""
    from .case_tools import seed_indicators
    from .intel import parse_intel
    from .report import render_targets_terminal
    from .targets import write_files
    case = _open_case_or_exit(packages, linux=_linux_hosts(linux), esxi=_esxi_logs(esxi))
    from .targets import find_targets
    given = (parse_intel(str(iocs)) if iocs else []) + (parse_intel(list(ioc)) if ioc else [])
    result = find_targets(case, [i["value"] for i in given if i["type"] == "domain"])
    typer.echo("\n" + render_targets_terminal(result, top) + "\n")
    if out:
        seed = seed_indicators(case, given, True, pivot=True)
        from .further import again
        left = write_files(out, {**result, "further": again(case)}, seed)
        typer.echo(f"  wrote targets.txt, servers.txt, targets.json and indicators.txt ({len(seed) - len(left)} indicators) -> {out}")
        if left:
            typer.echo(f"  {len(left)} indicator(s) do not fit on one line of a list and are only in targets.json")


@app.command()
def hunt(package: Path = typer.Option(None, "--package", help="one host's collection package (folder or .zip)"),
         linux: list[Path] = _LINUX, esxi: list[Path] = _ESXI,
         packages: str = typer.Option(None, "--packages", help="a folder of packages, or a glob: hosts are compared with each other"),
         host: str = typer.Option(None, help="with --packages: only what this host is in"),
         top: int = typer.Option(25, help="how many leads to print"),
         follow: Path = typer.Option(None, "--follow", help="a folder for what the leads with a second sign point to: follow.json and indicators.txt, as Invoke-AfaSweep.ps1 -FollowLeads uses them"),
         out: Path = typer.Option(None, help="optional JSON file with every lead")):
    """Hunt without an indicator: what stands out by its timing, its numbers or its command. Leads to check, never verdicts."""
    import json
    from .hunting import hunt_host
    from .report import render_hunt_terminal
    if bool(package) == bool(packages or linux):
        typer.echo("give either --package for one host, or --packages or --linux for a case")
        raise typer.Exit(2)
    if packages or linux:
        from .case_tools import case_hunt
        result = case_hunt(_open_case_or_exit(packages, linux=_linux_hosts(linux), esxi=_esxi_logs(esxi)), host=host)
    else:
        result = hunt_host(_evidence(None, None, None, package))
    if result.get("error"):
        typer.echo(f"Hunt: {result['error']}")
        raise typer.Exit(1)
    typer.echo("\n" + render_hunt_terminal(result, top) + "\n")
    if out:
        out.write_text(json.dumps(result, indent=1, default=str), encoding="utf-8", newline="\n")
        typer.echo(f"  wrote every lead -> {out}")
    if follow:
        from .hunting import write_follow
        f = write_follow(follow, result)
        typer.echo(f"  {len(f['hosts'])} host(s) have a lead with a second sign -> {follow}")


@app.command()
def complete(packages: str = _CASE_PKGS, linux: list[Path] = _LINUX, esxi: list[Path] = _ESXI,
             run: Path = typer.Option(None, "--run", exists=True, dir_okay=False, help="sweep-run.json of the investigation, for what was asked beyond these hosts"),
             out: Path = typer.Option(None, help="optional JSON file with the answers")):
    """Is the timeline complete? Eight fixed questions, each answered with its reason and with what would settle it."""
    import json
    from .complete import judge, render_terminal
    said = None
    if run:
        try:
            said = json.loads(run.read_text(encoding="utf-8-sig"))
        except ValueError:
            typer.echo(f"{run} is not the record of an investigation")
            raise typer.Exit(1) from None
    result = judge(_open_case_or_exit(packages, linux=_linux_hosts(linux), esxi=_esxi_logs(esxi)), said)
    typer.echo("\n" + render_terminal(result) + "\n")
    if out:
        out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
        typer.echo(f"  wrote the answers -> {out}")


@app.command()
def stack(packages: str = _CASE_PKGS, linux: list[Path] = _LINUX,
          kind: str = typer.Option(None, help="service | driver | task | autorun | process (default: all)"),
          host: str = typer.Option(None, help="only what this host has"),
          out: Path = typer.Option(None, help="optional standalone HTML report")):
    """Frequency stacking: what only one or two hosts of a role have. Leads to check, never verdicts."""
    from .case_tools import case_rare_items
    from .report import render_stack_html, render_stack_terminal
    case = _open_case_or_exit(packages, linux=_linux_hosts(linux))
    result = case_rare_items(case, kind=kind, host=host)
    typer.echo("\n" + render_stack_terminal(result, case.campaign.get("case_id", "")) + "\n")
    if result.get("error"):
        raise typer.Exit(1)
    if out:
        out.write_text(render_stack_html(result, case.campaign.get("case_id", "")), encoding="utf-8", newline="\n")
        typer.echo(f"  wrote stacking report -> {out}")


@app.command()
def attack(evidence: Path = _EV, events: Path = _EVENTS, registry: Path = _REG, package: Path = _PKG,
           prefetch: Path = _PF, shimcache: Path = _SC, mft: Path = _MFT, browser: Path = _BR, wmi: Path = _WMI,
           out: Path = typer.Option(None, help="optional HTML report output path")):
    """Map the evidence to MITRE ATT&CK techniques (deterministic, no model needed)."""
    ev = _evidence(evidence, events, registry, package, prefetch, shimcache, mft, browser, wmi)
    amap = map_attack(ev)
    render_attack_terminal(amap)
    if out:
        out.write_text(render_html([], ev, amap, render_brief(build_brief(ev))), encoding="utf-8", newline="\n")
        typer.echo(f"  wrote ATT&CK report -> {out}")


@app.command()
def brief(mode: str = _MODE, model: str = _MODEL,
          evidence: Path = _EV, events: Path = _EVENTS, registry: Path = _REG, package: Path = _PKG,
          prefetch: Path = _PF, shimcache: Path = _SC, mft: Path = _MFT, browser: Path = _BR, wmi: Path = _WMI):
    """Produce an executive incident brief grounded in the findings."""
    ev = _evidence(evidence, events, registry, package, prefetch, shimcache, mft, browser, wmi)
    provider = _build(mode, model)
    narrate = getattr(provider, "narrate", None)
    text = narrate(ev) if narrate else render_brief(build_brief(ev))
    typer.echo("\n" + text + "\n")


@app.command()
def verify(package: Path = typer.Argument(..., help="collection package (folder or .zip)"),
           memory_image: Path = typer.Option(None, "--memory-image", exists=True, dir_okay=False, help="a memory image to compare with the one this package recorded")):
    """Verify a collection package's chain-of-custody and file integrity."""
    v = verify_package(package)
    m = v["manifest"]
    host = (m.get("host", {}) or {}).get("computer", "?")
    typer.echo(f"\n  case {m.get('case_id','?')}  ·  host {host}  ·  operator {m.get('operator','?')}")
    typer.echo(f"  collector v{m.get('collector_version','?')}  ·  profile {m.get('profile','?')}  ·  {m.get('collected_at','?')}\n")
    for f in v["files"]:
        mark = "OK " if f["ok"] else "BAD"
        typer.echo(f"  [{mark}] {f['name']}")
    from .capture import check_image, from_manifest, rows
    taken = from_manifest(m)
    for k, text in rows(taken):
        typer.echo(f"  {k}: {text}")
    if memory_image:
        r = check_image(taken, memory_image)
        typer.secho(f"  {memory_image}: " + (f"is the image recorded as {r['recorded']}" if r["ok"] else f"is NOT an image this package recorded (its SHA-256 is {r['sha256']})"), fg=typer.colors.GREEN if r["ok"] else typer.colors.RED)
        v["ok"] = v["ok"] and r["ok"]
    if v["ok"]:
        typer.secho("\n  integrity verified — evidence is intact.\n", fg=typer.colors.GREEN)
    else:
        typer.secho("\n  INTEGRITY FAILURE — do not rely on this package.\n", fg=typer.colors.RED)
        raise typer.Exit(1)


@app.command()
def gui(evidence: Path = _EV, events: Path = _EVENTS, registry: Path = _REG, package: Path = _PKG,
        prefetch: Path = _PF, shimcache: Path = _SC, mft: Path = _MFT, browser: Path = _BR, wmi: Path = _WMI,
        packages: str = typer.Option(None, "--packages",
                                     help="open a CASE: a directory of packages, or a glob. Shows the "
                                          "campaign view and every host's own pages"),
        vol: list[Path] = _VOL, velociraptor: Path = _VELO,
        vpn: list[Path] = _VPN, vpn_zone: str = _VPN_ZONE, vpn_year: str = _VPN_YEAR, esxi: list[Path] = _ESXI, linux: list[Path] = _LINUX, linux_zone: str = _LINUX_ZONE, linux_year: str = _LINUX_YEAR, vcenter: list[Path] = _VCENTER,
        engagement: Path = typer.Option(None, "--engagement", exists=True, file_okay=False, help="with --packages: the engagement's folder, so that the Findings page shows who reviewed what"),
        view_only: bool = typer.Option(False, "--view-only", help="only look: the console cannot start a collection from a host"),
        out: Path = typer.Option(Path("afa-collections"), "--out", help="where the packages go that the console's Collect memory button brings"),
        mode: str = _MODE, model: str = _MODEL,
        port: int = typer.Option(8420, help="local port (0: any free one)"),
        open_page: bool = typer.Option(False, "--open", help="also open the page in this computer's browser, on another free port when this one is taken"),
        host: str = typer.Option("127.0.0.1", help="bind address (localhost only by default)")):
    """Launch the local web GUI on 127.0.0.1. It sends no evidence anywhere. With nothing to open it shows a start page. On Windows its Collect memory button can run the collector."""
    from .gui import serve
    nothing = not any((evidence, events, registry, package, prefetch, shimcache, mft, browser, wmi, packages, linux, esxi))
    vpn_logs = _vpn_logs(vpn, vpn_zone, vpn_year)
    esxi_logs, linux_hosts = _esxi_logs(esxi), _linux_hosts(linux, linux_zone, linux_year)
    vcenter_logs = _vcenter_logs(vcenter)
    servers = bool(esxi_logs or linux_hosts)
    if (vpn_logs or vcenter_logs) and not (packages or servers) or servers and package:
        typer.secho("\n  --vpn, --esxi, --linux and --vcenter go with --packages: they are read beside the hosts of a case. --esxi and --linux can also be the case\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    if engagement and not (packages or servers) and not nothing:
        typer.secho("\n  --engagement goes with --packages, or alone: then it opens the case it names itself\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    if packages:
        _open_case_or_exit(packages, velociraptor)   # fail fast on an empty or unreadable case
    if (vol and (packages or not package)) or (velociraptor and not (packages or package)):
        typer.secho("\n  --vol goes with --package, and --velociraptor with --package or --packages: they are read beside a host's package\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    src = {"collect": not view_only, "out": out, "dir": evidence, "events": events, "registry": registry, "package": package,
           "prefetch": prefetch, "shimcache": shimcache, "mft": mft, "browser": browser, "wmi": wmi,
           "packages": packages, "memory": _volatility(vol), "journal": _checked_collection(velociraptor, package) if package else {}, "velociraptor": velociraptor, "vpn": vpn_logs, "esxi": esxi_logs, "linux": linux_hosts, "vcenter": vcenter_logs, "engagement": engagement, "mode": mode, "model": model}
    if packages or servers:     # what the page adds evidence to, by path
        full = lambda xs: [str(x.resolve()) for x in xs or []]     # noqa: E731
        spec = {"packages": str(Path(packages).resolve()) if packages else "", "velociraptor": str(velociraptor.resolve()) if velociraptor else "", "vpn": full(vpn), "vpn_zone": vpn_zone, "vpn_year": vpn_year,
                "esxi": full(esxi), "linux": full(linux), "linux_zone": linux_zone, "linux_year": linux_year, "vcenter": full(vcenter)}
        src["spec"] = {k: v for k, v in spec.items() if v}
    if nothing:
        if view_only and not engagement:
            typer.secho("\n  --view-only shows what is open and opens nothing: say what to open, e.g. with --packages\n", fg=typer.colors.RED)
            raise typer.Exit(1)
        src["start"] = True
        if engagement:
            from .engage_cli import _safely
            from .opening import open_path
            src.update(_safely(open_path, engagement.resolve()))
            if src.get("problem"):
                typer.secho(f"\n  {src['problem']}\n", fg=typer.colors.YELLOW)
    try:
        serve(src, host=host, port=port, open_page=open_page)
    except OSError as exc:
        typer.secho(f"\n  the console cannot use port {port}: {exc.strerror or exc}. Another console may be running. --port 0 takes a free one\n", fg=typer.colors.RED)
        raise typer.Exit(1)


@app.command()
def intake(paths: list[Path] = typer.Argument(..., help="files or folders the customer sent"),
           register: Path = typer.Option(..., "--register", help="the case's evidence register (JSON lines)"),
           case_id: str = typer.Option("", "--case", help="case id"),
           received_from: str = typer.Option("", "--from", help="who sent it (name and role)"),
           received_via: str = typer.Option("", "--via", help="how it arrived (SFTP, share link, USB, email)"),
           note: str = typer.Option("", "--note", help="anything else worth recording"),
           recorded_by: str = typer.Option("", "--by", help="who is recording it")):
    """Record evidence as it arrives: hash every file and chain it into the case's register."""
    from .register import intake as _intake
    try:
        entries = _intake(paths, register, case_id, received_from, received_via, note, recorded_by)
    except FileNotFoundError as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    for e in entries:
        cust = e.get("package_custody")
        tag = ""
        if cust and cust.get("checked"):
            tag = "  [package custody: " + ("verified" if cust["ok"] else "FAILED " + ", ".join(cust["failed"])) + "]"
        typer.echo(f"  #{e['seq']:<4} {e['sha256']}  {e['size']:>12,}  {e['file']}{tag}")
    typer.echo(f"\n  {len(entries)} file(s) recorded in {register}\n")


@app.command()
def memory(package: Path = typer.Option(..., "--package", help="the host's collection package (folder or .zip)"),
           vol: list[Path] = typer.Option(..., "--vol", help="Volatility 3 JSON output: a file (repeatable) or a folder"),
           register: Path = typer.Option(None, "--register", help="also record the files in this evidence register"),
           question: str = typer.Option("What does the memory analysis show?", "--ask", help="a question to answer with the memory output loaded")):
    """Read an existing Volatility 3 run (malfind, ldrmodules, netscan, psxview, drivermodule, callbacks, ssdt) beside a host's package. Takes no memory image."""
    from . import memory as _memory
    ev, _ = load_package(package, verify=True)
    try:
        ev.memory = _memory.load(vol, skip=register)
    except FileNotFoundError as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    if register:
        from .register import intake as _intake
        rows = _intake([f["path"] for f in ev.memory["files"]], register, note=f"Volatility 3 output, given as {ev.host}")
        typer.echo(f"  {len(rows)} file(s) recorded in {register}")
    render_terminal(_build("offline", None).investigate(question, ev))
    if not ev.memory["rows"]:
        raise typer.Exit(1)


@app.command()
def journal(package: Path = typer.Option(..., "--package", help="the host's collection package (folder or .zip)"),
            velociraptor: Path = typer.Option(None, "--velociraptor", help="a Velociraptor collection (.zip or folder), or one of its result files (optional: the collector reads the journal itself since 2.14)"),
            register: Path = typer.Option(None, "--register", help="also record the collection in this evidence register"),
            question: str = typer.Option("What does the change journal show?", "--ask", help="a question to answer with the collection loaded")):
    """Show a host's change journal ($UsnJrnl): the one in its package, or a Velociraptor collection's, with its $MFT, given beside it."""
    ev = _evidence(None, None, None, package, velociraptor=velociraptor)
    if register and velociraptor and velociraptor.is_file():
        from .register import intake as _intake
        rows = _intake([velociraptor], register, note=f"Velociraptor collection, given as {ev.host}")
        typer.echo(f"  {len(rows)} file(s) recorded in {register}")
    render_terminal(_build("offline", None).investigate(question, ev))
    from .journal import file_journal
    if not file_journal(ev)["present"]:
        raise typer.Exit(1)


@app.command()
def vpn(logs: list[Path] = typer.Argument(..., help="VPN log files or folders"), vpn_zone: str = _VPN_ZONE, vpn_year: str = _VPN_YEAR,
        user: str = typer.Option("", "--user", help="only sessions of this user or outside address")):
    """List the logins, addresses and rejected logins in VPN logs. Use `case --vpn` to join them to Windows logons."""
    v = _vpn_logs(logs, vpn_zone, vpn_year)
    typer.echo()
    for s in v["sessions"]:
        if user and user.lower() not in (s["user"].lower(), s["public_ip"].lower()):
            continue
        typer.echo(f"  {s['start'] or s['stated'] + ' (as written)'}  {s['vendor']:<13} {s['user']}  from {s['public_ip'] or '?'}"
                   f"  inside address {s['assigned_ip'] or 'not in the log'}  until {s['end'] or (s['end_stated'] + ' (as written)' if s['ended'] else 'not in the log')}{'  (' + s['note'] + ')' if s['note'] else ''}  [{s['sources'][0]}]")
    for f in v["failed"][:20]:
        typer.echo(f"  rejected: {f['public_ip'] or 'address not recorded'}  {f['count']} time(s), {f['user_count']} user(s), {f['first'] or '?'} to {f['last'] or '?'}  [{f['sources'][0]}]")
    for n in v["notes"]:
        typer.echo(f"  ! {n}")
    for f in v["files"]:
        typer.echo(f"  {f['sha256']}  {f['name']}  ({f['used']:,} of {f['lines']:,} lines used)")
    typer.echo()


@app.command()
def esxi(logs: list[Path] = typer.Argument(..., help="a folder of ESXi logs per host, or support bundles (.tgz)"),
         commands: bool = typer.Option(False, "--commands", help="also list every typed command that was read")):
    """Read ESXi logs: logins, typed commands, servers stopped, snapshots removed. Use `case --esxi` to read them beside the Windows hosts."""
    from .esxi import lines, summary
    v = summary(_esxi_logs(logs))
    for h in v["hosts"]:
        head, *rest = lines(h)
        typer.echo(f"\n  {head}")
        for x in rest:
            typer.echo(f"    {x}")
        for c in h["commands"] if commands else ():
            typer.echo(f"    {c['ts']}  {c['user']}: {c['text']}" + (f"  ({c['does']})" if c["does"] else "") + f"  [{c['source']}]")
        for f in h["files"]:
            typer.echo(f"    {f['sha256']}  {f['name']}  ({f['used']:,} of {f['lines']:,} lines used)")
    for n in v["limits"]:
        typer.echo(f"  ! {n}")
    typer.echo()


@app.command()
def vcenter(logs: list[Path] = typer.Argument(..., help="audit_events.log and an event export (CSV or JSON), or a folder with them"),
            events: bool = typer.Option(False, "--events", help="also list the changes that were read")):
    """Read vCenter Server: sign-ins and where they came from, virtual machines stopped, rights given. Use `case --vcenter` to read it beside the Windows hosts."""
    from .vcenter import lines, summary
    v = summary(_vcenter_logs(logs))
    for h in v["hosts"]:
        head, *rest = lines(h)
        typer.echo(f"\n  {head}")
        for x in rest:
            typer.echo(f"    {x}")
        for c in h["commands"] if events else ():
            typer.echo(f"    {c['ts']}  {c['user']}: {c['text']}  {c['does']}  [{c['source']}]")
        for f in h["files"]:
            typer.echo(f"    {f['sha256']}  {f['name']}  ({f['used']:,} of {f['lines']:,} entries used)")
    for n in v["limits"]:
        typer.echo(f"  ! {n}")
    typer.echo()


@app.command()
def linux(collections: list[Path] = typer.Argument(..., help="files of collector/afa-collect-linux.sh and afa-collect-macos.sh (.afa), UAC archives (.tar.gz, .tar, .zip), their unpacked folders, or a folder of them"),
          linux_zone: str = _LINUX_ZONE, linux_year: str = _LINUX_YEAR,
          commands: bool = typer.Option(False, "--commands", help="also list the commands that stand out")):
    """Read Linux hosts and Macs collected with AFA's own script or with UAC: logins, typed commands, what runs by itself, and with our own what was running. Use `case --linux` to read them beside the Windows hosts."""
    from .linux import lines, summary
    v = summary(_linux_hosts(collections, linux_zone, linux_year))
    for h in v["hosts"]:
        head, *rest = lines(h)
        typer.echo(f"\n  {head}")
        for x in rest:
            typer.echo(f"    {x}")
        for c in h["commands"] if commands else ():
            typer.echo(f"    {c['ts']}  {c['user']}: {c['text']}  ({c['does']})  [{c['source']}]")
        for f in h["files"]:
            typer.echo(f"    {f['sha256']}  {f['name']}  ({f['used']:,} of {f['lines']:,} lines or records used)")
    for n in v["limits"]:
        typer.echo(f"  ! {n}")
    typer.echo()


@app.command("collect-linux")
def collect_linux(host: str = typer.Argument(..., help="the host, with the account: admin@web-01"),
                  out: Path = typer.Option(..., "--out", help="the file to write, ending in .afa"),
                  days: int = typer.Option(30, "--days", help="how many days of logs"),
                  port: int = typer.Option(0, "--port", help="another port than the usual one"),
                  identity: str = typer.Option("", "--identity", help="a private key file for ssh to use"),
                  no_sudo: bool = typer.Option(False, "--no-sudo", help="collect as this account only, without root"),
                  memory: str = typer.Option("", "--memory", help="maps: also what each program has mapped as code. code: the same, and changed code is read and compared with its file"),
                  packages: bool = typer.Option(False, "--packages", help="also check the programs of installed packages against the package manager's own list. It reads every program on the host, which can wipe the times at which they were last used")):
    """Collect one Linux host over SSH with AFA's own script. ssh and sudo ask for their passwords here in the terminal; AFA does not see them. AFA writes no file on the host; its own login and sudo records show the visit. An engagement's list of machines that must not be touched is not read here: check it yourself."""
    _over_ssh("linux", host, out, days, port, identity, not no_sudo, memory, packages)


@app.command("collect-macos")
def collect_macos(host: str = typer.Argument(..., help="the Mac, with the account: admin@mac-01"),
                  out: Path = typer.Option(..., "--out", help="the file to write, ending in .afa"),
                  days: int = typer.Option(30, "--days", help="how many days of the log"),
                  port: int = typer.Option(0, "--port", help="another port than the usual one"),
                  identity: str = typer.Option("", "--identity", help="a private key file for ssh to use"),
                  no_sudo: bool = typer.Option(False, "--no-sudo", help="collect as this account only, without root"),
                  downloads: bool = typer.Option(False, "--downloads", help="also macOS's list of what each account downloaded, with the web addresses. It shows what a person did"),
                  permissions: bool = typer.Option(False, "--permissions", help="also macOS's lists of which program may read files, watch the screen or steer others. Needs full disk access")):
    """Collect one Mac over SSH with AFA's own script. Remote Login has to be switched on there already; AFA never switches it on. ssh and sudo ask for their passwords here in the terminal; AFA does not see them. AFA writes no file on the Mac; its own login and sudo records show the visit. An engagement's list of machines that must not be touched is not read here: check it yourself."""
    _over_ssh("macos", host, out, days, port, identity, not no_sudo, also=",".join(w for w, on in (("downloads", downloads), ("permissions", permissions)) if on))


@app.command("collect-esxi")
def collect_esxi(host: str = typer.Argument(..., help="the host, with the account: root@esx-01"),
                 out: Path = typer.Option(..., "--out", help="the file to write, ending in .afa"),
                 port: int = typer.Option(0, "--port", help="another port than the usual one"),
                 identity: str = typer.Option("", "--identity", help="a private key file for ssh to use")):
    """Collect one ESXi host over SSH with AFA's own script: what runs, its connections, virtual machines, packages, accounts, settings and logs. SSH has to be switched on there already; AFA never switches it on. ssh asks for the password here in the terminal, and AFA does not see it. AFA writes no file on the host; its own login and command stand in the host's logs. An engagement's list of machines that must not be touched is not read here: check it yourself."""
    _over_ssh("esxi", host, out, 30, port, identity, False)


@app.command("collect-vcenter")
def collect_vcenter(server: str = typer.Argument(..., help="the vCenter Server, with an account if you like: reader@vsphere.local@vc-01"),
                    out: Path = typer.Option(..., "--out", help="the file to write, ending in .json"),
                    days: int = typer.Option(30, "--days", help="how many days of events")):
    """Collect one vCenter Server through its own interface: events with sign-ins, who has which role, the ESXi hosts and the virtual machines. An account that may only read is enough. The password is asked for here in the terminal and goes to that server only. The certificate is shown and asked about the first time. An engagement's list of machines that must not be touched is not read here: check it yourself."""
    from .vcapi import Refused, collect
    try:
        got = collect(server, out, days, say=lambda t: typer.echo(t.replace("\r\n", "\n"), nl=False))
    except (Refused, OSError) as exc:
        typer.secho(f"  {exc}", fg=typer.colors.RED)
        raise typer.Exit(1) from None
    typer.echo(f"\n  {got['file']}\n  SHA-256 {got['sha256']}")
    for x in got["trouble"]:
        typer.secho(f"  {x}", fg=typer.colors.YELLOW)
    typer.echo(f"  Read it: python -m afa.cli vcenter {got['file']}")


def _over_ssh(system: str, host: str, out: Path, days: int, port: int, identity: str, sudo: bool, memory: str = "", packages: bool = False, also: str = "") -> None:
    from .overssh import Refused, collect
    try:
        got = collect(host, out, days, port, identity, sudo, system=system, memory=memory, packages=packages, also=also)
    except (Refused, OSError) as exc:
        typer.secho(f"  {exc}", fg=typer.colors.RED)
        raise typer.Exit(1) from None
    typer.echo(f"\n  {got['file']}\n  SHA-256 {got['sha256']}")
    if got["trouble"]:
        typer.secho("  Not whole. " + " ".join(got["trouble"]), fg=typer.colors.RED)
        raise typer.Exit(1)
    typer.echo(f"  Read it: python -m afa.cli {'linux' if system == 'macos' else system} {got['file']}")


@app.command("register-verify")
def register_verify(register: Path = typer.Option(..., "--register", help="the case's evidence register"),
                    rehash: bool = typer.Option(False, "--rehash", help="also re-hash every file still on disk")):
    """Check the evidence register's hash chain (and, with --rehash, the files themselves)."""
    from .register import verify as _verify
    r = _verify(register, rehash=rehash)
    for p in r["chain_problems"]:
        typer.secho(f"  CHAIN  {p}", fg=typer.colors.RED)
    for p in r["files_changed"]:
        typer.secho(f"  CHANGED  {p}", fg=typer.colors.RED)
    for p in r["files_missing"]:
        typer.echo(f"  not at its recorded path (moved or removed): {p}")
    verdict = "register intact" if r["ok"] else "register FAILED verification"
    typer.echo(f"\n  {verdict}: {r['entries']} entr{'y' if r['entries'] == 1 else 'ies'}"
               f"{', files re-hashed' if rehash else ''}\n")
    raise typer.Exit(0 if r["ok"] else 1)


@app.command()
def tools():
    """List the forensic tools available to the agent."""
    for n in tool_names():
        typer.echo(f"  - {n}")


if __name__ == "__main__":
    app()
