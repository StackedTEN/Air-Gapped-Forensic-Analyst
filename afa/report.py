"""Render an investigation: terminal output and a standalone HTML report."""

from __future__ import annotations

import html
from datetime import datetime, timezone

from .loader import Evidence
from .models import Answer
from .timeutil import duration as _dur

# one row of a report, in the host's and in the campaign's
_ROW_CSS = """  /* name, text, record. The record stands under the text: beside it, one long line would squeeze the text to a letter's width */
  .tc { display:grid; grid-template-columns:170px minmax(0,1fr); gap:3px 14px; align-items:baseline; font-size:13px; line-height:1.55;
    padding:9px 14px; background:var(--ink); border:1px solid var(--line); border-left:3px solid var(--gold); border-radius:8px; }
  .tc > * { overflow-wrap:anywhere; min-width:0; }
  .prov + .sub, .tc + .sub { margin-top:18px; }
  .tn { color:var(--gold); font-weight:600; } .ta { color:var(--text-soft); }
  .tr { grid-column:2; color:var(--teal); font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11.5px; }
  @media (max-width:640px) { .tc { grid-template-columns:minmax(0,1fr); } .tr { grid-column:1; } }
"""


def render_terminal(ans: Answer) -> None:
    try:
        from rich.console import Console
        from rich.markup import escape
        from rich.panel import Panel
        from rich.text import Text
    except ImportError:
        _plain(ans)
        return
    c = Console()
    c.print()
    # The answer quotes evidence (command lines, file names, event text) that an
    # attacker controls. Render it as literal text, never as Rich markup: markup
    # parsing silently deleted any [lowercase ...] span, e.g. the decoded-command
    # intent labels, and would let a crafted string restyle the analyst's terminal.
    c.print(Panel(Text(ans.text), title=f"[bold]{escape(ans.question)}[/]",
                  border_style="yellow", title_align="left"))
    if ans.tool_calls:
        c.print("  [dim]provenance — every fact above came from these tool calls:[/]")
        for t in ans.tool_calls:
            args = ", ".join(f"{k}={v}" for k, v in t.args.items()) or "—"
            c.print(f"   [cyan]{t.name}[/]({escape(args)}) -> {escape(t.summary)}")
    else:
        c.print("  [red]ungrounded answer — no tools were called[/]")
    egress = "[red]egress used[/]" if ans.egress_used else "[green]air-gapped (no egress)[/]"
    c.print(f"  provider: {ans.provider}   {egress}\n")


def _plain(ans: Answer) -> None:
    print(f"\nQ: {ans.question}\nA: {ans.text}\n")
    for t in ans.tool_calls:
        args = ", ".join(f"{k}={v}" for k, v in t.args.items()) or "—"
        print(f"   {t.name}({args}) -> {t.summary}")
    print(f"   provider: {ans.provider}  egress: {ans.egress_used}\n")


def render_attack_terminal(attack_map: dict) -> None:
    try:
        from rich.console import Console
        from rich.table import Table
        from rich import box
        from rich.text import Text
    except ImportError:
        print(f"\nATT&CK: {attack_map['technique_count']} techniques / "
              f"{attack_map['tactics_covered']} tactics")
        for t in attack_map["techniques"]:
            print(f"  {t['id']:<12} {t['name']}  [{'/'.join(t['tactics'])}]  ({t['count']} evidence)")
        print()
        return
    c = Console()
    c.print(f"\n  [bold]MITRE ATT&CK[/]  {attack_map['technique_count']} techniques · "
            f"{attack_map['tactics_covered']} tactics\n")
    table = Table(box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("Technique", style="cyan", width=12)
    table.add_column("Name")
    table.add_column("Tactics", style="yellow")
    table.add_column("Evidence", width=8)
    for t in attack_map["techniques"]:
        table.add_row(t["id"], t["name"], " / ".join(t["tactics"]), str(t["count"]))
    c.print(table)
    for o in attack_map.get("ordinary", []):
        c.print(Text(f"  not counted: {o['id']} {o['name']}, {o['count']} record(s): {o['why']}"))
    c.print()


def render_memory_section(ev: Evidence) -> str:
    """What was in memory: the live tier and an existing Volatility run, whichever was given ('' when neither was)."""
    from .livemem import live_memory
    from .memory import memory_analysis
    from .lsa import lsa_packages
    from .procmem import NOT_ASKED, process_memory
    from .volatile import volatile_state
    code, lsa = process_memory(ev), lsa_packages(ev)
    esc = html.escape
    parts = []
    for title, given, r in (("What a reboot erases: compared lists, loaded drivers and running programs", bool(ev.volatile), volatile_state(ev)), ("At collection, from Windows itself", bool(ev.live_memory), live_memory(ev)),
                            ("Code in process memory, compared with the files on disk", code["present"] or code["note"] != NOT_ASKED, code),       # asked for and refused is said too
                            ("What Windows is told to load into LSASS", lsa["present"], lsa),
                            ("In the memory image, from Volatility 3", bool((ev.memory or {}).get("files")), memory_analysis(ev))):
        if not given:
            continue
        rows = "".join(
            f'<div class="tc"><span class="tn">{esc(i["level"])}</span><span class="ta">{esc(i["statement"])} {esc(i["caveat"])}'
            + (f' It still needs: {esc("; ".join(i["needs"]))}.' if i["needs"] else "")
            + f'<br>{"<br>".join(esc(x) for x in (i["evidence"] + i["support"])[:6])}</span></div>' for i in r["items"][:40])
        more = f'<p class="sub">{len(r["items"]) - 40} more are not shown here; the console lists them all.</p>' if len(r["items"]) > 40 else ""
        files = "".join(f'<div class="tc"><span class="tn">{esc(f["name"])}</span><span class="ta">{esc(f["error"] or f["plugin"])}</span>'
                        f'<span class="tr">SHA-256 {esc(f["sha256"])}</span></div>' for f in r.get("files") or [])
        if r.get("engines"):
            files += (f'<div class="tc"><span class="tn">not judged</span><span class="ta">Executable memory in programs with an engine that compiles code, where it is usual. '
                      f'A program that does not belong here is worth a look: {esc("; ".join(e["process"] + " (" + e["engine"] + ")" for e in r["engines"]))}</span></div>')
        text = " ".join(x for x in ((r.get("same_host") or {}).get("text", ""), r["quiet"], r["note"], "What this cannot show: " + " ".join(r["limits"])) if x)
        parts.append(f'<p class="sub"><b>{title}.</b> {esc(text)}</p><div class="prov">{rows}{files}</div>{more}')
    if not parts:
        return ""
    return ('<section class="attack-wrap"><div class="attack-head"><h2>Memory</h2><span class="attack-meta">'
            'findings and leads; executable memory alone is never a finding</span></div>' + "".join(parts) + "</section>")


_CAME = {"leads": lambda t: f"{t['leads']} lead(s)", "quiet": lambda t: t.get("came") or "nothing stands out", "thin": lambda t: f"too little to go on; it takes {t['needs']}" if t["on"] != "nothing" else f"not possible here. {t['needs']}"}


def _serverhunt_html(r: dict | None) -> str:
    """The same for Macs and Linux servers (serverhunt.py), each kind of machine by itself."""
    if not r or not r["present"]:
        return ""
    esc = html.escape
    rows = "".join(f'<div class="tc"><span class="tn">{esc(i["host"] or "case")}</span><span class="ta">{esc(i["statement"])} {esc(i["caveat"])} It still needs: {esc("; ".join(i["needs"]))}.<br>{"<br>".join(esc(x) for x in i["evidence"][:4])}</span><span class="tr">{esc(i["group"])} · {esc(i["kind"])}</span></div>' for i in r["items"][:40])
    more = f'<p class="sub">{r["count"] - 40} more are not shown here; the console lists them.</p>' if r["count"] > 40 else ""
    for g in r["groups"]:
        tests = "".join(f'<div class="tc"><span class="tn">{esc(t["family"])}</span><span class="ta"><b>{esc(t["name"])}</b>{": " + esc(t["what"]) if t["what"] else ""}</span><span class="tr">{esc(t["on"])} · {esc(_CAME[t["state"]](t))}</span></div>' for t in r["tests"] if t["group"] == g["group"])
        more += f'<p class="sub">The tests for {esc(g["group"])} ({esc(", ".join(g["hosts"]))}):</p><div class="prov">{tests}</div>'
    if r["apart"]:
        more += '<p class="sub">Not compared, listed apart, because they are only on machines whose list is not whole:</p><div class="prov">' + "".join(f'<div class="tc"><span class="tn">{esc(x["kind"])}</span><span class="ta">{esc(x["name"])} {esc(x["what"])}</span><span class="tr">{esc(x["why"])}</span></div>' for x in r["apart"][:60]) + "</div>"
    return (f'<section class="attack-wrap"><div class="attack-head"><h2>Hunting on Macs and Linux servers</h2><span class="attack-meta">{r["count"]} lead(s) against machines of the same kind; none changes a conclusion</span></div>'
            f'<div class="prov">{rows}</div>{more}<p class="sub">{esc(r["quiet"])} {esc(" ".join(r["notes"]))}</p><p class="sub">What this cannot show: {esc(" ".join(r["limits"]))}</p></section>')


def render_serverhunt_terminal(r: dict | None, top: int = 25) -> str:
    if not r or not r["present"]:
        return ""
    out = ["", f"MACS AND LINUX SERVERS  ·  {sum(len(g['hosts']) for g in r['groups'])} machine(s)  ·  {r['count']} lead(s), none of them a verdict", ""]
    for i in r["items"][:top]:
        out += [f"LEAD  {i['statement']}"] + [f"      record: {x}" for x in i["evidence"][:3]] + [f"      {i['caveat']}", f"      check: {'; '.join(i['needs'])}"]
    if r["count"] > top:
        out.append(f"{r['count'] - top} more, later in reading order")
    out += [r["quiet"]] if r["quiet"] else []
    for g in r["groups"]:
        out += ["", f"THE TESTS FOR {g['group'].upper()} ({', '.join(g['hosts'])})"] + [f"  {t['family']}, {t['name'].lower()}: {_CAME[t['state']](t)}" + (f"  ({t['on']})" if t["on"] != "nothing" else "") for t in r["tests"] if t["group"] == g["group"]]
    if r["apart"]:
        out += ["", "NOT COMPARED, LISTED APART (only on machines whose list is not whole)"] + [f"  {x['kind']} {x['name']}  {x['what']}   {x['why']}" for x in r["apart"][:top]] + ([f"  and {len(r['apart']) - top} more"] if len(r["apart"]) > top else [])
    return "\n".join(out + [""] + [f"  {n}" for n in r["notes"]])


def render_hunt_section(r: dict | None, whose: str = "against its own history") -> str:
    """What stood out by its timing, its numbers or its command, without an indicator ('' when nothing was there to judge). Macs and Linux servers follow in a section of their own."""
    return _windows_hunt(r, whose) + _serverhunt_html((r or {}).get("servers"))


def _windows_hunt(r: dict | None, whose: str) -> str:
    if not r or not (r["items"] or r["quiet"] or any(x["collected"] for x in r["reach"])):       # a package's gap is said
        return ""
    esc = html.escape
    rows = "".join(f'<div class="tc"><span class="tn">{esc(i["host"] or "case")}</span><span class="ta">{esc(i["statement"])} {esc(i["caveat"])} It still needs: {esc("; ".join(i["needs"]))}.<br>{"<br>".join(esc(x) for x in i["evidence"][:4])}</span>'
                   f'<span class="tr">{esc(" · ".join(x for x in (i.get("value", ""), i.get("own", ""), i.get("peers", "")) if x))}</span></div>' for i in r["items"][:40])
    more = f'<p class="sub">{r["count"] - 40} more are not shown here; the console lists them.</p>' if r["count"] > 40 else ""
    came = {"leads": lambda t: f"{t['leads']} lead(s)", "quiet": lambda t: t.get("came") or "nothing stands out", "thin": lambda t: f"too little to go on; it takes {t['needs']}"}
    tests = "".join(f'<div class="tc"><span class="tn">{esc(t["family"])}</span><span class="ta"><b>{esc(t["name"])}</b>: {esc(t["what"])}</span><span class="tr">{esc(t["on"])} · {esc(came[t["state"]](t))}</span></div>' for t in r.get("tests") or [])
    more += f'<p class="sub">The tests behind this, each computed from these records alone and without training:</p><div class="prov">{tests}</div>' if tests else ""
    return (f'<section class="attack-wrap"><div class="attack-head"><h2>Hunting without an indicator</h2><span class="attack-meta">{r["count"]} lead(s) {esc(whose)}; none changes a conclusion</span></div>'
            f'<div class="prov">{rows}</div>{more}<p class="sub">{esc(r["quiet"])} {esc(r["note"])}</p><p class="sub">What each host could show: {esc(" ".join(x["text"] for x in r["reach"]))}</p><p class="sub">What this cannot show: {esc(" ".join(r["limits"]))}</p></section>')


def render_targets_section(r: dict | None) -> str:
    """Machines the records name that have no package: what to collect next, and why ('' when nothing was asked)."""
    if not r:
        return ""
    esc = html.escape
    rows = "".join(f'<div class="tc"><span class="tn">{n}. {esc(t["target"])}</span><span class="ta">{esc(t["why"][0].upper() + t["why"][1:])}. {esc(t["records"][0]["text"])}<br>{"<br>".join(esc(x["evidence"]) for x in t["records"][:3])}</span>'
                   f'<span class="tr">{esc(", ".join(t["addresses"]) if not t["is_address"] else "no name known")} · {t["count"]} record(s)</span></div>' for n, t in enumerate(r["items"][:60], 1))
    more = f'<p class="sub">{r["count"] - 60} more are not shown here; afa targets writes them all.</p>' if r["count"] > 60 else ""
    away = f'<p class="sub">Outside the network, so not targets: {esc(", ".join(o["address"] for o in r["outside"][:40]))}{" and more" if len(r["outside"]) > 40 else ""}</p>' if r["outside"] else ""
    bad = f'<p class="sub">Written names that are no valid machine name, left out: {esc(", ".join(u["written"] for u in r["unusable"][:20]))}{" and more" if len(r["unusable"]) > 20 else ""}</p>' if r["unusable"] else ""
    ssh = "".join(f'<div class="tc"><span class="tn">{esc(t["target"])}</span><span class="ta">{esc(t["why"][0].upper() + t["why"][1:])}. {esc(t["records"][0]["text"])}<br>{"<br>".join(esc(x["evidence"]) for x in t["records"][:3])}</span></div>' for t in (r.get("servers") or [])[:60])
    rows += f'</div><p class="sub">Servers that were reached over SSH only:</p><div class="prov">{ssh}' if ssh else ""
    if far := r.get("servers_far"):
        rows += f'</div><p class="sub">Reached over SSH, and perhaps outside the network: {esc(", ".join(t["target"] for t in far[:40]))}</p><div class="prov">'
    also = f' and {len(r["servers"])} server(s) reached over SSH' if r.get("servers") else ""
    return (f'<section class="attack-wrap"><div class="attack-head"><h2>Hosts to collect next</h2><span class="attack-meta">{r["count"]} named in the records{also}, without a package</span></div>'
            f'<div class="prov">{rows}</div>{more}<p class="sub">{esc(r["quiet"])} {esc(r["note"])}</p>{away}{bad}<p class="sub">What this cannot show: {esc(" ".join(r["limits"]))}</p></section>')


def render_targets_terminal(r: dict, top: int = 25) -> str:
    """Plain text (printed literally by the CLI, never through Rich markup)."""
    out = [f"HOSTS TO COLLECT NEXT  ·  {r['count']} named in the records of {len(r['hosts'])} host(s), without a package", ""]
    tier = 0
    for n, t in enumerate(r["items"][:top], 1):
        if t["tier"] != tier:
            tier = t["tier"]
            out += ([""] if n > 1 else []) + [t["why"][0].upper() + t["why"][1:] + ":"]
        out.append(f"  {n}. {t['target']}" + (f" ({', '.join(t['addresses'])})" if t["addresses"] and not t["is_address"] else "") + f"  ·  {t['count']} record(s), named by {', '.join(t['named_by'])}")
        out += [f"       {x['text']}  {x['evidence']}" for x in t["records"][:2]]
    if r.get("servers"):
        out += ["", "SERVERS REACHED OVER SSH ONLY (collect them with collect-linux, or on the page Linux, Macs and VMware)"]
        for t in r["servers"][:top]:
            out += [f"  {t['target']}  ·  {t['count']} record(s), named by {', '.join(t['named_by'])}. {t['why'][0].upper() + t['why'][1:]}", *(f"       {x['text']}  {x['evidence']}" for x in t["records"][:2])]
        out += [f"  and {len(r['servers']) - top} more"] if len(r["servers"]) > top else []
    if r.get("servers_far"):
        out += ["", "REACHED OVER SSH, AND PERHAPS OUTSIDE THE NETWORK (in no list: whoever collects there types a password)", "  " + ", ".join(t["target"] for t in r["servers_far"][:top])]
    if r["count"] > top:
        out.append(f"  {r['count'] - top} more, later in the order (--top, or --out for all of them)")
    if r["outside"]:
        out += ["", "OUTSIDE THE NETWORK, SO NOT TARGETS"] + [f"  {o['address']}" + (f" (called itself {', '.join(o['names'])})" if o["names"] else "") + f"  ·  {o['count']} record(s)" for o in r["outside"][:top]]
        out += [f"  and {len(r['outside']) - top} more"] if len(r["outside"]) > top else []
    if r["unusable"]:
        out += ["", "WRITTEN NAMES THAT ARE NO VALID MACHINE NAME, LEFT OUT"] + [f"  {u['written']}  ·  {u['count']} record(s)" for u in r["unusable"][:top]]
    return "\n".join(out + [""] + [x for x in [r["quiet"]] if x] + [f"  {n}" for n in r["notes"]] + ["", "WHAT THIS CANNOT SHOW"] + [f"  {x}" for x in r["limits"]])


def render_lsass_section(ev: Evidence) -> str:
    """Was LSASS dumped: the answer, its evidence, what was missing and the accounts to reset. '' for exports that are no package."""
    from .lsass import UNSEEN, lsass_dump
    r, esc = lsass_dump(ev), html.escape
    if r["answer"] == UNSEEN and not ev.coverage:
        return ""
    rows = "".join(f'<div class="tc"><span class="tn">{esc(i["level"])}</span><span class="ta">{esc(i["statement"])} {esc(i["caveat"])}'
                   + (f' It still needs: {esc("; ".join(i["needs"]))}.' if i["needs"] else "") + f'<br>{"<br>".join(esc(x) for x in (i["evidence"] + i["support"])[:6])}</span></div>' for i in r["items"][:40])
    risk = "".join(f'<div class="tc"><span class="tn">{esc(a["account"])}</span><span class="ta">{esc(", ".join(a["how"]))}</span><span class="tr">{esc(a["evidence"])}</span></div>' for a in r["accounts_at_risk"][:100])
    more = f'<p class="sub">{len(r["items"]) - 40} more are not shown here; the console lists them all.</p>' if len(r["items"]) > 40 else ""
    return (f'<section class="attack-wrap"><div class="attack-head"><h2>Was LSASS dumped?</h2><span class="attack-meta">{esc(r["answer"])}</span></div><p class="sub"><b>{esc(r["text"])}</b></p>'
            + (f'<div class="prov">{rows}</div>{more}' if rows else "") + (f'<p class="sub">Accounts whose credentials LSASS may have held then. {"Reset them:" if r["reset"] else "Check them, and reset them if the program that opened LSASS does not belong here:"}</p><div class="prov">{risk}</div>' if risk else "")
            + f'<p class="sub">{esc(r["note"])}</p>' + (f'<p class="sub">How LSASS was protected, which says what was possible: {esc(" ".join(r["protection"]))}</p>' if r["protection"] else "")
            + f'<p class="sub">What this cannot show: {esc(" ".join(r["limits"]))}</p></section>')


def _ordinary_html(attack_map: dict) -> str:
    """What was recorded and also fits everyday administration: shown, never counted."""
    rows = "".join(f'<div class="tc"><span class="tn">{html.escape(o["id"])}</span><span class="ta">{html.escape(o["name"])}: '
                   f'{html.escape(o["why"])}</span><span class="tr">{o["count"]} record(s)</span></div>' for o in attack_map.get("ordinary", []))
    return f'<p class="sub">Also recorded, and part of everyday administration, so not counted above:</p><div class="prov">{rows}</div>' if rows else ""


def render_journal_section(ev: Evidence) -> str:
    """What a Velociraptor collection's change journal and $MFT show ('' when none was given)."""
    from .journal import file_journal
    if not ev.journal:
        return ""
    r, esc = file_journal(ev), html.escape
    rows = [(k, x["ts"], x["path"] + (f" -> {x['new_path']}" if x.get("new_path") else ""), x["source"])
            for k, key in (("deleted", "deletions"), ("renamed", "renames"), ("new", "creations")) for x in r[key][:40]]
    rows += [("deleted ($MFT)", f"at an unknown time, created {x['created'] or 'at an unknown time too'}:", x["path"], x["source"]) for x in r["mft_rows"] if x["deleted"]][:40]
    rows += [("new extension", a["first_modified"], f".{a['extension']}: {a['count']:,} files in {a['folders']:,} folders, until {a['last_modified']}", a["samples"][0]["source"] if a["samples"] else "")
             for a in r["appended"] if a["count"] >= 100 and a["extension"] != "*"]
    body = "".join(f'<div class="tc"><span class="tn">{esc(k)}</span><span class="ta">{esc(t)} {esc(p)}</span><span class="tr">{esc(s)}</span></div>' for k, t, p, s in rows)
    n = sum(max(0, len(r[k]) - 40) for k in ("deletions", "renames", "creations"))
    text = r["note"] + (f" {n} more rows are not shown here; the console lists them." if n else "") + " What this cannot show: " + " ".join(r["limits"])
    sha = f" SHA-256 {r['file']['sha256']}." if r["file"].get("sha256") else ""
    return ('<section class="attack-wrap"><div class="attack-head"><h2>File system journal</h2><span class="attack-meta">'
            f'what happened to files, by Windows\' own record</span></div><p class="sub">{esc(text)}{esc(sha)}</p><div class="prov">{body}</div></section>')


def render_sources_section(ev: Evidence) -> str:
    """The report's last section: how the evidence was collected and where every cited
    record sits, so another examiner can reproduce each finding (v2.8). A host that was
    collected more than once has this for each of its collections."""
    if len(ev.parts) > 1:
        return "".join(s.replace("<h2>Evidence sources and method</h2>", f"<h2>Evidence sources and method: the collection of {html.escape(p.label)}</h2>", 1)
                       for p in ev.parts if (s := render_sources_section(p)))
    m = ev.method or {}
    if not m and not ev.raw_logs:
        return ""
    esc = html.escape
    p = m.get("parameters") or {}
    stage = m.get("raw_logs_staging") or {}
    settings = ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in (
        ("days", p.get("days")), ("max events", p.get("max_events")), ("raw logs", p.get("raw_logs")), ("event log files", p.get("event_log_files")),
        ("live memory seconds", p.get("live_memory_seconds")), ("process memory seconds", p.get("process_memory_seconds")), ("throttle limit", p.get("throttle_limit")), ("hash all", p.get("hash_all"))) if v not in (None, ""))
    method_rows = [
        ("Collector", f"Invoke-AfaCollect.ps1 {m.get('collector_version') or '?'}"
                      + (f" · SHA-256 {m['collector_sha256']}" if m.get("collector_sha256") else "")),
        *([("Live memory script", f"AfaLiveMemory.ps1 · SHA-256 {m['live_memory_sha256']}")] if m.get("live_memory_sha256") else []),
        *([("Process memory script", f"AfaProcessMemory.ps1, which read process memory and changed nothing · SHA-256 {m['process_memory_sha256']}")] if m.get("process_memory_sha256") else []),
        ("Case / operator", f"{m.get('case_id') or '?'} · {m.get('operator') or '?'}"),
        ("Collected", f"{m.get('collection_method') or '?'} from {m.get('workstation') or '?'} as "
                      f"{m.get('account') or '?'}, {m.get('started_at') or '?'} to {m.get('finished_at') or '?'}"),
        ("Settings", f"profile {m.get('profile') or '?'}" + (f", {settings}" if settings else "")),
        ("Raw event logs", "left on the host (-NoEventLogFiles): the events were read, their original files were not copied" if p.get("raw_logs") and p.get("event_log_files") is False else stage.get("note") or ("exported" if ev.raw_logs else
                                                  "not in this package (collector before 2.8, or -NoRawLogs)")),
    ]
    if stage.get("mode") == "remote-temp":
        method_rows.append(("Target staging folder",
                            f"{stage.get('target_path') or '?'} · removed after the copy: "
                            f"{'yes' if stage.get('removed') else 'NO, still on the target'}"))
    from .capture import rows as _capture_rows
    method_rows += _capture_rows(getattr(ev, "memory_capture", None) or {})
    meth = "".join(f'<div class="tc"><span class="tn">{esc(k)}</span><span class="tr">{esc(str(v))}</span></div>'
                   for k, v in method_rows)
    raws = "".join(
        f'<div class="tc"><span class="tn">{esc(r.get("name") or r.get("channel", ""))}</span>'
        f'<span class="ta">{esc(r.get("channel", ""))}</span>'
        f'<span class="tr">{esc(r.get("error") or ("SHA-256 " + str(r.get("sha256", "")) + (" · matches the hash taken on the target" if r.get("match") else "")))}</span></div>'
        for r in ev.raw_logs)
    raws += "".join(
        f'<div class="tc"><span class="tn">{esc(r.get("name", ""))}</span>'
        f'<span class="ta">{esc(r.get("path", ""))}</span>'
        f'<span class="tr">{esc(r.get("error") or ("SHA-256 " + str(r.get("sha256", "")) + " · " + str(r.get("method", "")) + (" · " + str(r["note"]) if r.get("note") else "")))}</span></div>'
        for r in ev.raw_files)
    # v2.9: what happened to each source that was not simply read, refusals first
    from . import coverage as _cov
    order = ("denied", "locked", "failed", "partial", "skipped", "off")
    rows = sorted((r for r in _cov.source_rows(ev) if r.get("state") in order),
                  key=lambda r: order.index(r["state"]))
    states = "".join(
        f'<div class="tc"><span class="tn">{esc(str(r.get("source", "")))}: {esc(str(r.get("state", "")))}</span>'
        f'<span class="ta">{esc(str(r.get("location", "")))}</span>'
        f'<span class="tr">{esc(str(r.get("detail", "")))}</span></div>' for r in rows)
    if states:
        states = ('<p class="sub">Sources that were not read in full. Finding nothing in one of them is '
                  f'not a clean result.</p><div class="prov">{states}</div>')
    how = ("Each finding cites its record as <code>file #record</code>. To see one again, from the "
           "package folder: <code>Get-WinEvent -Path '.\\evtx\\Security.evtx' -FilterXPath "
           "'*[System[EventRecordID=N]]'</code>. Without a raw log, the record number names the row "
           "in the host's live log until that log wraps past it.")
    return ('<section class="attack-wrap"><div class="attack-head"><h2>Evidence sources and method</h2>'
            '<span class="attack-meta">what was collected, how, and where every cited record sits</span></div>'
            f'<div class="prov">{meth}{raws}</div>{states}<p class="sub">{how}</p></section>')


def render_html(answers: list[Answer], ev: Evidence, attack_map: dict | None = None,
                brief_text: str | None = None, recon: dict | None = None) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    provider = answers[0].provider if answers else "offline-planner"
    egress = any(a.egress_used for a in answers)
    blocks = []
    for a in answers:
        prov = "".join(
            f"""<div class="tc"><span class="tn">{html.escape(t.name)}</span>"""
            f"""<span class="ta">{html.escape(', '.join(f'{k}={v}' for k, v in t.args.items()) or '—')}</span>"""
            f"""<span class="tr">{html.escape(t.summary)}</span></div>"""
            for t in a.tool_calls
        )
        grounded = "grounded" if a.grounded else "ungrounded"
        blocks.append(f"""
      <section class="qa">
        <div class="q">{html.escape(a.question)}</div>
        <div class="a">{html.escape(a.text)}</div>
        <div class="prov-label">provenance · {len(a.tool_calls)} tool call(s) · <span class="{grounded}">{grounded}</span></div>
        <div class="prov">{prov or '<span class="ungrounded">no tools called</span>'}</div>
      </section>""")

    brief_html = ""
    if brief_text:
        brief_html = (
            '<section class="brief-wrap"><h2>Executive summary</h2>'
            '<span class="brief-tag">auto-generated from the findings below</span>'
            f'<pre class="brief">{html.escape(brief_text)}</pre></section>'
        )

    rootcause_html = ""
    if recon and recon.get("chain"):
        from .rootcause import phase_when
        steps = "".join(
            f'<div class="step"><div class="step-dot">{i}</div>'
            f'<div class="step-body"><div class="step-head">{html.escape(s["title"])}'
            f'<span class="step-ts">{html.escape(phase_when(s))}</span></div>'
            f'<div class="chips">{"".join(f"<span class=chip>{html.escape(t)}</span>" for t in s["techniques"])}</div>'
            f'</div></div>'
            for i, s in enumerate(recon["chain"], 1)
        )
        io = recon["iocs"]
        ioc_rows = ""
        for label, vals in (("C2", io["c2"]), ("Hashes", io["file_hashes"]),
                            ("Files", io["suspicious_paths"]), ("Accounts", io["accounts"])):
            if vals:
                ioc_rows += (f'<div class="ioc-row"><span class="ioc-k">{label}</span>'
                             f'<span class="ioc-v">{html.escape(", ".join(vals))}</span></div>')
        gaps = "".join(f"<li>{html.escape(g)}</li>" for g in recon["gaps"])
        pivots = "".join(f"<li>{html.escape(p)}</li>" for p in recon["pivots"])
        rootcause_html = (
            '<section class="rc-wrap">'
            '<div class="rc-callout"><span class="rc-label">Root cause</span>'
            f'<span class="rc-conf rc-{recon["root_cause_confidence"]}">{recon["root_cause_confidence"]} confidence</span>'
            f'<p class="rc-text">{html.escape(recon["root_cause"])}</p></div>'
            f'<h3 class="rc-h">Attack chain · in order of first activity</h3><div class="chain">{steps}</div>'
            f'<div class="rc-cols"><div class="rc-col"><h4>Indicators to pivot on</h4>'
            f'<div class="iocs">{ioc_rows}</div></div>'
            f'<div class="rc-col"><h4>What\'s missing &amp; next steps</h4>'
            f'<ul class="rc-list">{gaps}{pivots}</ul></div></div></section>'
        )

    matrix_html = ""
    if attack_map and attack_map["techniques"]:
        cols = []
        for tactic in attack_map["tactics"]:
            cells = "".join(
                f'<div class="cell"><span class="tid">{html.escape(t["id"])}</span>'
                f'<span class="tname">{html.escape(t["name"].split(":")[-1].strip())}</span>'
                f'<span class="cnt">{t["count"]}&times;</span></div>'
                for t in attack_map["techniques"] if tactic in t["tactics"]
            )
            cols.append(f'<div class="tcol"><h4>{html.escape(tactic)}</h4>{cells}</div>')
        matrix_html = (
            '<section class="attack-wrap"><div class="attack-head">'
            '<h2>MITRE ATT&amp;CK</h2>'
            f'<span class="attack-meta">{attack_map["technique_count"]} techniques · '
            f'{attack_map["tactics_covered"]} tactics, each with its evidence</span></div>'
            f'<div class="matrix">{"".join(cols)}</div>{_ordinary_html(attack_map)}</section>'
        )

    sysmon_html = ""
    from . import sysmon as _sm
    if _sm.present(ev):
        f = _sm.sysmon_findings(ev)
        rows = "".join(
            f'<div class="tc"><span class="tn">{html.escape(i.get("technique",""))}</span>'
            f'<span class="ta">{html.escape(_sm.NAMES.get(i["kind"], i["kind"].replace("_", " ")))}</span>'
            f'<span class="tr">{html.escape(i.get("provenance") or i.get("detail",""))}</span></div>'
            for i in f["items"]
        )
        body = rows or '<span class="grounded">Sysmon ran on this host and flagged no injection, side-loading, C2 or persistence.</span>'
        sysmon_html = (
            '<section class="attack-wrap"><div class="attack-head">'
            '<h2>Sysmon findings</h2>'
            f'<span class="attack-meta">{f["count"]} finding(s) of image loads and memory that Windows\' own auditing cannot record, each with its Sysmon event'
            '</span></div>'
            f'<div class="prov">{body}</div></section>'
        )

    from .hunting import hunt_host
    memory_html = render_lsass_section(ev) + render_memory_section(ev) + render_journal_section(ev) + render_hunt_section(hunt_host(ev))
    sources_html = render_sources_section(ev)

    egress_badge = (
        '<span class="badge warn">egress used</span>' if egress
        else '<span class="badge ok">air-gapped · no egress</span>'
    )

    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Investigation of {html.escape(ev.host)}</title>
<style>
  :root {{ --ink:#f7f2e8; --ink2:#efe7d7; --line:#dccfb9; --paper:#2a2016; --muted:#65574a;
    --faint:#7d6e5a; --ember:#b4441d; --gold:#8a6110; --teal:#1d7466; --text-soft:#3b3025; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:radial-gradient(900px 500px at 82% -10%, rgba(29,116,102,.08), transparent 60%), var(--ink);
    color:var(--paper); font-family:"Spline Sans",system-ui,sans-serif; line-height:1.55; -webkit-font-smoothing:antialiased; overflow-wrap:break-word; }}
  .wrap {{ max-width:920px; margin:0 auto; padding:46px 24px 80px; }}
  .kicker {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12px; letter-spacing:.22em;
    text-transform:uppercase; color:var(--ember); margin:0 0 10px; }}
  h1 {{ font-family:"Fraunces",Georgia,serif; font-weight:600; font-size:clamp(28px,5vw,44px);
    line-height:1.04; margin:0 0 8px; letter-spacing:-.01em; }}
  .sub {{ color:var(--muted); max-width:62ch; margin:0 0 22px; }}
  .meta {{ display:flex; gap:10px; flex-wrap:wrap; margin-bottom:36px; }}
  .badge {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; letter-spacing:.06em;
    padding:6px 12px; border-radius:999px; border:1px solid var(--line); color:var(--muted); }}
  .badge.ok {{ color:var(--teal); border-color:rgba(29,116,102,.4); background:rgba(29,116,102,.07); }}
  .badge.warn {{ color:var(--ember); border-color:rgba(180,68,29,.4); background:rgba(180,68,29,.07); }}
  .qa {{ border:1px solid var(--line); border-radius:14px; padding:22px 24px; margin-bottom:16px;
    background:linear-gradient(180deg,var(--ink2),transparent); }}
  .q {{ font-family:"Fraunces",Georgia,serif; font-size:19px; font-weight:500; margin-bottom:12px; }}
  .a {{ color:#3b3025; margin-bottom:16px; overflow-wrap:anywhere; }}
  .prov-label {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px; letter-spacing:.12em;
    text-transform:uppercase; color:var(--faint); margin-bottom:10px; }}
  .grounded {{ color:var(--teal); }} .ungrounded {{ color:var(--ember); }}
  .prov {{ display:flex; flex-direction:column; gap:6px; }}
{_ROW_CSS}  .rc-wrap {{ margin-bottom:30px; }}
  .rc-callout {{ border:1px solid rgba(180,68,29,.35); background:rgba(180,68,29,.08);
    border-radius:14px; padding:18px 22px; margin-bottom:22px; }}
  .rc-label {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; letter-spacing:.14em;
    text-transform:uppercase; color:var(--ember); font-weight:700; }}
  .rc-conf {{ float:right; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px; padding:2px 9px;
    border-radius:20px; text-transform:uppercase; letter-spacing:.06em; }}
  .rc-high {{ background:rgba(180,68,29,.13); color:#8c3313; }}
  .rc-medium {{ background:rgba(138,97,16,.14); color:#6b4b0b; }}
  .rc-low {{ background:rgba(90,90,90,.12); color:#454545; }}
  .rc-text {{ font-family:"Fraunces",Georgia,serif; font-size:19px; line-height:1.45; margin:10px 0 0; color:#1f170f; }}
  .rc-h {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; letter-spacing:.1em; text-transform:uppercase;
    color:var(--muted); margin:0 0 14px; }}
  .chain {{ margin-bottom:24px; }}
  .step {{ display:flex; gap:14px; align-items:flex-start; padding-bottom:14px; position:relative; }}
  .step:not(:last-child)::before {{ content:""; position:absolute; left:13px; top:28px; bottom:0;
    width:2px; background:var(--line); }}
  .step-dot {{ flex:0 0 28px; height:28px; border-radius:50%; background:var(--ember); color:#fff8ef;
    font-family:"JetBrains Mono",ui-monospace,monospace; font-weight:700; font-size:13px; display:flex;
    align-items:center; justify-content:center; z-index:1; }}
  .step-head {{ font-family:"Fraunces",Georgia,serif; font-size:17px; color:#1f170f; }}
  .step-ts {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; color:var(--faint); margin-left:10px; }}
  .chips {{ margin-top:6px; }}
  .chip {{ display:inline-block; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10.5px;
    color:var(--ember); border:1px solid rgba(180,68,29,.3); border-radius:6px; padding:2px 7px; margin:3px 5px 0 0; }}
  .rc-cols {{ display:flex; flex-wrap:wrap; gap:22px; }}
  .rc-col {{ flex:1 1 300px; }}
  .rc-col h4 {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; letter-spacing:.08em;
    text-transform:uppercase; color:var(--muted); margin:0 0 10px; }}
  .ioc-row {{ display:flex; gap:10px; padding:6px 0; border-bottom:1px solid var(--line); font-size:12.5px; }}
  .ioc-k {{ flex:0 0 70px; color:var(--ember); font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; }}
  .ioc-v {{ color:#3b3025; word-break:break-word; }}
  .rc-list {{ margin:0; padding-left:18px; color:#3b3025; font-size:12.5px; line-height:1.6; }}
  .brief-wrap {{ border:1px solid var(--line); border-left:3px solid var(--ember); border-radius:14px;
    padding:20px 24px; margin-bottom:30px; background:linear-gradient(180deg,var(--ink2),transparent); }}
  .brief-wrap h2 {{ font-family:"Fraunces",Georgia,serif; font-weight:500; font-size:22px; margin:0 0 4px; }}
  .brief-tag {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px; letter-spacing:.1em;
    text-transform:uppercase; color:var(--faint); }}
  pre.brief {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12.5px; line-height:1.6; color:#3b3025;
    white-space:pre-wrap; word-break:break-word; margin:12px 0 0; }}
  .attack-wrap {{ margin-bottom:32px; }}
  .attack-head {{ display:flex; align-items:baseline; gap:14px; flex-wrap:wrap; margin-bottom:14px; }}
  .attack-head h2 {{ font-family:"Fraunces",Georgia,serif; font-weight:500; font-size:22px; margin:0; }}
  .attack-meta {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; color:var(--faint); }}
  .matrix {{ display:flex; flex-wrap:wrap; gap:10px; }}
  .tcol {{ flex:1 1 140px; min-width:140px; }}
  .tcol h4 {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px; letter-spacing:.08em;
    text-transform:uppercase; color:var(--muted); margin:0 0 8px; padding-bottom:8px;
    border-bottom:1px solid var(--line); }}
  .cell {{ background:rgba(180,68,29,.08); border:1px solid rgba(180,68,29,.28); border-radius:8px;
    padding:9px 11px; margin-bottom:8px; }}
  .cell .tid {{ display:block; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12px; font-weight:600;
    color:var(--ember); }}
  .cell .tname {{ display:block; font-size:11px; color:#3b3025; margin-top:3px; line-height:1.3; }}
  .cell .cnt {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px; color:var(--faint); }}
  footer {{ margin-top:44px; color:var(--faint); font-size:12px; font-family:"JetBrains Mono",ui-monospace,monospace; }}
</style></head>
<body><div class="wrap">
  <p class="kicker">Investigation of one host</p>
  <h1>{html.escape(ev.host)}</h1>
  <p class="sub">{"Fixed rules answered each question with forensic tools. No model was used." if "offline" in provider else "A model chose which forensic tools to ask and worded the answers."}
  Every statement can be traced to a tool's result below.</p>
  <div class="meta">
    {egress_badge}
    <span class="badge">{"answered by fixed rules" if "offline" in provider else "answered by " + html.escape(provider)}</span>
    <span class="badge">{len(ev.events)} events · {len(ev.registry)} registry rows</span>
  </div>
  {rootcause_html}
  {brief_html}
  {matrix_html}
  {sysmon_html}
  {memory_html}
  {''.join(blocks)}
  {sources_html}
  <footer>generated {now} &nbsp;·&nbsp; air-gapped-forensic-analyst</footer>
</div></body></html>"""


# ==========================================================================
# Campaign (cross-host) report — fully self-contained, no external requests.
# Reuses the ink+ember theme; fonts are referenced by name and degrade to system
# fallbacks (no font-CDN <link>), so the file works on a zero-egress host.
# ==========================================================================
def method_short(edge: dict) -> str:
    """A one-word label for how a hop was made (graph edges, compact views)."""
    m = edge.get("method") or ""
    for key, short in (("PsExec", "PsExec"), ("PAExec", "PAExec"), ("RemCom", "RemCom"),
                       ("service execution", "SMB service"), ("WinRM", "WinRM"),
                       ("RDP", "RDP"), ("WMI", "WMI"), ("SMB", "SMB"), ("RPC", "RPC")):
        if key in m:
            return short
    return edge.get("logon_type_name") or edge.get("logon_type") or "logon"


def _case_graph_svg(campaign: dict) -> str:
    """Hand-rolled, dependency-free SVG of the host graph.

    Hosts are nodes laid out in pivot order; directed lateral-movement edges arc
    above with timestamped arrows; undirected shared-indicator edges arc below,
    dashed and differently coloured.
    """
    hosts = campaign["hosts"]
    if not hosts:
        return ""
    # order: entry, then the attack path in order, then any other logon endpoints,
    # then the rest, so the path reads left to right and off-path logons never
    # reshuffle it
    order: list[str] = []
    if campaign.get("entry_host"):
        order.append(campaign["entry_host"])
    for s in campaign.get("pivot_chain", []):
        for h in (s.get("from"), s.get("to")):
            if h and h not in order:
                order.append(h)
    for e in campaign["directed_edges"]:
        for h in (e["source"], e["dest"]):
            if h not in order:
                order.append(h)
    for h in hosts:
        if h["host"] not in order:
            order.append(h["host"])
    by_name = {h["host"]: h for h in hosts}
    order = [h for h in order if h in by_name]

    n = len(order)
    W, H, NY = 900, 340, 170
    left, right = 110, 110
    span = (W - left - right)
    xs = {h: (left + (span * i / (n - 1) if n > 1 else span / 2)) for i, h in enumerate(order)}

    def esc(s):  # local escape helper
        return html.escape(str(s))

    parts = [
        f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="host correlation graph" class="cgraph">',
        '<defs><marker id="arrow" markerWidth="11" markerHeight="11" refX="9" refY="5" '
        'orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="var(--ember)"/></marker></defs>',
    ]

    # undirected edges (below the row, dashed)
    for k, e in enumerate(campaign["undirected_edges"]):
        a, b = e["hosts"]
        if a not in xs or b not in xs:
            continue
        xa, xb = xs[a], xs[b]
        cy = NY + 70 + (k % 3) * 16
        mx = (xa + xb) / 2
        kinds = ", ".join(sorted({s["type"] for s in e["shared"]}))
        parts.append(f'<path d="M{xa:.0f},{NY+24} Q{mx:.0f},{cy:.0f} {xb:.0f},{NY+24}" '
                     f'fill="none" stroke="var(--gold)" stroke-width="1.4" '
                     f'stroke-dasharray="5 4" opacity="0.8"/>')
        parts.append(f'<text x="{mx:.0f}" y="{cy+12:.0f}" class="elabel shared">{esc(kinds)}</text>')

    # directed edges (above the row): attack-path pivots solid with an arrowhead;
    # successful logons that don't fit the path in time are drawn faint and dotted,
    # so they stay visible for review without being presented as attacker movement
    for k, e in enumerate(campaign["directed_edges"]):
        a, b = e["source"], e["dest"]
        if a not in xs or b not in xs:
            continue
        on_path = e.get("on_attack_path", True)
        xa, xb = xs[a], xs[b]
        cy = NY - 80 - (k % 2) * 26
        mx = (xa + xb) / 2
        # start/end slightly inset so the arrow meets the node edge
        sx = xa + (10 if xb > xa else -10)
        ex = xb + (-12 if xb > xa else 12)
        if on_path:
            parts.append(f'<path d="M{sx:.0f},{NY-24} Q{mx:.0f},{cy:.0f} {ex:.0f},{NY-24}" '
                         f'fill="none" stroke="var(--ember)" stroke-width="2" marker-end="url(#arrow)"/>')
        else:
            parts.append(f'<path d="M{sx:.0f},{NY-24} Q{mx:.0f},{cy:.0f} {ex:.0f},{NY-24}" '
                         f'fill="none" stroke="var(--faint)" stroke-width="1.4" stroke-dasharray="2 4"/>')
        t = (e.get("ts") or "")[11:16]
        tag = "" if on_path else " · off path"
        parts.append(f'<text x="{mx:.0f}" y="{cy+4:.0f}" class="elabel{"" if on_path else " off"}">'
                     f'{esc(t)} · {esc(method_short(e))}{tag}</text>')

    # nodes
    for h in order:
        x = xs[h]
        meta = by_name[h]
        is_entry = (h == campaign.get("entry_host"))
        ip = meta["ips"][0] if meta["ips"] else ""
        cls = "node entry" if is_entry else "node"
        parts.append(f'<g class="{cls}">')
        parts.append(f'<rect x="{x-66:.0f}" y="{NY-26}" width="132" height="52" rx="10"/>')
        parts.append(f'<text x="{x:.0f}" y="{NY-4}" class="nhost">{esc(h)}</text>')
        parts.append(f'<text x="{x:.0f}" y="{NY+14}" class="nip">{esc(ip)}</text>')
        if is_entry:
            parts.append(f'<text x="{x:.0f}" y="{NY-34}" class="ntag">entry</text>')
        parts.append('</g>')

    parts.append('</svg>')
    return "".join(parts)


def _esxi_html(v: dict | None, title: str = "ESXi hosts") -> str:
    """The case's ESXi or Linux hosts ('' when nothing of them was given)."""
    if not v:
        return ""
    from . import esxi, linux, vcenter
    lines = {"ESXi hosts": esxi, "Linux hosts": linux, "vCenter Server": vcenter}[title].lines
    esc, out = html.escape, ""
    for h in v["hosts"]:
        head, *rest = lines(h)
        acts = "".join(f'<li>{esc(c["ts"])} {esc(c["user"])}: <code>{esc(c["text"])}</code> {esc(c["does"])}<span class="cprov">{esc(c["how"])}, {esc(c["source"])}</span></li>' for c in h["commands"] if c["does"])
        out += (f'<p><b>{esc(head)}</b></p><ul class="corr">' + "".join(f"<li>{esc(x)}</li>" for x in rest) + "</ul>"
                + (f'<details><summary>Commands that change or list something</summary><ul class="corr">{acts}</ul></details>' if acts else "")
                + '<ul class="corr">' + "".join(f'<li>{esc(f["name"])}: {f["used"]:,} of {f["lines"]:,} lines used <span class="cprov">SHA-256 {esc(f["sha256"])}</span></li>' for f in h["files"]) + "</ul>")
    steps = v.get("steps") or {"items": []}
    ways = "".join(f'<li>{esc(x["text"])}<span class="cprov">{esc("; ".join(x["evidence"]))}</span></li>' for x in steps["items"][:60])
    if steps.get("note"):
        ways += f'<li>{steps["count"] - 60} more: the page Linux and Mac hosts lists them.</li>' if steps["count"] > 60 else ""
        out = f'<p><b>Logins between the hosts of this case</b></p><ul class="corr">{ways}</ul><p class="sub">{esc(steps["note"])}</p>' + out
    if any(h.get("system") == "macOS" for h in v["hosts"]):
        title = "Linux and Mac hosts"
    return f'<h2>{title}</h2><p class="sub">{esc(" ".join(v["limits"]))}</p>{out}'


def _vpn_html(v: dict | None) -> str:
    """The case's VPN section: joined logons, what may be the start, rejected logins ('' when no log was given)."""
    if not v:
        return ""
    from .vpn import sentence
    esc = html.escape
    rows = "".join(f'<li>{"<b>May be how it began.</b> " if r["why"] else ""}{esc(sentence(r))}. {esc("; ".join(r["why"]))}'
                   + "".join(f'<span class="cprov">the same outside address also logged in as {esc(o["user"])} at {esc(o["start"])} [{esc(o["source"])}]</span>' for o in r.get("others", [])[:5])
                   + (f'<span class="cprov">that address had {r["rejected"]} rejected login(s) in the log</span>' if r.get("rejected") else "")
                   + f'<span class="cprov">{esc(r["evidence"])}</span></li>' for r in v["items"][:max(60, len(v["starts"]))])
    if (more := v["count"] - max(60, len(v["starts"]))) > 0:
        rows += f"<li>{more} more joined logon(s) are not listed. None of them fits the start of the intrusion.</li>"
    failed = "".join(f'<li>{esc(f["public_ip"] or "address not recorded")}: {f["count"]} rejected login(s) for {f["user_count"]} user(s) '
                     f'<span class="cprov">{esc(f["sources"][0])}</span></li>' for f in v["failed"][:10])
    files = "".join(f'<li>{esc(f["name"])}: {f["used"]:,} of {f["lines"]:,} lines used <span class="cprov">SHA-256 {esc(f["sha256"])}</span></li>' for f in v["files"])
    return (f'<h2>VPN logins behind the logons</h2><p class="sub">{v["sessions"]} session(s) in the logs, {v["with_address"]} with the inside address the client got. '
            f'{esc(" ".join(v["notes"] + v["limits"]))}</p><ul class="corr">{rows or "<li>No Windows logon in this case came from an address while a VPN session held it.</li>"}</ul>'
            + (f'<p class="sub">Rejected logins, most first:</p><ul class="corr">{failed}</ul>' if failed else "") + f'<ul class="corr">{files}</ul>')


def render_case_html(campaign: dict) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    esc = html.escape

    graph = _case_graph_svg(campaign)

    # pivot chain
    chain_rows = ""
    for s in campaign["pivot_chain"]:
        if s["kind"] == "entry":
            chain_rows += (f'<div class="pstep"><div class="pdot">●</div><div class="pbody">'
                           f'<div class="phead">Entry · {esc(s["to"])}'
                           f'<span class="pts">{esc(s.get("ts",""))}</span></div>'
                           f'<div class="pev">{esc(s.get("evidence",""))}</div></div></div>')
        else:
            how = (f'<div class="pmethod">by {esc(s["method"])}</div>' if s.get("method")
                   else '<div class="pmethod none">protocol not recorded</div>')
            corr = "".join(f'<li>{esc(c["text"])}<span class="cprov">{esc(c["evidence"])}</span></li>'
                           for c in s.get("corroboration", []))
            unsure = ('<div class="pwarn">order within the clocks\' uncertainty</div>'
                      if s.get("order_uncertain") else "")
            sc = s.get("account_scope") or {}
            scope_tag = (f' <span class="ptag">{esc(sc["scope"])} account · {esc(sc["id"])}</span>'
                         if sc.get("scope") else "")
            auth = f' · {esc(s["auth_package"])}' if s.get("auth_package") else ""
            chain_rows += (f'<div class="pstep"><div class="pdot">→</div><div class="pbody">'
                           f'<div class="phead">{esc(s["from"])} → {esc(s["to"])}'
                           f'<span class="pts">{esc(s.get("ts",""))}</span></div>'
                           f'<div class="pmeta">{esc(s.get("logon_type","?"))} logon as '
                           f'{esc(s.get("account","?"))}{auth}{scope_tag}</div>{how}{unsure}'
                           f'<div class="pev">{esc(s.get("evidence",""))}</div>'
                           + (f'<ul class="corr">{corr}</ul>' if corr else "")
                           + '</div></div>')

    # logons that are NOT attack-path pivots: failed attempts, and successful logons
    # that happened before their source host was compromised
    def _logon_rows(edges, mark):
        rows = ""
        for e in edges:
            rows += (f'<div class="link"><span class="lhosts">{mark} {esc(e["source"])} → '
                     f'{esc(e["dest"])}</span><span class="lchips">'
                     f'<span class="chip">{esc(e.get("ts",""))}</span>'
                     f'<span class="chip">{esc(e.get("logon_type_name","?"))} as '
                     f'{esc(e.get("account","?"))}</span></span>'
                     f'<div class="pev">{esc(e.get("evidence",""))}</div></div>')
        return rows

    leads = [x for x in campaign.get("unconfirmed_lateral", []) if x.get("source_compromised")]
    lead_rows = "".join(
        f'<div class="link"><span class="lhosts">? {esc(x["source"])} → {esc(x["dest"])}</span>'
        f'<span class="lchips"><span class="chip">{esc(x.get("ts",""))}</span>'
        f'<span class="chip">{esc(x.get("account","?"))}'
        f'{" · " + esc(x["spn"]) if x.get("spn") else ""}{" · " + esc(x["tool"]) if x.get("tool") else ""}'
        f'</span></span><div class="pev">{esc(x.get("reason",""))}</div>'
        f'<div class="cprov">{esc(x.get("evidence",""))}</div></div>' for x in leads)
    leads_html = (f'<h2>Leads, not pivots</h2><p class="sub">A compromised host used explicit credentials '
                  f'(event 4648) against another case host, but that host records no matching logon. '
                  f'Each lead says why, from the target\'s own log.</p><section>{lead_rows}</section>'
                  ) if lead_rows else ""
    clock = campaign.get("clock") or {}
    clock_rows = "".join(
        f'<div class="ckrow {"cok" if r.get("measured") else "cwarn"}">'
        f'<span class="chost">{esc(r["host"])}</span><span class="cktext">{esc(r["text"])}'
        + (f'<span class="cprov">time source: {esc(r["time_source"])}</span>' if r.get("time_source") else "")
        + '</span></div>'
        for r in clock.get("hosts", []))
    pair_rows = "".join(
        f'<li>{esc(p["source"])} → {esc(p["dest"])}: the source recorded the credential use '
        f'{esc(_dur(p["delta_seconds"]))} {"before" if p["delta_seconds"] >= 0 else "after"} the logon'
        f'{" — " + esc(p["finding"]) if p.get("finding") else ""}</li>'
        for p in clock.get("pairs", []))
    ranking = campaign.get("host_ranking") or {}
    rank_html = ""
    if ranking.get("items"):
        rows = "".join(
            f'<div class="trow rank"><span class="tts">{r["rank"]}</span><span class="thost">{esc(r["host"])}</span>'
            f'<span class="tdetail"><b>{esc(r["why"])}</b>'
            + "".join(f'<br>{esc(x["ts"])} {esc(x["text"])}' + (f'<br><span class="tsrc">{esc(x["evidence"])}</span>'
                                                                if x["evidence"] and x["evidence"] != x["text"] else "")
                      for x in r["reasons"][:5] if x["kind"] != "nothing")
            + (f'<br>Not everything could be read here: {esc(", ".join(r["unread"]))}' if r["unread"] else "")
            + "</span></div>" for r in ranking["items"])
        rank_html = f'<h2>Which host first</h2><p class="sub">{esc(ranking["note"])}</p>{rows}'
    vpn_html = _vpn_html(campaign.get("vpn")) + _esxi_html(campaign.get("esxi")) + _esxi_html(campaign.get("linux"), "Linux hosts") + _esxi_html(campaign.get("vcenter"), "vCenter Server") + render_targets_section(campaign.get("targets")) + render_hunt_section(campaign.get("hunt"), "across hosts of one role and against their own history")
    clocks_html = (f'<h2>Host clocks</h2><p class="sub">Each host\'s clock offset, measured by the '
                   f'collector against one reference at collection and subtracted from every time that '
                   f'host recorded before hosts are compared. The logons recorded at both ends check '
                   f'the correction.</p><section>{clock_rows}'
                   + (f'<ul class="rc-notes">{pair_rows}</ul>' if pair_rows else "")
                   + '</section>') if clock_rows else ""
    failed_rows = _logon_rows(campaign.get("failed_logons", []), "✗")
    offpath_rows = _logon_rows(campaign.get("off_path_logons", []), "?")
    hops = sum(1 for s in campaign["pivot_chain"] if s["kind"] == "pivot")
    notes = "".join(f"<li>{esc(n)}</li>" for n in campaign.get("notes", []))
    notes_html = f'<ul class="rc-notes">{notes}</ul>' if notes else ""
    failed_html = (f'<h2>Failed logon attempts</h2><p class="sub">Attempts between case hosts. '
                   f'A failed logon is not a pivot, so none of these are on the attack path.</p>'
                   f'<section>{failed_rows}</section>') if failed_rows else ""
    offpath_html = (f'<h2>Other host-to-host logons</h2><p class="sub">Successful logons that '
                    f'happened before their source host showed attacker activity. Listed for review; '
                    f'they may be routine administration.</p><section>{offpath_rows}</section>'
                    ) if offpath_rows else ""

    # shared-indicator links
    links = ""
    for e in campaign["undirected_edges"]:
        chips = "".join(f'<span class="chip">{esc(s["type"])}: {esc(s["value"])}</span>'
                        for s in e["shared"])
        links += (f'<div class="link"><span class="lhosts">{esc(e["hosts"][0])} ↔ '
                  f'{esc(e["hosts"][1])}</span><span class="lchips">{chips}</span></div>')

    # timeline
    tl = ""
    for r in campaign["timeline"]:
        src = (f' <span class="tsrc">from {esc(r["src"])}</span>'
               if r.get("src") and f"from {r['src']}" not in (r.get("detail") or "") else "")
        host_clock = (f'<span class="thc">host clock {esc(r["ts_host"])}</span>'
                      if r.get("ts_host") else "")
        tl += (f'<div class="trow"><span class="tts">{esc(r["ts"])}{host_clock}</span>'
               f'<span class="thost">{esc(r["host"])}</span>'
               f'<span class="tev">{esc(str(r.get("event_id","")))}</span>'
               f'<span class="tdetail">{esc(r.get("detail",""))}{src}</span></div>')

    # ATT&CK rollup
    att = ""
    for t in campaign["attack"]["techniques"]:
        hostchips = "".join(f'<span class="hchip">{esc(h)}</span>' for h in t["hosts"])
        att += (f'<div class="acell"><div class="atop"><span class="tid">{esc(t["id"])}</span>'
                f'<span class="acnt">{t["count"]}×</span></div>'
                f'<div class="tname">{esc(t["name"].split(":")[-1].strip())}</div>'
                f'<div class="ahosts">{hostchips}</div></div>')

    # custody panel
    cust = ""
    for c in campaign["custody"]:
        ok = c["ok"]
        cust += (f'<div class="crow {"cok" if ok else "cbad"}">'
                 f'<span class="cmark">{"✓" if ok else "✗"}</span>'
                 f'<span class="chost">{esc(c["host"])}</span>'
                 f'<span class="cpkg">{esc(c["package"])}</span>'
                 f'<span class="cfiles">{len(c["files"])} files verified</span></div>')
    rej = ""
    for r in campaign["rejected"]:
        rej += (f'<div class="crow cbad"><span class="cmark">✗</span>'
                f'<span class="cpkg">{esc(r["package"])}</span>'
                f'<span class="cfiles">{esc(r["reason"])}</span></div>')

    conf = campaign["confidence"]
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Campaign, case {esc(campaign['case_id'])}</title>
<style>
  :root {{ --ink:#f7f2e8; --ink2:#efe7d7; --line:#dccfb9; --paper:#2a2016; --muted:#65574a;
    --faint:#7d6e5a; --ember:#b4441d; --gold:#8a6110; --teal:#1d7466; --text-soft:#3b3025; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:radial-gradient(900px 500px at 82% -10%, rgba(29,116,102,.08), transparent 60%), var(--ink);
    color:var(--paper); font-family:"Spline Sans",system-ui,sans-serif; line-height:1.55; -webkit-font-smoothing:antialiased; overflow-wrap:break-word; }}
  .wrap {{ max-width:980px; margin:0 auto; padding:46px 24px 80px; }}
  .kicker {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12px; letter-spacing:.22em;
    text-transform:uppercase; color:var(--ember); margin:0 0 10px; }}
  h1 {{ font-family:"Fraunces",Georgia,serif; font-weight:600; font-size:clamp(28px,5vw,44px);
    line-height:1.04; margin:0 0 8px; letter-spacing:-.01em; }}
  .sub {{ color:var(--muted); max-width:64ch; margin:0 0 22px; }}
  .meta {{ display:flex; gap:10px; flex-wrap:wrap; margin-bottom:30px; }}
  .badge {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; letter-spacing:.06em;
    padding:6px 12px; border-radius:999px; border:1px solid var(--line); color:var(--muted); }}
  .badge.ok {{ color:var(--teal); border-color:rgba(29,116,102,.4); background:rgba(29,116,102,.07); }}
  h2 {{ font-family:"Fraunces",Georgia,serif; font-weight:500; font-size:22px; margin:32px 0 12px; }}
  section {{ margin-bottom:14px; }}
  .rc-callout {{ border:1px solid rgba(180,68,29,.35); background:rgba(180,68,29,.08);
    border-radius:14px; padding:18px 22px; margin-bottom:22px; }}
  .rc-label {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; letter-spacing:.14em;
    text-transform:uppercase; color:var(--ember); font-weight:700; }}
  .rc-conf {{ float:right; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px; padding:2px 9px;
    border-radius:20px; text-transform:uppercase; letter-spacing:.06em; }}
  .rc-high {{ background:rgba(180,68,29,.13); color:#8c3313; }}
  .rc-medium {{ background:rgba(138,97,16,.14); color:#6b4b0b; }}
  .rc-low {{ background:rgba(90,90,90,.12); color:#454545; }}
  .rc-text {{ font-family:"Fraunces",Georgia,serif; font-size:18px; line-height:1.45; margin:10px 0 0; color:#1f170f; }}
  .graph-wrap {{ border:1px solid var(--line); border-radius:14px; padding:8px;
    background:linear-gradient(180deg,var(--ink2),transparent); margin-bottom:8px; }}
  svg.cgraph {{ width:100%; height:auto; display:block; }}
  .node rect {{ fill:var(--ink2); stroke:var(--line); stroke-width:1.5; }}
  .node.entry rect {{ stroke:var(--ember); stroke-width:2; fill:rgba(180,68,29,.10); }}
  .nhost {{ fill:var(--paper); font-family:"JetBrains Mono",ui-monospace,monospace; font-size:14px;
    font-weight:600; text-anchor:middle; }}
  .nip {{ fill:var(--muted); font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px; text-anchor:middle; }}
  .ntag {{ fill:var(--ember); font-family:"JetBrains Mono",ui-monospace,monospace; font-size:9px;
    letter-spacing:.14em; text-transform:uppercase; text-anchor:middle; }}
  .elabel {{ fill:#8a6110; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px; text-anchor:middle; }}
  .elabel.shared {{ fill:var(--gold); }}
  .elabel.off {{ fill:var(--faint); }}
  .rc-notes {{ margin:12px 0 0; padding-left:18px; color:#3b3025; font-size:13px; }}
  .rc-notes li {{ margin:4px 0; }}
  .legend .lo b {{ color:var(--faint); }}
  .legend {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10.5px; color:var(--faint);
    display:flex; gap:18px; padding:0 6px 6px; }}
  .legend .li b {{ color:var(--ember); }} .legend .ls b {{ color:var(--gold); }}
  .pstep {{ display:flex; gap:14px; align-items:flex-start; padding-bottom:14px; position:relative; }}
  .pstep:not(:last-child)::before {{ content:""; position:absolute; left:13px; top:28px; bottom:0; width:2px; background:var(--line); }}
  .pdot {{ flex:0 0 28px; height:28px; border-radius:50%; background:var(--ember); color:#fff8ef;
    font-family:"JetBrains Mono",ui-monospace,monospace; font-weight:700; font-size:13px; display:flex;
    align-items:center; justify-content:center; z-index:1; }}
  .phead {{ font-family:"Fraunces",Georgia,serif; font-size:17px; color:#1f170f; }}
  .pts {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; color:var(--faint); margin-left:10px; }}
  .pmeta {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; color:var(--gold); margin-top:3px; }}
  .pev {{ color:#4a3e31; font-size:12.5px; margin-top:4px; }}
  .link {{ display:flex; gap:12px; flex-wrap:wrap; align-items:baseline; padding:8px 0; border-bottom:1px solid var(--line); }}
  .lhosts {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12.5px; color:#1f170f; flex:0 0 200px; }}
  .chip {{ display:inline-block; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10.5px;
    color:var(--gold); border:1px solid rgba(138,97,16,.32); border-radius:6px; padding:2px 7px; margin:2px 5px 0 0; }}
  .timeline {{ border:1px solid var(--line); border-radius:12px; overflow:hidden; }}
  .trow {{ display:grid; grid-template-columns:185px 80px 50px minmax(0,1fr); gap:10px; padding:7px 12px;
    font-size:12px; border-bottom:1px solid var(--line); align-items:baseline; }}
  .trow.rank {{ grid-template-columns:20px 90px minmax(0,1fr); font-size:12.5px; line-height:1.6; }}
  .trow > *, .pbody, .pstep > *, .crow > *, .ckrow > * {{ min-width:0; overflow-wrap:anywhere; }}
  .trow:last-child {{ border-bottom:none; }}
  .tts {{ font-family:"JetBrains Mono",ui-monospace,monospace; color:var(--faint); }}
  .thost {{ font-family:"JetBrains Mono",ui-monospace,monospace; color:var(--ember); }}
  .tev {{ font-family:"JetBrains Mono",ui-monospace,monospace; color:var(--gold); }}
  .tdetail {{ color:#3b3025; }} .tsrc {{ color:var(--teal); }}
  .matrix {{ display:flex; flex-wrap:wrap; gap:10px; }}
  .acell {{ flex:1 1 200px; min-width:200px; background:rgba(180,68,29,.08); border:1px solid rgba(180,68,29,.28);
    border-radius:8px; padding:10px 12px; }}
  .atop {{ display:flex; justify-content:space-between; align-items:baseline; }}
  .tid {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12px; font-weight:600; color:var(--ember); }}
  .acnt {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px; color:var(--faint); }}
  .tname {{ font-size:11.5px; color:#3b3025; margin:3px 0 6px; }}
  .hchip {{ display:inline-block; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10px;
    color:var(--teal); border:1px solid rgba(29,116,102,.3); border-radius:6px; padding:1px 6px; margin:2px 4px 0 0; }}
  .crow {{ display:grid; grid-template-columns:24px 110px minmax(0,1fr) auto; gap:10px; padding:8px 12px; font-size:12px;
    border:1px solid var(--line); border-radius:8px; margin-bottom:6px; align-items:baseline; }}
  .crow.cok {{ border-left:3px solid var(--teal); }} .crow.cbad {{ border-left:3px solid var(--ember); }}
  .cmark {{ font-weight:700; }} .cok .cmark {{ color:var(--teal); }} .cbad .cmark {{ color:var(--ember); }}
  .chost {{ font-family:"JetBrains Mono",ui-monospace,monospace; color:#1f170f; }}
  .cpkg {{ font-family:"JetBrains Mono",ui-monospace,monospace; color:var(--muted); word-break:break-all; }}
  .cfiles {{ font-family:"JetBrains Mono",ui-monospace,monospace; color:var(--faint); }}
  .ckrow {{ display:grid; grid-template-columns:110px minmax(0,1fr); gap:10px; padding:9px 12px; font-size:12.5px;
    border:1px solid var(--line); border-radius:8px; margin-bottom:6px; align-items:baseline; }}
  .ckrow.cok {{ border-left:3px solid var(--teal); }} .ckrow.cwarn {{ border-left:3px solid var(--gold); }}
  .cktext {{ color:var(--text-soft); }}
  .pmethod {{ font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12px; color:var(--ember);
    font-weight:600; margin-top:3px; }}
  .pmethod.none {{ color:var(--faint); font-weight:400; }}
  .ptag {{ font-size:11px; padding:1px 7px; border-radius:10px; background:var(--ink2);
           color:var(--muted); border:1px solid var(--line); white-space:nowrap; }}
  .pwarn {{ font-size:12px; color:var(--gold); margin-top:3px; }}
  ul.corr {{ margin:6px 0 0; padding-left:18px; font-size:12.5px; color:var(--text-soft); }}
  ul.corr li {{ margin:3px 0; }}
  .cprov {{ display:block; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10.5px;
    color:var(--faint); word-break:break-word; }}
  .thc {{ display:block; font-size:10px; color:var(--faint); }}
{_ROW_CSS}  .prov {{ display:flex; flex-direction:column; gap:6px; }}
  @media (max-width:640px) {{ .trow, .trow.rank, .crow, .ckrow {{ grid-template-columns:minmax(0,1fr); gap:2px; }} .legend {{ flex-wrap:wrap; }} .lhosts {{ flex:1 1 100%; }} }}
  footer {{ margin-top:44px; color:var(--faint); font-size:12px; font-family:"JetBrains Mono",ui-monospace,monospace; }}
</style></head>
<body><div class="wrap">
  <p class="kicker">Cross-host correlation · deterministic · air-gapped</p>
  <h1>Campaign, case {esc(campaign['case_id'])}</h1>
  <p class="sub">{campaign['host_count']} host(s) correlated from verified collection packages.
  Every edge, timeline entry, and finding traces to a specific event or artifact in a named package.
  No model is involved, and nothing was sent out.</p>
  <div class="meta">
    <span class="badge ok">air-gapped · no egress</span>
    <span class="badge">{campaign['host_count']} hosts</span>
    <span class="badge">{hops} attack-path hops</span>
    {f'<span class="badge">{len(leads)} lead(s), not pivots</span>' if leads else ''}
    <span class="badge">{len(campaign['undirected_edges'])} shared-indicator links</span>
    <span class="badge">{campaign['attack']['technique_count']} ATT&amp;CK techniques</span>
  </div>

  <div class="rc-callout"><span class="rc-label">Campaign root cause</span>
    <span class="rc-conf rc-{conf}">{conf} confidence</span>
    <p class="rc-text">{esc(campaign['root_cause'])}</p>{notes_html}</div>

  <h2>Host graph</h2>
  <div class="graph-wrap">{graph}</div>
  <div class="legend"><span class="li"><b>──▶</b> attack-path pivot (successful logon)</span>
    <span class="lo"><b>· · ·</b> other logon, off the path</span>
    <span class="ls"><b>– –</b> shared indicator (C2 / hash / account)</span></div>

  <h2>Pivot chain</h2>
  <section>{chain_rows or '<p class="sub">No directed pivots reconstructed.</p>'}</section>
  {leads_html}
  {failed_html}
  {offpath_html}

  <h2>Shared-indicator links</h2>
  <section>{links or '<p class="sub">No shared indicators across hosts.</p>'}</section>

  {rank_html}
  {vpn_html}
  {clocks_html}

  <h2>Unified timeline</h2>
  <section class="timeline">{tl}</section>

  <h2>MITRE ATT&amp;CK rollup</h2>
  <section class="matrix">{att}</section>

  <h2>Chain of custody</h2>
  <section>{cust}{rej}</section>

  <footer>generated {now} &nbsp;·&nbsp; air-gapped-forensic-analyst · cross-host correlation</footer>
</div></body></html>"""


# --------------------------------------------------------------------------
# IOC sweep (fleet hunt) — terminal + standalone HTML
# --------------------------------------------------------------------------
def render_sweep_terminal(result: dict, case_id: str = "") -> str:
    """Plain text (printed literally by the CLI, never through Rich markup)."""
    if result.get("error"):
        return f"IOC sweep: {result['error']}"
    hosts_n = len(result.get("hosts_searched", []))
    seeded = "  ·  seeded from the forensic analysis" if result.get("from_analysis") else ""
    out = [f"IOC SWEEP{('  ·  case ' + case_id) if case_id else ''}"
           f"  ·  {result['ioc_count']} indicator(s) across {hosts_n} host(s){seeded}"]
    affected = result.get("hosts_affected", [])
    out.append(f"  {result['hits']} hit · {result['clean']} clean"
               f" · {result.get('corroborated', 0)} corroborated"
               + (f"  ·  hosts affected: {', '.join(affected)}" if affected else ""))
    out.append("")
    for r in result.get("results", []):
        label = f"  ({r['label']})" if r.get("label") else ""
        if r["hit"]:
            hosts = ", ".join(h["host"] for h in r["hosts"])
            mark = "  [corroborated]" if r.get("corroboration", {}).get("corroborated") else ""
            out.append(f"HIT   {r['value'][:48]:<48} {r['type']:<9} {r['host_count']} host(s): {hosts}{label}{mark}")
            for o in r.get("origins", [])[:3]:
                out.append(f"         from: {o}")
            for ex in r["examples"][:2]:
                out.append(f"         seen: {ex['host']} {ex['artifact']}  {ex['what'][:84]}")
        else:
            out.append(f"MISS  {r['value'][:48]:<48} {r['type']:<9} clean{label}")
            for o in r.get("origins", [])[:2]:
                out.append(f"         from: {o}")
    corr = result.get("by_host", [])
    if corr and result.get("from_analysis"):
        out.append("")
        out.append("CORRELATION  ·  indicators seen per host")
        for b in corr:
            out.append(f"  {b['host']:<10} {len(b['indicators'])} indicator(s): "
                       f"{', '.join(v[:28] for v in b['indicators'][:6])}")
    if result.get("light"):
        out += ["", render_checks_terminal(result["light"])]
    return "\n".join(out)


def _printable(text, most: int = 160) -> str:
    text = "".join(c if c.isprintable() else "?" for c in str(text))
    return text if len(text) <= most else text[:most] + " ..."


def render_checks_terminal(result: dict) -> str:
    """The light checks: every host by name, with what was found or what was read."""
    out = [f"LIGHT CHECKS  ·  {result['asked']} host(s) asked: {result['hit']} hit · {result['clean']} clean in what was read · {result['no_answer']} not reached"]
    for h in result["hosts"]:
        out.append(f"{'HIT  ' if h['state'] == 'hit' else 'clean'} {_printable(h['target'])}" + (f" ({_printable(h['computer'])})" if h["computer"].lower() != h["target"].lower() else "") + ("  collected in full since" if h.get("collected") else ""))
        for x in h["hits"][:3]:
            out.append(f"         {_printable(x['value'], 60)} in {_printable(x['source'], 60)}{' at ' + _printable(x['ts'], 40) if x['ts'] else ''}: {_printable(x['what'])}")
        if len(h["hits"]) > 3:
            out.append(f"         and {len(h['hits']) - 3} more row(s)")
        for gap in h["gaps"]:
            out.append(f"         {_printable(gap, 220)}")
    for h in result["not_reached"]:
        out.append(f"NOT REACHED  {_printable(h['target'])}: {_printable(h['reason'], 220)}")
    out += [f"not used: {_printable(r['file'])} ({_printable(r['reason'])})" for r in result["rejected"]]
    return "\n".join(out + [f"  {n}" for n in result["limits"]])


def _checks_html(light: dict) -> str:
    import html as _html
    e = lambda x, n=300: _html.escape(_printable(x, n))  # noqa: E731
    rows = "".join(f'<tr class="{"hit" if h["state"] == "hit" else "miss"}"><td class="v">{e(h["target"])}{" (collected in full since)" if h.get("collected") else ""}</td><td class="s">{"HIT" if h["state"] == "hit" else "clean in what was read"}</td><td>'
                   + "".join(f'<div class="prov"><span class="p1">{e(x["value"])} · {e(x["source"])}</span> {e(x["what"])}</div>' for x in h["hits"][:4])
                   + (f'<div class="origin">and {len(h["hits"]) - 4} more row(s)</div>' if len(h["hits"]) > 4 else "")
                   + "".join(f'<div class="origin">{e(g)}</div>' for g in h["gaps"]) + "</td></tr>" for h in light["hosts"])
    rows += "".join(f'<tr><td class="v">{e(h["target"])}</td><td class="s">not reached</td><td>{e(h["reason"])}</td></tr>' for h in light["not_reached"])
    rows += "".join(f'<tr><td class="v">{e(r["file"])}</td><td class="s">not used</td><td>{e(r["reason"])}</td></tr>' for r in light["rejected"])
    return (f'<h2>Hosts that only got a light check</h2><p class="corr-note">{light["asked"]} asked: {light["hit"]} hit, {light["clean"]} clean in what was read, {light["no_answer"]} not reached. {e(" ".join(light["limits"]), 2000)}</p>'
            f'<table><thead><tr><th>Host</th><th>Result</th><th>What was found, and what was not read</th></tr></thead><tbody>{rows}</tbody></table>')


_SWEEP_CSS = """
  :root { --ink:#f7f2e8; --ink2:#efe7d7; --line:#dccfb9; --paper:#2a2016; --muted:#65574a;
    --faint:#7d6e5a; --ember:#b4441d; --gold:#8a6110; --teal:#1d7466; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--ink); color:var(--paper);
    font-family:"Spline Sans",system-ui,sans-serif; line-height:1.5; }
  .wrap { max-width:1080px; margin:0 auto; padding:40px 28px 80px; }
  .eyebrow { font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12px; letter-spacing:.14em;
    text-transform:uppercase; color:var(--ember); margin:0 0 8px; }
  h1 { font-size:26px; margin:0 0 6px; }
  .sub { color:var(--muted); font-size:14px; margin:0 0 22px; }
  .pill { display:inline-block; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12px;
    padding:4px 10px; border-radius:999px; border:1px solid var(--line); margin:0 6px 6px 0; }
  .pill.hit { color:var(--ember); border-color:rgba(180,68,29,.4); background:rgba(180,68,29,.07); }
  .pill.clean { color:var(--teal); border-color:rgba(29,116,102,.35); background:rgba(29,116,102,.06); }
  table { width:100%; border-collapse:collapse; margin-top:10px; }
  th { text-align:left; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px;
    letter-spacing:.08em; text-transform:uppercase; color:var(--faint); padding:8px 10px;
    border-bottom:1px solid var(--line); }
  td { padding:11px 10px; border-bottom:1px solid var(--line); vertical-align:top; font-size:13.5px; }
  tr.hit .s { color:var(--ember); font-weight:700; }
  tr.miss .s { color:var(--teal); }
  tr.miss td { opacity:.72; }
  .v { font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12.5px; word-break:break-all; }
  .t { color:var(--muted); font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11.5px; }
  .lbl { display:inline-block; margin-left:8px; font-family:"Spline Sans",sans-serif; font-size:11.5px;
    color:var(--gold); }
  .prov { font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px; color:var(--text-soft,#3b3025);
    background:var(--ink2); border:1px solid var(--line); border-left:3px solid var(--gold);
    border-radius:7px; padding:5px 9px; margin:5px 0 0; word-break:break-word; }
  .prov .p1 { color:var(--ember); }
  .origin { font-size:11.5px; color:var(--muted); margin:4px 0 0; padding-left:10px;
    border-left:2px solid var(--line); }
  .origin b { color:var(--gold); font-weight:600; }
  .cor { display:inline-block; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:10.5px;
    padding:2px 7px; border-radius:999px; margin-top:5px; color:var(--gold);
    border:1px solid rgba(138,97,16,.4); background:rgba(138,97,16,.07); }
  h2 { font-size:15px; margin:30px 0 4px; }
  .corr-note { color:var(--muted); font-size:12.5px; margin:0 0 8px; }
  .chip { display:inline-block; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:11px;
    padding:3px 8px; border-radius:6px; border:1px solid var(--line); margin:0 5px 5px 0;
    background:var(--ink2); }
  footer { margin-top:28px; color:var(--faint); font-size:12px; }
  @media (max-width:640px) { table, tbody, tr, td { display:block; width:auto; } thead { display:none; } tr { border-bottom:1px solid var(--line); padding:8px 0; }
    td { border:0; padding:3px 0; overflow-wrap:anywhere; } }
"""


def render_sweep_html(result: dict, case_id: str = "") -> str:
    import html as _html
    rows = []
    for r in result.get("results", []):
        cls = "hit" if r["hit"] else "miss"
        label = f'<span class="lbl">{_html.escape(r["label"])}</span>' if r.get("label") else ""
        origins = "".join(
            f'<div class="origin"><b>from</b> {_html.escape(o)}</div>' for o in r.get("origins", [])[:4])
        if r["hit"]:
            hosts = ", ".join(_html.escape(h["host"]) for h in r["hosts"])
            prov = "".join(
                f'<div class="prov"><span class="p1">{_html.escape(e["host"])} · {_html.escape(e["artifact"])}</span> '
                f'{_html.escape(e["what"])}</div>' for e in r["examples"][:4])
            cell = f"{hosts}{prov}"
            c = r.get("corroboration", {})
            badge = (f'<br><span class="cor">corroborated · {c["sources"]} source(s) · '
                     f'{c["hosts"]} host(s) · {c["artifact_types"]} artifact type(s)</span>'
                     if c.get("corroborated") else "")
            state = f"HIT · {r['host_count']}{badge}"
        else:
            cell = "not in what was collected"
            state = "clean"
        rows.append(
            f'<tr class="{cls}"><td class="v">{_html.escape(r["value"])} {label}{origins}</td>'
            f'<td class="t">{_html.escape(r["type"])}</td>'
            f'<td class="s">{state}</td><td>{cell}</td></tr>')
    if result.get("error"):
        rows = [f'<tr><td colspan="4">{_html.escape(result["error"])}</td></tr>']
    affected = ", ".join(_html.escape(h) for h in result.get("hosts_affected", [])) or "none"
    seeded = " · seeded from the forensic analysis" if result.get("from_analysis") else ""
    sub = (f"{result.get('ioc_count', 0)} indicators · "
           f"{result.get('hits', 0)} hit · {result.get('clean', 0)} clean · "
           f"{result.get('corroborated', 0)} corroborated · "
           f"{len(result.get('hosts_searched', []))} hosts searched · hosts affected: {affected}{seeded}")
    corr_block = ""
    by_host = result.get("by_host", [])
    if by_host and result.get("from_analysis"):
        cards = "".join(
            f'<p class="corr-note"><b>{_html.escape(b["host"])}</b> · {len(b["indicators"])} indicator(s)</p>'
            + "".join(f'<span class="chip">{_html.escape(v)}</span>' for v in b["indicators"])
            for b in by_host)
        corr_block = ('<h2>Correlation · indicators per host</h2>'
                      '<p class="corr-note">Which of the swept indicators cluster on each host, '
                      'so a shared foothold shows up as the same indicators recurring across machines.</p>'
                      + cards)
    head = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>IOC sweep{(' · ' + case_id) if case_id else ''}</title><style>"
            + _SWEEP_CSS + "</style></head><body><div class=\"wrap\">")
    body = (f'<p class="eyebrow">Air-gapped · DFIR · fleet hunt</p>'
            f'<h1>IOC sweep{(" · case " + _html.escape(case_id)) if case_id else ""}</h1>'
            f'<p class="sub">{_html.escape(sub)}</p>'
            '<table><thead><tr><th>Indicator</th><th>Type</th><th>Result</th>'
            '<th>Hosts &amp; evidence</th></tr></thead><tbody>'
            + "".join(rows) + "</tbody></table>"
            + corr_block + (_checks_html(result["light"]) if result.get("light") else "") +
            '<footer>Every hit traces to a collected, custody-checked artifact. '
            'A clean result means the indicator was not present in what was collected, '
            "bounded by each host's collection coverage.</footer></div></body></html>")
    return head + body


# --------------------------------------------------------------------------
# frequency stacking (v2.10): terminal + standalone HTML
# --------------------------------------------------------------------------
def _stack_scope(result: dict) -> list[str]:
    """How many hosts each kind was compared across, per role."""
    from .stacking import _plural
    out = []
    for s in result.get("kinds", []):
        n = ", ".join(f"{_plural(g['role'], g['n'])}{' (too few)' if g['too_small'] else ''}"
                      for g in s["groups"])
        out.append(f"{s['kind']}: {s['distinct']} different across {n}")
    return out


def render_stack_terminal(result: dict, case_id: str = "") -> str:
    """Plain text (printed literally by the CLI, never through Rich markup)."""
    if result.get("error"):
        return f"Stacking: {result['error']}"
    out = [f"FREQUENCY STACKING{('  ·  case ' + case_id) if case_id else ''}  ·  {result['host_count']} host(s)  ·  "
           f"{result['count']} rare item(s), each a lead to check", ""]
    out += [f"  {x}" for x in _stack_scope(result)] + [""]
    for r in result["items"]:
        out.append(f"LEAD  {r['statement']}")
        for e in r["evidence"]:
            out.append(f"      runs: {e['runs']}   ({e['host']} {e['file']})")
            out += [f"      record: {x}" for x in e["records"]]
        if r["same_file"]:
            out.append(f"      the same file is also a rare {' and '.join(r['same_file'])} here")
        out.append(f"      check: {'; '.join(r['needs'])}")
    if result["quiet"]:
        out.append(result["quiet"])
    if result["apart"]:
        out += ["", "NOT COMPARED, LISTED APART (only on hosts outside every count)"]
        out += [f"  {r['kind']} {r['name']}  {r['runs']}   {r['why']}" for r in result["apart"]]
    return "\n".join(out + [""] + [f"  {n}" for n in result["notes"]]) + render_serverhunt_terminal(result.get("servers"))


def render_hunt_terminal(result: dict, top: int = 25) -> str:
    """Plain text (printed literally by the CLI, never through Rich markup)."""
    out = [f"HUNT WITHOUT AN INDICATOR  ·  {len(result['reach'])} host(s)  ·  {result['count']} lead(s), none of them a verdict", ""]
    for i in result["items"][:top]:
        out.append(f"LEAD  {i['host'] + ': ' if i['host'] else ''}{i['statement']}")
        out += [f"      {n}: {i[k]}" for n, k in (("value", "value"), ("this host", "own"), ("its peers", "peers")) if i.get(k)]
        out += [f"      record: {x}" for x in i["evidence"][:3]] + [f"      {i['caveat']}", f"      check: {'; '.join(i['needs'])}"]
    if result["count"] > top:
        out.append(f"{result['count'] - top} more, later in reading order (--top, or --out for all of them)")
    mark = {"leads": lambda t: f"{t['leads']} lead(s)", "quiet": lambda t: t.get("came") or "nothing stands out", "thin": lambda t: f"too little to go on, it takes {t['needs']}"}
    said = ["", "THE TESTS"] + [f"  {t['family']}, {t['name'].lower()}: {mark[t['state']](t)}  ({t['on']})" for t in result.get("tests") or []]
    if not result["reach"] and (result.get("servers") or {}).get("present"):             # a case of servers alone
        return render_serverhunt_terminal(result["servers"], top).strip()
    return "\n".join(out + [x for x in [result["quiet"]] if x] + (said if result.get("tests") else []) + [""] + [f"  {n}" for n in result["notes"]] + ["", "WHAT EACH HOST COULD SHOW"] + [f"  {r['text']}" for r in result["reach"]]) + render_serverhunt_terminal(result.get("servers"), top)


def render_stack_html(result: dict, case_id: str = "") -> str:
    import html as _html

    from .stacking import _plural
    also = lambda r: ", ".join(f"{a['host']} ({a['why']})" for a in r["also_on"])    # noqa: E731
    e = lambda s: _html.escape(str(s))              # noqa: E731
    rows = "".join(
        f'<tr><td class="t">{e(r["kind"])}</td><td><b>{e(r["name"])}</b>'
        + "".join(f'<div class="prov"><span class="p1">{e(x["host"])} · {e(x["file"])}</span> {e(x["runs"])}</div>'
                  + "".join(f'<div class="prov">{e(c)}</div>' for c in x["records"]) for x in r["evidence"])
        + (f'<div class="origin"><b>usually</b> {e(r["usual"]["runs"])} on {r["usual"]["count"]}</div>' if r.get("usual") else "")
        + (f'<div class="origin"><b>same file</b> also a rare {e(" and ".join(r["same_file"]))} here</div>' if r["same_file"] else "")
        + f'</td><td class="s">{r["count"]} of {r["n"]} {e(r["role"])}s</td>'
        f'<td>{e(", ".join(r["hosts"]))}'
        + (f'<br><span class="t">also {e(also(r))}</span>' if r["also_on"] else "")
        + f'</td><td>{e("; ".join(r["needs"]))}</td></tr>' for r in result.get("items", []))
    if result.get("error") or not rows:
        rows = f'<tr><td colspan="5">{e(result.get("error") or result["quiet"])}</td></tr>'
    own = "".join(f'<tr><td class="t">{e(r["kind"])}</td><td>{e(r["name"])}<div class="prov">{e(r["runs"])}</div></td>'
                  f'<td>{e(r["why"])}</td></tr>' for r in result.get("apart", []))
    own = (f'<h2>Not compared, listed apart</h2><p class="corr-note">Only on hosts outside every count, or only at an older collection of a host. '
           f'Check it by hand.</p><table><thead><tr><th>Kind</th><th>Item</th><th>Host and why it was not compared</th></tr></thead><tbody>{own}</tbody></table>'
           if own else "")
    s = result.get("servers") or {"present": False}
    theirs = ("<h2>Macs and Linux servers</h2>" + "".join(f'<p class="corr-note">{e(n)}</p>' for n in [s["quiet"], *s["notes"]] if n) + ("<table><thead><tr><th>Machines</th><th>What, and where it stands</th><th>What would settle it</th></tr></thead><tbody>" + "".join(
        f'<tr><td>{e(i["group"])}</td><td><b>{e(i["statement"])}</b>' + "".join(f'<div class="prov">{e(x)}</div>' for x in i["evidence"][:5]) + f'</td><td>{e("; ".join(i["needs"]))}</td></tr>' for i in s["items"]) + "</tbody></table>" if s["items"] else "") + "".join(f'<p class="corr-note">Not compared: {e(x["kind"])} {e(x["name"])} {e(x["what"])} ({e(x["why"])})</p>' for x in s["apart"][:60])) if s["present"] else ""
    tag = f" · case {e(case_id)}" if case_id else ""
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>Frequency stacking{tag}</title><style>{_SWEEP_CSS}</style></head><body><div class="wrap">'
            f'<p class="eyebrow">Air-gapped · DFIR · fleet hunt</p><h1>Frequency stacking{tag}</h1>'
            f'<p class="sub">{result.get("count", 0)} rare item(s) across {result.get("host_count", 0)} hosts. {e(" ".join(result.get("notes", [])))}</p>'
            + "".join(f'<span class="pill">{e(x)}</span>' for x in _stack_scope(result))
            + '<table><thead><tr><th>Kind</th><th>Item and evidence</th><th>How rare</th><th>Hosts</th><th>What would settle it</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>{own}{theirs}<h2>What this cannot show</h2>'
            + "".join(f'<p class="corr-note">{e(x)}</p>' for x in result.get("limits", []))
            + '<footer>Every row is as collected, from a package whose files matched its manifest.</footer></div></body></html>')
