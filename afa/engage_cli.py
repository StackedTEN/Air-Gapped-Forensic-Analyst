"""`afa engage ...`: the engagement's commands (v3.1). Each works on one folder that holds the engagement."""

from __future__ import annotations

from pathlib import Path

import typer

from . import engagement as eng

app = typer.Typer(add_completion=False, help="The engagement: scope, first plan, runbooks, evidence requests, findings, advice, block list and report.")

_FOLDER = typer.Argument(..., help="the engagement's folder")
_BY = typer.Option("", "--by", help="who is doing this")


def _safely(fn, *args, **kw):
    """Run it, and turn an expected failure into one line."""
    try:
        return fn(*args, **kw)
    except PermissionError as exc:
        typer.secho(f"\n  could not write {exc.filename}. If it is open in another program, close it there and run this again\n", fg=typer.colors.RED)
        raise typer.Exit(1)
    except (OSError, ValueError) as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)


def _texts(block: tuple):
    for x in block[1:]:
        if isinstance(x, str):
            yield x
        elif isinstance(x, list):
            yield from (str(c) for row in x for c in (row if isinstance(row, list) else [row]))


def _write(folder: Path, name: str, blocks: list[tuple], title: str, banner: str = "", footer: str = "", kinds=(".docx", ".pdf")) -> None:
    from .document import write
    for k in kinds:
        _safely(write, folder / f"{name}{k}", blocks, title, banner, footer)
    if ".pdf" in kinds and (odd := sum(1 for b in blocks for x in _texts(b) for c in x if ord(c) > 255 and not c.encode("cp1252", "ignore") and c not in "→↔")):
        typer.secho(f"  ! {odd} character(s) of another script stand as numbers in the PDF. The Word file has them as they are", fg=typer.colors.YELLOW)
    typer.echo(f"  wrote {name} ({', '.join(k[1:] for k in kinds)}) -> {folder}")


@app.command()
def start(folder: Path = _FOLDER, case: str = typer.Option(..., "--case", help="the case number, e.g. IR-2026-045"),
          customer: str = typer.Option("", "--customer", help="the customer's name, as the report should show it")):
    """Start an engagement: a folder with the scoping questions, still unanswered."""
    _safely(eng.start, folder, case, customer)
    typer.echo(f"\n  started {case} in {folder}. Next: afa engage scope {folder}\n")


@app.command()
def scope(folder: Path = _FOLDER, set_: list[str] = typer.Option(None, "--set", help="question=answer (repeatable), e.g. esxi=yes or affected=fs01,web01. 'not known' is an answer too"),
          ask: bool = typer.Option(False, "--ask", help="go through the open questions one by one"), by: str = _BY):
    """Show the scoping questions and answer them. Never write a password here."""
    given = {}
    for x in set_ or []:
        k, eq, v = x.partition("=")
        if not eq:
            _safely(_raise, f"write it as question=answer: {x}")
        given[k.strip()] = v
    if given:
        _safely(eng.answer, folder, given, by)
    if ask:
        for q in _safely(eng.scope, folder)["questions"]:
            while q["open"]:
                v = typer.prompt(f"\n  {q['ask']}\n  ({q['why']} Empty: leave it open)\n ", default="", show_default=False)
                if not v.strip():
                    break
                try:
                    eng.answer(folder, {q["id"]: v}, by)
                    break
                except ValueError as exc:
                    typer.secho(f"  {exc}", fg=typer.colors.RED)
    s = _safely(eng.scope, folder)
    typer.echo(f"\n  case {s['case_id']}: {len(s['questions']) - s['open']} of {len(s['questions'])} questions answered\n")
    for q in s["questions"]:
        typer.echo(f"  {'?' if q['open'] else ' '} {q['id']:<19} {q['ask']}\n    {'':<19} {eng.shown(q['value'])}" + (f"  ({q['by']})" if q["by"] else ""))
    typer.echo()


def _raise(text: str):
    raise ValueError(text)


@app.command()
def plan(folder: Path = _FOLDER, by: str = _BY):
    """The first collection plan, in the order in which evidence is lost. Writes it, the pages for the customer's staff, and a request for each thing they have to send."""
    from .document import from_markdown, to_text
    p = _safely(lambda: eng.make_plan(eng._load(folder)))
    typer.echo("\n" + to_text(eng.plan_blocks(p)))
    new = _safely(eng.request_from_plan, folder, p, by)
    _write(folder, "plan", eng.plan_blocks(p), f"First collection plan, case {p['case_id']}", footer=f"Case {p['case_id']}")
    for name in p["runbooks"]:
        _write(folder / "for-the-customer", name, from_markdown(eng.runbook(name)), eng.runbook_title(name))
    _write(folder / "for-the-customer", "what-we-need", eng.requests_blocks(eng.requests(folder), p["case_id"]), f"What we need from you, case {p['case_id']}")
    typer.echo(f"  {len(new)} new request(s). See them with: afa engage requests {folder}\n")


@app.command()
def runbook(name: str = typer.Argument("", help="which one (empty: list them)"), out: Path = typer.Option(None, "--out", help="write it as .docx, .pdf, .html or .txt")):
    """The pages for the customer's staff, in plain English."""
    from .document import from_markdown, to_text, write
    if not name:
        for n in eng.runbook_names():
            typer.echo(f"  {n:<18} {eng.runbook_title(n)}")
        return
    blocks = from_markdown(_safely(eng.runbook, name))
    if out:
        _safely(write, out, blocks, eng.runbook_title(name))
        typer.echo(f"  wrote {out}")
    else:
        typer.echo(to_text(blocks))


@app.command()
def requests(folder: Path = _FOLDER, out: bool = typer.Option(False, "--out", help="write the list for the customer again, as Word and PDF")):
    """What was asked of the customer, and what became of it."""
    s, r = _safely(eng.scope, folder), _safely(eng.requests, folder)
    typer.echo()
    for x in r["items"]:
        typer.secho(f"  {x['id']}  {x['state_text']:<28} {x['what']}", fg=typer.colors.RED if x["overdue"] else None)
        if x["asked_of"] or x["due"]:
            typer.echo(f"        asked: {x['asked_of'] or 'somebody'} on {x['asked_at']}" + (f", due {x['due']}" if x["due"] else ""))
        for f in x["files"]:
            typer.echo(f"        entry {f['seq']}: {f['file'] or 'NOT IN THE REGISTER'} {f['sha256']}")
        if x["state"] == "unavailable":
            typer.echo(f"        {x['history'][-1]['note']}")
    for p in r["problems"]:
        typer.secho(f"  ! {p}", fg=typer.colors.RED)
    typer.echo(f"\n  {r['count']} request(s), {r['waiting']} still waiting, {r['overdue']} overdue\n")
    if out:
        _write(folder / "for-the-customer", "what-we-need", eng.requests_blocks(r, s["case_id"]), f"What we need from you, case {s['case_id']}")
    if r["problems"]:
        raise typer.Exit(1)


@app.command()
def request(folder: Path = _FOLDER, what: str = typer.Argument("", help="a new request: what you need"),
            why: str = typer.Option("", "--why"), runbook_name: str = typer.Option("", "--runbook", help="the page that says how"),
            asked: str = typer.Option("", "--asked", help="this request was sent, e.g. R-02"), to: str = typer.Option("", "--to", help="with --asked: to whom"), due: str = typer.Option("", "--due", help="with --asked: until when (YYYY-MM-DD)"),
            unavailable: str = typer.Option("", "--unavailable", help="this one cannot be had, e.g. R-03. Say why with --note"), withdrawn: str = typer.Option("", "--withdrawn", help="this one is no longer needed"),
            note: str = typer.Option("", "--note"), by: str = _BY):
    """Add a request, or record that one was sent, cannot be had or is no longer needed. Use `receive` for files that came."""
    _safely(eng.scope, folder)
    chosen = [(a, rid) for a, rid in (("asked", asked), ("unavailable", unavailable), ("withdrawn", withdrawn)) if rid]
    if len(chosen) + bool(what) != 1:
        _safely(_raise, "give either a new request, or one of --asked, --unavailable and --withdrawn")
    if what:
        e = _safely(eng.request, folder, what, why, runbook_name, "", by)
    else:
        e = _safely(eng.set_request, folder, chosen[0][1], chosen[0][0], by, to, due, note)
    typer.echo(f"  {e['id']}: {eng.STATES[e['action']]}")


@app.command()
def receive(folder: Path = _FOLDER, rid: str = typer.Argument(..., help="the request, e.g. R-02"), files: list[Path] = typer.Argument(..., help="the files or folders that came"),
            received_from: str = typer.Option("", "--from", help="who sent them"), via: str = typer.Option("", "--via", help="how they came"),
            part: bool = typer.Option(False, "--part", help="more is still to come"), note: str = typer.Option("", "--note"), by: str = _BY):
    """Files that came for a request: hash them into the evidence register, and mark the request."""
    for e in _safely(eng.receive, folder, rid, files, received_from, via, by, note, part):
        typer.echo(f"  #{e['seq']:<4} {e['sha256']}  {e['size']:>12,}  {e['file']}")


# ---- the case behind the engagement ---------------------------------------------------

_SOURCES = "sources.json"


def _sources(folder: Path) -> dict:
    import json
    p = folder / _SOURCES
    if not p.exists():
        raise ValueError(f"name the case's collections first: afa engage use {folder} --packages <folder>")
    s = json.loads(p.read_text(encoding="utf-8-sig"))
    if not isinstance(s, dict) or not s.get("packages"):
        raise ValueError(f"{p} is not a list of sources")
    return s


def _case(folder: Path):
    """The case that the engagement's sources name, read and checked again each time."""
    from .cli import _esxi_logs, _linux_hosts, _open_case_or_exit, _vcenter_logs, _vpn_logs
    s = _safely(_sources, folder)
    paths = lambda k: [Path(x) for x in s.get(k) or []] or None
    return _open_case_or_exit(s["packages"], Path(s["velociraptor"]) if s.get("velociraptor") else None, _vpn_logs(paths("vpn"), s.get("vpn_zone", ""), s.get("vpn_year", "")),
                              _esxi_logs(paths("esxi")), _linux_hosts(paths("linux"), s.get("linux_zone", ""), s.get("linux_year", "")), _vcenter_logs(paths("vcenter")))


def _register(folder: Path):
    from .casebook import register_of
    s = _safely(eng.scope, folder)
    case = _case(folder)
    if case.campaign["case_id"] != s["case_id"]:
        typer.secho(f"  ! the collections were made for case {case.campaign['case_id']}, and this engagement is {s['case_id']}", fg=typer.colors.YELLOW)
    reg = _safely(register_of, case, folder)
    for p in reg["problems"]:
        typer.secho(f"  ! the list of reviews was changed after it was written: {p}", fg=typer.colors.RED)
    return s, case, reg


@app.command()
def use(folder: Path = _FOLDER, packages: str = typer.Option(..., "--packages", help="the case's collections: a folder of packages, or a glob"),
        velociraptor: Path = typer.Option(None, "--velociraptor"), vpn: list[Path] = typer.Option(None, "--vpn"), vpn_zone: str = typer.Option("", "--vpn-zone"), vpn_year: str = typer.Option("", "--vpn-year"),
        esxi: list[Path] = typer.Option(None, "--esxi"), linux: list[Path] = typer.Option(None, "--linux"), linux_zone: str = typer.Option("", "--linux-zone"), linux_year: str = typer.Option("", "--linux-year"),
        vcenter: list[Path] = typer.Option(None, "--vcenter")):
    """Say which collections and logs belong to this engagement (the same options as `afa case`). The commands below read them each time."""
    import json
    _safely(eng.scope, folder)
    full = lambda xs: [str(x.resolve()) for x in xs or []]
    s = {"packages": str(Path(packages).resolve()), "velociraptor": str(velociraptor.resolve()) if velociraptor else "", "vpn": full(vpn), "vpn_zone": vpn_zone, "vpn_year": vpn_year, "esxi": full(esxi),
         "linux": full(linux), "linux_zone": linux_zone, "linux_year": linux_year, "vcenter": full(vcenter)}
    old = (folder / _SOURCES).read_bytes() if (folder / _SOURCES).exists() else None
    (folder / _SOURCES).write_text(json.dumps(s, indent=1) + "\n", encoding="utf-8")
    try:
        case = _case(folder)
    except typer.Exit:                              # what cannot be read is not kept
        (folder / _SOURCES).write_bytes(old) if old is not None else (folder / _SOURCES).unlink()
        raise
    typer.echo(f"\n  {len(case.evidence)} machine(s): {', '.join(sorted(case.evidence))}. Next: afa engage findings {folder}\n")


@app.command()
def findings(folder: Path = _FOLDER, show: str = typer.Option("", "--show", help="one finding with all its records, e.g. F-1C450147"), out: Path = typer.Option(None, help="optional JSON file with the whole register")):
    """The findings register: every finding and lead, how sure it is, and who reviewed it."""
    import json
    from .document import clean
    _, _, reg = _register(folder)
    typer.echo()
    if show:
        f = next((x for x in reg["items"] if x["id"].lower() == show.lower()), None) or _safely(_raise, f"no such finding: {show}")
        typer.echo(clean(f"  {f['id']}  {f['level']}, confidence {f['confidence']}: {f['because']}\n  {f['ts'] or 'no time recorded'}  {', '.join(f['hosts'])}  {', '.join(f['techniques'])}\n\n  {f['statement']}.\n"))
        for k, v in (("Left open", f["caveat"]), ("Needs", "; ".join(f["needs"])), ("Review", f["status"] + (f": {f['review']['reason']}" if f["review"].get("reason") else ""))):
            if v:
                typer.echo(clean(f"  {k}: {v}"))
        for e in f["evidence"]:
            typer.echo(clean(f"    {e}"))
        typer.echo()
    else:
        for f in reg["items"]:
            typer.echo(clean(f"  {f['id']:<11} {f['level']:<8}{f['confidence']:<7} {f['ts'][:19] or 'no time':<20} {f['plain'][:110]}  ({f['status']})"))
        for g in reg["gone"]:
            typer.echo(clean(f"  {g['id']:<11} no longer in the analysis. It was {g['decision']} by {g['by']}: {g['statement'][:110]}"))
        typer.echo(f"\n  {reg['not_here']}\n  {reg['findings']} finding(s), {reg['leads']} lead(s), {reg['set_aside']} set aside, {reg['to_review']} still to review" + (f", signed off by {reg['signed']['by']}" if reg["signed"] else "") + "\n")
    if out:
        out.write_text(json.dumps(reg, indent=1) + "\n", encoding="utf-8")
    if reg["problems"]:
        raise typer.Exit(1)


@app.command()
def review(folder: Path = _FOLDER, finding: str = typer.Argument(..., help="the finding, e.g. F-1C450147"), decision: str = typer.Argument(..., help="confirmed, dismissed or open"),
           by: str = typer.Option(..., "--by", help="your name: it stands in the report"), reason: str = typer.Option("", "--reason", help="needed for everything but a confirmed finding")):
    """Record that you looked at a finding, and what you decided. This never changes the finding itself."""
    from .casebook import review as _review
    _, _, reg = _register(folder)
    e = _safely(_review, folder, reg["items"], finding, decision, by, reason)
    typer.echo(f"  {e['finding']}: {decision} by {e['by']}")


@app.command("sign-off")
def sign_off(folder: Path = _FOLDER, by: str = typer.Option(..., "--by", help="your name: it stands in the report"), note: str = typer.Option("", "--note", help="what the report should say with it")):
    """Say that you looked at the case as a whole. Without this the report is a draft. It holds until something in the case changes."""
    from .casebook import sign_off as _sign
    s, case, _ = _register(folder)
    if n := len(case.campaign["rejected"]):
        typer.secho(f"  ! {n} collection(s) failed the check of their hashes and are not in the case", fg=typer.colors.YELLOW)
    e = _safely(_sign, folder, case, by, note)
    typer.echo(f"  {s['case_id']} signed off by {e['by']}: {e['statement']}")


@app.command()
def targets(folder: Path = _FOLDER):
    """Which machines to collect next, without the ones that must never be touched. Writes next/targets.txt for the collector and next/indicators.txt for the sweep."""
    from .case_tools import seed_indicators
    from .document import clean
    from .targets import find_targets, write_files
    s, case, _ = _register(folder)
    rules = (s["answers"].get("exclude") or {}).get("value", eng.UNKNOWN)
    if rules == eng.UNKNOWN:
        _safely(_raise, "first answer what must never be touched: afa engage scope <folder> --set exclude=... ('none' is an answer too)")
    r = find_targets(case)
    keep, out = [], []
    for t in r["items"]:
        said = eng.off_limits(t["target"], t["addresses"], rules)
        (out if said else keep).append((t, "excluded" if said == "yes" else "cannot be told from an excluded one here"))
    write_files(folder / "next", {**r, "items": [t for t, _ in keep], "count": len(keep), "left_out": [{"target": t["target"], "why": why} for t, why in out]}, seed_indicators(case, None, True))
    for t, _ in keep:
        typer.echo(clean(f"  {t['target']}: {t['why']}"))
    for t, why in out:
        typer.secho(clean(f"  left out: {t['target']} ({why})"), fg=typer.colors.YELLOW)
    typer.echo(f"\n  {len(keep)} machine(s) -> {folder / 'next' / 'targets.txt'}. Read the list before you collect from it: names in it come from log records.\n")


@app.command()
def advice(folder: Path = _FOLDER):
    """What to do to contain it, tied to the findings. AFA advises and never acts."""
    from .advice import advise
    from .document import clean
    scope_, case, reg = _register(folder)
    a = advise(case, reg, eng.kept_off(scope_, case.campaign))
    typer.echo(f"\n  {a['note']}")
    when = ""
    for s in a["steps"]:
        if s["when"] != when:
            when = s["when"]
            typer.secho(f"\n  {when.upper()}", bold=True)
        typer.echo(clean(f"  {s['n']}. {s['do']}\n     {s['why']}" + (f"\n     Take care: {s['care']}" if s["care"] else "") + f"\n     Rests on {', '.join(s['findings'])}"))
    if a["check_first"]:
        typer.secho("\n  LEADS: SETTLE THEM FIRST, NO STEP YET", bold=True)
        for x in a["check_first"]:
            typer.echo(clean(f"  {x['id']}  {x['statement']}. Needs: {'; '.join(x['needs']) or 'a closer look'}"))
    for n in a["notes"]:
        typer.echo(f"\n  ! {n}")
    typer.echo()


_GOOD = typer.Option(None, "--known-good", exists=True, dir_okay=False, help="a list of hashes, addresses, networks and sites that are yours or known to be good (one per line). It is kept in the engagement and used from then on")


def _known_good(folder: Path, given: Path | None) -> Path | None:
    kept = folder / "known-good.txt"
    if given and given.resolve() != kept.resolve():
        from .intel import parse_intel
        raw = given.read_bytes()
        try:                                    # Windows PowerShell's ">" writes UTF-16
            text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
        except UnicodeDecodeError:
            _safely(_raise, f"{given} is not a text file")
        if not parse_intel(text.splitlines()):
            _safely(_raise, f"{given} names nothing")
        kept.write_text(text, encoding="utf-8")
    return kept if kept.exists() else None


def _own_domain(s: dict) -> str:
    v = (s["answers"].get("domain") or {}).get("value", "")
    return "" if v == eng.UNKNOWN else v


@app.command()
def blocklist(folder: Path = _FOLDER, known_good: Path = _GOOD):
    """What the SOC can block, what a person has to look at first and why, and what to search for."""
    from .blocklist import build, write
    from .document import clean
    s, case, reg = _register(folder)
    b = build(case, reg, _known_good(folder, known_good), _own_domain(s))
    typer.echo()
    for word, rows in (("BLOCK", b["block"]), ("HELD", b["hold"]), ("search", b["search"])):
        for x in rows:
            typer.echo(clean(f"  {word:<7}{x['type']:<9}{x['value']}" + (f"\n         {'; '.join(x['held'])}" if x.get("held") else "")))
    _safely(write, folder / "block-list", b)
    typer.echo(f"\n  {b['limit']}\n  wrote block.csv, held-for-review.csv, search.csv and plain lists -> {folder / 'block-list'}\n")


_ZONE = typer.Option("", "--zone", help="the time zone for the readers, e.g. America/Chicago (empty: UTC)")


@app.command()
def readout(folder: Path = _FOLDER, zone: str = _ZONE):
    """A few pages for the people who decide: what happened, what is open, what to decide. As Word and PDF."""
    from .advice import advise
    from .casereport import checks, draft, readout_blocks
    s, case, reg = _register(folder)
    req = _safely(eng.requests, folder)
    blocks = _safely(readout_blocks, case, reg, advise(case, reg, eng.kept_off(s, case.campaign)), req, s, zone)
    _write(folder, "readout", blocks, f"Where we stand, case {s['case_id']}", draft(reg, checks(folder, reg, req)[0]), f"Case {s['case_id']}, confidential")


@app.command()
def report(folder: Path = _FOLDER, zone: str = _ZONE, known_good: Path = _GOOD, rehash: bool = typer.Option(False, "--rehash", help="hash every file that arrived again, and say so")):
    """The report as Word and PDF: a summary in plain English first, then every finding with its records, the advice, the gaps, the method and the evidence register."""
    from .advice import advise
    from .blocklist import build
    from .casereport import report_blocks
    good = _known_good(folder, known_good)          # first, because a sign-off covers this list too
    s, case, reg = _register(folder)
    blocks, banner = _safely(report_blocks, case, reg, advise(case, reg, eng.kept_off(s, case.campaign)), build(case, reg, good, _own_domain(s)), folder, _safely(eng.requests, folder), s, zone, "", rehash)
    _write(folder, "report", blocks, f"Incident report, case {s['case_id']}", banner, f"Case {s['case_id']}, confidential")
    typer.echo(f"  {banner or 'every finding was reviewed, and the case is signed off'}\n")
