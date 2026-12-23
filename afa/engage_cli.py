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
    except (FileNotFoundError, ValueError, FileExistsError) as exc:
        typer.secho(f"\n  {exc}\n", fg=typer.colors.RED)
        raise typer.Exit(1)


def _write(folder: Path, name: str, blocks: list[tuple], title: str, banner: str = "", footer: str = "", kinds=(".docx", ".pdf")) -> None:
    from .document import write
    for k in kinds:
        write(folder / f"{name}{k}", blocks, title, banner, footer)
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
