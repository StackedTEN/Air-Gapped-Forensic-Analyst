"""Which page of the console does what a command does (plan, v3.2). Nothing the tool can do may need a command line.

`page` names a page of `static/index.html`. `state` is "yes" when the page does all of it, "part" with what is missing,
"later" when no page does it yet, and "no" with the reason for what stays a command. A test reads the commands from the
command line itself and fails when one is missing here, and when a page named here does not exist.
"""

from __future__ import annotations

NOT_HERE = "only useful in a terminal: "

# command, page, state, what is missing or why
MAP: list[tuple[str, str, str, str]] = [
    ("gui", "", "no", "the console itself"),
    ("repl", "", "no", NOT_HERE + "the Ask page of a host is the same thing"),
    ("case-repl", "", "no", NOT_HERE + "the Ask page of a case is the same thing"),
    ("tools", "", "no", NOT_HERE + "a list of the tools' names"),
    ("case-tools", "", "no", NOT_HERE + "a list of the tools' names"),

    ("ask", "ask", "part", "which answerer is used is not shown and cannot be changed"),
    ("case-ask", "c_ask", "part", "which answerer is used is not shown and cannot be changed"),
    ("report", "overview", "part", "the report as a file"),
    ("rootcause", "overview", "part", "the report as a file"),
    ("brief", "overview", "part", "the brief as a file"),
    ("attack", "attack", "part", "the map as a file"),
    ("case", "c_overview", "part", "the report as a file"),
    ("verify", "custody", "part", "checking again on demand, and comparing a memory image"),
    ("hunt", "c_hunt", "part", "one host only, and the leads as a file"),
    ("stack", "c_rare", "part", "one kind or one host only, and the report as a file"),
    ("targets", "c_targets", "part", "the lists as files"),
    ("journal", "journal", "yes", ""),
    ("memory", "memory", "yes", ""),
    ("vpn", "c_vpn", "part", "the list of every session"),
    ("esxi", "c_esxi", "part", "the list of every typed command"),
    ("linux", "c_linux", "part", "the list of commands that stand out"),
    ("vcenter", "c_vcenter", "part", "the list of every change"),
    ("sweep", "", "later", ""),
    ("checks", "c_checks", "part", "the answer as a file"),
    ("intake", "s_add", "yes", ""),
    ("register-verify", "s_add", "yes", ""),

    ("engage start", "s_start", "yes", ""),
    ("engage scope", "e_home", "part", "answering the questions"),
    ("engage plan", "", "later", ""),
    ("engage runbook", "", "later", ""),
    ("engage requests", "e_home", "part", "the list itself"),
    ("engage request", "", "later", ""),
    ("engage receive", "s_add", "yes", ""),
    ("engage use", "s_add", "yes", ""),
    ("engage findings", "c_findings", "part", "the register as a file"),
    ("engage review", "", "later", ""),
    ("engage sign-off", "", "later", ""),
    ("engage targets", "c_targets", "part", "without the machines the customer excluded"),
    ("engage advice", "c_findings", "yes", ""),
    ("engage blocklist", "c_findings", "part", "the lists as files"),
    ("engage readout", "", "later", ""),
    ("engage report", "", "later", ""),
]
STATES = {"yes", "part", "later", "no"}


def commands(app, before: str = "") -> list[str]:
    """Every command of the command line, as a person types it."""
    out = [before + (c.name or c.callback.__name__.replace("_", "-")) for c in app.registered_commands]
    for g in app.registered_groups:
        out += commands(g.typer_instance, f"{before}{g.name} ")
    return out
