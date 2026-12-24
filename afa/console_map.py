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
    ("report", "s_results", "part", "its answers come from the fixed rules only, not from a model"),
    ("rootcause", "s_results", "yes", ""),
    ("brief", "s_results", "part", "its text comes from the fixed rules only, not from a model"),
    ("attack", "s_results", "yes", ""),
    ("case", "s_results", "yes", ""),
    ("verify", "c_custody", "yes", ""),
    ("hunt", "c_hunt", "part", "one host only"),
    ("stack", "c_rare", "part", "one kind or one host only"),
    ("targets", "c_targets", "part", "indicators of your own beside the case's"),
    ("journal", "journal", "yes", ""),
    ("memory", "memory", "yes", ""),
    ("vpn", "c_vpn", "part", "the list of every session"),
    ("esxi", "c_esxi", "part", "the list of every typed command"),
    ("linux", "c_linux", "part", "the list of commands that stand out"),
    ("vcenter", "c_vcenter", "part", "the list of every change"),
    ("sweep", "c_sweep", "yes", ""),
    ("checks", "c_checks", "yes", ""),
    ("intake", "s_add", "yes", ""),
    ("register-verify", "s_add", "yes", ""),

    ("engage start", "s_start", "yes", ""),
    ("engage scope", "e_scope", "yes", ""),
    ("engage plan", "e_plan", "yes", ""),
    ("engage runbook", "e_pages", "yes", ""),
    ("engage requests", "e_requests", "yes", ""),
    ("engage request", "e_requests", "yes", ""),
    ("engage receive", "s_add", "yes", ""),
    ("engage use", "s_add", "yes", ""),
    ("engage findings", "c_findings", "yes", ""),
    ("engage review", "c_findings", "yes", ""),
    ("engage sign-off", "c_findings", "yes", ""),
    ("engage targets", "c_targets", "yes", ""),
    ("engage advice", "c_findings", "yes", ""),
    ("engage blocklist", "s_results", "part", "adding to the list of known good things"),
    ("engage readout", "s_results", "yes", ""),
    ("engage report", "s_results", "yes", ""),
]
STATES = {"yes", "part", "later", "no"}


def commands(app, before: str = "") -> list[str]:
    """Every command of the command line, as a person types it."""
    out = [before + (c.name or c.callback.__name__.replace("_", "-")) for c in app.registered_commands]
    for g in app.registered_groups:
        out += commands(g.typer_instance, f"{before}{g.name} ")
    return out
