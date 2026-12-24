"""The PowerShell lines that collect memory from one host, for the console's Memory page.

The console never contacts a machine. It writes the line, and a person copies and runs it. The name and the case ID come
out of a package, so somebody else may have chosen them: both must match a short list of characters, or there is no line.
A machine that the customer excluded gets no line either.
"""

from __future__ import annotations

import re

from . import timeutil

LIVE, PROCESS = 120, 300                 # seconds on each host: the good starts that the collector's own help names
_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?")
_CASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CHECKS = {"map": [f"-LiveMemorySeconds {LIVE}"],
          "read": [f"-LiveMemorySeconds {LIVE}", f"-ProcessMemorySeconds {PROCESS}"],
          "read_not_lsass": [f"-LiveMemorySeconds {LIVE}", f"-ProcessMemorySeconds {PROCESS}", "-NoLsassRead"]}


def memory_lines(host: str, manifest: dict | None, off_limits: str = "", live: dict | None = None, process: dict | None = None) -> dict:
    """The lines for one host by where they are run and what they check, or the reason why there are none.

    `off_limits`: "yes" when the customer excluded this machine, "unsure" when that cannot be told, "not asked" when nobody
    has asked the customer yet."""
    m = manifest if isinstance(manifest, dict) else {}
    meta = m.get("host") if isinstance(m.get("host"), dict) else {}
    out = {"host": host, "lines": {}, "why_not": "", "notes": [], "before": []}
    for what, data in (("Memory was mapped", live), ("Process memory was read", process)):
        if isinstance(data, dict) and data:
            at = str(data.get("read_at") or "")
            out["before"].append(f"{what} on this host" + (f" at {at}" if timeutil.parse(at) else "") + ".")
    if off_limits:
        out["why_not"] = {"yes": "The customer said that this machine must never be touched, so there is no line for it.",
                          "unsure": "It cannot be told here whether this is a machine the customer excluded, so there is no line. Settle that first.",
                          }.get(off_limits, "Nobody has asked the customer yet what must never be touched, so there is no line. Ask, and write the answer into the engagement's scope. 'none' is an answer too.")
        return out
    domain = str(meta.get("domain") or "")
    name = f"{host}.{domain}" if meta.get("domain_joined") is True and "." in domain and "." not in str(host) else str(host)
    if not _NAME.fullmatch(name):
        out["why_not"] = "The name in this package has characters that do not belong in a machine's name, so there is no line to copy."
        return out
    case = str(m.get("case_id") or "")
    how = []
    if _CASE.fullmatch(case):
        how.append(("-CaseId", case))
    else:
        out["notes"].append("Add -CaseId yourself: this package has none that is safe to put into a line.")
    collection = m.get("collection") if isinstance(m.get("collection"), dict) else {}
    used = collection.get("parameters") if isinstance(collection.get("parameters"), dict) else {}
    days = used.get("days")
    if type(days) is int and 1 <= days <= 365:
        how.append(("-Days", days))
    if m.get("profile") == "full":
        how.append(("-Profile", "full"))
    # with -File the arguments are plain text, and cmd.exe does not know single quotes; the checked characters need none
    here = " ".join(f"{k} '{v}'" if k == "-CaseId" else f"{k} {v}" for k, v in how)
    there = " ".join(f"{k} {v}" for k, v in how)
    for check, switches in CHECKS.items():
        s = " ".join(switches)
        out["lines"][check] = {
            "network": " ".join(f".\\collector\\Invoke-AfaCollect.ps1 -ComputerName '{name}' {here} {s} -Credential (Get-Credential)".split()),
            "local": " ".join(f"powershell -ExecutionPolicy Bypass -File .\\collector\\Invoke-AfaCollect.ps1 {there} {s}".split())}
    if str(meta.get("domain_role")) in ("4", "5"):
        out["notes"].append("This is a domain controller. Ask its owner before you run it.")
    if used:
        out["notes"].append(f"The run also collects everything else again, with logs {days if ('-Days', days) in how else 7} days back from the day you run it.")
    return out
