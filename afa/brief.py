"""A grounded incident brief.

`build_brief` assembles the case findings by calling the same deterministic
tools the agent uses — so the brief is traceable, not invented. `render_brief`
turns that structure into an executive summary with no model required. A local
model can instead be handed the same structure to write the prose (see
`providers.LocalOllamaProvider.narrate`); either way it rests on the same facts.
"""

from __future__ import annotations

from .loader import Evidence
from .rootcause import _malicious_origin
from .tools import (_remote_host, _telling, account_changes, analyze_command_intent, corroborated_c2,
                    detect_antiforensics, detect_lineage_anomalies, detect_lolbins,
                    detect_timestomping, filesystem_timeline, list_autoruns, map_attack,
                    scheduled_tasks, usb_history)


def build_brief(ev: Evidence) -> dict:
    autoruns = list_autoruns(ev)
    anti = detect_antiforensics(ev)
    usb = usb_history(ev)
    accts = account_changes(ev)
    tasks = scheduled_tasks(ev)
    attack = map_attack(ev)
    c2 = corroborated_c2(ev)
    lolbins = detect_lolbins(ev)
    intent = analyze_command_intent(ev)
    lineage = detect_lineage_anomalies(ev)
    timestomp = detect_timestomping(ev)
    deleted = filesystem_timeline(ev).get("deleted_suspicious", [])
    powershell = sorted(t for t in [e.get("ts") or "" for e in ev.events if e.get("process") == "powershell.exe" and _telling(e.get("cmdline") or "", "powershell.exe")]
                        + [p.get("created") or "" for p in ev.processes if (p.get("name") or "").lower() == "powershell.exe" and _telling(p.get("cmdline") or "", "powershell.exe")])
    basis = (_malicious_origin(ev) or ("", "", ""))[2]

    key_findings: list[str] = []
    if powershell:
        key_findings.append(f"PowerShell ran a command that stands out, first at {powershell[0] or 'an unrecorded time'}.")
    if lolbins["count"]:
        key_findings.append(f"Living-off-the-land binary abuse: {', '.join(lolbins['binaries'])} "
                            f"({lolbins['count']} command(s)).")
    decoded = [i for i in intent["items"] if i["decoded"] or i["obfuscated"]]
    if decoded:
        key_findings.append(f"Obfuscated/fileless execution: {len(decoded)} command(s) flagged "
                            f"({intent['decoded_count']} base64-decoded).")
    if lineage["count"]:
        key_findings.append("Anomalous process lineage: " +
                            "; ".join(i["reason"] for i in lineage["items"][:2]) + ".")
    if autoruns["suspicious_count"]:
        key_findings.append(f"{autoruns['suspicious_count']} suspicious persistence mechanism(s) "
                            "(Run key / service).")
    if tasks["count"]:
        key_findings.append(f"{tasks['count']} scheduled task(s) created"
                            + (" (at least one is telling, see T1053.005)." if "T1053.005" in {t["id"] for t in attack["techniques"]} else ", with ordinary commands."))
    if accts["count"]:
        names = ", ".join((a.get("detail") or "").split(":")[-1].strip() for a in accts["items"])
        key_findings.append(f"Local account(s) created: {names}.")
    if c2:
        ips = sorted({_remote_host(x["endpoint"]) for x in c2})
        key_findings.append(f"Connections to {', '.join(ips)} that fit command and control." if basis != "location" else
                            f"A program in a temporary folder had a connection to {', '.join(ips)}. Updaters do this too.")
    if usb["count"]:
        key_findings.append("Removable USB storage attached — potential exfiltration vector.")
    if anti["count"]:
        labels = "; ".join(sorted({i["label"] for i in anti["items"]}))
        key_findings.append(f"Anti-forensics: {labels}.")
    if timestomp["count"]:
        key_findings.append(f"Timestomping detected on {timestomp['count']} file(s) "
                            "(SI vs FN $MFT timestamps disagree).")
    if deleted:
        key_findings.append(f"{len(deleted)} deleted file record(s) for suspect binaries recovered "
                            "from $MFT (InUse=false).")

    # severity heuristic from breadth of activity
    tactics = attack["tactics_covered"]
    held = [w for t, w in (("Persistence", "persistence"), ("Command and Control", "traffic that fits command and control"),
                           ("Exfiltration", "data leaving"), ("Impact", "damage")) if t in attack["tactics"]]
    # what a program in a temporary folder brings along by itself is no sign on its own
    firm = [t for t in attack["techniques"] if not (basis == "location" and t["id"] in ("T1036.005", "T1071.001"))]
    odd = any(o["id"] == "T1036.005" for o in attack["ordinary"])
    known = "" if basis == "evidence" else " No first malicious program was identified, so how it began is open."
    if not basis and not firm:
        severity = "Low" if odd else "None found"
        assessment = ("Nothing in what was collected shows an intrusion. A program did run from a temporary folder: find out what it is." if odd else
                      "Nothing in what was collected points to an intrusion. That is not proof of a clean host: see the gaps.")
    elif basis != "evidence" and len(firm) < 3:
        severity = "Moderate"
        assessment = "Some records need a closer look. Nothing collected confirms a compromise."
    elif anti["count"] and tactics >= 5:
        severity = "Critical"
        assessment = (f"An intrusion across {tactics} tactics{', with ' + ', '.join(held) if held else ''} and deliberate "
                      f"anti-forensics. Treat as a confirmed compromise.{known}")
    elif tactics >= 3:
        severity = "High"
        assessment = f"Malicious activity across {tactics} tactics{', with ' + ', '.join(held) if held else ''}.{known}"
    else:
        severity = "Moderate"
        assessment = "Suspicious activity warranting full investigation."

    return {
        "host": ev.host,
        "severity": severity,
        "assessment": assessment,
        "key_findings": key_findings,
        "attack": {"techniques": attack["technique_count"], "tactics": attack["tactics_covered"],
                   "ids": [t["id"] for t in attack["techniques"]]},
        "counts": {"events": len(ev.events), "registry": len(ev.registry)},
    }


def render_brief(brief: dict) -> str:
    """Deterministic executive summary, assembled from the findings (no model)."""
    lines = [
        f"INCIDENT BRIEF — {brief['host']}    Severity: {brief['severity']}",
        "",
        brief["assessment"],
        "",
        "Key findings:",
    ]
    lines += [f"  • {f}" for f in brief["key_findings"]]
    a = brief["attack"]
    lines += [
        "",
        f"ATT&CK: {a['techniques']} techniques across {a['tactics']} tactics"
        + (f" ({', '.join(a['ids'])})." if a["ids"] else "."),
    ]
    return "\n".join(lines)
