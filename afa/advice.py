"""Response actions tied to findings (v3.1). AFA advises. It never acts on a host, an account or a network.

Every step names the findings it rests on. Only findings give a step. A lead gives a question to settle first,
because switching something off over a record that also fits ordinary use does harm. A finding that a reviewer set
aside gives nothing. The order is fixed: what has to happen at the same moment, then what needs the evidence saved
first, then what comes before anything is restored. Each step also names its phase of the response
(containment, notification, eradication, evidence preservation, recovery), which never changes that order.
"""

from __future__ import annotations

from .capture import from_manifest

TOGETHER, AFTER, BEFORE = "At the same moment", "After the evidence is saved", "Before anything is restored"
NOTE = ("This is advice from the records of this case. The customer decides and acts. Prepare the first group completely and do it in one go: an attacker who loses one of "
        "several ways in notices it and uses the others.")
CONTAIN, NOTIFY, ERADICATE, PRESERVE, RECOVER = "Containment", "Notification", "Eradication", "Evidence preservation", "Recovery"
PHASES = [CONTAIN, NOTIFY, ERADICATE, PRESERVE, RECOVER]
SOURCES = {"krbtgt": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password"}
_PERSIST = {"T1543.003", "T1053.005", "T1547.001", "T1546.003", "T1505.003", "T1574.002"}
_REBUILD = {"T1014", "T1055", "T1055.012", "T1574.002", "T1036.005", "T1204.002", "T1071.001", "T1543.003", "T1546.003", "T1505.003"}


def advise(case, register: dict, keep_off: dict | None = None) -> dict:
    """The steps, each with its reason, its caution and the findings behind it, and the leads to settle first.
    `keep_off`: machines that the customer said must never be touched. They are named, and no step tells anybody to touch them."""
    live = [f for f in register["items"] if not f["set_aside"]]
    found = [f for f in live if f["level"] == "finding"]
    steps: list[dict] = []

    def add(when: str, phase: str, do: str, why: str, rests: list[dict], care: str = "", details: list[str] = (), source: str = "") -> None:
        if rests:
            steps.append({"n": len(steps) + 1, "when": when, "phase": phase, "do": do, "why": why, "care": care, "details": list(dict.fromkeys(d for d in details if d)), "source": source,
                          "findings": [f["id"] for f in rests], "hosts": sorted({h for f in rests for h in f["hosts"]})})

    def rows(fs: list[dict], most: int = 40) -> list[str]:
        every = list(dict.fromkeys(e for f in fs for e in f["evidence"]))
        return every[:most] + ([f"{len(every) - most} more: afa engage findings --show {fs[0]['id']}" + (f" (and {', '.join(f['id'] for f in fs[1:])})" if len(fs) > 1 else "")] if len(every) > most else [])

    has = lambda *t: [f for f in found if set(f["techniques"]) & set(t)]
    kind = lambda *k: [f for f in found if f["kind"] in k]
    camp = case.campaign
    views = {h["host"]: h for h in camp["hosts"]}
    # machines with malicious activity: a hop's source and target, the entry, a foothold, and what the rules found on a host that is more than "possible"
    firm = lambda f: any(views.get(h, {}).get("verdict") in ("confirmed", "likely") for h in f["hosts"])
    hit = [f for f in found if f["kind"] in ("entry", "foothold", "hop", "encryption", "transfer") or set(f["techniques"]) & _REBUILD and firm(f)]
    # a machine is on the list by its own records, not because it shares a line with another one
    every = sorted({h for f in hit for h in f["hosts"] if h in views})
    keep_off = keep_off or {}
    machines, kept = [h for h in every if h not in keep_off], [h for h in every if h in keep_off]
    said, unsettled = [h for h in kept if keep_off[h] == "yes"], [h for h in kept if keep_off[h] != "yes"]
    apart = (f" {', '.join(said)} shows the same and is not in this step, because you said that it must not be touched. Somebody has to decide about it." if said else "") + (
        f" {', '.join(unsettled)} shows the same and is not in this step, because it cannot be told here from something you excluded. Settle that first." if unsettled else "")
    # one thing that stands out on a machine where nothing else does is a question, not a reason to switch something off
    unsure = [f for f in found if f["kind"] == "technique" and not set(f["hosts"]) & set(every)]
    found = [f for f in found if f not in unsure]
    dcs = [h for h in every if (case.evidence[h].host_meta or {}).get("domain_role") in (4, 5)]
    if machines:
        add(TOGETHER, CONTAIN, f"Isolate these hosts from the network and leave them powered on: {', '.join(machines)}", "The records show malicious activity on them. Powered off, they lose what is only in memory.", hit,
            (f"{', '.join(d for d in dcs if d in machines)} is a domain controller. Without one, nobody can log on: keep another one that is clean, or isolate it by firewall rules instead. " if set(dcs) & set(machines) else "")
            + "Hosts that nobody has collected are not on this list, and that does not make them clean." + apart)
    out = [*has("T1071.001", "T1071.004", "T1105"), *kind("transfer")]
    add(TOGETHER, CONTAIN, "Block the attacker's indicators of compromise (IOCs) at the firewall, the proxy and the endpoint protection", "Programs of this case were connected to them.", out,
        "Use the IOC blocklist (afa engage blocklist). Look at what it holds for review before you block that too.")
    used = kind("hop", "admin_group_add", "dcsync", "kerberoasting")
    names = [f["account"] for f in used if f.get("account")]
    add(TOGETHER, CONTAIN, f"Disable these accounts or reset their passwords, and revoke their sessions: {', '.join(dict.fromkeys(names))}" if names else "Disable the accounts that were used", "They were used for lateral movement, for privilege escalation or to request other accounts' secrets.", used,
        "A service account stops the service that uses it. Find out first where it is used, and have the new password ready there.")
    new = [*has("T1136.001"), *[f for f in kind("admin_group_add") if f.get("account")]]
    made = list(dict.fromkeys(a.split("\\")[-1] for f in new for a in f.get("accounts", []) or [f.get("account", "")] if a))
    add(TOGETHER, CONTAIN, f"Disable the accounts that were created or elevated during the intrusion, and remove them from the administrators' groups: {', '.join(made)}", "A new account is a way back in.", new, "Disable, do not delete: the account's own number (SID) helps to read old logs. Ask first whether one of them was set up on purpose.",
        rows(has("T1136.001")))
    dump = [f for f in found if f.get("group") == "lsass"] + [f for f in has("T1003") if f.get("group") != "lsass"]
    risk = [a for f in dump for a in f.get("at_risk", [])]
    add(TOGETHER, CONTAIN, "Reset the passwords of everyone who was logged on where credentials may have been dumped from memory" + (f": {', '.join(dict.fromkeys(risk))}" if risk else ""), "On these hosts, a program opened LSASS, the part of Windows that holds the credentials of logged-on users.", dump,
        "The names are those that the records show. Others may have been logged on." if risk else "The records do not name who was logged on at that time. Ask who works on these hosts.")
    roast = kind("kerberoasting")
    add(TOGETHER, CONTAIN, "Rotate the passwords of these service accounts to long ones (25 characters or more): " + ", ".join(dict.fromkeys(s for f in roast for s in f.get("services", []))), "Tickets for them were requested in bulk. A short password can be cracked offline from such a ticket (Kerberoasting).", roast, "Change each one together with the service that uses it.")
    domain = [*kind("dcsync"), *has("T1003.003")]
    on_dc = [f for f in hit if set(f["hosts"]) & set(dcs)] if not domain else []
    if on_dc:
        add(BEFORE, ERADICATE, "Treat every credential in the domain as compromised: reset the password of the account krbtgt twice, then those of all administrators, then everyone's", f"The attacker's activity is on {', '.join(dcs)}, a domain controller. Every password of the domain is stored there. No record shows that they were taken, and none can show that they were not.", on_dc,
            "Microsoft says to wait 10 hours between the two resets of krbtgt, and longer if your tickets are valid for longer. Do this when the attacker's other ways in are closed.", source=SOURCES["krbtgt"])
    add(BEFORE, ERADICATE, "Treat every credential in the domain as compromised: reset the password of the account krbtgt twice, then those of all administrators, then everyone's", "The records show somebody taking, or asking for, the domain's own secrets. With them, an attacker can make valid tickets at any time.", list({f["id"]: f for f in domain}.values()),
        "Microsoft says to wait 10 hours between the two resets of krbtgt, and longer if your tickets are valid for longer. Do this when the attacker's other ways in are closed, or the new ones are taken as well.", source=SOURCES["krbtgt"])
    stay = [f for f in found if set(f["techniques"]) & _PERSIST and set(f["hosts"]) - set(kept)]
    add(AFTER, ERADICATE, "Remove the attacker's persistence mechanisms", "These entries start a program again after a restart or a logon.", stay, "Export each entry before you remove it, and check that it is not one of your own: a rule matched it. The same entry can be on hosts that were not collected: search for it with afa sweep." + apart, rows(stay))
    add(AFTER, ERADICATE, f"Reimage these hosts from known good media instead of cleaning them: {', '.join(machines)}", "A program that ran with an administrator's rights can have changed anything, also where nothing was found.", hit if machines else [], "Keep the old disks or a copy until the report is accepted." + (f" For {', '.join(d for d in dcs if d in machines)}, promote a new domain controller from a clean one, and never restore an old image over it." if set(dcs) & set(machines) else "") + apart)
    enc = kind("encryption")
    add(AFTER, PRESERVE, "Preserve the encrypted files and the ransom note", "They show which program did it, and a way to decrypt them may appear later.", enc, "Do not restore over them.")
    sent = kind("transfer")
    add(TOGETHER, NOTIFY, "Notify the person who decides about breach notification that data may have been exfiltrated", "A command that sends data to an outside place was run. Deadlines for notifying authorities and customers can already be running.", sent, "This tool gives no legal advice, and the records here show the command and not what arrived. Ask the firewall's owner to keep its traffic logs: they have the amounts.")
    esx = [f for f in found if f["kind"].startswith("esxi")]
    add(TOGETHER, CONTAIN, "Disable SSH and the ESXi Shell on every ESXi host, reset root's password, and restrict the management network to one administration host", "Many virtual machines were stopped or their snapshots removed from a host's own command line.", esx, "Do not restart the hosts before their logs are saved.")
    start = kind("entry")
    add(BEFORE, ERADICATE, "Close the initial access vector", "As long as it is open, everything else is undone again." + (" The start is not certain here: " + camp["root_cause"] if camp["confidence"] != "high" else " " + camp["root_cause"]), start, "VPN and mail logs settle it where these records do not. Until then, count every way in from outside as open: require multi-factor authentication on all of them.")
    if hit:
        add(BEFORE, RECOVER, "Validate a backup before you restore from it", "One that was made after the attackers came in can hold their program. The earliest activity that was found is " + (f"from {camp['entry_ts']}" if camp.get("entry_ts") else "not dated") + ", and they may have been there before.", hit, "Restore into a separate network first and look there.")
    order = [TOGETHER, AFTER, BEFORE]
    steps.sort(key=lambda s: order.index(s["when"]))
    for i, s in enumerate(steps, 1):
        s["n"] = i
    first = [{"id": f["id"], "statement": f["statement"], "needs": f["needs"], "hosts": f["hosts"]} for f in live if f["level"] == "lead"]
    first += [{"id": f["id"], "statement": f["statement"], "needs": ["whether it belongs there: nothing else on this host speaks for an attack"], "hosts": f["hosts"]} for f in unsure]
    # what is lost when a host is taken down now
    unsaved = [h for h in machines if all(from_manifest(c["manifest"]).get("state") != "captured" for c in views[h]["collections"] or [views[h]])]
    notes = [f"The memory of {', '.join(unsaved)} was not captured by AFA. If you want it, capture it before these hosts are powered off or reimaged."] if unsaved else []
    if unsettled:
        notes.insert(0, f"{', '.join(unsettled)} shows malicious activity and cannot be told here from something you excluded, so no step touches it. Settle that first.")
    if said:
        notes.insert(0, f"You said that {', '.join(said)} must never be touched, and the records show malicious activity there. Decide with the people who run it.")
    if not steps:
        notes.append("The records give no reason to contain anything. That does not prove the hosts clean.")
    return {"count": len(steps), "steps": steps, "check_first": first, "notes": notes, "note": NOTE}
