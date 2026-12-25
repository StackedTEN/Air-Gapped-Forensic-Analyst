"""Investigation providers.

Three ways to drive the same forensic tool belt:

* OfflinePlanner — a deterministic, dependency-free planner. It maps a question
  to tool calls with keyword intent and composes a grounded answer from the
  results. No model, no network — so the repo runs and demos with zero setup,
  and the answers are still 100% traceable to tool output.

* LocalOllamaProvider — the intended production mode. It hands the tools to a
  local model via Ollama's tool-calling API on localhost and runs the agent
  loop. Evidence never leaves the host.

* CloudProvider — optional, and refused unless egress is explicitly enabled.
"""

from __future__ import annotations

import json
import re

from . import sysmon as _sysmon
from . import timeutil
from .egress import EGRESS_WARNING, EgressBlocked, assert_local
from .loader import Evidence
from .models import Answer, ToolCall
from .tools import dispatch, tool_specs

SYSTEM = (
    "You are a digital-forensics analyst working an incident on a single Windows host. "
    "You may ONLY answer using the provided tools, which parse the evidence. Never invent "
    "facts. Call tools to gather what you need, then give a concise answer that cites what "
    "the tools returned. If the tools do not support a conclusion, say so."
)


# --------------------------------------------------------------------------
# Offline deterministic planner
# --------------------------------------------------------------------------
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
FILE_RE = re.compile(r"\b[\w.-]+\.(?:exe|dll|ps1|bat|dit)\b", re.I)


# questions about what is in a host's memory, for one host and for a case
_MEMORY = ("live memory", "memory analysis", "memory tier", "memory resident", "memory-resident", "executable memory", "private memory",
           "handle to lsass", "handles to lsass", "loaded modules", "mapped file")
# questions that only reading process memory answers: was code put there or changed
_CHANGED = ("process memory", "hollow", "code changed", "changed code", "code was changed", "changed in memory", "patched in memory", "replaced in memory", "module stomp",
            "inline hook", "api hook", "hooked function", "apis hooked", "reflective dll", "reflectively")


def _asks_changed(ql: str) -> bool:
    return any(w in ql for w in _CHANGED) or bool(re.search(r"\bfunctions?\b[^.?]{0,60}\b(?:hooked|patched)\b|\b(?:hooked|patched)\b[^.?]{0,60}\bfunctions?\b", ql)) or bool(
        re.search(r"\bmemory\b|\bloaded\b|\bin (?:a|any|which|the) process", ql) and re.search(r"\b(?:code|modules?|dlls?|librar\w+)\b", ql)
        and re.search(r"\b(?:overwritten|replaced|patched|changed|modified|differs?|match(?:es)?)\b", ql))


_LSA = ("security package", "authentication package", "notification package", "password filter", "lsa package", "loaded into lsass", "load into lsass", "runasppl", "lsa protection")


class OfflinePlanner:
    name = "offline-planner"

    def investigate(self, question: str, ev: Evidence) -> Answer:
        plan = self._plan(question, ev)
        calls = [ToolCall(name=n, args=a, result=dispatch(n, a, ev)) for n, a in plan]
        return Answer(question=question, text=self._compose(question, calls),
                      provider=self.name, tool_calls=calls)

    def narrate(self, ev: Evidence) -> str:
        """Deterministic executive brief assembled from the findings (no model)."""
        from .brief import build_brief, render_brief
        return render_brief(build_brief(ev))

    def _plan(self, q: str, ev: Evidence) -> list[tuple[str, dict]]:
        ql = q.lower().replace("-", " ")
        # explicit indicator lookups win
        ip = IP_RE.search(q)
        if ip and ("evidence" in ql or "indicator" in ql or "connect" in ql or "ip" in ql or "c2" in ql):
            return [("find_indicator", {"value": ip.group(0)})]
        fm = FILE_RE.search(q)
        if fm and re.search(r"\b(?:ran|run|execute|executed)\b", ql):
            return [("execution_evidence", {"program": fm.group(0)}), ("find_indicator", {"value": fm.group(0)})]
        if fm and ("evidence" in ql or "indicator" in ql or "file" in ql or "ran" in ql):
            return [("find_indicator", {"value": fm.group(0)})]

        if any(w in ql for w in ("mitre", "att&ck", "technique", "ttp", "tactic", "kill chain")):
            return [("map_attack", {})]
        # v2.9: execution and traffic on servers, and what happened to each source
        if any(w in ql for w in ("denied", "locked source", "locked file", "could not be read", "not collected",
                                 "sources were", "each source", "which sources", "refused")):
            return [("collection_sources", {})]
        if any(w in ql for w in ("volatility", "malfind", "ldrmodules", "netscan")):
            return [("memory_analysis", {})]
        if any(w in ql for w in ("change journal", "usn journal", "usnjrnl", "velociraptor", "file system journal")) or (
                ev.journal and re.search(r"\b(?:deleted|removed|renamed)\b", ql) and re.search(r"\b(?:files?|programs?|tools?|malware|exe|binary|binaries)\b|^what was", ql)
                and not re.search(r"\b(?:shadow|snapshots?|accounts?|users?|logs?|history|tasks?|services?|keys?)\b", ql)):
            return [("file_journal", {})]
        if _has(ql, _LSA):
            return [("lsa_packages", {})]
        if _asks_dumped(ql):
            return [("lsass_dump", {})]
        if _VOLATILE.search(ql):
            return [("volatile_state", {})]
        if _HUNT.search(ql):
            return [("hunt_host", {})]
        if _asks_changed(ql) and (ev.process_memory or not ev.sysmon):
            return [("process_memory", {})] + ([("process_injection", {})] if "hollow" in ql and ev.sysmon else [])
        given = ([("memory_analysis", {})] if ev.memory.get("files") else []) + ([("live_memory", {})] if ev.live_memory else []) + ([("process_memory", {})] if ev.process_memory and "live" not in ql else [])
        if any(w in ql for w in _MEMORY) or (given and re.search(r"\bmemory\b", ql)):
            return given or [("live_memory", {})]
        prog = fm.group(0) if fm else ""
        if any(w in ql for w in ("srum", "bytes sent", "bytes per program", "traffic per program", "how much data",
                                 "sent by each program", "network usage")):
            return [("srum_usage", {"program": prog} if prog else {})]
        if "amcache" in ql and "shimcache" not in ql:
            # always the Amcache tool, so a refused or missing hive is said; an ingested
            # Shimcache/Amcache export (--shimcache) is shown beside it
            return [("amcache_entries", {"contains": prog} if prog else {})] + (
                [("shimcache_entries", {})] if ev.shimcache and not ev.amcache else [])
        if any(w in ql for w in ("did it run", "did they run", "proof of execution", "execution evidence",
                                 "evidence of execution", "present or run", "was executed", "actually run")) or (
                prog and re.search(r"\b(?:did|was|has)\b.*\b(?:run|ran|execute|executed)\b", ql)):
            return [("execution_evidence", {"program": prog} if prog else {})]
        # v2.8: where a finding came from ("record 51213", "EventRecordID 51213", "#51213")
        rm = re.search(r"(?:eventrecordid|record(?:\s+(?:id|number))?)\s*#?\s*(\d+)|#(\d{2,})", ql)
        if rm and any(w in ql for w in ("record", "source", "where", "came from", "reproduce", "original", "#")):
            return [("event_source", {"record_id": int(rm.group(1) or rm.group(2))})]
        if any(w in ql for w in ("kerberoast", "kerberos", "service ticket", "tgt", "4768", "4769", "4771",
                                 "4776", "ntlm validation", "pre auth", "preauth", "rc4", "password spray",
                                 "domain controller auth")):
            return ([("privilege_escalation", {})] if "roast" in ql else []) + [("dc_authentication", {})]
        if any(w in ql for w in ("encrypt", "ransom", "locked files")) and not any(w in ql for w in ("encryption type", "rc4")):
            return [("encryption_activity", {})]
        if any(w in ql for w in ("exfil", "staging", "staged", "data left", "data leave", "stolen data", "data theft",
                                 "steal data", "rclone config", "upload")):
            return [("staging_exfiltration", {}), ("srum_usage", {})]
        if any(w in ql for w in ("toolkit", "attacker tool", "hacking tool", "what tools", "which tools", "dual use",
                                 "adfind", "ip scanner", "anydesk", "megasync", "winscp", "7 zip", "winrar")):
            return [("attacker_toolkit", {})]
        if any(w in ql for w in ("privilege escalation", "escalate", "ntds", "domain database")):
            return [("privilege_escalation", {})]
        if any(w in ql for w in ("dcsync", "dc sync")):
            return [("privilege_escalation", {}), ("directory_changes", {})]
        if any(w in ql for w in ("dcsync", "dc sync", "replication right", "4662", "5136", "group policy",
                                 "gpo", "directory change", "ad object", "active directory change")):
            return [("directory_changes", {})]
        if any(w in ql for w in ("domain admins", "privileged group", "group membership", "added to group",
                                 "admin group", "4728", "4756", "4738", "4724", "password reset")):
            return [("group_changes", {})]
        if any(w in ql for w in ("antivirus", "av detect", "defender detect", "detected by defender",
                                 "quarantin", "threat name", "1116", "1117", "real time protection",
                                 "exclusion")):
            return [("defender_detections", {})]
        if any(w in ql for w in ("inbound rdp", "rdp into", "remote desktop into", "rdp session",
                                 "rdp logon", "1149", "remote desktop session", "terminal services")):
            return [("inbound_rdp", {})]
        if any(w in ql for w in ("file share", "network share", "share access", "5140", "5145",
                                 "files accessed", "files touched", "smb share")):
            return [("share_access", {})]
        if any(w in ql for w in ("powershell engine", "engine start", "hostapplication", "host application",
                                 "windows powershell log", "event 400")):
            return [("powershell_engine", {})]
        # Sysmon-only questions (these go to sysmon.json; the tool reports present=False
        # and a quiet result on a host that did not run Sysmon, which _compose states plainly)
        if any(w in ql for w in ("inject", "injection", "remote thread", "createremotethread",
                                 "process hollow", "hollowing", "herpaderp", "lsass access",
                                 "lsass read", "handle to lsass", "process access")):
            return [("process_injection", {})]
        if any(w in ql for w in ("sideload", "side-load", "side load", "dll load", "image load",
                                 "loaded dll", "search order", "unsigned dll", "unsigned module", "driver load")):
            return [("image_loads", {})]
        if any(w in ql for w in ("dns query", "dns queries", "domain lookup", "query name", "resolved domain")):
            if _sysmon.present(ev):
                return [("dns_queries", {})]
        if "sysmon" in ql:
            return [("sysmon_events", {})]
        if any(w in ql for w in ("local account", "domain account", "local or domain", "t1078",
                                 "auth package", "authentication package", "logon session",
                                 "who logged on", "remote logon", "logon type")):
            return [("logon_sessions", {})]
        if any(w in ql for w in ("coverage", "how far back", "reach back", "window", "complete back",
                                 "capped", "busy host", "enough events", "far enough", "2000")):
            return [("collection_coverage", {})]
        if any(w in ql for w in ("wmi", "subscription", "event consumer", "event filter", "consumerbinding")):
            return [("wmi_persistence", {})]
        if any(w in ql for w in ("process tree", "process chain", "parent process", "spawn", "what spawned")):
            return [("process_tree", {})]
        if any(w in ql for w in ("scheduled task", "schtask", "scheduled")):
            return [("scheduled_tasks", {})]
        if any(w in ql for w in ("explicit credential", "4648", "runas", "lateral", "credentials used",
                                 "used credentials", "pivot", "other machine", "other host")):
            return [("explicit_credentials", {})]
        if any(w in ql for w in ("new service", "7045", "4697", "psexec", "psexesvc", "remote execution")) \
                or ("install" in ql and "service" in ql):
            return [("service_installs", {})]
        if any(w in ql for w in ("account", "new user", "user creat")):
            return [("account_changes", {})]
        if any(w in ql for w in ("persist", "autorun", "run key", "startup", "stay", "reboot", "service")):
            return [("list_autoruns", {})]
        if any(w in ql for w in ("usb", "removable", "thumb", "external device", "exfil")):
            return [("usb_history", {})]
        if any(w in ql for w in ("lolbin", "lolbas", "living off the land", "living-off-the-land",
                                 "signed binary", "certutil", "mshta", "regsvr32", "bitsadmin", "squiblydoo")):
            return [("detect_lolbins", {})]
        if any(w in ql for w in ("decode", "deobfuscat", "obfuscat", "encoded command", "encodedcommand",
                                 "base64", "intent", "what does this command", "fileless")):
            return [("analyze_command_intent", {})]
        if any(w in ql for w in ("lineage", "anomalous parent", "unusual parent", "spawned a shell",
                                 "office spawned", "macro", "parent child", "parent-child")):
            return [("detect_lineage_anomalies", {})]
        if any(w in ql for w in ("timestomp", "time stomp", "backdat", "timestamp manip", "si vs fn",
                                 "altered timestamp")):
            return [("detect_timestomping", {})]
        if any(w in ql for w in ("deleted file", "deleted record", "deleted dropper", "deleted mft",
                                 "recover deleted")):
            if ev.filesystem:
                return [("filesystem_timeline", {})]
        if any(w in ql for w in ("vss", "shadow copy", "shadow cop", "usn", "wevtutil", "defender",
                                 "cover", "anti forensic", "antiforensic", "clear", "wipe", "tamper", "track")):
            return [("detect_antiforensics", {})]
        if any(w in ql for w in ("scriptblock", "script block", "4104", "decoded", "powershell command")):
            return [("powershell_activity", {})]
        if any(w in ql for w in ("prefetch", "run count", "how many times", "times executed")):
            if ev.prefetch:
                return [("prefetch_execution", {})]
        if any(w in ql for w in ("shimcache", "appcompat", "amcache present")):
            if ev.shimcache:
                return [("shimcache_entries", {})]
        if any(w in ql for w in ("mft", "file system", "filesystem", "first write", "first written",
                                 "dropped", "when was", "written to disk", "file timeline")):
            if ev.filesystem:
                return [("filesystem_timeline", {})]
        if any(w in ql for w in ("browser", "download", "chrome", "edge", "firefox", "drive by",
                                 "drive-by", "url visited", "downloaded")):
            if ev.browser:
                return [("browser_history", {})]
        if any(w in ql for w in ("amcache", "shimcache", "program execution", "what ran", "programs")):
            if ev.shimcache:
                return [("shimcache_entries", {})]
            if ev.programs:
                return [("program_execution", {})]
        if any(w in ql for w in ("c2", "command and control", "beacon", "outbound", "network", "connect", "external")):
            # prefer live network artifacts when the host was triaged live
            if ev.network:
                return [("network_connections", {"external_only": True})]
            return [("search_events", {"contains": "203.0.113"})]
        if any(w in ql for w in ("timeline", "sequence", "order", "what happened", "chronolog")):
            return [("timeline", {})]
        if any(w in ql for w in ("process", "executed", "powershell", "malware", "suspicious", "ran")):
            # use live process list if there are no process-creation events
            if not any(e.get("event_id") == 4688 for e in ev.events) and ev.processes:
                return [("running_processes", {})]
            return [("search_events", {"event_id": 4688})]
        # default triage sweep
        return [("list_autoruns", {}), ("search_events", {"event_id": 4688}),
                ("detect_antiforensics", {})]

    def _compose(self, q: str, calls: list[ToolCall]) -> str:
        parts: list[str] = []
        for c in calls:
            r = c.result
            if c.name == "list_autoruns":
                susp = r.get("suspicious", [])
                if susp:
                    lines = "; ".join(f"{s['value']} -> {s['data']}" for s in susp)
                    parts.append(f"Persistence: {r['suspicious_count']} suspicious autorun(s) of "
                                 f"{r['count']} total. Notable: {lines}.")
                else:
                    parts.append(f"Persistence: {r['count']} autorun entries, none obviously malicious.")
            elif c.name == "usb_history":
                if r["count"]:
                    names = "; ".join(i["value_data"] for i in r["items"] if i["value_name"] == "FriendlyName")
                    parts.append(f"Removable storage: {r['count']} USBSTOR record(s). Device(s): {names or 'see registry'}.")
                else:
                    parts.append("Removable storage: no USBSTOR records found.")
            elif c.name == "detect_antiforensics":
                if r["count"]:
                    when = "; ".join(f"{i.get('label','?')} at {i['ts'] or '?'}"
                                     f"{' (event ' + str(i['event_id']) + ')' if i.get('event_id') else ''}"
                                     for i in r["items"])
                    blind = (f" Visibility blind spot: {r['blind_spots'][0]['note']}"
                             if r.get("blind_spots") else "")
                    parts.append(f"Anti-forensics: yes — {when}. {r['note']}{blind}")
                else:
                    parts.append("Anti-forensics: no track-covering activity found.")
            elif c.name == "detect_lolbins":
                if r["count"]:
                    lines = "; ".join(f"{i['binary']} ({i['label']}) [{', '.join(i['techniques'])}]: "
                                      f"{i['command'][:80]}" for i in r["items"][:5])
                    parts.append(f"LOLBin abuse ({r['count']} across {', '.join(r['binaries'])}): {lines}.")
                else:
                    parts.append("LOLBin abuse: none of the abused signed binaries were seen.")
            elif c.name == "analyze_command_intent":
                if r["count"]:
                    lines = "; ".join(
                        (f"[{', '.join(i['intent']) or 'obfuscated'}"
                         f"{' +' + ', '.join(i['obfuscation']) if i['obfuscation'] else ''}] "
                         f"{(i['decoded'] or i['command'])[:90]}") for i in r["items"][:5])
                    parts.append(f"Command intent ({r['count']}, {r['decoded_count']} decoded): {lines}.")
                else:
                    parts.append("Command intent: no obfuscated or high-risk commands detected.")
            elif c.name == "detect_lineage_anomalies":
                if r["count"]:
                    lines = "; ".join(f"{i['reason']} [{', '.join(i['techniques'])}]" for i in r["items"][:5])
                    parts.append(f"Process-lineage anomalies ({r['count']}): {lines}.")
                else:
                    parts.append("Process lineage: no anomalous parent/child relationships found.")
            elif c.name == "detect_timestomping":
                if r["count"]:
                    lines = "; ".join(f"{i['path']} — {'; '.join(i['reasons'])}" for i in r["items"][:5])
                    parts.append(f"Timestomping ({r['count']}): {lines}.")
                else:
                    parts.append("Timestomping: no file with both marks of a rewritten time was found among those with $FILE_NAME times.")
                if r["ordinary"]:
                    parts.append(f"{len(r['ordinary'])} more file(s) have two sets of times that differ in a way that is also ordinary: "
                                 + "; ".join(f"{i['path']} ({i['why']})" for i in r["ordinary"][:5]) + ".")
            elif c.name == "search_events":
                items = r["items"][:6]
                if items:
                    lines = "; ".join(
                        f"{i['ts']} {i['process'] or 'event ' + str(i['event_id'])}"
                        f"{(' ' + i['cmdline']) if i.get('cmdline') else ''}"
                        f"{(' [' + i['detail'] + ']') if i.get('detail') else ''}"
                        for i in items
                    )
                    parts.append(f"Matching events ({r['count']}): {lines}.")
                else:
                    parts.append("No matching events.")
            elif c.name == "timeline":
                lines = " -> ".join(f"{i['ts'][11:16]} {i['process'] or 'evt' + str(i['event_id'])}"
                                    for i in r["items"])
                parts.append(f"Timeline ({r['count']} events): {lines}.")
            elif c.name == "find_indicator":
                parts.append(f"Indicator '{r['indicator']}': {r['registry_hits']} registry hit(s), "
                             f"{r['event_hits']} event hit(s)"
                             + (f", {r['other_hits']} more in {', '.join(r['other_artifacts'])}." if r.get("other_hits") else "."))
            elif c.name == "query_registry":
                parts.append(f"Registry '{r['pattern']}': {r['count']} match(es).")
            elif c.name == "map_attack":
                techs = "; ".join(f"{t['id']} {t['name']} ({'/'.join(t['tactics'])})" for t in r["techniques"])
                parts.append(f"Mapped {r['technique_count']} ATT&CK technique(s) across "
                             f"{r['tactics_covered']} tactic(s){': ' + techs if techs else ''}.")
                if r["ordinary"]:
                    parts.append("Also recorded, and also part of everyday administration, so not counted: "
                                 + "; ".join(f"{o['name']}, {o['count']} time(s) ({o['why']})" for o in r["ordinary"]) + ".")
            elif c.name == "process_tree":
                parts.append(f"Process tree ({r['count']} creations):\n{r['tree']}")
            elif c.name == "scheduled_tasks":
                if r["count"]:
                    lines = "; ".join(i["detail"] for i in r["items"])
                    parts.append(f"Scheduled tasks ({r['count']}): {lines}.")
                else:
                    parts.append("Scheduled tasks: none found.")
            elif c.name == "service_installs":
                if r["count"]:
                    lines = "; ".join(f"{i['ts']} {i['service'] or '?'} -> {i['image'] or '?'}"
                                      f"{' (installed by ' + i['installed_by'] + ')' if i['installed_by'] else ''}"
                                      f"{' [' + i['remote_execution'] + ']' if i['remote_execution'] else ''}"
                                      for i in r["items"][:6])
                    flag = (f" {r['remote_execution_count']} look like remote execution."
                            if r["remote_execution_count"] else "")
                    parts.append(f"Service installs ({r['count']}): {lines}.{flag}")
                else:
                    parts.append("Service installs: none recorded (7045/4697).")
            elif c.name == "explicit_credentials":
                if r["remote_count"]:
                    lines = "; ".join(f"{i['ts']} {i['account'] or '?'} -> {i['target_host'] or i['net_address']}"
                                      f"{' (' + i['target_info'] + ')' if i['target_info'] else ''}"
                                      f" by {i['image'] or i['process'] or '?'}" for i in r["remote"][:6])
                    parts.append(f"Explicit credentials used from this host against other machines "
                                 f"({r['remote_count']}, event 4648): {lines}.")
                elif r["count"]:
                    parts.append(f"Explicit-credential logons (4648): {r['count']}, all local (runas or "
                                 f"scheduled tasks); none against another machine.")
                else:
                    parts.append("Explicit-credential logons (4648): none recorded.")
            elif c.name == "account_changes":
                if r["count"]:
                    lines = "; ".join(f"{i['action']}: {i['detail']}" for i in r["items"])
                    parts.append(f"Account changes ({r['count']}): {lines}.")
                else:
                    parts.append("Account changes: none found.")
            elif c.name == "logon_sessions":
                if r["count"]:
                    lines = "; ".join(
                        f"{i['ts']} {i['domain'] + chr(92) if i['domain'] else ''}{i['account']}"
                        f" (type {i['logon_type']}{', ' + i['auth_package'] if i['auth_package'] else ''})"
                        f" from {i['src_host'] or i['src_ip'] or '?'}"
                        f"{' [' + i['scope'] + ' account]' if i['scope'] else ''}" for i in r["items"][:6])
                    parts.append(f"Remote logons ({r['count']}: {r['domain_count']} domain, "
                                 f"{r['local_count']} local): {lines}.")
                else:
                    parts.append("Remote logons (4624 type 3/10): none recorded.")
            elif c.name == "collection_coverage":
                if not r.get("recorded"):
                    parts.append(f"Collection coverage: {r.get('note', 'not recorded')}.")
                elif r["capped"]:
                    w = r.get("window", {})
                    lines = "; ".join(f"event {i['event_id']} ({i['log']}) complete back to "
                                      f"{i['complete_back_to'] or '?'}" for i in r["capped"][:6])
                    parts.append(f"Collection coverage: a {w.get('days')}-day window, cap "
                                 f"{w.get('max_events')}/event ID. Not fully covered: {lines}. "
                                 f"Everything else was read for the whole window.")
                else:
                    w = r.get("window", {})
                    parts.append(f"Collection coverage: the whole {w.get('days')}-day window was read "
                                 f"for every event ID (cap {w.get('max_events')} not reached).")
            elif c.name == "network_connections":
                if r["count"]:
                    lines = "; ".join(f"{i.get('process') or 'pid ' + str(i.get('pid'))} -> "
                                      f"{i.get('remote','')} ({i.get('state','')})" for i in r["items"][:6])
                    parts.append(f"External network connections ({r['count']}): {lines}.")
                else:
                    parts.append("No external network connections observed.")
            elif c.name == "running_processes":
                if r["count"]:
                    lines = "; ".join(f"{i.get('name','')} (pid {i.get('pid')})"
                                      f"{(' ' + i['cmdline']) if i.get('cmdline') else ''}"
                                      for i in r["items"][:6])
                    parts.append(f"Running processes ({r['count']}): {lines}.")
                else:
                    parts.append("No processes captured.")
            elif c.name == "local_users":
                names = ", ".join(f"{u['name']}{' (admin)' if 'Admin' in (u.get('groups') or '') else ''}"
                                  for u in r["items"])
                parts.append(f"Local users ({r['count']}): {names}.")
            elif c.name == "program_execution":
                lines = "; ".join(f"{i.get('name','')} ({i.get('sha1','')[:12]}…)" for i in r["items"][:6])
                parts.append(f"Program execution ({r['count']}): {lines}.")
            elif c.name == "powershell_activity":
                lines = "; ".join((i.get("detail") or i.get("cmdline") or "")[:90] for i in r["items"][:5])
                parts.append(f"PowerShell activity ({r['count']}): {lines}.")
            elif c.name == "prefetch_execution":
                if r["count"]:
                    lines = "; ".join(f"{i.get('name','')} ({i.get('run_count','?')}x, last {i.get('last_run','')})"
                                      for i in r["items"][:6])
                    extra = f" — {r['suspicious_count']} in user-writable paths" if r["suspicious_count"] else ""
                    parts.append(f"Prefetch execution ({r['count']}{extra}): {lines}.")
                else:
                    parts.append("Prefetch: no execution evidence collected.")
            elif c.name == "shimcache_entries":
                if r["count"]:
                    lines = "; ".join(f"{i.get('path','')}{' (executed)' if i.get('executed') else ''}"
                                      for i in r["items"][:6])
                    extra = f" — {r['suspicious_count']} in user-writable paths" if r["suspicious_count"] else ""
                    parts.append(f"Shimcache/Amcache ({r['count']}{extra}): {lines}.")
                else:
                    parts.append("Shimcache/Amcache: no entries collected.")
            elif c.name == "filesystem_timeline":
                drop = r.get("earliest_drop")
                head = (f"Earliest suspicious file write: {drop.get('path','')} at {drop.get('created','')}. "
                        if drop else "")
                deleted = r.get("deleted_suspicious") or []
                deltxt = (f" Deleted record(s) for suspect file(s): "
                          f"{'; '.join(d.get('path','') for d in deleted[:4])}." if deleted else "")
                lines = "; ".join(f"{i.get('created','')} {i.get('path','')}"
                                  f"{' (deleted)' if i.get('deleted') else ''}" for i in r["items"][:6])
                parts.append(f"{head}File-system timeline ({r['count']}): {lines}.{deltxt}")
            elif c.name == "browser_history":
                if r["download_count"]:
                    dls = "; ".join(f"{d.get('url','')} -> {d.get('target_path','')}"
                                    for d in r["executable_downloads"][:4]) or \
                          "; ".join(d.get("url", "") for d in r["downloads"][:4])
                    parts.append(f"Browser: {r['download_count']} download(s), "
                                 f"{len(r['executable_downloads'])} executable. {dls}.")
                else:
                    parts.append(f"Browser history ({r['count']} record(s)): no downloads observed.")
            elif c.name == "wmi_persistence":
                if r["count"]:
                    lines = "; ".join(f"{w.get('filter_name','?')} -> {w.get('consumer_name','?')} "
                                      f"({w.get('command') or w.get('query','')})" for w in r["items"][:4])
                    parts.append(f"WMI persistence ({r['count']}, {r['command_consumers']} command-line): {lines}.")
                else:
                    parts.append("WMI persistence: no event subscriptions found.")
            elif c.name == "process_injection":
                if not r["present"]:
                    parts.append("Process injection: this host has no Sysmon telemetry, so thread injection "
                                 "and LSASS-handle access cannot be confirmed from the evidence collected "
                                 "(Windows built-in auditing does not record them).")
                elif r["count"]:
                    bits = []
                    if r["remote_threads"]:
                        bits.append("; ".join(f"{i['source_image']} -> {i['target_image']}"
                                              for i in r["remote_threads"][:4]) + " (CreateRemoteThread)")
                    if r["lsass_access"]:
                        bits.append("; ".join(f"{i['source_image']} opened lsass ({i['granted_access']})"
                                              for i in r["lsass_access"][:4]) + " (LSASS read)")
                    if r["tampering"]:
                        bits.append("; ".join(f"{i['image']} ({i['tamper_type']})"
                                              for i in r["tampering"][:4]) + " (tampering)")
                    other = [i for i in r["process_access"] if i["technique"] == "T1055"]
                    if other:
                        bits.append("; ".join(f"{i['source_image']} -> {i['target_image']} ({i['granted_access']})"
                                              for i in other[:4]) + " (injection handle)")
                    parts.append(f"Process injection ({r['count']} Sysmon finding(s)): " + ". ".join(bits) + ".")
                else:
                    parts.append("Process injection: Sysmon ran here and recorded no remote-thread, "
                                 "LSASS-handle or process-tampering events.")
            elif c.name == "image_loads":
                if not r["present"]:
                    parts.append("DLL/image loads: no Sysmon on this host, so module loads (and side-loading) "
                                 "are not in the evidence collected.")
                elif r["sideload_count"] or r["drivers"]:
                    s = "; ".join(f"{i['image_loaded']} into {i['image']} — {'; '.join(i['reasons'])}"
                                  for i in r["sideloads"][:4])
                    d = ("; unsigned driver(s): " + "; ".join(i["image_loaded"] for i in r["drivers"][:4])) if r["drivers"] else ""
                    parts.append(f"Image loads ({r['count']}): {r['sideload_count']} side-loading tell(s): {s}{d}.")
                else:
                    parts.append(f"Image loads ({r['count']}): no side-loading or unsigned-driver tells.")
            elif c.name == "dns_queries":
                if not r["present"]:
                    parts.append("DNS queries: no Sysmon on this host (event 22 is the per-process DNS source).")
                elif r["flagged"]:
                    lines = "; ".join(f"{i['image']} -> {i['query_name']} ({i['query_results']})"
                                      for i in r["flagged"][:6])
                    parts.append(f"DNS queries ({r['count']}, {len(r['flagged'])} flagged): {lines}.")
                else:
                    parts.append(f"DNS queries ({r['count']}): none tied to a suspicious process or external result.")
            elif c.name == "sysmon_network":
                if not r["present"]:
                    parts.append("Per-process network (Sysmon 3): not collected — no Sysmon on this host.")
                elif r["flagged"]:
                    lines = "; ".join(f"{i['image']} -> {i['dest_ip']}:{i['dest_port']}" for i in r["flagged"][:6])
                    parts.append(f"Per-process outbound ({r['count']}, {len(r['flagged'])} flagged): {lines}.")
                else:
                    parts.append(f"Per-process outbound ({r['count']}): none by a process seen from a user-writable path.")
            elif c.name == "sysmon_events":
                if not r["present"]:
                    parts.append("Sysmon: not deployed on this host (sysmon.json is empty), so image loads, "
                                 "injection and per-process DNS/network were not collected.")
                else:
                    by = ", ".join(f"{k}:{v}" for k, v in r["by_event_id"].items())
                    parts.append(f"Sysmon: deployed; {r['total']} event(s) collected (by ID: {by}).")
            elif c.name in _V28_COMPOSE:
                parts.append(_V28_COMPOSE[c.name](r))
        return " ".join(parts) if parts else "No tools produced a result."


# --------------------------------------------------------------------------
# v2.8 tools: one plain sentence or two per tool, every item with its record
# --------------------------------------------------------------------------
def _cite(i: dict) -> str:
    return f" [{i['ref']}]" if i.get("ref") else ""


def _say_event_source(r: dict) -> str:
    if not r.get("count"):
        return r.get("note", "No collected event carries that record number.") + "."
    lines = []
    for i in r["items"]:
        sha = f", SHA-256 {i['source_sha256']}" if i.get("source_sha256") else ""
        lines.append(f"{i['channel']} record {i['record_id']} (event {i['event_id']} at {i['ts']}: "
                     f"{i['detail']}) is {i['source']}{sha}. To see it again: {i['reproduce']}")
    return "Source: " + "; ".join(lines) + (f" Note: {r['note']}." if r.get("note") else "")


def _say_defender(r: dict) -> str:
    out = []
    if r["count"]:
        out.append(f"Microsoft Defender: {r['count']} detection event(s): " + "; ".join(
            f"{i['threat'] or 'an unnamed threat'} in {i['path'] or '?'} at {i['ts']}"
            + (f", action {i['action']}" if i.get("action") else "") + _cite(i) for i in r["items"][:8]) + ".")
    if r["protection_off"]:
        first = r["protection_off"][0]
        out.append(f"Real-time protection was turned off {len(r['protection_off'])} time(s), first at "
                   f"{first['ts']}{_cite(first)}.")
    if r["exclusions"]:
        out.append("Exclusions added: " + "; ".join(
            f"{x['setting']} at {x['ts']}{_cite(x)}" for x in r["exclusions"][:8]) + ".")
    if not out:
        out.append("Microsoft Defender: no detections, protection changes or exclusions recorded."
                   if r["state"] == "read" else f"Microsoft Defender: {r['note']}.")
    return " ".join(out)


def _say_inbound_rdp(r: dict) -> str:
    if not r["count"]:
        return f"Inbound Remote Desktop: {r['note']}."
    return (f"Inbound Remote Desktop: {r['count']} event(s) from {', '.join(r['sources']) or 'unrecorded sources'}"
            f" as {', '.join(r['accounts']) or 'unrecorded accounts'}: " + "; ".join(
                f"{i['kind']} {i['account']} from {i['from'] or '?'} at {i['ts']}{_cite(i)}"
                for i in r["items"][:10]) + ".")


def _say_groups(r: dict) -> str:
    out = []
    if r["privileged_adds"]:
        out.append("Privileged group adds: " + "; ".join(
            f"{a['member']} added to {a['group']} ({a['basis']}) by {a['by'] or '?'} at {a['ts']}{_cite(a)}"
            for a in r["privileged_adds"][:8]) + ".")
    other = [a for a in r["group_adds"] if not a["privileged"]]
    if other:
        out.append(f"{len(other)} other group add(s): " + "; ".join(
            f"{a['member']} to {a['group']} at {a['ts']}{_cite(a)}" for a in other[:6]) + ".")
    if r["password_resets"]:
        out.append("Password resets by another account: " + "; ".join(
            f"{p['account']} by {p['by'] or '?'} at {p['ts']}{_cite(p)}" for p in r["password_resets"][:6]) + ".")
    if r["account_changes"]:
        out.append(f"{len(r['account_changes'])} account change(s): " + "; ".join(
            f"{c['account']} ({c['changed'] or 'no attribute recorded'}) at {c['ts']}{_cite(c)}"
            for c in r["account_changes"][:6]) + ".")
    return " ".join(out) or "No group adds, account changes or password resets recorded."


def _say_dc_auth(r: dict) -> str:
    if not r["count"]:
        return f"Domain authentication: {r['note']}."
    out = [f"Domain authentication: {r['count']} event(s) across {len(r['accounts'])} account(s)."]
    if r["rc4_service_tickets"]:
        out.append(f"{len(r['rc4_service_tickets'])} RC4-encrypted service ticket(s): " + "; ".join(
            f"{x['account']} for {x['service']} from {x['from'] or '?'} at {x['ts']}{_cite(x)}"
            for x in r["rc4_service_tickets"][:8]) + ".")
    if r["failures"]:
        out.append(f"{len(r['failures'])} failure(s): " + "; ".join(
            f"{f['account']}: {f['meaning']} ({f['status']}) from {f['from'] or '?'} at {f['ts']}{_cite(f)}"
            for f in r["failures"][:8]) + ".")
    return " ".join(out)


def _say_directory(r: dict) -> str:
    if not r["count"]:
        return f"Active Directory: {r['note']}."
    out = []
    if r["replication_requests"]:
        out.append("Directory replication rights requested: " + "; ".join(
            f"{a['account']} asked for {', '.join(a['replication_rights'])} at {a['ts']}{_cite(a)}"
            for a in r["replication_requests"][:8]) + ".")
    if r["gpo_changes"]:
        out.append("Group Policy objects changed: " + "; ".join(
            f"{m['object']} ({m['change']}) by {m['by'] or '?'} at {m['ts']}{_cite(m)}"
            for m in r["gpo_changes"][:6]) + ".")
    rest = len(r["object_access"]) - len(r["replication_requests"]) + len(r["modifications"]) - len(r["gpo_changes"])
    if rest > 0:
        out.append(f"{rest} other directory access or change event(s).")
    return " ".join(out)


def _say_shares(r: dict) -> str:
    if not r["count"]:
        return f"Share access: {r['note']}."
    return "Share access: " + "; ".join(
        f"{i['account']} from {i['from'] or '?'} on {i['share']}: {i['total']} access(es)"
        + (f", {i['file_count']} distinct file(s)" if i["file_count"] else "")
        + (f" ({i['counted_past_cap']} counted past the cap)" if i["counted_past_cap"] else "")
        + (f" [{i['refs'][0]}]" if i["refs"] else "") for i in r["items"][:8]) + "."


def _say_ps_engine(r: dict) -> str:
    if r["notable"]:
        return "PowerShell engine starts with hidden or encoded launches: " + "; ".join(
            f"{i['command'][:160]} at {i['ts']}"
            + (f" (flags: {', '.join(i['flags'])})" if i["flags"] else "")
            + (f" decoded: {i['decoded'][:120]}" if i["decoded"] else "") + _cite(i)
            for i in r["notable"][:6]) + "."
    if r["count"]:
        return f"PowerShell engine starts: {r['count']}, none hidden or encoded."
    return ("No PowerShell engine starts recorded" +
            ("" if r["state"] == "read" else " (the Windows PowerShell log " + {
                "absent": "is not on this host", "denied": "was refused to the collector", "locked": "was locked",
                "failed": "could not be read",
                "partial": "was read only in part"}.get(r["state"], "was not collected") + ")") + ".")


def size_text(n) -> str:
    """Bytes as a reader sees them, with the exact figure: '4.2 GB (4,215,000,000 bytes)'."""
    n = int(n or 0)
    for unit, step in (("TB", 10**12), ("GB", 10**9), ("MB", 10**6), ("KB", 10**3)):
        if n >= step:
            return f"{n / step:.1f} {unit} ({n:,} bytes)"
    return f"{n:,} bytes"


def _say_amcache(r: dict) -> str:
    if not r["count"]:
        return "Amcache: " + (r["note"] or "no entry matches.")
    show = (r["unsigned_drivers"] + r["suspicious"] + r["items"])[:8]
    seen, lines = set(), []
    for i in show:
        if i["key"] in seen:
            continue
        seen.add(i["key"])
        lines.append(f"{i['path']} (recorded {i['recorded'] or 'at an unknown time'}"
                     + (f", SHA-1 {i['sha1']}" if i["sha1"] else "")
                     + (", unsigned driver" if i["signed"] == "no" else "") + ")")
    return (f"Amcache lists {r['count']} program(s) and driver(s) on this host: " + "; ".join(lines)
            + f". What it proves: {r['proves']}." + (f" {r['note']}" if r["note"] else ""))


def _say_srum(r: dict) -> str:
    out = []
    if r["count"]:
        c = r["covers"]
        out.append(f"SRUM network use, {c['network_from']} to {c['network_to']}: " + "; ".join(
            f"{i['program']} as {i['account'] or 'an unknown account'} sent {size_text(i['bytes_sent'])} and "
            f"received {size_text(i['bytes_received'])} between {i['first']} and {i['last']}"
            for i in r["items"][:6]) + f". {r['limits']}")
    elif r["about"].get("network_table") and r["covers"]["network_from"]:
        out.append("SRUM recorded no network use for that program or period.")
    if r["ran_count"] and not r["count"]:
        out.append(f"SRUM measured {r['ran_count']} program and account pair(s) running, "
                   f"{r['covers']['resource_from']} to {r['covers']['resource_to']}: "
                   + ", ".join(list(dict.fromkeys(i["program"] for i in r["ran"]))[:10]) + ".")
    if r["note"]:
        out.append(r["note"])
    return " ".join(out) or "SRUM: nothing recorded."


def _say_execution(r: dict) -> str:
    out = []
    for i in r["items"][:6]:
        ev = "; ".join(f"{e['source']} {e['ts'] or 'no time'} ({e['proves'].split(':')[0]})" for e in i["evidence"][:4])
        out.append(f"{i['path'] or i['program']}: {i['statement']} [{ev}]")
    head = (f"Execution evidence: {r['ran_count']} program(s) ran and {r['present_only_count']} are only shown "
            "to be present. " if r["count"] else "No collected source names that program. ")
    tail = " ".join(["Limits: " + " ".join(r["blind_spots"])] if r["blind_spots"] else [])
    return (head + (". ".join(out) + ". " if out else "") + tail).strip()


def _say_items(r: dict) -> list[str]:
    out = []
    for i in r["findings"][:8]:
        out.append(f"Finding, {i['ts']}: {i['statement']}. {i['caveat']} Evidence: {i['evidence'][0]}."
                   + (f" Also relied on: {i['support'][0]}." if i["support"] else ""))
    for i in r["leads"][:6]:
        out.append(f"Lead only, {i['ts']}: {i['statement']}. {i['caveat']} It still needs: {'; '.join(i['needs'])}. "
                   f"Evidence: {i['evidence'][0]}.")
    return out


def _say_privesc(r: dict) -> str:
    out = _say_items(r)
    if not out:
        out.append("No admin-group add, DCSync, NTDS copy or Kerberoasting was found"
                   + (", but not everything that would show it could be checked." if r["limits"] else "."))
    if r["limits"]:
        out.append("Limits: " + "; ".join(r["limits"]) + ".")
    return " ".join(out)


def _say_toolkit(r: dict) -> str:
    if not r["count"]:
        return "None of the usual attacker tools was found by name, path or command line. " + r["note"]
    out = []
    for i in r["items"][:12]:
        bits = [f"{i['tool']} ({i['path'] or i['file']}) was {'run' if i['ran'] else 'present, with nothing to show that it ran'}"]
        if i["first"]:
            bits.append(f"first seen {i['first']}")
        if i["notes"]:
            bits.append("; ".join(i["notes"]))
        if i["sha1"] or i["sha256"]:
            bits.append(f"SHA-256 {i['sha256']}" if i["sha256"] else f"SHA-1 {i['sha1']}")
        out.append(", ".join(bits))
    return ". ".join(out) + f". {r['dual_use']} {r['note']}".rstrip()


def _say_memory(r: dict) -> str:
    if not r["present"]:
        return r["note"]
    out = [r["same_host"]["text"]] + [
        f"{'Finding' if i['level'] == 'finding' else 'Lead only'}: {i['statement']} Evidence: {'; '.join(i['evidence'][:3])}."
        + (f" Also relied on: {'; '.join(i['support'][:3])}." if i["support"] else "") + f" {i['caveat']}"
        + (f" It still needs: {'; '.join(i['needs'])}." if i["needs"] else "") for i in r["items"][:12]]
    rest = r["items"][12:]
    if rest:
        more = sum(i["level"] == "finding" for i in rest)
        out.append(f"Not shown here: {more} more finding(s) and {len(rest) - more} more lead(s).")
    if r["quiet"]:
        out.append(r["quiet"])
    if r["connections"]:
        out.append(f"{len(r['connections'])} connection(s) to outside addresses in memory: " + "; ".join(
            f"{c['process']} ({c['pid']}) to {c['remote']} {c['state']}{'' if c['in_package'] else ', not in the live list'} [{c['source']}]"
            for c in r["connections"][:15]) + ".")
    out += [r["note"]] if r["note"] else []
    out.append("Files: " + "; ".join(f"{f['name']} SHA-256 {f['sha256']}" for f in r["files"]) + ".")
    return " ".join(out + ["What this cannot show: " + " ".join(r["limits"])])


def _say_live_memory(r: dict) -> str:
    if not r["present"]:
        return r["note"]
    out = []
    for i in r["items"][:12]:
        out.append(("Finding" if i["level"] == "finding" else "Lead only") + f"{' on ' + i['host'] if i.get('host') else ''}: {i['statement']} "
                   f"Evidence: {'; '.join(i['evidence'][:3])}." + (f" Also relied on: {'; '.join(i['support'][:3])}." if i["support"] else "")
                   + (f" {i['caveat']}" if i["caveat"] else "")
                   + (f" The same program shows the same on {', '.join(i['also_on'])}." if i.get("also_on") else "")
                   + (f" It still needs: {'; '.join(i['needs'])}." if i["needs"] else ""))
    rest = r["items"][12:]
    if rest:
        more = sum(i["level"] == "finding" for i in rest)
        out.append(f"Not shown here: {more} more finding(s) and {len(rest) - more} more lead(s).")
    if r["engines"]:
        out.append("Executable memory in programs with an engine that compiles code, where it is usual, so it was not judged (a program that does not "
                   "belong on this list is worth a look): "
                   + "; ".join(f"{e['process']}{' on ' + e['host'] if e.get('host') else ''} ({e['engine']})" for e in r["engines"][:15])
                   + (f"; and {len(r['engines']) - 15} more" if len(r["engines"]) > 15 else "") + ".")
    return " ".join([x for x in out + [r["quiet"], r["note"]] if x] + ["What this cannot show: " + " ".join(r["limits"])])


_DUMP_Q = re.compile(r"\blsass\b.{0,60}\b(?:dump\w*|read|opened|stolen|protected)\b|\b(?:dump\w*|read|open\w*|protected)\b.{0,60}\blsass\b|\bcredentials?\b.{0,30}\b(?:dump\w*|stolen|theft|harvest\w*)\b"
                     r"|\b(?:dump\w*|stole|steal\w*)\b.{0,30}\b(?:credentials?|passwords?)\b|\baccounts?\b.{0,30}\bat risk\b|\bpasswords?\b.{0,30}\breset\b")


# what a reboot erases: hidden processes, loaded drivers, programs without a file, open pipes and sessions
_MACHINES = r"\b(?:hosts?|machines?|computers?|servers?|systems?)\b"
_BLOCK = re.compile(r"\bblock[ -]?lists?\b|\b(?:what|which|should|can|could|must)\b.{0,40}\b(?:we|i|soc|they|to)\b.{0,12}(?<!script )\bblock\b(?! (?:by|on|logging)\b)|\b(?:should|must|can|to) be blocked\b|\b(?:indicators?|address\w*|ips?|domains?|hash\w*|iocs?)\b.{0,20}\bto block\b")
_CONTAIN = re.compile(r"\bcontainment\b|\b(?:we|to|i|you|be) contain(?:ed)?(?: (?:it|this|the (?:incident|attack\w*|breach|intrusion|ransomware)|this \w+))? ?(?:\?|$|now\b|first\b)|\b(?:to|we|how)\b.{0,12}\b(?:evict|eradicate)\b|\bget (?:him|them|the attackers?) out\b|\bwhat (?:should|do|must) we do(?: (?:now|next|first|about (?:it|this)))* ?(?:\?|$)")
_TARGETS = re.compile(rf"{_MACHINES}(?!.{{0,40}}\b(?:attacker|intruder|they|he|she)\b).{{0,40}}\b(?:collect(?:ed)?|check(?:ed)?|triaged?|look(?:ed)? at|investigated?|examined?)\b.{{0,20}}\bnext\b|\bnext\b.{{0,20}}{_MACHINES}.{{0,30}}\b(?:collect|check|triage)|"
                      rf"{_MACHINES}(?!.{{0,40}}\b(?:logs?|events?|sysmon|memory|srum|prefetch|journal|registry)\b).{{0,40}}(?:\bwithout a package|(?:\bnot|\bnever|n't)(?: yet)?(?: been)?(?: yet)? collected|\b(?:have|has) no package|\bneeds? (?:to be collected|collecting)|\bmissing from (?:the|this) case)|\bcollect(?:ion)? targets?\b|\bwhat (?:should|do) (?:i|we) collect next")
_VOLATILE = re.compile(r"\bhidden (?:process|thread|driver)|\brootkits?\b|\bloaded drivers?\b|\bdrivers? (?:is|are|was|were) loaded\b|\breboot\b.{0,40}\b(?:erase|lose|lost|gone|destroy)|\b(?:erase|lose|lost|gone)\b.{0,40}\breboot|\bvolatile\b"
                       r"|\brunning\b.{0,40}\b(?:without|no longer has|deleted)\b.{0,20}\b(?:file|disk)|\bnamed pipes?\b.{0,20}\bopen|\bopen (?:named )?pipes?\b|\budp (?:ports?|endpoints?)\b|\b(?:arp|neighbou?rs?) (?:table|cache|list)\b|\bopen (?:shared )?files? on (?:the|a|this) shares?")


# hunting without an indicator: rhythm, volume, spread, one-off commands
_HUNT = re.compile(r"\bbeacon|\b(?:steady|regular|fixed|even) (?:interval|rhythm|schedule)|\bcall\w* home\b|\bphon\w* home\b|\bwithout (?:an? |any )?(?:indicators?|iocs?|intel)\b|\banomaly detection\b|\banomalies\b|\b(?:unusual|abnormal|odd) (?:amount|traffic|transfer|volume|commands?|timing|behaviou?r)"
                   r"|\bcommands? (?:seen|run|ran|used) (?:only )?once\b|\bmany hosts (?:in|within) (?:an|one) hour\b|\bstands? out\b.{0,30}\b(?:history|peers|timing|traffic|numbers)")


def _asks_dumped(ql: str) -> bool:
    return bool(_DUMP_Q.search(ql)) and "handle" not in ql and "access" not in ql


def _say_lsass(r: dict) -> str:
    out = [f"{r['answer'][0].upper()}{r['answer'][1:]}. {r['text']}"]
    for i in r["items"][:12]:
        out.append(f"{'Finding' if i['level'] == 'finding' else 'Lead only'}: {i['statement']} Evidence: {'; '.join(i['evidence'][:4])}. {i['caveat']}" + (f" It still needs: {'; '.join(i['needs'])}." if i["needs"] else ""))
    if len(r["items"]) > 12:
        out.append(f"Not shown here: {len(r['items']) - 12} more.")
    if r["accounts_at_risk"]:
        out.append(f"Accounts whose credentials LSASS may have held then, " + ("to reset" if r["reset"] else "to check, and to reset if the program that opened LSASS does not belong here") + f" ({len(r['accounts_at_risk'])}): " + "; ".join(f"{a['account']} ({', '.join(a['how'])})" for a in r["accounts_at_risk"][:20]) + ".")
    return " ".join(out + [r["note"]] + (["How LSASS was protected: " + " ".join(r["protection"])] if r["protection"] else []) + ["What this cannot show: " + " ".join(r["limits"])])


def _say_hunt(r: dict) -> str:
    if r.get("error"):
        return r["error"]
    out = [f"Lead only: {i['statement']} Evidence: {'; '.join(i['evidence'][:2])}. {i['caveat']}" for i in r["items"][:12]]
    if (s := r.get("servers") or {}).get("present"):
        theirs = [f"On {', '.join(g['hosts'])} ({g['group']})" for g in s["groups"]]
        theirs = " ".join([f"{'; '.join(theirs)}: {s['count']} lead(s)."] + [f"Lead only: {i['statement']} Evidence: {'; '.join(i['evidence'][:2])}. {i['caveat']}" for i in s["items"][:12]] + [x for x in (s["quiet"], *s["notes"]) if x])
        if not r["reach"]:
            return theirs
        out.append(theirs)
    if r["count"] > 12:
        out.append(f"Not shown here: {r['count'] - 12} more lead(s), later in reading order.")
    return " ".join([x for x in out + [r["quiet"], r["note"]] if x] + ["What each host could show: " + " ".join(x["text"] for x in r["reach"])] + ["What this cannot show: " + " ".join(r["limits"])])


def _say_targets(r: dict) -> str:
    out = [f"{n}. {t['target']}{' (' + ', '.join(t['addresses']) + ')' if t['addresses'] and not t['is_address'] else ''}: {t['why']}. {t['records'][0]['text']} [{t['records'][0]['evidence']}, {t['records'][0]['package']}]" + (f" {t['count'] - 1} more record(s) name it." if t["count"] > 1 else "") for n, t in enumerate(r["items"][:15], 1)]
    if out:
        out.insert(0, f"{r['count']} machine(s) are named in the records and have no package. Collect them in this order:")
    if r["count"] > 15:
        out.append(f"Not shown here: {r['count'] - 15} more, later in the order.")
    if r.get("servers"):
        out.append("Reached over SSH only, so most likely Linux servers: " + ", ".join(f"{t['target']} ({t['records'][0]['evidence']})" for t in r["servers"][:10]) + (" and more." if len(r["servers"]) > 10 else "."))
    if r["outside"]:
        out.append("Addresses outside the network, not targets: " + ", ".join(o["address"] for o in r["outside"][:10]) + (" and more." if len(r["outside"]) > 10 else "."))
    if r["unusable"]:
        out.append(f"{len(r['unusable'])} written name(s) are no valid machine name and were left out of the list.")
    return " ".join(out + [x for x in (r["quiet"], r["note"]) if x] + ["What this cannot show: " + " ".join(r["limits"])])


def _say_name_records(r: dict) -> str:
    out = [f"{x['server']}: {x['ip']} {x['what']} to {x['name'] or 'a machine without a name'} ({x['mac'] or 'no MAC'}) at {x['ts'] or x['date'] + ' ' + x['clock'] + ' as written'} [{x['file']} line {x['line']}, {x['package']}]." for x in r["leases"][-10:]]
    out += [f"{x['server']}: {x['client']} asked for {x['name']}, {x['count']} time(s), first {x['first'] or x['written'] + ' as written'} [{x['file']} line {x['line']}, {x['package']}]." for x in r["asked"][:10]]
    if r["lease_count"] > 10 or r["asked_count"] > 10:
        out.append(f"In all: {r['lease_count']} lease record(s) and {r['asked_count']} client and name pair(s).")
    if not out and r["servers"]:
        out.append(f"The DHCP and DNS server logs of {', '.join(r['servers'])} hold no record of {r['address'] or r['name']}.")
    return " ".join(out + r["notes"] + ["What this cannot show: " + " ".join(r["limits"])])


def _say_volatile(r: dict) -> str:
    said = _say_live_memory(r)
    if not r["present"]:
        return said
    facts = [f"{len(r[k])} {w}" for k, w in (("udp", "UDP endpoints"), ("neighbors", "addresses on the local network"), ("pipes", "named pipes"), ("smb_sessions", "file-share sessions"), ("smb_open_files", "files opened over the network"), ("logon_sessions", "logon sessions")) if r[k]]
    who = sorted({f"{s.get('user')} from {s.get('client')}" for s in r["smb_sessions"]})
    return said + (f" Also recorded: {', '.join(facts)}, and {r['drivers_loaded']} loaded drivers." if facts else "") + (f" File-share sessions: {'; '.join(who[:10])}." if who else "")


def _say_lsa(r: dict) -> str:
    if not r["present"]:
        return r["note"]
    out = [f"Lead only: {i['statement']} Evidence: {'; '.join(i['evidence'])}. {i['caveat']} It still needs: {'; '.join(i['needs'])}." for i in r["items"][:12]]
    if len(r["items"]) > 12:
        out.append(f"Not shown here: {len(r['items']) - 12} more lead(s).")
    out.append(f"{len(r['packages'])} packages are named: " + ", ".join(dict.fromkeys(str(p["name"]) for p in r["packages"])) + ".")
    return " ".join([x for x in out + [r["quiet"], r["note"]] if x] + ["What this cannot show: " + " ".join(r["limits"])])


def _say_journal(r: dict) -> str:
    if not r["present"]:
        return r["note"]
    out = [r["note"]]
    for key, words in (("deletions", "Deleted programs and archives from places users can write, and event logs"), ("renames", "Renamed programs there"),
                       ("creations", "New programs there")):
        rows = r[key]
        if rows:
            out.append(f"{words} ({len(rows)}): " + "; ".join(f"{x['ts']} {x['path']}{' -> ' + x['new_path'] if x.get('new_path') else ''} [{x['source']}]" for x in rows[:10])
                       + (f"; and {len(rows) - 10} more" if len(rows) > 10 else "") + ".")
    gone = [x for x in r["mft_rows"] if x["deleted"]]
    if gone:
        out.append(f"Deleted at an unknown time, with an $MFT record left ({len(gone)}): " + "; ".join(f"{x['path']}, created {x['created'] or 'at an unknown time'} [{x['source']}]" for x in gone[:10]) + ".")
    big = [a for a in r["appended"] if a["count"] >= 100 and a["extension"] != "*"]
    if big:
        out.append("Extensions that many documents got: " + "; ".join(f".{a['extension']}, {a['count']:,} files in {a['folders']:,} folders, {a['first_modified']} to {a['last_modified']}" for a in big[:5]) + ".")
    out.append("These are records of what happened to files. Installers and updaters also create, rename and delete programs in such places.")
    return " ".join(out + ["What this cannot show: " + " ".join(r["limits"])] + ([f"SHA-256 of {r['file']['file']}: {r['file']['sha256']}."] if r["file"].get("sha256") else []))


def _say_exfil(r: dict) -> str:
    out = _say_items(r)
    if not out:
        out.append("No transfer or archive command, and no large transfer by a known tool, is in what was collected.")
    if r["archives"]:
        out.append(f"{r['archive_count']} archive(s) of 10 MiB or more on disk; the largest: " + "; ".join(
            f"{a['path']} ({size_text(a['size'])}, created {a['created']})" for a in r["archives"][:5]) + ".")
    if r["remotes"]:
        out.append("Transfer tools were pointed at: " + "; ".join(
            f"{s['tool']} '{s['name']}'" + (f", {s['type']}" if s["type"] else "") + (f", {s['host']}" if s["host"] else "")
            + (f", as {s['user']}" if s["user"] else "")
            + (" (a stored secret was present; its value was not collected)" if s["secrets_present"] else "")
            for s in r["remotes"][:10]) + ".")
    for g in r["logs"][:4]:
        if g["lines"]:
            out.append(f"{g['tool']} log {g['path']}, last matching line: {g['lines'][-1]}")
    if r["sent"]:
        out.append("SRUM: " + "; ".join(f"{u['program']} sent {size_text(u['bytes_sent'])} as {u['account'] or 'an unknown account'}, "
                                        f"{u['first']} to {u['last']}" for u in r["sent"][:5]) + f". {r['srum_limits']}")
    out.append("Limits: " + "; ".join(x.rstrip(".") for x in r["limits"]) + ".")
    return " ".join(out)


def _say_encryption(r: dict) -> str:
    out = _say_items(r)
    if not out:
        out.append("No group of files that gained the same extension was found"
                   + (f" in {r['scan']['files']:,} files." if r["scan"].get("files") else "."))
    for i in r["findings"][:2]:
        for n in i["notes"][:1]:
            if n["text"]:
                out.append(f"The note {n['name']} (SHA-256 {n['sha256']}) begins: \"{' '.join(n['text'].split())[:300]}\"")
    out.append("Limits: " + "; ".join(x.rstrip(".") for x in r["limits"]) + ".")
    return " ".join(out)


def _say_sources(r: dict) -> str:
    if not r["recorded"]:
        return f"Collection sources: {r['note']}."
    good = sum(i.get("state") == "read" for i in r["items"])
    out = [f"{good} of {r['count']} sources were read in full."]
    if r["notes"]:
        out.append("Not fully covered: " + " ".join(r["notes"]))
    if r["off"]:
        out.append("Off on this host: " + "; ".join(f"{i['source']} ({i['detail']})" for i in r["off"]) + ".")
    if r["skipped"]:
        out.append("Skipped by this run's settings: " + ", ".join(sorted({i["source"] for i in r["skipped"]})) + ".")
    if not r["notes"]:
        out.append("No source was refused or locked.")
    return " ".join(out)


_V28_COMPOSE = {"event_source": _say_event_source, "defender_detections": _say_defender,
                "inbound_rdp": _say_inbound_rdp, "group_changes": _say_groups,
                "dc_authentication": _say_dc_auth, "directory_changes": _say_directory,
                "share_access": _say_shares, "powershell_engine": _say_ps_engine,
                "amcache_entries": _say_amcache, "srum_usage": _say_srum,
                "privilege_escalation": _say_privesc, "attacker_toolkit": _say_toolkit,
                "staging_exfiltration": _say_exfil, "encryption_activity": _say_encryption,
                "execution_evidence": _say_execution, "memory_analysis": _say_memory, "live_memory": _say_live_memory, "process_memory": _say_live_memory,
                "lsa_packages": _say_lsa, "lsass_dump": _say_lsass, "volatile_state": _say_volatile, "hunt_host": _say_hunt, "file_journal": _say_journal, "collection_sources": _say_sources}


# --------------------------------------------------------------------------
# Offline deterministic planner for a whole CASE (several hosts)
# --------------------------------------------------------------------------
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")

_LATERAL = ("lateral", "pivot", "move", "moved", "movement", "spread", "path", "hop",
            "logon", "logged on", "log on", "logged in", "log in", "brute", "spray",
            "failed", "propagat", "jump", "get from", "got from", "reach", "connected",
            "psexec", "winrm", "remoting", "rdp", "remote desktop", "smb", "wmi", "method",
            "explicit credential", "credentials", "4648", "lead")
_CLOCK = ("clock", "skew", "time offset", "drift", "time zone", "timezone", "ntp", "in sync",
          "out of sync", "time source")
_SHARED = ("shared", "share", "in common", "common", "link", "tie", "tied", "related",
           "same c2", "same hash", "connected")
_TIMELINE = ("timeline", "sequence", "chronolog", "order of events", "when did", "what time")
_ENTRY = ("entry", "patient zero", "first host", "first compromised", "initial access",
          "get in", "got in", "began", "start")
_OVERVIEW = ("root cause", "summary", "summar", "overview", "what happened", "campaign",
             "scope", "how bad")
_ATTACK = ("mitre", "att&ck", "technique", "ttp", "tactic", "kill chain")
_COVERAGE = ("coverage", "how far back", "reach back", "far enough", "complete back",
             "window", "capped", "busy host", "enough events", "collected that far")
_SYSMON = ("sysmon", "inject", "injection", "remote thread", "hollow", "sideload", "side-load",
           "side load", "dll load", "image load", "unsigned dll", "unsigned module", "lsass access",
           "process access", "process tampering")
_RARE = ("rare", "frequency", "stacking", "least common", "outlier hunt")
# words other questions use too: they mean stacking only beside something that can be stacked
_ODD = ("unusual", "uncommon", "outlier", "stack", "odd one out", "only on one", "only one host", "one host has", "different")
_STACKED = ("service", "driver", "task", "autorun", "process", "program", "software")
_SWEEP = ("sweep", "hunt", "hunt the fleet", "fleet", "everywhere else", "anywhere else",
          "where else do the indicators", "spread the indicators", "which hosts have the indicators",
          "run the indicators", "corroborat", "correlat")


def _has(text: str, words) -> bool:
    """True if any keyword starts a word in text ("tie" matches "tied", not "patient")."""
    return any(re.search(rf"(?<![a-z0-9]){re.escape(w.strip())}", text) for w in words)


class CaseOfflinePlanner:
    """Deterministic planner for questions across every host in a case.

    Same contract as OfflinePlanner: keyword intent picks case tools, the answer is
    composed only from what they return, and every call is kept as provenance. No
    model, no network.
    """

    name = "offline-planner"

    def investigate(self, question: str, case) -> Answer:
        from .case_tools import case_dispatch
        plan = self._plan(question, case)
        calls = [ToolCall(name=n, args=a, result=case_dispatch(n, a, case)) for n, a in plan]
        return Answer(question=question, text=self._compose(calls),
                      provider=self.name, tool_calls=calls)

    @staticmethod
    def _indicator(q: str, case) -> str | None:
        for rx in (IP_RE, HASH_RE, FILE_RE):
            m = rx.search(q)
            if m:
                return m.group(0)
        ql = q.lower()   # an account the case already knows about, named in the question
        accounts = {a for h in case.campaign["hosts"] for a in h.get("accounts", [])}
        for a in sorted(accounts, key=len, reverse=True):
            if re.search(rf"(?<![\w$\\]){re.escape(a)}(?![\w$])", ql):
                return a
        return None

    @staticmethod
    def _host(q: str, case) -> str | None:
        ql = q.lower()
        for h in sorted(case.evidence, key=len, reverse=True):
            if re.search(rf"(?<![\w-]){re.escape(h.lower())}(?![\w-])", ql):
                return h
        return None

    def _plan(self, q: str, case) -> list[tuple[str, dict]]:
        ql = q.lower()
        host = self._host(q, case)
        # v2.8: where a finding came from ("record 48217 on DB-02", "#48217")
        rm = re.search(r"(?:eventrecordid|record(?:\s+(?:id|number))?)\s*#?\s*(\d+)|#(\d{2,})", ql)
        if rm:
            args = {"record_id": int(rm.group(1) or rm.group(2))}
            if host:
                args["host"] = host
            return [("case_event_source", args)]
        ind = self._indicator(q, case)
        lateral = _has(ql, _LATERAL)

        if re.search(r"\bdhcp\b|\bleases?\b|\bdns (?:server|debug)|\basked (?:the )?dns\b", ql):
            from .nameservers import _address
            held = {str(r["name"]).lower().split(".")[0] for ev in case.evidence.values() for r in (ev.dhcp or {}).get("rows", []) if r["name"]}
            said = re.search(r"(?<![\w.-])(?:[a-z0-9_-]{1,63}\.){1,8}[a-z]{2,24}(?![\w-])", ql)
            what = {"address": ind} if ind and _address(ind) else {"name": said.group(0)} if said else next(({"name": w} for w in re.findall(r"[\w-]{2,63}", ql) if w in held), {})
            if what:
                return [("case_name_records", what)] + ([("case_find_indicator", {"value": ind})] if ind else [])
        if ind:
            plan = [("case_find_indicator", {"value": ind})]
            return plan + [("case_lateral_movement", {})] if lateral else plan
        if _has(ql, _RARE) or (_has(ql, _ODD) and _has(ql, _STACKED) and not lateral and not _has(ql, _SYSMON + _ATTACK + _CLOCK + _COVERAGE)):
            kinds = [k for k in ("service", "driver", "task", "autorun", "process") if k in ql]
            args = {"kind": kinds[0]} if len(kinds) == 1 else {}
            return [("case_rare_items", {**args, **({"host": host} if host else {})})]
        if _BLOCK.search(ql):
            return [("case_blocklist", {})]
        if _CONTAIN.search(ql):
            return [("case_containment", {})]
        if _TARGETS.search(ql):
            return [("case_targets", {})]
        if _has(ql, _SWEEP):
            return [("case_auto_sweep", {})]
        if _has(ql, ("which host first", "host first", "work on first", "look at first", "rank", "priorit", "work order", "start with", "most serious", "worst")):
            return [("case_host_ranking", {})]
        if re.search(r"\bvpn", ql) or (re.search(r"anyconnect|globalprotect|fortigate|sonicwall|netscaler|netextender", ql) and re.search(r"log(ged|s|in|on)?\b|session|came in|come in|connect", ql)):
            return [("case_vpn", {})]
        machines = re.search(r"virtual machines?\b|\bvms?\b", ql) and re.search(r"\bstopped\b|\bshut\b|\bpower(?:ed)?[ -]?(?:off|down)|\bremoved\b|\bdeleted\b", ql) and not host
        if re.search(r"\bv-?center\b|\bvcsa\b", ql) and not re.search(r"v-?center|vcsa", (host or "").lower()) or case.campaign.get("vcenter") and machines:
            return [("case_vcenter", {})] + ([("case_esxi", {})] if machines and case.campaign.get("esxi") else [])
        if re.search(r"\besxi?\b|hypervisor|vsphere|\bsnapshots? (?:were |was )?(?:removed|deleted)|remov\w+ (?:the )?snapshots", ql) or (
                case.campaign.get("esxi") and re.search(r"virtual machines?\b|\bvms?\b", ql) and re.search(r"stopp|shut|power|snapshot|encrypt|datastore|kill", ql)):
            return [("case_esxi", {})]
        if re.search(r"\blinux\b|\bmac(?:s|os|books?)?\b(?! addr)|\buac (?:collection|archive)", ql) or (case.campaign.get("linux") and re.search(r"\bsudo\b|\bcron(?:tab|jobs?)?\b|\bsystemd\b|\bbash\b|\bauthorized.keys\b", ql)):
            return [("case_linux", {})]
        if _asks_dumped(ql):
            return [("case_lsass", {})]
        if _VOLATILE.search(ql):
            return [("case_volatile", {})]
        if _HUNT.search(ql):
            return [("case_hunt", {"host": host} if host else {})]
        if _asks_changed(ql) and any(e.process_memory for e in case.evidence.values()):
            return [("case_process_memory", {})]
        if _has(ql, _MEMORY):
            return [("case_live_memory", {})]
        if _has(ql, _CLOCK):
            return [("case_clocks", {})]
        if _has(ql, _COVERAGE):
            return [("case_coverage", {})]
        if _has(ql, _SYSMON):
            return [("case_sysmon", {})]
        if _has(ql, _ATTACK):
            return [("case_attack", {})]
        if lateral:
            plan = [("case_lateral_movement", {})]
            return plan + [("case_shared_indicators", {})] if "connected" in ql else plan
        if _has(ql, _SHARED):
            return [("case_shared_indicators", {})]
        if _has(ql, _ENTRY):
            return [("case_overview", {})]
        if _has(ql, _TIMELINE):
            return [("case_timeline", {"host": host} if host else {})]
        if host:
            return [("case_host_findings", {"host": host})]
        if _has(ql, _OVERVIEW):
            return [("case_overview", {})]
        # default: the campaign picture
        return [("case_overview", {}), ("case_lateral_movement", {}),
                ("case_shared_indicators", {})]

    @staticmethod
    def _compose(calls: list[ToolCall]) -> str:
        parts: list[str] = []
        for c in calls:
            r = c.result
            if "error" in r:
                parts.append(f"{c.name}: {r['error']}.")
                continue
            if c.name == "case_overview":
                hosts = "; ".join(
                    f"{h['host']} ({'compromised' if h['compromised'] else 'no malicious execution found'}"
                    f"{', from ' + h['attack_start'] if h['compromised'] and h['attack_start'] else ''})"
                    for h in sorted(r["hosts"], key=lambda h: (not h["compromised"],
                                                               h["attack_start"] or "9999")))
                beside = [f"{s['host']} ({s['system']}): " + (f"{s['findings']} finding(s) and {s['leads']} lead(s)" + (f", the first: {s['first']}" if s["first"] else "") if s["findings"] or s["leads"] else "nothing stood out")
                          + (f"; also on it: {', '.join(i['value'] for i in s['indicators'][:5])}" if s["indicators"] else "") + "." for s in r.get("servers") or []]
                if not r["hosts"] and beside:
                    parts += [r["root_cause"], *beside, *r["notes"]]
                    continue
                when = f" at {r['entry_ts']}" if r["entry_ts"] else ""
                parts.append(f"Case {r['case_id']}: {r['host_count']} verified host(s): {hosts}. "
                             f"Entry: {r['entry_host']}{when}. {r['root_cause']} "
                             f"(confidence: {r['confidence']})")
                parts += ["Linux and ESXi servers beside them: " + " ".join(beside)] if beside else []
                parts += r["notes"]
                if r["rejected"]:
                    parts.append(f"{len(r['rejected'])} package(s) failed custody and are excluded: "
                                 + "; ".join(x["package"] for x in r["rejected"]) + ".")
            elif c.name == "case_lateral_movement":
                hops = [s for s in r["path"] if s["kind"] == "pivot"]
                if hops:
                    steps = "; ".join(
                        f"{s['from']} -> {s['to']} at {s['ts']} ({s.get('logon_type','?')} logon as "
                        f"{s.get('account','?')}; {s['evidence']})"
                        + (f" by {s['method']}" if s.get("method") else ", protocol not recorded")
                        + (" [" + "; ".join(x["text"] for x in (
                            s.get("corroboration", [])[:3]
                            + [k for k in s.get("corroboration", [])[3:] if k["kind"] == "kerberos"])) + "]"
                           if s.get("corroboration") else "")
                        for s in hops)
                    when = f" ({r['entry_ts']})" if r["entry_ts"] else ""
                    parts.append(f"Attack path from entry {r['entry_host']}{when}: {steps}.")
                else:
                    parts.append("No lateral movement was reconstructed: no successful logon between "
                                 "case hosts fits the attack in time.")
                if r["failed"]:
                    parts.append("Failed logon attempts (not pivots): " + "; ".join(
                        f"{e['source']} -> {e['dest']} at {e['ts']} as {e['account']}" for e in r["failed"]) + ".")
                if r["off_path"]:
                    parts.append("Logons off the attack path (before their source host was compromised): "
                                 + "; ".join(f"{e['source']} -> {e['dest']} at {e['ts']} as {e['account']}"
                                             for e in r["off_path"]) + ".")
                if r.get("leads"):
                    parts.append("Leads, not pivots (explicit credentials used from a compromised host "
                                 "with no matching logon on the target): " + "; ".join(
                                     f"{x['source']} -> {x['dest']} at {x['ts']} as {x['account']}"
                                     f"{' (' + x['spn'] + ')' if x.get('spn') else ''}: {x['reason']}"
                                     for x in r["leads"]) + ".")
                odd = [s for s in hops if (s.get("kerberos") or {}).get("state") == "not seen"]
                if odd:
                    parts.append("Kerberos check: " + "; ".join(
                        f"{s['from']} -> {s['to']}: {s['kerberos']['text']}" for s in odd) + ".")
                if r.get("tickets_beyond"):
                    parts.append("Kerberos tickets asked for beyond the path (leads, not logons): " + "; ".join(
                        f"{t['account']} from {t['source']} to {t['service']} at {t['ts']}: {t['reason']}"
                        for t in r["tickets_beyond"][:10]) + ".")
                if r["other_footholds"]:
                    parts.append(f"Compromised but not reached by any logon from another case host: "
                                 f"{', '.join(r['other_footholds'])}.")
                if r["ignored_count"]:
                    parts.append(f"{r['ignored_count']} logon(s) by built-in or computer accounts were "
                                 f"set aside.")
            elif c.name == "case_host_ranking":
                parts += [f"{h['rank']}. {h['host']}: {h['why']}. " + "; ".join(
                    x["text"] + (f" [{x['evidence']}]" if x["evidence"] and x["evidence"] != x["text"] else "")
                    for x in h["reasons"][:3] if x["kind"] != "nothing")
                    + (f" Not everything could be read here ({', '.join(h['unread'])})." if h["unread"] else "")
                    for h in r["items"]] + [r["note"]]
            elif c.name == "case_rare_items":
                parts += [f"{i['statement']} It runs {i['runs']}."
                          + (f" The same file is also its rare {' and '.join(i['same_file'])}." if i["same_file"] else "")
                          + "".join(f" [{x}]" for e in i["evidence"] for x in e["records"][:1])
                          + f" (from {', '.join(e['host'] + ' ' + e['file'] for e in i['evidence'])})" for i in r["items"][:15]]
                if r["count"] > 15:
                    parts.append(f"{r['count'] - 15} more are in the full list (afa stack).")
                if r["quiet"]:
                    parts.append(r["quiet"])
                if r["apart"]:
                    parts.append("Not compared, listed apart: " + "; ".join(
                        f"{i['kind']} {i['name'] or i['runs']} ({i['why']})" for i in r["apart"][:10])
                        + (f"; and {len(r['apart']) - 10} more" if len(r["apart"]) > 10 else "") + ".")
                parts += r["notes"]
            elif c.name == "case_vpn":
                if r["present"]:
                    parts.append(f"The VPN logs hold {r['sessions']} session(s), {r['with_address']} of them with the inside address the client got.")
                shown = max(12, len(r["starts"]))
                for i in r["items"][:shown]:
                    parts.append(("This may be how the intrusion began: " if i["why"] else "") + i["text"] + "." + (f" Why: {'; '.join(i['why'])}." if i["why"] else "")
                                 + (f" The same outside address also logged in as {', '.join(sorted({o['user'] for o in i['others']}))}." if i.get("others") else "")
                                 + (f" It had {i['rejected']} rejected login(s)." if i.get("rejected") else ""))
                if r["count"] > shown:
                    parts.append(f"{r['count'] - shown} more joined logon(s) are not listed here; none of them fits the start of the intrusion.")
                if r["present"] and not r["items"]:
                    parts.append("No Windows logon in this case came from an address while a VPN session in these logs held it.")
                if r["failed"]:
                    parts.append("Rejected VPN logins, most first: " + "; ".join(f"{f['public_ip'] or 'address not recorded'}: {f['count']} for {f['user_count']} user(s), "
                                 f"{f['first'] or 'no usable time'} to {f['last'] or 'no usable time'} [{f['sources'][0]}]" for f in r["failed"][:5]) + ".")
                parts += r["notes"] + r["limits"]
            elif c.name in ("case_esxi", "case_linux", "case_vcenter"):
                from . import esxi, linux, vcenter
                said = {"case_esxi": esxi, "case_linux": linux, "case_vcenter": vcenter}[c.name].lines
                if (r.get("steps") or {}).get("note"):
                    ways = r["steps"]["items"]
                    parts.append("Logins between the hosts of this case: " + " ".join(f"{x['text']} [{'; '.join(x['evidence'])}]" for x in ways[:20]) + (f" {r['steps']['count'] - 20} more are on the page Linux and Mac hosts." if r["steps"]["count"] > 20 else "") + f" {r['steps']['note']}")
                for h in r["hosts"]:
                    parts += [x if x.endswith(".") else x + "." for x in said(h)]
                parts += r["limits"]
            elif c.name == "case_name_records":
                parts.append(_say_name_records(r))
            elif c.name == "case_containment":
                parts.append(r["note"])
                parts += [f"{s['when']}: {s['do']}. {s['care']} (rests on {'; '.join(r['findings'][i]['statement'] for i in s['findings'][:2])}" + (f" and {len(s['findings']) - 2} more" if len(s["findings"]) > 2 else "") + ")" for s in r["steps"]]
                if r["check_first"]:
                    parts.append(f"{len(r['check_first'])} lead(s) have to be settled first and give no step: {'; '.join(x['statement'] for x in r['check_first'][:5])}.")
                parts += [*r["notes"], r["reviews"]]
            elif c.name == "case_blocklist":
                parts.append("To block: " + ("; ".join(f"{x['value']} ({x['type']}, seen on {', '.join(x['hosts'])})" for x in r["block"][:40]) or "nothing stands well enough") + ".")
                if r["hold"]:
                    parts.append("Held back, to be looked at first: " + "; ".join(f"{x['value']} ({', '.join(x['held'])})" for x in r["hold"][:40]) + ".")
                if len(r["block"]) > 40 or len(r["hold"]) > 40:
                    parts.append("The lists are longer: afa engage blocklist writes all of it.")
                parts += [r["limit"], r["reviews"]]
            elif c.name == "case_targets":
                parts.append(_say_targets(r))
            elif c.name == "case_hunt":
                parts.append(_say_hunt(r))
            elif c.name == "case_lsass":
                for h in r["hosts"]:
                    parts.append(f"{h['host']} ({h['package']}): {h['answer']}. {h['text']}" + (f" Evidence: {h['items'][0]['evidence'][0]}." if h["items"] else "")
                                 + (f" Accounts {'to reset' if h['reset'] else 'to check'}: {', '.join(a['account'] for a in h['accounts_at_risk'][:15])}." if h["accounts_at_risk"] else "") + (f" {h['note']}" if h["answer"] == "not visible" else ""))
                parts += [f"{u['account']}, at risk on {u['dumped_on']}, was used on {u['used_on']} from {u['from']} afterwards ({u['same']}), {u['count']} time(s), first {u['first']} [{u['source'] or u['package']}]." for u in r["used_later"][:15]]
                if len(r["used_later"]) > 15:
                    parts.append(f"Not shown here: {len(r['used_later']) - 15} more later use(s).")
                parts += [r["note"]] if r["note"] else []
            elif c.name in ("case_live_memory", "case_process_memory", "case_volatile"):
                if r["read_on"]:
                    from . import livemem, procmem, volatile
                    LIMITS = {"case_live_memory": livemem, "case_process_memory": procmem, "case_volatile": volatile}[c.name].LIMITS
                    parts.append(_say_live_memory({"present": True, "items": r["items"], "engines": r["engines"], "quiet": "", "note": " ".join(r["notes"]), "limits": LIMITS}))
                else:
                    parts += r["notes"]
            elif c.name == "case_clocks":
                parts += [h["text"] for h in r["hosts"]]
                odd = [p for p in r["pairs"] if p.get("finding")]
                parts += [p["finding"] for p in odd]
                if r["pairs"] and not odd:
                    parts.append("Each logon that the source also recorded (4648) lines up within seconds "
                                 "on the corrected clocks: " + "; ".join(
                                     f"{p['source']} -> {p['dest']} {timeutil.duration(p['delta_seconds'])}"
                                     for p in r["pairs"]) + ".")
            elif c.name == "case_shared_indicators":
                if r["items"]:
                    lines = "; ".join(f"{i['type']} {i['value']} on {', '.join(m['host'] for m in i['hosts'])}"
                                      for i in r["items"])
                    parts.append(f"Shared across hosts ({r['count']}): {lines}.")
                else:
                    parts.append("No indicator is shared by two or more hosts.")
            elif c.name == "case_find_indicator":
                n = len(r["hosts_searched"])
                if r["by_host"]:
                    lines = "; ".join(
                        f"{b['host']} ({b['hits']} hit(s) in {', '.join(b['artifacts'])}"
                        f"{', earliest ' + b['first_seen'] if b['first_seen'] else ''})" for b in r["by_host"])
                    parts.append(f"'{r['indicator']}' appears on {r['host_count']} of {n} host(s): {lines}.")
                else:
                    parts.append(f"'{r['indicator']}' does not appear in any collected artifact on the {n} "
                                 f"host(s) in this case ({', '.join(r['hosts_searched'])}).")
            elif c.name == "case_timeline":
                items = r["items"][:12]
                if items:
                    lines = "; ".join(f"{i['ts']} {i['host']} {i.get('process') or 'event ' + str(i.get('event_id'))}"
                                      + (f" [{i['detail']}]" if i.get("detail") else "") for i in items)
                    scope = f" for {r['host']}" if r["host"] != "all" else ""
                    more = f" (first 12 of {r['count']})" if r["count"] > 12 else ""
                    parts.append(f"Timeline{scope}{more}: {lines}.")
                else:
                    parts.append("No timeline events match.")
            elif c.name == "case_attack":
                techs = "; ".join(f"{t['id']} {t['name']} on {', '.join(t['hosts'])}" for t in r["techniques"])
                parts.append(f"ATT&CK across the case: {r['technique_count']} technique(s) in "
                             f"{r['tactics_covered']} tactic(s): {techs}.")
            elif c.name == "case_coverage":
                said = False
                for h in r["hosts"]:
                    if not h.get("recorded"):
                        continue
                    capped = h.get("capped") or []
                    lg = h.get("logon") or {}
                    if lg.get("partial_before"):
                        parts.append(f"{h['host']}: logons are complete back to {lg['partial_before']} "
                                     f"(a busy host; the window reached no further for 4624/4625).")
                        said = True
                    elif capped:
                        parts.append(f"{h['host']}: event ID(s) {', '.join(str(x) for x in capped)} "
                                     f"did not cover the whole window.")
                        said = True
                nr = r.get("not_recorded") or []
                if nr:
                    parts.append(f"No coverage was recorded for {', '.join(nr)} "
                                 f"(collector < 2.3, or own exports).")
                    said = True
                for u in (r.get("unread_sources") or [])[:12]:
                    parts.append(f"{u['host']}: {u.get('source')} ({u.get('location')}) is {u.get('state')}"
                                 f"{': ' + u['detail'] if u.get('detail') else ''}. Nothing found there is "
                                 "not a clean result.")
                if not said:
                    parts.append("Every host's event-log collection covered the whole window; no "
                                 "event ID hit the per-ID cap.")
            elif c.name == "case_host_findings":
                phases = "; ".join(f"{s['title']}{' (' + s['ts'] + ')' if s['ts'] else ''}" for s in r["chain"])
                io = r["iocs"]
                iocs = "; ".join(f"{k}: {', '.join(map(str, v))}" for k, v in io.items()
                                 if isinstance(v, list) and v and k in ("c2", "file_hashes", "accounts",
                                                                         "suspicious_paths"))
                reached = "; ".join(f"from {s['from']} at {s['ts']} ({s.get('logon_type','?')} logon as "
                                    f"{s.get('account','?')})" for s in r.get("reached_by", []))
                parts.append(f"{r['host']} on its own: {r['root_cause']} (confidence: {r['root_cause_confidence']})."
                             + (f" {r['clock']}" if r.get("clock") and "corrected" in r["clock"] else "")
                             + (f" Across the case, {r['host']} was reached {reached}." if reached else
                                (f" {r['host']} is the case entry host." if r.get("is_entry") else ""))
                             + f" ATT&CK phases seen: {phases or 'none'}."
                             + (f" IOCs: {iocs}." if iocs else ""))
            elif c.name == "case_event_source":
                if not r["count"]:
                    parts.append(r["note"] + ".")
                else:
                    parts.append("Source: " + "; ".join(
                        f"{i['host']} {i['channel']} record {i['record_id']} (event {i['event_id']} at "
                        f"{i['ts']}: {i['detail']}) is {i['source']}"
                        + (f", SHA-256 {i['source_sha256']}" if i["source_sha256"] else "")
                        + f", in package {i['package']}. To see it again: {i['reproduce']}"
                        for i in r["items"]) + (f" Note: {r['note']}." if r["note"] else ""))
            elif c.name == "case_sysmon":
                have, without = r["hosts_with_sysmon"], r["hosts_without_sysmon"]
                where = (f"Sysmon ran on {', '.join(have)}" if have else "No host in this case ran Sysmon")
                miss = f"; not on {', '.join(without)}" if without else ""
                if r["count"]:
                    lines = "; ".join(f"{i['host']} [{i['kind']}] {i['provenance']}" for i in r["items"][:8])
                    parts.append(f"{where}{miss}. {r['count']} Sysmon finding(s): {lines}.")
                else:
                    parts.append(f"{where}{miss}. No injection, side-loading, C2 or persistence was "
                                 f"flagged in the Sysmon telemetry collected.")
            elif c.name in ("case_auto_sweep", "case_ioc_sweep"):
                if r.get("error"):
                    parts.append(r["error"] + ".")
                    continue
                seeded = (" (seeded from the forensic analysis's own indicators)"
                          if r.get("from_analysis") else "")
                head = (f"Swept {r['ioc_count']} indicator(s){seeded} across "
                        f"{len(r['hosts_searched'])} host(s): {r['hits']} hit, {r['clean']} clean, "
                        f"{r.get('corroborated', 0)} corroborated.")
                hits = [x for x in r["results"] if x["hit"]]
                lines = "; ".join(
                    f"{x['value']} on {', '.join(h['host'] for h in x['hosts'])}"
                    + (" [corroborated]" if x.get("corroboration", {}).get("corroborated") else "")
                    for x in hits[:8])
                parts.append(head + (f" {lines}." if lines else ""))
        return " ".join(p for p in parts if p) if parts else "No tools produced a result."


# --------------------------------------------------------------------------
# Transport-agnostic agent loop (shared; unit-testable with a fake `chat`)
# --------------------------------------------------------------------------
def run_agent_loop(chat, question: str, ev: Evidence, provider_name: str, max_steps: int = 6,
                   *, dispatch_fn=None, specs=None, system: str | None = None) -> Answer:
    """Drive a tool-calling investigation.

    `chat(messages, tools) -> assistant_message_dict` is the only model contact.
    The loop dispatches every tool the model requests, threads the results back,
    and returns a grounded Answer. Injecting a scripted `chat` lets the loop be
    verified end-to-end without a live model.

    By default it drives the single-host tool belt over `ev`. Pass `dispatch_fn`,
    `specs` and `system` to drive another belt over another target — the case
    tools over a Case is the one in use (see LocalOllamaProvider.investigate_case).
    """
    dispatch_fn = dispatch_fn or dispatch
    specs = specs if specs is not None else tool_specs()
    messages = [{"role": "system", "content": system or SYSTEM},
                {"role": "user", "content": question}]
    trace: list[ToolCall] = []
    for _ in range(max_steps):
        msg = chat(messages, specs)
        calls = msg.get("tool_calls") or []
        if not calls:
            return Answer(question=question, text=(msg.get("content") or "").strip(),
                          provider=provider_name, tool_calls=trace)
        messages.append(msg)
        for call in calls:
            fn = call.get("function", {})
            name = fn.get("name", "")
            args = fn.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            result = dispatch_fn(name, args, ev)
            trace.append(ToolCall(name=name, args=args, result=result))
            messages.append({"role": "tool", "content": json.dumps(result)[:4000]})
    return Answer(question=question, text="Reached step limit before a final answer.",
                  provider=provider_name, tool_calls=trace)


# --------------------------------------------------------------------------
# Local Ollama provider (tool-calling agent loop)
# --------------------------------------------------------------------------
def _straight():
    """A session that takes nothing from the environment: no proxy and no stored login."""
    import requests
    s = requests.Session()
    s.trust_env = False
    return s


def _here(r):
    """An answer from the address that was asked. A redirect would send the same words somewhere else."""
    if 300 <= r.status_code < 400:
        raise RuntimeError("the model's address points somewhere else, and nothing is sent there")
    r.raise_for_status()
    return r


def _tags(host: str) -> dict[str, bool]:
    """Every model Ollama lists, and whether it runs on this computer. Ollama also lists models of its cloud and hands
    each question on to them: they name a remote host or model, or end in "cloud"."""
    assert_local(host)
    rows = _here(_straight().get(f"{host.rstrip('/')}/api/tags", timeout=5, allow_redirects=False)).json().get("models") or []
    return {str(m["name"]): not (m.get("remote_host") or m.get("remote_model") or str(m["name"]).lower().endswith(("-cloud", ":cloud"))) for m in rows if isinstance(m, dict) and m.get("name")}


def local_models(host: str = "http://localhost:11434") -> list[str]:
    """The models that run on this computer. An empty list when no Ollama answers."""
    try:
        return sorted(n for n, here in _tags(host).items() if here)
    except Exception:           # not there, not answering, or something else on that port
        return []


class LocalOllamaProvider:
    def __init__(self, model: str = "llama3.1", host: str = "http://localhost:11434", max_steps: int = 6):
        self.model = model
        self.host = host.rstrip("/")
        self.max_steps = max_steps
        self.name = f"ollama:{model}"
        self._checked = False
        assert_local(self.host)  # localhost only; never trips egress

    def _chat(self, messages, tools):
        # local-only HTTP; lazy import keeps offline mode dep-free. No proxy: this computer's settings may name
        # one for every address, and then the evidence in these messages would go to it.
        if not self._checked:
            known = _tags(self.host)
            name = next((n for n in (self.model, f"{self.model}:latest") if n in known), "")
            if name and not known[name] or self.model.lower().endswith(("-cloud", ":cloud")):
                raise EgressBlocked(f"{self.model} does not run on this computer: Ollama would send every question on to its cloud")
            self._checked = True
        resp = _here(_straight().post(
            f"{self.host}/api/chat",
            json={"model": self.model, "messages": messages, "tools": tools, "stream": False},
            timeout=120, allow_redirects=False,
        ))
        return resp.json().get("message", {})

    def investigate(self, question: str, ev: Evidence) -> Answer:
        return run_agent_loop(self._chat, question, ev, self.name, self.max_steps)

    def investigate_case(self, question: str, case) -> Answer:
        """Answer a question across every host in a case, using only the case tools."""
        from .case_tools import CASE_SYSTEM, case_dispatch, case_tool_specs
        return run_agent_loop(self._chat, question, case, self.name, self.max_steps,
                              dispatch_fn=case_dispatch, specs=case_tool_specs(),
                              system=CASE_SYSTEM)

    def narrate(self, ev: Evidence) -> str:
        """Have the local model write an incident narrative grounded in the brief."""
        from .brief import build_brief
        brief = build_brief(ev)
        prompt = (
            "Write a tight executive incident summary (under 180 words) from these grounded "
            "findings. Do not add facts beyond them. Findings JSON:\n" + json.dumps(brief)
        )
        msg = self._chat(
            [{"role": "system", "content": "You are an incident-response lead briefing leadership."},
             {"role": "user", "content": prompt}],
            [],  # no tools for the narrative pass
        )
        return (msg.get("content") or "").strip()


# --------------------------------------------------------------------------
# Optional cloud provider (refused unless egress is explicitly allowed)
# --------------------------------------------------------------------------
class CloudProvider:
    def __init__(self, model: str = "claude-opus-5-6", api_key: str | None = None):
        import os
        self.url = "https://api.anthropic.com/v1/messages"
        assert_local(self.url)  # raises EgressBlocked unless AFA_ALLOW_EGRESS is set
        self.model = model
        self.name = f"cloud:{model}"
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise RuntimeError("ANTHROPIC_API_KEY not set")
        print(EGRESS_WARNING)

    def investigate(self, question: str, ev: Evidence) -> Answer:
        import requests

        # A single grounded pass: run the offline plan's tools, hand the results to
        # the model to phrase, and mark the answer as having used egress.
        base = OfflinePlanner().investigate(question, ev)
        context = json.dumps([{"tool": c.name, "result": c.result} for c in base.tool_calls])[:6000]
        resp = requests.post(
            self.url,
            headers={"x-api-key": self.api_key, "anthropic-version": "2023-06-01",
                     "content-type": "application/json"},
            json={"model": self.model, "max_tokens": 400, "system": SYSTEM,
                  "messages": [{"role": "user",
                                "content": f"Question: {question}\nTool results: {context}"}]},
            timeout=60,
        )
        resp.raise_for_status()
        text = "".join(b.get("text", "") for b in resp.json().get("content", [])
                       if b.get("type") == "text").strip()
        return Answer(question=question, text=text, provider=self.name,
                      tool_calls=base.tool_calls, egress_used=True)


def get_provider(mode: str, model: str | None = None):
    if mode == "offline":
        return OfflinePlanner()
    if mode == "local":
        return LocalOllamaProvider(model=model or "llama3.1")
    if mode == "cloud":
        return CloudProvider(model=model or "claude-opus-5-6")
    raise ValueError(f"unknown mode: {mode}")
