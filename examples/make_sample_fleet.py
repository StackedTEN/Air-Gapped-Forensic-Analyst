"""Build a synthetic EIGHT-host fleet for frequency stacking (examples/sample-fleet/).

Nothing in it has raised an alert. Seven member servers and one domain controller run the same
Windows services, drivers, tasks, autoruns and processes, with the harmless differences real
servers have: per-user service suffixes, patch versions, user names, and a job of their own (IIS on
two, SQL Server on one, a backup server, a print queue). One thing is planted:

    APP-15   a service, WpnHostSvc, installed on 2026-05-06 and running a program in
             C:\\ProgramData that no other host has. Its process and its System 7045 are there too.

APP-16's scheduled tasks were refused to the collector, so it is left out of that count.
Every name and address is invented (RFC 5737 / RFC 2606). Run: python examples/make_sample_fleet.py
"""

import hashlib
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / "sample-fleet"
AT = "2026-05-09T14:00:00Z"
PLANTED = "C:\\ProgramData\\Microsoft\\WpnHost\\wpnhost.exe"
SYS = "C:\\Windows\\System32\\"
RUN = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
#        host      address        role  user        patch
HOSTS = [("DC-11", "192.0.2.21", 5, "adm.north", "4.18.26030.9-0"),
         ("FILE-12", "192.0.2.22", 3, "adm.north", "4.18.26030.9-0"),
         ("WEB-13", "192.0.2.23", 3, "adm.south", "4.18.26030.9-0"),
         ("WEB-14", "192.0.2.24", 3, "adm.south", "4.18.26020.6-0"),
         ("APP-15", "192.0.2.25", 3, "adm.north", "4.18.26030.9-0"),
         ("APP-16", "192.0.2.26", 3, "adm.south", "4.18.26030.9-0"),
         ("SQL-17", "192.0.2.27", 3, "adm.north", "4.18.26020.6-0"),
         ("BKP-18", "192.0.2.28", 3, "adm.south", "4.18.26030.9-0")]


def svc(name, path, display="", account="LocalSystem"):
    return {"name": name, "display": display or name, "path": path, "start": "Auto", "state": "Running",
            "account": account, "signature": ""}


def drv(name, path):
    return {"name": name, "display": name, "path": path, "start": "Boot", "state": "Running", "type": "Kernel Driver"}


def build(i: int, host: str, ip: str, role: int, user: str, patch: str) -> tuple[dict, list[dict]]:
    hosted = SYS + "svchost.exe -k {} -p"
    services = [svc(n, hosted.format(g)) for n, g in (
        ("Dhcp", "LocalServiceNetworkRestricted"), ("Dnscache", "NetworkService"), ("EventLog", "LocalServiceNetworkRestricted"),
        ("LanmanServer", "netsvcs"), ("LanmanWorkstation", "NetworkService"), ("Schedule", "netsvcs"), ("W32Time", "LocalService"),
        ("WinRM", "NetworkService"), ("Winmgmt", "netsvcs"), ("wuauserv", "netsvcs"))]
    services += [svc("Spooler", SYS + "spoolsv.exe"), svc("SamSs", SYS + "lsass.exe"),
                 svc(f"CDPUserSvc_{0x3a51c + i * 4099:x}", hosted.format("UnistackSvcGroup")),
                 svc("WinDefend", f"\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\{patch}\\MsMpEng.exe\""),
                 svc("ExampleBackupAgent", f"\"C:\\Program Files\\Example Backup\\agent.exe\" --node {host} --port 9100")]
    drivers = [drv(n, f"{r}\\{n}.sys") for n, r in (
        ("tcpip", "C:\\Windows\\System32\\drivers"), ("Ntfs", "\\SystemRoot\\System32\\drivers"), ("disk", "C:\\Windows\\System32\\drivers"),
        ("WdFilter", "\\SystemRoot\\system32\\drivers\\wd"), ("srv2", "System32\\drivers"), ("vmbus", "\\SystemRoot\\System32\\drivers"))]
    sid = f"S-1-5-21-1004336348-1177238915-682003330-11{i:02d}"
    tasks = [{"path": p, "name": n, "state": "Ready", "author": "", "date": "", "user": "SYSTEM", "run_level": "Highest", "action": a}
             for p, n, a in (("\\Microsoft\\Windows\\Defrag\\", "ScheduledDefrag", "%windir%\\system32\\defrag.exe -c -h -o"),
                             ("\\Microsoft\\Windows\\UpdateOrchestrator\\", "Schedule Scan", "%systemroot%\\system32\\usoclient.exe StartScan"),
                             ("\\", f"User_Feed_Synchronization-{sid}", "C:\\Windows\\system32\\msfeedssync.exe sync"),
                             ("\\Example\\", "Inventory", f"C:\\Program Files\\Example Inventory\\inv.exe /host {host}"))]
    autoruns = [("HKLM", "SecurityHealth", "%windir%\\system32\\SecurityHealthSystray.exe"),
                ("HKCU", "OneDrive", f"\"C:\\Users\\{user}\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background")]
    procs = [("System", ""), ("svchost.exe", SYS + "svchost.exe"), ("lsass.exe", SYS + "lsass.exe"), ("services.exe", SYS + "services.exe"),
             ("spoolsv.exe", SYS + "spoolsv.exe"), ("agent.exe", "C:\\Program Files\\Example Backup\\agent.exe"),
             ("MsMpEng.exe", f"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\{patch}\\MsMpEng.exe"),
             ("WmiPrvSE.exe", SYS + "wbem\\WmiPrvSE.exe")]
    events = []
    if host == "DC-11":
        services += [svc("NTDS", SYS + "lsass.exe"), svc("DNS", SYS + "dns.exe"), svc("Kdc", SYS + "lsass.exe")]
        procs += [("dns.exe", SYS + "dns.exe")]
    if host.startswith("WEB"):
        services.append(svc("W3SVC", hosted.format("iissvcs")))
        procs.append(("w3wp.exe", SYS + "inetsrv\\w3wp.exe"))
        drivers.append(drv("HTTP", "system32\\drivers\\HTTP.sys"))
    else:
        drivers.append(drv("HTTP", "\\SystemRoot\\system32\\drivers\\HTTP.sys"))
    if host == "SQL-17":
        services.append(svc("MSSQLSERVER", "\"C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe\" -sMSSQLSERVER",
                            "SQL Server (MSSQLSERVER)", "NT Service\\MSSQLSERVER"))
        procs.append(("sqlservr.exe", "C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe"))
    if host == "BKP-18":
        services.append(svc("ExampleBackupServer", "\"C:\\Program Files\\Example Backup\\server.exe\"", "Example Backup Server"))
        procs.append(("server.exe", "C:\\Program Files\\Example Backup\\server.exe"))
    if host == "FILE-12":
        autoruns.append(("HKLM", "PrintQueueMonitor", "C:\\Program Files\\Example Print\\qmon.exe"))
    if host == "APP-15":        # the planted outlier
        services.append(svc("WpnHostSvc", PLANTED, "Windows Push Notifications Host"))
        procs.append(("wpnhost.exe", PLANTED))
        events.append({"ts": "2026-05-06T02:41:09Z", "event_id": 7045, "channel": "System", "computer": host, "record_id": 20417,
                       "user": "LocalSystem", "service_name": "WpnHostSvc", "cmdline": PLANTED, "process": "wpnhost.exe",
                       "detail": f"A new service was installed: WpnHostSvc ({PLANTED})"})
    denied = host == "APP-16"
    files = {
        "events.json": events, "services.json": services, "drivers.json": drivers, "tasks.json": [] if denied else tasks,
        "registry.json": [{"hive": h, "key": RUN, "value_name": n, "value_data": v, "last_write": "", "category": "run"} for h, n, v in autoruns],
        "processes.json": [{"pid": 4 if n == "System" else 600 + 4 * k, "ppid": 4, "name": n, "path": p, "cmdline": p, "user": "",
                            "created": "2026-05-06T02:41:10Z" if p == PLANTED else "2026-05-01T03:10:00Z", "hash": ""}
                           for k, (n, p) in enumerate(procs)]}
    counts = {"services": len(services), "drivers": len(drivers), "scheduled tasks": 0 if denied else len(tasks),
              "run keys": len(autoruns), "processes": len(procs)}
    where = {"services": "Win32_Service", "drivers": "Win32_SystemDriver", "scheduled tasks": "Get-ScheduledTask",
             "run keys": f"HKLM:\\{RUN}", "processes": "Win32_Process"}
    sources = [{"source": s, "location": where[s], "state": "denied" if denied and s == "scheduled tasks" else "read", "count": n,
                "denied_items": 0, "method": "", "detail": "Access is denied." if denied and s == "scheduled tasks" else ""}
               for s, n in counts.items()]
    return files, sources


def main():
    for i, (host, ip, role, user, patch) in enumerate(HOSTS):
        pkg = OUT / host.lower()
        pkg.mkdir(parents=True, exist_ok=True)
        files, sources = build(i, host, ip, role, user, patch)
        files["coverage.json"] = {"window": {"days": 7, "start": "2026-05-02T14:00:00Z", "end": AT}, "max_events": 2000,
                                  "events": [], "logs": [], "sources": sources}
        entries = []
        for name, data in files.items():
            (pkg / name).write_bytes(json.dumps(data, indent=1).encode())
            entries.append({"name": name, "count": len(data) if isinstance(data, list) else 1,
                            "sha256": hashlib.sha256((pkg / name).read_bytes()).hexdigest().upper()})
        manifest = {
            "case_id": "HUNT-2026-007", "operator": "T.Nelson", "collector_version": "2.10.0", "profile": "quick",
            "host": {"computer": host, "os": f"Windows Server 2022 {'Datacenter' if role == 5 else 'Standard'}", "os_version": "10.0.20348",
                     "boot_time": "2026-05-01T03:09:00Z", "current_user": "OPS\\ir-collector", "collected_at": AT, "domain": "corp.example",
                     "domain_joined": True, "domain_role": role, "netbios_domain": "CORP", "ips": [ip], "profiles": []},
            "collected_at": AT,
            "clock": {"method": "winrm-roundtrip", "reference": "OPS-WS-04 (collector workstation)", "samples": 5, "measured_at": AT,
                      "offset_seconds": 0.003, "uncertainty_seconds": 0.012, "time_source": "DC-11.corp.example", "last_sync": ""},
            "collection": {"method": "winrm", "workstation": "OPS-WS-04", "workstation_ips": ["192.0.2.40"], "account": "OPS\\ir-collector",
                           "started_at": AT, "finished_at": AT, "parameters": {"profile": "quick", "days": 7, "max_events": 2000, "raw_logs": False}},
            "warnings": [], "channel_counts": {}, "raw_logs": [], "raw_files": [], "sources": sources,
            "raw_logs_staging": {"mode": "off", "target_path": "", "removed": None, "note": "synthetic sample (examples/make_sample_fleet.py)"},
            "files": entries}
        (pkg / "manifest.json").write_bytes(json.dumps(manifest, indent=1).encode())
        print(f"wrote {host.lower()}")


if __name__ == "__main__":
    main()
