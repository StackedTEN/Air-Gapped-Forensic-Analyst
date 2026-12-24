"""Build a synthetic EIGHT-host fleet for frequency stacking (examples/sample-fleet/).

Nothing in it has raised an alert. Seven member servers and one domain controller run the same
Windows services, drivers, tasks, autoruns and processes, with the harmless differences real
servers have: per-user service suffixes, patch versions, user names, and a job of their own (IIS on
two, SQL Server on one, a backup server, a print queue). One thing is planted:

    APP-15   a service, WpnHostSvc, installed on 2026-05-06 and running a program in
             C:\\ProgramData that no other host has. Its process and its System 7045 are there too.

Four more are planted for hunting without an indicator (afa hunt), each with an everyday twin:

    APP-15   the planted program connects to one address about every five minutes. Twin: an updater
             on every server connects once an hour.
    case     the account svc_deploy logs onto six servers within an hour, once. Twin: svc_backup
             logs onto all of them every night.
    FILE-12  the inventory program sends 9.1 GiB in one hour. Twin: the backup agent of every server
             sends a lot every night, FILE-12's the most.
    WEB-14   one command that no other server ran, from C:\\Users\\Public. Twin: an administrator's
             one-off ipconfig on BKP-18.

Five more are planted for the statistics of the hunt (afa/measures.py):

    APP-15   the planted program looks up 60 long random names below one domain. Twin: the security product
             of every server looks up hashes the same way.
    WEB-14   spoolsv.exe, the print service, starts that command, which no rule names. Twin: cmd.exe starts ipconfig on BKP-18.
    WEB-14   adm.south, who logs on between 09:00 and 16:00, logs on at 02:50, and from APP-15. Twin: adm.north
             is called at 22:30 once, and comes from the usual workstation.
    WEB-14   40 commands start within that hour. Twin: a job on SQL-17 starts 45 on one evening.
    FILE-12  the inventory program receives on every server, and sends on this one.

APP-16 has neither Sysmon nor SRUM, which has to show as a gap. APP-16's scheduled tasks were refused to the collector, so it is left out of that count.
Every name and address is invented (RFC 5737 / RFC 2606). Run: python examples/make_sample_fleet.py
"""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from synthetic_files import build_srum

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


def when(day: int, hour: int = 0, minute: int = 0, second: int = 0) -> datetime:
    return datetime(2026, 5, day, hour, minute, second, tzinfo=timezone.utc)


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def activity(i: int, host: str) -> tuple[list[dict], list[dict], list[dict] | None]:
    """(events, Sysmon rows, SRUM network rows) of one week: everyday work, and what is planted in it."""
    events, sysmon, net = [], [], []
    number = 50000

    def event(t, eid, **kw):
        nonlocal number
        number += 7
        events.append({"ts": iso(t), "event_id": eid, "channel": "Security", "computer": host, "record_id": number, **kw})

    def connect(t, image, ip, port=443):
        sysmon.append({"ts": iso(t), "event_id": 3, "channel": "sysmon", "computer": host, "image": image, "dest_ip": ip, "dest_port": str(port), "initiated": "true",
                       "detail": f"Network connection: {image} -> {ip}:{port}"})
    def asks(t, image, name):
        sysmon.append({"ts": iso(t), "event_id": 22, "channel": "sysmon", "computer": host, "image": image, "query_name": name, "query_status": "0", "detail": f"DNS query: {image} -> {name}"})

    def drawn(*what):
        return hashlib.sha256("|".join(map(str, what)).encode()).hexdigest()
    updater, agent = "C:\\Program Files\\Example Updater\\upd.exe", "C:\\Program Files\\Example Backup\\agent.exe"
    # everyday commands, the same on every server
    for d in range(2, 9):
        for k, c in enumerate(("C:\\Windows\\System32\\svchost.exe -k netsvcs -p", "C:\\Windows\\System32\\defrag.exe -c -h -o", "C:\\Windows\\System32\\usoclient.exe StartScan", f"\"{agent}\" --node {host} --run nightly",
                               f"\"{updater}\" /check", "C:\\Windows\\System32\\taskhostw.exe", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe -secured -Embedding", "C:\\Windows\\System32\\conhost.exe 0x4")):
            for r in range(2):
                event(when(d, 3 + 2 * k, 10 + i, 5 * r), 4688, process=c.replace('"', "").split(".exe")[0].split("\\")[-1] + ".exe", cmdline=c, parent_process="services.exe" if k in (0, 3) else "conhost.exe" if k == 7 else "svchost.exe", detail=f"A new process has been created: {c}")
    if host == "WEB-14":        # planted
        event(when(6, 2, 55), 4688, process="cmd.exe", parent_process="spoolsv.exe", cmdline="cmd.exe /c C:\\Users\\Public\\r.bat", user="CORP\\svc_web", detail="A new process has been created: cmd.exe /c C:\\Users\\Public\\r.bat")
        for n in range(40):
            event(when(6, 2, 55, 10) + timedelta(seconds=6 * n), 4688, process="net.exe", parent_process="cmd.exe", cmdline="C:\\Windows\\System32\\net.exe view", user="CORP\\svc_web", detail="A new process has been created: C:\\Windows\\System32\\net.exe view")
    if host == "SQL-17":        # the burst's everyday twin
        for n in range(45):
            event(when(5, 22, 5) + timedelta(seconds=30 * n), 4688, process="sqlcmd.exe", parent_process="sqlagent.exe", cmdline="\"C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn\\sqlcmd.exe\" -E -i nightly.sql", user="CORP\\svc_sql", detail="A new process has been created: sqlcmd.exe -E -i nightly.sql")
    if host == "BKP-18":        # its everyday twin
        event(when(5, 9, 12), 4688, process="ipconfig.exe", parent_process="cmd.exe", cmdline="C:\\Windows\\System32\\ipconfig.exe /flushdns", user="CORP\\adm.south", detail="A new process has been created: ipconfig /flushdns")
    # accounts over the network
    for d in range(2, 9):
        event(when(d, 1, 2 + 3 * i), 4624, user="svc_backup", target_domain="CORP", logon_type="3", src_ip="192.0.2.28", detail="An account was successfully logged on (account: CORP\\svc_backup, type 3, Kerberos) from 192.0.2.28")
    if host in ("WEB-13", "SQL-17"):
        event(when(4, 10, i), 4624, user="adm.north", target_domain="CORP", logon_type="10", src_ip="192.0.2.40", detail="An account was successfully logged on (account: CORP\\adm.north, type 10) from 192.0.2.40")
    if host not in ("DC-11", "BKP-18"):     # planted
        event(when(6, 3, 5 * i), 4624, user="svc_deploy", target_domain="CORP", logon_type="3", src_ip="192.0.2.25", detail="An account was successfully logged on (account: CORP\\svc_deploy, type 3, NTLM) from 192.0.2.25")
    # two administrators in their own hours, each once outside them
    for name, places, odd in (("adm.south", ("WEB-13", "WEB-14"), (when(6, 2, 50), "WEB-14", "192.0.2.25")), ("adm.north", ("SQL-17", "FILE-12"), (when(5, 22, 30), "SQL-17", "192.0.2.40"))):
        for t, src in ([(when(d, h, 5 + i), "192.0.2.40") for d in range(2, 9) for h in (9, 13, 16)] if host in places else []) + ([(odd[0], odd[2])] if host == odd[1] else []):
            event(t, 4624, user=name, target_domain="CORP", logon_type="10", src_ip=src, detail=f"An account was successfully logged on (account: CORP\\{name}, type 10) from {src}")
    if host == "APP-16":
        return events, [], None
    defender = f"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\{HOSTS[i][4]}\\MsMpEng.exe"
    for n in range(44):         # a security product's everyday lookups
        asks(when(2 + n % 7, (5 * n) % 24, 7, n), defender, f"{drawn('av', n)[:32]}.rep.example-av.example")
    if host == "APP-15":        # planted
        for n in range(60):
            asks(when(6, 2, 45) + timedelta(minutes=11 * n, seconds=(n * n) % 50), PLANTED, f"{drawn('out', n)[:40]}.cdn-metrics.example")
    for h in range(0, 7 * 24):
        t = when(2) + timedelta(hours=h)
        connect(t + timedelta(minutes=17, seconds=(i * 7 + h) % 5), updater, "198.51.100.20")
        net.append({"ts": iso(t), "app": "\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe", "sid": "S-1-5-20", "sent": 160000 + 700 * ((h * 13 + i) % 40), "received": 900000})
        net.append({"ts": iso(t), "app": "\\Device\\HarddiskVolume3" + updater[2:], "sid": "S-1-5-18", "sent": 9000 + 10 * (h % 7), "received": 40000})
        if h % 24 == 1:         # the nightly backup, larger on the file server
            net.append({"ts": iso(t), "app": "\\Device\\HarddiskVolume3" + agent[2:], "sid": "S-1-5-18", "sent": (900 << 20) + (h << 20) + ((6 << 30) if host == "FILE-12" else 0), "received": 2 << 20})
        if h % 24 == 5:
            net.append({"ts": iso(t), "app": "\\Device\\HarddiskVolume3\\Program Files\\Example Inventory\\inv.exe", "sid": "S-1-5-18", "sent": (9100 << 20) if host == "FILE-12" and h == 4 * 24 + 5 else (2 << 20) + 4096 * i, "received": 40 << 20})
    if host == "APP-15":        # planted: every five minutes, give or take
        t, k = when(6, 2, 42), 0
        while t < when(7, 2, 42):
            connect(t, PLANTED, "203.0.113.77")
            k += 1
            t += timedelta(seconds=270 + (k * 37) % 61)
        for h in range(0, 24):
            net.append({"ts": iso(when(6, 3) + timedelta(hours=h)), "app": "\\Device\\HarddiskVolume3" + PLANTED[2:], "sid": "S-1-5-18", "sent": 52000, "received": 31000})
    return events, sysmon, net


def main():
    for i, (host, ip, role, user, patch) in enumerate(HOSTS):
        pkg = OUT / host.lower()
        pkg.mkdir(parents=True, exist_ok=True)
        files, sources = build(i, host, ip, role, user, patch)
        more, sysmon, net = activity(i, host)
        files["events.json"] = sorted(files["events.json"] + more, key=lambda e: e["ts"])
        if sysmon:
            files["sysmon.json"] = sysmon
        srum = build_srum(net, [], state=3) if net is not None else b""
        sources.append({"source": "srum", "location": "C:\\Windows\\System32\\sru\\SRUDB.dat", "state": "read" if srum else "denied", "count": int(bool(srum)), "denied_items": 0,
                        "method": "file read" if srum else "", "detail": "" if srum else "Access is denied."})
        files["coverage.json"] = {"window": {"days": 7, "start": "2026-05-02T14:00:00Z", "end": AT}, "max_events": 2000,
                                  "sysmon_present": bool(sysmon), "events": [], "logs": [], "sources": sources}
        entries = []
        for name, data in files.items():
            (pkg / name).write_bytes(json.dumps(data, indent=None if name in ("sysmon.json", "events.json") else 1).encode())
            entries.append({"name": name, "count": len(data) if isinstance(data, list) else 1,
                            "sha256": hashlib.sha256((pkg / name).read_bytes()).hexdigest().upper()})
        raw = []
        if srum:
            (pkg / "raw").mkdir(exist_ok=True)
            (pkg / "raw" / "SRUDB.dat").write_bytes(srum)
            sha = hashlib.sha256(srum).hexdigest().upper()
            entries.append({"name": "raw/SRUDB.dat", "count": 0, "sha256": sha, "raw": True})
            raw.append({"name": "raw/SRUDB.dat", "sha256": sha, "source_sha256": sha, "size": len(srum), "match": True, "error": "", "exported_at": AT, "note": "synthetic (examples/synthetic_files.py)",
                        "source": "srum", "method": "file read", "path": "C:\\Windows\\System32\\sru\\SRUDB.dat"})
        manifest = {
            "case_id": "HUNT-2026-007", "operator": "T.Nelson", "collector_version": "2.15.0", "profile": "quick",
            "host": {"computer": host, "os": f"Windows Server 2022 {'Datacenter' if role == 5 else 'Standard'}", "os_version": "10.0.20348",
                     "boot_time": "2026-05-01T03:09:00Z", "current_user": "OPS\\ir-collector", "collected_at": AT, "domain": "corp.example",
                     "domain_joined": True, "domain_role": role, "netbios_domain": "CORP", "ips": [ip], "profiles": []},
            "collected_at": AT,
            "clock": {"method": "winrm-roundtrip", "reference": "OPS-WS-04 (collector workstation)", "samples": 5, "measured_at": AT,
                      "offset_seconds": 0.003, "uncertainty_seconds": 0.012, "time_source": "DC-11.corp.example", "last_sync": ""},
            "collection": {"method": "winrm", "workstation": "OPS-WS-04", "workstation_ips": ["192.0.2.40"], "account": "OPS\\ir-collector",
                           "started_at": AT, "finished_at": AT, "parameters": {"profile": "quick", "days": 7, "max_events": 2000, "raw_logs": False}},
            "warnings": [], "channel_counts": {}, "raw_logs": [], "raw_files": raw, "sources": sources,
            "raw_logs_staging": {"mode": "off", "target_path": "", "removed": None, "note": "synthetic sample (examples/make_sample_fleet.py)"},
            "files": entries}
        (pkg / "manifest.json").write_bytes(json.dumps(manifest, indent=1).encode())
        print(f"wrote {host.lower()}")


if __name__ == "__main__":
    main()
