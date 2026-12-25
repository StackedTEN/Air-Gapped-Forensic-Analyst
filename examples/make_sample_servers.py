"""Build eight made-up Linux servers and six made-up Macs for the hunt on servers (examples/sample-servers/, plan v3.8).

Each file has the form of AFA's own collectors. All of it is invented, and all addresses are documentation ranges (RFC 5737) or
private. Beside each planted thing stands its everyday twin, which has to stay quiet or come later:

  app-07   a unit under a name that the others have too, which runs a file from /var/tmp     every server's own units with its own name in them
  app-07   a key that no other server knows                                                  the administrators' key, on all of them
  app-07   a program that listens on a port of its own                                       sshd and nginx, on all of them
  app-05   socat, typed on one server only                                                   systemctl and tail, typed on all of them
  svc_sync logs in to six servers within minutes at 03:12, once                              backup does it every night at 01:00
  ann      logs in at 02:40, days of office hours before it                                  ben, who works at all hours
  10.0.4.77, an address inside, is rejected 60 times                                         198.51.100.x outside knocks at every server
  mac-06   a profile and a start entry that no other Mac has                                 the company's own profiles, on all of them

    python examples/make_sample_servers.py
"""

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent / "sample-servers"
NOW = datetime(2026, 5, 11, 9, 0, tzinfo=timezone.utc)
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{} {}"
UNITS = {"nginx": "/usr/sbin/nginx -g 'daemon on;'", "cron": "/usr/sbin/cron -f", "ssh": "/usr/sbin/sshd -D", "rsyslog": "/usr/sbin/rsyslogd -n", "node-exporter": "/usr/local/bin/node_exporter --web.listen-address=:9100", "app": "/opt/app/{version}/bin/app --host {host}",
         "chrony": "/usr/sbin/chronyd -F 1", "unattended-upgrades": "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "postfix": "/usr/sbin/postfix start", "fail2ban": "/usr/bin/fail2ban-server -xf start"}
PACKAGES = "adduser apt bash ca-certificates chrony coreutils cron curl fail2ban nginx openssh-server openssl postfix python3 rsyslog sudo systemd unattended-upgrades".split()


def stream(kind: str, sections: list[tuple[str, str]]) -> str:
    out = [f"AFA-{kind} 1 1.4.0"]
    for name, text in sections:
        out += [f"S text {name}", *("|" + x for x in text.rstrip("\n").split("\n") if text), "E read "]
    return "\n".join([*out, f"Z {len(sections)}", ""])


def about(system: str, release: str) -> str:
    return f"at {NOW:%Y-%m-%dT%H:%M:%SZ}\nnow {int(NOW.timestamp())}\nuid 0\nself 900\ndays 30\nsystem {system}\n{release}"


def logins(host: str, n: int) -> str:
    """auth.log over ten days: people in office hours, a backup each night, the internet at the door."""
    rows = []

    def said(t, text, proc="sshd[812]"):
        rows.append((t, f"{t:%Y-%m-%dT%H:%M:%S}.000000+00:00 {host} {proc}: {text}"))
    for day in range(10, 0, -1):
        d = (NOW - timedelta(days=day)).replace(hour=0, minute=0)
        for user, hours in (("ann", (8, 9, 13)), ("ben", ((day * 5) % 24, (day * 11 + 7) % 24))):
            if (day + n) % 3 or user == "ann" and n == 1:
                for h in hours:
                    said(d + timedelta(hours=h, minutes=n * 3), f"Accepted publickey for {user} from 10.0.4.{21 if user == 'ann' else 22} port 50{day:02d} ssh2: ED25519 SHA256:abc{user}")
        said(d + timedelta(hours=1, minutes=n), f"Accepted publickey for backup from 10.0.4.5 port 40{day:02d} ssh2: ED25519 SHA256:backup")
        for i in range(4):
            said(d + timedelta(hours=5, minutes=i * 7, seconds=n), f"Failed password for invalid user admin from 198.51.100.{20 + i} port 6{i}000 ssh2")
    if n <= 6:
        said(NOW - timedelta(days=2, hours=5, minutes=48 - n * 2), "Accepted password for svc_sync from 10.0.4.77 port 51000 ssh2")
    if n == 1:
        said(NOW - timedelta(days=1, hours=6, minutes=20), "Accepted password for ann from 10.0.4.77 port 51001 ssh2")
    if n in (2, 3):
        for i in range(30):
            said(NOW - timedelta(days=2, hours=7, seconds=i * 9), "Failed password for root from 10.0.4.77 port 52000 ssh2")
    return "\n".join(x for _, x in sorted(rows))


def linux_server(n: int) -> str:
    host = f"app-{n:02d}"
    procs = ["P 1\nstat 1 (systemd) S 0 " + "0 " * 17 + "100 0 0\nexe /usr/lib/systemd/systemd\ncmd /sbin/init\nuid 0\nsockets"]
    tcp = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"]
    running = [("sshd", "/usr/sbin/sshd", 22), ("nginx", "/usr/sbin/nginx", 443), ("node_exporter", "/usr/local/bin/node_exporter", 9100), ("cron", "/usr/sbin/cron", 0), ("rsyslogd", "/usr/sbin/rsyslogd", 0), ("app", f"/opt/app/2.{n % 3}.1/bin/app", 8080)]
    units = {k: v.format(version=f"2.{n % 3}.1", host=host) for k, v in UNITS.items()}
    keys = [KEY.format("A" * 43, "admins"), KEY.format("B" * 43, "backup")]
    typed = ["systemctl status nginx", "tail -f /var/log/nginx/error.log", "ls -la /opt/app", f"ssh app-{n % 8 + 1:02d}"]
    if n == 7:
        units["rsyslog"] = "/var/tmp/.sys/rsyslogd -n"
        running.append(("kworkerd", "/var/tmp/.sys/kworkerd", 4444))
        keys.append(KEY.format("Q" * 43, "x"))
    if n == 5:
        typed.append("socat TCP-LISTEN:8443,fork TCP:10.0.4.77:22")
    if n == 3:
        typed.append("tail -n 200 /var/log/syslog")
    for i, (name, exe, port) in enumerate(running):
        procs.append(f"P {500 + i}\nstat {500 + i} ({name}) S 1 " + "0 " * 17 + f"{8000 + i} 0 0\nexe {exe}\ncmd {exe}\nuid 0\nsockets {7000 + i if port else ''}")
        if port:
            tcp.append(f"  {i:2d}: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 {7000 + i} 1 0000000000000000 100 0 0 10 0")
    sections = [("live:host", about("Linux 6.1.0 x86_64", 'ticks 100\nuptime 864000.00 1\nrelease "Debian GNU/Linux 12 (bookworm)"')), ("live:processes", "\n".join(procs)), ("live:tcp", "\n".join(tcp)), ("live:udp", tcp[0]), ("live:modules", "ext4 1 0 - Live 0x0"), ("live:sysmodules", "ext4"),
                ("file:/etc/timezone", "Etc/UTC"), ("file:/etc/hostname", host), ("file:/var/log/auth.log", logins(host, n)), ("live:journal", ""),
                ("file:/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nann:x:1001:1001::/home/ann:/bin/bash\nben:x:1002:1002::/home/ben:/bin/bash\nbackup:x:34:34::/var/backups:/bin/sh\nsvc_sync:x:998:998::/opt/sync:/bin/sh"),
                ("file:/etc/group", "root:x:0:\nsudo:x:27:ann,ben\ndocker:x:998:"), ("file:/etc/crontab", "17 * * * * root cd / && run-parts --report /etc/cron.hourly")]
    sections += [(f"file:/etc/systemd/system/{k}.service", f"[Service]\nExecStart={v}") for k, v in units.items()]
    sections += [("live:suid", "/usr/bin/sudo"), ("live:installed", "\n".join(PACKAGES + (["postgresql-15"] if n == 4 else []))), ("live:packages", ""), ("file:/root/.ssh/authorized_keys", "\n".join(keys)), ("file:/root/.bash_history", "\n".join(typed)), ("live:end", "older_logs 0")]
    return stream("LINUX", sections)


def a_mac(n: int) -> str:
    host = f"mac-{n:02d}"
    apps = {"/Applications/Notes Plus.app/Contents/MacOS/Notes Plus": "Example Software (ABCDE12345)", "/Applications/Chat.app/Contents/MacOS/Chat": "Example Chat Inc. (FGHIJ67890)", "/Library/Support/agent": "Example Corp (KLMNO12345)"}
    jobs = {"/Library/LaunchDaemons/com.example.agent.plist": ("com.example.agent", "/Library/Support/agent")}
    profiles = [("com.example.mdm", "Company management", "com.apple.mdm", "verified"), ("com.example.wifi", "Company Wi-Fi", "com.apple.wifi.managed", "verified")]
    if n == 6:
        apps["/Users/ann/Library/Application Support/Updater/upd"] = ""
        jobs["/Library/LaunchDaemons/com.updater.plist"] = ("com.updater", "/Users/ann/Library/Application Support/Updater/upd")
        profiles.append(("com.free.vpn", "Free VPN", "com.apple.vpn.managed", "unsigned"))
    programs, files, signed = ["    1     0     0 Mon May 11 06:00:00 2026     /sbin/launchd"], ["p1\nftxt\nn/sbin/launchd"], []
    for i, (path, by) in enumerate(apps.items()):
        programs.append(f"  {300 + i}     1   501 Mon May 11 07:0{i}:00 2026     {path}")
        files.append(f"p{300 + i}\nftxt\nn{path}")
        signed.append(f"program {path}\n" + (f"Authority=Developer ID Application: {by}\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\nholds developer" if by else "Signature=adhoc"))
    entries = [json.dumps({"processImagePath": "/usr/libexec/sshd-session", "userID": 0, "timestamp": f"2026-05-{d:02d} 08:{n:02d}:00.000000+0000", "eventMessage": f"Accepted publickey for ann from 10.0.4.21 port 50{d:02d} ssh2: ED25519 SHA256:abcann"}) for d in range(4, 11)]
    held = "\n".join(["level _computerlevel", *(x for i, name, kind, state in profiles for x in ("profile", f"ProfileDisplayName {name}", f"ProfileIdentifier {i}", "ProfileInstallDate 2026-03-02 09:00:00 +0000", "payload", f"PayloadType {kind}", f"ProfileVerificationState {state}")), "done"])
    plist = '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Label</key><string>{}</string><key>ProgramArguments</key><array><string>{}</string></array></dict></plist>'
    sections = [("live:host", about("Darwin 25.6.0 arm64", "release macOS 26.7.3 (25G342)\nboot 1778000000\nsip System Integrity Protection status: enabled.\ngatekeeper assessments enabled\nfulldisk yes")), ("live:programs", "\n".join(programs)), ("live:files", "\n".join(files)),
                ("live:sockets", "p300\ncNotes\nf5\nPTCP\nn127.0.0.1:7770\nTST=LISTEN"), ("live:kexts", ""), ("live:sysext", ""), ("live:profiles", held), ("live:who", ""), ("live:signatures", "\n".join(signed)),
                ("live:accounts", "account root\nuid 0\nhome /var/root\nshell /bin/sh\naccount ann\nuid 501\nhome /Users/ann\nshell /bin/zsh\nadmins root ann"), ("live:last", ""), ("live:background", ""), ("file:/etc/timezone", "Europe/Berlin"), ("file:/etc/hostname", host),
                ("live:unified", "\n".join([*entries, '{"count":7,"finished":1}'])), ("live:kept", "1770000000"), *((f"file:{p}", plist.format(*x)) for p, x in jobs.items()), ("live:hooks", ""), ("live:receipts", "com.apple.pkg.CLTools\ncom.example.agent"), ("live:also", ""), ("live:suid", ""),
                ("file:/Users/ann/.zsh_history", "brew update\ngit pull\nls"), ("live:end", "older_logs 0")]
    return stream("MACOS", sections)


def main(out: Path = OUT) -> None:
    out.mkdir(exist_ok=True)
    for n in range(1, 9):
        (out / f"app-{n:02d}.afa").write_text(linux_server(n), encoding="utf-8", newline="\n")
    for n in range(1, 7):
        (out / f"mac-{n:02d}.afa").write_text(a_mac(n), encoding="utf-8", newline="\n")
    print(f"{len(list(out.glob('*.afa')))} files -> {out}")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:2]))
