"""A stand-in for an ESXi host, for tests: its BusyBox with ESXi's own applets, and an esxcli and a vim-cmd that answer in the
form of the real ones (Broadcom, ESXCLI reference). It has not met a real host. The logs are the made-up ones of examples/sample-esxi."""

import gzip
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
# what the collector uses, of the applets that ESXi's BusyBox has. base64, tr and id are not among them
APPLETS = ("sh", "awk", "cat", "date", "echo", "printf", "readlink", "tar", "[", "test", "true", "false")
ANSWERS = {
    "system process list": "",
    "network ip connection list": """CCAlgo,ForeignAddress,LocalAddress,Proto,RecvQ,SendQ,State,WorldID,WorldName,
newreno,0.0.0.0:0,0.0.0.0:22,tcp,0,0,LISTEN,2098001,busybox,
newreno,198.51.100.9:52110,192.0.2.21:22,tcp,0,0,ESTABLISHED,2098002,busybox,
newreno,203.0.113.45:443,192.0.2.21:40112,tcp,0,0,ESTABLISHED,2099990,.sys,
""",
    "vm process list": """ConfigFile,DisplayName,ProcessID,UUID,VMXCartelID,WorldID,
/vmfs/volumes/5f1/DC-01/DC-01.vmx,DC-01,0,56 4d 1,2099001,2099002,
/vmfs/volumes/5f1/x/x.vmx,helper,0,56 4d 2,2099011,2099012,
""",
    "system version get": "   Product: VMware ESXi\n   Version: 8.0.2\n   Build: Releasebuild-22380479\n   Update: 2\n   Patch: 0\n",
    "system hostname get": "   Domain Name: corp.example\n   Fully Qualified Domain Name: esx-07.corp.example\n   Host Name: esx-07\n",
    "system stats uptime get": "864000000000\n",
    "system stats installtime get": "2025-02-11T09:12:00\n",
    "software vib signature verify": """AcceptanceLevel,Name,SignatureVerificationResult,Vendor,Version,
VMwareCertified,esx-base,Succeeded,VMware,8.0.2-0.0.22380479,
CommunitySupported,net-tool,Signature Not Available: Host may have been upgraded from an older ESXi version.,Example,1.0-1,
""",
    "software vib list": "AcceptanceLevel,CreationDate,ID,InstallDate,Name,Status,Vendor,Version,\nVMwareCertified,2023-09-04,VMware_bootbank_esx-base_8.0.2,2025-02-11,esx-base,,VMware,8.0.2-0.0.22380479,\n",
    "software acceptance get": "CommunitySupported\n",
    "system account list": "Description,UserID,\nAdministrator,root,\nDCUI User,dcui,\nVMware VirtualCenter administration account,vpxuser,\n,support2,\n",
    "system permission list": "IsGroup,Principal,Role,RoleDescription,\nfalse,root,Admin,Full access rights,\nfalse,support2,Admin,Full access rights,\n",
    "network firewall get": "   Default Action: DROP\n   Enabled: false\n   Loaded: true\n",
    "network firewall ruleset list": "Enabled,Name,\ntrue,sshServer,\n",
    "system settings kernel list": "Configured,Default,Description,Name,Runtime,Type,\nFALSE,FALSE,Execute only installed binaries.,execInstalledOnly,FALSE,Bool,\n",
    "system settings encryption get": "   Mode: NONE\n   Require Executables Only From Installed VIBs: false\n   Require Secure Boot: false\n",
    "system syslog config get": "   Local Log Output: /scratch/log\n   Local Log Output Is Persistent: false\n   Remote Host: <none>\n",
    "network ip interface ipv4 get": "AddressType,DHCPDNS,IPv4Address,IPv4Broadcast,IPv4Netmask,Name,\nSTATIC,false,192.0.2.21,192.0.2.255,255.255.255.0,vmk0,\n",
}
PS = """WID      CID      World Name                      Command
2097153  2097153  init                            /bin/init
2098001  2098001  busybox                         /bin/busybox inetd
2098002  2098002  busybox                         /usr/lib/vmware/openssh/bin/sshd -i
2099990  2099990  .sys                            /vmfs/volumes/5f1/.t/.sys -c 203.0.113.45
"""
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGNvbW1lbnQtb25seS1hLXRlc3Qta2V5LW5vdC1yZWFs x@y"


def _commands(sh: str, said: dict, answers: Path, at: str) -> dict[str, str]:
    """The text of esxcli, vim-cmd and ps. `answers` is where their answers are written now, `at` where the host finds them."""
    cases = []
    for n, (command, text) in enumerate(said.items()):
        (answers / str(n)).write_text(text, encoding="utf-8")
        cases.append(f'"{command}") cat {at}/{n} ;;')
    return {"esxcli": f'#!{sh}\n[ "$1" = --formatter=csv ] && shift\ncase "$*" in\n' + "\n".join(cases) + f'\n*) echo "$*" >> {at}/unknown; exit 1 ;;\nesac\n',
            "vim-cmd": f'#!{sh}\n[ "$*" = vmsvc/getallvms ] || exit 1\ncat <<X\nVmid    Name     File                                 Guest OS              Version   Annotation\n1       DC-01    [datastore1] DC-01/DC-01.vmx         windows2022srv_64Guest   vmx-20\nX\n',
            "ps": f"#!{sh}\ncat {at}/ps\n"}


def build_root(folder: Path) -> None:
    """The same host as a tree to lay over a small Linux with BusyBox, with everything at the place where ESXi has it: the script runs there as it is."""
    host, _ = build(folder.with_name(folder.name + "-made"))
    for d in ("bin", "scratch", "etc/rc.local.d", "etc/ssh/keys-root", "var/spool/cron/crontabs", "afa-answers"):
        (folder / d).mkdir(parents=True)
    for name, text in _commands("/bin/sh", ANSWERS, folder / "afa-answers", "/afa-answers").items():
        (folder / "bin" / name).write_text(text, encoding="utf-8")
        (folder / "bin" / name).chmod(0o755)
    (folder / "afa-answers/ps").write_text(PS, encoding="utf-8")
    shutil.copytree(host / "scratch/log", folder / "scratch/log")
    shutil.copy(host / "etc/rc.local.d/local.sh", folder / "etc/rc.local.d")
    shutil.copy(host / "etc/ssh/keys-root/authorized_keys", folder / "etc/ssh/keys-root")
    shutil.copy(host / "cron/root", folder / "var/spool/cron/crontabs")


def build(folder: Path, answers: dict | None = None, clean: bool = False) -> tuple[Path, bytes]:
    """The host in this folder, and the collector's script for it: the same text with the host's folders in place of the real ones."""
    said = {**ANSWERS, **(answers or {})}
    bin_, log, etc = folder / "bin", folder / "scratch/log", folder / "etc"
    for d in (bin_, log, etc / "rc.local.d", etc / "ssh/keys-root", folder / "cron", folder / "answers"):
        d.mkdir(parents=True)
    busybox = shutil.which("busybox")
    for a in APPLETS:
        (bin_ / a).symlink_to(busybox)
    for name, text in _commands(f"{busybox} sh", said, folder / "answers", str(folder / "answers")).items():
        (bin_ / name).write_text(text, encoding="utf-8")
    (folder / "answers/ps").write_text(PS if not clean else "\n".join(PS.splitlines()[:4]) + "\n")
    for x in ("esxcli", "vim-cmd", "ps"):
        (bin_ / x).chmod(0o755)
    for f in sorted((ROOT / "examples/sample-esxi").rglob("*.log")):
        (log / f.name).write_bytes(f.read_bytes())
    (log / "auth.0.gz").write_bytes(gzip.compress(b"2026-04-01T01:02:03.000Z In(38) sshd[70000]: Accepted password for root from 192.0.2.50 port 50100 ssh2\n"))
    (etc / "passwd").write_text("root:x:0:0:Administrator:/:/bin/sh\nsupport2:x:1001:100::/:/bin/sh\n")
    (etc / "shadow").write_text("root:$6$never$read:1:0:99999:7:::\n")
    (etc / "rc.local.d/local.sh").write_text("#!/bin/sh\n# local configuration options\n" + ("" if clean else "/vmfs/volumes/5f1/.t/.sys -c 203.0.113.45 &\n") + "exit 0\n")
    (folder / "cron/root").write_text("#min hour day mon dow command\n1    1    *   *   *   /sbin/tmpwatch.py\n*/5 * * * * /sbin/hostd-probe.sh ++group=host/vim/vmvisor/hostd-probe/stats/sh\n")
    if not clean:
        (etc / "ssh/keys-root/authorized_keys").write_text(KEY + "\n")
    text = (ROOT / "collector/afa-collect-esxi.sh").read_text(encoding="utf-8")
    # Debian's BusyBox takes its own ps before the one in the path; ESXi's ps is VMware's
    for a, b in (("ask ps ps ", f"ask ps {bin_}/ps "), ("PATH=/bin:/sbin:$PATH", f"PATH={bin_}"), ("/scratch/log", str(log)), ("/var/run/log", str(log)), ("/etc/", f"{etc}/"), ("/var/spool/cron/crontabs", str(folder / "cron"))):
        text = text.replace(a, b)
    return folder, text.encode()
