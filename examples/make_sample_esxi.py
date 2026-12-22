"""Write examples/sample-esxi/esx-01: made-up ESXi logs for the sample case.

From DB-02, after it was taken over, someone logs in over SSH, lists the virtual machines, stops them and
starts a program from a datastore. Line forms follow published examples; no line, name or time is from a real host.

    python examples/make_sample_esxi.py
"""

from pathlib import Path

OUT = Path(__file__).resolve().parent / "sample-esxi" / "esx-01"
DB02, ADMIN = "192.0.2.12", "192.0.2.50"
D = "2026-05-02T"

LOGS = {
    "auth.log": [
        f"2026-04-28T07:58:10.101Z In(38) sshd[1048001]: Accepted keyboard-interactive/pam for root from {ADMIN} port 50110 ssh2",
        f"{D}10:03:11.120Z No(13) SSH[1053644]: SSH login enabled",
        f"{D}10:03:40.402Z In(38) sshd[1053654]: Connection from {DB02} port 58470",
        f"{D}10:03:44.018Z Er(35) sshd[1053654]: error: PAM: Authentication failure for root from {DB02}",
        f"{D}10:03:52.771Z In(38) sshd[1053654]: Accepted keyboard-interactive/pam for root from {DB02} port 58470 ssh2",
        f"{D}10:03:52.801Z In(86) sshd[1053654]: pam_unix(sshd:session): session opened for user root by (uid=0)"],
    "shell.log": [
        "2026-04-28T07:58:31.500Z In(14) shell[1048005]: [root]: esxcli system version get",
        f"{D}10:03:53.110Z In(14) shell[1053659]: Interactive shell session started",
        f"{D}10:04:06.310Z In(14) shell[1053659]: [root]: vim-cmd vmsvc/getallvms",
        f"{D}10:04:41.870Z In(14) shell[1053659]: [root]: esxcli system settings kernel set -s execInstalledOnly -v FALSE",
        f"{D}10:05:20.004Z In(14) shell[1053659]: [root]: for i in $(vim-cmd vmsvc/getallvms | awk '{{print $1}}'); do vim-cmd vmsvc/snapshot.removeall $i; done",
        f"{D}10:06:02.660Z In(14) shell[1053659]: [root]: for i in $(vim-cmd vmsvc/getallvms | awk '{{print $1}}'); do vim-cmd vmsvc/power.off $i; done",
        f"{D}10:07:13.090Z In(14) shell[1053659]: [root]: chmod +x /vmfs/volumes/datastore1/update.bin",
        f"{D}10:07:19.415Z In(14) shell[1053659]: [root]: nohup /vmfs/volumes/datastore1/update.bin /vmfs/volumes/datastore1 &"],
    "hostd.log": [
        f"{D}10:02:50.900Z In(166) Hostd[2099542]: [Originator@6876 sub=Default opID=51b2] Accepted password for user root from {DB02} - session=52f0e556-0000-0000-0000-000000000001",
        f"{D}10:03:11.150Z In(166) Hostd[2099542]: [Originator@6876 sub=Vimsvc.ha-eventmgr opID=51b7] Event 129 : SSH access has been enabled.",
        f"{D}10:05:21.330Z In(166) Hostd[2099542]: [Originator@6876 sub=Vimsvc.TaskManager opID=vim-cmd-1] Task Created : haTask-1-vim.VirtualMachine.removeAllSnapshots-122",
        f"{D}10:06:03.018Z In(166) Hostd[2099542]: [Originator@6876 sub=Vimsvc.TaskManager opID=vim-cmd-2] Task Created : haTask-1-vim.VirtualMachine.powerOff-131",
        f"{D}10:06:04.522Z In(166) Hostd[2099542]: [Originator@6876 sub=Vimsvc.TaskManager opID=vim-cmd-3] Task Created : haTask-2-vim.VirtualMachine.powerOff-133"],
    "vobd.log": [f"{D}10:03:11.140Z In(14) vobd[2097600]:  [UserLevelCorrelator] 4211us: [esx.audit.ssh.enabled] SSH access has been enabled."]}

if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, lines in LOGS.items():
        (OUT / name).write_bytes(("\n".join(lines) + "\n").encode())
    print(OUT)
