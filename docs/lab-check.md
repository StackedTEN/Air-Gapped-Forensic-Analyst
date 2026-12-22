# Lab check: the collector on real hosts

This is the one check the build cannot do itself: the collector against two or three real Windows hosts, reading logons that really crossed the network and clocks that really differ. You run it once. Allow about an hour if the machines exist. Only use lab machines you own that hold nothing real.

## What you need

- Two or three machines (virtual is fine) with Windows Server 2019 or 2022, for example the free evaluation editions from Microsoft. No cost if you have somewhere to run them. Three is better: only then do two hosts log on to each other without the first one.
- They reach each other **by name**, on TCP 5985 (WinRM) and TCP 445 (file sharing). Use names throughout, not addresses.
- They are all in one domain, or all in a workgroup.
- One account that is a local administrator on every host. In a workgroup, use the built-in `Administrator` with the same password on each. Use a password you use nowhere else.
- This repository on the first host, and Python 3.10 or later on any one machine for the last steps.

The names below are `LAB-A` (the first host, where you type), `LAB-B` and `LAB-C`. Put your own in their place. Every block is for **Windows PowerShell 5.1, run as administrator**.

## 1. Prepare every host

Run this **once** on each host. It saves the settings it changes first, so step 7 can put them back.

```powershell
New-Item -ItemType Directory -Force C:\AFA-Lab-Before | Out-Null
auditpol /backup /file:C:\AFA-Lab-Before\audit.csv
(Get-NetFirewallRule -Name FPS-SMB-In-TCP).Enabled | Set-Content C:\AFA-Lab-Before\smb.txt
# success auditing: logons, process creation, scheduled tasks, service installs
'{0CCE9215-69AE-11D9-BED3-505054503030}','{0CCE922B-69AE-11D9-BED3-505054503030}',
'{0CCE9227-69AE-11D9-BED3-505054503030}','{0CCE9211-69AE-11D9-BED3-505054503030}' |
  ForEach-Object { auditpol /set /subcategory:"$_" /success:enable }
Enable-NetFirewallRule -Name FPS-SMB-In-TCP
Test-WSMan
```

`Test-WSMan` must answer. WinRM is on by default on Windows Server; if it does not answer, run `Enable-PSRemoting -Force` and note that you did, for step 7. In a domain, a group policy can set auditing back; the checker then says "is not audited there".

## 2. Workgroup only: TrustedHosts

Skip this in a domain. Without a domain, Windows only sends a password to hosts you list. Run it on **every** host, because the second host also connects to the third. The first line keeps the old list.

```powershell
(Get-Item WSMan:\localhost\Client\TrustedHosts).Value | Set-Content C:\AFA-Lab-Before\trustedhosts.txt
Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'LAB-A,LAB-B,LAB-C' -Force
```

## 3. Run the harmless activity

On `LAB-A`, from the repository folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
$cred = Get-Credential      # domain: DOMAIN\name    workgroup: Administrator
.\tests\lab\Start-LabActivity.ps1 -ComputerName LAB-B,LAB-C -Credential $cred -ConfirmLab
```

It runs `hostname` and `whoami` on each host over WinRM, lists the `ADMIN$` share, and creates and at once deletes a task and a service named `AFA-LAB-CHECK` that are never started. Then `LAB-B` does the first two against `LAB-C`. It downloads nothing and stores no password. It writes `afa-lab-activity.json`. Every line should end in `done`; if one says `FAILED`, fix the cause and run it again.

## 4. Run the collector

Straight away, in the same window. Keep `AfaLiveMemory.ps1` and `AfaProcessMemory.ps1` beside the collector: the three files travel together. To try the memory checks as well, add `-LiveMemorySeconds 120 -ProcessMemorySeconds 300`. `LAB-A` is in the list on purpose: its clock and its side of the logons count too.

```powershell
.\collector\Invoke-AfaCollect.ps1 -ComputerName LAB-A,LAB-B,LAB-C -Credential $cred -CaseId AFA-LAB -Days 1 -OutputPath .\afa-lab-out
```

Each host must report a clock offset and `collected`. If you collect again, use a new `-OutputPath`: the checker takes one run at a time.

## 5. Run the checker

On the machine with Python, in the repository folder, with `afa-lab-out` and `afa-lab-activity.json` copied there:

```powershell
python -m pip install -r requirements.txt
python tests/lab/check_lab_run.py afa-lab-activity.json afa-lab-out --summary lab-summary.txt
```

| Line | Meaning |
| --- | --- |
| `PASS` | The packages show it. |
| `FAIL` | The log was read, and what it shows is missing or wrong. The command ends with exit code 1. |
| `NOT SEEN` | It could not be judged: not collected, not audited, the action failed, or the logon names no source. It is not a pass. |
| `REVIEW` | A finding beyond the lab activity. Read it and decide whether your own setup explains it. |

A `NOT SEEN` with "it names no source" can appear on `winrm-command`, `scheduled-task` and `service`: some Windows logon records carry neither an address nor a name. That is worth knowing and worth reporting. The `smb-list` lines are then the ones that show the cross-host link.

## 6. What to send back

Only `lab-summary.txt`. It calls your hosts HOST-1, HOST-2 and HOST-3 and holds no name, account or address. Read it once, then paste it into the chat or commit it.

**Never commit or share** `afa-lab-out`, `afa-lab-activity.json` or the screen output: they hold real host names, addresses, accounts and whole event logs, and this repository is public. If a line says `FAIL`, keep those files on your side until it is understood.

## 7. Undo everything

On `LAB-A`, only if step 3 warned that cleanup was not confirmed:

```powershell
.\tests\lab\Start-LabActivity.ps1 -ComputerName LAB-B,LAB-C -Credential $cred -ConfirmLab -CleanupOnly
```

On every host:

```powershell
auditpol /restore /file:C:\AFA-Lab-Before\audit.csv
if ((Get-Content C:\AFA-Lab-Before\smb.txt) -eq 'False') { Disable-NetFirewallRule -Name FPS-SMB-In-TCP }
if (Test-Path C:\AFA-Lab-Before\trustedhosts.txt) {
  Set-Item WSMan:\localhost\Client\TrustedHosts -Value "$(Get-Content C:\AFA-Lab-Before\trustedhosts.txt)" -Force
}
Get-ChildItem C:\Windows\Temp -Directory -Filter 'AFA-*'    # must list nothing
Remove-Item C:\AFA-Lab-Before -Recurse
```

If you had to run `Enable-PSRemoting`, `Disable-PSRemoting -Force` turns it off again and prints what else to reset. When you no longer need them, delete `afa-lab-out` and `afa-lab-activity.json`, or simply delete the lab machines.

## What this proves, and what it does not

It proves that, on these hosts, the collector works across several real machines at once, every package arrives intact with its raw logs, each clock is measured, and a logon that really went from one host to another is found and linked by the analyzer.

It does not prove that AFA detects an attack: nothing here is one. It does not cover other Windows versions, busy servers, long time windows, hosts behind a security product, or a clock that changed between the activity and the collection. A clock check is only as telling as the difference between the clocks, so hosts that agree to the millisecond test it less than hosts that do not.
