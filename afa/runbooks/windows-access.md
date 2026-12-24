# Windows: let our collector in, or run it for us

For: the Windows administrator. Time: 15 minutes, plus 10 minutes to 2 hours for each server while the collector runs by itself.

Our collector only reads. It installs nothing. On a server that it reaches over the network it makes one temporary folder, `C:\Windows\Temp\AFA-` and twelve characters, for copies of the logs, and removes it at the end. It does not look for passwords and does not take the content of your documents. But it copies event logs and command lines, and somebody may have typed a password there. Treat what it collects as confidential.

## What we need

1. **A domain account of its own**, for example `ir-collector`, that is an administrator on the servers to look at: put it into their local Administrators group by Group Policy. A domain controller has no local administrators. There it needs the domain's own Administrators group, so add it only for the hours of the collection. Do not reuse an existing account, and do not use a local account, because Windows usually refuses those over the network. Make a new long password and tell it to us by phone. Write down when you made the account, and delete it at the end.
2. **PowerShell remoting (WinRM)** from our workstation to these servers, TCP port 5985 or 5986. On Windows Server it is on by default. Test it from our workstation, with the new account. It should answer with the server's name:

```powershell
Invoke-Command -ComputerName <server name> -Credential (Get-Credential) { hostname }
```

3. **A note to your security team or provider.** One account that signs in on many servers looks like an attack. They should expect it and not block it. We never ask them to switch a protection off.

## Workstations

On Windows 10 and 11 remoting is off by default. If we need some of them, switch it on for these machines only, by Group Policy: the WinRM service started, "Allow remote server management through WinRM" with `*` as the filter (it names the addresses on which the machine itself listens, not who may come), and an inbound firewall rule for TCP 5985 that lets in our workstation's address only. Take back all three afterwards: `Disable-PSRemoting` alone does not undo them. Write both times into your notes.

## If there is no way in over the network

We can bring or send you a USB drive that holds everything. On each machine: put it in, double-click `Collect-this-computer.cmd`, say yes when Windows asks for administrator rights, and wait until the window says "Done". It writes to the drive only, and it stops on a machine whose name or present address is on your list of what must never be touched. If such a machine was moved to another network or is listed only by an alias, do not start it there. Then give the drive back to us. Do not mail it unencrypted.

Without such a drive, run it from a share, in a PowerShell window started as administrator. Copy the whole `collector` folder, not only one file. We give you the exact line with your case number. It looks like this:

```powershell
powershell -ExecutionPolicy Bypass -File \\<server>\<share>\collector\Invoke-AfaCollect.ps1 -CaseId <case number> -Days 30 -OutputPath \\<server>\<share>\afa-collections
```

Then send us the `.zip` file it wrote.

## Do not

- Do not restart the server before the collector ran.
- Do not run cleaning tools or Windows Update first.
