# Windows: let our collector in, or run it for us

For: the Windows administrator. Time: 15 minutes, plus 10 minutes to 2 hours for each server while the collector runs by itself.

Our collector only reads. It installs nothing. On a server that it reaches over the network it makes one temporary folder, `C:\Windows\Temp\AFA-` and twelve characters, for copies of the logs, and removes it at the end. It does not collect passwords or the content of your documents.

## What we need

1. **An account of its own**, for example `ir-collector`, that is a local administrator on the servers to look at. Do not reuse an existing account. Make a new long password and tell it to us by phone. Write down when you made the account, and delete it at the end.
2. **PowerShell remoting (WinRM)** from our workstation to these servers, TCP port 5985 or 5986. On Windows Server it is on by default. Test it from our workstation:

```powershell
Test-WSMan <server name>
```

3. **A note to your security team or provider.** One account that signs in on many servers looks like an attack. They should expect it and not block it. We never ask them to switch a protection off.

## Workstations

On Windows 10 and 11 remoting is off by default. If we need some of them, switch it on for these machines only, by Group Policy: the WinRM service started, "Allow remote server management through WinRM" with our workstation's address as the filter, and an inbound firewall rule for TCP 5985 from that address only. Take back all three afterwards: `Disable-PSRemoting` alone does not undo them. Write both times into your notes.

## If there is no way in over the network

Run it on the machine itself, from a USB drive or a share, in a PowerShell window started as administrator. Copy the whole `collector` folder, not only one file. We give you the exact line with your case number. It looks like this:

```powershell
powershell -ExecutionPolicy Bypass -File E:\collector\Invoke-AfaCollect.ps1 -CaseId <case number> -Days 30 -OutputPath E:\afa-collections
```

Then send us the `.zip` file it wrote.

## Do not

- Do not restart the server before the collector ran.
- Do not run cleaning tools or Windows Update first.
