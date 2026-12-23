# vCenter Server: sign-ins and events

For: the VMware administrator. Time: 30 minutes. You need: an administrator's account in vCenter and a workstation with PowerCLI.

vCenter keeps its events for 30 days unless someone changed that. After that they are gone. If yours are kept longer, put the larger number into the line below.

## Steps

1. **Do not restart or update the appliance.** Leave it as it is.
2. **Export the events** on the workstation. Put your server's name in the first line:

```powershell
Connect-VIServer vcenter.corp.example
Get-VIEvent -Start (Get-Date).AddDays(-30) -Finish (Get-Date) -MaxSamples ([int]::MaxValue) |
  Select-Object @{n='Time';e={$_.CreatedTime.ToUniversalTime().ToString('o')}}, @{n='Type';e={if ($_.EventTypeId) {$_.EventTypeId} else {$_.GetType().Name}}},
    UserName, @{n='IpAddress';e={$_.IpAddress}}, @{n='UserAgent';e={$_.UserAgent}}, @{n='Vm';e={$_.Vm.Name}}, @{n='Host';e={$_.Host.Name}}, Key, FullFormattedMessage |
  Export-Csv vcenter-events.csv -NoTypeInformation -Encoding UTF8
```

3. **Copy the sign-in log** from the appliance: `/var/log/audit/sso-events/audit_events.log` and the older ones beside it. If you cannot reach the files, make a support bundle in the appliance's management page (port 5480) and send that.
4. Hand the files over as the runbook "How to hand files to us" says.

## Do not

- Do not use the plain "Export" button for the events. It leaves out the kind of event and the time zone, and we need both.
