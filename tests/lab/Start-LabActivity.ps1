<#
.SYNOPSIS
  Harmless cross-host activity for the AFA lab check (docs/lab-check.md). Lab machines only.

.DESCRIPTION
  Run it on the first lab host. It makes ordinary administrative logons from this host to each
  host in -ComputerName, and from each of those to the next, so the collector has genuine
  cross-host records to read:
    winrm-command   runs `hostname` and `whoami` over WinRM
    smb-list        lists the ADMIN$ share (names only; no file is opened)
    scheduled-task  creates, then deletes, a task named AFA-LAB-CHECK that has no trigger
    service         creates, then deletes, a stopped service named AFA-LAB-CHECK
  The task and the service would only run `cmd.exe /c exit 0`, and neither is ever started.
  It downloads nothing, changes no setting, clears no log and writes no credential. Its only
  file is the JSON of what it did, from where, to where and when (UTC), for check_lab_run.py.

.PARAMETER ComputerName
  The OTHER lab hosts, by name, in order. Not this host.
.PARAMETER Credential
  An account with local administrator rights on every lab host.
.PARAMETER ConfirmLab
  Required: you confirm these are lab machines you own. Without it the script does nothing.
.PARAMETER CleanupOnly
  Only remove the AFA-LAB-CHECK task and service from every host in -ComputerName.
.PARAMETER OutputPath
  The activity file. Keep it private: it holds real host names, addresses and the account name.

.EXAMPLE
  .\Start-LabActivity.ps1 -ComputerName LAB-B,LAB-C -Credential (Get-Credential) -ConfirmLab
#>
[CmdletBinding()]
param(
  [string[]]$ComputerName,
  [System.Management.Automation.PSCredential]$Credential,
  [switch]$ConfirmLab,
  [switch]$CleanupOnly,
  [string]$OutputPath = (Join-Path (Get-Location) 'afa-lab-activity.json')
)

if (-not $ConfirmLab) {
  Write-Warning 'Nothing was done. Add -ConfirmLab to confirm that every host named is a lab machine you own.'
  exit 2
}
if (-not $ComputerName -or -not $Credential) {
  Write-Warning 'Nothing was done. -ComputerName (the other lab hosts) and -Credential are both needed.'
  exit 2
}
$self = "$env:COMPUTERNAME"
if (@($ComputerName | Where-Object { $_.Split('.')[0] -eq $self }).Count) {
  Write-Warning "Nothing was done. -ComputerName lists the OTHER hosts; leave out this one ($self)."
  exit 2
}

$ErrorActionPreference = 'Stop'
$LabName = 'AFA-LAB-CHECK'
$LabNote = 'AFA lab check: harmless, safe to delete'
$actions = New-Object System.Collections.ArrayList
$hosts = New-Object System.Collections.ArrayList
$cleanup = New-Object System.Collections.ArrayList

function Get-UtcNow { [DateTime]::UtcNow.ToString('o') }

# One action, timed on THIS host's clock. A failure is recorded and the run carries on.
function Invoke-LabAction([string]$Kind, [string]$Source, [string]$Target, [scriptblock]$Do) {
  $a = [ordered]@{ kind = $Kind; source = $Source; target = $Target; started = (Get-UtcNow); finished = ''; ok = $false; error = '' }
  $out = $null
  try { $out = & $Do; $a.ok = $true } catch { $a.error = "$($_.Exception.Message)".Trim() }
  $a.finished = Get-UtcNow
  Start-Sleep -Seconds 3   # so that one action's logon cannot be read as the next one's
  [void]$actions.Add($a)
  Write-Host ("  {0,-15} {1} -> {2}  {3}" -f $Kind, $Source, $Target, $(if ($a.ok) { 'done' } else { "FAILED: $($a.error)" }))
  $out
}

# These blocks run on the lab hosts.
$AboutHost = {
  $ips = @(Get-NetIPAddress | ForEach-Object { "$($_.IPAddress)" -replace '%\d+$', '' } | Where-Object { $_ -notmatch '^(127\.|::1$)' })
  [pscustomobject]@{ computer = $env:COMPUTERNAME; hostname = "$(hostname)"; whoami = "$(whoami)"; addresses = $ips }
}
$ListShare = {
  param($Server, $Cred)
  # a drive for this session only (no -Persist): nothing is stored, and removing it disconnects
  New-PSDrive -Name AFALAB -PSProvider FileSystem -Root "\\$Server\ADMIN$" -Credential $Cred -ErrorAction Stop | Out-Null
  try { @(Get-ChildItem -LiteralPath 'AFALAB:\' -ErrorAction Stop | Select-Object -First 5).Count }
  finally { Remove-PSDrive -Name AFALAB -Force }
}
# Removes only what carries this script's own name AND its own description or command line.
$RemoveLab = {
  param($Name, $Note)
  $t = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
  if ($t -and $t.Description -eq $Note) { Unregister-ScheduledTask -TaskName $Name -Confirm:$false }
  $s = Get-CimInstance Win32_Service -Filter "Name='$Name'"
  if ($s -and $s.PathName -like '*cmd.exe /c exit 0') { sc.exe delete $Name | Out-Null }   # Remove-Service needs PowerShell 6
  for ($i = 0; $i -lt 10; $i++) {   # Windows drops a deleted service once its last handle closes
    if (-not (Get-CimInstance Win32_Service -Filter "Name='$Name'")) { break }
    Start-Sleep -Seconds 1
  }
  # listed with Stop: a refused query must fail here, never read as "gone"
  -not @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskName -eq $Name }) -and
    -not (Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop)
}
$MakeTask = {
  param($Name, $Note)
  if (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue) { throw "a task named $Name already exists" }
  $do = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 0'
  try { Register-ScheduledTask -TaskName $Name -Description $Note -Action $do -ErrorAction Stop | Out-Null }   # no trigger: it never runs
  finally { Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction SilentlyContinue }
}
$MakeService = {
  param($Name, $Note)
  if (Get-Service -Name $Name -ErrorAction SilentlyContinue) { throw "a service named $Name already exists" }
  try { New-Service -Name $Name -Description $Note -BinaryPathName "$env:SystemRoot\System32\cmd.exe /c exit 0" -StartupType Manual -ErrorAction Stop | Out-Null }
  finally { sc.exe delete $Name | Out-Null }
}

$remote = @{ Credential = $Credential; ErrorAction = 'Stop' }
try {
  if (-not $CleanupOnly) {
    Write-Host "AFA lab activity from $self to $($ComputerName -join ', ')"
    $ips = @(try { Get-NetIPAddress | ForEach-Object { "$($_.IPAddress)" -replace '%\d+$', '' } | Where-Object { $_ -notmatch '^(127\.|::1$)' } } catch { })
    [void]$hosts.Add([ordered]@{ used = $self; computer = $self; addresses = $ips })

    foreach ($t in $ComputerName) {
      $about = Invoke-LabAction 'winrm-command' $self $t { Invoke-Command @remote -ComputerName $t -ScriptBlock $AboutHost }
      if (-not $about) { continue }   # no session: nothing else can work on this host
      [void]$hosts.Add([ordered]@{ used = $t; computer = "$($about.computer)"; addresses = @($about.addresses) })
      Invoke-LabAction 'smb-list' $self $t { & $ListShare $t $Credential } | Out-Null
      Invoke-LabAction 'scheduled-task' $self $t { Invoke-Command @remote -ComputerName $t -ScriptBlock $MakeTask -ArgumentList $LabName, $LabNote } | Out-Null
      Invoke-LabAction 'service' $self $t { Invoke-Command @remote -ComputerName $t -ScriptBlock $MakeService -ArgumentList $LabName, $LabNote } | Out-Null
    }

    # Host to host. The WinRM double hop: a session this host opened on B is a network logon
    # that holds no password or ticket B could use again, so B cannot log on to C by itself.
    # The credential is therefore handed to B explicitly with $using: (PowerShell encrypts it
    # with the session's key; it lives in memory there and is never written) and B uses it by name.
    # CredSSP and delegation settings are not needed, and this script never changes them.
    for ($i = 0; $i -lt $ComputerName.Count - 1; $i++) {
      $from = $ComputerName[$i]; $to = $ComputerName[$i + 1]
      Invoke-LabAction 'winrm-command' $from $to {
        Invoke-Command @remote -ComputerName $from -ScriptBlock {
          $cred = $using:Credential
          Invoke-Command -ComputerName $using:to -Credential $cred -ErrorAction Stop -ScriptBlock { hostname; whoami }
        }
      } | Out-Null
      Invoke-LabAction 'smb-list' $from $to {
        Invoke-Command @remote -ComputerName $from -ScriptBlock $ListShare -ArgumentList $to, $Credential
      } | Out-Null
    }
  }
} finally {
  # always, also after an error or Ctrl+C: nothing of ours stays on any host
  foreach ($t in $ComputerName) {
    $c = [ordered]@{ host = $t; removed = $false; error = '' }
    try { $c.removed = [bool](Invoke-Command @remote -ComputerName $t -ScriptBlock $RemoveLab -ArgumentList $LabName, $LabNote) }
    catch { $c.error = "$($_.Exception.Message)".Trim() }
    [void]$cleanup.Add($c)
    if ($c.removed) { Write-Host "  cleanup         ${t}: no $LabName task or service is left" }
    else {
      Write-Warning ("${t}: cleanup is not confirmed $($c.error). On that host run: " +
                     "Unregister-ScheduledTask -TaskName $LabName -Confirm:`$false; sc.exe delete $LabName")
    }
  }
  if (-not $CleanupOnly) {
    $doc = [ordered]@{
      format = 'afa-lab-activity/1'; runner = $self; account = $Credential.UserName
      lab_name = $LabName; hosts = @($hosts); actions = @($actions); cleanup = @($cleanup)
    }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    # no byte order mark: Out-File in Windows PowerShell 5.1 would add one
    [System.IO.File]::WriteAllText($full, (ConvertTo-Json -InputObject $doc -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "wrote $full (private: it holds real names and addresses)"
  }
}
if (@($actions | Where-Object { -not $_.ok }).Count -or @($cleanup | Where-Object { -not $_.removed }).Count) { exit 1 }
exit 0
