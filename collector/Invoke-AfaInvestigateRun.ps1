<#
.SYNOPSIS
  Runs an investigation or a hunt for the console's pages. Not meant to be started by hand: use
  Invoke-AfaSweep.ps1 for that.

.DESCRIPTION
  The console writes one small file that says what was asked for. This script reads it, has Windows ask
  for the account, runs Invoke-AfaSweep.ps1 beside it, and writes down how far it got. Every value is
  handed over as a value and never becomes part of a command. The account stays in this window: it is
  not written to a file and not given to the console.
#>
param(
  [Parameter(Mandatory = $true)] [string]$Job,
  [string]$Loop,
  [string]$Collector
)
# not as defaults of the parameters: Windows PowerShell 5.1 does not know $PSScriptRoot there yet
if (-not $Loop) { $Loop = Join-Path $PSScriptRoot 'Invoke-AfaSweep.ps1' }
if (-not $Collector) { $Collector = Join-Path $PSScriptRoot 'Invoke-AfaCollect.ps1' }
$ErrorActionPreference = 'Stop'
$folder = Split-Path -Parent (Resolve-Path -LiteralPath $Job).ProviderPath
$utf8 = New-Object System.Text.UTF8Encoding($false)
$logFile = Join-Path $folder 'run.log'
$stop = Join-Path $folder 'stop'

function Set-State([string]$state, [string]$detail = '') {
  $body = [ordered]@{ state = $state; detail = $detail; at = (Get-Date).ToUniversalTime().ToString('o'); process = $PID }
  [System.IO.File]::WriteAllText((Join-Path $folder 'state.json'), (ConvertTo-Json -InputObject $body), $utf8)
}
function Add-Line([string]$line) {
  try { [System.IO.File]::AppendAllText($logFile, $line.TrimEnd() + "`n", $utf8) } catch { }      # the log is a help, never a reason to stop
}
$lastError = ''
$show = {
  $line = "$_"
  if ($_ -is [System.Management.Automation.WarningRecord]) { $line = "WARNING: $line" }
  elseif ($_ -is [System.Management.Automation.ErrorRecord]) { $line = "ERROR: $line"; $script:lastError = "$_" }
  Write-Host $line
  Add-Line $line
}

try {
  $j = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Job).ProviderPath) | ConvertFrom-Json
  $what = $(if ($j.kind -eq 'hunt') { 'hunt' } elseif ($j.kind -eq 'collect') { 'collection' } else { 'investigation' })
  try { $Host.UI.RawUI.WindowTitle = "AFA: $what $($j.case_id)" } catch { }
  $full = @{ MaxEvents = [int]$j.max_events; LiveMemorySeconds = [int]$j.live_memory_seconds; ProcessMemorySeconds = [int]$j.process_memory_seconds }
  if ($j.no_lsass_read) { $full.NoLsassRead = $true }
  $give = @{ Packages = "$($j.packages)"; OutputPath = "$($j.run)"; Collector = $Collector; Python = "$($j.python)"; CaseId = "$($j.case_id)"; Days = [int]$j.days; MaxRounds = [int]$j.max_rounds
             MaxHosts = [int]$j.max_hosts; HostTimeoutSeconds = 60 * [int]$j.host_minutes; CollectWith = $full; StopFile = $stop }
  if ($j.operator) { $give.Operator = "$($j.operator)" }
  if ($j.domain) { $give.Domain = "$($j.domain)" }
  if (@($j.scope).Count) { $give.Scope = @($j.scope | ForEach-Object { "$_" }) }
  if (@($j.exclude).Count) { $give.Exclude = @($j.exclude | ForEach-Object { "$_" }) }
  if (@($j.start_with).Count) { $give.StartWith = @($j.start_with | ForEach-Object { "$_" }) }
  if ($j.iocs) { $give.Iocs = "$($j.iocs)" }
  if ($j.kind -eq 'collect') { $give.OnlyCollect = $true; if ($j.start -eq 'host' -and -not @($j.start_with | Where-Object { $_ }).Count) { throw 'the list of hosts is empty' } }
  if ($j.targets_only) { $give.TargetsOnly = $true }
  if ($j.ask_each_round) { $give.ConfirmEachRound = $true }
  if ($j.kind -eq 'hunt') { $give.Hunt = $true; $give.MaxHuntHosts = [int]$j.max_hunt_hosts; $give.HuntWith = @{ Days = [int]$j.days; MaxEvents = [int]$j.max_events }; if ($j.follow) { $give.FollowLeads = $true } }
  if ($j.ask_account) {
    Set-State 'account'
    Write-Host "Windows asks for an account that is an administrator on the hosts in the authorized scope. AFA does not see or keep the password."
    $account = $null
    try { $account = Get-Credential -Message "An account that is an administrator on the hosts in the authorized scope" -ErrorAction Stop } catch { }
    if (-not $account) { Set-State 'failed' 'No account was given, so nothing was contacted.'; exit 1 }
    $give.Credential = $account
  }
  if (Test-Path -LiteralPath $stop) { Set-State 'failed' 'Stopped from the console, before anything was contacted.'; exit 1 }
  Set-State 'running'
  $ErrorActionPreference = 'Continue'
  $beside = @{ linux = @($j.beside.linux | Where-Object { $_ }); esxi = @($j.beside.esxi | Where-Object { $_ }) }
  if ($j.servers) {
    # Linux and ESXi servers first: ssh asks its questions in this window, while the person who started the run is still there
    Push-Location (Join-Path $PSScriptRoot '..')
    try { & "$($j.python)" -m afa.serverruns $Job --part } finally { Pop-Location }
    $list = Join-Path (Join-Path $folder 'servers') 'run.json'
    $give.Servers = @($(if (Test-Path -LiteralPath $list) { ([System.IO.File]::ReadAllText($list) | ConvertFrom-Json).servers } else { $j.servers.rows }) | ForEach-Object { "$($_.host)" })
    foreach ($s in 'linux', 'esxi') { $at = Join-Path (Join-Path $folder 'servers') $s; if (@(Get-ChildItem -LiteralPath $at -Filter '*.afa' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*-not-finished.afa' }).Count) { $beside[$s] += $at } }
    if ($j.start -eq 'servers' -and -not ($beside.linux.Count + $beside.esxi.Count)) { Set-State 'failed' 'No Linux server or ESXi host could be collected, so there is nothing to begin with. The table says why.'; exit 1 }
    if (Test-Path -LiteralPath $stop) { Set-State 'failed' 'Stopped from the console, after the servers.'; exit 1 }
  }
  if ($beside.linux.Count) { $give.Linux = $beside.linux }
  if ($beside.esxi.Count) { $give.Esxi = $beside.esxi }
  if ($j.start -eq 'here') {
    # this computer is the first machine: collected here, without the network. The loop itself never contacts it.
    Write-Host "Collecting from this computer first. Keep this window open."
    # the beginning is looked for on the first host: it is read as far back as a collection goes
    $own = @{ CaseId = "$($j.case_id)"; Days = 365; OutputPath = "$($j.packages)" } + $full
    if ($j.operator) { $own.Operator = "$($j.operator)" }
    & $Collector @own *>&1 | ForEach-Object $show
    if (-not @(Get-ChildItem -LiteralPath "$($j.packages)" -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'manifest.json') }).Count) { Set-State 'failed' "This computer could not be collected. $lastError".Trim(); exit 1 }
  }
  Write-Host "The $what runs by itself. Keep this window open. Stop it from the console, so that nothing stays behind on a host."
  & $Loop @give *>&1 | ForEach-Object $show
  $record = Join-Path "$($j.run)" 'sweep-run.json'
  $r = $null; if (Test-Path -LiteralPath $record) { try { $r = [System.IO.File]::ReadAllText($record) | ConvertFrom-Json } catch { } }
  if ($r -and $r.finished_at -and "$($r.stopped)" -notlike 'an error:*') { Set-State 'done' "$($r.stopped)"; exit 0 }
  Set-State 'failed' $(if ($r -and $r.stopped) { "$($r.stopped)" } elseif ($lastError) { $lastError } else { "The $what ended without an answer." })
  exit 1
} catch {
  Add-Line "ERROR: $($_.Exception.Message)"
  try { Set-State 'failed' "$($_.Exception.Message)" } catch { }
  exit 1
}
