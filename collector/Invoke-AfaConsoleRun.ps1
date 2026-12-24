<#
.SYNOPSIS
  Runs the collector for the console's "Collect memory" button. Not meant to be started by hand.

.DESCRIPTION
  The console writes one small file that says which host, which case and which checks. This script reads
  it, has Windows ask for the account, runs Invoke-AfaCollect.ps1 beside it, and writes down how far it
  got, so that the console can show it. Every value is handed over as a value and never becomes part of
  a command. The account stays in this window: it is not written to a file and not given to the console.

  It adds nothing to what the collector does, and changes nothing on a host by itself.
#>
param(
  [Parameter(Mandatory = $true)] [string]$Job,
  [string]$Collector
)
# not as the parameter's default: Windows PowerShell 5.1 does not know $PSScriptRoot there yet
if (-not $Collector) { $Collector = Join-Path $PSScriptRoot 'Invoke-AfaCollect.ps1' }
$ErrorActionPreference = 'Stop'
$folder = Split-Path -Parent (Resolve-Path -LiteralPath $Job).ProviderPath
$utf8 = New-Object System.Text.UTF8Encoding($false)
$logFile = Join-Path $folder 'run.log'
$troubles = New-Object System.Collections.ArrayList

function Set-State([string]$state, [string]$detail = '') {
  $body = [ordered]@{ state = $state; detail = $detail; at = (Get-Date).ToUniversalTime().ToString('o'); process = $PID }
  [System.IO.File]::WriteAllText((Join-Path $folder 'state.json'), (ConvertTo-Json -InputObject $body), $utf8)
}
function Add-Line([string]$line) {
  try { [System.IO.File]::AppendAllText($logFile, $line.TrimEnd() + "`n", $utf8) } catch { }      # the log is a help, never a reason to stop
}

try {
  $j = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Job).ProviderPath) | ConvertFrom-Json
  $where = $(if ($j.local) { 'this computer' } else { "$($j.computer)" })
  try { $Host.UI.RawUI.WindowTitle = "AFA: collecting from $where" } catch { }
  $give = @{ CollectionProfile = "$($j.profile)"; Days = [int]$j.days; OutputPath = $folder; LiveMemorySeconds = [int]$j.live_memory_seconds; ProcessMemorySeconds = [int]$j.process_memory_seconds }
  if ($j.case_id) { $give.CaseId = "$($j.case_id)" }
  if ($j.no_lsass_read) { $give.NoLsassRead = $true }
  foreach ($k in @{ file_scan_seconds = 'FileScanSeconds'; journal_seconds = 'JournalSeconds'; max_events = 'MaxEvents'; host_timeout_seconds = 'HostTimeoutSeconds' }.GetEnumerator()) {
    if ($null -ne $j.($k.Key)) { $give[$k.Value] = [int]$j.($k.Key) }
  }
  if ($j.hash_all) { $give.HashAll = $true }
  if ($j.no_raw_logs) { $give.NoRawLogs = $true }
  $stop = Join-Path $folder 'stop'
  if ($j.local -and $j.capture -and $j.capture.way) {
    $give.CaptureMemory = "$($j.capture.way)"; $give.MemoryPath = "$($j.capture.place)"
    if ($j.capture.host_disk) { $give.MemoryOnHostDisk = $true }
    if ($j.capture.tool) { $give.MemoryTool = "$($j.capture.tool)"; $give.MemoryToolSha256 = "$($j.capture.sha256)"; $give.MemoryToolArguments = "$($j.capture.arguments)" }
  }
  if (-not $j.local) {
    $names = @($(if ($j.hosts) { $j.hosts | ForEach-Object { "$($_.computer)" } } else { "$($j.computer)" }))
    if ($names.Count -gt 1) { $where = "$($names.Count) hosts" }
    $give.ComputerName = $names
    $give.StopFile = $stop          # the collector itself ends the work on the hosts and takes its staging folder away
    if ($j.ask_account) {
      Set-State 'account'
      Write-Host "Windows asks for an account that is an administrator on $where. AFA does not see or keep the password."
      $account = $null
      try { $account = Get-Credential -Message "An account that is an administrator on $where" -ErrorAction Stop } catch { }
      if (-not $account) { Set-State 'failed' 'No account was given, so nothing was collected.'; exit 1 }
      $give.Credential = $account
    }
  }
  if (Test-Path -LiteralPath $stop) { Set-State 'failed' 'Stopped from the console, before anything was collected.'; exit 1 }
  Set-State 'running'
  if ($j.local -and -not $give.CaptureMemory) {
    # on this computer the collection runs in this very window, so a second thread watches for the console's Stop.
    # It leaves nothing on the machine: what was written so far is in the run's own folder and is not used
    $watch = [powershell]::Create()
    [void]$watch.AddScript({
      param($stop, $state)
      while (-not [System.IO.File]::Exists($stop)) { Start-Sleep -Milliseconds 400 }
      $last = ''; try { $last = [System.IO.File]::ReadAllText($state) } catch { }
      if ($last -match '"state":\s*"(done|failed)"') { return }        # it ended by itself in the meantime, and that stands
      [System.IO.File]::WriteAllText($state, '{"state": "failed", "detail": "Stopped from the console. What it had collected so far is not used."}')
      [Environment]::Exit(1)
    }).AddArgument($stop).AddArgument((Join-Path $folder 'state.json'))
    [void]$watch.BeginInvoke()
  }
  Write-Host "Collecting from $where. Keep this window open. Press Ctrl+C to stop."
  $ErrorActionPreference = 'Continue'
  & $Collector @give *>&1 | ForEach-Object {
    $line = "$_"
    if ($_ -is [System.Management.Automation.WarningRecord]) { [void]$troubles.Add($line.Trim()); $line = "WARNING: $line" }
    elseif ($_ -is [System.Management.Automation.ErrorRecord]) { [void]$troubles.Add($line.Trim()); $line = "ERROR: $line" }
    Write-Host $line
    Add-Line $line
  }
  $made = @(Get-ChildItem -LiteralPath $folder -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'manifest.json') })
  if ($made.Count) { Set-State 'done' $made[0].Name; exit 0 }
  if (Test-Path -LiteralPath $stop) {
    # what may still lie on a host is said with it, never dropped
    $left = @($troubles | Where-Object { $_ -match 'Delete that folder|staging folder' })
    Set-State 'failed' ((@('Stopped from the console, before a host was finished.') + $left) -join ' '); exit 1
  }
  Set-State 'failed' $(if ($troubles.Count) { (@($troubles) | Select-Object -First 3) -join ' ' } else { 'The collector ended without a package.' })
  exit 1
} catch {
  Add-Line "ERROR: $($_.Exception.Message)"
  try { Set-State 'failed' "$($_.Exception.Message)" } catch { }
  exit 1
}
