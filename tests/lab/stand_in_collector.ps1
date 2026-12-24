# Stands in for Invoke-AfaCollect.ps1 in the tests of the console's button. It contacts nothing: it says
# what it was given, waits, and copies a package that the test made. Names decide what happens.
param([string]$CollectionProfile, [string[]]$ComputerName, [System.Management.Automation.PSCredential]$Credential, [string]$CaseId = 'IR-OWN', [int]$Days,
      [int]$LiveMemorySeconds, [int]$ProcessMemorySeconds, [switch]$NoLsassRead, [string]$OutputPath,
      [int]$FileScanSeconds = -1, [int]$JournalSeconds = -1, [int]$MaxEvents = -1, [int]$HostTimeoutSeconds = -1, [switch]$HashAll, [switch]$NoRawLogs, [string]$StopFile,
      [string]$CaptureMemory, [string]$MemoryPath, [switch]$MemoryOnHostDisk, [string]$MemoryTool, [string]$MemoryToolSha256, [string]$MemoryToolArguments)
[System.IO.File]::WriteAllText((Join-Path $OutputPath 'given-more.json'), (ConvertTo-Json -InputObject ([ordered]@{ names = @($ComputerName); file_scan = $FileScanSeconds; journal = $JournalSeconds; max_events = $MaxEvents; timeout = $HostTimeoutSeconds
  hash_all = [bool]$HashAll; no_raw = [bool]$NoRawLogs; stop = $StopFile; capture = $CaptureMemory; place = $MemoryPath; host_disk = [bool]$MemoryOnHostDisk; tool = $MemoryTool; sha256 = $MemoryToolSha256; arguments = $MemoryToolArguments })))
[System.IO.File]::WriteAllText((Join-Path $OutputPath 'given.json'), (ConvertTo-Json -InputObject ([ordered]@{ computer = "$ComputerName"; count = @($ComputerName).Count; case_id = $CaseId; days = $Days; profile = $CollectionProfile
  live = $LiveMemorySeconds; process = $ProcessMemorySeconds; no_lsass = [bool]$NoLsassRead; account = $(if ($Credential) { $Credential.UserName } else { '' }) })))
Write-Host "AFA triage collector (stand-in)"
if ($env:AFA_TEST_FAILS) { Write-Warning "  could not open a session: [$ComputerName] Connecting to remote server failed."; return }
if ($env:AFA_TEST_THROWS) { throw 'a broken collector' }
Write-Host "collecting from 1 host(s), up to 16 at a time ..."
$until = [DateTime]::UtcNow.AddMilliseconds([int]"0$env:AFA_TEST_WAIT")
while ([DateTime]::UtcNow -lt $until) { if ($StopFile -and (Test-Path -LiteralPath $StopFile)) { Write-Warning "  ${ComputerName}: given up, it was stopped by the operator"; if ($env:AFA_TEST_LEAVES) { Write-Warning "  ${ComputerName}: copies of its logs may still be in %SystemRoot%\Temp\AFA-0123456789ab. Delete that folder there." }; return }; Start-Sleep -Milliseconds 100 }
if ($env:AFA_TEST_PACKAGES) {       # several hosts: a package for each folder named, and a warning for the rest
  $n = 0
  foreach ($p in $env:AFA_TEST_PACKAGES -split '\|') { $n++; Copy-Item -Recurse -LiteralPath $p -Destination (Join-Path $OutputPath "IR_package_$n") }
  foreach ($c in @($ComputerName) | Select-Object -Skip $n) { Write-Warning "  could not open a session: [$c] Connecting to remote server failed." }
  return
}
Copy-Item -Recurse -LiteralPath $env:AFA_TEST_PACKAGE -Destination (Join-Path $OutputPath 'IR_package_1')
Write-Host "collected $ComputerName"
