# Stands in for Invoke-AfaCollect.ps1 in the tests of the console's button. It contacts nothing: it says
# what it was given, waits, and copies a package that the test made. Names decide what happens.
param([string]$CollectionProfile, [string[]]$ComputerName, [System.Management.Automation.PSCredential]$Credential, [string]$CaseId = 'IR-OWN', [int]$Days,
      [int]$LiveMemorySeconds, [int]$ProcessMemorySeconds, [switch]$NoLsassRead, [string]$OutputPath)
[System.IO.File]::WriteAllText((Join-Path $OutputPath 'given.json'), (ConvertTo-Json -InputObject ([ordered]@{ computer = "$ComputerName"; count = @($ComputerName).Count; case_id = $CaseId; days = $Days; profile = $CollectionProfile
  live = $LiveMemorySeconds; process = $ProcessMemorySeconds; no_lsass = [bool]$NoLsassRead; account = $(if ($Credential) { $Credential.UserName } else { '' }) })))
Write-Host "AFA triage collector (stand-in)"
if ($env:AFA_TEST_FAILS) { Write-Warning "  could not open a session: [$ComputerName] Connecting to remote server failed."; return }
if ($env:AFA_TEST_THROWS) { throw 'a broken collector' }
Write-Host "collecting from 1 host(s), up to 16 at a time ..."
Start-Sleep -Milliseconds ([int]"0$env:AFA_TEST_WAIT")
Copy-Item -Recurse -LiteralPath $env:AFA_TEST_PACKAGE -Destination (Join-Path $OutputPath 'IR_package_1')
Write-Host "collected $ComputerName"
