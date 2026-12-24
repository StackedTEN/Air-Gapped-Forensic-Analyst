<#
.SYNOPSIS
  Collects from the computer it is started on, from a USB drive that the console wrote. Collect-this-computer.cmd starts it.

.DESCRIPTION
  For a host that cannot be reached over the network. settings.json beside it holds the case number, the choices made on
  the console's page, and what the customer said must never be touched. It looks at this computer's own name and addresses
  first: when one of them is on that list, nothing is collected.

  It writes to the drive only. It contacts no other machine, changes no setting and asks for no password.
#>
param(
  [Parameter(Mandatory = $true)] [string]$Settings,
  [string]$Collector,
  [switch]$Hold,              # keep the window open at the end, when it was opened only for this
  [string[]]$Names,           # the next two are for the tests: what this computer calls itself, and where it is
  [string[]]$Addresses
)
$ErrorActionPreference = 'Stop'
if (-not $Collector) { $Collector = Join-Path $PSScriptRoot 'Invoke-AfaCollect.ps1' }

function Get-MyNames {
  $own = @("$env:COMPUTERNAME", [System.Net.Dns]::GetHostName())
  try { $p = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties(); if ($p.DomainName) { $own += "$($p.HostName).$($p.DomainName)" } } catch { }
  $cs = Get-CimInstance Win32_ComputerSystem      # when the domain cannot be read, the run stops: *.plant.example may mean this one
  if ($cs.PartOfDomain) { $own += "$($cs.Name).$($cs.Domain)" }
  return @($own | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
}
function Get-MyAddresses {
  return @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { $_.GetIPProperties().UnicastAddresses } | ForEach-Object { ("$($_.Address)" -split '%')[0] } | Select-Object -Unique)
}
# Does a connection that is up and leads somewhere say where this computer stands? The switch of a virtual machine does not.
function Test-Placed {
  return [bool]@([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { "$($_.OperationalStatus)" -eq 'Up' } | ForEach-Object { $_.GetIPProperties() } |
    Where-Object { @($_.GatewayAddresses | Where-Object { "$($_.Address)" -notmatch '^(0\.0\.0\.0|::)$' }).Count -and @($_.UnicastAddresses | Where-Object { Test-Telling (("$($_.Address)" -split '%')[0]) }).Count }).Count
}
function Get-Short([string]$name) { return ($name -split '\.')[0] }
# An address that says where this computer stands. A computer that was cut off has none left.
function Test-Telling([string]$text) {
  $a = $null
  return [System.Net.IPAddress]::TryParse($text, [ref]$a) -and -not [System.Net.IPAddress]::IsLoopback($a) -and -not $a.IsIPv6LinkLocal -and "$a" -notmatch '^(169\.254\.|0\.0\.0\.0$)'
}

# Why this computer is on the customer's list, or ''. A rule nobody can read stops the run: it may have been meant for this one.
function Get-Exclusion([string[]]$rules, [string[]]$names, [string[]]$addresses, [bool]$placed) {
  foreach ($rule in $rules) {
    $x = "$rule".Trim().TrimEnd('.').ToLowerInvariant()
    if (-not $x) { continue }
    $ip, $bits = $x -split '/', 2
    $net = $null
    if ($ip -match '^[0-9a-f.:]+$' -and ($ip -match ':' -or $ip -match '^\d+(\.\d+){3}$') -and [System.Net.IPAddress]::TryParse($ip, [ref]$net)) {
      $nb = $net.GetAddressBytes(); $most = 8 * $nb.Length
      if ($null -eq $bits) { $bits = $most }
      if ("$bits" -notmatch '^\d{1,3}$' -or [int]$bits -gt $most) { return "$rule cannot be read, and it may mean this computer" }
      if ($net.IsIPv4MappedToIPv6) { $net = $net.MapToIPv4(); $nb = $net.GetAddressBytes(); $bits = [math]::Max([int]$bits - 96, 0) }
      foreach ($a in $addresses) {
        $mine = $null
        if (-not [System.Net.IPAddress]::TryParse($a, [ref]$mine)) { continue }
        if ($mine.IsIPv4MappedToIPv6) { $mine = $mine.MapToIPv4() }
        $b = $mine.GetAddressBytes(); if ($b.Length -ne $nb.Length) { continue }
        $same = $true
        for ($i = 0; $i -lt $b.Length -and $same; $i++) {
          $left = [int]$bits - 8 * $i
          if ($left -le 0) { break }
          $mask = $(if ($left -ge 8) { 255 } else { 256 - [int][math]::Pow(2, 8 - $left) })
          $same = ($b[$i] -band $mask) -eq ($nb[$i] -band $mask)
        }
        if ($same) { return "$a is in $rule" }
      }
      if (-not $placed) { return "it has no connection that leads anywhere now, so it cannot be told whether $rule means it" }
      continue
    }
    if ($x -notmatch '^[a-z0-9_.*?-]+$') { return "$rule cannot be read, and it may mean this computer" }
    $wild = $x -match '[*?]'
    $domain = @($names | Where-Object { $_ -match '\.' }).Count
    foreach ($n in $names) {
      $short = $n -notmatch '\.'
      $hit = $n -like $x -or (Get-Short $n) -like $x
      if (-not $wild) { $hit = $hit -or $n.EndsWith(".$x", [System.StringComparison]::Ordinal) -or ((Get-Short $x) -eq (Get-Short $n) -and (($short -and -not $domain) -or $x -notmatch '\.')) }
      elseif ($short -and -not $domain -and $x -match '\.' -and $n.StartsWith(($x -split '[*?.]')[0], [System.StringComparison]::Ordinal)) { return "it is in no domain, so it cannot be told whether $rule means it" }
      if ($hit) { return "$n is meant by $rule" }
    }
  }
  return ''
}

try {
$kit = Split-Path -Parent (Resolve-Path -LiteralPath $Settings).ProviderPath
$s = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Settings).ProviderPath) | ConvertFrom-Json
if (-not $Names) { $Names = Get-MyNames }
if ($PSBoundParameters.ContainsKey('Addresses')) { $placed = [bool]@($Addresses | Where-Object { Test-Telling $_ }).Count } else { $Addresses = Get-MyAddresses; $placed = Test-Placed }
$Names = @($Names | ForEach-Object { $_.ToLowerInvariant() })
if ($null -eq $s.exclude) { throw 'settings.json does not say what must never be touched, so nothing is collected. Write the drive again from the console' }
$why = Get-Exclusion @($s.exclude) $Names $Addresses $placed
if ($why) {
  Write-Host ''
  Write-Host "  STOP. This computer is, or may be, one that the customer said must not be touched: $why." -ForegroundColor Red
  Write-Host '  Nothing was collected and nothing was changed. Take the drive out.'
  exit 3
}
$out = Join-Path $kit 'collections'
[void](New-Item -ItemType Directory -Force -Path $out)
$give = @{ CaseId = "$($s.case_id)"; OutputPath = $out; CollectionProfile = "$($s.profile)"; Days = [int]$s.days; FileScanSeconds = [int]$s.file_scan_seconds; JournalSeconds = [int]$s.journal_seconds
           MaxEvents = [int]$s.max_events; LiveMemorySeconds = [int]$s.live_memory_seconds; ProcessMemorySeconds = [int]$s.process_memory_seconds }
foreach ($k in @{ no_lsass_read = 'NoLsassRead'; hash_all = 'HashAll'; no_raw_logs = 'NoRawLogs' }.GetEnumerator()) { if ($s.($k.Key) -eq $true) { $give[$k.Value] = $true } }
Write-Host "  Collecting from $($Names[0]) for case $($s.case_id). It only reads. Leave this window open and the drive in place."
$before = @(Get-ChildItem -LiteralPath $out -Directory | ForEach-Object { $_.Name })
$ErrorActionPreference = 'Continue'          # the collector is written for it: one unreadable thing is noted there and the rest goes on
& $Collector @give
$ErrorActionPreference = 'Stop'
$made = @(Get-ChildItem -LiteralPath $out -Directory | Where-Object { $before -notcontains $_.Name -and (Test-Path -LiteralPath (Join-Path $_.FullName 'manifest.json')) })
Write-Host ''
if (-not $made.Count) { Write-Host '  NOTHING WAS COLLECTED. The lines above say why.' -ForegroundColor Red; exit 1 }
Write-Host "  Done: $($made[0].Name)" -ForegroundColor Green
Write-Host '  Eject the drive properly. The next computer can follow with the same drive.'
exit 0
} catch {
  Write-Host "  NOTHING WAS FINISHED. $($_.Exception.Message)" -ForegroundColor Red
  exit 1
} finally {
  if ($Hold) { [void](Read-Host '  Press Enter to close this window') }
}
