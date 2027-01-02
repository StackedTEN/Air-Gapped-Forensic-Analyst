<#
.SYNOPSIS
  Invoke-AfaSweep: a sweep that picks its own hosts. Runs on the operator's workstation, in rounds,
  inside a scope that is set once. It can begin with one machine (-StartWith), with packages that are
  there already, with indicators (-Iocs), or with a hunt over the whole scope (-Hunt).

  Each round: the analyzer reads the packages so far and names the indicators and the machines to
  look at next. The hosts of the scope get a light check for the indicators (Invoke-AfaCollect.ps1
  -Sweep). Hosts that hit, and hosts the evidence names, are collected in full and verified. The next
  round starts from what they show. It stops when a round adds no host.

  No host outside the scope is ever contacted. Each round's host list, with the reason for each
  host, is written before that round contacts it. On the hosts it does what the collector does and
  nothing else: it reads. The analyzer itself never touches the network.

.PARAMETER Packages
  The folder with the case's packages. New packages are added to it. It may be empty when -Iocs is given.
.PARAMETER Domain
  Scope: every enabled computer account of this domain (for example corp.example), read from Active
  Directory over LDAP. Nothing is installed and nothing in the directory is changed.
.PARAMETER Scope
  Scope: host names, addresses, IPv4 networks (10.0.4.0/24; at most 1,024 addresses each) and OUs
  (OU=Servers,DC=corp,DC=example), in any mix. A file: -Scope (Get-Content hosts.txt).
.PARAMETER Exclude
  Host names (* is allowed), addresses, networks and OUs that are never contacted. This always wins.
.PARAMETER TargetsOnly
  Check only the hosts the evidence names, not the whole scope. They still have to be in the scope.
.PARAMETER Iocs
  An intel list (one indicator per line) to look for beside the ones the analysis finds.
.PARAMETER StartWith
  The first machine of the investigation, or several: collected in full before the first round. They
  have to be in the scope like every other machine.
.PARAMETER OnlyCollect
  Collect the machines of -StartWith, or without it every machine of the scope up to -MaxHosts, and
  end there: no light check and no further round. The scope and the exclusions count as always.
.PARAMETER Hunt
  Before anything else, collect every host of the scope lightly and compare them with each other
  (afa hunt): what stands out by its timing, its numbers or its rarity. Needs no indicator. The
  light packages go to <OutputPath>\hunt\packages and are never mixed with the case's own.
.PARAMETER FollowLeads
  With -Hunt: hosts with a lead that has a second sign are taken as -StartWith, and what the lead
  names (an address, a program) is looked for on every host of the scope. Without it the run ends
  after the hunt. A followed lead stays a lead.
.PARAMETER HuntWith
  Settings for the light collections, as the collector takes them (default: 30 days, 20,000 events
  of each kind, no file scan, no journal, no memory, no .evtx files).
.PARAMETER MaxHuntHosts
  Collect at most this many hosts for the hunt (default 200). Hosts left out for this are named.
.PARAMETER StopFile
  When this file appears, the run ends: nothing further is contacted, and the collector takes its
  staging folders off the hosts first. A light check that is under way is finished.
.PARAMETER CollectWith
  Settings for the full collections, as the collector takes them: @{ Days = 14; LiveMemorySeconds = 120 }.
.PARAMETER MaxRounds
  At most this many rounds (default 5).
.PARAMETER MaxHosts
  Collect at most this many hosts in all (default 50). Hosts left out for this are named.
.PARAMETER HostTimeoutSeconds
  Give a full collection up after this long (default two hours), so that one hanging host cannot stop the run.
.PARAMETER FirstDays
  How far back the event logs of the first host(s) of an investigation (-StartWith) are read
  (default 365, the most a collection reads). The beginning of the intrusion is looked for there,
  and the day something was noticed is only the latest day it can have begun. A log that holds
  less ends the reading by itself. Not used with -OnlyCollect, where -Days counts for every host.
.PARAMETER FurtherTimes
  A compromised host whose logs were read only from a point after the attack there is collected
  again, with more days and more events, at most this many times (default 2; 0 = never). It is
  collected without memory, file scan and journal then. When the host's own log begins
  later, a new collection cannot help, and that is said instead. Patient zero and a domain
  controller are also collected again when fewer than 30 days of whole records lie before the
  first record of the attack there, then 365 days back, and up to five times while each new
  collection brings a package (never with 0).
.PARAMETER Linux
  Linux hosts that are collected already (a file, or a folder of them, as afa case --linux takes it).
  They are read beside the packages in every round: what stands out on them is looked for on the
  Windows machines, and the other way round. This script never contacts them. Several are possible.
.PARAMETER Esxi
  The same for ESXi hosts.
.PARAMETER Servers
  Names or addresses of those hosts, so that nobody knocks on them with WinRM.
.PARAMETER ConfirmEachRound
  Stop after each list and wait for 'yes'.
.PARAMETER Python
  The Python that runs the analyzer (default: python).

.EXAMPLE
  .\Invoke-AfaSweep.ps1 -Packages .\case -StartWith web-01 -Domain corp.example -Exclude 'hmi-*' -Credential (Get-Credential CORP\ir-collector)
.EXAMPLE
  .\Invoke-AfaSweep.ps1 -Packages .\case -Hunt -FollowLeads -Domain corp.example -Exclude 'hmi-*' -Credential (Get-Credential CORP\ir-collector)
.EXAMPLE
  .\Invoke-AfaSweep.ps1 -Packages .\afa-collections -Domain corp.example -Exclude 'hmi-*' -Credential (Get-Credential CORP\ir-collector) -CaseId IR-2026-014
.EXAMPLE
  .\Invoke-AfaSweep.ps1 -Packages .\afa-collections -Scope 10.0.4.0/24,db-02 -TargetsOnly -ConfirmEachRound
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)] [string]$Packages,
  [string]$Domain,
  [string[]]$Scope,
  [string[]]$Exclude,
  [switch]$TargetsOnly,
  [string]$Iocs,
  [string[]]$StartWith,
  [switch]$OnlyCollect,
  [switch]$Hunt,
  [switch]$FollowLeads,
  [hashtable]$HuntWith = @{},
  [ValidateRange(1, 10000)] [int]$MaxHuntHosts = 200,
  [string]$StopFile,
  [System.Management.Automation.PSCredential]$Credential,
  [string]$Operator = $env:USERNAME,
  [string]$CaseId = ("IR-" + (Get-Date -Format 'yyyyMMdd-HHmmss')),
  [ValidateRange(1, 365)] [int]$Days = 7,
  [ValidateRange(10, 3600)] [int]$SweepSeconds = 120,
  [ValidateRange(1, 256)] [int]$ThrottleLimit = 16,
  [ValidateRange(1, 100)] [int]$MaxRounds = 5,
  [ValidateRange(1, 10000)] [int]$MaxHosts = 50,
  [hashtable]$CollectWith = @{},
  [ValidateRange(60, 604800)] [int]$HostTimeoutSeconds = 7200,
  [ValidateRange(1, 365)] [int]$FirstDays = 365,
  [ValidateRange(0, 5)] [int]$FurtherTimes = 2,
  [string[]]$Linux,
  [string[]]$Esxi,
  [string[]]$Servers,
  [switch]$ConfirmEachRound,
  [string]$OutputPath = (Join-Path (Get-Location) ("afa-sweep-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))),
  [string]$Python = 'python',
  [string]$Collector = (Join-Path $PSScriptRoot 'Invoke-AfaCollect.ps1')
)
$ErrorActionPreference = 'Stop'
$MAX_NET = 1024          # addresses of one network that are tried one by one

# ---- addresses and networks ----
function ConvertTo-Address([string]$text) {
  $a = $null
  # Parse() also reads "10" and "0x0a000001" as addresses, which are names here
  if (($text -match '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' -or $text -match '^[0-9a-fA-F:.]*:[0-9a-fA-F:.]*$') -and [System.Net.IPAddress]::TryParse($text, [ref]$a)) {
    if ($a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }
    return $a
  }
  return $null
}
function ConvertTo-Network([string]$text) {
  $ip, $bits = $text -split '/', 2
  $a = ConvertTo-Address $ip
  if (-not $a) { return $null }
  $all = 8 * $a.GetAddressBytes().Length
  if ($null -eq $bits) { $bits = $all } elseif ($bits -notmatch '^[0-9]{1,3}$' -or [int]$bits -gt $all) { throw "$text is not a network" }
  return @{ text = $text; bytes = $a.GetAddressBytes(); bits = [int]$bits }
}
function Test-InNetwork($address, $net) {
  $b = $address.GetAddressBytes()
  if ($b.Length -ne $net.bytes.Length) { return $false }
  for ($i = 0; $i -lt $b.Length; $i++) {
    $left = $net.bits - 8 * $i
    if ($left -le 0) { break }
    $mask = if ($left -ge 8) { 255 } else { 256 - [int][math]::Pow(2, 8 - $left) }
    if (($b[$i] -band $mask) -ne ($net.bytes[$i] -band $mask)) { return $false }
  }
  return $true
}
function Get-NetworkAddresses($net) {
  if ($net.bytes.Length -ne 4) { if ($net.bits -eq 128) { return @(([System.Net.IPAddress]::new([byte[]]$net.bytes)).ToString()) }; return @() }
  $size = [int64][math]::Pow(2, 32 - $net.bits)
  if ($size -gt $MAX_NET) { throw "$($net.text) holds $size addresses. A sweep tries at most $MAX_NET of one network one by one: name smaller networks, hosts or an OU, or use -Domain." }
  $first = ([int64]$net.bytes[0] * 16777216) + ([int64]$net.bytes[1] * 65536) + ([int64]$net.bytes[2] * 256) + $net.bytes[3]
  $first -= $first % $size
  $from, $to = 0, ($size - 1)
  if ($size -gt 2) { $from, $to = 1, ($size - 2) }              # not the network's own and broadcast addresses
  return @(for ($i = $from; $i -le $to; $i++) { $n = $first + $i; "$([math]::Floor($n / 16777216)).$([math]::Floor($n / 65536) % 256).$([math]::Floor($n / 256) % 256).$($n % 256)" })
}
# Questions to the DNS servers of this workstation only (-DnsOnly): the ordinary Windows lookup would
# also ask the host itself (NetBIOS) and the local network, where any machine can answer. Together they
# may take $NAME_SECONDS; after that a name is not known, and what is not known is not contacted.
function Invoke-Lookup([string]$what, [string[]]$types) {
  if ($asking.Elapsed.TotalSeconds -gt $NAME_SECONDS) { $script:lookupsLate = $true; return }
  $asking.Start()
  try { foreach ($t in $types) { Resolve-DnsName -Name $what -Type $t -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue } } catch { } finally { $asking.Stop() }
}
function Get-Addresses([string]$name) {
  if (-not $looked.ContainsKey($name)) { $looked[$name] = @(Invoke-Lookup $name @('A', 'AAAA') | Where-Object { $_.IPAddress } | ForEach-Object { ConvertTo-Address "$($_.IPAddress)" } | Where-Object { $_ }) }
  return $looked[$name]
}
function Get-NamesOf([string]$address) {
  if (-not $nameOf.ContainsKey($address)) { $nameOf[$address] = @(Invoke-Lookup $address @('PTR') | Where-Object { $_.NameHost } | ForEach-Object { "$($_.NameHost)".TrimEnd('.').ToLower() }) }
  return $nameOf[$address]
}

# ---- Active Directory, read only ----
function Get-DirectoryComputers([string]$path) {
  $entry = if ($Credential) { New-Object System.DirectoryServices.DirectoryEntry("LDAP://$path", $Credential.UserName, $Credential.GetNetworkCredential().Password, [System.DirectoryServices.AuthenticationTypes]'Secure, Signing, Sealing') }
           else { New-Object System.DirectoryServices.DirectoryEntry("LDAP://$path") }
  $s = New-Object System.DirectoryServices.DirectorySearcher($entry, '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))', [string[]]@('name', 'dnshostname', 'operatingsystem'))
  $s.PageSize = 500
  try {
    foreach ($r in $s.FindAll()) {
      $name = "$($r.Properties['dnshostname'] | Select-Object -First 1)"; if (-not $name) { $name = "$($r.Properties['name'] | Select-Object -First 1)" }
      if ($name) { @{ name = $name.ToLower(); os = "$($r.Properties['operatingsystem'] | Select-Object -First 1)" } }
    }
  } finally { $s.Dispose(); $entry.Dispose() }
}

# ---- the scope: set once, and asked before every contact ----
function Get-Short([string]$name) { return ($name.ToLower() -split '\.')[0] }
$NAME_SECONDS = 600; $looked = @{}; $nameOf = @{}; $lookupsLate = $false
$asking = New-Object System.Diagnostics.Stopwatch
$inScope = [ordered]@{}            # name -> where it comes from
$nets = @(); $outNames = @(); $outNets = @(); $notWindows = [ordered]@{}

function Test-ExcludedName([string]$low) {
  foreach ($x in $outNames) {
    if ($low -like $x -or ((Get-Short $low) -like $x) -or ($low -notmatch '\.' -and $low -like (Get-Short $x)) -or ($x -notmatch '[*?]' -and ((Get-Short $x) -eq (Get-Short $low)) -and ($x -notmatch '\.' -or $low -notmatch '\.'))) { return "excluded ($x)" }
  }
  return ''
}
# '' = not excluded. Where that cannot be told, the host counts as excluded.
function Test-Excluded([string]$name) {
  $low = $name.ToLower(); $a = ConvertTo-Address $low
  if ($a) {
    foreach ($n in $outNets) { if (Test-InNetwork $a $n) { return "its address is excluded ($($n.text))" } }
    if (-not $outNames.Count) { return '' }
    $open = @($outNames | Where-Object { $_ -match '[*?]' }).Count
    foreach ($x in @($outNames | Where-Object { $_ -notmatch '[*?]' })) {
      $at = @(Get-Addresses $x)
      if (-not $at.Count) { $open++ }
      if (@($at | Where-Object { "$_" -eq "$a" }).Count) { return "it is the address of an excluded host ($x)" }
    }
    $names = @(Get-NamesOf "$a" | Where-Object { $_ })
    foreach ($named in $names) { if ($why = Test-ExcludedName $named) { return $why } }
    if ($open -and -not $names.Count) { return 'DNS has no name for this address, so it cannot be told from a host excluded by name' }
    return ''
  }
  if ($why = Test-ExcludedName $low) { return $why }
  if ($outNets.Count) {
    $at = @(Get-Addresses $low)
    if (-not $at.Count) { return 'its address could not be looked up, so it cannot be told from an excluded one' }
    foreach ($a in $at) { foreach ($n in $outNets) { if (Test-InNetwork $a $n) { return "its address $a is excluded ($($n.text))" } } }
  }
  return ''
}
# An entry that is none of the forms would silently fence nothing, so it stops the run.
function Get-ScopeParts([string[]]$given, [string]$option) {
  foreach ($x in @($given | Where-Object { "$_".Trim() })) {
    $x = "$x".Trim()
    if ($x -match '^(OU|CN|DC)=') { @{ kind = 'directory'; text = $x }; continue }
    foreach ($one in @($x -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
      $n = ConvertTo-Network $one
      if ($n) { @{ kind = 'network'; text = $one; net = $n } }
      elseif ($one -notmatch '^[A-Za-z0-9_*?][A-Za-z0-9_.*?-]*$' -or $one -match '^[0-9.*?-]+$' -or ($option -eq '-Scope' -and $one -match '[*?]')) { throw "$option does not understand '$one'. It takes host names$(if ($option -eq '-Exclude') { ' (with *)' }), addresses, networks such as 10.0.4.0/24, and OUs." }
      else { @{ kind = 'name'; text = $one.TrimEnd('.').ToLower() } }
    }
  }
}
function Test-Me([string]$name) {
  $a = ConvertTo-Address $name
  if ($a) { return ($myIPs -contains "$a" -or [System.Net.IPAddress]::IsLoopback($a)) }
  return ((Get-Short $name) -in $myNames)
}
# '' = a machine that was collected already may be contacted again, by what its own package says it is:
# it can have been collected under an address or an alias that no exclusion names.
function Test-Own($x) {
  $own = @("$($x.host)".ToLower()) + $(if ("$($x.domain)" -match '\.') { @("$($x.host).$($x.domain)".ToLower()) })
  foreach ($n in $own) {
    if (Test-Me $n) { return 'it is this workstation' }
    if ($why = Test-ExcludedName $n) { return $why }
  }
  foreach ($a in @($x.ips | ForEach-Object { ConvertTo-Address "$_" } | Where-Object { $_ })) {
    if ($myIPs -contains "$a") { return 'it is this workstation' }
    foreach ($n in $outNets) { if (Test-InNetwork $a $n) { return "its address $a is excluded ($($n.text))" } }
    foreach ($o in @($outNames | Where-Object { $_ -notmatch '[*?]' })) { if (@(Get-Addresses $o | Where-Object { "$_" -eq "$a" }).Count) { return "$a is the address of an excluded host ($o)" } }
  }
  return ''
}
# What to contact for a machine the evidence names, or why it is not contacted.
# A server that is collected over SSH, by its name or by its address.
$sshAt = @{}
function Test-OverSsh([string]$name) {
  $a = ConvertTo-Address $name
  foreach ($s in @($Servers | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().TrimEnd('.').ToLower() })) {
    if ($s -eq $name) { return $true }
    if (-not $a -and -not (ConvertTo-Address $s)) { if ((Get-Short $s) -eq (Get-Short $name) -and ($s -notmatch '\.' -or $name -notmatch '\.')) { return $true }; continue }
    if (-not $sshAt.ContainsKey($s)) { $sshAt[$s] = @(Get-Addresses $s | ForEach-Object { "$_" }) }
    if ($a) { if ($sshAt[$s] -contains "$a") { return $true } } elseif (@(Get-Addresses $name | Where-Object { $sshAt[$s] -contains "$_" }).Count) { return $true }
  }
  return $false
}
function Resolve-Target([string]$target) {
  $t = $target.Trim().TrimEnd('.').ToLower(); $contact = ''
  if (Test-Me $t) { return @{ contact = ''; why = 'it is this workstation' } }
  if ($why = Test-Excluded $t) { return @{ contact = ''; why = $why } }
  $a = ConvertTo-Address $t
  if ($a) {
    foreach ($n in $nets) { if (Test-InNetwork $a $n) { $contact = "$a" } }
    if (@($inScope.Keys | Where-Object { -not (ConvertTo-Address $_) } | Select-Object -First 1).Count) {
      foreach ($named in @(Get-NamesOf "$a")) {                    # a name of the scope, when the name leads back to the address
        $fit = @($inScope.Keys | Where-Object { $_ -eq $named -or ($_ -notmatch '\.' -and $_ -eq (Get-Short $named)) })
        if ($fit.Count -and @(Get-Addresses $fit[0] | Where-Object { "$_" -eq "$a" }).Count) { $contact = $fit[0]; break }
      }
    }
    if (-not $contact) { return @{ contact = ''; why = 'outside the authorized scope: no host in it is known to have this address' } }
  } elseif ($inScope.Contains($t)) { $contact = $t }
  else {
    $fit = @($inScope.Keys | Where-Object { (Get-Short $_) -eq (Get-Short $t) })
    if ($t -notmatch '\.' -and $fit.Count -eq 1) { $contact = $fit[0] }
    elseif ($t -notmatch '\.' -and $fit.Count -gt 1) { return @{ contact = ''; why = "more than one host of the authorized scope has this name ($($fit -join ', '))" } }
    elseif ($fit.Count -eq 1 -and $fit[0] -notmatch '\.') {       # the scope has the short name: the same machine only at the same address
      $here = @(Get-Addresses $fit[0] | ForEach-Object { "$_" }); $there = @(Get-Addresses $t | ForEach-Object { "$_" })
      if ($there.Count -and -not @($there | Where-Object { $here -notcontains $_ }).Count) { $contact = $fit[0] }
    }
    if (-not $contact -and $nets.Count) {
      $at = @(Get-Addresses $t)
      $in = @($at | Where-Object { $a1 = $_; @($nets | Where-Object { Test-InNetwork $a1 $_ }).Count })
      if ($in.Count) {
        foreach ($a1 in $at) { if ($why = Test-Excluded "$a1") { return @{ contact = ''; why = $why } } }
        # whoever runs the name's DNS could answer with another address next time, so an address that
        # was checked is contacted, unless every address is inside and its own record gives this name too
        $own = @(Get-NamesOf "$($in[0])" | Where-Object { $_ -eq $t -or ($t -notmatch '\.' -and (Get-Short $_) -eq $t) })
        $contact = $(if ($own.Count -and $in.Count -eq $at.Count) { $t } else { "$($in[0])" })
      }
    }
    if (-not $contact) { return @{ contact = ''; why = 'outside the authorized scope' } }
  }
  # another name for this workstation or for an excluded host leads to the same address
  if (-not (ConvertTo-Address $contact)) {
    foreach ($a1 in @(Get-Addresses $contact)) {
      if ($myIPs -contains "$a1") { return @{ contact = ''; why = 'it is another name of this workstation' } }
      foreach ($o in @($outNames | Where-Object { $_ -notmatch '[*?]' })) { if (@(Get-Addresses $o | Where-Object { "$_" -eq "$a1" }).Count) { return @{ contact = ''; why = "it leads to the address of an excluded host ($o)" } } }
    }
  }
  if (Test-Me $contact) { return @{ contact = ''; why = 'it is this workstation' } }
  if ($why = Test-Excluded $contact) { return @{ contact = ''; why = $why } }
  if (Test-OverSsh $contact) { return @{ contact = ''; why = 'it is a Linux or ESXi server, which is collected over SSH' } }
  if ($notWindows.Contains($contact)) { return @{ contact = ''; why = "the directory says it runs $($notWindows[$contact])" } }
  return @{ contact = $contact; why = '' }
}

# ---- the analyzer, offline, beside this script ----
function Invoke-Analyzer([string[]]$what) {
  Push-Location (Join-Path $PSScriptRoot '..')
  try { & $Python -m afa.cli @what | Out-Host; if ($LASTEXITCODE) { throw "the analyzer stopped with an error (afa $($what[0]))" } } finally { Pop-Location }
}
# What the analyzer reads: the packages, once there is one, and the Linux and ESXi hosts beside them.
function Test-Package { return [bool](@(Get-ChildItem -LiteralPath $Packages -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.zip' -or (Test-Path -LiteralPath (Join-Path $_.FullName 'manifest.json')) }).Count -or (Test-Path -LiteralPath (Join-Path $Packages 'manifest.json'))) }
function Get-Evidence { return @($(if (Test-Package) { @('--packages', $Packages) }) + $beside | Where-Object { $_ }) }
function Invoke-Sweep([string]$page) {
  Invoke-Analyzer (@('sweep') + @(Get-Evidence) + @('--out', $page) + $(if ($Iocs) { @('--iocs', $Iocs) }) + $(if (Test-Path -LiteralPath $checks) { @('--checks', $checks) }))
}
# One failing run of the collector must not end the loop: what it did not bring back is named afterwards.
function Invoke-Collector([hashtable]$with) {
  $ErrorActionPreference = 'Continue'
  if ($StopFile -and -not $with.ContainsKey('Sweep')) { $with.StopFile = $StopFile }
  try { & $Collector @with } catch { Write-Warning "the collector stopped: $($_.Exception.Message)"; $script:trouble += "$(if ($round) { "round $round" } else { 'before the first round' }): the collector stopped: $($_.Exception.Message)" }
}
function Get-Plain([string]$text) { return ($text -replace '[^\x20-\x7e]', '?') }
function Read-Json([string]$path) { return (ConvertFrom-Json ([System.IO.File]::ReadAllText($path))) }
# Beside its place first, then moved there: the console reads these files while the run goes on.
function Write-Json([string]$path, $what) {
  [System.IO.File]::WriteAllText("$path.new", (ConvertTo-Json -InputObject $what -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
  for ($i = 0; ; $i++) { try { Move-Item -LiteralPath "$path.new" -Destination $path -Force -ErrorAction Stop; return } catch { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 100 } }
}
function Test-Stop { return [bool]($StopFile -and (Test-Path -LiteralPath $StopFile)) }
function Test-Go([string]$question) {
  if (Test-Stop) { return $false }
  if (-not $ConfirmEachRound) { return $true }
  $a = ''; try { $a = Read-Host "$question Type yes to go on" } catch { }
  return ($a.Trim() -eq 'yes')
}

if (-not $Domain -and -not @($Scope | Where-Object { $_ }).Count) { throw 'set the authorized scope first: -Domain, or -Scope with hosts, networks or OUs' }
foreach ($k in @($CollectWith.Keys) + @($HuntWith.Keys)) { if ($k -in 'ComputerName', 'Credential', 'Sweep', 'SweepSeconds', 'OutputPath', 'CaseId', 'Operator', 'ThrottleLimit', 'StopFile', 'CaptureMemory') { throw "-CollectWith and -HuntWith cannot set $k" } }
if ($FollowLeads -and -not $Hunt) { throw '-FollowLeads needs -Hunt' }
if ($OnlyCollect -and $PSBoundParameters.ContainsKey('StartWith') -and -not @($StartWith | Where-Object { "$_".Trim() }).Count) { throw 'the list of -StartWith is empty. Leave it out to collect every host of the scope' }
if ($OnlyCollect -and $Hunt) { throw '-OnlyCollect and -Hunt are two different runs' }
if (-not (Test-Path -LiteralPath $Collector)) { throw "the collector is not at $Collector" }
$Packages = (New-Item -ItemType Directory -Force -Path $Packages).FullName
$OutputPath = (New-Item -ItemType Directory -Force -Path $OutputPath).FullName
if ($OutputPath.TrimEnd('\', '/') -eq $Packages.TrimEnd('\', '/')) { throw '-OutputPath must not be the folder of the packages' }
$beside = @()
foreach ($p in @($Linux | Where-Object { $_ })) { $beside += @('--linux', (Resolve-Path -LiteralPath $p).ProviderPath) }
foreach ($p in @($Esxi | Where-Object { $_ })) { $beside += @('--esxi', (Resolve-Path -LiteralPath $p).ProviderPath) }
if ($Iocs) { $Iocs = (Resolve-Path -LiteralPath $Iocs).ProviderPath }
$myNames = @(@("$env:COMPUTERNAME", [System.Net.Dns]::GetHostName(), 'localhost') | Where-Object { $_ } | ForEach-Object { Get-Short $_ } | Select-Object -Unique)
$myIPs = @(); try { $myIPs = @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { "$($_.IPAddress)" -replace '%.*$', '' }) } catch { }

foreach ($x in @(Get-ScopeParts $Exclude '-Exclude')) {
  if ($x.kind -eq 'network') { $outNets += $x.net } elseif ($x.kind -eq 'name') { $outNames += $x.text }
  else { foreach ($c in Get-DirectoryComputers $x.text) { $outNames += $c.name } }
}
$parts = @(Get-ScopeParts $Scope '-Scope')
if ($Domain) { if ($Domain -notmatch '^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$') { throw "-Domain does not understand '$Domain'" }; $parts += @{ kind = 'directory'; text = $Domain } }
foreach ($x in $parts) {
  if ($x.kind -eq 'network') { $nets += $x.net; foreach ($a in Get-NetworkAddresses $x.net) { if (-not $inScope.Contains($a)) { $inScope[$a] = "in the network $($x.text)" } } }
  elseif ($x.kind -eq 'name') { $inScope[$x.text] = 'in the list of the authorized scope' }
  else {
    foreach ($c in Get-DirectoryComputers $x.text) {
      if (-not $inScope.Contains($c.name)) { $inScope[$c.name] = "in the directory ($($x.text))" }
      if ($c.os -and $c.os -notmatch 'Windows') { $notWindows[$c.name] = $c.os }
    }
  }
}
if ($nets.Count) {
  $lost = @($outNames | Where-Object { $_ -notmatch '[*?]' -and -not @(Get-Addresses $_).Count })
  if ($lost.Count) { throw "DNS has no address for the excluded host(s) $($lost -join ', '), so they cannot be told apart in a network. Exclude them by address." }
}
Write-Host "authorized scope: $($inScope.Count) host(s) or addresses$(if ($outNames.Count + $outNets.Count) { ", $($outNames.Count + $outNets.Count) exclusion(s)" }). Rounds: at most $MaxRounds. Full collections: at most $MaxHosts."

$run = [ordered]@{ case_id = $CaseId; operator = $Operator; started_at = (Get-Date).ToUniversalTime().ToString('o'); finished_at = ''
  sweep_sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
  scope = [ordered]@{ domain = "$Domain"; scope = @($Scope | Where-Object { $_ }); exclude = @($Exclude | Where-Object { $_ }); hosts = $inScope.Count; targets_only = [bool]$TargetsOnly; only_collect = [bool]$OnlyCollect }
  max_rounds = $MaxRounds; max_hosts = $MaxHosts; start_with = @($StartWith | Where-Object { $_ }); first = [ordered]@{ asked = @(); got = @() }; hunt = $null; now = [ordered]@{ step = 'scope'; hosts = @() }; rounds = @(); not_answering = @(); ordinary = @(); stopped = ''; left = @(); still_named = @(); further = @(); not_again = @(); out_of_scope = @(); could_not_collect = @(); trouble = @() }
$save = { Write-Json (Join-Path $OutputPath 'sweep-run.json') $run }
$checks = Join-Path $OutputPath 'checks'
$seen = @{}; $checked = @{}; $silent = @{}; $tried = @{}; $added = 0
$trouble = @()
$deeper = @{}; $again = [ordered]@{}; $againDone = $true   # hosts whose logs do not reach back to the attack: collected once more, further back
$asked = @()                       # what the last round asked the collector for
# What is being done now, for whoever watches: written before it is done.
$at = { param([string]$step, $hosts) $run.now = [ordered]@{ step = $step; hosts = @($hosts | Where-Object { $_ }); since = (Get-Date).ToUniversalTime().ToString('o') }; & $save }
# Packages in a folder, by the name each machine gives itself and the name it was asked by.
$inFolder = { param([string]$folder)
  foreach ($m in @(Get-ChildItem -LiteralPath $folder -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'manifest.json' } | Where-Object { Test-Path -LiteralPath $_ })) {
    try { $d = Read-Json $m; @{ host = "$($d.host.computer)"; domain = "$($d.host.domain)"; target = "$($d.collection.target)".ToLower() } } catch { }
  } }
# the same short name in another domain is another machine
$isFrom = { param([string]$name, $p)
  if ($p.target -eq $name) { return $true }
  if ((ConvertTo-Address $name) -or (Get-Short $p.host) -ne (Get-Short $name)) { return $false }
  return ($name -notmatch '\.' -or $p.domain -notmatch '\.' -or $name -eq "$(Get-Short $p.host).$($p.domain)") }
$cameBack = { param([string]$name, $there) return [bool]@($there | Where-Object { & $isFrom $name $_ }).Count }

$case = $null; $have = @(); $isCollected = { $false }; $round = 0
$common = @{ CaseId = $CaseId; Operator = $Operator; ThrottleLimit = $ThrottleLimit }
if ($Credential) { $common.Credential = $Credential }
& $save
try {
# ---- the hunt: every host of the scope, lightly, compared with each other ----
if ($Hunt) {
  $huntFolder = (New-Item -ItemType Directory -Force -Path (Join-Path $OutputPath 'hunt')).FullName
  $light = (New-Item -ItemType Directory -Force -Path (Join-Path $huntFolder 'packages')).FullName
  $wide = [ordered]@{}; $not = @()
  foreach ($h in $inScope.Keys) {
    $r = Resolve-Target $h
    if (-not $r.contact) { $not += [ordered]@{ host = $h; reason = $r.why } }
    elseif ($wide.Contains($r.contact)) { continue }
    elseif ($wide.Count -ge $MaxHuntHosts) { $not += [ordered]@{ host = $h; reason = "the limit of $MaxHuntHosts host(s) for the hunt" } }
    else { $wide[$r.contact] = $inScope[$h] }
  }
  $run.hunt = [ordered]@{ asked = @($wide.Keys); got = @(); no_package = @(); not_contacted = $not; leads = 0; followed = @(); indicators = @(); follow = [bool]$FollowLeads }
  Write-Json (Join-Path $huntFolder 'hosts.json') ([ordered]@{ written_at = (Get-Date).ToUniversalTime().ToString('o'); collect = @($wide.Keys | ForEach-Object { [ordered]@{ host = $_; reason = $wide[$_] } }); not_contacted = $not })
  Write-Host "`n=== the hunt: a light collection of $($wide.Count) host(s) ==="
  if (-not $wide.Count) { throw 'no host of the authorized scope may be contacted, so there is nothing to hunt on' }
  if (-not (Test-Go "Collect these $($wide.Count) host(s) lightly?")) { $run.stopped = 'the operator stopped it' }
  else {
    & $at 'hunt' $wide.Keys
    $settings = $common + @{ Days = 30; MaxEvents = 20000; FileScanSeconds = 0; JournalSeconds = 0; NoEventLogFiles = $true; HostTimeoutSeconds = [math]::Min(1800, $HostTimeoutSeconds); ComputerName = @($wide.Keys); OutputPath = $light }
    foreach ($k in $HuntWith.Keys) { $settings[$k] = $HuntWith[$k] }
    Invoke-Collector $settings
    $there = @(& $inFolder $light)
    $run.hunt.got = @($wide.Keys | Where-Object { & $cameBack $_ $there })
    $run.hunt.no_package = @($wide.Keys | Where-Object { $run.hunt.got -notcontains $_ })
    if (Test-Stop) { $run.stopped = 'the operator stopped it' }
    if ($there.Count -or $beside.Count) {          # the servers and Macs were collected before, and can be compared by themselves
      & $at 'compare' $run.hunt.got
      $found = Join-Path $huntFolder 'leads.json'
      Invoke-Analyzer (@('hunt') + $(if ($there.Count) { @('--packages', $light) }) + $beside + @('--out', $found, '--follow', (Join-Path $huntFolder 'follow')))
      $leads = Read-Json $found; $follow = Read-Json (Join-Path (Join-Path $huntFolder 'follow') 'follow.json')
      $run.hunt.leads = [int]$leads.count + $(if ($leads.servers) { [int]$leads.servers.count } else { 0 })
      if ($FollowLeads -and -not $run.stopped) {
        $run.hunt.followed = @($follow.hosts | Where-Object { $_ }); $run.hunt.indicators = @($follow.indicators | Where-Object { $_ })
        $StartWith = @(@($StartWith) + @($follow.hosts | ForEach-Object { "$($_.host)" }) | Where-Object { $_ } | Select-Object -Unique)
        if (@($follow.indicators | Where-Object { $_ }).Count) {          # beside the operator's own list, never instead of it
          $both = Join-Path $huntFolder 'indicators.txt'
          [System.IO.File]::WriteAllLines($both, [string[]]@(@($(if ($Iocs) { [System.IO.File]::ReadAllLines($Iocs) })) + @([System.IO.File]::ReadAllLines((Join-Path (Join-Path $huntFolder 'follow') 'indicators.txt'))) | Where-Object { $_ }))
          $Iocs = $both
        }
        if (-not $StartWith.Count) { $run.stopped = 'the hunt found no lead with a second sign, so there was nothing to follow' }
      } elseif (-not $run.stopped) { $run.stopped = 'the hunt is done' }
    } elseif (-not $run.stopped) { $run.stopped = 'no host brought a package back, so there was nothing to compare' }
  }
  & $save
}
# ---- the first machines, in full ----
$chosen = 'it was named as a first host'
if ($OnlyCollect) { $chosen = 'it was chosen'; if (-not @($StartWith | Where-Object { $_ }).Count) { $chosen = 'it is in the authorized scope'; $StartWith = @($inScope.Keys) } }
if (@($StartWith | Where-Object { $_ }).Count -and -not $run.stopped) {
  $first = [ordered]@{}
  foreach ($h in @($StartWith | Where-Object { $_ })) {
    $r = Resolve-Target "$h"
    if (-not $r.contact) { $run.left += [ordered]@{ host = "$h"; reason = $r.why; wanted = $chosen } }
    elseif ($first.Count -ge $MaxHosts) { $run.left += [ordered]@{ host = "$h"; reason = "the limit of $MaxHosts collected host(s)"; wanted = $chosen } }
    else { $first[$r.contact] = $true }
  }
  $startLeft = $run.left
  $there = @(& $inFolder $Packages)
  $need = @($first.Keys | Where-Object { -not (& $cameBack $_ $there) })
  $run.first.asked = $need
  Write-Json (Join-Path $OutputPath 'first.json') ([ordered]@{ written_at = (Get-Date).ToUniversalTime().ToString('o'); collect = @($need | ForEach-Object { [ordered]@{ host = $_; reason = $chosen } }); left_out = @($run.left) })
  if ($need.Count) {
    Write-Host "`n=== the first host(s): $($need -join ', ') ==="
    if (-not (Test-Go "Collect these $($need.Count) host(s)?")) { $run.stopped = 'the operator stopped it' }
    else {
      & $at 'first' $need
      foreach ($h in $need) { $tried[$h] = $true }
      # the beginning is looked for on the first host(s): they are read as far back as a collection goes
      $settings = $common + @{ Days = $(if ($OnlyCollect) { $Days } else { [math]::Max($Days, $FirstDays) }); HostTimeoutSeconds = $HostTimeoutSeconds; ComputerName = $need; OutputPath = $Packages }; foreach ($k in $CollectWith.Keys) { $settings[$k] = $CollectWith[$k] }
      Invoke-Collector $settings
      $there = @(& $inFolder $Packages)
      $run.first.got = @($need | Where-Object { & $cameBack $_ $there }); $added += $run.first.got.Count
      $run.could_not_collect += @($need | Where-Object { $run.first.got -notcontains $_ } | ForEach-Object { [ordered]@{ host = $_; round = 0; reason = 'the collector was started for it and no package came back; its own output says why' } })
    }
  }
  if ($OnlyCollect -and -not $run.stopped) { $run.stopped = $(if (Test-Stop) { 'the operator stopped it' } elseif (-not $need.Count) { 'none of the chosen hosts may be contacted' } else { "$($run.first.got.Count) of $($need.Count) host(s) brought a package" }) }
  if (-not $run.stopped -and -not $there.Count -and -not $Iocs -and -not $beside.Count) { $run.stopped = 'the first host brought no package back, so there is nothing to go on from' }
  & $save
}
for ($round = 1; -not $run.stopped; $round++) {
  $before = $(if ($round -gt 1) { $here } else { '' })
  $here = (New-Item -ItemType Directory -Force -Path (Join-Path $OutputPath ("round-{0:00}" -f $round))).FullName
  Write-Host "`n=== round $round ==="
  & $at 'analyze' @()
  # 1. what the case shows so far
  $case = $null; $list = Join-Path $here 'indicators.txt'
  if ((Test-Package) -or $beside.Count) {
    Invoke-Analyzer (@('targets') + @(Get-Evidence) + @('--out', $here) + $(if ($Iocs) { @('--iocs', $Iocs) }))
    $case = Read-Json (Join-Path $here 'targets.json')
  } elseif ($Iocs) { Copy-Item -LiteralPath $Iocs -Destination $list } else { throw "there is no package in $Packages, and no -Iocs to start from" }
  $have = @($case.collected | Where-Object { $_ })
  $isCollected = { param($name)
    $a = ConvertTo-Address $name
    foreach ($h in $have) {
      if ($a) { if (@($h.ips) -contains "$a") { return $true } }
      elseif ("$($h.target)".ToLower() -eq $name) { return $true }
      elseif ((Get-Short "$($h.host)") -eq (Get-Short $name) -and ($name -notmatch '\.' -or -not $h.domain -or $h.domain -notmatch '\.' -or $name -eq "$(Get-Short "$($h.host)").$($h.domain)".ToLower())) { return $true }
    }
    return $false }
  # which of the hosts that were collected again came back: they have one package more than before
  $longer = @($again.Keys | Where-Object { $a = $again[$_]; @($have | Where-Object { "$($_.host)" -eq $a.name -and [int]$_.collections -gt $a.had }).Count })
  foreach ($x in $run.further) { if ($x.round -eq $round - 1) { $x.came = $longer -contains $x.host } }
  $run.not_again = @(@($case.further.cannot | Where-Object { $_ } | ForEach-Object { [ordered]@{ host = "$($_.host)"; name = "$($_.host)"; kind = 'cannot'; reason = "$($_.reason)" } }))
  $again = [ordered]@{}; $againDone = $false
  foreach ($x in @($case.further.again | Where-Object { $_ })) {
    $r = Resolve-Target "$($x.target)"; $not = $(if ($r.why) { $r.why } else { Test-Own $x })
    # patient zero and a domain controller: as often as the parameter allows at all, while each new collection brings a package
    $most = $(if ("$($x.key)") { 5 } else { $FurtherTimes }); $earlier = @($run.further | Where-Object { $_.host -eq $r.contact })
    if (-not $not -and -not $FurtherTimes) { $not = 'collecting again was switched off (-FurtherTimes 0)' }
    elseif (-not $not -and "$($x.key)" -and $earlier.Count -and -not $earlier[-1].came) { $not = "it was collected again $($earlier.Count) time(s), and the last time no package came back" }
    elseif (-not $not -and [int]$deeper[$r.contact] -ge $most) { $not = "it was collected again $([int]$deeper[$r.contact]) time(s) already$(if (-not @($run.further | Where-Object { $_.host -eq $r.contact -and $_.came }).Count) { ', and no package came back' })" }
    elseif (-not $not -and $silent.ContainsKey($r.contact)) { $not = "not reached: $($silent[$r.contact])" }
    if (-not $not) {
      # the days are counted here and now: the analyzer knows no clock
      $back = 0
      try {        # PowerShell 7 has made a date of it already, 5.1 leaves the text
        $from = $(if ($x.since -is [datetime]) { $x.since.ToUniversalTime() } else { [datetimeoffset]::Parse("$($x.since)", [cultureinfo]::InvariantCulture).UtcDateTime })
        $back = [int][math]::Ceiling(((Get-Date).ToUniversalTime() - $from).TotalDays)
      } catch { }
      if ($x.far -eq $true) { $back = 365 }        # as far back as a collection goes
      if ($x.far -eq $true -and [int]$x.days_before -ge 365 -and -not $x.more_events) { $not = 'it was read 365 days back already, which is the most a collection reads' }
      elseif ($back -gt 365 -and [int]$x.days_before -ge 365 -and -not $x.more_events) { $not = 'a collection reaches back 365 days at most, and the attack there is older' }
      elseif ($back -lt 1) { $not = 'the time of the attack there is in the future' }
      else { $again[$r.contact] = @{ name = "$($x.host)"; had = [int]$x.collections; days = [math]::Min(365, [math]::Max($Days, $back)); events = [int]$x.max_events; why = "$($x.reason)" } }
    }
    if ($not) { $run.not_again += [ordered]@{ host = "$($x.target)"; name = "$($x.host)"; reason = $not } }
  }
  if ($round -gt 1) {
    $got = @($asked | Where-Object { & $isCollected $_ })
    $run.could_not_collect += @($asked | Where-Object { $got -notcontains $_ } | ForEach-Object { [ordered]@{ host = $_; round = $round - 1; reason = 'the collector was started for it and no verified package came back; its own output says why' } })
    $run.rounds[-1].added = $got; $added += $got.Count
    if ($got.Count) { Invoke-Sweep (Join-Path $before 'sweep.html') }
    if (Test-Stop) { $run.stopped = 'the operator stopped it'; break }
    if (-not $got.Count -and -not $longer.Count -and -not $again.Count) { $run.stopped = "round $($round - 1) added no host"; break }
    if ($added -ge $MaxHosts) { $run.stopped = "the limit of $MaxHosts collected host(s) was reached"; break }
    if ($round -gt $MaxRounds) { $run.stopped = "the limit of $MaxRounds round(s) was reached"; break }
  }
  $shown = @([System.IO.File]::ReadAllLines($list) | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') })
  $values = @($shown | ForEach-Object { ($_ -split ' #')[0].Trim().ToLower() } | Where-Object { $_ -and -not $_.StartsWith('#') })
  $new = @($values | Where-Object { -not $seen.ContainsKey($_) }); foreach ($v in $values) { $seen[$v] = $true }
  # 2. the machines the evidence names, inside the scope or not
  $named = [ordered]@{}; $outside = @()
  foreach ($t in @($case.items | Where-Object { $_ })) {
    $r = Resolve-Target "$($t.target)"
    if (-not $r.contact) { $outside += [ordered]@{ host = "$($t.target)"; reason = $r.why; named_by = @($t.named_by) }; continue }
    if ((& $isCollected $r.contact) -or $named.Contains($r.contact)) { continue }
    $named[$r.contact] = @{ tier = [int]$t.tier; why = "named by $(@($t.named_by) -join ', '): $($t.why)"; record = "$(@($t.records)[0].evidence)" }
  }
  $run.out_of_scope = $outside
  if (Test-Stop) { $run.stopped = 'the operator stopped it'; break }
  # 3. the light check
  $toCheck = [ordered]@{}; $not = @()
  if (-not $TargetsOnly) {
    foreach ($h in $inScope.Keys) {
      if ((& $isCollected $h) -or $silent.ContainsKey($h) -or ($checked.ContainsKey($h) -and -not $new.Count)) { continue }
      $r = Resolve-Target $h
      if ($r.contact) { if (-not $toCheck.Contains($r.contact)) { $toCheck[$r.contact] = $inScope[$h] } } else { $not += [ordered]@{ host = $h; reason = $r.why } }
    }
  }
  foreach ($h in $named.Keys) { if (-not $silent.ContainsKey($h) -and ($new.Count -or -not $checked.ContainsKey($h))) { $toCheck[$h] = $named[$h].why } }
  Write-Json (Join-Path $here 'check.json') ([ordered]@{ round = $round; written_at = (Get-Date).ToUniversalTime().ToString('o'); indicators = $values.Count; new_indicators = $new.Count
    check = @($toCheck.Keys | ForEach-Object { [ordered]@{ host = $_; reason = $toCheck[$_] } }); not_contacted = $not; outside = $outside })
  $entry = [ordered]@{ round = $round; indicators = $values.Count; checked = $toCheck.Count; collect = @(); added = @() }
  $run.rounds += $entry; & $save
  Write-Host "$($values.Count) indicator(s), $($new.Count) new. Light check of $($toCheck.Count) host(s): $(Join-Path $here 'check.json')"
  if ($toCheck.Count -and $values.Count) {
    if (-not (Test-Go "Check these $($toCheck.Count) host(s)?")) { $run.stopped = 'the operator stopped it'; break }
    $lines = @($shown | Select-Object -First 2000); $ask = Join-Path $here 'indicators-checked.txt'      # the most one check takes
    [System.IO.File]::WriteAllLines($ask, [string[]]$lines)
    if ($shown.Count -gt 2000) { $entry.indicators_left_out = $shown.Count - 2000; Write-Warning "only the first 2,000 of $($shown.Count) indicators are checked" }
    & $at 'check' $toCheck.Keys
    Invoke-Collector ($common + @{ ComputerName = @($toCheck.Keys); Sweep = $ask; SweepSeconds = $SweepSeconds; Days = $Days; OutputPath = $OutputPath })
    foreach ($h in $toCheck.Keys) { $checked[$h] = $true }
  }
  # 4. what to collect, in a fixed order: other hits, what the attacker reached, what reached a compromised host, who asked DNS for an indicator, account-only hits, the rest
  $wanted = @(); $who = @{}; $everyday = @{}
  if (Test-Path -LiteralPath $checks) {
    Invoke-Analyzer (@('checks', $checks, '--out', (Join-Path $here 'checked.json')) + $(if ($Iocs) { @('--given', $Iocs) }))
    $answer = Read-Json (Join-Path $here 'checked.json')
    foreach ($h in @($answer.not_reached | Where-Object { $_ })) { $silent["$($h.target)".ToLower()] = "$($h.reason)" }
    $run.not_answering = @($silent.Keys | Sort-Object | ForEach-Object { [ordered]@{ host = $_; reason = $silent[$_] } })
    foreach ($h in @($answer.hosts | Where-Object { $_ })) { $who["$($h.target)".ToLower()] = $h }
    $run.ordinary = @($answer.ordinary | Where-Object { $_ })
    foreach ($h in @($answer.hosts | Where-Object { $_ -and $_.state -eq 'hit' })) {
      if ($h.ordinary_only) { $everyday["$($h.target)".ToLower()] = @($h.values | Select-Object -First 5) -join ', '; continue }
      $wanted += @{ host = "$($h.target)".ToLower(); place = $(if ($h.accounts_only) { 5 } else { 1 }); why = "the light check found $(@($h.values | Select-Object -First 5) -join ', ')$(if ($h.accounts_only) { ' (accounts only)' })" }
    }
  }
  foreach ($h in $named.Keys) { $wanted += @{ host = $h; place = @(0, 2, 3, 4, 6)[$named[$h].tier]; why = "$($named[$h].why). $($named[$h].record)" } }
  $collect = [ordered]@{}; $left = @()
  # one machine under two names is collected once: it gave the same name, domain and an address in common
  $sameAs = { param($h)
    $me = $who[$h]; if (-not $me -or -not $me.computer -or -not @($me.ips).Count) { return '' }
    foreach ($o in @(@($collect.Keys | Where-Object { $who[$_] } | ForEach-Object { @{ at = $_; host = $who[$_].computer; domain = $who[$_].domain; ips = $who[$_].ips } }) + @($have | ForEach-Object { @{ at = "$($_.host)"; host = "$($_.host)"; domain = "$($_.domain)"; ips = $_.ips } }))) {
      if ($o.host -eq $me.computer -and "$($o.domain)" -eq "$($me.domain)" -and @(@($o.ips) | Where-Object { @($me.ips) -contains $_ }).Count) { return $o.at }
    }
    return '' }
  foreach ($place in 1..6) {
    foreach ($w in @($wanted | Where-Object { $_.place -eq $place })) {
      $h = $w.host
      if ($collect.Contains($h) -or $tried.ContainsKey($h) -or (& $isCollected $h) -or @($left | Where-Object { $_.host -eq $h }).Count) { continue }
      if ($twin = & $sameAs $h) { $left += [ordered]@{ host = $h; reason = "it says it is the same host as $twin (name, domain and address)"; wanted = $w.why }; continue }
      if ($silent.ContainsKey($h)) { $left += [ordered]@{ host = $h; reason = "not reached: $($silent[$h])"; wanted = $w.why } }
      elseif ($why = (Resolve-Target $h).why) { $left += [ordered]@{ host = $h; reason = $why; wanted = $w.why } }
      elseif ($added + $collect.Count -ge $MaxHosts) { $left += [ordered]@{ host = $h; reason = "the limit of $MaxHosts collected host(s)"; wanted = $w.why } }
      else { $collect[$h] = $w.why }
    }
  }
  foreach ($h in @($everyday.Keys | Sort-Object)) {
    if ($collect.Contains($h) -or $tried.ContainsKey($h) -or (& $isCollected $h) -or @($left | Where-Object { $_.host -eq $h }).Count) { continue }
    $left += [ordered]@{ host = $h; reason = 'only things that many hosts have were found on it'; wanted = "the light check found $($everyday[$h])" }
  }
  $run.left = @($startLeft | Where-Object { $_ }) + $left
  $rows = @($collect.Keys | ForEach-Object { [ordered]@{ host = $_; reason = $collect[$_] } })
  Write-Json (Join-Path $here 'collect.json') ([ordered]@{ round = $round; written_at = (Get-Date).ToUniversalTime().ToString('o'); collect = $rows; again = @($again.Keys | ForEach-Object { [ordered]@{ host = $_; days = $again[$_].days; max_events = $again[$_].events; reason = $again[$_].why } }); left_out = $left })
  $entry.collect = $rows; & $save
  if (-not $collect.Count -and -not $again.Count) { $run.stopped = "round $round names no further host that can be collected"; break }
  Write-Host "Full collection of $($collect.Count) host(s): $(Join-Path $here 'collect.json')"
  foreach ($h in $collect.Keys) { Write-Host (Get-Plain "  ${h}: $($collect[$h])") }
  foreach ($h in $again.Keys) { Write-Host (Get-Plain "  ${h} once more, $($again[$h].days) days back: $($again[$h].why)") }
  if (-not (Test-Go "Collect these $($collect.Count + $again.Count) host(s)?")) { $run.stopped = 'the operator stopped it'; break }
  $asked = @($collect.Keys); foreach ($h in $asked) { $tried[$h] = $true }
  $settings = $common + @{ Days = $Days; HostTimeoutSeconds = $HostTimeoutSeconds; ComputerName = $asked; OutputPath = $Packages }; foreach ($k in $CollectWith.Keys) { $settings[$k] = $CollectWith[$k] }
  if ($asked.Count) { & $at 'collect' $asked; Invoke-Collector $settings }
  $againDone = $true
  # once more and further back, for the logs: without memory, file scan and journal. Hosts that need the same go together
  foreach ($g in @($again.Keys | Group-Object { "$($again[$_].days) $($again[$_].events)" })) {
    if (Test-Stop) { $run.not_again += @($g.Group | ForEach-Object { [ordered]@{ host = $_; name = $again[$_].name; reason = 'the operator stopped it before it was contacted' } }); continue }
    $a = $again[$g.Group[0]]
    foreach ($h in $g.Group) { $deeper[$h] = 1 + [int]$deeper[$h]; $run.further += [ordered]@{ host = $h; round = $round; days = $again[$h].days; max_events = $again[$h].events; reason = $again[$h].why; came = $false } }
    $was = @(& $inFolder $Packages)
    $settings = $common + @{ HostTimeoutSeconds = $HostTimeoutSeconds; ComputerName = @($g.Group); OutputPath = $Packages }; foreach ($k in $CollectWith.Keys) { $settings[$k] = $CollectWith[$k] }
    foreach ($k in 'LiveMemorySeconds', 'ProcessMemorySeconds', 'NoLsassRead') { $settings.Remove($k) }
    $settings.Days = $a.days; $settings.FileScanSeconds = 0; $settings.JournalSeconds = 0
    if ($a.events) { $settings.MaxEvents = $a.events }
    & $at 'again' $g.Group
    Invoke-Collector $settings
    # a package more than before: the next analysis says whether it is whole
    $now = @(& $inFolder $Packages)
    foreach ($x in $run.further) { if ($x.round -eq $round -and $g.Group -contains $x.host) { $h = $x.host; $x.came = @($now | Where-Object { & $isFrom $h $_ }).Count -gt @($was | Where-Object { & $isFrom $h $_ }).Count } }
  }
}
} catch { $run.stopped = "an error: $($_.Exception.Message)"; Write-Warning $run.stopped }

# ---- the answer ----
if ($lookupsLate) { $trouble += "name lookups took longer than $NAME_SECONDS s together; names not looked up by then were not contacted" }
$run.trouble = $trouble
# a machine that brought nothing when it was asked again did not answer, whatever it brought before
foreach ($h in @($run.further | ForEach-Object { $_.host } | Select-Object -Unique)) {
  if (-not @($run.further | Where-Object { $_.host -eq $h -and $_.came }).Count) { $run.could_not_collect += [ordered]@{ host = $h; round = @($run.further | Where-Object { $_.host -eq $h })[-1].round; again = $true; reason = 'it was to be collected once more, further back, and no verified package came back; the collector''s own output says why' } }
}
if (-not $againDone) { $run.not_again += @($again.Keys | ForEach-Object { [ordered]@{ host = $_; name = $again[$_].name; reason = "the run ended first: $($run.stopped)" } }) }
& $at 'finish' @()
$run.still_named = @($case.items | Where-Object { $_ -and -not (& $isCollected "$($_.target)".ToLower()) } | ForEach-Object { "$($_.target)" })
$run.finished_at = (Get-Date).ToUniversalTime().ToString('o'); $run.now = [ordered]@{ step = 'done'; hosts = @() }; & $save
Write-Host "`nstopped: $($run.stopped). $added host(s) added."
foreach ($x in $run.left) { Write-Host (Get-Plain "  left out: $($x.host), $($x.reason)") }
foreach ($x in $run.further) { Write-Host (Get-Plain "  collected again, $($x.days) days back: $($x.host)$(if (-not $x.came) { ' (no package came back)' })") }
foreach ($x in $run.not_again) { Write-Host (Get-Plain "  its logs do not reach back to the attack: $($x.host), $($x.reason)") }
foreach ($x in $run.could_not_collect) { Write-Host (Get-Plain "  not collected: $($x.host), $($x.reason)") }
if ($run.still_named.Count) { Write-Host "  named by the evidence and without a package: $($run.still_named -join ', ')" }
if ($run.out_of_scope.Count) { Write-Host "  of these, not contacted: $(@($run.out_of_scope | ForEach-Object { "$($_.host) ($($_.reason))" }) -join '; ')" }
foreach ($x in $run.trouble) { Write-Host "  note: $x" }
if ($case -or $added) {
  try { Invoke-Sweep (Join-Path $OutputPath 'sweep.html'); Invoke-Analyzer (@('case') + @(Get-Evidence) + @('--out', (Join-Path $OutputPath 'campaign.html'))); Invoke-Analyzer (@('complete') + @(Get-Evidence) + @('--run', (Join-Path $OutputPath 'sweep-run.json'), '--out', (Join-Path $OutputPath 'complete.json'))) } catch { Write-Warning "$($_.Exception.Message)" }
}
Write-Host "the run, with every list and reason: $(Join-Path $OutputPath 'sweep-run.json')"
if ($run.stopped -like 'an error:*') { exit 1 }
