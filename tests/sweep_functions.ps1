# Checks the sweep against stand-ins for Windows (v2.16): the scope and the resolving of names in
# Invoke-AfaSweep.ps1, and the matching in AfaSweepCheck.ps1. Runs under Windows PowerShell 5.1 and
# PowerShell 7 and contacts nothing. Output: "ok <name>" or "FAIL <name>"; exit code 1 on failure.
param([string]$Folder = (Join-Path $PSScriptRoot '..\collector'))
$ErrorActionPreference = 'Stop'
function Import-Functions([string]$file) {
  $e = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path (Join-Path $Folder $file)), [ref]$null, [ref]$e)
  if ($e.Count) { Write-Output "FAIL parse ${file}: $($e[0].Message)"; exit 1 }
  $ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Extent.Text }
}
foreach ($f in Import-Functions 'Invoke-AfaSweep.ps1') { . ([scriptblock]::Create($f)) }
foreach ($f in @(Import-Functions 'AfaSweepCheck.ps1' | Where-Object { $_ -like 'function Get-IndicatorPattern*' })) { . ([scriptblock]::Create($f)) }
$script:failed = 0
function Check([string]$name, [scriptblock]$test) {
  try { $r = & $test; if ($r -eq $true) { "ok $name" } else { $script:failed++; "FAIL ${name}: got $r" } } catch { $script:failed++; "FAIL ${name}: $($_.Exception.Message)" }
}

# the name service, made up
$dns = @{ 'db-02.corp.example' = '10.0.4.22'; 'db-02' = '10.0.4.22'; 'hmi-1.corp.example' = '10.9.0.5'; 'split' = '10.0.4.9,192.0.2.7'; 'new-07' = '10.0.4.77'; 'db-02.evil.example' = '192.0.2.66'; 'app-1' = '10.0.4.30'; 'app-1.corp.example' = '10.0.4.30'; 'plant.corp.example' = '10.9.0.8'; 'own-name' = '10.0.4.40'; 'x.evil.example' = '10.0.4.5' }
function Get-Addresses([string]$name) { if ($dns[$name]) { @($dns[$name] -split ',' | ForEach-Object { ConvertTo-Address $_ }) } }
function Get-NamesOf([string]$address) { return @{ '10.0.4.22' = 'db-02.corp.example'; '10.0.4.99' = 'db-02.corp.example'; '10.0.4.40' = 'own-name.corp.example'; '10.0.4.41' = @('app-old', 'hmi-1') }[$address] }
$MAX_NET = 1024; $myNames = @('ops-ws'); $myIPs = @('10.0.4.200'); $notWindows = [ordered]@{ 'nas.corp.example' = 'Linux' }
function Set-Scope([string[]]$names, [string[]]$networks, [string[]]$noNames, [string[]]$noNetworks) {
  $script:inScope = [ordered]@{}; foreach ($n in $names) { $script:inScope[$n] = 'x' }
  $script:nets = @($networks | Where-Object { $_ } | ForEach-Object { ConvertTo-Network $_ })
  $script:outNames = @($noNames | Where-Object { $_ }); $script:outNets = @($noNetworks | Where-Object { $_ } | ForEach-Object { ConvertTo-Network $_ })
}
function To([string]$t) { return (Resolve-Target $t).contact }

Check 'networks: membership, enumeration, and too large a network is refused' {
  $n = ConvertTo-Network '10.0.4.0/22'
  $small = @(Get-NetworkAddresses (ConvertTo-Network '10.0.4.129/29'))
  $refused = $false; try { Get-NetworkAddresses (ConvertTo-Network '10.0.0.0/16') | Out-Null } catch { $refused = $true }
  (Test-InNetwork (ConvertTo-Address '10.0.7.255') $n) -and -not (Test-InNetwork (ConvertTo-Address '10.0.8.0') $n) -and -not (Test-InNetwork (ConvertTo-Address 'fe80::1') $n) -and
  $small.Count -eq 6 -and $small[0] -eq '10.0.4.129' -and $small[-1] -eq '10.0.4.134' -and @(Get-NetworkAddresses $n).Count -eq 1022 -and
  "$(Get-NetworkAddresses (ConvertTo-Network '10.0.4.7'))" -eq '10.0.4.7' -and @(Get-NetworkAddresses (ConvertTo-Network '10.0.4.6/31')).Count -eq 2 -and $refused
}
Check 'a number or a hex number is a name here, never an address' {
  -not (ConvertTo-Address '10') -and -not (ConvertTo-Address '0x0a000001') -and "$(ConvertTo-Address '::ffff:10.0.4.7')" -eq '10.0.4.7'
}
Check 'a domain as scope: short names, full names and addresses lead to the host the directory names' {
  Set-Scope @('db-02.corp.example', 'app-1.corp.example', 'app-1.sub.example')
  (To 'DB-02') -eq 'db-02.corp.example' -and (To 'db-02.corp.example.') -eq 'db-02.corp.example' -and (To '10.0.4.22') -eq 'db-02.corp.example' -and
  -not (To 'app-1') -and (Resolve-Target 'app-1').why -like 'more than one*'
}
Check 'a made-up name or address is never contacted' {
  Set-Scope @('db-02.corp.example')
  -not (To 'db-02.evil.example') -and -not (To 'db-0') -and -not (To '10.0.4.23') -and -not (To '10.0.4.99') -and -not (To 'evil') -and (Resolve-Target 'evil').why -eq 'outside the authorized scope'
}
Check 'a list of short names: a full name counts only at the same address' {
  Set-Scope @('db-02')
  (To 'db-02.corp.example') -eq 'db-02' -and -not (To 'db-02.evil.example')
}
Check 'a network as scope: a name counts only when every address of it is inside' {
  Set-Scope @() @('10.0.4.0/24')
  (To 'new-07') -eq '10.0.4.77' -and (To 'own-name') -eq 'own-name' -and (To 'x.evil.example') -eq '10.0.4.5' -and (To '10.0.4.50') -eq '10.0.4.50' -and (To 'split') -eq '10.0.4.9' -and -not (To 'unknown') -and -not (To '10.0.5.1')
}
Check 'exclusions win, by name, pattern, address and network' {
  Set-Scope @('db-02.corp.example', 'hmi-1.corp.example', 'app-1.corp.example', 'plant.corp.example', 'lost.corp.example') @('10.0.4.0/24') @('app-1', 'hmi-*') @('10.9.0.0/16', '10.0.4.77')
  (To 'db-02') -and -not (To 'app-1.corp.example') -and -not (To 'hmi-1') -and -not (To 'plant') -and -not (To 'new-07') -and -not (To '10.0.4.77') -and
  -not (To 'lost.corp.example') -and (Resolve-Target 'lost.corp.example').why -like 'its address could not be looked up*'
}
Check 'an excluded host is not reached through its address either' {
  Set-Scope @('db-02.corp.example') @('10.0.4.0/24') @('db-02')
  $dns['quiet'] = '10.0.4.88'; $dns['other-name-of-quiet'] = '10.0.4.88'; $a = (To '10.0.4.22'), (To 'db-02')
  Set-Scope @() @('10.0.4.0/24') @('quiet')            # no name leads back from this address
  "$a".Trim() -eq '' -and -not (To '10.0.4.88') -and (To '10.0.4.89') -and
  -not (To 'other-name-of-quiet')
}
Check 'an exclusion by name that cannot be told apart keeps an address out' {
  Set-Scope @() @('10.0.4.0/24') @('hmi-*'); $a = (To '10.0.4.50'), (To '10.0.4.40'), (To '10.0.4.41')          # no name for .50, a harmless one for .40
  Set-Scope @() @('10.0.4.0/24') @('hmi-01'); $b = To '10.0.4.50'                              # hmi-01 is not in DNS
  -not $a[0] -and $a[1] -eq '10.0.4.40' -and -not $a[2] -and -not $b -and (Resolve-Target '10.0.4.50').why -like '*cannot be told*'
}
Check 'a full-name pattern excludes the short name too' {
  Set-Scope @('hmi-1', 'app-1') @() @('hmi-*.corp.example')
  -not (To 'hmi-1') -and (To 'app-1') -eq 'app-1'
}
Check 'an entry that would fence nothing stops the run' {
  $said = foreach ($x in '10.0.4.*', '10.0.4.40-60', 'a b', '10.0.0.0/33', '999.1.1.1') { try { Get-ScopeParts $x '-Exclude' | Out-Null; "took $x" } catch { } }
  $star = $false; try { Get-ScopeParts 'web-*' '-Scope' | Out-Null } catch { $star = $true }
  $many = @(Get-ScopeParts '10.0.4.50,10.0.4.51,hmi-*' '-Exclude'); $ou = @(Get-ScopeParts 'OU=A,DC=corp,DC=example' '-Scope')
  -not $said -and $star -and $many.Count -eq 3 -and $many[0].kind -eq 'network' -and $many[2].kind -eq 'name' -and $ou.Count -eq 1 -and $ou[0].kind -eq 'directory'
}
Check 'this workstation and what is not Windows are left out' {
  Set-Scope @('ops-ws', 'nas.corp.example') @('10.0.4.0/24')
  -not (To 'OPS-WS') -and -not (To '10.0.4.200') -and -not (To 'nas') -and -not (To 'localhost') -and -not (To '127.0.0.1')
}
# what an indicator matches, and its everyday twin
$cases = @(
  @('ipv4', '10.0.0.1', '10.0.0.1 port 443', $true), @('ipv4', '10.0.0.1', '::ffff:10.0.0.1', $true), @('ipv4', '10.0.0.1', '10.0.0.11 port 1', $false), @('ipv4', '10.0.0.1', '110.0.0.1', $false), @('ipv4', '10.0.0.1', '10.0.0.1.5', $false),
  @('ipv6', '2001:DB8::1', '2001:db8::1 port 443', $true), @('ipv6', '2001:db8:0:0::1', '2001:db8::1', $true), @('ipv6', '2001:db8::1', '2001:db8::1:5', $false),
  @('domain', 'c2.example', 'a.C2.example.', $true), @('domain', 'c2.example', 'notc2.example', $false), @('domain', 'c2.example', 'c2.example.org', $false),
  @('filename', 'a.exe', 'C:\x\A.EXE -k', $true), @('filename', 'a.exe', 'C:\x\aa.exe', $false), @('filename', 'a.exe', 'a.exe.config', $false),
  @('account', 'svc_backup', 'CORP\svc_backup', $true), @('account', 'svc_backup', 'svc_backup2', $false), @('account', 'svc_backup', 'svc_backup@corp.example', $true),
  @('path', 'C:\Users\Public\u.exe', '"c:\users\public\U.exe" /s', $true), @('path', 'C:\Users\Public\u.exe', 'C:\Users\Public\u.exe.bak', $false),
  @('sha256', ('ab' * 32), "SHA256=$('AB' * 32),IMPHASH=0", $true), @('md5', ('ab' * 16), ('ab' * 32), $false),
  @('url', 'https://c2.example/a?b=1', 'c2.example', $true), @('url', 'https://c2.example/a?b=1', 'iwr https://c2.example/a?b=1', $true), @('url', 'https://c2.example/a', 'ac2.example', $false),
  @('other', 'a (b) [c', 'x A (b) [c y', $true))
foreach ($c in $cases) {
  Check "match $($c[0]) '$($c[1].Substring(0, [math]::Min(24, $c[1].Length)))' in '$($c[2].Substring(0, [math]::Min(32, $c[2].Length)))' is $($c[3])" { [regex]::IsMatch($c[2], (Get-IndicatorPattern $c[1] $c[0]), 'IgnoreCase, CultureInvariant') -eq $c[3] }
}
if ($script:failed) { exit 1 }
