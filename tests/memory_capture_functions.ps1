# Checks collector/AfaMemoryCapture.ps1 against stand-ins for Windows (v2.17). No memory is
# captured and no tool is brought. Runs under Windows PowerShell 5.1 and PowerShell 7.
# Output: "ok <name>" or "FAIL <name>"; exit code 1 on failure.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..' | Join-Path -ChildPath 'collector' | Join-Path -ChildPath 'AfaMemoryCapture.ps1')
$script:failed = 0; $SETTLE = 50
function Check([string]$name, [scriptblock]$test) {
  try { $r = & $test; if ($r -eq $true) { "ok $name" } else { $script:failed++; "FAIL ${name}: got $r" } } catch { $script:failed++; "FAIL ${name}: $($_.Exception.Message) $($_.ScriptStackTrace)" }
}
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("afa-capture-" + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $work | Out-Null
$env:SystemRoot = $(if ($env:SystemRoot) { $env:SystemRoot } else { $work }); $root = $env:SystemRoot

# the real test of a place, before the stand-in below takes over
function Get-NetIPAddress { [CmdletBinding()] param() [pscustomobject]@{ IPAddress = '10.0.4.11' } }
$env:COMPUTERNAME = 'HOST-1'; $own = "the host's own disk"
Check "a share of this very host, or of one that is not known, is the host's own disk" {
  @('\\localhost\C$\x', '\\127.0.0.1\C$\x', '\\HOST-1\d\x', '\\10.0.4.11\d\x', '\\no-such-host.invalid\d\x' | Where-Object { (Get-PlaceKind $_) -ne $own }).Count -eq 0 -and (Get-PlaceKind '\\192.0.2.9\ir\x') -eq 'network share'
}
Check 'without its own addresses, no share is believed to be another host; an IPv6 name is read' {
  $a = Get-PlaceKind '\\2001-db8--9.ipv6-literal.net\ir\x'; $real = ${function:Get-NetIPAddress}
  function script:Get-NetIPAddress { [CmdletBinding()] param() [pscustomobject]@{ IPAddress = '2001:db8::9' } }; $b = Get-PlaceKind '\\2001-db8--9.ipv6-literal.net\ir\x'
  function script:Get-NetIPAddress { [CmdletBinding()] param() throw 'no such command' }; $c = Get-PlaceKind '\\127.0.0.1\ir\x'
  Set-Item function:script:Get-NetIPAddress $real
  $a -eq 'network share' -and $b -eq $own -and $c -eq $own
}
Check 'odd paths are not places' { @('here', '\\?\C:\x', '\\.\C:\x', 'E:\a\..\b', '\\nas\a\..\b', '\\nas', 'C:x' | Where-Object { Get-PlaceKind $_ }).Count -eq 0 }

$kinds = @{ 'E' = 'external drive'; 'C' = "the host's own disk"; '\' = 'network share' }
function Get-PlaceKind([string]$path) { if ($path -like "$work*") { return 'external drive' }; $k = $kinds[$path.Substring(0, 1)]; return "$k" }
$zero = 'A' * 64
function Ask([string]$way, [string]$place, [bool]$own, [string]$tool, [string]$sha, [string]$line) { return (Get-CaptureObjection $way $place $own $tool $sha $line 'C:\cases\packages') }
$tool = Join-Path $work 'tool.exe'; Set-Content -Path $tool -Value 'a stand-in'

Check 'nothing starts without a place, and never into the packages' {
  (Ask 'Windows' '' $true) -like '*needs -MemoryPath*' -and (Ask 'Windows' 'here' $true) -like '*neither*' -and (Ask 'Windows' 'C:\cases\packages\x' $true) -like '*inside the folder*' -and (Ask 'Windows' 'C:\CASES\Packages' $true) -like '*inside the folder*' -and -not (Ask 'Windows' 'C:\cases\packages2' $true)
}
Check "the host's own disk needs consent, and Windows' way always does" {
  (Ask 'Tool' 'C:\x' $false $tool $zero '{image}') -like '*own disk*' -and -not (Ask 'Tool' 'C:\x' $true $tool $zero '{image}') -and -not (Ask 'Tool' '\\nas\x' $false $tool $zero '{image}') -and
  (Ask 'Windows' 'E:\x' $false) -like '*system drive first*' -and -not (Ask 'Windows' 'E:\x' $true)
}
Check 'a tool needs its file, its hash and a place for the image' {
  (Ask 'Tool' 'E:\x' $false 'E:\none.exe' $zero '{image}') -like '*needs -MemoryTool:*' -and (Ask 'Tool' 'E:\x' $false (Join-Path $work 'w.txt') $zero '{image}') -like '*an .exe file*' -and (Ask 'Tool' 'E:\x' $false $tool 'abc' '{image}') -like '*Sha256*' -and (Ask 'Tool' 'E:\x' $false $tool $zero '-o x') -like '*{image}*'
}

# a kernel dump's first page, made up: no memory in it
function New-Dump([string]$path, [int64]$says, [int]$length = 9000, [uint32]$code = 0x161) {
  $b = New-Object byte[] $length
  [System.Text.Encoding]::ASCII.GetBytes('PAGEDU64').CopyTo($b, 0); [BitConverter]::GetBytes($code).CopyTo($b, 0x38); [BitConverter]::GetBytes([uint32]6).CopyTo($b, 0xf98); [BitConverter]::GetBytes($says).CopyTo($b, 0xfa0)
  [System.IO.File]::WriteAllBytes($path, $b)
}
Check 'a dump is whole only when it is as long as it says' {
  $p = Join-Path $work 'd.dmp'; New-Dump $p 9000; $a = Read-KernelDumpHeader $p; New-Dump $p 9001; $b = Read-KernelDumpHeader $p; New-Dump $p 0; $c = Read-KernelDumpHeader $p
  [System.IO.File]::WriteAllBytes($p, (New-Object byte[] 100)); $d = Read-KernelDumpHeader $p
  $a.complete -and $a.kind -eq 'live kernel dump' -and $a.bugcheck -eq '0x161' -and -not $b.complete -and -not $c.complete -and $d.kind -like 'not a*' -and -not $d.complete
}

$mb = 1048576; $script:mem = @{ AvailableBytes = 9000 * $mb; PoolNonpagedBytes = 160 * $mb; PoolPagedResidentBytes = 110 * $mb; SystemCodeResidentBytes = 12 * $mb; SystemDriverResidentBytes = 95 * $mb; SystemCacheResidentBytes = 75 * $mb }
$script:space = 50000 * $mb; $script:asked = 0; $script:make = 9000; $script:drivers = @('disk'); $script:systems = 1; $script:family = @(); $script:ram = 300
function Get-FreeSpace([string]$path) { return [int64]$script:space }
function Get-CimInstance { [CmdletBinding()] param($ClassName)
  if ($ClassName -eq 'Win32_Process') { return $script:family }
  if ($ClassName -like '*PerfOS*') { return [pscustomobject]$script:mem }
  if ($ClassName -eq 'Win32_SystemDriver') { return $script:drivers | ForEach-Object { [pscustomobject]@{ Name = $_; PathName = "$_.sys"; State = 'Running' } } }
  return [pscustomobject]@{ TotalPhysicalMemory = $script:ram } }
function Get-StorageSubSystem { [CmdletBinding()] param() 1..3 | Select-Object -First $script:systems | ForEach-Object { [pscustomobject]@{ Model = 'Windows Storage'; n = $_ } } }
function Get-StorageDiagnosticInfo { [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$InputObject, $DestinationPath, [switch]$IncludeLiveDump, $TimeSpan)
  process { $script:asked++; if ($script:make -lt 0) { throw 'made to fail' }; if ($script:make -eq 0) { Write-Warning 'Unable to capture diagnostic info. Primary error = 0x5'; return }
    New-Item -ItemType Directory (Join-Path $DestinationPath 'localhost') | Out-Null; New-Dump (Join-Path (Join-Path $DestinationPath 'localhost') 'LiveDump.dmp') $script:make } }
$n = 0
function Capture([string]$way = 'Windows', [string]$tool = '', [string]$sha = '', [string]$line = '', [int]$seconds = 60) { $script:n++; return (Invoke-MemoryCapture $way $work "run$script:n" $tool $sha $line $seconds) }

Check "Windows' own dump: captured, hashed, and said to be kernel memory only" {
  $r = Capture
  $r.state -eq 'captured' -and $r.files.Count -eq 1 -and $r.files[0].sha256 -eq (Get-FileHash $r.files[0].path).Hash -and $r.contains -like '*without the memory of programs*' -and $r.documented -and -not $r.left_behind.Count -and $r.note -like '*StorageLogs first*'
}
Check 'a dump that is too short is incomplete' { $script:make = 99999; $r = Capture; $script:make = 9000; $r.state -eq 'incomplete' }
Check 'no dump is "not available" with Windows'' own words, and an error is "failed"' {
  $script:make = 0; $a = Capture; $script:make = -1; $b = Capture; $script:make = 9000
  $a.state -eq 'not available' -and $a.detail -like '*0x5*' -and $b.state -eq 'failed' -and $b.detail -like '*made to fail*'
}
Check 'too little memory or disk, or a cluster: Windows is not asked at all' {
  $before = $script:asked; $script:mem.AvailableBytes = 1000 * $mb; $a = Capture; $script:mem.AvailableBytes = 9000 * $mb
  $script:space = 3000 * $mb; $b = Capture; $script:space = 50000 * $mb; $script:systems = 2; $c = Capture; $script:systems = 1
  $a.state -eq 'not started' -and $a.detail -like '*free memory*' -and $b.state -eq 'not started' -and $b.detail -like '*free space*' -and $c.state -eq 'not available' -and $script:asked -eq $before
}

# the way with a tool, against this very PowerShell as a harmless stand-in
function Get-AuthenticodeSignature { [CmdletBinding()] param($LiteralPath) return [pscustomobject]@{ Status = $script:signed; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Example' } } }
$script:signed = 'Valid'; $me = (Get-Process -Id $PID).Path; $sha = (Get-FileHash -LiteralPath $me -Algorithm SHA256).Hash
Set-Content -Path (Join-Path $work 'w.ps1') -Value 'param($p, $code = 0, $wait = 0) if ($code -eq 8) { [IO.File]::WriteAllText("$p.log".Replace("memory.img", "capture"), "x") } elseif ($code -ne 7) { [IO.File]::WriteAllText($p, "x" * 50) }; Start-Sleep -Seconds $wait; exit $(if ($code -eq 8) { 0 } else { $code })'
$line = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path $work 'w.ps1')`" {image}"
Check 'a tool that ends well: its hash, signer, command line and exit code are kept' {
  $r = Capture 'Tool' $me $sha $line
  $r.state -eq 'captured' -and $r.tool.exit_code -eq 0 -and $r.tool.signer -eq 'CN=Example' -and $r.tool.command_line -like '*memory.img*' -and $r.files.Count -eq 1 -and $r.files[0].size -eq 50 -and -not $r.drivers_added.Count -and $r.detail -like '*for the tool that reads it*'
}
Check 'another hash, or a file changed after signing: it is not started' {
  $a = Capture 'Tool' $me ('0' * 64) $line; $script:signed = 'HashMismatch'; $b = Capture 'Tool' $me $sha $line; $script:signed = 'NotSigned'; $c = Capture 'Tool' $me $sha $line; $script:signed = 'Valid'
  $a.state -eq 'not started' -and -not $a.tool.started_at -and $b.state -eq 'not started' -and -not $b.files.Count -and $c.state -eq 'captured' -and $c.tool.signature -eq 'NotSigned'
}
Check 'a tool that fails, writes nothing or never ends' {
  $a = Capture 'Tool' $me $sha "$line 3"; $b = Capture 'Tool' $me $sha "$line 7"; $c = Capture 'Tool' $me $sha "$line 0 120" 8; $d = Capture 'Tool' $me $sha "$line 8"
  $a.state -eq 'incomplete' -and $a.detail -like '*code 3*' -and $b.state -eq 'failed' -and $b.detail -like '*refused its driver*' -and $d.state -eq 'failed' -and $d.files.Count -eq 1 -and $c.state -eq 'incomplete' -and $c.detail -like '*still running*' -and $null -eq $c.tool.exit_code
}
Check 'an image far smaller than the memory, or one that cannot be hashed, is not called captured' {
  $script:ram = 99999; $a = Capture 'Tool' $me $sha $line; $script:ram = 300
  function script:Get-FileHash { [CmdletBinding()] param($LiteralPath, $InputStream, $Algorithm) if ($InputStream -and $script:locked) { return [pscustomobject]@{ Hash = $script:sha } }; if ($script:locked) { Write-Error 'the file is in use' -ErrorAction $ErrorActionPreference } else { Microsoft.PowerShell.Utility\Get-FileHash @PSBoundParameters } }
  $script:sha = $sha; $script:locked = $true; $b = Capture 'Tool' $me $sha $line; $script:locked = $false
  $a.state -eq 'incomplete' -and $a.detail -like '*far smaller*' -and $b.state -eq 'incomplete' -and $b.files.Count -eq 1 -and -not $b.files[0].sha256 -and $b.files[0].note -like '*in use*'
}
Check 'quotes around the place of the image do not split it' {
  $r = Invoke-MemoryCapture 'Tool' $work 'a run with spaces' $me $sha $line.Replace('{image}', '"{image}"') 60
  $r.state -eq 'captured' -and $r.files[0].path -like '*a run with spaces*'
}
Check 'a program the tool started and that never ends: the capture is not whole' {
  $real = ${function:Get-Descendants}; function script:Get-Descendants([hashtable]$known) { return ,@(999999) }
  $a = Capture 'Tool' $me $sha $line 6; function script:Get-Descendants([hashtable]$known) { return $null }; $b = Capture 'Tool' $me $sha $line
  Set-Item function:script:Get-Descendants $real
  $a.state -eq 'incomplete' -and "$($a.left_behind)" -like '*still runs: number 999999*' -and $b.state -eq 'incomplete' -and $b.detail -like '*did not say whether*'
}
Check 'what a program started is found through every step, also when one in the middle has ended' {
  $now = Get-Date; $row = { param($id, $up, $s) [pscustomobject]@{ ProcessId = $id; ParentProcessId = $up; CreationDate = $now.AddSeconds($s) } }
  $known = @{ 5 = $now }
  $script:family = @((& $row 11 10 2), (& $row 10 5 1), (& $row 12 5 -9), (& $row 13 7 1)); $a = Get-Descendants $known
  $script:family = @((& $row 14 11 3)); $b = Get-Descendants $known                                     # 10 and 11 are gone
  $script:family = @((& $row 11 1 50)); $c = Get-Descendants $known; $script:family = @()               # another program was given a number again
  ($a -join ',') -eq '10,11' -and ($b -join ',') -eq '14' -and $c.Count -eq 0
}
Check 'an image that still grows gets no hash and is not called captured' {
  $grow = Join-Path $work 'grow.img'; Set-Content $grow 'a'; $SETTLE = 1500
  $j = Start-Job -ArgumentList $grow { param($p) 1..60 | ForEach-Object { Add-Content $p 'b'; Start-Sleep -Milliseconds 100 } }
  while ((Get-Item $grow).Length -lt 6) { Start-Sleep -Milliseconds 100 }
  $r = Get-ImageRecord $grow; Remove-Job $j -Force; $SETTLE = 50
  -not $r.sha256 -and $r.note -like '*still being written*'
}
Check 'drivers that Windows does not list are "not known", never "none left"' {
  $real = ${function:Get-RunningDrivers}; function script:Get-RunningDrivers { return $null }
  $r = Capture 'Tool' $me $sha $line; Set-Item function:script:Get-RunningDrivers $real
  $r.drivers_compared -eq $false -and "$($r.left_behind)" -like '*not known*'
}
Check 'a driver that stays loaded is named' {
  $real = ${function:Get-RunningDrivers}; $script:k = 0
  function script:Get-RunningDrivers { $script:k++; if ($script:k -eq 1) { return ,@('disk (disk.sys)') }; return ,@('disk (disk.sys)', 'pmem (C:\t\pmem.sys)') }
  $r = Capture 'Tool' $me $sha $line; Set-Item function:script:Get-RunningDrivers $real
  $r.drivers_added -contains 'pmem (C:\t\pmem.sys)' -and $r.drivers_seen -contains 'pmem (C:\t\pmem.sys)' -and "$($r.left_behind)" -like '*pmem*'
}
Check 'a program Windows refuses is "blocked", with its words' {
  $no = Join-Path $work 'not-a-program.exe'; Set-Content -Path $no -Value 'text'
  $r = Capture 'Tool' $no (Get-FileHash $no).Hash '{image}'
  $r.state -eq 'blocked' -and $r.detail -like 'Windows did not start it:*' -and -not $r.files.Count
}
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
if ($script:failed) { exit 1 }
