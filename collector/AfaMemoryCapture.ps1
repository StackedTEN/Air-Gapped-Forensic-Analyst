# AFA memory capture (v2.17), used by Invoke-AfaCollect.ps1 -CaptureMemory, on the host itself and
# before anything else is collected. Two ways, and neither is chosen for the operator:
#
#   Windows  Windows' own live kernel dump, through its Storage module (Get-StorageDiagnosticInfo
#            -IncludeLiveDump), which Microsoft documents. No driver, no crash. Kernel memory only.
#   Tool     a capture program the operator brings. AFA checks its hash, starts exactly that, and
#            records what it did. Such a program loads a driver of its own.
#
# AFA has no driver, bundles and downloads no tool, turns no protection off and works around no
# refusal. It reads the first page of a finished dump and hashes the file. It reads nothing else in it.

function Test-ThisHost([string]$server) {
  $own = @("$env:COMPUTERNAME", 'localhost', '.', [System.Net.Dns]::GetHostName()) | Where-Object { $_ }
  if ($own -contains $server) { return $true }
  $mine = @(); try { $mine = @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { "$($_.IPAddress)" -replace '%.*$', '' }) } catch { }
  if (-not $mine.Count) { try { $mine = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { $_.GetIPProperties().UnicastAddresses } | ForEach-Object { "$($_.Address)" -replace '%.*$', '' }) } catch { } }
  if (-not $mine.Count) { return $true }        # its own addresses are not known, so it cannot be ruled out
  if ($server -match '^([0-9a-fA-F-]+)(s[0-9]+)?\.ipv6-literal\.net$') { $server = $Matches[1] -replace '-', ':' }        # how Windows writes an IPv6 address in a share's name
  $at = @(); try { $at = @([System.Net.Dns]::GetHostAddresses($server)) } catch { }
  if (-not $at.Count) { return $true }          # not known: it counts as this host
  return [bool]@($at | Where-Object { [System.Net.IPAddress]::IsLoopback($_) -or $mine -contains ("$_" -replace '%.*$', '') }).Count
}

# 'network share', 'external drive', "the host's own disk", or '' for what cannot be used
$SETTLE = 3000

function Get-PlaceKind([string]$path) {
  $own = "the host's own disk"
  if ($path -match '(^|[\\/])\.\.?([\\/]|$)' -or $path -match '^\\\\[.?]\\') { return '' }
  if ($path -match '^\\\\([^\\]+)\\[^\\]') { if (Test-ThisHost $Matches[1]) { return $own }; return 'network share' }
  if ($path -notmatch '^[A-Za-z]:\\') { return '' }
  $letter = $path.Substring(0, 1)
  try { $type = [System.IO.DriveInfo]::new($letter).DriveType } catch { return '' }
  if ($type -eq [System.IO.DriveType]::Network) {
    $to = ''; try { $to = "$((Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='${letter}:'" -ErrorAction Stop).ProviderName)" } catch { }
    if ($to -match '^\\\\([^\\]+)\\' -and -not (Test-ThisHost $Matches[1])) { return 'network share' }
    return $own
  }
  if ($type -ne [System.IO.DriveType]::Removable -and $type -ne [System.IO.DriveType]::Fixed) { return '' }
  # a link on the way can lead back to the host's own disk
  $at = $path.Substring(0, 3)
  foreach ($part in @($path.Substring(3) -split '[\\/]' | Where-Object { $_ })) {
    $at = [System.IO.Path]::Combine($at, $part)
    try { if ([int][System.IO.File]::GetAttributes($at) -band 0x400) { return $own } } catch { break }      # not there yet
  }
  if ($type -eq [System.IO.DriveType]::Removable) { return 'external drive' }
  # an external disk calls itself fixed too: how it is attached tells them apart. Not known counts as the host's own.
  try { if ("$((Get-Partition -DriveLetter $letter -ErrorAction Stop | Get-Disk -ErrorAction Stop).BusType)" -eq 'USB') { return 'external drive' } } catch { }
  return $own
}

function Get-FreeSpace([string]$path) {
  if ($path -match '^[A-Za-z]:\\') { try { return [int64]([System.IO.DriveInfo]::new($path.Substring(0, 1)).AvailableFreeSpace) } catch { return [int64]-1 } }
  return [int64]-1                      # a share does not say
}

# How much memory and disk a kernel dump may take. Windows works the real size out only while it
# writes the dump; on three machines with 16 GB it was 1.6 to 4.2 times what these counters add up to.
function Get-DumpNeed($memory) {
  $kernel = [int64]0
  foreach ($n in 'PoolNonpagedBytes', 'PoolPagedResidentBytes', 'SystemCodeResidentBytes', 'SystemDriverResidentBytes', 'SystemCacheResidentBytes') { $kernel += [int64]$memory.$n }
  return [int64][math]::Max(5 * $kernel, 2147483648)
}

# The first page of a 64-bit kernel dump: what it is and how long it has to be.
function Read-KernelDumpHeader([string]$path) {
  $b = New-Object byte[] 8192; $in = $null
  try {
    $in = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $length = $in.Length; $got = $in.Read($b, 0, 8192)
  } finally { if ($in) { $in.Dispose() } }
  if ($got -lt 8192 -or [System.Text.Encoding]::ASCII.GetString($b, 0, 8) -ne 'PAGEDU64') { return [ordered]@{ kind = 'not a 64-bit kernel dump'; complete = $false; size = $length; expected_size = 0 } }
  $want = [BitConverter]::ToInt64($b, 0xfa0); $code = [BitConverter]::ToUInt32($b, 0x38); $type = [BitConverter]::ToUInt32($b, 0xf98)
  return [ordered]@{ kind = $(if ($code -eq 0x161) { 'live kernel dump' } else { 'kernel dump' }); complete = ($want -gt 0 -and $length -ge $want); size = $length; expected_size = $want; bugcheck = ('0x{0:x}' -f $code); dump_type = [int]$type }
}

# The driver services that run now, $null when Windows does not say.
function Get-RunningDrivers {
  try { return ,@(Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { "$($_.State)" -eq 'Running' } | ForEach-Object { "$($_.Name) ($($_.PathName))" } | Sort-Object -Unique) } catch { return $null }
}

# What the tool started, directly or not, and that runs now. $known (number -> start time) is kept from one
# look to the next, because a program in the middle may have ended. $null when Windows does not say.
function Get-Descendants([hashtable]$known) {
  try { $all = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch { return $null }
  $alive = @{}; $more = $true
  while ($more) {
    $more = $false
    foreach ($p in $all) {
      $id = [int]$p.ProcessId; $up = [int]$p.ParentProcessId
      if ($alive.ContainsKey($id) -or -not $p.CreationDate) { continue }
      if (($known.ContainsKey($up) -and $p.CreationDate -ge $known[$up] -and $id -ne $up) -or ($known.ContainsKey($id) -and $known[$id] -eq $p.CreationDate)) { $known[$id] = $p.CreationDate; $alive[$id] = $true; $more = $true }
    }
  }
  return ,@($alive.Keys | Sort-Object)
}

# A file's place, size and hash. A file that cannot be hashed, or that still grows, is named with the reason.
function Get-ImageRecord([string]$path) {
  $r = [ordered]@{ path = $path; size = [int64]0; sha256 = ''; note = '' }
  try {
    $a = Get-Item -LiteralPath $path -Force -ErrorAction Stop; $r.size = $a.Length
    Start-Sleep -Milliseconds $SETTLE            # a writer that nobody saw shows by the file changing
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
    $b = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if ($b.Length -ne $a.Length -or $b.LastWriteTimeUtc -ne $a.LastWriteTimeUtc) { $r.size = $b.Length; $r.note = 'it was still being written while it was hashed, so no hash is given' } else { $r.sha256 = $hash }
  } catch { $r.note = "no hash was taken: $($_.Exception.Message)" }
  return $r
}
function Get-FolderRecords([string]$folder) { return @(Get-ChildItem -LiteralPath $folder -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Length } | ForEach-Object { Get-ImageRecord $_.FullName }) }

function Invoke-WindowsDump($rec, [string]$folder) {
  $rec.contains = "Windows' kernel memory, without the memory of programs"
  $rec.note = "Windows writes this dump to $env:SystemRoot\Temp\StorageLogs first and moves it from there. It was asked for the last hour of storage logs too, because without them it makes no dump. This way cannot be told to stop when memory runs short."
  if (-not (Get-Command Get-StorageDiagnosticInfo -ErrorAction SilentlyContinue) -or -not (Get-Command Get-StorageSubSystem -ErrorAction SilentlyContinue)) { $rec.state = 'not available'; $rec.detail = 'this Windows has no Get-StorageDiagnosticInfo'; return }
  $now = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop
  $need = Get-DumpNeed $now; $free = [int64]$now.AvailableBytes
  $rec.memory_free_before = $free; $rec.memory_needed_estimate = $need
  if ($free -lt $need) { $rec.state = 'not started'; $rec.detail = "too little free memory: $([math]::Round($free / 1MB)) MB, and the copy may take $([math]::Round($need / 1MB)) MB"; return }
  foreach ($p in $folder, "$env:SystemDrive\") { $s = Get-FreeSpace $p; if ($s -ge 0 -and $s -lt 2 * $need) { $rec.state = 'not started'; $rec.detail = "too little free space on ${p}: $([math]::Round($s / 1MB)) MB, and $([math]::Round(2 * $need / 1MB)) MB may be needed"; return } }
  $stage = Join-Path $env:SystemRoot 'Temp\StorageLogs\LiveDump.dmp'
  if (Test-Path -LiteralPath $stage) { $rec.state = 'not started'; $rec.detail = "a dump of an earlier run is still at $stage, and Windows would write over it"; return }
  # by its class, not its name: the name is translated and holds the host's name
  $own = @(Get-StorageSubSystem -ErrorAction Stop | Where-Object { "$($_.Model)" -eq 'Windows Storage' }); if (-not $own.Count) { $own = @(Get-StorageSubSystem -ErrorAction Stop) }
  if ($own.Count -ne 1) { $rec.state = 'not available'; $rec.detail = "this Windows lists $($own.Count) storage subsystems of its own, and on a cluster every node would be dumped"; return }
  $said = @(); $error1 = ''
  try { $own[0] | Get-StorageDiagnosticInfo -DestinationPath $folder -IncludeLiveDump -TimeSpan 1 -ErrorAction Stop -WarningVariable said -WarningAction SilentlyContinue | Out-Null }
  catch { $error1 = "$($_.Exception.Message)" }
  $words = (@($said | ForEach-Object { "$_" }) -join ' ') -replace '\s+', ' '
  $dump = @(Get-ChildItem -LiteralPath $folder -Recurse -File -Filter '*.dmp' -Force -ErrorAction SilentlyContinue)
  if (-not $dump.Count) {
    $rec.state = $(if ($error1) { 'failed' } else { 'not available' }); $rec.detail = "Windows made no dump. $error1 $words".Trim()
  } else {
    $rec.header = Read-KernelDumpHeader $dump[0].FullName
    $rec.state = $(if ($rec.header.complete) { 'captured' } else { 'incomplete' })
    $rec.detail = $(if ($rec.header.complete) { 'the dump is as long as its own header says' } else { "the dump is $($rec.header.size) bytes long and its header asks for $($rec.header.expected_size). $error1 $words".Trim() })
  }
  if (Test-Path -LiteralPath $stage) { $rec.left_behind += $stage }
  $rec.files = @(Get-FolderRecords $folder)
}

function Invoke-SuppliedTool($rec, [string]$folder, [string]$tool, [string]$sha256, [string]$arguments, [int]$seconds) {
  $rec.contains = 'whatever the tool wrote. A full image holds the memory of every program, LSASS included'
  $image = Join-Path $folder 'memory.img'; $held = $null
  $t = [ordered]@{ file = $tool; sha256 = ''; expected_sha256 = $sha256.ToUpper(); signature = ''; signer = ''; command_line = ''; exit_code = $null; started_at = ''; ended_at = '' }
  $rec.tool = $t
  try {
    # held open for reading, so that what is started is what was checked
    $held = New-Object System.IO.FileStream($tool, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    $t.sha256 = (Get-FileHash -InputStream $held -Algorithm SHA256).Hash
    if ($t.sha256 -ne $t.expected_sha256) { $rec.state = 'not started'; $rec.detail = 'the file is not the one the operator named: its SHA-256 is another'; return }
    $sig = Get-AuthenticodeSignature -LiteralPath $tool
    $t.signature = "$($sig.Status)"; if ($sig.SignerCertificate) { $t.signer = "$($sig.SignerCertificate.Subject)" }
    if ($t.signature -eq 'HashMismatch') { $rec.state = 'not started'; $rec.detail = 'the file was changed after it was signed'; return }
    $total = [int64](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).TotalPhysicalMemory; $rec.memory_total = $total
    $space = Get-FreeSpace $folder
    if ($space -ge 0 -and $space -lt 1.05 * $total) { $rec.state = 'not started'; $rec.detail = "too little free space: $([math]::Round($space / 1MB)) MB, and a full image takes about $([math]::Round($total / 1MB)) MB"; return }
    $line = $arguments.Replace('"{image}"', '{image}').Replace('{image}', "`"$image`""); $t.command_line = "`"$tool`" $line"
    $before = Get-RunningDrivers; $during = @{}
    $nothing = Join-Path $folder 'no-input.txt'; [System.IO.File]::WriteAllText($nothing, '')      # so that a question ends it and does not hold it
    $began = (Get-Date).AddSeconds(-2); $t.started_at = (Get-Date).ToUniversalTime().ToString('o'); $clock = [System.Diagnostics.Stopwatch]::StartNew()
    try { $p = Start-Process -FilePath $tool -ArgumentList $line -WorkingDirectory $folder -PassThru -NoNewWindow -RedirectStandardInput $nothing -ErrorAction Stop; [void]$p.Handle }
    catch { $rec.state = 'blocked'; $rec.detail = "Windows did not start it: $($_.Exception.Message)"; return }
    $ended = $false; $known = @{ [int]$p.Id = $began }; $below = $null
    while ($clock.Elapsed.TotalSeconds -lt $seconds) {
      $done = $p.WaitForExit(1000)
      $now = Get-RunningDrivers; foreach ($d in @($now | Where-Object { $_ })) { if ($null -ne $before -and $before -notcontains $d) { $during[$d] = $true } }
      $below = Get-Descendants $known
      if ($done -and ($null -eq $below -or -not @($below | Where-Object { $_ -ne $p.Id }).Count)) { $ended = $true; break }      # what it started may still write
      if ($done) { Start-Sleep -Seconds 1 }
    }
    if (-not $ended) {
      if (-not $p.HasExited) { try { $p.Kill(); [void]$p.WaitForExit(30000) } catch { } }
      foreach ($id in @($below | Where-Object { $_ -and $_ -ne $p.Id })) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
      Start-Sleep -Seconds 1
      $left = Get-Descendants $known
      $rec.left_behind += @($left | Where-Object { $_ -and $_ -ne $p.Id } | ForEach-Object { "a program the tool started and that still runs: number $_" })
    }
    $sure = $null -ne $below
    $t.ended_at = (Get-Date).ToUniversalTime().ToString('o'); $t.exit_code = $(if ($ended) { $p.ExitCode } else { $null })
    $after = Get-RunningDrivers; if ($null -ne $after -and $null -ne $before -and @($after | Where-Object { $before -notcontains $_ }).Count) { Start-Sleep -Seconds 5; $after = Get-RunningDrivers }
    if ($null -eq $before -or $null -eq $after) { $rec.drivers_compared = $false; $rec.left_behind += 'not known: Windows did not list its drivers, so whether the tool left one loaded was not checked' }
    else {
      $rec.drivers_compared = $true
      $rec.drivers_added = @($after | Where-Object { $before -notcontains $_ }); foreach ($d in $rec.drivers_added) { $during[$d] = $true }
      $rec.left_behind += @($rec.drivers_added | ForEach-Object { "a driver that was not running before: $_" })
    }
    $rec.drivers_seen = @($during.Keys | Sort-Object)
    $rec.files = @(Get-FolderRecords $folder)
    $made = @($rec.files | Where-Object { (Split-Path -Leaf $_.path) -like 'memory.img*' })
    $size = [int64]0; foreach ($f in $made) { $size += $f.size }
    $sizes = "the host has $([math]::Round($total / 1MB)) MB of memory, and $([math]::Round($size / 1MB)) MB were written"
    if (-not $ended) { $rec.state = $(if ($made.Count) { 'incomplete' } else { 'failed' }); $rec.detail = "it was still running after $seconds s and was ended" }
    elseif (-not $made.Count) { $rec.state = 'failed'; $rec.detail = "it ended with code $($p.ExitCode) and wrote no image where it was told to. Windows or a security product may have refused its driver" }
    elseif ($p.ExitCode) { $rec.state = 'incomplete'; $rec.detail = "it ended with code $($p.ExitCode), so what it wrote may not be whole" }
    elseif (-not $sure) { $rec.state = 'incomplete'; $rec.detail = 'it ended with code 0, and Windows did not say whether a program it started is still writing' }
    elseif (@($made | Where-Object { -not $_.sha256 }).Count) { $rec.state = 'incomplete'; $rec.detail = "it ended with code 0, and the image could not be hashed or was still growing" }
    elseif ($size -lt 0.1 * $total) { $rec.state = 'incomplete'; $rec.detail = "it ended with code 0, and the image is far smaller than the memory: $sizes" }
    else { $rec.state = 'captured'; $rec.detail = "it ended with code 0. Whether the image is whole is for the tool that reads it to say: $sizes" }
  } finally { if ($held) { $held.Dispose() } }
}

# What is wrong with the way it was asked for ('' = nothing). Checked before anything is done.
function Get-CaptureObjection([string]$way, [string]$place, [bool]$hostDisk, [string]$tool, [string]$sha256, [string]$arguments, [string]$packages) {
  if (-not $place) { return '-CaptureMemory needs -MemoryPath: a folder on an external drive or a network share' }
  $kind = Get-PlaceKind $place
  if (-not $kind) { return "-MemoryPath has to be a plain full path on a drive or a share; $place is neither" }
  if (($place.TrimEnd('\') + '\').StartsWith($packages.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) { return '-MemoryPath is inside the folder of the packages. A memory image holds passwords and never goes into a package' }
  if ($kind -eq "the host's own disk" -and -not $hostDisk) { return "$place is on the examined host's own disk, or leads there or cannot be told apart from it. There an image can overwrite deleted evidence. Use an external drive or a share, or accept that with -MemoryOnHostDisk" }
  if ($way -eq 'Windows' -and -not $hostDisk) { return "Windows always writes its live dump to the host's system drive first ($env:SystemRoot\Temp\StorageLogs), wherever it goes afterwards. That can overwrite deleted evidence. Accept it with -MemoryOnHostDisk, or use -CaptureMemory Tool" }
  if ($way -eq 'Tool') {
    if (-not $tool -or -not (Test-Path -LiteralPath $tool -PathType Leaf) -or $tool -notmatch '\.exe$') { return '-CaptureMemory Tool needs -MemoryTool: the full path of the capture program you bring, an .exe file' }
    if ($sha256 -notmatch '^[0-9a-fA-F]{64}$') { return '-CaptureMemory Tool needs -MemoryToolSha256: the SHA-256 of that program, from where you got it' }
    if (-not $arguments.Contains('{image}')) { return "-CaptureMemory Tool needs -MemoryToolArguments with {image} where the image's path goes" }
  }
  return ''
}

function Invoke-MemoryCapture([string]$way, [string]$place, [string]$name, [string]$tool, [string]$sha256, [string]$arguments, [int]$seconds) {
  $rec = [ordered]@{ way = $way; documented = $true; state = 'failed'; detail = ''; contains = ''; note = ''; order = 'before anything else was collected'; place = $place; place_kind = (Get-PlaceKind $place)
                     started_at = (Get-Date).ToUniversalTime().ToString('o'); finished_at = ''; memory_total = $null; memory_free_before = $null; memory_needed_estimate = $null
                     header = $null; tool = $null; drivers_compared = $null; drivers_added = @(); drivers_seen = @(); space_checked = $true; left_behind = @(); files = @() }
  try {
    $folder = Join-Path $place $name
    if (Test-Path -LiteralPath $folder) { throw "$folder is there already" }
    $folder = (New-Item -ItemType Directory -Path $folder -ErrorAction Stop).FullName
    if ((Get-FreeSpace $folder) -lt 0) { $rec.space_checked = $false }
    if ($way -eq 'Windows') { Invoke-WindowsDump $rec $folder } else { $rec.documented = $null; Invoke-SuppliedTool $rec $folder $tool $sha256 $arguments $seconds }
  } catch {
    $rec.state = 'failed'; $rec.detail = "$($_.Exception.Message)"
    if ($folder -and -not $rec.files.Count) { $rec.files = @(Get-FolderRecords $folder) }          # what is there is named, whatever went wrong
  }
  $rec.finished_at = (Get-Date).ToUniversalTime().ToString('o')
  return $rec
}
