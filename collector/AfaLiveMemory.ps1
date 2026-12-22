# The live memory tier (v2.11): what each running process has mapped, read through Windows'
# own query calls. Invoke-AfaCollect.ps1 runs it only with -LiveMemorySeconds.
#
# Hard limits, each of them a property of the calls used, not a promise:
#   - It never reads the contents of any process's memory. No handle here asks for
#     PROCESS_VM_READ (0x10), so Windows itself would refuse such a read. What comes back is
#     addresses, sizes, protections and the names of mapped files.
#   - It never writes, allocates, starts a thread, duplicates a handle, dumps a process or
#     loads a driver. No such call is defined here.
#     (Reading is a switch and a script of its own: AfaProcessMemory.ps1.)
#   - LSASS is opened with PROCESS_QUERY_LIMITED_INFORMATION (0x1000) only, to recognize it in
#     the system's handle table. Its memory map and its threads are not read at all.
#   - A refusal is recorded and never worked around. A security product that blocks a query
#     has done its job, and the collection moves on.
#
# Access rights, from Microsoft's documentation: VirtualQueryEx and GetMappedFileNameW need
# PROCESS_QUERY_INFORMATION; QueryFullProcessImageNameW needs PROCESS_QUERY_LIMITED_INFORMATION.
param([int]$Seconds = 120, $Known = @())

# A type with these Windows calls, defined in memory: Add-Type would start the C# compiler and
# write files here.
function New-NativeApi([string]$name, $sigs) {
  if ($name -as [type]) { return ($name -as [type]) }
  $asm = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly(
    (New-Object System.Reflection.AssemblyName $name), [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
  $tb = $asm.DefineDynamicModule($name).DefineType($name, 'Public, Class')
  $di = [System.Runtime.InteropServices.DllImportAttribute]
  $fields = [System.Reflection.FieldInfo[]]@($di.GetField('SetLastError'), $di.GetField('CharSet'), $di.GetField('PreserveSig'), $di.GetField('ExactSpelling'))
  $values = [object[]]@($true, [System.Runtime.InteropServices.CharSet]::Unicode, $true, $true)
  foreach ($s in $sigs) {
    $m = $tb.DefineMethod($s.n, 'Public, Static, PinvokeImpl', $s.r, [type[]]$s.p)
    $m.SetCustomAttribute((New-Object System.Reflection.Emit.CustomAttributeBuilder(
      $di.GetConstructor([type[]]@([string])), [object[]]@($s.d), $fields, $values)))
  }
  return $tb.CreateType()
}

function Get-NativeProcessApi {
  $ptr = [IntPtr]; $u = [uint32]; $i = [int]; $b = [byte[]]
  $sigs = @(
    @{ d = 'kernel32.dll'; n = 'OpenProcess'; r = $ptr; p = @($u, [bool], $i) },
    @{ d = 'kernel32.dll'; n = 'OpenThread'; r = $ptr; p = @($u, [bool], $i) },
    @{ d = 'kernel32.dll'; n = 'CloseHandle'; r = [bool]; p = @($ptr) },
    @{ d = 'kernel32.dll'; n = 'VirtualQueryEx'; r = $ptr; p = @($ptr, $ptr, $b, $ptr) },
    @{ d = 'kernel32.dll'; n = 'QueryFullProcessImageNameW'; r = [bool]; p = @($ptr, $u, $b, $i.MakeByRefType()) },
    @{ d = 'kernel32.dll'; n = 'QueryDosDeviceW'; r = $u; p = @([string], $b, $u) },
    @{ d = 'psapi.dll'; n = 'GetMappedFileNameW'; r = $u; p = @($ptr, $ptr, $b, $u) },
    @{ d = 'ntdll.dll'; n = 'NtQueryInformationThread'; r = $i; p = @($ptr, $i, $b, $i, $i.MakeByRefType()) },
    @{ d = 'ntdll.dll'; n = 'NtQuerySystemInformation'; r = $i; p = @($i, $b, $i, $i.MakeByRefType()) }
  )
  return New-NativeApi 'AfaProcessQuery' $sigs
}

# A failed call's error code, as denied, gone or the error in words. The code is read in the very
# statement after the call (`$code = $marshal::GetLastWin32Error()`): PowerShell makes Windows
# calls of its own between statements, a function call among them, and those overwrite it.
$marshal = [System.Runtime.InteropServices.Marshal]
[void]$marshal::GetLastWin32Error()
function Get-QueryFailure([int]$code) {
  $words = (New-Object System.ComponentModel.Win32Exception($code)).Message
  return @{ state = $(if ($code -eq 5) { 'denied' } elseif ($code -eq 87) { 'gone' } else { 'failed' }); detail = "$words (error $code)" }
}

# MEMORY_BASIC_INFORMATION, the 64-bit layout (48 bytes)
function ConvertFrom-MemoryInfo([byte[]]$b) {
  return @{ base = [BitConverter]::ToInt64($b, 0); allocation = [BitConverter]::ToInt64($b, 8)
            allocation_protect = [BitConverter]::ToInt32($b, 16); size = [BitConverter]::ToInt64($b, 24)
            state = [BitConverter]::ToInt32($b, 32); protect = [BitConverter]::ToInt32($b, 36); type = [BitConverter]::ToInt32($b, 40) }
}

function Get-ProtectName([int]$p) {
  $n = switch ($p -band 0xFF) { 0x01 { 'none' } 0x02 { 'read' } 0x04 { 'read/write' } 0x08 { 'write-copy' } 0x10 { 'execute' }
                                0x20 { 'execute/read' } 0x40 { 'execute/read/write' } 0x80 { 'execute/write-copy' } default { "0x{0:x}" -f $p } }
  if ($p -band 0x100) { $n += ', guard' }
  return $n
}

function Get-TypeName([int]$t) {
  switch ($t) { 0x20000 { 'private' } 0x40000 { 'mapped' } 0x1000000 { 'image' } default { 'free' } }
}

# \Device\HarddiskVolume3\Windows\x.dll -> C:\Windows\x.dll ($map: device name -> C:)
function ConvertFrom-DevicePath([string]$path, $map) {
  foreach ($dev in $map.Keys) {
    if ($path.StartsWith("$dev\", [System.StringComparison]::OrdinalIgnoreCase)) { return $map[$dev] + $path.Substring($dev.Length) }
  }
  if ($path.StartsWith('\Device\Mup\', [System.StringComparison]::OrdinalIgnoreCase)) { return '\\' + $path.Substring(12) }
  return $path
}

function Get-DeviceMap($api) {
  $map = @{}
  foreach ($d in [System.IO.Directory]::GetLogicalDrives()) {
    $letter = $d.TrimEnd('\')
    $buf = New-Object byte[] 2048
    $n = [int]$api::QueryDosDeviceW($letter, $buf, [uint32]1024)
    if ($n -le 0) { continue }
    $dev = [System.Text.Encoding]::Unicode.GetString($buf, 0, $n * 2).Split([char]0)[0]
    if ($dev) { $map[$dev] = $letter }
  }
  return $map
}

function Get-ImagePath($api, $handle) {
  $buf = New-Object byte[] 65536; $n = [int]32768
  if ($api::QueryFullProcessImageNameW($handle, [uint32]0, $buf, [ref]$n)) { return [System.Text.Encoding]::Unicode.GetString($buf, 0, $n * 2) }
  return ''
}

# One process's address space: every mapped program file, and every committed region that can
# be executed and that no program file explains. Returns names and numbers, never contents.
function Read-ProcessMap($api, $handle, $deviceMap, $clock, [double]$limitMs) {
  $buf = New-Object byte[] 48; $name = New-Object byte[] 65536
  $files = New-Object System.Collections.ArrayList; $regions = New-Object System.Collections.ArrayList
  $r = @{ files = $files; regions = $regions; unnamed = 0; complete = $true; error = '' }
  $address = [int64]0; $steps = 0; $lastImage = [int64]-1
  while ($true) {
    $got = $api::VirtualQueryEx($handle, [IntPtr]$address, $buf, [IntPtr]48)
    $code = $marshal::GetLastWin32Error()
    if ($got.ToInt64() -eq 0) {
      if ($address -eq 0) { $r.complete = $false; $r.error = (New-Object System.ComponentModel.Win32Exception($code)).Message }
      break                                                # past the last address
    }
    $size = [BitConverter]::ToInt64($buf, 24)
    if ($size -le 0) { break }
    if ([BitConverter]::ToInt32($buf, 32) -eq 0x1000) {    # committed
      $type = [BitConverter]::ToInt32($buf, 40)
      if ($type -eq 0x1000000) {
        $alloc = [BitConverter]::ToInt64($buf, 8)
        if ($alloc -ne $lastImage) {
          $lastImage = $alloc
          $n = [int]$api::GetMappedFileNameW($handle, [IntPtr]$alloc, $name, [uint32]32768)
          if ($n -gt 0) { [void]$files.Add((ConvertFrom-DevicePath ([System.Text.Encoding]::Unicode.GetString($name, 0, $n * 2)) $deviceMap)) }
          else { $r.unnamed++ }
        }
      } elseif ([BitConverter]::ToInt32($buf, 36) -band 0xF0) {
        [void]$regions.Add((ConvertFrom-MemoryInfo $buf))
      }
    }
    $next = [BitConverter]::ToInt64($buf, 0) + $size
    if ($next -le $address) { break }
    $address = $next; $steps++
    if ($steps % 2048 -eq 0 -and $clock.ElapsedMilliseconds -gt $limitMs) { $r.complete = $false; $r.error = 'the time budget ran out'; break }
  }
  return $r
}

# Where each thread was told to start. Only a start outside every mapped program file is kept.
function Read-ThreadStarts($api, $handle, $threadIds, $clock, [double]$limitMs) {
  $r = @{ odd = (New-Object System.Collections.ArrayList); read = 0; refused = 0; unmapped = 0; not_reached = 0 }
  $buf = New-Object byte[] 8; $info = New-Object byte[] 48
  foreach ($tid in $threadIds) {
    if ($clock.ElapsedMilliseconds -gt $limitMs) { $r.not_reached++; continue }
    $t = $api::OpenThread([uint32]0x40, $false, [int]$tid)                 # THREAD_QUERY_INFORMATION
    $code = $marshal::GetLastWin32Error()
    if ($t -eq [IntPtr]::Zero) { if ((Get-QueryFailure $code).state -eq 'denied') { $r.refused++ }; continue }
    try {
      $len = [int]0
      if ($api::NtQueryInformationThread($t, 9, $buf, 8, [ref]$len) -ne 0) { $r.refused++; continue }   # 9 = Win32 start address
      $start = [BitConverter]::ToInt64($buf, 0)
      $r.read++
      if ($start -le 0) { continue }
      if ($api::VirtualQueryEx($handle, [IntPtr]$start, $info, [IntPtr]48).ToInt64() -eq 0) { $r.unmapped++; continue }
      $m = ConvertFrom-MemoryInfo $info
      if ($m.type -eq 0x1000000) { continue }
      if ($m.state -ne 0x1000) { $r.unmapped++; continue }                 # freed since: nothing left to describe
      [void]$r.odd.Add([ordered]@{ tid = [int]$tid; start = ('0x{0:x}' -f $start); region = ('0x{0:x}' -f $m.base); size = $m.size
                                   type = (Get-TypeName $m.type); protect = (Get-ProtectName $m.protect); executable = [bool]($m.protect -band 0xF0) })
    } finally { [void]$api::CloseHandle($t) }
  }
  return $r
}

# SYSTEM_HANDLE_INFORMATION_EX (class 64): a count, a reserved word, then 40-byte rows of
# object, process number, handle value, granted access. Our own handle to LSASS says which
# object is LSASS; every other row with that object is another process's handle to it.
function ConvertFrom-HandleTable([byte[]]$b, [int64]$ownPid, [int64]$ownHandle, $clock, [double]$limitMs) {
  $n = [BitConverter]::ToInt64($b, 0)
  $n = [math]::Min($n, [int64](($b.Length - 16) / 40))
  $object = [int64]0; $found = $false
  for ($i = 0; $i -lt $n; $i++) {
    $o = 16 + 40 * $i
    if ([BitConverter]::ToInt64($b, $o + 16) -eq $ownHandle -and [BitConverter]::ToInt64($b, $o + 8) -eq $ownPid) { $object = [BitConverter]::ToInt64($b, $o); $found = $true; break }
  }
  $r = @{ found = $found; hidden = ($found -and $object -eq 0); holders = @{}; total = $n; complete = $true }
  if (-not $found -or $object -eq 0) { return $r }
  for ($i = 0; $i -lt $n; $i++) {
    $o = 16 + 40 * $i
    if ($i % 65536 -eq 65535 -and $clock -and $clock.ElapsedMilliseconds -gt $limitMs) { $r.complete = $false; break }
    if ([BitConverter]::ToInt64($b, $o) -ne $object) { continue }
    $holder = [BitConverter]::ToInt64($b, $o + 8)
    if ($holder -eq $ownPid) { continue }
    if (-not $r.holders.ContainsKey($holder)) { $r.holders[$holder] = New-Object System.Collections.ArrayList }
    [void]$r.holders[$holder].Add(('0x{0:x}' -f [BitConverter]::ToUInt32($b, $o + 24)))
  }
  return $r
}

function Read-LsassHandles($api, [int]$lsassPid, $clock, [double]$limitMs) {
  $r = [ordered]@{ pid = $lsassPid; state = 'read'; detail = ''; holders = @() }
  $h = $api::OpenProcess([uint32]0x1000, $false, $lsassPid)
  $code = $marshal::GetLastWin32Error()
  if ($h -eq [IntPtr]::Zero) { $f = Get-QueryFailure $code; $r.state = $f.state; $r.detail = "LSASS could not be opened, even for its name only: $($f.detail)"; return $r }
  try {
    $size = 16MB
    while ($true) {
      $buf = New-Object byte[] $size; $need = [int]0
      $status = $api::NtQuerySystemInformation(64, $buf, $size, [ref]$need)
      if ($status -eq 0) { break }
      if ($status -ne -1073741820 -or $size -ge 512MB) { $r.state = 'failed'; $r.detail = ('the handle table could not be read (status 0x{0:x8})' -f $status); return $r }   # 0xC0000004 too small
      $size = $size * 2
    }
    $t = ConvertFrom-HandleTable $buf $PID $h.ToInt64() $clock $limitMs
    if (-not $t.found) { $r.state = 'failed'; $r.detail = "the collector's own handle is not in the table, so LSASS could not be recognized in it"; return $r }
    if ($t.hidden) { $r.state = 'denied'; $r.detail = 'Windows withheld the object addresses (it gives them only to a process with the debug privilege)'; return $r }
    $r.detail = "$($t.total) open handles on the host"
    if (-not $t.complete) { $r.state = 'partial'; $r.detail += '; the time budget ran out before all of them were compared' }
    $r.holders = @(foreach ($k in @($t.holders.Keys | Sort-Object)) { [ordered]@{ pid = $k; count = $t.holders[$k].Count; access = @($t.holders[$k] | Sort-Object -Unique) } })
    return $r
  } finally { [void]$api::CloseHandle($h) }
}

# Is a mapped file still at its path? $null when Windows does not say (access refused, a path too long).
function Test-OnDisk([string]$path) {
  if ($path -notmatch '^[A-Za-z]:\\') { return $null }
  try { [void][System.IO.File]::GetAttributes($path); return $true }
  catch {
    $e = $_.Exception.GetBaseException()
    if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { return $false }
    return $null
  }
}

# The process number Windows itself keeps for LSASS, whatever its file is called; 0 when it does not say
function Get-LsaPid { try { return [int](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name LsaPid -ErrorAction Stop).LsaPid } catch { return 0 } }

# $threadMap: process number -> its thread numbers, from one snapshot of the system
function Read-LiveMemory($api, $known, [int]$seconds, $deviceMap, $threadMap, [string]$lsassPath, [int]$lsaPid = 0) {
  $clock = [System.Diagnostics.Stopwatch]::StartNew(); $limitMs = 1000.0 * $seconds
  $out = [ordered]@{ asked_seconds = $seconds; seconds = 0; complete = $true; read_at = (Get-Date).ToUniversalTime().ToString('o')
                     processes_listed = 0; processes_read = 0; not_read = @(); processes = @(); modules = @(); lsass = $null }
  $notRead = New-Object System.Collections.ArrayList; $rows = New-Object System.Collections.ArrayList
  $modules = @{}; $paths = @{}; $lsass = @{}; $lsassPid = 0
  $list = @($known | Where-Object { [int]$_.pid -gt 4 -and [int]$_.pid -ne $PID })   # 0 and 4 have no memory of their own
  $out.processes_listed = $list.Count
  foreach ($k in $list) {                                                   # paths first: they say which one is LSASS
    if ($clock.ElapsedMilliseconds -gt $limitMs) { break }
    $h = $api::OpenProcess([uint32]0x1000, $false, [int]$k.pid)
    if ($h -eq [IntPtr]::Zero) { continue }
    try { $paths[[int]$k.pid] = Get-ImagePath $api $h } finally { [void]$api::CloseHandle($h) }
  }
  # Every process that may be LSASS is left alone: the one Windows names as LSASS ($lsaPid), and one
  # of that name whose path was not read or is in any System32 folder, a renamed file included. Only
  # a namesake from elsewhere is read like the rest, and only while the real one is known.
  $known1 = $lsaPid -gt 0 -or @($paths.Values | Where-Object { $_ -ieq $lsassPath }).Count -gt 0
  foreach ($k in $list) {
    $where = "$($paths[[int]$k.pid])"; $is = $lsaPid -gt 0 -and [int]$k.pid -eq $lsaPid
    if (-not $is -and "$($k.name)" -ine 'lsass.exe' -and $where -notlike '*\System32\lsass*') { continue }
    if (-not $is -and $known1 -and $where -and $where -notlike '*\System32\lsass*') { continue }
    $lsass[[int]$k.pid] = $where
    if ($is -or ($lsassPid -ne $lsaPid -or -not $lsaPid) -and (-not $lsassPid -or $where -ieq $lsassPath)) { $lsassPid = [int]$k.pid }
  }
  if ($lsassPid) { $out.lsass = Read-LsassHandles $api $lsassPid $clock $limitMs }
  else { $out.lsass = [ordered]@{ pid = 0; state = 'absent'; detail = 'no process runs from the LSASS path'; holders = @() } }
  $names = @{}; foreach ($k in $known) { $names[[int]$k.pid] = "$($k.name)" }
  foreach ($x in @($out.lsass.holders)) { $x.name = "$($names[[int]$x.pid])"; $x.path = "$($paths[[int]$x.pid])" }

  foreach ($k in $list) {
    $id = [int]$k.pid; $path = "$($paths[$id])"
    $skip = { param($state, $detail) [void]$notRead.Add([ordered]@{ pid = $id; name = "$($k.name)"; path = $path; state = $state; detail = $detail }) }
    if ($lsass.ContainsKey($id)) { & $skip 'skipped' 'LSASS: its memory map and threads are never read'; continue }
    if ($clock.ElapsedMilliseconds -gt $limitMs) { & $skip 'time' 'the time budget ran out before this process'; continue }
    $ended = $false
    $h = $api::OpenProcess([uint32]0x400, $false, $id)                      # PROCESS_QUERY_INFORMATION: no right to read memory
    $code = $marshal::GetLastWin32Error()
    if ($h -eq [IntPtr]::Zero) { $f = Get-QueryFailure $code; & $skip $f.state $f.detail; continue }
    try {
      $m = Read-ProcessMap $api $h $deviceMap $clock $limitMs
      if ($m.error -and -not $m.files.Count) { $ended = $m.error -notlike '*budget*'; if (-not $ended) { & $skip 'time' $m.error }; continue }
      $t = Read-ThreadStarts $api $h @($threadMap[$id] | Where-Object { $null -ne $_ }) $clock $limitMs
    } finally {
      [void]$api::CloseHandle($h)
      # a process can end between the opening and the first question, and that answer does not say so
      if ($ended) { if (Get-Process -Id $id -ErrorAction SilentlyContinue) { & $skip 'failed' $m.error } else { & $skip 'gone' "the process ended while it was read ($($m.error))" } }
    }
    foreach ($f in @($m.files | Sort-Object -Unique)) {
      if (-not $modules.ContainsKey($f)) { $modules[$f] = New-Object System.Collections.ArrayList }
      [void]$modules[$f].Add($id)
    }
    $total = [int64]0; $writable = 0
    foreach ($g in $m.regions) { $total += $g.size; if ($g.protect -band 0xC0) { $writable++ } }
    $shown = @($m.regions | Sort-Object @{ Expression = { $_.size }; Descending = $true } | Select-Object -First 20 | ForEach-Object {
      [ordered]@{ base = ('0x{0:x}' -f $_.base); size = $_.size; type = (Get-TypeName $_.type); protect = (Get-ProtectName $_.protect); allocated_as = (Get-ProtectName $_.allocation_protect) } })
    [void]$rows.Add([ordered]@{ pid = $id; name = "$($k.name)"; path = $path; created = "$($k.created)"; complete = $m.complete
                                module_count = $m.files.Count; modules_unnamed = $m.unnamed
                                exec_regions = $m.regions.Count; exec_bytes = $total; exec_writable = $writable; regions = $shown
                                threads_listed = $(if ($threadMap.ContainsKey($id)) { @($threadMap[$id]).Count } else { $null })
                                threads_read = $t.read; threads_refused = $t.refused; threads_not_reached = $t.not_reached; threads_unmapped = $t.unmapped; odd_threads = @($t.odd) })
  }
  $there = @{}
  foreach ($f in @($modules.Keys)) { $there[$f] = $(if ($clock.ElapsedMilliseconds -gt $limitMs) { $null } else { Test-OnDisk $f }) }
  $out.modules = @(foreach ($f in @($modules.Keys | Sort-Object)) { [ordered]@{ path = $f; on_disk = $there[$f]; pids = @($modules[$f]) } })
  $out.processes = @($rows); $out.processes_read = $rows.Count; $out.not_read = @($notRead)
  $out.complete = -not (@($notRead | Where-Object { $_.state -eq 'time' }).Count + @($rows | Where-Object { -not $_.complete -or $_.threads_not_reached }).Count)
  $out.seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1)
  return $out
}

if ([IntPtr]::Size -ne 8) { throw 'the live memory tier needs 64-bit PowerShell on 64-bit Windows' }
# The debug privilege belongs to an administrator's own token; this only switches it on for this process.
$privilege = $false
try { [System.Diagnostics.Process]::EnterDebugMode(); $privilege = $true } catch { }
# one snapshot of every process and its threads; a process missing here has its threads named as not listed
$threadMap = @{}
foreach ($p in [System.Diagnostics.Process]::GetProcesses()) {
  try { $threadMap[[int]$p.Id] = @(foreach ($t in $p.Threads) { [int]$t.Id }) } catch { } finally { $p.Dispose() }
}
$native = Get-NativeProcessApi
$result = Read-LiveMemory $native $Known $Seconds (Get-DeviceMap $native) $threadMap (Join-Path $env:WINDIR 'System32\lsass.exe') (Get-LsaPid)
$result.debug_privilege = $privilege
$result
