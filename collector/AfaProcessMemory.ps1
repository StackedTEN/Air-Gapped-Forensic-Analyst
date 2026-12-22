# Reading process memory to tell whether code was put there or changed (v2.13).
# Invoke-AfaCollect.ps1 runs it only with -ProcessMemorySeconds, after the live memory tier.
#
# What it reads, and nothing else:
#   - the start of executable memory that no program file explains (at most 1 MiB of each region,
#     to say what it starts like and to hash it), and the first bytes where a thread starts in it
#   - the first page of each loaded program file, and those pages of its CODE that Windows says
#     are no longer shared with the file, to compare them with the file on disk
#   - eight bytes that say where the process's own program file is meant to be
#
# Hard limits, each of them a property of the calls used, not a promise:
#   - It only reads. PROCESS_VM_READ (0x10) and PROCESS_QUERY_INFORMATION (0x400) are the only
#     rights asked for. No call to write, allocate, protect, suspend, start a thread, duplicate a
#     handle, dump a process or load a driver is defined here.
#   - LSASS is never opened for reading, nor LsaIso, which holds the same secrets apart. Nor is any process the live memory tier did not read.
#   - No memory content is kept: only addresses, sizes, hashes and the names of the checks.
#   - A refusal is recorded and never worked around.
#
# How a changed page is recognized: Windows keeps one copy of a program file's code for every
# process. The first write to a page gives the writing process a copy of its own, which can no
# longer be shared (PSAPI_WORKING_SET_EX_BLOCK, bit 15, "Shared"). The layout of a program file, its
# relocations and its import table are Microsoft's "PE Format" document.
#
# $LiveCode is AfaLiveMemory.ps1's text: its functions are used here. $Live is what it returned.
param([int]$Seconds = 120, $Live = $null, [string]$LiveCode = '')

$PageSize = 4096
$RegionCap = 1MB          # of one unexplained region, for its hash
$RegionsPerProcess = 200  # how many of them are looked at
$PagesPerFile = 4096      # changed pages of one loaded file that are compared
$DetailPages = 64         # changed pages of one loaded file that are described byte by byte
$RunGap = 16              # changed bytes closer together than this are one change

# The program file layout in the first bytes of a file or of memory, or $null when it is not one.
# The first two bytes are not required: erasing them is a known way to hide one.
function Read-PeLayout([byte[]]$b, [int]$len) {
  if ($len -lt 0x100) { return $null }
  $pe = [BitConverter]::ToInt32($b, 0x3C)
  if ($pe -lt 0x40 -or $pe -gt $len - 0x108) { return $null }
  if ([BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { return $null }        # PE\0\0
  $machine = [int][BitConverter]::ToUInt16($b, $pe + 4)
  $n = [int][BitConverter]::ToUInt16($b, $pe + 6); $optSize = [int][BitConverter]::ToUInt16($b, $pe + 20)
  $o = $pe + 24; $magic = [int][BitConverter]::ToUInt16($b, $o)
  if ($magic -ne 0x10B -and $magic -ne 0x20B) { return $null }
  $wide = $magic -eq 0x20B; $dirAt = $o + $(if ($wide) { 112 } else { 96 })
  $dirs = @{}
  $dirCount = [int][math]::Min([int64]16, [int64][BitConverter]::ToUInt32($b, $dirAt - 4))
  for ($i = 0; $i -lt $dirCount -and $dirAt + 8 * $i + 8 -le $len; $i++) {
    $dirs[$i] = @([int64][BitConverter]::ToUInt32($b, $dirAt + 8 * $i), [int64][BitConverter]::ToUInt32($b, $dirAt + 8 * $i + 4))
  }
  $sections = @(for ($i = 0; $i -lt $n; $i++) {
    $s = $o + $optSize + 40 * $i
    if ($s + 40 -gt $len) { break }
    @{ name = ([System.Text.Encoding]::ASCII.GetString($b, $s, 8).Split([char]0)[0] -replace '[^\x20-\x7e]', '?')
       vsize = [int64][BitConverter]::ToUInt32($b, $s + 8); rva = [int64][BitConverter]::ToUInt32($b, $s + 12)
       rawsize = [int64][BitConverter]::ToUInt32($b, $s + 16); raw = [int64][BitConverter]::ToUInt32($b, $s + 20)
       code = [bool]([BitConverter]::ToUInt32($b, $s + 36) -band 0x20000000) }
  })
  return @{ marked = ($b[0] -eq 0x4D -and $b[1] -eq 0x5A); machine = $machine; wide = $wide; stamp = [int64][BitConverter]::ToUInt32($b, $pe + 8)
            entry = [int64][BitConverter]::ToUInt32($b, $o + 16); size = [int64][BitConverter]::ToUInt32($b, $o + 56)
            headers = [int64][BitConverter]::ToUInt32($b, $o + 60); base_at = $o + $(if ($wide) { 24 } else { 28 }); base_len = $(if ($wide) { 8 } else { 4 })
            base = $(if ($wide) { [BitConverter]::ToInt64($b, $o + 24) } else { [int64][BitConverter]::ToUInt32($b, $o + 28) })
            dirs = $dirs; sections = $sections; sections_listed = $n }
}

# A file on another machine is not opened: that would send this account's name there.
function Test-LocalPath([string]$path) { return $path -match '^[A-Za-z]:\\' }

# The numbers of a process's threads
function Get-ThreadIds([int]$id) {
  $p = [System.Diagnostics.Process]::GetProcessById($id)
  try { return @(foreach ($t in $p.Threads) { [int]$t.Id }) } finally { $p.Dispose() }
}

# The file on disk behind a loaded program file: its first page and, when needed, the rest.
function Open-DiskFile([string]$path) {
  $f = @{ path = $path; pe = $null; head = $null; why = ''; relocs = $null; reloc_bytes = $null; exports = $null }
  if (-not (Test-LocalPath $path)) { $f.why = 'not on a local drive'; return $f }
  try {
    $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete'))
    try { $f.head = New-Object byte[] $PageSize; $got = Read-Fully $fs $f.head } finally { $fs.Dispose() }
    $f.pe = Read-PeLayout $f.head $got
    if (-not $f.pe) { $f.why = 'the file on disk is not a program file' }
  } catch { $f.why = "$($_.Exception.GetBaseException().Message)" }
  return $f
}

function Read-Fully($stream, [byte[]]$buf) {
  $n = 0
  while ($n -lt $buf.Length) { $g = $stream.Read($buf, $n, $buf.Length - $n); if ($g -le 0) { break }; $n += $g }
  return $n
}

# The bytes a program file has at an address, as Windows maps it: zero where the file holds none.
function Read-DiskRange($f, $fs, [int64]$rva, [int]$n) {
  $out = New-Object byte[] $n
  foreach ($s in $f.pe.sections) {
    $from = [math]::Max($rva, $s.rva); $to = [math]::Min($rva + $n, $s.rva + [math]::Min($s.rawsize, [math]::Max($s.vsize, 1)))
    if ($from -ge $to) { continue }
    # Windows rounds the place of a section's bytes down to a 512-byte boundary
    [void]$fs.Seek(($s.raw - ($s.raw % 512)) + ($from - $s.rva), [System.IO.SeekOrigin]::Begin)
    $part = New-Object byte[] ([int]($to - $from)); [void](Read-Fully $fs $part)
    [Array]::Copy($part, 0, $out, [int]($from - $rva), $part.Length)
  }
  return ,$out
}

# page -> where its relocation block is. $false when the table is damaged: then nothing is compared.
function Read-RelocationIndex($f, $fs) {
  $f.relocs = @{}; $d = $f.pe.dirs[5]
  if (-not $d -or $d[1] -lt 8) { return $true }
  if ($d[1] -gt 32MB) { return $false }
  $f.reloc_bytes = Read-DiskRange $f $fs $d[0] ([int]$d[1]); $at = 0
  while ($at + 8 -le $f.reloc_bytes.Length) {
    $page = [int64][BitConverter]::ToUInt32($f.reloc_bytes, $at); $size = [int64][BitConverter]::ToUInt32($f.reloc_bytes, $at + 4)
    if ($size -eq 0) { break }
    if ($size -lt 8 -or $at + $size -gt $f.reloc_bytes.Length -or $page % $PageSize) { return $false }
    if (-not $f.relocs.ContainsKey($page)) { $f.relocs[$page] = New-Object System.Collections.ArrayList }
    [void]$f.relocs[$page].Add(@(($at + 8), [int](($size - 8) / 2)))
    $at += [int]$size
  }
  return $true
}

# What a page of a loaded file should hold: the file's bytes, moved to where it was loaded.
# $mem is what is there: an address too large for its place (a 32-bit .NET file in a 64-bit
# process) is not judged.
function Get-ExpectedPage($f, $fs, [int64]$rva, [int64]$base, [byte[]]$mem) {
  $w = Read-DiskRange $f $fs ($rva - 8) ($PageSize + 16)                    # eight more on each side: an address can cross pages
  $delta = $base - $f.pe.base
  if ($delta -ne 0) {
    foreach ($page in ($rva - $PageSize), $rva) {
      if (-not $f.relocs.ContainsKey($page)) { continue }
      foreach ($block in $f.relocs[$page]) {
        for ($i = 0; $i -lt $block[1]; $i++) {
          $e = [int][BitConverter]::ToUInt16($f.reloc_bytes, $block[0] + 2 * $i); $type = $e -shr 12
          if ($type -eq 0) { continue }
          $at = [int]($page + ($e -band 0xFFF) - $rva + 8)
          if ($at -lt 0) { continue }
          if ($type -eq 10) { [BitConverter]::GetBytes([int64]([BitConverter]::ToInt64($w, $at) + $delta)).CopyTo($w, $at) }
          elseif ($type -eq 3 -and $base + $f.pe.size -gt 4294967295) { for ($j = 0; $j -lt 4; $j++) { $o = $at - 8 + $j; if ($o -ge 0 -and $o -lt $PageSize) { $w[$at + $j] = $mem[$o] } } }
          elseif ($type -eq 3) { [Array]::Copy([BitConverter]::GetBytes([int64]([int64][BitConverter]::ToUInt32($w, $at) + $delta)), 0, $w, $at, 4) }
          else { return $null }                                             # a kind this does not know
        }
      }
    }
  }
  $out = New-Object byte[] $PageSize; [Array]::Copy($w, 8, $out, 0, $PageSize)
  return ,$out
}

# The exported function a changed place is in, to name what was changed: "NtOpenProcess" or "NtOpenProcess+0x5"
function Get-ExportName($f, $fs, [int64]$rva) {
  if ($null -eq $f.exports) {
    $f.exports = @{ rvas = @(); names = @() }; $d = $f.pe.dirs[0]
    try {
      if ($d -and $d[1] -ge 40 -and $d[1] -le 16MB) {
        $x = Read-DiskRange $f $fs $d[0] ([int]$d[1])
        $count = [int64][BitConverter]::ToUInt32($x, 24)
        $fn = [BitConverter]::ToUInt32($x, 28) - $d[0]; $nm = [BitConverter]::ToUInt32($x, 32) - $d[0]; $or = [BitConverter]::ToUInt32($x, 36) - $d[0]
        if ($count -le 20000) {
          $rows = @(for ($i = 0; $i -lt $count; $i++) {
            $slot = [int64][BitConverter]::ToUInt16($x, [int]($or + 2 * $i)); $at = [int64][BitConverter]::ToUInt32($x, [int]($fn + 4 * $slot))
            [pscustomobject]@{ r = $at; n = [int]([BitConverter]::ToUInt32($x, [int]($nm + 4 * $i)) - $d[0]) }
          })
          $rows = @($rows | Sort-Object r)
          $f.exports.rvas = [int64[]]@($rows | ForEach-Object { $_.r })
          $f.exports.names = @($rows | ForEach-Object { $_.n }); $f.exports.bytes = $x
        }
      }
    } catch { $f.exports = @{ rvas = @(); names = @() } }
  }
  if (-not $f.exports.rvas.Count) { return '' }
  $i = [Array]::BinarySearch($f.exports.rvas, $rva)
  if ($i -lt 0) { $i = (-bnot $i) - 1 }
  if ($i -lt 0 -or $rva - $f.exports.rvas[$i] -gt 64) { return '' }         # farther in, it may be a function that is not exported
  $b = $f.exports.bytes; $s = $f.exports.names[$i]; $e = [Array]::IndexOf($b, [byte]0, $s, [math]::Min(256, $b.Length - $s))
  if ($e -lt 0) { return '' }
  $name = [System.Text.Encoding]::ASCII.GetString($b, $s, $e - $s) -replace '[^\x21-\x7e]', '?'
  return $(if ($rva -eq $f.exports.rvas[$i]) { $name } else { '{0}+0x{1:x}' -f $name, ($rva - $f.exports.rvas[$i]) })
}

# Every read goes through here, so that all of them are counted.
function Read-Memory($c, [int64]$address, [int]$n) {
  $buf = New-Object byte[] $n; $got = [IntPtr]::Zero
  $ok = $c.api::ReadProcessMemory($c.handle, [IntPtr]$address, $buf, [IntPtr]$n, [ref]$got)
  $c.stats.reads++; $c.stats.bytes += $got.ToInt64()
  if (-not $ok) { $c.stats.failed++; return $null }
  return ,$buf
}

function Get-AddressOwner($c, [int64]$address) {
  $info = New-Object byte[] 48
  if ($address -le 0 -or $c.api::VirtualQueryEx($c.handle, [IntPtr]$address, $info, [IntPtr]48).ToInt64() -eq 0) { return @{ type = 'free'; file = ''; base = [int64]0; m = $null } }
  $m = ConvertFrom-MemoryInfo $info
  if ($m.state -ne 0x1000) { return @{ type = 'free'; file = ''; base = [int64]0; m = $m } }
  $r = @{ type = (Get-TypeName $m.type); file = ''; base = $m.allocation; m = $m }
  if ($m.type -eq 0x1000000) { $r.file = Get-MappedName $c $m.allocation }
  return $r
}

function Get-MappedName($c, [int64]$base) {
  $n = [int]$c.api::GetMappedFileNameW($c.handle, [IntPtr]$base, $c.name, [uint32]32768)
  if ($n -le 0) { return '' }
  return ConvertFrom-DevicePath ([System.Text.Encoding]::Unicode.GetString($c.name, 0, $n * 2)) $c.devices
}

# Where code that begins like this goes next, when it is only a jump; 0 when it is not.
function Get-JumpTarget($c, [byte[]]$b, [int]$at, [int64]$address, [bool]$wide) {
  $left = $b.Length - $at
  if ($left -ge 4 -and $b[$at] -eq 0xF3 -and $b[$at + 1] -eq 0x0F -and $b[$at + 2] -eq 0x1E) { $at += 4 }                 # endbr
  if ($wide -and $b.Length - $at -ge 7 -and $b[$at] -eq 0x4C -and $b[$at + 1] -eq 0x8D -and $b[$at + 2] -eq 0x15) { $at += 7 }  # a value loaded first
  $left = $b.Length - $at
  if ($left -ge 5 -and $b[$at] -eq 0xE9) { return $address + $at + 5 + [BitConverter]::ToInt32($b, $at + 1) }
  if ($left -ge 6 -and $b[$at] -eq 0xFF -and $b[$at + 1] -eq 0x25) {
    $slot = $(if ($wide) { $address + $at + 6 + [BitConverter]::ToInt32($b, $at + 2) } else { [int64][BitConverter]::ToUInt32($b, $at + 2) })
    $p = Read-Memory $c $slot $(if ($wide) { 8 } else { 4 })
    if ($null -eq $p) { return [int64]0 }
    return $(if ($wide) { [BitConverter]::ToInt64($p, 0) } else { [int64][BitConverter]::ToUInt32($p, 0) })
  }
  if ($wide -and $left -ge 13 -and ($b[$at] -eq 0x48 -or $b[$at] -eq 0x49) -and ($b[$at + 1] -band 0xF8) -eq 0xB8) {        # an address, then a jump to it
    $j = $at + 10; if ($b[$j] -eq 0x41) { $j++ }
    if ($b[$j] -eq 0xFF -and ($b[$j + 1] -band 0xF8) -eq 0xE0) { return [BitConverter]::ToInt64($b, $at + 2) }
  }
  if (-not $wide -and $left -ge 6 -and $b[$at] -eq 0x68 -and $b[$at + 5] -eq 0xC3) { return [int64][BitConverter]::ToUInt32($b, $at + 1) }
  if (-not $wide -and $left -ge 7 -and ($b[$at] -band 0xF8) -eq 0xB8 -and $b[$at + 5] -eq 0xFF -and ($b[$at + 6] -band 0xF8) -eq 0xE0) { return [int64][BitConverter]::ToUInt32($b, $at + 1) }
  return [int64]0
}

# Does code this early ask Windows for the list of loaded files itself? A program built by an
# ordinary compiler never needs to; code that has to find its way without a loader does.
function Test-ReadsProcessBlock([byte[]]$b, [bool]$wide) {
  for ($i = 0; $i -lt [math]::Min($b.Length, 512) - 9; $i++) {
    if ($wide) {
      if ($b[$i] -eq 0x65 -and ($b[$i + 1] -band 0xF8) -eq 0x48 -and $b[$i + 2] -eq 0x8B) {
        $rm = $b[$i + 3] -band 0xC7
        if (($rm -eq 4 -and $b[$i + 4] -eq 0x25 -and [BitConverter]::ToInt32($b, $i + 5) -eq 0x60) -or (($rm -band 0xC0) -eq 0x40 -and $b[$i + 4] -eq 0x60)) { return $true }
      }
    } elseif ($b[$i] -eq 0x64) {
      if ($b[$i + 1] -eq 0xA1 -and [BitConverter]::ToInt32($b, $i + 2) -eq 0x30) { return $true }
      if ($b[$i + 1] -eq 0x8B) {
        $rm = $b[$i + 2] -band 0xC7
        if (($rm -eq 5 -and [BitConverter]::ToInt32($b, $i + 3) -eq 0x30) -or (($rm -band 0xC0) -eq 0x40 -and $b[$i + 3] -eq 0x30)) { return $true }
      }
    }
  }
  return $false
}

function Get-Sha256($c, [byte[]]$b, [int]$from, [int]$n) { return ([BitConverter]::ToString($c.sha.ComputeHash($b, $from, $n)) -replace '-', '').ToLower() }

# Executable memory no program file explains: what does it start like?
function Read-UnexplainedRegion($c, $m, [int]$most) {
  $r = [ordered]@{ base = ('0x{0:x}' -f $m.base); size = $m.size; type = (Get-TypeName $m.type); protect = (Get-ProtectName $m.protect)
                   starts_like = ''; read = 0; sha256 = '' }
  $n = [int][math]::Min($m.size, [int64]$most)
  $b = Read-Memory $c $m.base $n
  if ($null -eq $b) { $r.starts_like = 'not read'; return $r }
  $r.read = $n; $r.sha256 = Get-Sha256 $c $b 0 $n
  $pe = Read-PeLayout $b ([math]::Min($n, $PageSize))
  if ($pe) { $r.starts_like = $(if ($pe.marked) { 'program file' } else { 'program file, first mark erased' }) }
  elseif (-not ($b[0..63] | Where-Object { $_ })) { $r.starts_like = 'zeros' }
  else { $r.starts_like = 'other' }
  return $r
}

function Read-ThreadStart($c, [int]$tid, [int64]$start, [bool]$wide) {
  $r = [ordered]@{ tid = $tid; start = ('0x{0:x}' -f $start); state = 'read'; looks = ''; reads_process_block = $false; jumps_to = ''; jumps_to_file = '' }
  $own = Get-AddressOwner $c $start
  if ($own.type -eq 'free') { $r.state = 'freed since'; return $r }
  if (-not (Test-Readable $own.m.protect)) { $r.state = 'not readable at the moment'; return $r }
  $b = Read-Memory $c $start ([int][math]::Min([int64]512, $own.m.base + $own.m.size - $start))
  if ($null -eq $b) { $r.state = 'refused'; return $r }
  if (-not ($b | Select-Object -First 64 | Where-Object { $_ })) { $r.looks = 'zeros'; return $r }
  $r.looks = 'code'
  $to = Get-JumpTarget $c $b 0 $start $wide
  if ($to -gt 0) {
    $t = Get-AddressOwner $c $to
    $r.looks = 'a jump'; $r.jumps_to = ('0x{0:x}' -f $to); $r.jumps_to_file = $(if ($t.file) { $t.file } else { "$($t.type) memory" })
    if ($t.file -or $t.type -eq 'free' -or -not (Test-Readable $t.m.protect)) { return $r }
    $b = Read-Memory $c $to ([int][math]::Min([int64]512, $t.m.base + $t.m.size - $to))   # one step on, to the code itself
    if ($null -eq $b) { return $r }
  }
  $r.reads_process_block = Test-ReadsProcessBlock $b $wide
  return $r
}

# Reading a guard page of another process would use up its guard, so such pages are left alone.
function Test-Readable([int]$protect) { return ($protect -band 0xFE) -ne 0 -and -not ($protect -band 0x100) }

# Which header fields differ, in words
function Compare-Header($disk, [byte[]]$mem) {
  $m = Read-PeLayout $mem $mem.Length
  if (-not $m) { return @('not a program file header any more') }
  $w = New-Object System.Collections.ArrayList
  foreach ($k in 'machine', 'stamp', 'entry', 'size', 'sections_listed') { if ($m[$k] -ne $disk[$k]) { [void]$w.Add(@{ machine = 'processor type'; stamp = 'build stamp'; entry = 'entry point'; size = 'size in memory'; sections_listed = 'number of sections' }[$k]) } }
  if (-not $m.marked) { [void]$w.Add('first mark erased') }
  if (-not $w.Count) { [void]$w.Add('other bytes') }
  return @($w)
}

# One loaded program file against the file on disk. $null when nothing about it stands out.
function Compare-LoadedFile($c, $image, $f, [bool]$main) {
  $r = [ordered]@{ path = $image.path; base = ('0x{0:x}' -f $image.base); main = $main; header = 'same'; header_differs = @(); pages_changed = 0; pages_compared = 0
                   bytes_changed = 0; longest = 0; changes = 0; described = 0; runs = @(); threads = @(); runnable_data = @(); complete = $true; note = '' }
  $pe = $f.pe; $dotnet = [bool]($pe.dirs[14] -and $pe.dirs[14][0]); $odd = $false
  # read in every process, shared or not: a file mapped from other content is shared too
  if (Test-Readable $image.head_protect) {
    $n = [int][math]::Min([math]::Min($pe.headers, $image.head_size), $PageSize)
    $mem = $null
    if ($n -ge 0x100) { $mem = Read-Memory $c $image.base $n }
    if ($null -ne $mem) {
      $want = New-Object byte[] $n; [Array]::Copy($f.head, $want, $n)
      [Array]::Copy($mem, $pe.base_at, $want, $pe.base_at, $pe.base_len)     # Windows writes the real address here
      if ([System.Linq.Enumerable]::SequenceEqual([byte[]]$want, [byte[]]$mem)) { $r.header = 'same' }
      elseif ($dotnet) { $r.header = 'rewritten for .NET' }                 # Windows does this when it loads one
      else { $r.header = 'differs'; $r.header_differs = @(Compare-Header $pe $mem); $odd = $true }
    } else { $r.header = 'not read' }
  }
  if ($r.header -eq 'differs' -and @($r.header_differs | Where-Object { $_ -in 'build stamp', 'size in memory', 'processor type' }).Count) {
    # another program altogether: comparing its code byte by byte would only say so again
    $r.note = 'the header is that of another program, so its code was not compared'
    return $r
  }
  # a section that is not code in the file, and can be run here
  foreach ($s in $pe.sections) {
    if ($s.code) { continue }
    $n = [int64]0
    foreach ($g in $image.regions) {
      if (-not ($g.protect -band 0xF0)) { continue }
      $n += [math]::Max([int64]0, [math]::Min($g.base + $g.size, $image.base + $s.rva + $s.vsize) - [math]::Max($g.base, $image.base + $s.rva))
    }
    if ($n) { $r.runnable_data += [ordered]@{ section = $s.name; size = $n }; $odd = $true }
  }
  # the pages of code that this process no longer shares with the file
  $pages = New-Object System.Collections.ArrayList
  foreach ($s in $pe.sections) {
    if (-not $s.code) { continue }
    $from = $image.base + $s.rva; $to = $from + $s.vsize
    foreach ($g in $image.regions) {
      if (-not (Test-Readable $g.protect)) { continue }
      $a = [math]::Max($g.base, $from); $z = [math]::Min($g.base + $g.size, $to)
      if ($a -ge $z) { continue }
      $a -= $a % $PageSize; $n = [int][math]::Ceiling(($z - $a) / $PageSize)
      for ($done = 0; $done -lt $n; $done += 8192) {
        $k = [math]::Min(8192, $n - $done); $q = New-Object long[] (2 * $k); $p = $a + [int64]$done * $PageSize
        for ($i = 0; $i -lt $k; $i++) { $q[2 * $i] = $p; $p += $PageSize }
        if (-not $c.api::QueryWorkingSetEx($c.handle, $q, 16 * $k)) { $r.complete = $false; continue }
        for ($i = 0; $i -lt $k; $i++) { if (-not ($q[2 * $i + 1] -band 0x8000)) { [void]$pages.Add($q[2 * $i] - $image.base); if (-not ($q[2 * $i + 1] -band 1)) { $c.stats.paged_out++ } } }
        $c.stats.pages_asked += $k
      }
    }
  }
  if ($main) {                                                              # the process's own start is compared in any case
    $e = $pe.entry - ($pe.entry % $PageSize)
    if ($pe.entry -and -not $pages.Contains($e) -and @($pe.sections | Where-Object { $_.code -and $e -ge $_.rva -and $e -lt $_.rva + $_.vsize }).Count -and
        @($image.regions | Where-Object { $image.base + $e -ge $_.base -and $image.base + $e -lt $_.base + $_.size -and (Test-Readable $_.protect) }).Count) { [void]$pages.Add($e) }
  }
  if ($pages.Count) {
    $fs = $null
    try {
      $fs = New-Object System.IO.FileStream($f.path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete'))
      if ($null -eq $f.relocs) { if (-not (Read-RelocationIndex $f $fs)) { $f.why = 'its relocation table could not be read' } }
      if ($f.why) { $c.incomplete++; $r.complete = $false; $r.note = $f.why; return $(if ($odd) { $r } else { $null }) }
      $runs = New-Object System.Collections.ArrayList; $run = $null
      foreach ($rva in @($pages | Sort-Object -Unique)) {
        if ($r.pages_compared -ge $PagesPerFile -or $c.clock.ElapsedMilliseconds -gt $c.limitMs) { $r.complete = $false; break }
        $mem = Read-Memory $c ($image.base + $rva) $PageSize
        if ($null -eq $mem) { $r.complete = $false; continue }
        $want = Get-ExpectedPage $f $fs $rva $image.base $mem
        if ($null -eq $want) { $r.complete = $false; $r.note = 'a kind of relocation this does not know'; continue }
        $r.pages_compared++; $c.stats.pages_compared++
        # the import table is filled in when the file is loaded
        foreach ($d in 12, 13) {
          $t = $pe.dirs[$d]
          if ($t -and $t[1]) { $x = [math]::Max($t[0], $rva); $y = [math]::Min($t[0] + $t[1], $rva + $PageSize); if ($x -lt $y) { [Array]::Copy($mem, [int]($x - $rva), $want, [int]($x - $rva), [int]($y - $x)) } }
        }
        if ([System.Linq.Enumerable]::SequenceEqual([byte[]]$want, [byte[]]$mem)) { continue }
        $r.pages_changed++
        if ($r.pages_changed -gt $DetailPages) { continue }
        for ($i = 0; $i -lt $PageSize; $i++) {
          if ($want[$i] -eq $mem[$i]) { continue }
          $at = $rva + $i; $r.bytes_changed++
          if ($run -and $at - $run.last -le $RunGap) { $run.last = $at; $run.bytes++ }
          else { $run = @{ rva = $at; last = $at; bytes = 1 }; [void]$runs.Add($run) }
        }
      }
      $r.described = [math]::Min($r.pages_changed, $DetailPages); $r.changes = $runs.Count
      foreach ($x in $runs) { $x.length = [int]($x.last - $x.rva + 1); if ($x.length -gt $r.longest) { $r.longest = $x.length } }
      $r.runs = @($runs | Sort-Object @{ Expression = { $_.length }; Descending = $true }, @{ Expression = { $_.rva } } | Select-Object -First 12 | ForEach-Object {
        $to = [int64]0; $x = $_
        foreach ($back in 0, 1, 2) {                                        # the change may leave a jump's first bytes as they were
          $h = Read-Memory $c ($image.base + $x.rva - $back) 24
          if ($null -ne $h) { $to = [int64](Get-JumpTarget $c $h 0 ($image.base + $x.rva - $back) $pe.wide) }
          if ($to -gt 0) { break }
        }
        $t = $(if ($to -gt 0) { Get-AddressOwner $c $to } else { $null })
        [ordered]@{ rva = ('0x{0:x}' -f $_.rva); address = ('0x{0:x}' -f ($image.base + $_.rva)); length = $_.length; bytes = $_.bytes; function = (Get-ExportName $f $fs $_.rva)
                    jumps_to = $(if ($t) { '0x{0:x}' -f $to } else { '' }); jumps_to_file = $(if (-not $t) { '' } elseif ($t.file) { $t.file } else { "$($t.type) memory" }) }
      })
      if ($r.pages_changed) {
        $odd = $true
        foreach ($t in @(Get-ThreadStarts $c)) {                            # does a thread start in what was changed?
          foreach ($x in $runs) { $a = $t.start - $image.base; if ($a -ge $x.rva -and $a -le $x.last) { $r.threads += [ordered]@{ tid = $t.tid; start = ('0x{0:x}' -f $t.start); change = ('0x{0:x}' -f $x.rva); length = $x.length }; break } }
        }
      }
    } catch { $r.complete = $false; $r.note = "$($_.Exception.GetBaseException().Message)" }
    finally { if ($fs) { $fs.Dispose() } }
  }
  if (-not $r.complete) { $c.incomplete++ }
  return $(if ($odd) { $r } else { $null })
}

# Where every thread of this process was told to start; asked once, and only when needed.
function Get-ThreadStarts($c) {
  if ($null -ne $c.starts) { return $c.starts }
  $c.starts = New-Object System.Collections.ArrayList
  $buf = New-Object byte[] 8; $len = [int]0
  foreach ($tid in @($c.threads)) {
    $t = $c.api::OpenThread([uint32]0x40, $false, [int]$tid)
    if ($t -eq [IntPtr]::Zero) { $c.threads_unread++; continue }
    try { if ($c.api::NtQueryInformationThread($t, 9, $buf, 8, [ref]$len) -eq 0) { [void]$c.starts.Add(@{ tid = [int]$tid; start = [BitConverter]::ToInt64($buf, 0) }) } else { $c.threads_unread++ } }
    finally { [void]$c.api::CloseHandle($t) }
  }
  return $c.starts
}

# Every loaded program file with its regions, and every executable region no program file explains.
function Read-AddressSpace($c) {
  $info = New-Object byte[] 48; $address = [int64]0; $image = $null; $steps = 0
  $r = @{ images = (New-Object System.Collections.ArrayList); regions = (New-Object System.Collections.ArrayList); complete = $true }
  while ($c.api::VirtualQueryEx($c.handle, [IntPtr]$address, $info, [IntPtr]48).ToInt64() -ne 0) {
    $m = ConvertFrom-MemoryInfo $info
    if ($m.size -le 0 -or $m.base + $m.size -le $address) { break }
    if ($m.state -eq 0x1000) {
      if ($m.type -eq 0x1000000) {
        if (-not $image -or $image.base -ne $m.allocation) {
          $image = @{ base = $m.allocation; path = (Get-MappedName $c $m.allocation); regions = (New-Object System.Collections.ArrayList); head_protect = $m.protect; head_size = $m.size }
          [void]$r.images.Add($image)
        }
        [void]$image.regions.Add($m)
      } elseif ($m.protect -band 0xF0) { [void]$r.regions.Add($m) }
    }
    $address = $m.base + $m.size; $steps++
    if ($steps % 2048 -eq 0 -and $c.clock.ElapsedMilliseconds -gt $c.limitMs) { $r.complete = $false; break }
  }
  return $r
}

# The process's own program file, where Windows says it is
function Read-MainImage($c, [string]$path) {
  $r = [ordered]@{ state = 'not read'; address = ''; holds = ''; starts_like = '' }
  $b = New-Object byte[] 48; $len = [int]0
  if ($c.api::NtQueryInformationProcess($c.handle, 0, $b, 48, [ref]$len) -ne 0) { return $r }
  $block = [BitConverter]::ToInt64($b, 8)
  if ($block -le 0) { $r.state = 'none'; return $r }                         # Windows' own processes without a program of their own
  $p = Read-Memory $c ($block + 0x10) 8
  if ($null -eq $p) { return $r }
  $at = [BitConverter]::ToInt64($p, 0); $r.address = ('0x{0:x}' -f $at); $c.main_base = $at
  $own = Get-AddressOwner $c $at
  $r.holds = $(if ($own.file) { $own.file } else { "$($own.type) memory" })
  if ($own.type -eq 'image') { $r.state = $(if (-not $own.file -or -not $path) { 'name not read' } elseif ($own.file -ieq $path) { 'its own file' } else { 'another file' }) }
  elseif ($own.type -eq 'free') { $r.state = 'nothing there' }
  else {
    $r.state = 'not a program file'
    if (Test-Readable $own.m.protect) { $h = Read-Memory $c $at ([int][math]::Min([int64]$PageSize, $own.m.size)); if ($null -ne $h) { $pe = Read-PeLayout $h $h.Length; $r.starts_like = $(if ($pe) { 'program file' } else { 'other' }) } }
  }
  return $r
}

function Read-ProcessMemoryTier($api, $live, [int]$seconds, $devices, [string]$lsassPath) {
  $clock = [System.Diagnostics.Stopwatch]::StartNew(); $limitMs = 1000.0 * $seconds
  $stats = @{ reads = 0; failed = 0; bytes = [int64]0; pages_asked = 0; pages_compared = 0; paged_out = 0 }
  $out = [ordered]@{ asked_seconds = $seconds; seconds = 0; complete = $true; read_at = (Get-Date).ToUniversalTime().ToString('o'); processes_listed = 0; processes_read = 0
                     not_read = @(); processes = @(); files_not_compared = @(); totals = $null }
  $rows = New-Object System.Collections.ArrayList; $notRead = New-Object System.Collections.ArrayList
  $files = @{}; $missed = @{}; $sha = [System.Security.Cryptography.SHA256]::Create()
  # what the live tier read, the processes it had something to say about first
  $list = @(@($live.processes) | Where-Object { $_ } | Sort-Object @{ Expression = { @($_.odd_threads).Count -eq 0 } }, @{ Expression = { [int]$_.exec_regions -eq 0 } }, @{ Expression = { [int]$_.pid } })
  $out.processes_listed = $list.Count
  foreach ($k in $list) {
    $id = [int]$k.pid; $path = "$($k.path)"
    $skip = { param($state, $detail) [void]$notRead.Add([ordered]@{ pid = $id; name = "$($k.name)"; path = $path; state = $state; detail = $detail }) }
    if ($clock.ElapsedMilliseconds -gt $limitMs) { & $skip 'time' 'the time budget ran out before this process'; continue }
    # who is this now? A process number is given out again, and LSASS is never opened for reading.
    $h = $api::OpenProcess([uint32]0x1000, $false, $id); $code = $marshal::GetLastWin32Error()
    if ($h -eq [IntPtr]::Zero) { $f = Get-QueryFailure $code; & $skip $f.state $f.detail; continue }
    try { $now = Get-ImagePath $api $h } finally { [void]$api::CloseHandle($h) }
    if ($now -ieq $lsassPath -or $now -like '*\System32\lsass.exe' -or ("$($k.name)" -ieq 'lsass.exe' -and -not $now)) { & $skip 'skipped' 'LSASS: its memory is never read'; continue }
    if ("$($k.name)" -ieq 'lsaiso.exe' -or $now -like '*\lsaiso.exe') { & $skip 'skipped' 'LsaIso holds credentials for LSASS: its memory is never read'; continue }
    if ($now -ine $path) { & $skip 'gone' 'the process number belongs to another program now'; continue }
    $h = $api::OpenProcess([uint32]0x410, $false, $id); $code = $marshal::GetLastWin32Error()
    if ($h -eq [IntPtr]::Zero) { $f = Get-QueryFailure $code; & $skip $f.state $f.detail; continue }
    try {
      if ((Get-ImagePath $api $h) -ine $path) { & $skip 'gone' 'the process number belongs to another program now'; continue }
      $c = @{ api = $api; handle = $h; devices = $devices; clock = $clock; limitMs = $limitMs; stats = $stats; sha = $sha; name = (New-Object byte[] 65536)
              starts = $null; threads = @(); threads_unread = 0; incomplete = 0; main_base = [int64]0 }
      try { $c.threads = @(Get-ThreadIds $id) } catch { $c.threads_unread++ }
      $failedBefore = $stats.failed
      $space = Read-AddressSpace $c
      $main = Read-MainImage $c $path
      $wide = $true
      $changed = New-Object System.Collections.ArrayList; $compared = 0; $late = 0
      $starts = New-Object System.Collections.ArrayList; $regions = New-Object System.Collections.ArrayList
      foreach ($i in $space.images) {
        if ($i.base -eq $c.main_base -and $i.path) {
          if (-not $files.ContainsKey($i.path)) { $files[$i.path] = Open-DiskFile $i.path }
          if ($files[$i.path].pe) { $wide = $files[$i.path].pe.machine -ne 0x14C }
        }
      }
      # 1. what the live tier could not explain
      $seen = 0; $odd = @($k.odd_threads | Where-Object { $_ }); $flagged = @($odd | ForEach-Object { "$($_.region)" })
      foreach ($m in @($space.regions | Sort-Object @{ Expression = { ('0x{0:x}' -f $_.base) -notin $flagged } }, @{ Expression = { $_.size } })) {
        if ($seen -ge $RegionsPerProcess -or $clock.ElapsedMilliseconds -gt $limitMs) { break }
        $seen++
        if (-not (Test-Readable $m.protect)) { continue }
        $g = Read-UnexplainedRegion $c $m $(if ($seen -le 20) { $RegionCap } else { $PageSize })
        if ($g.starts_like -like 'program file*' -or $regions.Count -lt 20) { [void]$regions.Add($g) }
      }
      foreach ($t in @($odd | Select-Object -First 50)) { [void]$starts.Add((Read-ThreadStart $c ([int]$t.tid) ([Convert]::ToInt64("$($t.start)", 16)) $wide)) }
      # 2. each loaded program file against its file on disk
      foreach ($i in $space.images) {
        if ($clock.ElapsedMilliseconds -gt $limitMs) { $late++; continue }
        if (-not $i.path) { $c.incomplete++; continue }
        if (-not $files.ContainsKey($i.path)) { $files[$i.path] = Open-DiskFile $i.path }
        $f = $files[$i.path]
        if (-not $f.pe -or $f.why) { if (-not $missed.ContainsKey($i.path)) { $missed[$i.path] = New-Object System.Collections.ArrayList }; [void]$missed[$i.path].Add($id); continue }
        $x = Compare-LoadedFile $c $i $f ($i.base -eq $c.main_base); $compared++
        if ($x) { [void]$changed.Add($x) }
      }
      [void]$rows.Add([ordered]@{ pid = $id; name = "$($k.name)"; path = $path; created = "$($k.created)"; complete = ($space.complete -and -not $late -and -not $c.incomplete)
                                  main = $main; regions_total = $space.regions.Count; regions_looked_at = $seen; regions = @($regions); thread_starts = @($starts)
                                  files_loaded = $space.images.Count; files_compared = $compared; files_late = $late; files_in_part = $c.incomplete; changed = @($changed)
                                  reads_refused = ($stats.failed - $failedBefore); threads_unread = $c.threads_unread })
    } catch { & $skip 'failed' "$($_.Exception.GetBaseException().Message)" }
    finally { [void]$api::CloseHandle($h) }
  }
  $sha.Dispose()
  $out.processes = @($rows); $out.processes_read = $rows.Count; $out.not_read = @($notRead)
  $out.files_not_compared = @(foreach ($p in @($missed.Keys | Sort-Object)) { [ordered]@{ path = $p; why = "$($files[$p].why)"; pids = @($missed[$p]) } })
  $out.complete = -not (@($notRead | Where-Object { $_.state -eq 'time' }).Count + @($rows | Where-Object { -not $_.complete }).Count)
  $out.totals = [ordered]@{ reads = $stats.reads; reads_refused = $stats.failed; bytes_read = $stats.bytes; code_pages_asked = $stats.pages_asked; code_pages_compared = $stats.pages_compared
                            pages_not_resident = $stats.paged_out; files_on_disk = $files.Count }
  $out.seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1)
  return $out
}

$parsed = [System.Management.Automation.Language.Parser]::ParseInput($LiveCode, [ref]$null, [ref]$null)
foreach ($fn in $parsed.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($fn.Extent.Text)) }
$marshal = [System.Runtime.InteropServices.Marshal]; [void]$marshal::GetLastWin32Error()
if ([IntPtr]::Size -ne 8) { throw 'reading process memory needs 64-bit PowerShell on 64-bit Windows' }
try { [System.Diagnostics.Process]::EnterDebugMode() } catch { }
$ptr = [IntPtr]; $u = [uint32]; $i = [int]; $b = [byte[]]
$readApi = New-NativeApi 'AfaMemoryRead' @(
  @{ d = 'kernel32.dll'; n = 'OpenProcess'; r = $ptr; p = @($u, [bool], $i) },
  @{ d = 'kernel32.dll'; n = 'OpenThread'; r = $ptr; p = @($u, [bool], $i) },
  @{ d = 'kernel32.dll'; n = 'CloseHandle'; r = [bool]; p = @($ptr) },
  @{ d = 'kernel32.dll'; n = 'VirtualQueryEx'; r = $ptr; p = @($ptr, $ptr, $b, $ptr) },
  @{ d = 'kernel32.dll'; n = 'ReadProcessMemory'; r = [bool]; p = @($ptr, $ptr, $b, $ptr, $ptr.MakeByRefType()) },
  @{ d = 'kernel32.dll'; n = 'QueryFullProcessImageNameW'; r = [bool]; p = @($ptr, $u, $b, $i.MakeByRefType()) },
  @{ d = 'psapi.dll'; n = 'GetMappedFileNameW'; r = $u; p = @($ptr, $ptr, $b, $u) },
  @{ d = 'psapi.dll'; n = 'QueryWorkingSetEx'; r = [bool]; p = @($ptr, [long[]], $i) },
  @{ d = 'ntdll.dll'; n = 'NtQueryInformationThread'; r = $i; p = @($ptr, $i, $b, $i, $i.MakeByRefType()) },
  @{ d = 'ntdll.dll'; n = 'NtQueryInformationProcess'; r = $i; p = @($ptr, $i, $b, $i, $i.MakeByRefType()) }
)
Read-ProcessMemoryTier $readApi $Live $Seconds (Get-DeviceMap (Get-NativeProcessApi)) (Join-Path $env:WINDIR 'System32\lsass.exe')
