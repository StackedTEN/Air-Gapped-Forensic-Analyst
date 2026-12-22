# Reading process memory to tell whether code was put there or changed (v2.13).
# Invoke-AfaCollect.ps1 runs it only with -ProcessMemorySeconds, after the live memory tier.
#
# What it reads, and nothing else:
#   - the start of executable memory that no program file explains (at most 1 MiB of each region,
#     to say what it starts like and to hash it), and the first bytes where a thread starts in it
#   - the first page of each loaded program file, and those pages of its CODE that Windows says
#     are no longer shared with the file, to compare them with the file on disk
#   - eight bytes that say where the process's own program file is meant to be
#   - the process's own list of loaded files, which Windows reads for this script (EnumProcessModulesEx),
#     to find a mapped file that was taken off it
#
# Hard limits, each of them a property of the calls used, not a promise:
#   - It only reads. PROCESS_VM_READ (0x10) and PROCESS_QUERY_INFORMATION (0x400) are the only
#     rights asked for. No call to write, allocate, protect, suspend, start a thread, duplicate a
#     handle, dump a process or load a driver is defined here.
#   - In LSASS only code is read: pages that can be executed, and the first page of each loaded file
#     (its header). Its data pages, where credentials live, are left alone. That is a check inside the
#     one function that reads (Read-Memory, Test-CodePage), so no caller can ask for more: Windows is
#     asked what each page is before the read, and again after it. What was read from a page that
#     changed in between is wiped and counted. Code of a file that can be written to at that moment is
#     not read. Executable memory that belongs to no file is, at most its first page and 512 bytes where
#     a thread starts, even if it can be written to. No part of LSASS's memory is hashed.
#     -NoLsassRead leaves LSASS out altogether.
#   - LsaIso, which holds the same secrets apart, is never opened for reading. Nor is any other process the live memory tier did not read.
#   - No memory content is kept: only addresses, sizes, hashes and the names of the checks.
#   - A refusal is recorded and never worked around.
#
# How a changed page is recognized: Windows keeps one copy of a program file's code for every
# process. The first write to a page gives the writing process a copy of its own, which can no
# longer be shared (PSAPI_WORKING_SET_EX_BLOCK, bit 15, "Shared"). The layout of a program file, its
# relocations and its import table are Microsoft's "PE Format" document.
#
# $LiveCode is AfaLiveMemory.ps1's text: its functions are used here. $Live is what it returned.
param([int]$Seconds = 120, $Live = $null, [string]$LiveCode = '', [bool]$NoLsass = $false)

$PageSize = 4096
$RegionCap = 1MB          # of one unexplained region, for its hash
$RegionsPerProcess = 4000 # how many of them are looked at
$StartsPerProcess = 1000
$SignedAtMost = 60        # files with a long change whose signature is checked
$PagesPerFile = 4096      # changed pages of one loaded file that are compared
$DetailPages = 64         # changed pages of one loaded file that are described byte by byte
$RunGap = 8               # changed bytes closer together than this are one change
$Near = 512               # bytes from a thread's start in which changed ones are counted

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
       code = [bool]([BitConverter]::ToUInt32($b, $s + 36) -band 0x20000000); write = [BitConverter]::ToUInt32($b, $s + 36) -ge 2147483648 }
  })
  return @{ marked = ($b[0] -eq 0x4D -and $b[1] -eq 0x5A); machine = $machine; wide = $wide; stamp = [int64][BitConverter]::ToUInt32($b, $pe + 8)
            entry = [int64][BitConverter]::ToUInt32($b, $o + 16); size = [int64][BitConverter]::ToUInt32($b, $o + 56)
            headers = [int64][BitConverter]::ToUInt32($b, $o + 60); base_at = $o + $(if ($wide) { 24 } else { 28 }); base_len = $(if ($wide) { 8 } else { 4 })
            base = $(if ($wide) { [BitConverter]::ToInt64($b, $o + 24) } else { [int64][BitConverter]::ToUInt32($b, $o + 28) })
            dirs = $dirs; sections = $sections; sections_listed = $n }     # fewer in the list than listed: the table goes past these bytes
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
  $f = @{ path = $path; pe = $null; head = $null; why = ''; relocs = $null; reloc_bytes = $null; exports = $null; signed = $null }
  if (-not (Test-LocalPath $path)) { $f.why = 'not on a local drive'; return $f }
  try {
    $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete'))
    try { $f.head = New-Object byte[] $PageSize; $got = Read-Fully $fs $f.head } finally { $fs.Dispose() }
    $f.pe = Read-PeLayout $f.head $got
    if (-not $f.pe) { $f.why = 'the file on disk is not a program file' }
    elseif ($f.pe.sections.Count -ne $f.pe.sections_listed) { $f.why = 'its section table is too long to read' }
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
    $from = [math]::Max($rva, $s.rva); $to = [math]::Min($rva + $n, $s.rva + [math]::Min($s.rawsize, [math]::Ceiling([math]::Max($s.vsize, 1) / $PageSize) * $PageSize))
    if ($from -ge $to) { continue }
    # Windows rounds the place of a section's bytes down to a 512-byte boundary
    [void]$fs.Seek(($s.raw - ($s.raw % 512)) + ($from - $s.rva), [System.IO.SeekOrigin]::Begin)
    $part = New-Object byte[] ([int]($to - $from)); [void](Read-Fully $fs $part)
    [Array]::Copy($part, 0, $out, [int]($from - $rva), $part.Length)
  }
  return ,$out
}

# page -> where its relocation block is. $false when the table is damaged or took too long: then nothing is compared.
function Read-RelocationIndex($f, $fs, $clock, [double]$limitMs) {
  $f.relocs = @{}; $d = $f.pe.dirs[5]
  if (-not $d -or $d[1] -lt 8) { return $true }
  if ($d[1] -gt 16MB -or $d[1] -gt $f.pe.size) { return $false }
  $f.reloc_bytes = Read-DiskRange $f $fs $d[0] ([int]$d[1]); $at = 0; $n = 0
  while ($at + 8 -le $f.reloc_bytes.Length) {
    $page = [int64][BitConverter]::ToUInt32($f.reloc_bytes, $at); $size = [int64][BitConverter]::ToUInt32($f.reloc_bytes, $at + 4)
    if ($size -eq 0) { break }
    if ($size -lt 8 -or $at + $size -gt $f.reloc_bytes.Length -or $page % $PageSize) { return $false }
    if ($size -gt 8) {
      # an ordinary page has one block, of at most one entry for each of its bytes
      if ($f.relocs.ContainsKey($page) -or $size -gt 8 + 2 * $PageSize) { return $false }
      $f.relocs[$page] = @(($at + 8), [int](($size - 8) / 2))
    }
    $at += [int]$size; $n++
    if ($n % 4096 -eq 0 -and $clock -and $clock.ElapsedMilliseconds -gt $limitMs) { return $false }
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
      $block = $f.relocs[$page]
      if ($block) {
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
  # past the end of a section, up to the end of its last page: the file's padding, or zeros
  foreach ($s in $f.pe.sections) {
    $end = $s.rva + $s.vsize - $rva
    if ($s.vsize -and $end -gt 0 -and $end -lt $PageSize) { for ($i = [int]$end; $i -lt $PageSize; $i++) { if ($mem[$i] -eq 0) { $out[$i] = 0 } } }
  }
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

# In LSASS: may these bytes be read? Only code that can run, and the first page of a loaded file.
function Test-CodePage($m, [int64]$address, [int]$n) {
  if ($m.protect -band 0xF0) { return $m.type -ne 0x1000000 -or -not ($m.protect -band 0xC0) }      # a file's page that can be written may be code and data in one
  return $m.type -eq 0x1000000 -and $m.allocation -gt 0 -and $address -ge $m.allocation -and $address + $n -le $m.allocation + $PageSize
}

# Every read goes through here: all of them are counted, and no page is touched before Windows has
# said that it is committed, readable and no guard page (reading one would use up its guard).
function Read-Memory($c, [int64]$address, [int]$n) {
  if ($address -le 0 -or $n -le 0) { return $null }
  $at = $address
  while ($at -lt $address + $n) {
    if ($c.api::VirtualQueryEx($c.handle, [IntPtr]$at, $c.info, [IntPtr]48).ToInt64() -eq 0) { $c.stats.left_alone++; return $null }
    $m = ConvertFrom-MemoryInfo $c.info
    if ($m.state -ne 0x1000 -or -not (Test-Readable $m.protect) -or $m.size -le 0) { $c.stats.left_alone++; return $null }
    if ($c.code_only -and -not (Test-CodePage $m $address $n)) { $c.withheld++; return $null }
    $at = $m.base + $m.size
  }
  $buf = New-Object byte[] $n; $got = [IntPtr]::Zero
  $ok = $c.api::ReadProcessMemory($c.handle, [IntPtr]$address, $buf, [IntPtr]$n, [ref]$got)
  $c.stats.reads++; $c.stats.bytes += $got.ToInt64()
  if (-not $ok) { $c.stats.failed++; return $null }
  if ($c.code_only) {                                                       # was it still code when it was read?
    $at = $address
    while ($at -lt $address + $n) {
      $m = $(if ($c.api::VirtualQueryEx($c.handle, [IntPtr]$at, $c.info, [IntPtr]48).ToInt64() -eq 0) { $null } else { ConvertFrom-MemoryInfo $c.info })
      if (-not $m -or $m.state -ne 0x1000 -or $m.size -le 0 -or -not (Test-CodePage $m $address $n)) { [Array]::Clear($buf, 0, $n); $c.withheld++; return $null }
      $at = $m.base + $m.size
    }
  }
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
function Test-ReadsProcessBlock([byte[]]$b) {
  for ($i = 0; $i -lt [math]::Min($b.Length, 512) - 9; $i++) {
    if ($b[$i] -eq 0x65) {                                                 # 64-bit code: gs:[60h]
      if ( ($b[$i + 1] -band 0xF8) -eq 0x48 -and $b[$i + 2] -eq 0x8B) {
        $rm = $b[$i + 3] -band 0xC7
        if (($rm -eq 4 -and $b[$i + 4] -eq 0x25 -and [BitConverter]::ToInt32($b, $i + 5) -eq 0x60) -or (($rm -band 0xC0) -eq 0x40 -and $b[$i + 4] -eq 0x60)) { return $true }
      }
    } elseif ($b[$i] -eq 0x64) {                                            # 32-bit code: fs:[30h]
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

# Executable memory no program file explains: what does it start like? A program loaded by hand
# often has its header in a page of its own, before the code, so the start of the whole
# allocation is looked at too.
function Read-UnexplainedRegion($c, $m, [int]$most, $headersSeen) {
  $r = [ordered]@{ base = ('0x{0:x}' -f $m.base); size = $m.size; type = (Get-TypeName $m.type); protect = (Get-ProtectName $m.protect)
                   starts_like = ''; header_at = ''; read = 0; sha256 = '' }
  $n = [int][math]::Min($m.size, [int64]$most)
  $b = Read-Memory $c $m.base $n
  if ($null -eq $b) { $r.starts_like = 'not read'; $c.regions_unread++ }
  else {
    $r.read = $n; if ($most -gt $PageSize) { $r.sha256 = Get-Sha256 $c $b 0 $n }
    $pe = Read-PeLayout $b ([math]::Min($n, $PageSize))
    if ($pe) { $r.starts_like = $(if ($pe.marked) { 'program file' } else { 'program file, first mark erased' }) }
    elseif (-not ($b[0..63] | Where-Object { $_ })) { $r.starts_like = 'zeros' }
    else { $r.starts_like = 'other' }
  }
  if ($r.starts_like -notlike 'program file*' -and $m.allocation -gt 0 -and $m.allocation -ne $m.base) {
    if (-not $headersSeen.ContainsKey($m.allocation)) {
      $headersSeen[$m.allocation] = ''
      $h = Read-Memory $c $m.allocation $PageSize
      if ($null -ne $h) { $pe = Read-PeLayout $h $PageSize; if ($pe) { $headersSeen[$m.allocation] = $(if ($pe.marked) { 'program file' } else { 'program file, first mark erased' }) } }
    }
    if ($headersSeen[$m.allocation]) { $r.starts_like = $headersSeen[$m.allocation]; $r.header_at = ('0x{0:x}' -f $m.allocation) }
  }
  return $r
}

function Read-ThreadStart($c, [int]$tid, [int64]$start, [bool]$wide) {
  $r = [ordered]@{ tid = $tid; start = ('0x{0:x}' -f $start); state = 'read'; looks = ''; reads_process_block = $false; jumps_to = ''; jumps_to_file = '' }
  $own = Get-AddressOwner $c $start
  if ($own.type -eq 'free') { $r.state = 'freed since'; return $r }
  if ($c.code_only -and -not (Test-CodePage $own.m $start 1)) { $r.state = 'not read, because it is not code'; $c.starts_unread++; return $r }
  if (-not (Test-Readable $own.m.protect)) { $r.state = 'not readable at the moment'; $c.starts_unread++; return $r }
  $b = Read-Memory $c $start ([int][math]::Min([int64]512, $own.m.base + $own.m.size - $start))
  if ($null -eq $b) { $r.state = 'refused'; $c.starts_unread++; return $r }
  if (-not ($b | Select-Object -First 64 | Where-Object { $_ })) { $r.looks = 'zeros'; return $r }
  $r.looks = 'code'
  $to = Get-JumpTarget $c $b 0 $start $wide
  $t = $(if ($to -gt 0) { Get-AddressOwner $c $to } else { $null })
  if ($t -and $t.type -ne 'free') {                                         # a target that is no memory is not kept: it may be data
    $r.looks = 'a jump'; $r.jumps_to = ('0x{0:x}' -f $to); $r.jumps_to_file = $(if ($t.file) { $t.file } else { "$($t.type) memory" })
    if ($t.file) { return $r }
    $b = Read-Memory $c $to ([int][math]::Min([int64]512, $t.m.base + $t.m.size - $to))   # one step on, to the code itself
    if ($null -eq $b) { return $r }
  }
  $r.reads_process_block = Test-ReadsProcessBlock $b
  return $r
}

# Reading a guard page of another process would use up its guard, so such pages are left alone.
function Test-Readable([int]$protect) { return ($protect -band 0xFE) -ne 0 -and -not ($protect -band 0x100) }

# Has the process closed this page to reading? A page that is gone, or a read that was refused, is not that.
function Test-Closed($c, [int64]$address) { $own = Get-AddressOwner $c $address; return $own.type -ne 'free' -and -not (Test-Readable $own.m.protect) }

# Which header fields differ, in words
function Compare-Header($disk, [byte[]]$mem) {
  $m = Read-PeLayout $mem $mem.Length
  if (-not $m) { return @('not a program file header any more') }
  $w = New-Object System.Collections.ArrayList
  foreach ($k in 'machine', 'stamp', 'entry', 'size', 'sections_listed') { if ($m[$k] -ne $disk[$k]) { [void]$w.Add(@{ machine = 'processor type'; stamp = 'build stamp'; entry = 'entry point'; size = 'size in memory'; sections_listed = 'number of sections' }[$k]) } }
  $layout = { param($p) ($p.sections | ForEach-Object { "$($_.rva):$($_.vsize)" }) -join ',' }
  if ($m.sections_listed -eq $disk.sections_listed -and (& $layout $m) -ne (& $layout $disk)) { [void]$w.Add('sections') }
  if (-not $m.marked) { [void]$w.Add('first mark erased') }
  if (-not $w.Count) { [void]$w.Add('other bytes') }
  return @($w)
}

# Signed as part of Windows itself? $null when that was not checked.
function Test-WindowsOwn($c, $f) {
  if ($null -eq $f.signed -and $c.stats.signatures -lt $SignedAtMost) {
    $c.stats.signatures++
    try { $g = Get-AuthenticodeSignature -LiteralPath $f.path -ErrorAction Stop; $f.signed = [bool]($g.Status -eq 'Valid' -and $g.IsOSBinary) } catch { }
  }
  return $f.signed
}

# One loaded program file against the file on disk. $null when nothing about it stands out.
function Compare-LoadedFile($c, $image, $f, [bool]$main) {
  $r = [ordered]@{ path = $image.path; base = ('0x{0:x}' -f $image.base); main = $main; header = 'same'; header_differs = @(); pages_changed = 0; pages_compared = 0
                   bytes_changed = 0; longest = 0; changes = 0; described = 0; runs = @(); threads = @(); runnable_data = @(); odd_protection = @(); unreadable = 0; windows_own = $null; complete = $true; note = '' }
  $pe = $f.pe; $dotnet = [bool]($pe.dirs[14] -and $pe.dirs[14][0]); $odd = $false
  # read in every process, shared or not: a file mapped from other content is shared too
  $n = [int][math]::Min([math]::Min($pe.headers, $image.head_size), $PageSize); $mem = $null
  if ($n -ge 0x100) { $mem = Read-Memory $c $image.base $n }
  if ($null -ne $mem) {
    $want = New-Object byte[] $n; [Array]::Copy($f.head, $want, $n)
    [Array]::Copy($mem, $pe.base_at, $want, $pe.base_at, $pe.base_len)       # Windows writes the real address here
    if (-not [System.Linq.Enumerable]::SequenceEqual([byte[]]$want, [byte[]]$mem)) {
      $what = @(Compare-Header $pe $mem)
      # Windows rewrites the header of a .NET file as it loads one; what the file is stays the same
      if ($dotnet -and -not @($what | Where-Object { $_ -notin 'entry point', 'other bytes' }).Count) { $r.header = 'rewritten for .NET' }
      else { $r.header = 'differs'; $r.header_differs = $what; $odd = $true }
    }
  } else { $r.header = 'not read'; $r.complete = $false; if (Test-Closed $c $image.base) { $r.unreadable++; $odd = $true } }
  if (@($r.header_differs | Where-Object { $_ -in 'size in memory', 'processor type', 'number of sections', 'sections', 'not a program file header any more' }).Count) {
    # laid out another way: comparing its code byte by byte would only say so again
    $r.note = 'laid out as another program, so its code was not compared'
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
  $pages = New-Object 'System.Collections.Generic.HashSet[long]'
  foreach ($s in $pe.sections) {
    if (-not $s.code) { continue }
    if ($c.code_only -and $s.write) { $r.complete = $false; [void]$c.left_out.Add([ordered]@{ path = $image.path; why = 'a section that is code and data in one was not read in LSASS' }); continue }
    $from = $image.base + $s.rva; $to = $from + $s.vsize
    foreach ($g in $image.regions) {
      $a = [math]::Max($g.base, $from); $z = [math]::Min($g.base + $g.size, $to)
      if ($a -ge $z) { continue }
      if ($c.code_only -and (-not ($g.protect -band 0xF0) -or ($g.protect -band 0xC0))) {      # its protection alone says something; it is not read
        $r.odd_protection += [ordered]@{ section = $s.name; protect = (Get-ProtectName $g.protect); size = $z - $a }; $r.complete = $false; $odd = $true; continue
      }
      $a -= $a % $PageSize; $n = [int][math]::Ceiling(($z - $a) / $PageSize)
      if (-not (Test-Readable $g.protect)) { $r.unreadable += $n; $r.complete = $false; $odd = $true; continue }
      for ($done = 0; $done -lt $n; $done += 8192) {
        $k = [math]::Min(8192, $n - $done); $q = New-Object long[] (2 * $k); $p = $a + [int64]$done * $PageSize
        for ($i = 0; $i -lt $k; $i++) { $q[2 * $i] = $p; $p += $PageSize }
        if (-not $c.api::QueryWorkingSetEx($c.handle, $q, 16 * $k)) { $r.complete = $false; continue }
        for ($i = 0; $i -lt $k; $i++) { if (-not ($q[2 * $i + 1] -band 0x8000)) { [void]$pages.Add($q[2 * $i] - $image.base); if (-not ($q[2 * $i + 1] -band 1)) { $c.stats.paged_out++ } } }
        $c.stats.pages_asked += $k
      }
    }
  }
  # the page where a program starts is compared though it is shared: in every process for its own
  # program, and once for each other file at each address
  $e = $pe.entry - ($pe.entry % $PageSize); $once = "$($image.path)|$($image.base)"
  if ($pe.entry -and ($main -or -not $c.entrySame.ContainsKey($once)) -and @($pe.sections | Where-Object { $_.code -and -not ($c.code_only -and $_.write) -and $pe.entry -ge $_.rva -and $pe.entry -lt $_.rva + $_.vsize }).Count) { [void]$pages.Add($e) }
  if ($pages.Count) {
    $fs = $null
    try {
      $fs = New-Object System.IO.FileStream($f.path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete'))
      if ($null -eq $f.relocs) { if (-not (Read-RelocationIndex $f $fs $c.clock $c.limitMs)) { $f.why = 'its relocation table could not be read' } }
      if ($f.why) { $r.complete = $false; $r.note = $f.why; $c.incomplete++; return $(if ($odd) { $r } else { $null }) }
      $diff = New-Object System.Collections.ArrayList                        # pages that differ, with both sides
      foreach ($rva in @($pages | Sort-Object)) {
        if ($r.pages_compared -ge $PagesPerFile -or $c.clock.ElapsedMilliseconds -gt $c.limitMs) { $r.complete = $false; $r.note = 'not all of its changed pages were compared'; break }
        $mem = Read-Memory $c ($image.base + $rva) $PageSize
        if ($null -eq $mem) { $r.complete = $false; if (Test-Closed $c ($image.base + $rva)) { $r.unreadable++; $odd = $true }; continue }
        $want = Get-ExpectedPage $f $fs $rva $image.base $mem
        if ($null -eq $want) { $r.complete = $false; $r.note = 'a kind of relocation this does not know'; continue }
        $r.pages_compared++; $c.stats.pages_compared++
        # the import table is filled in when the file is loaded
        foreach ($d in 12, 13) {
          $t = $pe.dirs[$d]
          if ($t -and $t[1]) { $x = [math]::Max($t[0], $rva); $y = [math]::Min($t[0] + $t[1], $rva + $PageSize); if ($x -lt $y) { [Array]::Copy($mem, [int]($x - $rva), $want, [int]($x - $rva), [int]($y - $x)) } }
        }
        if ([System.Linq.Enumerable]::SequenceEqual([byte[]]$want, [byte[]]$mem)) { if ($rva -eq $e) { $c.entrySame[$once] = $true }; continue }
        $r.pages_changed++
        [void]$diff.Add(@{ rva = $rva; want = $want; mem = $mem })
      }
      if ($diff.Count) {
        $odd = $true
        # pages where a thread starts are described first, then the rest from the front
        $starts = @(Get-ThreadStarts $c | Where-Object { $_.start -ge $image.base -and $_.start -lt $image.base + $pe.size } | ForEach-Object { @{ tid = $_.tid; start = $_.start; rva = $_.start - $image.base } })
        $hot = @{}; foreach ($t in $starts) { $p = $t.rva - ($t.rva % $PageSize); $hot[$p] = $true; $hot[$p + $PageSize] = $true }
        $shown = @($diff | Sort-Object @{ Expression = { -not $hot.ContainsKey([int64]$_.rva) } }, @{ Expression = { $_.rva } } | Select-Object -First $DetailPages | Sort-Object @{ Expression = { $_.rva } })
        $r.described = $shown.Count
        $runs = New-Object System.Collections.ArrayList; $run = $null; $flags = @{}
        foreach ($d in $shown) {
          $want = $d.want; $mem = $d.mem; $rva = $d.rva; $flag = New-Object bool[] $PageSize; $flags[[int64]$rva] = $flag
          for ($i = 0; $i -lt $PageSize; $i++) {
            if ($want[$i] -eq $mem[$i]) { continue }
            $flag[$i] = $true; $at = $rva + $i; $r.bytes_changed++
            if ($run -and $at - $run.last -le $RunGap) { $run.last = $at; $run.bytes++ }
            else { $run = @{ rva = $at; last = $at; bytes = 1; length = 0 }; [void]$runs.Add($run) }
          }
        }
        $r.changes = $runs.Count
        foreach ($x in $runs) { $x.length = [int]($x.last - $x.rva + 1); if ($x.length -gt $r.longest) { $r.longest = $x.length } }
        foreach ($t in $starts) {                                           # how much was changed right where a thread starts?
          $n = 0
          for ($a = $t.rva; $a -lt $t.rva + $Near; $a++) { $o = [int]($a % $PageSize); $flag = $flags[[int64]($a - $o)]; if ($flag -and $flag[$o]) { $n++ } }
          if ($n) { $r.threads += [ordered]@{ tid = $t.tid; start = ('0x{0:x}' -f $t.start); changed = $n; of = $Near } }
        }
        if ($r.longest -ge 256 -or @($r.threads | Where-Object { $_.changed -ge 256 }).Count) { $r.windows_own = Test-WindowsOwn $c $f }
        $r.runs = @($runs | Sort-Object @{ Expression = { $_.length }; Descending = $true }, @{ Expression = { $_.rva } } | Select-Object -First 24 | ForEach-Object {
          $to = [int64]0; $x = $_
          foreach ($back in 0, 1, 2) {                                      # the change may leave a jump's first bytes as they were
            $h = Read-Memory $c ($image.base + $x.rva - $back) 24
            if ($null -ne $h) { $to = [int64](Get-JumpTarget $c $h 0 ($image.base + $x.rva - $back) $(if ($dotnet) { $c.wide } else { $pe.wide })) }
            if ($to -gt 0) { break }
          }
          $t = $(if ($to -gt 0) { Get-AddressOwner $c $to } else { $null })
          if ($t -and $t.type -eq 'free') { $t = $null }
          [ordered]@{ rva = ('0x{0:x}' -f $x.rva); address = ('0x{0:x}' -f ($image.base + $x.rva)); length = $x.length; bytes = $x.bytes; function = (Get-ExportName $f $fs $x.rva)
                      jumps_to = $(if ($t) { '0x{0:x}' -f $to } else { '' }); jumps_to_file = $(if (-not $t) { '' } elseif ($t.file) { $t.file } else { "$($t.type) memory" }) }
        })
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

# The process's own program file, where Windows says it is. A 32-bit process has a second, 32-bit
# block, and that is the one its loader goes by.
function Read-MainImage($c, [string]$path) {
  $r = [ordered]@{ state = 'not read'; address = ''; holds = ''; starts_like = '' }
  $b = New-Object byte[] 48; $len = [int]0; $w = New-Object byte[] 8
  if ($c.api::NtQueryInformationProcess($c.handle, 26, $w, 8, [ref]$len) -ne 0) { return $r }                 # 26: the 32-bit block, 0 for a 64-bit process
  $narrow = [BitConverter]::ToInt64($w, 0); $c.wide = $narrow -eq 0
  if ($c.api::NtQueryInformationProcess($c.handle, 0, $b, 48, [ref]$len) -ne 0) { return $r }
  $block = [BitConverter]::ToInt64($b, 8)
  if ($block -le 0) { $r.state = 'none'; return $r }                         # Windows' own processes without a program of their own
  if ($narrow) { $p = Read-Memory $c ($narrow + 8) 4 } else { $p = Read-Memory $c ($block + 0x10) 8 }
  if ($null -eq $p) { return $r }
  $at = $(if ($narrow) { [int64][BitConverter]::ToUInt32($p, 0) } else { [BitConverter]::ToInt64($p, 0) }); $c.main_base = $at
  $own = Get-AddressOwner $c $at
  if ($own.type -eq 'free') { $r.state = 'nothing there'; return $r }
  $r.address = ('0x{0:x}' -f $at)
  $r.holds = $(if ($own.file) { $own.file } else { "$($own.type) memory" })
  if ($own.type -eq 'image') { $r.state = $(if (-not $own.file) { 'a file with no name' } elseif (-not $path) { 'name not read' } elseif ($own.file -ieq $path) { 'its own file' } else { 'another file' }) }
  else {
    $r.state = 'not a program file'
    $h = Read-Memory $c $at ([int][math]::Min([int64]$PageSize, $own.m.size)); if ($null -ne $h) { $pe = Read-PeLayout $h $h.Length; $r.starts_like = $(if ($pe) { 'program file' } else { 'other' }) } else { $r.starts_like = 'not read' }
  }
  return $r
}

# Which loaded program files are not in the list that the process keeps itself? $null when the list
# was not given. Windows takes it from the process's memory, so LSASS is never asked for it.
function Get-LoadedList($c) {
  $cb = 65536; $b = New-Object byte[] $cb; $need = [uint32]0
  $c.stats.lists_asked++
  if (-not $c.api::EnumProcessModulesEx($c.handle, $b, [uint32]$cb, [ref]$need, [uint32]3)) { return $null }          # 3: 32-bit and 64-bit files
  $have = @{}; for ($i = 0; $i + 8 -le [math]::Min([int64]$need, [int64]$cb); $i += 8) { $have[[BitConverter]::ToInt64($b, $i)] = $true }
  if (-not $have.Count -or $need -gt $cb) { return $null }                  # too long to have been given whole
  return $have
}

function Find-UnlistedFiles($c, $images) {
  $have = Get-LoadedList $c; if ($null -eq $have) { return $null }
  $loose = @($images | Where-Object { -not $have.ContainsKey($_.base) })
  if ($loose.Count) {                                                       # files come and go while this runs: is it still there, and still not listed?
    $have = Get-LoadedList $c; if ($null -eq $have) { return $null }
    $loose = @($loose | Where-Object { -not $have.ContainsKey($_.base) -and (Get-AddressOwner $c $_.base).type -eq 'image' })
  }
  return ,@(foreach ($m in $loose) { [ordered]@{ path = $m.path; base = ('0x{0:x}' -f $m.base); runnable = [bool]@($m.regions | Where-Object { $_.protect -band 0xF0 }).Count } })
}

# LSASS's own program file, from the names of what is loaded: where Windows says it is stands in
# a data page, and those are not read there.
function Find-OwnImage($c, $images, [string]$path) {
  foreach ($i in $images) { if ($i.path -ieq $path) { $c.main_base = $i.base; return [ordered]@{ state = 'its own file'; address = ('0x{0:x}' -f $i.base); holds = $i.path; starts_like = '' } } }
  return [ordered]@{ state = 'not loaded'; address = ''; holds = ''; starts_like = '' }
}

# Who signed each file that LSASS has loaded
function Get-LoadedSigners($c, $images) {
  foreach ($path in @($images | ForEach-Object { $_.path } | Where-Object { $_ } | Sort-Object -Unique)) {
    $r = [ordered]@{ path = $path; signature = ''; signer = ''; microsoft = $false }
    if ($c.clock.ElapsedMilliseconds -gt $c.limitMs) { $r.signature = 'not reached' }
    elseif (Test-LocalPath $path) {
      try { $g = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop; $r.signature = "$($g.Status)"; $r.microsoft = [bool]$g.IsOSBinary; if ($g.SignerCertificate) { $r.signer = "$($g.SignerCertificate.Subject)" } } catch { $r.signature = 'not read' }
    } else { $r.signature = 'not read' }
    $r
  }
}

# When a process started, to tell it from another that was given its number later
function Get-StartTime($api, $handle) {
  $t = [int64]0; $x = [int64]0; $y = [int64]0; $z = [int64]0
  if ($api::GetProcessTimes($handle, [ref]$t, [ref]$x, [ref]$y, [ref]$z) -and $t -gt 0) { return [DateTime]::FromFileTimeUtc($t) }
  return $null
}

function Read-ProcessMemoryTier($api, $live, [int]$seconds, $devices, [string]$lsassPath, [bool]$noLsass = $false, [int]$lsaPid = 0) {
  $clock = [System.Diagnostics.Stopwatch]::StartNew(); $limitMs = 1000.0 * $seconds
  $stats = @{ reads = 0; failed = 0; left_alone = 0; bytes = [int64]0; pages_asked = 0; pages_compared = 0; paged_out = 0; signatures = 0; lists_asked = 0 }
  $out = [ordered]@{ asked_seconds = $seconds; seconds = 0; complete = $true; read_at = (Get-Date).ToUniversalTime().ToString('o'); processes_listed = 0; processes_read = 0
                     not_read = @(); processes = @(); files_not_compared = @(); totals = $null }
  $rows = New-Object System.Collections.ArrayList; $notRead = New-Object System.Collections.ArrayList
  $files = @{}; $missed = @{}; $entrySame = @{}; $sha = [System.Security.Cryptography.SHA256]::Create()
  $isolated = ($lsassPath -replace '[^\\]+$', '') + 'lsaiso.exe'
  # what the live tier read, the processes it had something to say about first; what it could not read stays unread
  $list = @(@($live.processes) | Where-Object { $_ } | Sort-Object @{ Expression = { @($_.odd_threads).Count -eq 0 } }, @{ Expression = { [int]$_.exec_regions -eq 0 } }, @{ Expression = { [int]$_.pid } })
  # LSASS comes last, with a part of the time kept for it: a security product may end this script over it
  $lsassPid = [int]$live.lsass.pid
  $guarded = @($live.not_read | Where-Object { $_ -and $lsassPid -and [int]$_.pid -eq $lsassPid -and ("$($_.path)" -ieq $lsassPath -or $lsassPid -eq $lsaPid) } | Select-Object -First 1)
  $list += @($guarded | ForEach-Object { @{ pid = $lsassPid; name = "$($_.name)"; path = "$($_.path)"; created = ''; odd_threads = @() } })
  $early = $limitMs * $(if ($guarded.Count) { 0.85 } else { 1 })
  foreach ($x in @($live.not_read | Where-Object { $_ -and -not ($guarded.Count -and [int]$_.pid -eq $lsassPid) })) { [void]$notRead.Add([ordered]@{ pid = [int]$x.pid; name = "$($x.name)"; path = "$($x.path)"; state = "$($x.state)"; detail = "not read by the live memory tier either: $($x.detail)" }) }
  $out.processes_listed = $list.Count + $notRead.Count
  foreach ($k in $list) {
    $id = [int]$k.pid; $path = "$($k.path)"
    $skip = { param($state, $detail) [void]$notRead.Add([ordered]@{ pid = $id; name = "$($k.name)"; path = $path; state = $state; detail = $detail }) }
    $limit = $(if ($guarded.Count -and $id -eq $lsassPid) { $limitMs } else { $early })
    if ($clock.ElapsedMilliseconds -gt $limit) { & $skip 'time' 'the time budget ran out before this process'; continue }
    # who is this now? A process number is given out again, and LSASS is read under its own rule or not at all.
    $h = $api::OpenProcess([uint32]0x1000, $false, $id); $code = $marshal::GetLastWin32Error()
    if ($h -eq [IntPtr]::Zero) { $f = Get-QueryFailure $code; & $skip $f.state $f.detail; continue }
    try { $now = Get-ImagePath $api $h } finally { [void]$api::CloseHandle($h) }
    $sure = $now -ieq $lsassPath -or ($lsaPid -gt 0 -and $id -eq $lsaPid)
    $isLsass = $sure -or $now -like '*\System32\lsass*' -or ("$($k.name)" -ieq 'lsass.exe' -and (-not $now -or -not $lsassPid))
    if ($isLsass -and $noLsass) { & $skip 'skipped' 'LSASS: left out with -NoLsassRead'; continue }
    if ($isLsass -and -not $sure) { & $skip 'skipped' "it may be LSASS, and it is not known to be this Windows' own: its memory was not read"; continue }
    if ($now -ieq $isolated -or $now -like '*\System32\lsaiso*' -or ("$($k.name)" -ieq 'lsaiso.exe' -and -not $now)) { & $skip 'skipped' 'LsaIso holds credentials for LSASS: its memory is never read'; continue }
    $h = $api::OpenProcess([uint32]0x410, $false, $id); $code = $marshal::GetLastWin32Error()
    if ($h -eq [IntPtr]::Zero) { $f = Get-QueryFailure $code; & $skip $f.state $f.detail; continue }
    $row = $null
    try {
      # the same process as before, by when it started; by its path when that is not known. And still the one that was asked about just now.
      $born = Get-StartTime $api $h; $was = [DateTime]::MinValue
      $dated = $born -and [DateTime]::TryParse("$($k.created)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$was)
      $same = $(if ($dated) { [math]::Abs(($born - $was).TotalSeconds) -le 2 } else { $now -ieq $path })
      if (-not $same -or (Get-ImagePath $api $h) -ine $now) { & $skip 'gone' 'the process ended, and its number belongs to another one now'; continue }
      $c = @{ api = $api; handle = $h; devices = $devices; clock = $clock; limitMs = $limit; stats = $stats; code_only = [bool]$isLsass; withheld = 0; left_out = (New-Object System.Collections.ArrayList); sha = $sha; entrySame = $entrySame; name = (New-Object byte[] 65536); info = (New-Object byte[] 48)
              starts = $null; threads = @(); threads_unread = 0; incomplete = 0; main_base = [int64]0; wide = $true; regions_unread = 0; starts_unread = 0 }
      try { $c.threads = @(Get-ThreadIds $id) } catch { $c.threads_unread++ }
      $failedBefore = $stats.failed; $headersSeen = @{}
      $changed = New-Object System.Collections.ArrayList; $starts = New-Object System.Collections.ArrayList; $regions = New-Object System.Collections.ArrayList
      $row = [ordered]@{ pid = $id; name = "$($k.name)"; path = $(if ($now) { $now } else { $path }); created = "$($k.created)"; complete = $false; error = ''
                         main = $null; regions_total = 0; regions_looked_at = 0; regions_unread = 0; regions = @(); starts_total = 0; thread_starts = @()
                         code_only = [bool]$isLsass; reads_withheld = 0; loaded_files = @(); left_out = @(); listed_whole = $false; files_unlisted = @(); list_read = $false
                         files_loaded = 0; files_compared = 0; files_late = 0; files_in_part = 0; files_unnamed = 0; changed = @(); reads_refused = 0; threads_unread = 0 }
      [void]$rows.Add($row)
      $space = Read-AddressSpace $c; $row.listed_whole = $space.complete
      $row.main = $(if ($isLsass) { Find-OwnImage $c $space.images $now } else { Read-MainImage $c $now })
      if (-not $isLsass) { $loose = Find-UnlistedFiles $c $space.images; if ($null -ne $loose) { $row.list_read = $true; $row.files_unlisted = @($loose) } }
      # 1. what the live tier could not explain
      $odd = @($k.odd_threads | Where-Object { $_ })
      if ($isLsass) {                                                       # the live tier leaves LSASS's threads alone
        $odd = @(foreach ($t in @(Get-ThreadStarts $c)) { if ($t.start -le 0) { continue }; $own = Get-AddressOwner $c $t.start; if ($own.type -ne 'image') { @{ tid = $t.tid; start = ('0x{0:x}' -f $t.start); region = $(if ($own.m) { '0x{0:x}' -f $own.m.base } else { '' }) } } })
      }
      $flagged = @{}; foreach ($t in $odd) { $flagged["$($t.region)"] = $true }
      $row.regions_total = $space.regions.Count; $row.starts_total = $odd.Count; $row.files_loaded = $space.images.Count
      foreach ($m in @($space.regions | Sort-Object @{ Expression = { -not $flagged.ContainsKey(('0x{0:x}' -f $_.base)) } }, @{ Expression = { $_.size }; Descending = $true })) {
        if ($row.regions_looked_at -ge $RegionsPerProcess -or $clock.ElapsedMilliseconds -gt $limit) { break }
        $row.regions_looked_at++
        $g = Read-UnexplainedRegion $c $m $(if ($row.regions_looked_at -le 20 -and -not $isLsass) { $RegionCap } else { $PageSize }) $headersSeen
        if ($g.starts_like -like 'program file*' -or $regions.Count -lt 20) { [void]$regions.Add($g) }
      }
      foreach ($t in @($odd | Select-Object -First $StartsPerProcess)) { [void]$starts.Add((Read-ThreadStart $c ([int]$t.tid) ([Convert]::ToInt64("$($t.start)", 16)) $c.wide)) }
      # 2. each loaded program file against its file on disk
      foreach ($i in $space.images) {
        if ($clock.ElapsedMilliseconds -gt $limit) { $row.files_late++; continue }
        if (-not $i.path) { $row.files_unnamed++; continue }
        if (-not $files.ContainsKey($i.path)) { $files[$i.path] = Open-DiskFile $i.path }
        $f = $files[$i.path]; $isMain = $i.base -eq $c.main_base
        if (-not $f.pe -or $f.why) { if (-not $missed.ContainsKey($i.path)) { $missed[$i.path] = @{ pids = (New-Object System.Collections.ArrayList); main = $false } }; [void]$missed[$i.path].pids.Add($id); if ($isLsass) { [void]$c.left_out.Add([ordered]@{ path = $i.path; why = $f.why }) }; if ($isMain) { $missed[$i.path].main = $true }; continue }
        $x = Compare-LoadedFile $c $i $f $isMain; $row.files_compared++
        if ($x) { [void]$changed.Add($x) }
      }
      if ($isLsass) { $row.loaded_files = @(Get-LoadedSigners $c $space.images) }
      $row.complete = $space.complete -and -not $row.files_late -and -not $c.incomplete -and -not $row.files_unnamed -and $row.regions_looked_at -eq $row.regions_total -and
                      -not $c.regions_unread -and -not $c.starts_unread -and $starts.Count -eq $odd.Count -and $row.main.state -ne 'not read' -and
                      -not ($isLsass -and ($c.threads_unread -or $c.left_out.Count))
    } catch { if ($row) { $row.error = "$($_.Exception.GetBaseException().Message)" } else { & $skip 'failed' "$($_.Exception.GetBaseException().Message)" } }
    finally {
      if ($row) {                                                          # what was found before a failure is kept
        $row.regions = @($regions); $row.thread_starts = @($starts); $row.changed = @($changed); $row.files_in_part = $c.incomplete; $row.reads_withheld = $c.withheld; $row.left_out = @($c.left_out)
        $row.regions_unread = $c.regions_unread; $row.reads_refused = $stats.failed - $failedBefore; $row.threads_unread = $c.threads_unread
      }
      [void]$api::CloseHandle($h)
    }
  }
  $sha.Dispose()
  $out.processes = @($rows); $out.processes_read = $rows.Count; $out.not_read = @($notRead)
  $out.files_not_compared = @(foreach ($p in @($missed.Keys | Sort-Object)) { [ordered]@{ path = $p; why = "$($files[$p].why)"; main = $missed[$p].main; pids = @($missed[$p].pids) } })
  $out.complete = -not (@($notRead | Where-Object { $_.state -eq 'time' }).Count + @($rows | Where-Object { -not $_.complete }).Count)
  $out.totals = [ordered]@{ reads = $stats.reads; reads_refused = $stats.failed; reads_left_alone = $stats.left_alone; bytes_read = $stats.bytes; code_pages_asked = $stats.pages_asked; code_pages_compared = $stats.pages_compared
                            pages_not_resident = $stats.paged_out; files_on_disk = $files.Count; file_lists_asked = $stats.lists_asked }
  $out.seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1)
  return $out
}

$parsed = [System.Management.Automation.Language.Parser]::ParseInput($LiveCode, [ref]$null, [ref]$null)
foreach ($fn in $parsed.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($fn.Extent.Text)) }
$marshal = [System.Runtime.InteropServices.Marshal]; [void]$marshal::GetLastWin32Error()
if ([IntPtr]::Size -ne 8) { throw 'reading process memory needs 64-bit PowerShell on 64-bit Windows' }
try { [System.Diagnostics.Process]::EnterDebugMode() } catch { }
$ptr = [IntPtr]; $u = [uint32]; $i = [int]; $b = [byte[]]; $time = [int64].MakeByRefType()
$readApi = New-NativeApi 'AfaMemoryRead' @(
  @{ d = 'kernel32.dll'; n = 'OpenProcess'; r = $ptr; p = @($u, [bool], $i) },
  @{ d = 'kernel32.dll'; n = 'OpenThread'; r = $ptr; p = @($u, [bool], $i) },
  @{ d = 'kernel32.dll'; n = 'CloseHandle'; r = [bool]; p = @($ptr) },
  @{ d = 'kernel32.dll'; n = 'VirtualQueryEx'; r = $ptr; p = @($ptr, $ptr, $b, $ptr) },
  @{ d = 'kernel32.dll'; n = 'GetProcessTimes'; r = [bool]; p = @($ptr, $time, $time, $time, $time) },
  @{ d = 'kernel32.dll'; n = 'ReadProcessMemory'; r = [bool]; p = @($ptr, $ptr, $b, $ptr, $ptr.MakeByRefType()) },
  @{ d = 'kernel32.dll'; n = 'QueryFullProcessImageNameW'; r = [bool]; p = @($ptr, $u, $b, $i.MakeByRefType()) },
  @{ d = 'psapi.dll'; n = 'GetMappedFileNameW'; r = $u; p = @($ptr, $ptr, $b, $u) },
  @{ d = 'psapi.dll'; n = 'EnumProcessModulesEx'; r = [bool]; p = @($ptr, $b, $u, $u.MakeByRefType(), $u) },
  @{ d = 'psapi.dll'; n = 'QueryWorkingSetEx'; r = [bool]; p = @($ptr, [long[]], $i) },
  @{ d = 'ntdll.dll'; n = 'NtQueryInformationThread'; r = $i; p = @($ptr, $i, $b, $i, $i.MakeByRefType()) },
  @{ d = 'ntdll.dll'; n = 'NtQueryInformationProcess'; r = $i; p = @($ptr, $i, $b, $i, $i.MakeByRefType()) }
)
Read-ProcessMemoryTier $readApi $Live $Seconds (Get-DeviceMap (Get-NativeProcessApi)) (Join-Path $env:WINDIR 'System32\lsass.exe') $NoLsass (Get-LsaPid)
