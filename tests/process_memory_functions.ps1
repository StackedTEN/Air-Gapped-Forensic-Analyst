# Unit checks for reading process memory (collector/AfaProcessMemory.ps1) against a stand-in for
# Windows: a C# class with the same static methods that serves made-up processes, their memory and
# the program files behind it, and records every right asked for and every address read. Runs under
# Windows PowerShell 5.1 and PowerShell 7, on any system. Called by tests/test_process_memory.py.
#
# Output: one line per check ("ok <name>" or "FAIL <name>: <why>"); exit code 1 on failure.
param([string]$OutFile = '')
$ErrorActionPreference = 'Stop'
foreach ($file in 'AfaLiveMemory.ps1', 'AfaProcessMemory.ps1') {
  $tokens = $null; $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path (Join-Path $PSScriptRoot "../collector/$file")), [ref]$tokens, [ref]$errors)
  if ($errors.Count) { Write-Output "FAIL parse: $($errors[0].Message)"; exit 1 }
  foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { . ([scriptblock]::Create($fn.Extent.Text)) }
  # the limits at the top of the script, which its functions read
  foreach ($st in $ast.EndBlock.Statements) { if ($st -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($st.Left)" -in '$PageSize', '$RegionCap', '$RegionsPerProcess', '$PagesPerFile', '$DetailPages', '$RunGap', '$Near', '$StartsPerProcess', '$SignedAtMost') { . ([scriptblock]::Create($st.Extent.Text)) } }
}
$marshal = [System.Runtime.InteropServices.Marshal]; [void]$marshal::GetLastWin32Error()

Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Reflection; using System.Runtime.InteropServices; using System.Text;
public class Mem { public long Base, Alloc, Size; public int Protect, Type; public string File; public byte[] Data; }
public class Prog { public string Path; public bool Protected; public long Peb = 0x20000, Peb32 = 0, Born = 0; public List<Mem> Map = new List<Mem>(); public HashSet<long> Own = new HashSet<long>(); }
public static class FakeMemory {
  public static Dictionary<int, Prog> Procs = new Dictionary<int, Prog>();
  public static Dictionary<int, long> Threads = new Dictionary<int, long>();
  public static List<string> Asked = new List<string>();
  public static List<long[]> Reads = new List<long[]>();
  public static int Opened = 0, Closed = 0; public static bool RefuseReads = false; public static long FlipAt = 0;
  static Dictionary<long, int> open = new Dictionary<long, int>(); static long next = 0x100;
  [DllImport("kernel32.dll", EntryPoint = "SetLastError", SetLastError = true)] static extern void Native(uint e);
  static void Fail(int code) {
    MethodInfo m = typeof(Marshal).GetMethod("SetLastPInvokeError");
    if (m != null) m.Invoke(null, new object[] { code }); else Native((uint)code);
  }
  public static IntPtr OpenProcess(uint access, bool inherit, int pid) {
    Asked.Add("process " + pid + " 0x" + access.ToString("x"));
    if (!Procs.ContainsKey(pid)) { Fail(87); return IntPtr.Zero; }
    if (Procs[pid].Protected && access != 0x1000) { Fail(5); return IntPtr.Zero; }
    next += 4; open[next] = pid; Opened++; return new IntPtr(next);
  }
  public static IntPtr OpenThread(uint access, bool inherit, int tid) {
    Asked.Add("thread " + tid + " 0x" + access.ToString("x"));
    if (!Threads.ContainsKey(tid)) { Fail(87); return IntPtr.Zero; }
    next += 4; open[next] = tid; Opened++; return new IntPtr(next);
  }
  public static bool CloseHandle(IntPtr h) { Closed++; return open.Remove(h.ToInt64()); }
  static Prog Of(IntPtr h) { return Procs[open[h.ToInt64()]]; }
  static Mem At(Prog p, long a) { foreach (Mem r in p.Map) if (a >= r.Base && a < r.Base + r.Size) return r; return null; }
  public static IntPtr VirtualQueryEx(IntPtr h, IntPtr at, byte[] b, IntPtr size) {
    long a = at.ToInt64(), prev = 0;
    foreach (Mem r in Of(h).Map) {
      if (a < r.Base) { Write(b, prev, 0, r.Base - prev, 0x10000, 1, 0); return new IntPtr(48); }
      if (a < r.Base + r.Size) { Write(b, r.Base, r.Alloc, r.Size, 0x1000, r.Protect, r.Type); return new IntPtr(48); }
      prev = r.Base + r.Size;
    }
    Fail(87); return IntPtr.Zero;
  }
  static void Write(byte[] b, long bas, long alloc, long size, int state, int protect, int type) {
    Array.Clear(b, 0, 48);
    BitConverter.GetBytes(bas).CopyTo(b, 0); BitConverter.GetBytes(alloc).CopyTo(b, 8); BitConverter.GetBytes(protect).CopyTo(b, 16);
    BitConverter.GetBytes(size).CopyTo(b, 24); BitConverter.GetBytes(state).CopyTo(b, 32); BitConverter.GetBytes(protect).CopyTo(b, 36); BitConverter.GetBytes(type).CopyTo(b, 40);
  }
  public static bool ReadProcessMemory(IntPtr h, IntPtr at, byte[] b, IntPtr size, ref IntPtr got) {
    long a = at.ToInt64(), n = size.ToInt64(); got = IntPtr.Zero; Reads.Add(new long[] { open[h.ToInt64()], a, n });
    if (RefuseReads) { Fail(5); return false; }
    for (long i = 0; i < n; i++) {
      Mem r = At(Of(h), a + i);
      if (r == null || (r.Protect & 0x100) != 0 || (r.Protect & 0xFF) == 1) { Fail(299); return false; }
      long o = a + i - r.Base; b[i] = r.Data != null && o < r.Data.Length ? r.Data[o] : (byte)0;
    }
    if (FlipAt != 0) At(Of(h), FlipAt).Protect = 4;
    got = size; return true;
  }
  static int Text(string s, byte[] b) { byte[] t = Encoding.Unicode.GetBytes(s); t.CopyTo(b, 0); return s.Length; }
  public static bool QueryFullProcessImageNameW(IntPtr h, uint flags, byte[] b, ref int n) { n = Text(Of(h).Path, b); return true; }
  public static uint GetMappedFileNameW(IntPtr h, IntPtr at, byte[] b, uint size) {
    foreach (Mem r in Of(h).Map) if (r.Base == at.ToInt64() && r.File != null) return (uint)Text(r.File, b);
    return 0;
  }
  public static bool QueryWorkingSetEx(IntPtr h, long[] q, int size) {
    for (int i = 0; i < size / 16; i++) q[2 * i + 1] = Of(h).Own.Contains(q[2 * i]) ? 1 : 0x8001;
    return true;
  }
  public static int NtQueryInformationThread(IntPtr h, int cls, byte[] b, int len, ref int got) { BitConverter.GetBytes(Threads[open[h.ToInt64()]]).CopyTo(b, 0); return 0; }
  public static int NtQueryInformationProcess(IntPtr h, int cls, byte[] b, int len, ref int got) {
    if (cls == 26) { BitConverter.GetBytes(Of(h).Peb32).CopyTo(b, 0); return 0; }
    if (cls != 0) return -1; Array.Clear(b, 0, len); BitConverter.GetBytes(Of(h).Peb).CopyTo(b, 8); return 0; }

  public static HashSet<long> Unlisted = new HashSet<long>(); public static List<int> ListAsked = new List<int>();
  public static bool EnumProcessModulesEx(IntPtr h, byte[] b, uint cb, ref uint need, uint filter) {
    int n = 0; ListAsked.Add(open[h.ToInt64()]);
    foreach (Mem r in Of(h).Map) if (r.Type == 0x1000000 && r.Base == r.Alloc && !Unlisted.Contains(r.Base)) { BitConverter.GetBytes(r.Base).CopyTo(b, n); n += 8; }
    need = (uint)n; return true;
  }
  public static bool GetProcessTimes(IntPtr h, ref long a, ref long b, ref long c, ref long d) { a = Of(h).Born; return a > 0; }
  static void U32(byte[] b, int at, long v) { BitConverter.GetBytes((uint)v).CopyTo(b, at); }
  static void U16(byte[] b, int at, int v) { BitConverter.GetBytes((ushort)v).CopyTo(b, at); }
  static void Section(byte[] b, int i, string name, int rva, int vsize, int raw, int rawsize, uint flags) {
    int s = 0x188 + 40 * i; Encoding.ASCII.GetBytes(name).CopyTo(b, s); U32(b, s + 8, vsize); U32(b, s + 12, rva); U32(b, s + 16, rawsize); U32(b, s + 20, raw); U32(b, s + 36, flags);
  }
  public const long Preferred = 0x180000000;
  // a small program file: two pages of code with two addresses in it (one across the page border),
  // an import table inside the code, data, one exported function (DoWork at 0x1100) and relocations
  public static byte[] Build(int stamp, bool dotnet, int salt) {
    byte[] b = new byte[0x2A00];
    b[0] = 0x4D; b[1] = 0x5A; U32(b, 0x3C, 0x80); U32(b, 0x80, 0x4550); U16(b, 0x84, 0x8664); U16(b, 0x86, 4); U32(b, 0x88, stamp); U16(b, 0x94, 0xF0);
    int o = 0x98; U16(b, o, 0x20B); U32(b, o + 16, 0x1100); BitConverter.GetBytes(Preferred).CopyTo(b, o + 24); U32(b, o + 56, 0x6000); U32(b, o + 60, 0x400); U32(b, o + 108, 16);
    int d = o + 112; U32(b, d, 0x4000); U32(b, d + 4, 0x100); U32(b, d + 40, 0x5000); U32(b, d + 44, 24); U32(b, d + 96, 0x2800); U32(b, d + 100, 0x20);
    if (dotnet) { U32(b, d + 112, 0x3000); U32(b, d + 116, 72); }
    Section(b, 0, ".text", 0x1000, 0x2000, 0x400, 0x2000, 0x60000020); Section(b, 1, ".data", 0x3000, 0x1000, 0x2400, 0x200, 0xC0000040);
    Section(b, 2, ".edata", 0x4000, 0x1000, 0x2600, 0x200, 0x40000040); Section(b, 3, ".reloc", 0x5000, 0x1000, 0x2800, 0x200, 0x42000040);
    for (int i = 0; i < 0x2000; i++) b[0x400 + i] = (byte)((i * 31 + (i >> 7) * 13 + salt) | 1);
    BitConverter.GetBytes(Preferred + 0x3000).CopyTo(b, 0x410); BitConverter.GetBytes(Preferred + 0x3008).CopyTo(b, 0x400 + 0xFFC);
    int e = 0x2600; U32(b, e + 20, 1); U32(b, e + 24, 1); U32(b, e + 28, 0x4040); U32(b, e + 32, 0x4044); U32(b, e + 36, 0x4048); U32(b, e + 0x40, 0x1100); U32(b, e + 0x44, 0x4050); Encoding.ASCII.GetBytes("DoWork").CopyTo(b, e + 0x50);
    int r = 0x2800; U32(b, r, 0x1000); U32(b, r + 4, 12); U16(b, r + 8, 0xA010); U16(b, r + 10, 0xAFFC); U32(b, r + 12, 0x2000); U32(b, r + 16, 12);
    return b;
  }
  public static byte[] Load(byte[] f, long at) {
    byte[] m = new byte[0x6000]; Array.Copy(f, m, 0x400); Array.Copy(f, 0x400, m, 0x1000, 0x2000); Array.Copy(f, 0x2400, m, 0x3000, 0x200); Array.Copy(f, 0x2600, m, 0x4000, 0x200); Array.Copy(f, 0x2800, m, 0x5000, 0x200);
    BitConverter.GetBytes(at).CopyTo(m, 0xB0); BitConverter.GetBytes(at + 0x3000).CopyTo(m, 0x1010); BitConverter.GetBytes(at + 0x3008).CopyTo(m, 0x1FFC);
    for (int i = 0; i < 0x20; i++) m[0x2800 + i] = 0xEE;                    // the import table, filled in
    return m;
  }
}
'@
$api = [FakeMemory]
$X = 0x20; $RWX = 0x40; $R = 0x02; $RW = 0x04; $Private = 0x20000; $Image = 0x1000000
$dev = '\Device\HarddiskVolume3'; $root = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'afa-pm-' + [guid]::NewGuid().ToString('N')); [void][System.IO.Directory]::CreateDirectory($root)
$map = @{ $dev = $root }
function Test-LocalPath([string]$p) { return $p.StartsWith($root) }        # stands in for a drive letter
$script:threadsOf = @{}
function Get-ThreadIds([int]$id) { return @($script:threadsOf[$id] | Where-Object { $null -ne $_ }) }
function Save-File([string]$name, [byte[]]$bytes) { [System.IO.File]::WriteAllBytes("$root\$name", $bytes) }
function Add-Mem($p, [int64]$base, [int]$size, [int]$protect, [int]$type, [byte[]]$data = $null, [string]$file = $null, [int64]$alloc = 0) {
  $r = New-Object Mem; $r.Base = $base; $r.Size = $size; $r.Protect = $protect; $r.Type = $type; $r.Alloc = $(if ($alloc) { $alloc } else { $base })
  if ($file) { $r.File = $file }; if ($data) { $r.Data = $data }; $p.Map.Add($r); $p.Map.Sort([Comparison[Mem]] { param($a, $b) $a.Base.CompareTo($b.Base) })
}
# a loaded program file: header, code, data, the rest; $own names the pages this process no longer shares
function Add-Image($p, [string]$name, [int64]$base, [byte[]]$mem, [int64[]]$own = @(), [int]$dataProtect = $RW) {
  $at = 0
  foreach ($part in @(0x1000, $R), @(0x2000, $X), @(0x1000, $dataProtect), @(0x2000, $R)) {
    $d = New-Object byte[] $part[0]; [Array]::Copy($mem, $at, $d, 0, $part[0])
    Add-Mem $p ($base + $at) $part[0] $part[1] $Image $d $(if ($at) { $null } else { "$dev\$name" }) $base; $at += $part[0]
  }
  foreach ($o in $own) { [void]$p.Own.Add($base + $o) }
}
$live = @{ processes = @() }
function New-Prog([int]$id, [string]$name, [int64]$mainBase, $odd = @(), [int]$exec = 0) {
  $p = New-Object Prog; $p.Path = "$root\$name"; [FakeMemory]::Procs[$id] = $p
  $block = New-Object byte[] 0x100; [BitConverter]::GetBytes($mainBase).CopyTo($block, 0x10); Add-Mem $p 0x20000 0x1000 $RW $Private $block
  $live.processes += @{ pid = $id; name = $name; path = $p.Path; created = '2026-05-02T09:00:00Z'; exec_regions = $exec; odd_threads = @($odd) }
  return $p
}
$app = [FakeMemory]::Build(100, $false, 5); $lib = [FakeMemory]::Build(200, $false, 9); $net = [FakeMemory]::Build(300, $true, 3)
Save-File 'app.exe' $app; Save-File 'lib.dll' $lib; Save-File 'net.exe' $net; Save-File 'hook.dll' $lib; Save-File 'renamed.exe' $app
$A = [int64]0x140000000; $L = [int64]0x7FF900000000; $H = [int64]0x7FF900100000

# 10: loaded, moved, imports filled in, every page its own: nothing to say
$p = New-Prog 10 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)) @(0x0, 0x1000, 0x2000); Add-Image $p 'lib.dll' $L ([FakeMemory]::Load($lib, $L)) @(0x1000, 0x2000)
# 11: DoWork starts with a jump into another program file
$p = New-Prog 11 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); $m = [FakeMemory]::Load($lib, $L)
$m[0x1100] = 0xE9; [BitConverter]::GetBytes([int]($H + 0x1200 - ($L + 0x1105))).CopyTo($m, 0x1101); Add-Image $p 'lib.dll' $L $m @(0x1000); Add-Image $p 'hook.dll' $H ([FakeMemory]::Load($lib, $H))
# 12: a thousand bytes replaced, across two pages, and a thread that starts there
$p = New-Prog 12 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); $m = [FakeMemory]::Load($lib, $L)
for ($i = 0; $i -lt 1000; $i++) { $m[0x1E00 + $i] = 0x90 }; Add-Image $p 'lib.dll' $L $m @(0x1000, 0x2000); $threadsOf[12] = @(1, 2); [FakeMemory]::Threads[1] = $L + 0x1E10; [FakeMemory]::Threads[2] = $A + 0x1100
# 13: hollowed: its own program file is not where the process starts
$p = New-Prog 13 'app.exe' 0x400000; Add-Mem $p 0x400000 0x6000 $RWX $Private ([FakeMemory]::Load($lib, 0x400000)); Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A))
# 14: the file on disk is not the one that was loaded, though Windows shares every page of it
$p = New-Prog 14 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($lib, $A))
# 15: memory no file explains, and threads that start in it
$bare = [FakeMemory]::Load($lib, 0x600000); $bare[0] = 0; $bare[1] = 0
$stub = New-Object byte[] 0x1000; ([byte[]]@(0x4C, 0x8D, 0x15, 0xF9, 0xFF, 0xFF, 0xFF, 0xFF, 0x25, 3, 0, 0, 0)).CopyTo($stub, 0); [BitConverter]::GetBytes([int64]($L + 0x1100)).CopyTo($stub, 0x10)
([byte[]]@(0x90, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0, 0, 0)).CopyTo($stub, 0x100)
$odd = @(@{ tid = 5; start = '0x700000'; region = '0x700000' }, @{ tid = 6; start = '0x700100'; region = '0x700000' }, @{ tid = 7; start = '0x990000'; region = '0x990000' }, @{ tid = 8; start = '0x800000'; region = '0x800000' })
$p = New-Prog 15 'app.exe' $A $odd 5; Add-Mem $p 0x500000 0x6000 $X $Private ([FakeMemory]::Load($lib, 0x500000)); Add-Mem $p 0x600000 0x6000 $X $Private $bare; Add-Mem $p 0x700000 0x1000 $RWX $Private $stub
Add-Mem $p 0x800000 0x1000 $RWX $Private; Add-Mem $p 0x900000 0x1000 ($X -bor 0x100) $Private $stub; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); Add-Image $p 'lib.dll' $L ([FakeMemory]::Load($lib, $L))
# 16: .NET: Windows rewrites the header. 17: refuses. 18: LSASS, which should not even be in the list. 19: number given out again. 20: data that can be run
$p = New-Prog 16 'net.exe' $A; $m = [FakeMemory]::Load($net, $A); $m[0xA8] = 0x77; Add-Image $p 'net.exe' $A $m @(0x0)
$p = New-Prog 17 'app.exe' $A; $p.Protected = $true
$p = New-Prog 18 'x\System32\lsass.exe' $A
$p = New-Prog 21 'x\System32\LsaIso.exe' $A; $p = New-Prog 22 'Public\lsaiso.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A))
[FakeMemory]::Procs[10].Born = ([DateTime]::Parse('2026-05-02T09:00:01Z').ToFileTimeUtc())
$p = New-Prog 23 'app.exe' $A; $p.Path = "$root\renamed.exe"; $p.Born = ([DateTime]::Parse('2026-05-02T09:00:00Z').ToFileTimeUtc()); Add-Image $p 'renamed.exe' $A ([FakeMemory]::Load($app, $A))
$p = New-Prog 19 'app.exe' $A; $p.Path = "$root\other.exe"
$p = New-Prog 20 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)) @() $RWX; Add-Image $p 'missing.dll' $L ([FakeMemory]::Load($lib, $L))

$script:failed = 0
function Check([string]$name, [scriptblock]$test) {
  try { $r = & $test; if ($r -eq $true) { Write-Output "ok $name" } else { $script:failed++; Write-Output "FAIL ${name}: got $r" } }
  catch { $script:failed++; Write-Output "FAIL ${name}: $($_.Exception.Message) $($_.ScriptStackTrace)" }
}
$out = Read-ProcessMemoryTier $api $live 600 $map 'C:\Windows\System32\lsass.exe'
$json = ConvertTo-Json -InputObject $out -Depth 8
if ($OutFile) { [System.IO.File]::WriteAllText($OutFile, $json.Replace(($root -replace '\\', '\\'), 'C:\\Tools')) }
function Row([int]$id) { @($out.processes | Where-Object { $_.pid -eq $id })[0] }
function Show($x) { ConvertTo-Json -InputObject $x -Depth 8 -Compress }

Check 'only the rights to ask and to read' {
  $rights = (@([FakeMemory]::Asked | ForEach-Object { ($_ -split ' ')[0] + ' ' + ($_ -split ' ')[2] } | Sort-Object -Unique) -join ',')
  if ($rights -eq 'process 0x1000,process 0x410,thread 0x40') { $true } else { $rights }
}
Check 'LSASS is never opened for reading and not one byte of it is read' {
  @([FakeMemory]::Asked | Where-Object { $_ -like 'process 18 *' -and $_ -ne 'process 18 0x1000' }).Count -eq 0 -and @([FakeMemory]::Reads | Where-Object { $_[0] -eq 18 }).Count -eq 0 -and
  @($out.not_read | Where-Object { $_.pid -in 18, 21 -and $_.state -eq 'skipped' }).Count -eq 2 -and @([FakeMemory]::Reads | Where-Object { $_[0] -eq 21 }).Count -eq 0 -and
  @([FakeMemory]::Asked | Where-Object { $_ -like 'process 21 *' -and $_ -ne 'process 21 0x1000' }).Count -eq 0
}
Check 'every handle is closed' { [FakeMemory]::Opened -eq [FakeMemory]::Closed }
Check 'nothing failed on the way' { $f = @($out.not_read | Where-Object { $_.state -eq 'failed' }); if ($f.Count) { Show $f } else { $true } }
Check 'a file that was moved and had its imports filled in is the same file' { $x = Row 10; if (-not $x.changed.Count -and $x.complete -and $x.files_compared -eq 2 -and $x.main.state -eq 'its own file') { $true } else { Show $x } }
Check 'a patched function is named, with where it goes' {
  $x = Row 11; $c = @($x.changed)[0]
  if ($x.changed.Count -eq 1 -and $c.path -like '*lib.dll' -and $c.header -eq 'same' -and $c.changes -eq 1 -and $c.longest -le 5 -and $c.runs[0].function -like 'DoWork*' -and $c.runs[0].jumps_to_file -like '*hook.dll' -and -not $c.threads.Count) { $true } else { Show $x }
}
Check 'replaced code is one change across two pages, with the thread that starts in it' {
  $x = Row 12; $c = @($x.changed)[0]
  if ($x.changed.Count -eq 1 -and $c.longest -ge 990 -and $c.longest -le 1000 -and $c.pages_changed -eq 2 -and $c.threads.Count -eq 1 -and $c.threads[0].tid -eq 1 -and $c.threads[0].changed -gt 480) { $true } else { Show $x }
}
Check 'a process whose own file is not where it starts' { $x = Row 13; if ($x.main.state -eq 'not a program file' -and $x.main.starts_like -eq 'program file' -and $x.main.address -eq '0x400000') { $true } else { Show $x } }
Check 'another file than the one on disk, though every page is shared' {
  $x = Row 14; $c = @($x.changed)[0]
  if ($c.main -and $c.header -eq 'differs' -and $c.header_differs -contains 'build stamp' -and $c.pages_changed -ge 1) { $true } else { Show $x }
}
Check 'what memory no file explains starts like' {
  $x = Row 15; $by = @{}; foreach ($g in $x.regions) { $by[$g.base] = $g }
  if ($by['0x500000'].starts_like -eq 'program file' -and $by['0x600000'].starts_like -eq 'program file, first mark erased' -and $by['0x700000'].starts_like -eq 'other' -and $by['0x800000'].starts_like -eq 'zeros' -and
      $by['0x700000'].sha256.Length -eq 64 -and $x.regions_total -eq 5) { $true } else { Show $x }
}
Check 'what the code at a thread start looks like' {
  $s = @{}; foreach ($t in (Row 15).thread_starts) { $s[$t.tid] = $t }
  if ($s[5].looks -eq 'a jump' -and $s[5].jumps_to_file -like '*lib.dll' -and -not $s[5].reads_process_block -and $s[6].looks -eq 'code' -and $s[6].reads_process_block -and $s[7].state -eq 'freed since' -and $s[8].looks -eq 'zeros') { $true } else { Show (Row 15).thread_starts }
}
Check 'a guard page is never touched' { @([FakeMemory]::Reads | Where-Object { $_[0] -eq 15 -and $_[1] -lt 0x901000 -and $_[1] + $_[2] -gt 0x900000 }).Count -eq 0 }
Check 'a .NET header is not a change' { $x = Row 16; if (-not $x.changed.Count) { $true } else { Show $x } }
Check 'a refusal and a number given out again are named' { @($out.not_read | Where-Object { $_.pid -eq 17 })[0].state -eq 'denied' -and @($out.not_read | Where-Object { $_.pid -eq 19 })[0].state -eq 'gone' }
Check 'data that can be run, and a file that could not be compared' {
  $x = Row 20; if ($x.changed[0].runnable_data[0].section -eq '.data' -and @($out.files_not_compared)[0].path -like '*missing.dll' -and @($out.files_not_compared)[0].pids[0] -eq 20) { $true } else { Show $x }
}
Check 'an address too large for its place is not judged' {
  $f = @{ path = 'x'; pe = @{ base = [int64]0x400000; size = [int64]0x6000; sections = @() }; relocs = @{}; reloc_bytes = [BitConverter]::GetBytes([uint16]0x3010) }
  $f.relocs[[int64]0x1000] = @(0, 1); $there = New-Object byte[] 4096; $there[0x10] = 7; $there[0x13] = 9; $there[0x14] = 5
  $high = Get-ExpectedPage $f $null 0x1000 0x15000000000 $there; $low = Get-ExpectedPage $f $null 0x1000 0x500000 $there
  $high[0x10] -eq 7 -and $high[0x13] -eq 9 -and $high[0x14] -eq 0 -and $low[0x12] -eq 0x10
}
Check 'few bytes are read, and all of them are counted' {
  $n = [int64]0; foreach ($r in [FakeMemory]::Reads) { $n += $r[2] }
  $out.totals.file_lists_asked -gt 5 -and $out.totals.reads -eq [FakeMemory]::Reads.Count -and $out.totals.bytes_read -eq $n
}
Check 'no memory content is in the result' {
  $keys = @([regex]::Matches($json, '"(\w+)":') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
  $long = @([regex]::Matches($json, '"[0-9a-fA-F]{17,}"') | Where-Object { $_.Value.Length -ne 66 })
  if (-not $long.Count -and -not @($keys | Where-Object { $_ -match 'content|data$|dump|hex|text' -and $_ -ne 'runnable_data' }).Count) { $true } else { $keys -join ',' }
}
Check 'refused reads are never a quiet result' {
  [FakeMemory]::RefuseReads = $true; $no = Read-ProcessMemoryTier $api @{ processes = @($live.processes[0], $live.processes[5]) } 600 $map 'C:\x'; [FakeMemory]::RefuseReads = $false
  if ($no.totals.reads_refused -gt 0 -and -not $no.complete -and @($no.processes)[0].main.state -eq 'not read' -and @($no.processes)[0].reads_refused -gt 0) { $true } else { Show $no }
}
Check 'only LsaIso itself is left alone, not a namesake elsewhere' { (Row 22).main.state -eq 'another file' }
Check 'a program renamed while it ran is the same process, by when it started' { $x = Row 23; if ($x -and $x.path -like '*renamed.exe' -and $x.main.state -eq 'its own file' -and -not $x.changed.Count) { $true } else { Show @($out.not_read) } }
# a second host: what hides, and what is hostile
[FakeMemory]::Procs.Clear(); $live.processes = @(); $live.not_read = @(@{ pid = 5; name = 'csrss.exe'; path = ''; state = 'denied'; detail = 'Access is denied' })
$p = New-Prog 30 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); $whole = [FakeMemory]::Load($lib, 0x500000)      # loaded by hand, its header in a page of its own
$head = New-Object byte[] 0x1000; [Array]::Copy($whole, $head, 0x1000); $code = New-Object byte[] 0x2000; [Array]::Copy($whole, 0x1000, $code, 0, 0x2000); Add-Mem $p 0x500000 0x1000 $R $Private $head; Add-Mem $p 0x501000 0x2000 $X $Private $code $null 0x500000
$p = New-Prog 31 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); Add-Image $p 'lib.dll' $L ([FakeMemory]::Load($lib, $L)); foreach ($g in $p.Map) { if ($g.Base -eq $L + 0x1000) { $g.Protect = 0x101 } }
$p = New-Prog 32 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); $m = [FakeMemory]::Load($lib, $L); for ($i = 0; $i -lt 1000; $i++) { $m[0x1100 + $i] = 0x90 }; Add-Image $p 'lib.dll' $L $m      # other content mapped under the name: every page shared
$jump = New-Object byte[] 0x1000; ([byte[]]@(0xFF, 0x25)).CopyTo($jump, 0); [BitConverter]::GetBytes([int](0x710000 - 0x700006)).CopyTo($jump, 2); ([byte[]]@(0xFF, 0x25)).CopyTo($jump, 0x20); [BitConverter]::GetBytes([int](0x80 - 0x26)).CopyTo($jump, 0x22); [BitConverter]::GetBytes([int64]0x4141414141414141).CopyTo($jump, 0x80)
$p = New-Prog 33 'app.exe' $A @(@{ tid = 1; start = '0x700000'; region = '0x700000' }, @{ tid = 2; start = '0x700020'; region = '0x700000' }) 1; Add-Mem $p 0x700000 0x1000 $RWX $Private $jump; Add-Mem $p 0x710000 0x1000 ($RW -bor 0x100) $Private $stub; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A))
$p = New-Prog 34 'app.exe' $A; $p.Peb32 = 0x30000; $narrow = New-Object byte[] 0x100; [BitConverter]::GetBytes([int]0x400000).CopyTo($narrow, 8); Add-Mem $p 0x30000 0x1000 $RW $Private $narrow; Add-Mem $p 0x400000 0x6000 $RWX $Private $whole; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A))
$p = New-Prog 35 'net.exe' $A; $m = [FakeMemory]::Load($net, $A); $m[0x88] = 0x55; Add-Image $p 'net.exe' $A $m
$p = New-Prog 36 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); foreach ($g in $p.Map) { if ($g.Base -eq $A) { $g.File = $null } }
$big = New-Prog 37 'app.exe' $A; Add-Image $big 'app.exe' $A ([FakeMemory]::Load($app, $A)); for ($i = 0; $i -lt 210; $i++) { Add-Mem $big (0x1000000 + 0x10000 * $i) 0x1000 $X $Private $stub }; Add-Mem $big 0x3000000 0x6000 $RWX $Private $whole
[FakeMemory]::Reads.Clear(); $out = Read-ProcessMemoryTier $api $live 600 $map 'C:\Windows\System32\lsass.exe'
if ($OutFile) { [System.IO.File]::WriteAllText("$OutFile.2", (ConvertTo-Json -InputObject $out -Depth 8).Replace(($root -replace '\\', '\\'), 'C:\\Tools')) }
Check 'a program loaded by hand, its header in a page of its own' { $g = @((Row 30).regions)[0]; if ($g.starts_like -eq 'program file' -and $g.header_at -eq '0x500000') { $true } else { Show (Row 30) } }
Check 'code that cannot be read is said, never passed over' { $x = Row 31; if ($x.changed[0].unreadable -ge 2 -and -not $x.complete) { $true } else { Show $x } }
Check 'the page where a file starts is compared though it is shared' { $x = Row 32; if ($x.changed[0].path -like '*lib.dll' -and $x.changed[0].longest -ge 990) { $true } else { Show $x } }
Check 'a jump through a guard page is not followed, and a value that is no address is not kept' {
  $s = @((Row 33).thread_starts); if (@([FakeMemory]::Reads | Where-Object { $_[0] -eq 33 -and $_[1] -ge 0x710000 -and $_[1] -lt 0x711000 }).Count -eq 0 -and -not $s[0].jumps_to -and -not $s[1].jumps_to -and (Show $out) -notmatch '4141') { $true } else { Show $s }
}
Check 'a 32-bit process is judged by its own 32-bit block' { $x = Row 34; if ($x.main.state -eq 'not a program file' -and $x.main.starts_like -eq 'program file') { $true } else { Show $x } }
Check 'a .NET file with another build stamp is another file' { $x = Row 35; if ($x.changed[0].header -eq 'differs' -and $x.changed[0].header_differs -contains 'build stamp') { $true } else { Show $x } }
Check 'a program whose file has no name' { if ((Row 36).main.state -eq 'a file with no name' -and -not (Row 36).complete) { $true } else { Show (Row 36) } }
Check 'every region is looked at, the largest first' { $x = Row 37; if ($x.regions_total -eq 211 -and $x.regions_looked_at -eq 211 -and @($x.regions | Where-Object { $_.starts_like -eq 'program file' }).Count -eq 1 -and $x.regions.Count -le 21) { $true } else { "$($x.regions_total) $($x.regions_looked_at)" } }
Check 'what the live tier was refused stays named here' { $out.processes_listed -eq 9 -and @($out.not_read | Where-Object { $_.pid -eq 5 -and $_.state -eq 'denied' }).Count -eq 1 }
Check 'a process that ends during the read, or a refused read, has closed nothing' {
  [FakeMemory]::RefuseReads = $true; $s = Read-ProcessMemoryTier $api @{ processes = @($live.processes | Where-Object { $_.pid -eq 32 }) } 600 $map 'C:\x'; [FakeMemory]::RefuseReads = $false
  if (-not @($s.processes)[0].changed.Count -and -not @($s.processes)[0].complete) { $true } else { Show $s }
}
Check 'a relocation table made to stall is given up on' {
  $bad = [byte[]]$lib.Clone(); [BitConverter]::GetBytes([uint32]0x7FFFFFF0).CopyTo($bad, 0x98 + 112 + 44); Save-File 'lib.dll' $bad
  $s = Read-ProcessMemoryTier $api @{ processes = @($live.processes | Where-Object { $_.pid -eq 32 }) } 600 $map 'C:\x'; Save-File 'lib.dll' $lib
  @($s.files_not_compared).Count + @($s.processes | Where-Object { -not $_.complete }).Count -ge 1 -and $s.seconds -lt 5
}
$live.not_read = @()
Check 'a budget that runs out names what was not reached' {
  $s = Read-ProcessMemoryTier $api $live -1 $map 'C:\x'; -not $s.complete -and $s.processes_read -eq 0 -and @($s.not_read | Where-Object { $_.state -eq 'time' }).Count -eq $live.processes.Count
}
Check 'a damaged file on disk ends nothing' {
  $p = New-Prog 38 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); Add-Image $p 'lib.dll' $L ([FakeMemory]::Load($lib, $L)) @(0x1000)
  $bad = [byte[]]$lib.Clone(); [BitConverter]::GetBytes([uint32]3).CopyTo($bad, 0x2804)
  Save-File 'lib.dll' $bad; $s = Read-ProcessMemoryTier $api @{ processes = @($live.processes[-1]) } 600 $map 'C:\x'; Save-File 'lib.dll' $lib
  if ($s.processes_read -eq 1 -and -not @($s.processes)[0].complete -and -not @($s.processes)[0].changed.Count) { $true } else { Show $s }
}
# LSASS: code pages and file headers only, never a data page
[FakeMemory]::Procs.Clear(); [FakeMemory]::Threads.Clear(); [FakeMemory]::Asked.Clear(); [FakeMemory]::Reads.Clear(); $live.processes = @()
$lsass = "$root\lsass.exe"; Save-File 'lsass.exe' $app
$both = [byte[]]$lib.Clone(); [BitConverter]::GetBytes([uint32]3758096416).CopyTo($both, 0x188 + 36); Save-File 'both.dll' $both       # a section that is code and data in one
$p = New-Prog 700 'lsass.exe' $A; $live.processes = @(); Add-Image $p 'lsass.exe' $A ([FakeMemory]::Load($app, $A)) @(0x1000)
$m = [FakeMemory]::Load($lib, $L); for ($i = 0; $i -lt 1000; $i++) { $m[0x1E00 + $i] = 0x90 }; Add-Image $p 'lib.dll' $L $m @(0x1000, 0x2000, 0x3000)
$m = [FakeMemory]::Load($lib, $H); $m[0x1100] = 0xFF; $m[0x1101] = 0x25; [BitConverter]::GetBytes([int](0x3000 - 0x1106)).CopyTo($m, 0x1102); Add-Image $p 'hook.dll' $H $m @(0x1000)      # a jump whose target stands in data
Add-Image $p 'both.dll' ($H + 0x100000) ([FakeMemory]::Load($both, $H + 0x100000)) @(0x1000, 0x2000)
Add-Mem $p 0x500000 0x6000 $X $Private $whole; Add-Mem $p 0x800000 0x1000 $RW $Private $stub; Add-Mem $p 0x801000 0x1000 $RWX $Private $stub $null 0x800000; Add-Mem $p 0x900000 0x1000 $R $Private $whole
$threadsOf[700] = @(1, 2, 3); [FakeMemory]::Threads[1] = $L + 0x1E10; [FakeMemory]::Threads[2] = 0x801100; [FakeMemory]::Threads[3] = $A + 0x1100
$live.lsass = @{ pid = 700 }; $live.not_read = @(@{ pid = 700; name = 'lsass.exe'; path = $lsass; state = 'skipped'; detail = 'left to the other script' })
$out = Read-ProcessMemoryTier $api $live 600 $map $lsass
if ($OutFile) { [System.IO.File]::WriteAllText("$OutFile.3", (ConvertTo-Json -InputObject $out -Depth 8).Replace(($root -replace '\\', '\\'), 'C:\\Windows\\System32')) }
Check 'LSASS is read, and not one byte of it from a data page' {
  $bad = @([FakeMemory]::Reads | Where-Object { $r = $_; $g = @([FakeMemory]::Procs[700].Map | Where-Object { $r[1] -ge $_.Base -and $r[1] -lt $_.Base + $_.Size })[0]
    -not $g -or $r[1] + $r[2] -gt $g.Base + $g.Size -or -not (($g.Protect -band 0xF0) -or ($g.Type -eq $Image -and $r[1] -ge $g.Alloc -and $r[1] + $r[2] -le $g.Alloc + 0x1000)) })
  if ([FakeMemory]::Reads.Count -gt 5 -and -not $bad.Count) { $true } else { "$($bad.Count) of $([FakeMemory]::Reads.Count): $(Show $out)" }
}
Check 'a caller that asks for a data page of LSASS gets nothing, and no read is made' {
  $c = @{ api = $api; handle = $api::OpenProcess(0x410, $false, 700); info = (New-Object byte[] 48); stats = @{ left_alone = 0; reads = 0; bytes = 0; failed = 0 }; code_only = $true; withheld = 0 }
  $n = [FakeMemory]::Reads.Count; $got = @((0x800000, 16), (0x900000, 64), (($L + 0x3000), 8), (0x20010, 8), (($L + 0x4000), 0x100), (0x800FF8, 16), (($L + 0x2FF8), 16) | ForEach-Object { , (Read-Memory $c $_[0] $_[1]) } | Where-Object { $null -ne $_ })
  $none = [FakeMemory]::Reads.Count -eq $n -and $c.withheld -eq 7; $code = Read-Memory $c ($L + 0x1000) 16; [void]$api::CloseHandle($c.handle)
  if ($none -and -not $got.Count -and $code.Length -eq 16) { $true } else { "$($c.withheld) withheld, $($got.Count) read" }
}
Check 'in LSASS replaced code, a program in memory and a thread outside every file are seen' {
  $x = Row 700; $c = @($x.changed | Where-Object { $_.path -like '*lib.dll' })[0]; $t = @($x.thread_starts)[0]
  if ($x.code_only -and $x.main.state -eq 'its own file' -and $c.longest -ge 990 -and $c.threads[0].tid -eq 1 -and @($x.thread_starts).Count -eq 1 -and $t.tid -eq 2 -and $t.reads_process_block -and
      @($x.regions | Where-Object { $_.starts_like -eq 'program file' -and -not $_.sha256 }).Count -eq 1 -and $x.reads_withheld -gt 0) { $true } else { Show $x }
}
Check 'a file whose code and data are one section is named, not read' {
  $b = $H + 0x100000; $x = @((Row 700).left_out)[0]
  if (-not (Row 700).complete -and $x.path -like '*both.dll' -and $x.why -like '*code and data in one*' -and -not @([FakeMemory]::Reads | Where-Object { $_[1] -ge $b + 0x1000 -and $_[1] -lt $b + 0x6000 }).Count) { $true } else { Show (Row 700) }
}
Check 'LSASS is known by its number when its file was renamed, and then read under the same rule' {
  $p = [FakeMemory]::Procs[700]; $p.Path = "$root\x\System32\lsass.exe.old"; $live.not_read[0].path = $p.Path; [FakeMemory]::Reads.Clear()
  $s = Read-ProcessMemoryTier $api $live 600 $map $lsass $false 700; $n = [FakeMemory]::Reads.Count
  $bad = @([FakeMemory]::Reads | Where-Object { $_[1] -eq 0x20010 -or $_[1] -ge $L + 0x3000 -and $_[1] -lt $L + 0x6000 }).Count
  $off = Read-ProcessMemoryTier $api @{ processes = @(@{ pid = 700; name = 'lsass.exe'; path = $p.Path }); lsass = @{ pid = 0 } } 600 $map $lsass $true 700
  $unsure = Read-ProcessMemoryTier $api @{ processes = @(@{ pid = 700; name = 'lsass.exe'; path = $p.Path }); lsass = @{ pid = 0 } } 600 $map $lsass $false 0
  $p.Path = $lsass; $live.not_read[0].path = $lsass
  if (@($s.processes)[0].code_only -and $n -gt 5 -and -not $bad -and @($off.not_read)[0].state -eq 'skipped' -and @($unsure.not_read)[0].state -eq 'skipped' -and [FakeMemory]::Reads.Count -eq $n) { $true } else { (Show $s) + (Show $off) + (Show $unsure) }
}
Check 'a page that stops being code while it is read is wiped and counted' {
  $c = @{ api = $api; handle = $api::OpenProcess(0x410, $false, 700); info = (New-Object byte[] 48); stats = @{ left_alone = 0; reads = 0; bytes = 0; failed = 0 }; code_only = $true; withheld = 0 }
  [FakeMemory]::FlipAt = $L + 0x1000; $got = Read-Memory $c ($L + 0x1000) 16; [FakeMemory]::FlipAt = 0; [void]$api::CloseHandle($c.handle)
  foreach ($g in [FakeMemory]::Procs[700].Map) { if ($g.Base -eq $L + 0x1000) { $g.Protect = $X } }
  if ($null -eq $got -and $c.withheld -eq 1 -and $c.stats.reads -eq 1) { $true } else { "$($c.withheld)" }
}
Check 'code in LSASS that cannot run, or can be written, is said and not read' {
  $r = @(foreach ($how in $RW, $RWX) {
    foreach ($g in [FakeMemory]::Procs[700].Map) { if ($g.Base -eq $L + 0x1000) { $g.Protect = $how } }; [FakeMemory]::Reads.Clear()
    $s = Read-ProcessMemoryTier $api $live 600 $map $lsass; $o = @(@($s.processes)[0].changed | Where-Object { $_.path -like '*lib.dll' })[0]
    @($o.odd_protection).Count -eq 1 -and -not @([FakeMemory]::Reads | Where-Object { $_[1] -ge $L + 0x1000 -and $_[1] -lt $L + 0x3000 }).Count -and -not @($s.processes)[0].complete
  }); foreach ($g in [FakeMemory]::Procs[700].Map) { if ($g.Base -eq $L + 0x1000) { $g.Protect = $X } }
  if ($r.Count -eq 2 -and $r[0] -and $r[1]) { $true } else { "$r" }
}
Check 'LSASS comes last, and a thread that could not be asked about leaves it in part' {
  $p = New-Prog 701 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); [FakeMemory]::Reads.Clear(); $threadsOf[700] = @(1, 2, 3, 99)
  $s = Read-ProcessMemoryTier $api $live 600 $map $lsass; $live.processes = @(); $threadsOf[700] = @(1, 2, 3)
  if ([FakeMemory]::Reads[0][0] -eq 701 -and [FakeMemory]::Reads[[FakeMemory]::Reads.Count - 1][0] -eq 700 -and @($s.processes)[1].threads_unread -eq 1 -and -not @($s.processes)[1].complete) { $true } else { Show $s }
}
Check 'the process list of loaded files is compared, and LSASS is never asked for its own' {
  $p = New-Prog 702 'app.exe' $A; Add-Image $p 'app.exe' $A ([FakeMemory]::Load($app, $A)); Add-Image $p 'lib.dll' $L ([FakeMemory]::Load($lib, $L)); [void][FakeMemory]::Unlisted.Add($L); [FakeMemory]::ListAsked.Clear()
  $s = Read-ProcessMemoryTier $api $live 600 $map $lsass; $live.processes = @(); [FakeMemory]::Unlisted.Clear(); $x = @($s.processes | Where-Object { $_.pid -eq 702 })[0]
  if ($x.list_read -and @($x.files_unlisted).Count -eq 1 -and $x.files_unlisted[0].path -like '*lib.dll' -and $x.files_unlisted[0].runnable -and -not [FakeMemory]::ListAsked.Contains(700) -and [FakeMemory]::ListAsked.Contains(702)) { $true } else { Show $s }
}
Check 'only the rights to ask and to read, for LSASS as well' {
  $rights = (@([FakeMemory]::Asked | ForEach-Object { ($_ -split ' ')[0] + ' ' + ($_ -split ' ')[2] } | Sort-Object -Unique) -join ','); if ($rights -eq 'process 0x1000,process 0x410,thread 0x40') { $true } else { $rights }
}
Check 'LSASS can be left out, and one with another path always is' {
  [FakeMemory]::Reads.Clear(); $a = Read-ProcessMemoryTier $api $live 600 $map $lsass $true; $b = Read-ProcessMemoryTier $api $live 600 $map 'C:\Windows\System32\lsass.exe'
  if (-not [FakeMemory]::Reads.Count -and $a.processes_read -eq 0 -and $b.processes_read -eq 0 -and @($a.not_read)[0].state -eq 'skipped' -and @($b.not_read)[0].state -eq 'skipped') { $true } else { (Show $a) + (Show $b) }
}
Check 'a protected LSASS refuses, and that is recorded' {
  [FakeMemory]::Procs[700].Protected = $true; $s = Read-ProcessMemoryTier $api $live 600 $map $lsass; [FakeMemory]::Procs[700].Protected = $false
  if ($s.processes_read -eq 0 -and @($s.not_read).Count -eq 1 -and @($s.not_read)[0].state -eq 'denied') { $true } else { Show $s }
}
foreach ($f in [System.IO.Directory]::GetFiles($root) + [System.IO.Directory]::GetFiles([System.IO.Path]::GetTempPath(), "$([System.IO.Path]::GetFileName($root))*")) { [System.IO.File]::Delete($f) }; [System.IO.Directory]::Delete($root)
if ($script:failed) { exit 1 } else { exit 0 }
