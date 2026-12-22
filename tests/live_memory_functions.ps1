# Unit checks for the live memory tier (collector/AfaLiveMemory.ps1) against a stand-in for
# Windows: a C# class with the same static methods that serves made-up processes and records
# every access right it was asked for. Runs under Windows PowerShell 5.1 and PowerShell 7, on
# any system. Called by tests/test_live_memory.py. (Add-Type is fine here; the collector never uses it.)
#
# Output: one line per check ("ok <name>" or "FAIL <name>: <why>"); exit code 1 on failure.
param([string]$Script = (Join-Path $PSScriptRoot '../collector/AfaLiveMemory.ps1'), [string]$OutFile = '')

$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Script), [ref]$tokens, [ref]$errors)
if ($errors.Count) { Write-Output "FAIL parse: $($errors[0].Message)"; exit 1 }
foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { . ([scriptblock]::Create($fn.Extent.Text)) }
$marshal = [System.Runtime.InteropServices.Marshal]; [void]$marshal::GetLastWin32Error()

Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Reflection; using System.Runtime.InteropServices; using System.Text;
public class Region { public long Base, Alloc, Size; public int AllocProtect, State, Protect, Type; public string File; }
public class Proc { public string Path; public bool Protected; public List<Region> Map = new List<Region>(); }
public static class FakeWindows {
  public static Dictionary<int, Proc> Procs = new Dictionary<int, Proc>();
  public static Dictionary<int, long> Threads = new Dictionary<int, long>();
  public static List<string> Asked = new List<string>();
  public static List<long[]> Handles = new List<long[]>();   // object, pid, handle, access
  public static int Lsass = 0, Closed = 0, Opened = 0; public static bool HideObjects = false;
  static Dictionary<long, int> open = new Dictionary<long, int>();
  static long next = 0x100;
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
  public static IntPtr VirtualQueryEx(IntPtr h, IntPtr at, byte[] b, IntPtr size) {
    long a = at.ToInt64(); long prev = 0;
    foreach (Region r in Procs[open[h.ToInt64()]].Map) {
      if (a < r.Base) { Write(b, prev, 0, 0, r.Base - prev, 0x10000, 1, 0); return new IntPtr(48); }   // free space
      if (a < r.Base + r.Size) { Write(b, r.Base, r.Alloc, r.AllocProtect, r.Size, r.State, r.Protect, r.Type); return new IntPtr(48); }
      prev = r.Base + r.Size;
    }
    Fail(87); return IntPtr.Zero;
  }
  static void Write(byte[] b, long bas, long alloc, int ap, long size, int state, int protect, int type) {
    Array.Clear(b, 0, 48);
    BitConverter.GetBytes(bas).CopyTo(b, 0); BitConverter.GetBytes(alloc).CopyTo(b, 8); BitConverter.GetBytes(ap).CopyTo(b, 16);
    BitConverter.GetBytes(size).CopyTo(b, 24); BitConverter.GetBytes(state).CopyTo(b, 32); BitConverter.GetBytes(protect).CopyTo(b, 36); BitConverter.GetBytes(type).CopyTo(b, 40);
  }
  static int Text(string s, byte[] b) { byte[] t = Encoding.Unicode.GetBytes(s); t.CopyTo(b, 0); return s.Length; }
  public static bool QueryFullProcessImageNameW(IntPtr h, uint flags, byte[] b, ref int n) { n = Text(Procs[open[h.ToInt64()]].Path, b); return true; }
  public static uint GetMappedFileNameW(IntPtr h, IntPtr at, byte[] b, uint size) {
    foreach (Region r in Procs[open[h.ToInt64()]].Map) if (r.Base == at.ToInt64() && r.File != null) return (uint)Text(r.File, b);
    return 0;
  }
  public static int NtQueryInformationThread(IntPtr h, int cls, byte[] b, int len, ref int got) {
    if (cls != 9) return -1; BitConverter.GetBytes(Threads[open[h.ToInt64()]]).CopyTo(b, 0); return 0;
  }
  public static int NtQuerySystemInformation(int cls, byte[] b, int len, ref int need) {
    if (cls != 64) return -1;
    if (len < 32 * 1024 * 1024) return unchecked((int)0xC0000004);          // too small the first time
    List<long[]> all = new List<long[]>(Handles);
    foreach (KeyValuePair<long, int> kv in open) if (kv.Value == Lsass) all.Add(new long[] { 0x7777, Own, kv.Key, 0x1000 });
    BitConverter.GetBytes((long)all.Count).CopyTo(b, 0);
    for (int i = 0; i < all.Count; i++) { int o = 16 + 40 * i;
      BitConverter.GetBytes(HideObjects ? 0L : all[i][0]).CopyTo(b, o); BitConverter.GetBytes(all[i][1]).CopyTo(b, o + 8);
      BitConverter.GetBytes(all[i][2]).CopyTo(b, o + 16); BitConverter.GetBytes((uint)all[i][3]).CopyTo(b, o + 24); }
    return 0;
  }
  public static long Own;
}
'@
[FakeWindows]::Own = $PID
$api = [FakeWindows]
$X = 0x20; $RWX = 0x40; $R = 0x02; $Private = 0x20000; $Mapped = 0x40000; $Image = 0x1000000
function Add-Region($p, [int64]$base, [int64]$size, [int]$protect, [int]$type, [string]$file = $null, [int64]$alloc = 0, [int]$state = 0x1000) {
  $r = New-Object Region; $r.Base = $base; $r.Size = $size; $r.Protect = $protect; $r.AllocProtect = $protect; $r.Type = $type; $r.State = $state
  $r.Alloc = $(if ($alloc) { $alloc } else { $base }); if ($file) { $r.File = $file }; $p.Map.Add($r)
}
function New-Proc([int]$id, [string]$path, [bool]$protected = $false) { $p = New-Object Proc; $p.Path = $path; $p.Protected = $protected; [FakeWindows]::Procs[$id] = $p; return $p }

$dev = '\Device\HarddiskVolume3'
$a = New-Proc 700 'C:\Windows\System32\lsass.exe'
$b = New-Proc 1000 'C:\Tools\plain.exe'
Add-Region $b 0x10000 0x1000 $R $Private
Add-Region $b 0x400000 0x1000 $R $Image "$dev\Tools\plain.exe"
Add-Region $b 0x401000 0x5000 $X $Image $null 0x400000                # the same file, its code
Add-Region $b 0x900000 0x2000 $RWX $Private
Add-Region $b 0xA00000 0x9000 $X $Mapped
Add-Region $b 0xB00000 0x9000 $X $Private $null 0 0x2000              # reserved only, never committed
Add-Region $b 0x7FF000000000 0x1000 $X $Image "$dev\Windows\System32\ntdll.dll"
$c = New-Proc 1100 'C:\Program Files\Shield\shield.exe' $true
$d = New-Proc 1200 'C:\Users\Public\lsass.exe'                        # a namesake: read like any other
Add-Region $d 0x400000 0x1000 $X $Image '\Device\Mup\srv\share\lsass.exe'
[FakeWindows]::Threads[1] = 0x401010; [FakeWindows]::Threads[2] = 0x900010; [FakeWindows]::Threads[3] = 0x7FF000000010; [FakeWindows]::Threads[4] = 0xC00000
[FakeWindows]::Lsass = 700
[FakeWindows]::Handles.Add([long[]]@(0x7777, 1100, 0x44, 0x1410)); [FakeWindows]::Handles.Add([long[]]@(0x7777, 1100, 0x48, 0x1000))
[FakeWindows]::Handles.Add([long[]]@(0x8888, 1000, 0x4C, 0x1FFFFF))                                       # some other object
$known = @(@{ pid = 0; name = 'System Idle Process' }, @{ pid = 4; name = 'System' }, @{ pid = 700; name = 'lsass.exe' }, @{ pid = 1000; name = 'plain.exe'; created = '2026-05-02T09:00:00Z' },
           @{ pid = 1100; name = 'shield.exe' }, @{ pid = 1200; name = 'lsass.exe' }, @{ pid = 1300; name = 'ended.exe' }, @{ pid = $PID; name = 'pwsh' })
$map = @{ $dev = 'C:' }
$threads = @{ 1000 = @(1, 2, 3, 4, 5); 1100 = @(9) }

$script:failed = 0
function Check([string]$name, [scriptblock]$test) {
  try { $r = & $test; if ($r -eq $true) { Write-Output "ok $name" } else { $script:failed++; Write-Output "FAIL ${name}: got $r" } }
  catch { $script:failed++; Write-Output "FAIL ${name}: $($_.Exception.Message)" }
}

$out = Read-LiveMemory $api $known 60 $map $threads 'C:\Windows\System32\lsass.exe'
$plain = @($out.processes | Where-Object { $_.pid -eq 1000 })[0]
if ($OutFile) { [System.IO.File]::WriteAllText($OutFile, (ConvertTo-Json -InputObject $out -Depth 8)) }

Check 'no handle ever asks for the right to read, write or change a process' {
  $rights = @([FakeWindows]::Asked | ForEach-Object { ($_ -split ' ')[0] + ' ' + ($_ -split ' ')[2] } | Sort-Object -Unique)
  if (($rights -join ',') -eq 'process 0x1000,process 0x400,thread 0x40') { $true } else { $rights -join ',' }
}
Check 'LSASS is opened for its name only, and never mapped' {
  $l = @([FakeWindows]::Asked | Where-Object { $_ -like 'process 700 *' } | Sort-Object -Unique)
  ($l -join ',') -eq 'process 700 0x1000' -and @($out.processes | Where-Object { $_.pid -eq 700 }).Count -eq 0 -and
  @($out.not_read | Where-Object { $_.pid -eq 700 -and $_.state -eq 'skipped' }).Count -eq 1
}
Check 'with two candidates for LSASS, neither is mapped and the one at the real path is asked about' {
  [FakeWindows]::Asked.Clear()
  $two = Read-LiveMemory $api (@($known) + @(@{ pid = 1400; name = 'lsass.exe' })) 60 $map $threads 'C:\Windows\System32\lsass.exe'
  $odd = Read-LiveMemory $api $known 60 $map $threads 'D:\Other\System32\lsass.exe'
  $two.lsass.pid -eq 700 -and $two.lsass.state -eq 'read' -and $odd.lsass.pid -eq 700 -and
  @([FakeWindows]::Asked | Where-Object { $_ -like 'process 700 *' -and $_ -ne 'process 700 0x1000' }).Count -eq 0
}
Check 'threads that could not be listed are not an empty list' {
  $null -eq @($out.processes | Where-Object { $_.pid -eq 1200 })[0].threads_listed -and $plain.threads_listed -eq 5
}
Check 'a file that is gone, one that is there, and one Windows does not say about' {
  if ([IO.Path]::DirectorySeparatorChar -ne '\') { return $true }
  (Test-OnDisk "$env:WINDIR\System32\ntdll.dll") -eq $true -and (Test-OnDisk 'C:\no-such-folder\x.dll') -eq $false -and $null -eq (Test-OnDisk '\\srv\share\x.dll')
}
Check 'a namesake of LSASS elsewhere is read like any process' { @($out.processes | Where-Object { $_.pid -eq 1200 }).Count -eq 1 }
Check 'every handle is closed' { [FakeWindows]::Opened -eq [FakeWindows]::Closed }
Check 'executable memory with no file: private and mapped, committed only' {
  $plain.exec_regions -eq 2 -and $plain.exec_bytes -eq 0xB000 -and $plain.exec_writable -eq 1 -and
  $plain.regions[0].type -eq 'mapped' -and $plain.regions[1].base -eq '0x900000' -and $plain.regions[1].protect -eq 'execute/read/write'
}
Check 'mapped program files are named once, with drive letters' {
  $m = @($out.modules | ForEach-Object { $_.path })
  ($m -contains 'C:\Tools\plain.exe') -and ($m -contains 'C:\Windows\System32\ntdll.dll') -and ($m -contains '\\srv\share\lsass.exe') -and $m.Count -eq 3 -and $plain.module_count -eq 2
}
Check 'only the thread that starts outside every program file is kept' {
  @($plain.odd_threads).Count -eq 1 -and $plain.odd_threads[0].tid -eq 2 -and $plain.odd_threads[0].region -eq '0x900000' -and $plain.odd_threads[0].executable -and
  $plain.threads_read -eq 4 -and $plain.threads_unmapped -eq 1
}
Check 'a refusal is recorded, with the path that could still be read' {
  $n = @($out.not_read | Where-Object { $_.pid -eq 1100 })[0]
  $n.state -eq 'denied' -and $n.path -eq 'C:\Program Files\Shield\shield.exe'
}
Check 'a process that ended is not called refused' { @($out.not_read | Where-Object { $_.pid -eq 1300 })[0].state -eq 'gone' }
Check 'our own process and the two without memory are left out' { $out.processes_listed -eq 5 }
Check 'who holds a handle to LSASS, with every access mask' {
  $h = @($out.lsass.holders)
  if ($out.lsass.state -eq 'read' -and $h.Count -eq 1 -and $h[0].pid -eq 1100 -and $h[0].name -eq 'shield.exe' -and $h[0].count -eq 2 -and ($h[0].access -join ',') -eq '0x1000,0x1410') { $true } else { ConvertTo-Json $out.lsass -Depth 5 -Compress }
}
Check 'object addresses that Windows withholds are a refusal, never an empty list' {
  [FakeWindows]::HideObjects = $true
  $l = Read-LsassHandles $api 700
  [FakeWindows]::HideObjects = $false
  $l.state -eq 'denied' -and @($l.holders).Count -eq 0
}
Check 'a budget that runs out names what was not reached' {
  $s = Read-LiveMemory $api $known 0 $map $threads 'C:\Windows\System32\lsass.exe'
  -not $s.complete -and @($s.not_read | Where-Object { $_.state -eq 'time' }).Count -ge 3 -and $s.processes_read -eq 0
}
Check 'the names and layouts Windows documents' {
  (Get-ProtectName 0x120) -eq 'execute/read, guard' -and (Get-ProtectName 0x80) -eq 'execute/write-copy' -and (Get-TypeName 0x40000) -eq 'mapped' -and
  (ConvertFrom-DevicePath '\Device\HarddiskVolume31\x.dll' $map) -eq '\Device\HarddiskVolume31\x.dll'
}
if ($script:failed) { exit 1 } else { exit 0 }
