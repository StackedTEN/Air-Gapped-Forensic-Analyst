<#
.SYNOPSIS
  Invoke-AfaCollect — a read-only live triage collector for the Air-Gapped
  Forensic Analyst. Gathers high-value volatile and persistence artifacts from a
  running Windows host in minutes and writes a normalized collection package
  (artifacts + a manifest with SHA-256 hashes and chain-of-custody).

  This is live triage, NOT disk imaging — the model that scales to modern IR.
  It is read-only toward the evidence: it reads process, network, registry, and event
  data using OS-native facilities and never changes a log, registry value or file the
  investigation relies on. It writes to its output folder and, on a REMOTE host only, to
  one temporary folder (%SystemRoot%\Temp\AFA-<id>) that holds the raw .evtx exports
  and the copies of Amcache.hve and SRUDB.dat until they are copied back over the same WinRM session, hash-checked on both ends and
  deleted. The manifest records every step. -NoRawLogs skips the raw exports entirely.

.PARAMETER Profile
  quick   host, processes, network, autoruns, services, tasks, users, events, WMI
          subscriptions, prefetch, file-system timeline (user-writable dirs), browser downloads, shimcache,
          and copies of Amcache.hve and SRUDB.dat (execution and traffic per program)
  full    quick + image-file hashes + DNS cache

.PARAMETER ComputerName
  One or more remote hosts to triage over WinRM. Omit to collect locally. Each host's
  clock is measured against this workstation's clock over the same WinRM session and
  recorded in the manifest, so the analyzer can order events across hosts.

.PARAMETER Credential
  The account to open the WinRM sessions with (an IR account with local administrator
  rights on the targets). Omit to use your current Kerberos/NTLM context.

.PARAMETER Days
  The time window for event logs: every event ID is read back this many days.

.PARAMETER MaxEvents
  Per event ID, how many of the newest events in the window are kept in full. Past that,
  the collector keeps the first event of each combination (for a logon: the account, its
  domain, the logon type, the source and the authentication package) and counts the
  repeats. So a week on a busy domain controller still reaches the first logon of every
  account from every source, and coverage.json records where full coverage stopped.

.PARAMETER TimeReference
  For a LOCAL collection: an NTP server (a domain controller, or your time source) to
  measure this host's clock against with one SNTP query (UDP 123; read-only, the
  clock is never changed). Use the same reference on every host in a case. Without
  it, a local collection records no clock offset.

.PARAMETER NoRawLogs
  Skip the raw .evtx exports. By default every event log the collector reads is also
  exported whole with `wevtutil epl` into the package's evtx\ folder and hashed in the
  manifest, so another examiner can go back to the exact record (EventRecordID) in the
  original log. The same switch covers the two locked files that hold execution and
  traffic history, Amcache.hve and SRUDB.dat (v2.9): they are copied whole into the
  package's raw\ folder, and are not collected with -NoRawLogs. Use this switch only when
  nothing may be written on a remote target.

.PARAMETER NoEventLogFiles
  Leave the raw .evtx files on the host, and still copy SRUDB.dat, Amcache.hve and the DHCP
  and DNS server logs. For wide collections that are made to compare hosts with each other
  (Invoke-AfaSweep.ps1 -Hunt): the events themselves are read as always. A host that turns
  out to matter is collected again without this switch.

.PARAMETER FileScanSeconds
  How long the file scan may take on each host (default 120; 0 turns it off). It walks the
  fixed drives reading names, sizes and times, to find large archives, the usual attacker
  tools, copies of ntds.dit, files that gained a second extension and repeated notes. When
  the time runs out the package says how much was not reached. Raise it on a file server.

.PARAMETER JournalSeconds
  How long the file system's own change journal may take on each host (default 120; 0 turns it
  off). Windows records every create, rename and delete there, with the time. It is read
  through Windows' own read-only volume queries, the newest 128 MB of each NTFS drive, together
  with the names of the drive's folders. The journal overwrites its oldest records, so collect soon.

.PARAMETER LiveMemorySeconds
  The live memory tier (v2.11), OFF unless you ask for it: how many seconds it may take on
  each host (120 is a good start; 0, the default, leaves it off). It asks Windows what each
  running process has mapped: loaded program files, executable memory that no file explains,
  threads that start in such memory, and which processes hold a handle to LSASS. It asks for
  no right to read memory, so it never reads any process's memory, LSASS included, and never
  dumps, injects or loads a driver. A security product may block or report these queries; a
  block is recorded and the collection carries on. The code is in AfaLiveMemory.ps1, beside
  this script.

.PARAMETER ProcessMemorySeconds
  Reading process memory to tell whether code was put there or changed (v2.13), OFF unless you
  ask for it: how many seconds it may take on each host (300 is a good start). It needs
  -LiveMemorySeconds, which says where to look. It reads the start of executable memory that no
  file explains, and compares the code of each loaded program file with the file on disk. It only
  reads: no write, no injection, no dump, no driver. In LSASS it reads code and file headers
  only, never the data pages where credentials live. No memory content is kept, only addresses,
  sizes, hashes and what each check found. A security product may report it, the read of LSASS
  above all, so tell the customer's SOC first. The code is in AfaProcessMemory.ps1, beside this
  script.

.PARAMETER NoLsassRead
  With -ProcessMemorySeconds: leave LSASS out. Use it where a security product would end the
  collection over it.

.PARAMETER ThrottleLimit
  With -ComputerName: how many hosts are collected at the same time (default 16). Each
  host still gets its own session, its own clock measurement and its own sealed package.

.PARAMETER CaptureMemory
  Capture memory first, before anything else is collected (v2.17). OFF unless you ask for it, and
  only for the host the collector runs on, not with -ComputerName.
  Windows   Windows' own live kernel dump, through its Storage module. Kernel memory only, no
            driver. Windows always writes it to the system drive first, so it needs -MemoryOnHostDisk.
  Tool      a capture program you bring, for the whole memory. It loads its own driver. AFA has
            none, brings none and never downloads one.
  The image is hashed and named in the manifest. It is never put into the package, because it can
  hold passwords. A refusal by Windows or a security product is recorded and never worked around.
  The code is in AfaMemoryCapture.ps1, beside this script.

.PARAMETER MemoryPath
  Where the image goes: a folder on an external drive or a network share.

.PARAMETER MemoryOnHostDisk
  Accept that memory is written to the examined host's own disk, where it can overwrite deleted evidence.

.PARAMETER MemoryTool
  With -CaptureMemory Tool: the program, with -MemoryToolSha256 (its expected SHA-256) and
  -MemoryToolArguments (its command line, with {image} where the image's path goes).

.PARAMETER MemorySeconds
  How long that program may run (default 7200).

.PARAMETER HostTimeoutSeconds
  With -ComputerName: stop waiting for a host after this long (default 0: wait until it ends). With
  more hosts than -ThrottleLimit the time counts once per turn. A host that was given up is named.

.PARAMETER StopFile
  With -ComputerName: when this file appears, the hosts that are not finished are given up, their
  staging folders are removed, and what is finished is written. The console's Stop button makes it.

.PARAMETER Sweep
  A light check instead of a collection (v2.16): a list of indicators, one per line, as
  `afa targets --out` writes it. Each host is asked whether they show in its running processes
  and their files, services, scheduled tasks, Run keys, connections, DNS cache, the logon,
  process and service events, and in the exact places the indicators name. Only matching rows
  come back, hashed like a package, under checks\. Nothing is written on the host. A host ends
  as hit, clean in what was read, or not reached with the reason. It is never a collection and
  never a verdict. The code is in AfaSweepCheck.ps1, beside this script.
  Invoke-AfaSweep.ps1 runs this and the collections by itself, round after round.

.PARAMETER SweepSeconds
  With -Sweep: how long the check may take on each host (default 120). The run says how long all
  hosts together can take at most.

.EXAMPLE
  .\Invoke-AfaCollect.ps1 -Profile quick -Operator "T.Nelson" -CaseId IR-2026-014
.EXAMPLE
  .\Invoke-AfaCollect.ps1 -ComputerName web-01,db-02 -Operator "T.Nelson" -CaseId IR-2026-014
.EXAMPLE
  .\Invoke-AfaCollect.ps1 -ComputerName 10.0.4.21 -Credential (Get-Credential CORP\ir-collector) -Days 14
.EXAMPLE
  .\Invoke-AfaCollect.ps1 -Profile quick -Operator "T.Nelson" -CaseId IR-2026-014 -TimeReference dc01.corp.example
#>
[CmdletBinding()]
param(
  [Alias('Profile')] [ValidateSet('quick','full')] [string]$CollectionProfile = 'quick',
  [string[]]$ComputerName,
  [System.Management.Automation.PSCredential]$Credential,
  [string]$Operator = $env:USERNAME,
  [string]$CaseId = ("IR-" + (Get-Date -Format 'yyyyMMdd-HHmmss')),
  [ValidateRange(1, 365)] [int]$Days = 7,
  [ValidateRange(1, 10000000)] [int]$MaxEvents = 2000,
  [switch]$HashAll,
  [string]$TimeReference,
  [switch]$NoRawLogs,
  [switch]$NoEventLogFiles,
  [ValidateRange(0, 86400)] [int]$FileScanSeconds = 120,
  [ValidateRange(0, 86400)] [int]$JournalSeconds = 120,
  [ValidateRange(0, 86400)] [int]$LiveMemorySeconds = 0,
  [ValidateRange(0, 86400)] [int]$ProcessMemorySeconds = 0,
  [switch]$NoLsassRead,
  [ValidateRange(1, 256)] [int]$ThrottleLimit = 16,
  [string]$Sweep,
  [ValidateRange(10, 3600)] [int]$SweepSeconds = 120,
  [ValidateRange(0, 604800)] [int]$HostTimeoutSeconds = 0,
  [string]$StopFile,
  [ValidateSet('Windows', 'Tool')] [string]$CaptureMemory,
  [string]$MemoryPath,
  [switch]$MemoryOnHostDisk,
  [string]$MemoryTool,
  [string]$MemoryToolSha256,
  [string]$MemoryToolArguments,
  [ValidateRange(60, 86400)] [int]$MemorySeconds = 7200,
  [string]$OutputPath = (Join-Path (Get-Location) 'afa-collections')
)

$CollectorVersion = '2.18.0'

# The live memory tier is its own script. Its text always goes along, so that script blocks an
# earlier run of it left in the PowerShell log are recognized; it only runs with -LiveMemorySeconds.
$LiveMemoryPath = Join-Path $PSScriptRoot 'AfaLiveMemory.ps1'
$LiveMemoryCode = ''; $LiveMemorySha256 = ''
if (Test-Path -LiteralPath $LiveMemoryPath) {
  $LiveMemoryCode = [System.IO.File]::ReadAllText($LiveMemoryPath)
  $LiveMemorySha256 = (Get-FileHash -LiteralPath $LiveMemoryPath -Algorithm SHA256).Hash
} elseif ($LiveMemorySeconds -gt 0) { throw "-LiveMemorySeconds needs AfaLiveMemory.ps1 beside this script; it is not at $LiveMemoryPath" }
# Reading process memory is a third script and a switch of its own, for the same reasons.
$ProcessMemoryPath = Join-Path $PSScriptRoot 'AfaProcessMemory.ps1'
$ProcessMemoryCode = ''; $ProcessMemorySha256 = ''
if ($ProcessMemorySeconds -gt 0 -and $LiveMemorySeconds -le 0) { throw '-ProcessMemorySeconds needs -LiveMemorySeconds as well: the live memory tier says which processes and which memory to look at' }
if (Test-Path -LiteralPath $ProcessMemoryPath) {
  $ProcessMemoryCode = [System.IO.File]::ReadAllText($ProcessMemoryPath)
  $ProcessMemorySha256 = (Get-FileHash -LiteralPath $ProcessMemoryPath -Algorithm SHA256).Hash
} elseif ($ProcessMemorySeconds -gt 0) { throw "-ProcessMemorySeconds needs AfaProcessMemory.ps1 beside this script; it is not at $ProcessMemoryPath" }
# Capturing memory is a script of its own as well, and it runs only here, never on a remote host.
$MemoryCapturePath = Join-Path $PSScriptRoot 'AfaMemoryCapture.ps1'
$MemoryCapture = $null; $MemoryCaptureSha256 = ''; $MemoryCaptureCode = ''       # its text goes along only so that its script blocks are recognized
if (Test-Path -LiteralPath $MemoryCapturePath) { $MemoryCaptureCode = [System.IO.File]::ReadAllText($MemoryCapturePath) }
if ($CaptureMemory) {
  if ($ComputerName -or $Sweep) { throw '-CaptureMemory is for the host the collector runs on. Run it there, without -ComputerName and -Sweep' }
  if (-not (Test-Path -LiteralPath $MemoryCapturePath)) { throw "-CaptureMemory needs AfaMemoryCapture.ps1 beside this script; it is not at $MemoryCapturePath" }
  $MemoryCaptureSha256 = (Get-FileHash -LiteralPath $MemoryCapturePath -Algorithm SHA256).Hash
  . $MemoryCapturePath
  if ($MemoryTool) { $MemoryTool = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($MemoryTool) }
  $objection = Get-CaptureObjection $CaptureMemory $MemoryPath ([bool]$MemoryOnHostDisk) $MemoryTool $MemoryToolSha256 "$MemoryToolArguments" ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath))
  if ($objection) { throw $objection }
}

# The light check of -Sweep is a script of its own too. Its text goes along with every collection,
# so that the script blocks a check left in the PowerShell log are recognized.
$SweepCheckPath = Join-Path $PSScriptRoot 'AfaSweepCheck.ps1'
$SweepCheckCode = ''
if (Test-Path -LiteralPath $SweepCheckPath) { $SweepCheckCode = [System.IO.File]::ReadAllText($SweepCheckPath) }
elseif ($PSBoundParameters.ContainsKey('Sweep')) { throw "-Sweep needs AfaSweepCheck.ps1 beside this script; it is not at $SweepCheckPath" }

# Tools attackers often bring, by file name. They all have honest uses: finding one is a
# fact about the host, never a verdict. afa/toolkit.py holds the same list (a test checks).
$ToolNames = @('adfind.exe', 'advanced_ip_scanner.exe', 'advanced_ip_scanner_console.exe', 'rclone.exe', 'megasync.exe',
               'megasyncsetup64.exe', 'megasyncsetup32.exe', 'megacmdserver.exe', 'megacmdshell.exe', 'megaclient.exe', 'winscp.exe', 'winscp.com',
               '7z.exe', '7za.exe', '7zr.exe', '7zg.exe', '7zfm.exe', 'rar.exe', 'winrar.exe', 'anydesk.exe',
               'psexec.exe', 'psexec64.exe', 'psexesvc.exe')

# What is read from the event logs. Every target is ONE event ID in ONE log, read on its
# own over the -Days window, newest first, so a flood of one ID (4624 on a domain
# controller) can never crowd out a rare one (4697, 4698, 1102).
#   Filter  an extra condition on EventData, applied by the event log service (and again
#           by the collector, in case the service refuses the query)
#   Skip    EventData index -> SIDs whose events are not read (built-in accounts)
#   KeyIdx  EventData positions that make one "combination" (fast path for busy IDs)
#   Key     EventData names that make one combination (everything else)
#   All     keep every event in the window, never capped
#   Provider  only events of this provider: several write the same number to one log
#   Only    keep an event only when one of its values holds this text; the rest are counted
#   Note    what the filter leaves out, in plain words (written to coverage.json)
$BuiltinSids = @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-7')
$NotBuiltin = (($BuiltinSids | ForEach-Object { "Data[@Name='TargetUserSid']!='$_'" }) -join ' and ')
$SysmonChannel = 'Microsoft-Windows-Sysmon/Operational'
$EventTargets = @(
  # 4624/4625: who logged on, from where, how. 4648: the SOURCE side of a remote logon
  # (written on the machine that used the credentials). 4672: admin rights at logon.
  @{ Log='Security'; Id=4624; Filter=$NotBuiltin; Skip=@{ 4 = $BuiltinSids }; ComputerAccountIdx=5
     KeyIdx=@(5,6,8,18,11,10); Note='logons by SYSTEM, LOCAL SERVICE, NETWORK SERVICE and ANONYMOUS LOGON are not read; logons by computer accounts (names ending in $) are counted, not kept' },
  @{ Log='Security'; Id=4625; ComputerAccountIdx=5; KeyIdx=@(5,6,10,19,13,12)
     Note='failed logons by computer accounts are counted, not kept' },
  @{ Log='Security'; Id=4648; KeyIdx=@(5,8,11) },
  @{ Log='Security'; Id=4672; Filter="Data[@Name='SubjectUserSid']!='S-1-5-18'"; Skip=@{ 0 = @('S-1-5-18') }; KeyIdx=@(1)
     Note='special privileges assigned to SYSTEM logons are not read' },
  @{ Log='Security'; Id=4688; KeyIdx=@(5,13,1) },
  # 4697 names who installed a service; 4698/4699: a scheduled task created / deleted
  @{ Log='Security'; Id=4697; Key=@('ServiceName','ServiceFileName') },
  @{ Log='Security'; Id=4698; Key=@('TaskName') },
  @{ Log='Security'; Id=4699; Key=@('TaskName') },
  @{ Log='Security'; Id=4720; Key=@('TargetUserName') },
  @{ Log='Security'; Id=4726; Key=@('TargetUserName') },
  @{ Log='Security'; Id=4732; Key=@('MemberSid','TargetUserName') },
  @{ Log='Security'; Id=1102; All=$true },
  # v2.8: privileged group changes and account changes (4728 global, 4756 universal group;
  # 4738 account changed; 4724 password reset by another account)
  @{ Log='Security'; Id=4728; Key=@('MemberSid','TargetUserName') },
  @{ Log='Security'; Id=4756; Key=@('MemberSid','TargetUserName') },
  @{ Log='Security'; Id=4738; Key=@('TargetUserName') },
  @{ Log='Security'; Id=4724; Key=@('TargetUserName','SubjectUserName') },
  # v2.8: authentication on a domain controller. 4768 TGT, 4769 service ticket, 4771
  # pre-authentication failed, 4776 NTLM credential validation. Requests by computer
  # accounts (names ending in $) are counted, not kept: they dominate a DC's log.
  @{ Log='Security'; Id=4768; KeyIdx=@(0,6,7,9); ComputerAccountIdx=0
     Note='Kerberos TGT requests (written on domain controllers); computer accounts are counted, not kept' },
  @{ Log='Security'; Id=4769; KeyIdx=@(0,2,5,6,8); ComputerAccountIdx=0
     Note='Kerberos service tickets (written on domain controllers); computer accounts are counted, not kept' },
  @{ Log='Security'; Id=4771; KeyIdx=@(0,4,6); ComputerAccountIdx=0
     Note='Kerberos pre-authentication failures (domain controllers); computer accounts are counted, not kept' },
  @{ Log='Security'; Id=4776; KeyIdx=@(1,2,3); ComputerAccountIdx=1
     Note='NTLM credential validation (the DC, or the local SAM for local accounts); computer accounts are counted, not kept' },
  # v2.8: directory changes. 4662 needs Directory Service Access auditing and carries the
  # replication rights a DCSync requests; domain controllers replicating as their own
  # computer accounts are counted, not kept. 5136 records an AD object's attribute change.
  @{ Log='Security'; Id=4662; KeyIdx=@(1,11); ComputerAccountIdx=1
     Note='directory object access (needs Directory Service Access auditing); computer accounts are counted, not kept' },
  @{ Log='Security'; Id=5136; Key=@('SubjectUserName','ObjectDN','AttributeLDAPDisplayName') },
  # v2.8: file-share access (needs File Share / Detailed File Share auditing). Past the
  # cap, the first access per account, source and share is kept and the rest counted.
  @{ Log='Security'; Id=5140; KeyIdx=@(1,5,7); ComputerAccountIdx=1
     Note='network share access; computer accounts are counted, not kept' },
  @{ Log='Security'; Id=5145; KeyIdx=@(1,5,7); ComputerAccountIdx=1
     Note='detailed file-share access, one row per file touched; computer accounts are counted, not kept' },
  # v2.15: who asked for a handle to LSASS (4656) and used it (4663). 4663 is written only where
  # 'Audit Kernel Object' is on, 4656 where 'Audit Handle Manipulation' is on as well; coverage.json holds that setting. Packages LSASS took in
  # at start: 4610 authentication packages, 4614 password filters, 4622 security packages.
  @{ Log='Security'; Id=4656; Filter="Data[@Name='ObjectType']='Process'"; Only='\lsass.exe'; Key=@('ProcessName','AccessMask')
     Note='only requests for a handle to LSASS are kept; the collector itself is left out' },
  @{ Log='Security'; Id=4663; Filter="Data[@Name='ObjectType']='Process'"; Only='\lsass.exe'; Key=@('ProcessName','AccessMask')
     Note='only access to LSASS is kept; the collector itself is left out' },
  @{ Log='Security'; Id=4610; Key=@('AuthenticationPackageName') },
  @{ Log='Security'; Id=4614; Key=@('NotificationPackageName') },
  @{ Log='Security'; Id=4622; Key=@('SecurityPackageName') },
  # LSASS started as a protected process (Wininit 12); LSASS crashed (1000, 1001); a process
  # that is watched ended (3000, 3001, only where someone set that up)
  @{ Log='System'; Id=12; Provider='Microsoft-Windows-Wininit'; All=$true },
  @{ Log='Application'; Id=1000; Provider='Application Error'; Only='lsass.exe'; All=$true; Note='only crashes of LSASS are kept' },
  @{ Log='Application'; Id=1001; Provider='Windows Error Reporting'; Only='lsass.exe'; All=$true; Note='only reports about LSASS are kept' },
  @{ Log='Application'; Id=3000; Provider='Microsoft-Windows-ProcessExitMonitor'; Only='lsass'; All=$true; Note='only events that name LSASS are kept' },
  @{ Log='Application'; Id=3001; Provider='Microsoft-Windows-ProcessExitMonitor'; Only='lsass'; All=$true; Note='only events that name LSASS are kept' },
  # Code Integrity on files LSASS tried to load: 3033 and 3063 did not meet what protection
  # asks for; 3065 and 3066 would not have, and were loaded
  @{ Log='Microsoft-Windows-CodeIntegrity/Operational'; Id=3033; Only='lsass.exe'; Key=@('FileNameBuffer'); Note='only files LSASS tried to load are kept' },
  @{ Log='Microsoft-Windows-CodeIntegrity/Operational'; Id=3063; Only='lsass.exe'; Key=@('FileNameBuffer'); Note='only files LSASS tried to load are kept' },
  @{ Log='Microsoft-Windows-CodeIntegrity/Operational'; Id=3065; Only='lsass.exe'; Key=@('FileNameBuffer'); Note='only files LSASS tried to load are kept' },
  @{ Log='Microsoft-Windows-CodeIntegrity/Operational'; Id=3066; Only='lsass.exe'; Key=@('FileNameBuffer'); Note='only files LSASS tried to load are kept' },
  @{ Log='System'; Id=7045; Key=@('ServiceName','ImagePath') },
  @{ Log='System'; Id=7040; Key=@('param1') },
  @{ Log='System'; Id=104; All=$true },
  @{ Log='Microsoft-Windows-PowerShell/Operational'; Id=4104; Key=@('ScriptBlockText')
     Note="script blocks of the collector itself are left out: its own process, and earlier runs of exactly this code" },
  # the SOURCE side of Remote Desktop: written by the RDP client (mstsc) on the machine
  # it connects from. On by default.
  @{ Log='Microsoft-Windows-TerminalServices-RDPClient/Operational'; Id=1024; KeyIdx=@(0,1) },
  @{ Log='Microsoft-Windows-TerminalServices-RDPClient/Operational'; Id=1102; KeyIdx=@(0,1) },
  @{ Log='Microsoft-Windows-TerminalServices-RDPClient/Operational'; Id=1027; KeyIdx=@(0,1) },
  @{ Log='Microsoft-Windows-TerminalServices-RDPClient/Operational'; Id=1029; KeyIdx=@(0,1) },
  @{ Log='Microsoft-Windows-TerminalServices-RDPClient/Operational'; Id=1026; KeyIdx=@(0,1) },
  # Task Scheduler's own log (off by default): 106 registered, 141 deleted
  @{ Log='Microsoft-Windows-TaskScheduler/Operational'; Id=106; Key=@('TaskName') },
  @{ Log='Microsoft-Windows-TaskScheduler/Operational'; Id=141; Key=@('TaskName') },
  # v2.8: Microsoft Defender Antivirus. 1116 detected, 1117 action taken, 5001 real-time
  # protection turned off, 5007 configuration changed (exclusions added show up here).
  @{ Log='Microsoft-Windows-Windows Defender/Operational'; Id=1116; Key=@('Threat Name','Path') },
  @{ Log='Microsoft-Windows-Windows Defender/Operational'; Id=1117; Key=@('Threat Name','Path','Action Name') },
  @{ Log='Microsoft-Windows-Windows Defender/Operational'; Id=5001; All=$true },
  # v2.15: an attack surface reduction rule stopped something (1121) or would have (1122)
  @{ Log='Microsoft-Windows-Windows Defender/Operational'; Id=1121; Key=@('ID','Path','Process Name') },
  @{ Log='Microsoft-Windows-Windows Defender/Operational'; Id=1122; Key=@('ID','Path','Process Name') },
  @{ Log='Microsoft-Windows-Windows Defender/Operational'; Id=5007; Key=@('Old Value','New Value') },
  # v2.8: the DESTINATION side of Remote Desktop, in logs of their own that survive a
  # cleared Security log. 1149 the network authentication succeeded (with the source
  # address); 21 session logon, 24 disconnect, 25 reconnect.
  @{ Log='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id=1149; KeyIdx=@(0,1,2) },
  @{ Log='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id=21; KeyIdx=@(0,2) },
  @{ Log='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id=24; KeyIdx=@(0,2) },
  @{ Log='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id=25; KeyIdx=@(0,2) },
  # v2.8: the classic 'Windows PowerShell' log: 400 is written when a PowerShell engine
  # starts and carries its HostApplication (the full command line), even with script
  # block logging off. The collector's own engine is set aside, like 4104.
  @{ Log='Windows PowerShell'; Id=400; KeyIdx=@(2)
     Note="the collector's own PowerShell engine start is left out" },
  # Sysmon (Microsoft-Windows-Sysmon/Operational), read ONLY when the channel exists:
  # every target below reports 'log not found on this host' and contributes nothing on a
  # host without Sysmon, so this is silent unless Sysmon is deployed. Sysmon records what
  # Windows built-in auditing cannot: thread injection (8), cross-process handle opens
  # (10), image/DLL loads (7), process tampering (25), driver loads (6), per-process DNS
  # (22) and network (3), timestomps WITH the process that did them (2), WMI persistence
  # (19/20/21), named pipes (17/18), raw disk reads (9) and ADS writes (15). The rare,
  # high-value IDs are never capped (All); the chatty ones carry a combination Key.
  @{ Log=$SysmonChannel; Id=1;  Sysmon=$true; Key=@('Image','CommandLine') },
  @{ Log=$SysmonChannel; Id=2;  Sysmon=$true; All=$true },
  @{ Log=$SysmonChannel; Id=3;  Sysmon=$true; Key=@('Image','DestinationIp','DestinationPort') },
  @{ Log=$SysmonChannel; Id=6;  Sysmon=$true; All=$true },
  @{ Log=$SysmonChannel; Id=7;  Sysmon=$true; Key=@('Image','ImageLoaded') },
  @{ Log=$SysmonChannel; Id=8;  Sysmon=$true; All=$true },
  @{ Log=$SysmonChannel; Id=9;  Sysmon=$true; All=$true },
  @{ Log=$SysmonChannel; Id=10; Sysmon=$true; Key=@('SourceImage','TargetImage','GrantedAccess') },
  @{ Log=$SysmonChannel; Id=11; Sysmon=$true; Key=@('Image','TargetFilename') },
  @{ Log=$SysmonChannel; Id=12; Sysmon=$true; Key=@('TargetObject') },
  @{ Log=$SysmonChannel; Id=13; Sysmon=$true; Key=@('TargetObject') },
  @{ Log=$SysmonChannel; Id=15; Sysmon=$true; Key=@('TargetFilename') },
  @{ Log=$SysmonChannel; Id=17; Sysmon=$true; Key=@('PipeName') },
  @{ Log=$SysmonChannel; Id=18; Sysmon=$true; Key=@('PipeName') },
  @{ Log=$SysmonChannel; Id=19; Sysmon=$true; All=$true },
  @{ Log=$SysmonChannel; Id=20; Sysmon=$true; All=$true },
  @{ Log=$SysmonChannel; Id=21; Sysmon=$true; All=$true },
  @{ Log=$SysmonChannel; Id=22; Sysmon=$true; Key=@('Image','QueryName') },
  @{ Log=$SysmonChannel; Id=23; Sysmon=$true; Key=@('Image','TargetFilename') },
  @{ Log=$SysmonChannel; Id=25; Sysmon=$true; All=$true },
  @{ Log=$SysmonChannel; Id=26; Sysmon=$true; Key=@('Image','TargetFilename') }
)

# ---- the collection scriptblock; runs locally or on a remote host ----
$CollectCore = {
  # $ExportRawLogs, not $RawLogs: PowerShell names are case-insensitive, and $rawLogs below is the list
  param($CollectionProfile, $Days, $MaxEvents, $EventTargets, $HashAll, $ExportRawLogs, $StageDir, $FileStageDir, $FileScanSeconds, $ToolNames, $LiveMemorySeconds, $LiveMemoryCode, $ProcessMemorySeconds, $ProcessMemoryCode, $JournalSeconds, $NoLsassRead, $SweepCheckCode, $MemoryCaptureCode, $LeaveEventLogFiles)

  $SelfText = "$($MyInvocation.MyCommand.ScriptBlock)`n$LiveMemoryCode`n$ProcessMemoryCode`n$SweepCheckCode`n$MemoryCaptureCode"   # this code, to recognize its own script blocks
  $warnings = New-Object System.Collections.ArrayList
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
             ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
  if (-not $isAdmin) {
    [void]$warnings.Add("Collector was NOT run elevated; the Security event log (4624/4625/4688/4720/1102 …) likely could not be read. Re-run as Administrator for a complete picture.")
  }

  # ---- what happened to each source (v2.9) ----
  # Every source the collector reads ends in one stated condition, written to coverage.json
  # and the manifest, and the collection carries on whatever it was:
  #   read      it was read                      partial  read, but some items were not
  #   off       the feature is switched off      absent   it does not exist on this host
  #   denied    access was refused               locked   another process holds it exclusively
  #   failed    any other error                  skipped  this run was told not to read it
  # A refused source is never a clean one. A refusal does not say who refused (permissions
  # and security products answer the same way), so the words of the error are kept.
  $sources = New-Object System.Collections.ArrayList
  function Get-FailureState($err) {
    $e = if ($err -is [System.Management.Automation.ErrorRecord]) { $err.Exception } else { $err }
    while ($e) {
      $h = 0; try { $h = [int]$e.HResult } catch { }
      $code = 0; try { if ($null -ne $e.NativeErrorCode) { $code = [int]$e.NativeErrorCode } } catch { }
      if ($e -is [System.UnauthorizedAccessException] -or $e -is [System.Security.SecurityException] -or
          $h -eq -2147024891 -or $h -eq -2147217405 -or $code -eq 5) { return 'denied' }   # 0x80070005, WMI 0x80041003
      if (@(-2147024864, -2147024863) -contains $h -or @(32, 33) -contains $code) { return 'locked' }   # 0x80070020 / 21
      if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException] -or
          $e -is [System.Management.Automation.ItemNotFoundException] -or
          $e.GetType().Name -eq 'EventLogNotFoundException') { return 'absent' }
      # CIM and WMI put the reason in a status code, not in the exception type
      try { if ("$($e.StatusCode)" -eq 'AccessDenied' -or "$($e.ErrorCode)" -eq 'AccessDenied') { return 'denied' } } catch { }
      $e = $e.InnerException
    }
    return 'failed'
  }
  function Add-Source([string]$source, [string]$location, [string]$state, [int]$count = 0, [string]$detail = '',
                      [int]$denied = 0, [string]$method = '') {
    [void]$sources.Add([ordered]@{ source = $source; location = $location; state = $state; count = $count
                                   denied_items = $denied; method = $method; detail = $detail.Trim() })
  }
  # The outcome of a listing that may have hit refusals part way ($errs from -ErrorVariable).
  function Add-ListSource([string]$source, [string]$location, [int]$count, $errs, [string]$note = '') {
    $errs = @($errs | Where-Object { $_ -and ($_ -is [System.Management.Automation.ErrorRecord] -or $_ -is [System.Exception]) })
    $states = @($errs | ForEach-Object { Get-FailureState $_ } | Where-Object { $_ -ne 'absent' })
    $refused = @($states | Where-Object { $_ -eq 'denied' }).Count
    if (-not $states.Count) { Add-Source $source $location 'read' $count $note 0; return }
    $first = "$($errs[0].ToString())".Trim()
    $state = if ($count -gt 0) { 'partial' } elseif ($refused) { 'denied' } else { $states[0] }
    $text = "$($states.Count) item(s) could not be read; first error: $first"
    if ($note) { $text = "$note; $text" }
    Add-Source $source $location $state $count $text $refused
  }

  # ---- copying a file Windows itself keeps locked (v2.9) ----
  # Amcache.hve and SRUDB.dat are held open by Windows services, so an ordinary read fails
  # with a sharing violation. Their contents are then read from the volume (\\.\C:) at the
  # clusters the file system reports for the file. That is a read: no snapshot is made, no
  # service is stopped, nothing is written to the volume. It is used for a LOCK only. When
  # access is REFUSED, the collector records the refusal and moves on; it never works
  # around one.
  function Get-NativeFileApi {
    # kernel32 signatures defined in memory. Add-Type would start the C# compiler and
    # write temporary files on the host, which this collector may not do.
    if ('AfaKernel32' -as [type]) { return ('AfaKernel32' -as [type]) }
    $asm = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly(
      (New-Object System.Reflection.AssemblyName 'AfaKernel32'), [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
    $tb = $asm.DefineDynamicModule('AfaKernel32').DefineType('AfaKernel32', 'Public, Class')
    $di = [System.Runtime.InteropServices.DllImportAttribute]
    $fields = [System.Reflection.FieldInfo[]]@($di.GetField('SetLastError'), $di.GetField('CharSet'), $di.GetField('PreserveSig'))
    $values = [object[]]@($true, [System.Runtime.InteropServices.CharSet]::Unicode, $true)
    $safe = [Microsoft.Win32.SafeHandles.SafeFileHandle]
    $sigs = @(
      @{ n = 'CreateFileW'; r = $safe; p = @([string], [uint32], [uint32], [IntPtr], [uint32], [uint32], [IntPtr]) },
      @{ n = 'GetFileSizeEx'; r = [bool]; p = @($safe, [long].MakeByRefType()) },
      @{ n = 'GetFileInformationByHandle'; r = [bool]; p = @($safe, [byte[]]) },
      @{ n = 'DeviceIoControl'; r = [bool]; p = @($safe, [uint32], [byte[]], [uint32], [byte[]], [uint32], [uint32].MakeByRefType(), [IntPtr]) }
    )
    foreach ($s in $sigs) {
      $m = $tb.DefineMethod($s.n, 'Public, Static, PinvokeImpl', $s.r, [type[]]$s.p)
      $m.SetCustomAttribute((New-Object System.Reflection.Emit.CustomAttributeBuilder(
        $di.GetConstructor([type[]]@([string])), [object[]]@('kernel32.dll'), $fields, $values)))
    }
    return $tb.CreateType()
  }

  # One FSCTL_GET_RETRIEVAL_POINTERS answer: extent count, starting VCN, then (next VCN, LCN)
  # pairs. Returns the extents as clusters + LCN (-1 = sparse) and the VCN to go on from.
  function ConvertFrom-RetrievalPointers([byte[]]$b) {
    $n = [BitConverter]::ToUInt32($b, 0); $vcn = [BitConverter]::ToInt64($b, 8)
    $list = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $n; $i++) {
      $next = [BitConverter]::ToInt64($b, 16 + 16 * $i); $lcn = [BitConverter]::ToInt64($b, 24 + 16 * $i)
      [void]$list.Add(@{ clusters = ($next - $vcn); lcn = $lcn }); $vcn = $next
    }
    return @{ extents = @($list); next_vcn = $vcn }
  }

  function Get-FileExtents($api, $handle) {
    $all = New-Object System.Collections.ArrayList
    $vcn = [int64]0
    while ($true) {
      $out = New-Object byte[] 65552; $got = [uint32]0
      $ok = $api::DeviceIoControl($handle, [uint32]0x00090073, [BitConverter]::GetBytes($vcn), [uint32]8, $out, [uint32]$out.Length, [ref]$got, [IntPtr]::Zero)
      $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
      if (-not $ok -and $err -ne 234) { throw (New-Object System.ComponentModel.Win32Exception($err)) }   # 234 = more data
      $r = ConvertFrom-RetrievalPointers $out
      foreach ($x in $r.extents) { [void]$all.Add($x) }
      if ($ok) { break }
      if ($r.next_vcn -le $vcn) { throw 'the file system returned no further extents' }
      $vcn = $r.next_vcn
    }
    return @($all)
  }

  function Copy-FromVolume([string]$src, [string]$dst) {
    $api = Get-NativeFileApi
    $drive = [System.IO.Path]::GetPathRoot($src).TrimEnd('\')          # C:
    $cluster = [int64](Get-CimInstance Win32_Volume -Filter "DriveLetter='$drive'" -ErrorAction Stop).BlockSize
    if ($cluster -le 0) { throw "the cluster size of $drive is not known" }
    $file = $null; $vol = $null; $fs = $null; $to = $null
    try {
      # attributes only: this never conflicts with the process that holds the file
      $file = $api::CreateFileW($src, [uint32]0x80, [uint32]7, [IntPtr]::Zero, [uint32]3, [uint32]0, [IntPtr]::Zero)
      if ($file.IsInvalid) { throw (New-Object System.ComponentModel.Win32Exception([System.Runtime.InteropServices.Marshal]::GetLastWin32Error())) }
      $size = [long]0
      if (-not $api::GetFileSizeEx($file, [ref]$size)) { throw 'the file size could not be read' }
      $extents = @(Get-FileExtents $api $file)
      $vol = $api::CreateFileW("\\.\$drive", [uint32]2147483648, [uint32]3, [IntPtr]::Zero, [uint32]3, [uint32]0, [IntPtr]::Zero)
      if ($vol.IsInvalid) { throw (New-Object System.ComponentModel.Win32Exception([System.Runtime.InteropServices.Marshal]::GetLastWin32Error())) }
      $fs = New-Object System.IO.FileStream($vol, [System.IO.FileAccess]::Read, 4096, $false)
      $to = [System.IO.File]::Create($dst)
      $chunk = [int]([math]::Max($cluster, 1048576 - (1048576 % $cluster)))
      $buf = New-Object byte[] $chunk
      $left = $size
      foreach ($x in $extents) {
        $bytes = [int64]$x.clusters * $cluster
        if ($x.lcn -ge 0) { [void]$fs.Seek([int64]$x.lcn * $cluster, [System.IO.SeekOrigin]::Begin) }
        while ($bytes -gt 0 -and $left -gt 0) {
          $want = [int][math]::Min([int64]$chunk, $bytes)
          if ($x.lcn -ge 0) {
            $n = $fs.Read($buf, 0, $want)
            if ($n -le 0) { throw 'the volume returned no data' }
          } else { [Array]::Clear($buf, 0, $want); $n = $want }
          $to.Write($buf, 0, [int][math]::Min([int64]$n, $left))
          $left -= [math]::Min([int64]$n, $left); $bytes -= $n
        }
      }
      if ($left -gt 0) { throw "$left byte(s) of the file have no cluster on the volume" }
      $after = @(Get-FileExtents $api $file)
      $same = ((@($extents | ForEach-Object { "$($_.clusters):$($_.lcn)" }) -join ',') -eq (@($after | ForEach-Object { "$($_.clusters):$($_.lcn)" }) -join ','))
      return $same
    } finally {
      if ($to) { $to.Dispose() }
      if ($fs) { $fs.Dispose() }
      if ($vol) { $vol.Dispose() }
      if ($file) { $file.Dispose() }
    }
  }

  # Copy one file: an ordinary shared read first, the volume only when the file is locked.
  # Returns what happened; never throws.
  function Copy-SourceFile([string]$src, [string]$dst) {
    $r = [ordered]@{ state = 'read'; method = 'file read'; detail = '' }
    $in = $null; $to = $null
    try {
      $in = New-Object System.IO.FileStream($src, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
              ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
      $to = [System.IO.File]::Create($dst)
      $in.CopyTo($to)
      return $r
    } catch {
      $r.state = Get-FailureState $_; $r.detail = "$($_.Exception.GetBaseException().Message)".Trim()
    } finally { if ($to) { $to.Dispose() }; if ($in) { $in.Dispose() } }
    if ($r.state -ne 'locked') { if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue }; return $r }
    try {
      $same = Copy-FromVolume $src $dst
      $r.state = 'read'; $r.method = 'volume read'
      $r.detail = 'the file was locked by another process, so its clusters were read from the volume while it was in use'
      if (-not $same) { $r.detail += '; its clusters moved during the read, so parts of the copy may be inconsistent' }
    } catch {
      $why = Get-FailureState $_
      $r.state = if ($why -eq 'denied') { 'denied' } else { 'locked' }
      $r.method = 'volume read'
      $r.detail = "locked, and the volume read failed: $("$($_.Exception.GetBaseException().Message)".Trim())"
      if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue }
    }
    return $r
  }

  # ---- the change journal (v2.14) ----
  # Windows' own record of every create, rename and delete on an NTFS drive, read through the
  # documented volume queries (winioctl.h): FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL and, for
  # the names of the folders, FSCTL_ENUM_USN_DATA. All of them only read. The records are saved as
  # Windows gives them (USN_RECORD_V2), and the analyzer decodes them (afa/journal.py).
  function Invoke-VolumeQuery($api, $volume, [uint32]$control, [byte[]]$in, [byte[]]$out) {
    $got = [uint32]0
    $ok = $api::DeviceIoControl($volume, $control, $in, [uint32]$in.Length, $out, [uint32]$out.Length, [ref]$got, [IntPtr]::Zero)
    $code = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    return @{ ok = $ok; code = $(if ($ok) { 0 } else { $code }); got = [int]$got }
  }

  function Get-JournalState($api, $volume) {
    $out = New-Object byte[] 80
    $q = Invoke-VolumeQuery $api $volume ([uint32]0x000900F4) (New-Object byte[] 0) $out
    if (-not $q.ok) { return @{ code = $q.code } }
    return @{ code = 0; id = [BitConverter]::ToUInt64($out, 0); first = [BitConverter]::ToInt64($out, 8); next = [BitConverter]::ToInt64($out, 16); size = [BitConverter]::ToInt64($out, 40) }
  }

  # The newest $cap bytes of the journal, up to where it was when this began, into $to (a stream).
  # A record number is a place in the journal, and a record never crosses a 4096-byte page, so a
  # read can start at any page.
  function Read-ChangeJournal($api, $volume, $to, [int64]$cap, $clock, [double]$limitMs) {
    $r = @{ code = 0; id = ''; first = [int64]0; start = [int64]0; next = [int64]0; reached = [int64]0; size = [int64]0; bytes = [int64]0; complete = $true; overtaken = $false }
    $j = Get-JournalState $api $volume
    if ($j.code) { $r.code = $j.code; $r.complete = $false; return $r }
    $r.id = '{0:x16}' -f $j.id; $r.first = $j.first; $r.next = $j.next; $r.size = $j.size; $at = $j.first
    if ($j.next - $j.first -gt $cap) { $at = $j.next - $cap; $at += (4096 - $at % 4096) % 4096 }
    $r.start = $at; $r.reached = $at
    $out = New-Object byte[] 1048576; $in = New-Object byte[] 40
    [BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($in, 8); [BitConverter]::GetBytes([uint64]$j.id).CopyTo($in, 32)
    while ($at -lt $j.next) {
      if ($clock.ElapsedMilliseconds -gt $limitMs) { $r.complete = $false; break }
      [BitConverter]::GetBytes([int64]$at).CopyTo($in, 0)
      $q = Invoke-VolumeQuery $api $volume ([uint32]0x000900BB) $in $out
      if ($q.code -eq 1181 -and -not $r.overtaken) {                        # the oldest records were overwritten meanwhile: go on from what is left
        $now = Get-JournalState $api $volume
        if ($now.code -or $now.id -ne $j.id -or $now.first -le $at) { $r.code = 1181; $r.complete = $false; break }
        $r.overtaken = $true; $at = $now.first; if (-not $r.bytes) { $r.start = $at }; continue
      }
      if (-not $q.ok) { $r.code = $q.code; $r.complete = $false; break }
      if ($q.got -le 8) { break }
      $to.Write($out, 8, $q.got - 8); $r.bytes += $q.got - 8
      $next = [BitConverter]::ToInt64($out, 0)
      if ($next -le $at) { break }
      $at = $next; $r.reached = $at
    }
    return $r
  }

  # Every folder of the drive by number, name and parent, so that the journal's names get a path
  function Read-FolderNames($api, $volume, $to, $clock, [double]$limitMs) {
    $r = @{ code = 0; folders = 0; files = 0; complete = $true }
    $out = New-Object byte[] 1048576; $in = New-Object byte[] 24; [BitConverter]::GetBytes([int64]::MaxValue).CopyTo($in, 16)
    while ($true) {
      if ($clock.ElapsedMilliseconds -gt $limitMs) { $r.complete = $false; break }
      $q = Invoke-VolumeQuery $api $volume ([uint32]0x000900B3) $in $out
      if ($q.code -eq 38) { break }                                         # past the last file
      if (-not $q.ok) { $r.code = $q.code; $r.complete = $false; break }
      $o = 8; $end = $q.got
      while ($o + 60 -le $end) {
        $n = [BitConverter]::ToInt32($out, $o)
        if ($n -lt 60 -or $o + $n -gt $end) { break }
        if ($out[$o + 52] -band 0x10) { $to.Write($out, $o, $n); $r.folders++ } else { $r.files++ }
        $o += $n
      }
      if ($end -le 8 -or [BitConverter]::ToInt64($out, 0) -eq [BitConverter]::ToInt64($in, 0)) { break }
      [Array]::Copy($out, 0, $in, 0, 8)
    }
    return $r
  }

  function Read-DriveJournal([string]$drive, [string]$folder, [int64]$cap, $clock, [double]$limitMs) {
    $letter = $drive.Substring(0, 1)
    $r = [ordered]@{ drive = "${letter}:"; state = 'read'; detail = ''; file = ''; folders_file = ''; journal_id = ''; first_usn = 0; start_usn = 0; next_usn = 0; reached_usn = 0; max_size = 0; bytes = 0
                     folders = 0; files_seen = 0; folders_complete = $false }
    $api = Get-NativeFileApi; $vol = $null; $to = $null; $names = $null
    if ($clock.ElapsedMilliseconds -gt $limitMs) { $r.state = 'skipped'; $r.detail = 'the time budget ran out before this drive (raise -JournalSeconds)'; return $r }
    try {
      $free = $(try { (New-Object System.IO.DriveInfo ([System.IO.Path]::GetPathRoot($folder))).AvailableFreeSpace } catch { [int64]::MaxValue })
      if ($free -lt 1GB) { $r.state = 'skipped'; $r.detail = 'less than 1 GB is free where the copy would be written, so nothing was written'; return $r }
      $vol = $api::CreateFileW("\\.\${letter}:", [uint32]2147483648, [uint32]3, [IntPtr]::Zero, [uint32]3, [uint32]0, [IntPtr]::Zero)
      $code = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
      if ($vol.IsInvalid) { throw (New-Object System.ComponentModel.Win32Exception($code)) }
      $file = "UsnJrnl_$letter.bin"; $to = [System.IO.File]::Create((Join-Path $folder $file))
      $j = Read-ChangeJournal $api $vol $to $cap $clock $limitMs
      $to.Dispose(); $to = $null
      if ($j.code -in 1178, 1179) {                                         # being deleted, or not there
        [System.IO.File]::Delete((Join-Path $folder $file))
        $r.state = 'off'; $r.detail = "this drive has no change journal: $((New-Object System.ComponentModel.Win32Exception([int]$j.code)).Message)"; return $r
      }
      if ($j.code -and -not $j.bytes) { [System.IO.File]::Delete((Join-Path $folder $file)); throw (New-Object System.ComponentModel.Win32Exception([int]$j.code)) }
      $r.file = $file; $r.journal_id = $j.id; $r.first_usn = $j.first; $r.start_usn = $j.start; $r.next_usn = $j.next; $r.reached_usn = $j.reached; $r.max_size = $j.size; $r.bytes = $j.bytes
      $r.detail = "$([math]::Round($j.bytes / 1MB, 1)) MB of records"
      if ($j.start -gt $j.first -and -not $j.overtaken) { $r.state = 'partial'; $r.detail += "; only the newest $([math]::Round($cap / 1MB)) MB were read, older records are still on the host" }
      if ($j.overtaken) { $r.state = 'partial'; $r.detail += '; the oldest records were overwritten while it was read' }
      if (-not $j.complete) { $r.state = 'partial'; $r.detail += $(if ($j.code) { "; the read broke off: $((New-Object System.ComponentModel.Win32Exception([int]$j.code)).Message)" } else { '; the time budget ran out before its newest records (raise -JournalSeconds)' }) }
      $dirs = "Folders_$letter.bin"
      try {
        $names = [System.IO.File]::Create((Join-Path $folder $dirs)); $f = Read-FolderNames $api $vol $names $clock $limitMs; $names.Dispose(); $names = $null
      } catch {                                                             # the journal itself is there: only its paths will be missing
        $why = "$($_.Exception.GetBaseException().Message)".Trim(); if ($names) { $names.Dispose(); $names = $null }; [System.IO.File]::Delete((Join-Path $folder $dirs))
        $r.state = 'partial'; $r.detail += "; the folder names could not be saved, so no path is known: $why"; return $r
      }
      $r.folders_file = $dirs; $r.folders = $f.folders; $r.files_seen = $f.files; $r.folders_complete = $f.complete
      $r.detail += "; $($f.folders) folder names"
      if (-not $f.complete) { $r.state = 'partial'; $r.detail += ', not all of them, so some paths are not known' }
    } catch {
      $r.state = Get-FailureState $_; $r.detail = "$($_.Exception.GetBaseException().Message)".Trim()
      if ($to) { $to.Dispose(); $to = $null }
      if (-not $r.file) { try { [System.IO.File]::Delete((Join-Path $folder "UsnJrnl_$letter.bin")) } catch { } }      # a part that nothing would vouch for
    }
    finally { if ($to) { $to.Dispose() }; if ($names) { $names.Dispose() }; if ($vol) { $vol.Dispose() } }
    return $r
  }

  # The second set of a file's times ($FILE_NAME), which programs cannot set, from its own $MFT record.
  # Layout: MS-FSCC and the NTFS on-disk record: attributes 0x10 and 0x30, both always inside the record.
  # $name picks the entry of that name: a file with several names has one entry for each.
  function ConvertFrom-FileRecord([byte[]]$b, [int]$from, [int]$len, [string]$name) {
    if ($len -lt 0x38 -or [BitConverter]::ToUInt32($b, $from) -ne 0x454C4946) { return $null }                 # FILE
    $r = @{ changed = ''; created = ''; modified = ''; record = '' }; $o = $from + [BitConverter]::ToUInt16($b, $from + 0x14); $end = $from + $len
    $time = { param($at) $v = [BitConverter]::ToInt64($b, $at); if ($v -le 0 -or $v -ge 2650467743999999999) { '' } else { [DateTime]::FromFileTimeUtc($v).ToString('o') } }
    while ($o + 24 -le $end) {
      $type = [BitConverter]::ToUInt32($b, $o); $n = [int64][BitConverter]::ToUInt32($b, $o + 4)
      if ($type -eq [uint32]::MaxValue -or $n -lt 24 -or $o + $n -gt $end) { break }
      if (-not $b[$o + 8]) {
        $c = $o + [BitConverter]::ToUInt16($b, $o + 20)
        if ($type -eq 0x10 -and $c + 32 -le $end) { $r.changed = & $time ($c + 16) }
        if ($type -eq 0x30 -and $c + 66 -le $end -and $b[$c + 65] -ne 2 -and $c + 66 + 2 * $b[$c + 64] -le $end -and [System.Text.Encoding]::Unicode.GetString($b, $c + 66, 2 * $b[$c + 64]) -ieq $name) { $r.created = & $time ($c + 8); $r.modified = & $time ($c + 16); $r.record = & $time ($c + 24) }     # 2: the short 8.3 name
      }
      $o += [int]$n
    }
    return $r
  }

  function Add-RecordTimes($rows, $clock, [double]$limitMs) {
    $api = Get-NativeFileApi; $vols = @{}; $serials = @{}; $n = 0; $missed = 0; $late = 0; $denied = 0; $elsewhere = 0
    foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)) { if ($d.VolumeSerialNumber) { $serials["$($d.DeviceID)"] = [Convert]::ToUInt32("$($d.VolumeSerialNumber)", 16) } }
    try {
      foreach ($row in $rows) {
        if ($row.name -notmatch '\.(exe|dll|sys|scr|com|ps1|bat|cmd|vbs|js|hta|msi)$') { continue }
        if ($clock.ElapsedMilliseconds -gt $limitMs) { $late++; continue }
        $h = $null
        try {
          $drive = $row.path.Substring(0, 2)
          if (-not $vols.ContainsKey($drive)) {
            $vols[$drive] = $api::CreateFileW("\\.\$drive", [uint32]2147483648, [uint32]3, [IntPtr]::Zero, [uint32]3, [uint32]0, [IntPtr]::Zero)
            if ([System.Runtime.InteropServices.Marshal]::GetLastWin32Error() -eq 5 -and $vols[$drive].IsInvalid) { $denied = 1 }
          }
          if ($vols[$drive].IsInvalid) { $missed++; continue }
          $h = $api::CreateFileW($row.path, [uint32]0x80, [uint32]7, [IntPtr]::Zero, [uint32]3, [uint32]0x00200000, [IntPtr]::Zero)          # attributes only, no link followed
          $info = New-Object byte[] 52
          if ($h.IsInvalid -or -not $api::GetFileInformationByHandle($h, $info)) { $missed++; continue }
          # a folder of this drive can lead to another one, whose record numbers mean other files here
          if (-not $serials.ContainsKey($drive)) { $missed++; continue }
          if ($serials[$drive] -ne [BitConverter]::ToUInt32($info, 28)) { $elsewhere++; continue }
          $number = ([int64][BitConverter]::ToUInt32($info, 44) -shl 32) -bor [int64][BitConverter]::ToUInt32($info, 48)
          $in = [BitConverter]::GetBytes([int64]($number -band 0xFFFFFFFFFFFF)); $out = New-Object byte[] 8192
          $q = Invoke-VolumeQuery $api $vols[$drive] ([uint32]0x00090068) $in $out
          # Windows answers with the nearest record in use when this one is not
          if (-not $q.ok -or ([BitConverter]::ToInt64($out, 0) -band 0xFFFFFFFFFFFF) -ne ($number -band 0xFFFFFFFFFFFF)) { $missed++; continue }
          if ([BitConverter]::ToUInt16($out, 12 + 0x10) -ne [BitConverter]::ToUInt16([BitConverter]::GetBytes($number), 6)) { $missed++; continue }      # the number was given out again
          $t = ConvertFrom-FileRecord $out 12 ([math]::Min([int][BitConverter]::ToUInt32($out, 8), $q.got - 12)) $row.name
          if (-not $t -or -not $t.created) { $missed++; continue }
          $row.mft_modified = $t.changed; $row.fn_created = $t.created; $row.fn_modified = $t.modified; $row.fn_record_change = $t.record; $row.times_from = 'live'; $n++
        } catch { $missed++ } finally { if ($h) { $h.Dispose() } }
      }
    } finally { foreach ($v in $vols.Values) { $v.Dispose() } }
    return @{ read = $n; missed = $missed; late = $late; denied = $denied; elsewhere = $elsewhere }
  }

  # ---- what a reboot erases, read before anything slow (v2.15) ----
  # Lists of processes, threads and drivers asked for in more than one way: what one has and another
  # lacks is a lead. Only names, numbers and times come back; no right to read memory is asked for.
  function Get-NativeListApi {
    if ('AfaListQuery' -as [type]) { return ('AfaListQuery' -as [type]) }
    $asm = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly((New-Object System.Reflection.AssemblyName 'AfaListQuery'), [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
    $tb = $asm.DefineDynamicModule('AfaListQuery').DefineType('AfaListQuery', 'Public, Class'); $di = [System.Runtime.InteropServices.DllImportAttribute]
    $fields = [System.Reflection.FieldInfo[]]@($di.GetField('SetLastError'), $di.GetField('CharSet'), $di.GetField('PreserveSig'), $di.GetField('ExactSpelling')); $values = [object[]]@($true, [System.Runtime.InteropServices.CharSet]::Unicode, $true, $true)
    $ptr = [IntPtr]; $u = [uint32]; $i = [int]; $b = [byte[]]; $t = [int64].MakeByRefType()
    foreach ($s in @(@{ d = 'kernel32.dll'; n = 'OpenProcess'; r = $ptr; p = @($u, [bool], $i) }, @{ d = 'kernel32.dll'; n = 'OpenThread'; r = $ptr; p = @($u, [bool], $i) }, @{ d = 'kernel32.dll'; n = 'CloseHandle'; r = [bool]; p = @($ptr) },
        @{ d = 'kernel32.dll'; n = 'GetExitCodeProcess'; r = [bool]; p = @($ptr, $i.MakeByRefType()) }, @{ d = 'kernel32.dll'; n = 'GetExitCodeThread'; r = [bool]; p = @($ptr, $i.MakeByRefType()) }, @{ d = 'kernel32.dll'; n = 'GetProcessTimes'; r = [bool]; p = @($ptr, $t, $t, $t, $t) }, @{ d = 'kernel32.dll'; n = 'GetThreadTimes'; r = [bool]; p = @($ptr, $t, $t, $t, $t) }, @{ d = 'kernel32.dll'; n = 'GetProcessIdOfThread'; r = $i; p = @($ptr) },
        @{ d = 'kernel32.dll'; n = 'QueryFullProcessImageNameW'; r = [bool]; p = @($ptr, $u, $b, $i.MakeByRefType()) }, @{ d = 'psapi.dll'; n = 'EnumDeviceDrivers'; r = [bool]; p = @([long[]], $u, $u.MakeByRefType()) },
        @{ d = 'psapi.dll'; n = 'GetDeviceDriverFileNameW'; r = $u; p = @($ptr, $b, $u) })) {
      $m = $tb.DefineMethod($s.n, 'Public, Static, PinvokeImpl', $s.r, [type[]]$s.p)
      $m.SetCustomAttribute((New-Object System.Reflection.Emit.CustomAttributeBuilder($di.GetConstructor([type[]]@([string])), [object[]]@($s.d), $fields, $values)))
    }
    return $tb.CreateType()
  }

  # One snapshot from the system: process numbers with their names, and thread numbers with their process
  function Get-SystemLists {
    $r = @{ processes = @{}; threads = @{}; no_threads = @{} }
    foreach ($p in [System.Diagnostics.Process]::GetProcesses()) {
      try { $r.processes[[int]$p.Id] = "$($p.ProcessName)"; foreach ($t in $p.Threads) { $r.threads[[int]$t.Id] = [int]$p.Id } } catch { $r.no_threads[[int]$p.Id] = $true } finally { $p.Dispose() }
    }
    return $r
  }

  # Running, by its exit code (259: none yet) and by its exit time, because 259 can be a real code too.
  function Test-StillAlive($api, [int]$id, [bool]$thread) {
    $h = $(if ($thread) { $api::OpenThread([uint32]0x800, $false, $id) } else { $api::OpenProcess([uint32]0x1000, $false, $id) })
    if ($h -eq [IntPtr]::Zero) { return $false }
    try {
      $x = [int]0; $born = [int64]0; $end = [int64]0; $a = [int64]0; $b = [int64]0
      $ok = $(if ($thread) { $api::GetExitCodeThread($h, [ref]$x) } else { $api::GetExitCodeProcess($h, [ref]$x) })
      if (-not $ok -or $x -ne 259) { return $false }
      $timed = $(if ($thread) { $api::GetThreadTimes($h, [ref]$born, [ref]$end, [ref]$a, [ref]$b) } else { $api::GetProcessTimes($h, [ref]$born, [ref]$end, [ref]$a, [ref]$b) })
      return -not ($timed -and $born -gt 0 -and $end -ge $born)
    } finally { [void]$api::CloseHandle($h) }
  }

  # Every number a process or thread can have is asked for by itself, and what answers is compared
  # with the system's own lists from before and after. $wmi: the process numbers WMI gave, $null when
  # that list was not whole. $askWmi gives them again, or $null.
  function Compare-ProcessLists($api, [scriptblock]$lists, $wmi, [scriptblock]$askWmi, [double]$seconds) {
    $marshal = [System.Runtime.InteropServices.Marshal]; [void]$marshal::GetLastWin32Error()
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $before = & $lists
    $highest = 0; foreach ($k in @($before.processes.Keys) + @($before.threads.Keys)) { if ($k -gt $highest) { $highest = $k } }
    $most = [math]::Min($highest + 8192, 1048576)
    $r = [ordered]@{ processes_listed = $before.processes.Count; threads_listed = $before.threads.Count; asked_up_to = 0; highest_listed = $highest; control_asked = 0; control_answered = 0; refused_threads = 0; threads_not_listed_for = 0
                     complete = ($highest -le $most); wmi_compared = $false; seconds = 0; processes = @(); threads = @(); threads_found = 0; not_in_wmi = @() }
    # does asking work here at all? Listed ones have to answer: up to fifty processes and fifty threads
    foreach ($kind in 'processes', 'threads') {
      foreach ($id in @($before[$kind].Keys | Where-Object { $_ -gt 4 -and ($kind -eq 'processes' -or $before.threads[$_] -gt 4) } | Select-Object -First 50)) {
        $r.control_asked++; $h = $(if ($kind -eq 'threads') { $api::OpenThread([uint32]0x800, $false, $id) } else { $api::OpenProcess([uint32]0x1000, $false, $id) })
        if ($h -ne [IntPtr]::Zero) { $r.control_answered++; [void]$api::CloseHandle($h) }
      }
    }
    $odd = New-Object System.Collections.ArrayList; $oddThreads = New-Object System.Collections.ArrayList
    for ($id = 8; $id -le $most; $id += 4) {                                  # process and thread numbers are multiples of four
      if ($id % 1024 -eq 0 -and $sw.Elapsed.TotalSeconds -gt $seconds) { $r.complete = $false; break }
      $r.asked_up_to = $id
      if ($before.threads.ContainsKey($id) -or $before.processes.ContainsKey($id)) { continue }
      $h = $api::OpenProcess([uint32]0x1000, $false, $id); $code = $marshal::GetLastWin32Error()
      if ($h -ne [IntPtr]::Zero) { [void]$api::CloseHandle($h); [void]$odd.Add(@{ id = $id; refused = $false }); continue }
      if ($code -eq 5) { [void]$odd.Add(@{ id = $id; refused = $true }); continue }
      $h = $api::OpenThread([uint32]0x800, $false, $id); $code = $marshal::GetLastWin32Error()
      if ($h -ne [IntPtr]::Zero) { $owner = [int]$api::GetProcessIdOfThread($h); [void]$api::CloseHandle($h); [void]$oddThreads.Add(@{ id = $id; owner = $owner }) }
      elseif ($code -eq 5) { $r.refused_threads++ }
    }
    $after = & $lists; $silent = @{}; foreach ($k in @($before.no_threads.Keys) + @($after.no_threads.Keys)) { if ($null -ne $k) { $silent[$k] = $true } }
    $r.threads_not_listed_for = $silent.Count
    # started or ended in between, or ended and only kept by an open handle: no contradiction
    $odd = @($odd | Where-Object {
      if ($after.processes.ContainsKey($_.id)) { return $false }
      if (-not $_.refused) { return (Test-StillAlive $api $_.id $false) }
      $h = $api::OpenProcess([uint32]0x1000, $false, $_.id); $code = $marshal::GetLastWin32Error()
      if ($h -ne [IntPtr]::Zero) { [void]$api::CloseHandle($h); return $false }; return $code -eq 5
    })
    $oddThreads = @($oddThreads | Where-Object { -not $after.threads.ContainsKey($_.id) -and -not $silent.ContainsKey($_.owner) -and (Test-StillAlive $api $_.id $true) })
    if ($odd.Count + $oddThreads.Count) {                                     # numbers are given out again: one more look at the lists
      $last = & $lists; $odd = @($odd | Where-Object { -not $last.processes.ContainsKey($_.id) }); $oddThreads = @($oddThreads | Where-Object { -not $last.threads.ContainsKey($_.id) -and -not $last.no_threads.ContainsKey($_.owner) })
    }
    $r.processes = @(foreach ($o in $odd) {
      $path = ''; $h = $api::OpenProcess([uint32]0x1000, $false, $o.id)
      if ($h -ne [IntPtr]::Zero) { try { $b = New-Object byte[] 65536; $n = [int]32768; if ($api::QueryFullProcessImageNameW($h, [uint32]0, $b, [ref]$n)) { $path = [System.Text.Encoding]::Unicode.GetString($b, 0, $n * 2) } } finally { [void]$api::CloseHandle($h) } }
      [ordered]@{ pid = $o.id; path = $path; refused = $o.refused }
    })
    $r.threads_found = $oddThreads.Count
    $r.threads = @(foreach ($o in @($oddThreads | Select-Object -First 500)) { [ordered]@{ tid = $o.id; pid = $o.owner; process = $(if ($after.processes.ContainsKey($o.owner)) { $after.processes[$o.owner] } else { '' }) } })
    if (@($wmi | Where-Object { $null -ne $_ }).Count) {
      $have = @{}; foreach ($w in $wmi) { $have[[int]$w] = $true }
      $lacks = @($before.processes.Keys | Where-Object { $_ -ne 0 -and -not $have.ContainsKey($_) -and $after.processes.ContainsKey($_) })
      $r.wmi_compared = $true
      if ($lacks.Count) {                                                     # the first list was older: ask once more, for all of them
        $again = & $askWmi
        if (@($again | Where-Object { $null -ne $_ }).Count) { $have = @{}; foreach ($w in $again) { $have[[int]$w] = $true }; $lacks = @($lacks | Where-Object { -not $have.ContainsKey($_) }) } else { $r.wmi_compared = $false; $lacks = @() }
      }
      $r.not_in_wmi = @($lacks | ForEach-Object { [ordered]@{ pid = $_; name = $before.processes[$_] } })
    }
    $r.seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    return $r
  }

  # Where a loaded driver's file is, as a drive path: \SystemRoot\System32\drivers\x.sys, \??\C:\x.sys
  # '' and a path that starts with \? are forms this cannot turn into a drive path
  function ConvertFrom-DriverPath([string]$p) {
    if ($p -match '^\\\?\?\\Volume\{') { return "\\?\$($p.Substring(4))" }
    if ($p -match '^\\\\\?\\[A-Za-z]:\\') { return $p.Substring(4) }
    if ($p -match '^\\Device\\|GLOBALROOT') { return '' }
    if ($p -match '^\\SystemRoot\\(.*)$') { return "$env:WINDIR\$($Matches[1])" }
    if ($p -match '^\\\?\?\\(.*)$') { return $Matches[1] }
    if ($p -match '^\\Windows\\(.*)$') { return "$env:WINDIR\$($Matches[1])" }
    if ($p -match '^system32\\') { return "$env:WINDIR\$p" }
    if ($p -and $p -notmatch '\\') { $in = "$env:WINDIR\System32\$p"; return $(if ([System.IO.File]::Exists($in)) { $in } else { "$env:WINDIR\System32\drivers\$p" }) }
    return $p
  }

  function Get-LoadedDrivers($api) {
    $a = New-Object long[] 4096; $need = [uint32]0; $out = New-Object System.Collections.ArrayList
    if (-not $api::EnumDeviceDrivers($a, [uint32](8 * $a.Length), [ref]$need)) { throw "the list of loaded drivers could not be read (error $([System.Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }
    $n = [math]::Min([int]($need / 8), $a.Length); $b = New-Object byte[] 2048
    for ($i = 0; $i -lt $n; $i++) {
      $k = $(if ($a[$i]) { [int]$api::GetDeviceDriverFileNameW([IntPtr]$a[$i], $b, [uint32]1024) } else { 0 })
      $raw = $(if ($k -gt 0) { [System.Text.Encoding]::Unicode.GetString($b, 0, 2 * $k) } else { '' }); $path = ConvertFrom-DriverPath $raw
      [void]$out.Add([ordered]@{ base = ('0x{0:x}' -f $a[$i]); raw = $raw; path = $path; on_disk = $(if ($path) { [System.IO.File]::Exists($path) } else { $null }); signature = ''; signer = ''; microsoft = $false })
    }
    return ,$out
  }

  # ---- the file scan (v2.9): names, sizes and times only ----
  # One pass over the fixed drives within a time budget, breadth first. It keeps what a
  # ransomware case turns on: large archives, the usual tools by name, copies of ntds.dit,
  # files whose name gained a second extension (report.docx.xyz) with the minutes they were
  # last written, and small text files repeated across folders (ransom notes). Contents are
  # read only to hash a named tool, and for the first characters of a repeated text file
  # when many files gained the same extension.
  $AppendedRx = New-Object System.Text.RegularExpressions.Regex('\.(docx?|xlsx?|pptx?|pdf|rtf|csv|jpe?g|png|tiff?|psd|dwg|dxf|pst|ost|msg|eml|mdb|accdb|mdf|ldf|ndf|sql|sqlite|db|bak|vhdx?|vmdk|vbk|vib|qbw|zip|rar|7z|txt)\.(?:.*\.)?([^.\s\\]{2,40})$', 'IgnoreCase')
  # second extensions ordinary software adds
  $OrdinarySecond = @{}
  foreach ($x in @('lnk', 'bak', 'old', 'orig', 'tmp', 'temp', 'part', 'partial', 'crdownload', 'download', 'gz', 'bz2', 'xz', 'zst', 'zip',
                   '7z', 'rar', 'tar', 'sig', 'asc', 'p7s', 'p7m', 'md5', 'sha1', 'sha256', 'sha512', 'json', 'xml', 'yml', 'yaml', 'config', 'cfg',
                   'ini', 'log', 'txt', 'md', 'html', 'htm', 'url', 'website', 'map', 'js', 'ts', 'cs', 'py', 'ps1', 'php', 'resx', 'resources',
                   'template', 'tmpl', 'in', 'dist', 'sample', 'example', 'default', 'j2', 'mui', 'manifest', 'meta', 'metadata', 'lock', 'swp',
                   'exe', 'dll', 'msi', 'cab', 'cat', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'csv', 'sql', 'docx', 'doc', 'xlsx', 'xls', 'pptx',
                   'webp', 'avif', 'heic', 'import', 'thumb', 'thumbnail', 'preview', 'cache', 'cached', 'copy', 'idx', 'index', 'dat', 'bin', 'desc', 'info',
                   'snap', 'snapshot', 'received', 'verified', 'approved', 'expected', 'actual', 'baseline', 'nupkg', 'props', 'targets')) { $OrdinarySecond[$x] = $true }

  # The header of a file that may be a memory dump: MINIDUMP_HEADER, its directory of streams and the
  # names in its module list (Microsoft, minidumpapiset.h). The memory in it is never read. $null when
  # it is no dump.
  function Read-DumpHeader([string]$path) {
    $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete'), 4096)
    try {
      $take = { param([int64]$at, [int]$n) if ($at -lt 0 -or $n -le 0 -or $at + $n -gt $fs.Length) { return $null }; [void]$fs.Seek($at, [System.IO.SeekOrigin]::Begin); $b = New-Object byte[] $n; $g = 0; while ($g -lt $n) { $x = $fs.Read($b, $g, $n - $g); if ($x -le 0) { return $null }; $g += $x }; return ,$b }
      $h = & $take 0 32; if ($null -eq $h) { return $null }
      $mark = [System.Text.Encoding]::ASCII.GetString($h, 0, 4)
      if ($mark -ceq 'PAGE' -and @('DUMP', 'DU64') -ccontains [System.Text.Encoding]::ASCII.GetString($h, 4, 4)) { return [ordered]@{ kind = 'system memory'; written = ''; modules = 0; lsass = $null; first_module = ''; note = '' } }
      if ($mark -cne 'MDMP') { return $null }
      $r = [ordered]@{ kind = 'process dump'; written = ''; modules = 0; lsass = $null; first_module = ''; note = '' }
      $stamp = [int64][BitConverter]::ToUInt32($h, 20); if ($stamp) { $r.written = ([DateTime]'1970-01-01').AddSeconds($stamp).ToString('yyyy-MM-ddTHH:mm:ssZ') }
      $n = [int64][BitConverter]::ToUInt32($h, 8); $dir = $null
      if ($n -gt 0 -and $n -le 4096) { $dir = & $take ([int64][BitConverter]::ToUInt32($h, 12)) ([int]($n * 12)) }
      if ($null -eq $dir) { $r.note = 'its directory could not be read'; return $r }
      for ($i = 0; $i -lt $n; $i++) {
        if ([BitConverter]::ToUInt32($dir, 12 * $i) -ne 4) { continue }                       # 4: ModuleListStream
        $at = [int64][BitConverter]::ToUInt32($dir, 12 * $i + 8); $c = & $take $at 4
        if ($null -eq $c) { break }
        $count = [int64][BitConverter]::ToUInt32($c, 0); $r.modules = $count
        if ($count -le 0 -or $count -gt 20000) { break }
        $list = & $take ($at + 4) ([int]($count * 108)); if ($null -eq $list) { break }        # MINIDUMP_MODULE, 108 bytes; the name's place is at 20
        $r.lsass = $false; $bad = 0
        for ($j = 0; $j -lt $count; $j++) {
          $s = [int64][BitConverter]::ToUInt32($list, 108 * $j + 20); $l = & $take $s 4
          $size = $(if ($null -eq $l) { [int64]0 } else { [int64][BitConverter]::ToUInt32($l, 0) }); $t = $(if ($size -gt 0 -and $size -le 2048) { & $take ($s + 4) ([int]$size) } else { $null })
          if ($null -eq $t) { $bad++; continue }
          $name = [System.Text.Encoding]::Unicode.GetString($t).TrimEnd([char]0) -replace '[\x00-\x1f]', '?'
          if ($j -eq 0) { $r.first_module = $name }
          # its own library, or its program in Windows' own folder: a program of that name elsewhere is not LSASS
          if (($name -split '[\\/]')[-1] -ieq 'lsasrv.dll' -or $name -match '(?i)\\system32\\lsass\.exe$') { $r.lsass = $true }
        }
        if ($bad -and -not $r.lsass) { $r.lsass = $null; $r.note = "$bad name(s) in its list of modules could not be read" }
        return $r
      }
      $r.note = 'it has no list of modules that could be read'
      return $r
    } finally { $fs.Dispose() }
  }

  # Which of the large files are memory dumps, by their first bytes, whatever they are called. $files:
  # path, size, created, modified, attributes. Names that say so are opened first, then the newest.
  function Find-MemoryDumps($files, [double]$seconds) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = [ordered]@{ candidates = @($files).Count; opened = 0; not_reached = 0; kept_elsewhere = 0; kept_elsewhere_first = ''; failed = 0; seconds = 0; smallest = 1048576; places_refused = @(); last_access_setting = ''; found = @(); not_hashed = 0; list_full = $false }
    $found = New-Object System.Collections.ArrayList
    foreach ($f in @($files | Sort-Object @{ Expression = { -not ($_.path -match '(?i)\.[mh]?dmp$|lsass') } }, @{ Expression = { $_.created }; Descending = $true })) {
      if ($sw.Elapsed.TotalSeconds -ge $seconds) { $r.not_reached++; continue }
      if ($f.attributes -band 4460544) { if (-not $r.kept_elsewhere) { $r.kept_elsewhere_first = $f.path }; $r.kept_elsewhere++; continue }        # kept in the cloud: opening it would fetch it
      $d = $null; $r.opened++
      try { $d = Read-DumpHeader $f.path } catch { $r.failed++; continue }
      if (-not $d) { continue }
      if ($found.Count -ge 500) { $r.list_full = $true; continue }
      $d.path = $f.path; $d.size = $f.size; $d.created = $f.created; $d.modified = $f.modified; $d.sha256 = ''
      [void]$found.Add($d)
    }
    foreach ($d in @($found | Sort-Object @{ Expression = { $_.lsass -ne $true } })) {          # LSASS's own first
      if ($sw.Elapsed.TotalSeconds -ge $seconds -or $d.size -gt 4GB) { $r.not_hashed++; continue }
      $sha = [System.Security.Cryptography.SHA256]::Create(); $fs = $null; $whole = $false
      try {                                                                  # in pieces, so that one large file cannot run past the time
        $fs = New-Object System.IO.FileStream($d.path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete')); $buf = New-Object byte[] 4194304
        while ($sw.Elapsed.TotalSeconds -lt $seconds) { $n = $fs.Read($buf, 0, $buf.Length); if ($n -le 0) { $whole = $true; break }; [void]$sha.TransformBlock($buf, 0, $n, $null, 0) }
        if ($whole) { [void]$sha.TransformFinalBlock($buf, 0, 0); $d.sha256 = [BitConverter]::ToString($sha.Hash) -replace '-', '' }
      } catch { } finally { if ($fs) { $fs.Dispose() }; $sha.Dispose() }
      if (-not $whole) { $r.not_hashed++ }
    }
    $r.found = @($found); $r.seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    return $r
  }

  function Read-FileScan([string[]]$roots, [int]$seconds, $toolNames, [string[]]$skip, [string[]]$dumpPlaces = @(), [string[]]$dumpTrees = @()) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $all = $seconds
    if ($seconds -gt 0) { $seconds = [int][math]::Ceiling($seconds * 0.7) }        # the rest is for the first bytes of large files
    $tools = @{}; foreach ($t in $toolNames) { $tools["$t".ToLower()] = $true }
    $skipSet = @{}; foreach ($s in $skip) { if ($s) { $skipSet["$s".TrimEnd('\', '/').ToLower()] = $true } }
    $ext = @{}; $appended = @{}; $repeat = @{}
    $archives = New-Object System.Collections.ArrayList; $named = New-Object System.Collections.ArrayList
    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    foreach ($r in $roots) { $queue.Enqueue($r) }
    $files = 0; $dirs = 0; $denied = 0; $failed = 0; $archiveCount = 0; $hashed = 0; $firstError = ''
    $links = 0; $repeatFull = $false; $appendedFull = $false; $out = $false
    $large = New-Object System.Collections.ArrayList; $largeLeft = 0
    while ($queue.Count -gt 0 -and -not $out -and $sw.Elapsed.TotalSeconds -lt $seconds) {
      $d = $queue.Dequeue()
      # read entry by entry: a folder can hold more files than fit in memory or in the time left
      $items = $null
      try { $items = (New-Object System.IO.DirectoryInfo $d).EnumerateFileSystemInfos().GetEnumerator() }
      catch {
        $st = Get-FailureState $_
        if ($st -eq 'denied') { $denied++ } elseif ($st -ne 'absent') { $failed++ }
        if (-not $firstError -and $st -ne 'absent') { $firstError = "${d}: $($_.Exception.GetBaseException().Message)" }
        continue
      }
      $dirs++
      while ($true) {
        try { if (-not $items.MoveNext()) { break } } catch {
          if ((Get-FailureState $_) -eq 'denied') { $denied++ } else { $failed++ }
          if (-not $firstError) { $firstError = "${d}: $($_.Exception.GetBaseException().Message)" }
          break
        }
        $f = $items.Current
        if (($files % 256) -eq 0 -and $sw.Elapsed.TotalSeconds -ge $seconds) { $out = $true; break }
        $attr = [int]$f.Attributes
        if ($attr -band 16) {                                   # a folder
          if ($attr -band 1024) { $links++ }                    # a link or a mounted volume: not followed
          elseif (-not $skipSet.ContainsKey($f.FullName.ToLower())) { $queue.Enqueue($f.FullName) }
          continue
        }
        $files++
        $n = $f.Name; $e = $f.Extension.ToLower(); $len = [int64]$f.Length
        if ($len -ge 1048576 -or ($len -ge 32 -and ($e -eq '.dmp' -or $e -eq '.mdmp' -or $n -like '*lsass*'))) {
          if ($large.Count -lt 100000) { [void]$large.Add(@{ path = $f.FullName; size = $len; created = $f.CreationTimeUtc.ToString('o'); modified = $f.LastWriteTimeUtc.ToString('o'); attributes = $attr }) } else { $largeLeft++ }
        }
        $x = $ext[$e]; if ($null -eq $x) { $ext[$e] = 1 } else { $ext[$e] = $x + 1 }
        $m = $AppendedRx.Match($n)
        if ($m.Success -and -not $OrdinarySecond.ContainsKey($m.Groups[2].Value.ToLower())) {
          $k = $m.Groups[2].Value.ToLower(); $w = $f.LastWriteTimeUtc
          $a = $appended[$k]
          if ($null -eq $a -and $appended.Count -ge 2000) { $appendedFull = $true; continue }
          if ($null -eq $a) { $a = @{ count = 0; first = $w; last = $w; minutes = @{}; folders = @{}; samples = (New-Object System.Collections.ArrayList); bytes = [int64]0 }; $appended[$k] = $a }
          $a.count++; $a.bytes += $len
          if ($w -lt $a.first) { $a.first = $w }; if ($w -gt $a.last) { $a.last = $w }
          $min = $w.ToString('yyyy-MM-ddTHH:mm'); if ($a.minutes.ContainsKey($min)) { $a.minutes[$min]++ } elseif ($a.minutes.Count -lt 5000) { $a.minutes[$min] = 1 }
          if ($a.folders.Count -lt 5000) { $a.folders[$d] = $true }
          if ($a.samples.Count -lt 5) { [void]$a.samples.Add($f.FullName) }
        }
        if ($len -gt 0 -and $len -le 65536 -and @('.txt', '.hta', '.html', '.htm', '.rtf', '.url') -contains $e) {
          $k = "$($n.ToLower())|$len"; $c = $f.CreationTimeUtc
          $p = $repeat[$k]
          if ($null -eq $p -and $repeat.Count -ge 50000) { $repeatFull = $true }
          elseif ($null -eq $p) { $repeat[$k] = @{ name = $n; size = $len; folders = 1; first = $c; last = $c; sample = $f.FullName } }
          else { $p.folders++; if ($c -lt $p.first) { $p.first = $c }; if ($c -gt $p.last) { $p.last = $c } }
        }
        $ln = $n.ToLower()
        if ($len -ge 10485760 -and @('.7z', '.zip', '.rar', '.tar', '.gz', '.tgz', '.cab', '.001') -contains $e) {
          $archiveCount++
          if ($archives.Count -lt 500) {
            [void]$archives.Add([ordered]@{ path = $f.FullName; name = $n; size = $len; created = $f.CreationTimeUtc.ToString('o'); modified = $f.LastWriteTimeUtc.ToString('o') })
          }
        }
        if ($named.Count -lt 500 -and ($tools.ContainsKey($ln) -or $ln -eq 'ntds.dit' -or $ln -eq 'rclone.conf' -or $ln -eq 'winscp.ini' -or
            ($e -eq '.log' -and $ln -like '*rclone*') -or $ln -like 'advanced_ip_scanner*' -or $ln -like 'anydesk*.exe')) {
          $sha1 = ''; $sha256 = ''
          # a file kept in the cloud (offline / recall on access) is never opened: that would download it
          if ($e -eq '.exe' -and $len -le 209715200 -and $hashed -lt 100 -and -not ($attr -band 4460544) -and $sw.Elapsed.TotalSeconds -lt $seconds) {
            try { $sha1 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA1 -ErrorAction Stop).Hash
                  $sha256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash; $hashed++ } catch { }
          }
          [void]$named.Add([ordered]@{ path = $f.FullName; name = $n; size = $len; created = $f.CreationTimeUtc.ToString('o')
                                       modified = $f.LastWriteTimeUtc.ToString('o'); sha1 = $sha1; sha256 = $sha256 })
        }
      }
    }
    # the text of a repeated file is read only for the few that can be a ransom note: written while
    # at least 100 files in 5 folders gained one extension, or within the hour
    $mass = @($appended.Values | Where-Object { $_.count -ge 100 -and $_.folders.Count -ge 5 }); $read = 0
    $notes = @($repeat.Values | Where-Object { $_.folders -ge 5 } | Sort-Object { - $_.folders } | Select-Object -First 200 | ForEach-Object {
      $text = ''; $sha = ''
      $born = $_.first
      if ($read -lt 3 -and @($mass | Where-Object { $born -ge $_.first.AddHours(-1) -and $born -le $_.last.AddHours(1) }).Count -and -not (Test-KeptElsewhere $_.sample)) {
        $read++
        try {
          $sha = (Get-FileHash -LiteralPath $_.sample -Algorithm SHA256 -ErrorAction Stop).Hash
          $rd = New-Object System.IO.StreamReader($_.sample, $true)
          try { $buf = New-Object char[] 1500; $got = $rd.Read($buf, 0, 1500); $text = New-Object string($buf, 0, $got) } finally { $rd.Dispose() }
        } catch { }
      }
      [ordered]@{ name = $_.name; size = $_.size; folders = $_.folders; first_created = $_.first.ToString('o'); last_created = $_.last.ToString('o')
                  sample = $_.sample; sha256 = $sha; text = $text } })
    $app = @($appended.GetEnumerator() | Where-Object { $_.Value.count -ge 5 } | Sort-Object { - $_.Value.count } | Select-Object -First 50 | ForEach-Object {
      $v = $_.Value
      [ordered]@{ extension = $_.Key; count = $v.count; bytes = $v.bytes; folders = $v.folders.Count; first_modified = $v.first.ToString('o')
                  last_modified = $v.last.ToString('o'); samples = @($v.samples)
                  minutes = @($v.minutes.GetEnumerator() | Sort-Object Name | ForEach-Object { [ordered]@{ minute = "$($_.Name)Z"; count = $_.Value } }) } })
    # the places in the Windows folder where dumps are written, without their subfolders
    $refusedPlaces = New-Object System.Collections.ArrayList
    foreach ($d in @($dumpPlaces) + @($dumpTrees)) {
      try {
        $deep = $(if ($dumpTrees -contains $d) { [System.IO.SearchOption]::AllDirectories } else { [System.IO.SearchOption]::TopDirectoryOnly })
        foreach ($f in (New-Object System.IO.DirectoryInfo $d).EnumerateFiles('*', $deep)) {
          if ($large.Count -ge 150000) { $largeLeft++; break }
          if ($f.Length -ge 1048576 -or $f.Name -match '(?i)\.[mh]?dmp$|lsass.*\.(?!exe|dll|mui|pf)') { [void]$large.Add(@{ path = $f.FullName; size = [int64]$f.Length; created = $f.CreationTimeUtc.ToString('o'); modified = $f.LastWriteTimeUtc.ToString('o'); attributes = [int]$f.Attributes }) }
        }
      } catch { [void]$refusedPlaces.Add("${d}: $($_.Exception.GetBaseException().Message)") }
    }
    $once = @{}; $large = @($large | Where-Object { $k = $_.path.ToLower(); if ($once.ContainsKey($k)) { $false } else { $once[$k] = $true; $true } })
    $dumps = Find-MemoryDumps $large ([math]::Max($all - $sw.Elapsed.TotalSeconds, 0.2 * $all)); $dumps.not_reached += $largeLeft; $dumps.places = @($dumpPlaces) + @($dumpTrees); $dumps.places_refused = @($refusedPlaces)
    # opening a file can move its last access time where Windows keeps those: the setting says whether it does
    try { $dumps.last_access_setting = "$((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name NtfsDisableLastAccessUpdate -ErrorAction Stop).NtfsDisableLastAccessUpdate)" } catch { }
    return [ordered]@{
      dumps = $dumps
      complete = ($queue.Count -eq 0 -and -not $out); links_not_followed = $links
      lists_full = @($(if ($repeatFull) { 'repeated files' }) + $(if ($appendedFull) { 'added extensions' }) | Where-Object { $_ }); seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1); budget_seconds = $seconds; roots = @($roots); skipped = @($skip)
      files = $files; folders = $dirs; folders_left = $queue.Count; folders_denied = $denied; folders_failed = $failed; first_error = $firstError
      archives = $archives; archive_count = $archiveCount; named = $named; appended_extensions = $app; repeated_files = $notes
      extensions = @($ext.GetEnumerator() | Sort-Object { - $_.Value } | Select-Object -First 200 | ForEach-Object { [ordered]@{ extension = $_.Key; count = $_.Value } })
    }
  }

  # ---- transfer tools' own settings (v2.9): where they were pointed, never their secrets ----
  # Nothing is copied because it "looks harmless". A value is kept only when the whole of it
  # has the form of a host, a port, an account name or a type; anything else is dropped. For a
  # stored secret the package says only that the setting was there.
  $SafeRemoteKeys = @('type', 'provider', 'region', 'endpoint', 'host', 'port', 'user', 'url', 'remote', 'vendor')
  $KnownSecretKeys = @{}
  foreach ($x in @('pass', 'password', 'password2', 'token', 'client_id', 'client_secret', 'access_key_id', 'secret_access_key', 'session_token',
                   'sas_url', 'key', 'key_pem', 'key_file', 'key_file_pass', 'service_account_file', 'service_account_credentials', 'bearer_token',
                   'account', 'api_key', 'api_password', 'auth', 'application_credential_secret', '2fa', 'session_id', 'master_key', 'access_token',
                   'refresh_token', 'cookie', 'link_password', 'file_password', 'folder_password')) { $KnownSecretKeys[$x] = $true }
  function Get-HostOnly([string]$v) {
    # host[:port] out of a host or an address; '' when that is not certain
    $v = "$v".Trim() -replace '^[A-Za-z][A-Za-z0-9+.\-]*://', ''
    $cut = $v.IndexOfAny([char[]]'/?#\')
    $auth = if ($cut -ge 0) { $v.Substring(0, $cut) } else { $v }
    if ($cut -ge 0 -and $v.Substring($cut).Contains('@')) { return '' }        # a password with a slash in it: not certain where the host starts
    if ($auth.Contains('@')) { $auth = $auth.Substring($auth.LastIndexOf('@') + 1) }
    if ($auth -match '^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,250}[A-Za-z0-9])?)(:\d{1,5})?$') { return $auth }
    return ''
  }
  function Get-SafeSetting([string]$key, [string]$v) {
    $v = "$v".Trim()
    switch ($key) {
      { @('host', 'endpoint', 'url') -contains $_ } { return (Get-HostOnly $v) }
      'port' { if ($v -match '^\d{1,5}$') { return $v }; return '' }
      'user' {
        # an account name, and nothing that has the look of a key or token used in its place
        if ($v -cmatch '^[A-Z0-9]{16,}$' -or $v -match '^[0-9a-f]{16,}$' -or
            ($v -notmatch '[@\\]' -and $v.Length -ge 12 -and $v -cmatch '[a-z]' -and $v -cmatch '[A-Z]' -and $v -match '\d')) { return '' }
        if ($v -match '^[A-Za-z0-9._+\-]{1,64}(?:[@\\][A-Za-z0-9._\-]{1,100})?$') { return $v }; return ''
      }
      'remote' {   # the remote another one wraps: its name, or the type of one written out in place
        if ($v -match '^([A-Za-z0-9_][A-Za-z0-9_ .+\-]{0,60}):') { return "$($Matches[1]):" }
        if ($v -match '^:([a-z0-9]{1,30})\b') { return ":$($Matches[1])" }
        return ''
      }
      default { if ($v -match '^[A-Za-z0-9._\-]{1,40}$') { return $v }; return '' }
    }
  }
  function Get-SafeName([string]$v) {
    # a site's or remote's own name, typed by a person: a plain name, or user@host as WinSCP writes it
    $v = "$v".Trim()
    if ($v -match '^[A-Za-z0-9_][A-Za-z0-9_ .+()/\-]{0,80}$' -or $v -match '^[A-Za-z0-9._\-]{1,64}@[A-Za-z0-9.\-]{1,100}$') { return $v }
    return '(a name that was not kept)'
  }
  function ConvertFrom-RcloneConfig([string[]]$lines) {
    if (@($lines | Where-Object { $_ -match '^\s*RCLONE_ENCRYPT_V\d' -or $_ -match 'Encrypted rclone configuration' }).Count) {
      return @{ encrypted = $true; remotes = @() }
    }
    $list = New-Object System.Collections.ArrayList; $cur = $null
    foreach ($l in $lines) {
      if ($l -match '^\s*[;#]') { continue }
      if ($l -match '^\s*\[(.+)\]\s*$') {
        $cur = [ordered]@{ name = (Get-SafeName $Matches[1]); settings = [ordered]@{}; secrets_present = (New-Object System.Collections.ArrayList) }
        [void]$list.Add($cur); continue
      }
      if ($null -ne $cur -and $l -match '^\s*([A-Za-z0-9_\-]+)\s*=\s*(.*)$') {
        $k = $Matches[1].ToLower(); $v = $Matches[2]
        if ($SafeRemoteKeys -contains $k) { $cur.settings[$k] = Get-SafeSetting $k $v }
        elseif ($v.Trim()) {
          # a name this list does not know can itself be part of a wrapped key: it is never written down
          $w = if ($KnownSecretKeys.ContainsKey($k)) { $k } else { 'another setting' }
          if (-not $cur.secrets_present.Contains($w)) { [void]$cur.secrets_present.Add($w) }
        }
      }
    }
    # a WebDAV share can use its token as the account name: never kept for that type
    foreach ($r in $list) { if ("$($r.settings['type'])" -eq 'webdav' -and $r.settings['user']) { $r.settings.Remove('user'); [void]$r.secrets_present.Add('another setting') } }
    return @{ encrypted = $false; remotes = @($list) }
  }
  function ConvertFrom-WinScpIni([string[]]$lines) {
    $list = New-Object System.Collections.ArrayList; $cur = $null
    foreach ($l in $lines) {
      if ($l -match '^\s*\[(.+)\]\s*$') {
        $cur = $null
        if ($Matches[1] -match '^Sessions\\(.+)$') {
          $cur = [ordered]@{ name = (Get-SafeName ([uri]::UnescapeDataString($Matches[1]))); settings = [ordered]@{}; secrets_present = (New-Object System.Collections.ArrayList) }
          [void]$list.Add($cur)
        }
        continue
      }
      if ($null -ne $cur -and $l -match '^\s*([A-Za-z0-9]+)=(.*)$') { Add-WinScpSetting $cur $Matches[1] $Matches[2] }
    }
    return @($list)
  }
  function Add-WinScpSetting($session, [string]$name, [string]$value) {
    switch ($name) {
      'HostName' { $session.settings['host'] = Get-SafeSetting 'host' $value }
      'UserName' { $session.settings['user'] = Get-SafeSetting 'user' $value }
      'PortNumber' { $session.settings['port'] = Get-SafeSetting 'port' $value }
      default {
        if ($name -match '^[A-Za-z0-9]{1,40}$' -and $name -match 'password|passphrase|secret' -and $value) { [void]$session.secrets_present.Add($name) }
      }
    }
  }
  function Read-LogCounts([string]$path, [string]$pattern, [string]$keep = '', [int]$most = 5) {
    # how many lines match, in the last 50 MB and within 20 seconds; and, when $keep is given,
    # only the parts of a line that $keep names (numbers and a date), never the line itself
    $q = New-Object 'System.Collections.Generic.Queue[string]'; $n = 0; $cutoff = 52428800
    $rx = New-Object System.Text.RegularExpressions.Regex($pattern, 'IgnoreCase')
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $partial = $false
    $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
    try {
      if ($fs.Length -gt $cutoff) { [void]$fs.Seek(-$cutoff, [System.IO.SeekOrigin]::End); $partial = $true }
      $rd = New-Object System.IO.StreamReader($fs)
      while ($null -ne ($l = $rd.ReadLine())) {
        if ($sw.Elapsed.TotalSeconds -gt 20) { $partial = $true; break }
        if (-not $rx.IsMatch($l)) { continue }
        $n++
        if ($keep -and $l -match $keep) {
          $day = if ($l -match '^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)') { "$($Matches[1]) " } else { '' }
          [void]($l -match $keep)
          $q.Enqueue("$day$($Matches[0])"); if ($q.Count -gt $most) { [void]$q.Dequeue() }
        }
      }
    } finally { $fs.Dispose() }
    return @{ count = $n; lines = @($q); partial = $partial }
  }
  # A file kept in the cloud (offline, or recalled when opened) is never opened: that would download it.
  function Test-KeptElsewhere([string]$path) {
    try { return [bool]([int][System.IO.File]::GetAttributes($path) -band 4460544) } catch { return $false }
  }
  function New-ToolFile([string]$tool, [string]$kind, [string]$path) {
    $r = [ordered]@{ tool = $tool; kind = $kind; path = $path; size = $null; created = ''; modified = ''; sha256 = ''; encrypted = $false
                     remotes = @(); lines = @(); line_count = 0; partial = $false; error = '' }
    try {
      $i = Get-Item -LiteralPath $path -Force -ErrorAction Stop
      $r.size = [int64]$i.Length; $r.created = $i.CreationTimeUtc.ToString('o'); $r.modified = $i.LastWriteTimeUtc.ToString('o')
      if (Test-KeptElsewhere $path) { $r.error = 'kept in the cloud, not opened' }
      elseif ($i.Length -le 209715200) { $r.sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash }
    } catch { $r.error = "$($_.Exception.Message)".Trim() }
    return $r
  }

  function Cat-RegKey([string]$key) {
    $k = $key.ToLower()
    if ($k -like '*\run') { 'run' }
    elseif ($k -like '*\services\*') { 'service' }
    elseif ($k -like '*usbstor*') { 'usbstor' }
    else { 'other' }
  }

  # Human-readable label per event id. Rendering $_.Message forces Get-WinEvent to load
  # each provider's message metadata and format the event — the dominant cost of a
  # collection. `detail` is built from this static map plus the event's own fields.
  $EventLabels = @{
    4624 = 'An account was successfully logged on';     4625 = 'An account failed to log on'
    4648 = 'A logon was attempted using explicit credentials'
    4697 = 'A service was installed in the system'
    4672 = 'Special privileges assigned to new logon';  4688 = 'A new process has been created'
    4656 = 'A handle to an object was requested';       4663 = 'An attempt was made to access an object'
    4610 = 'An authentication package was loaded by the Local Security Authority'
    4614 = 'A notification package was loaded by the Security Account Manager'
    4622 = 'A security package was loaded by the Local Security Authority'
    4720 = 'A user account was created';                4726 = 'A user account was deleted'
    4732 = 'A member was added to a security-enabled local group'
    4698 = 'A scheduled task was created';              4699 = 'A scheduled task was deleted'
    1102 = 'The audit log was cleared'
    7045 = 'A new service was installed';               7040 = 'Service start type was changed'
    104  = 'Event log was cleared';                     4104 = 'PowerShell script block logged'
    4728 = 'A member was added to a security-enabled global group'
    4756 = 'A member was added to a security-enabled universal group'
    4738 = 'A user account was changed';                4724 = "An attempt was made to reset an account's password"
    4768 = 'A Kerberos authentication ticket (TGT) was requested'
    4769 = 'A Kerberos service ticket was requested';   4771 = 'Kerberos pre-authentication failed'
    4776 = 'The computer attempted to validate the credentials for an account'
    4662 = 'An operation was performed on an object';   5136 = 'A directory service object was modified'
    5140 = 'A network share object was accessed'
    5145 = 'A network share object was checked to see whether client can be granted desired access'
  }
  $RdpLog = 'Microsoft-Windows-TerminalServices-RDPClient/Operational'
  $TaskLog = 'Microsoft-Windows-TaskScheduler/Operational'
  $SysmonLog = 'Microsoft-Windows-Sysmon/Operational'
  $DefenderLog = 'Microsoft-Windows-Windows Defender/Operational'
  $CiLog = 'Microsoft-Windows-CodeIntegrity/Operational'
  $RcmLog = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
  $LsmLog = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
  $ClassicPsLog = 'Windows PowerShell'
  # the extended rights a DCSync asks for, by the GUID 4662 records
  $ReplicationRights = @{
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes'
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes-All'
    '89e95b76-444d-4c62-991a-0facbeda640c' = 'DS-Replication-Get-Changes-In-Filtered-Set'
  }

  # Named EventData (and UserData) of an event, Name -> value, from its XML. Field order
  # differs between Windows versions, so names are preferred to positions everywhere.
  # '__values' holds every value in document order (for events whose data is unnamed).
  # Read-only and bulletproof: any failure returns an empty table, never throws.
  function Get-EventDataMap($evt) {
    $map = @{}
    $vals = New-Object System.Collections.ArrayList
    try {
      $x = [xml]$evt.ToXml()
      $i = 0
      foreach ($d in @($x.Event.EventData.Data)) {
        if ($null -eq $d) { continue }
        $v = if ($d -is [string]) { $d } else { [string]$d.'#text' }
        $n = if ($d -is [string]) { '' } else { [string]$d.Name }
        if (-not $n) { $n = "Data$i" }
        $map[$n] = $v; [void]$vals.Add($v); $i++
      }
      $ud = $x.Event.UserData
      if ($ud -and $ud.HasChildNodes) {
        foreach ($c in @($ud.FirstChild.ChildNodes)) {
          if ($c.LocalName) { $map[[string]$c.LocalName] = [string]$c.InnerText; [void]$vals.Add([string]$c.InnerText) }
        }
      }
    } catch { }
    $map['__values'] = @($vals)
    return $map
  }

  # One EventData field: by name, else by position (index per event id; -1 = none).
  function Get-Field($map, $evt, [string]$name, [int]$index = -1) {
    if ($map.ContainsKey($name)) { return [string]$map[$name] }
    try { if ($index -ge 0 -and $evt.Properties.Count -gt $index) { return [string]$evt.Properties[$index].Value } } catch { }
    return ''
  }

  # Positional value, for the busy-ID fast path (no XML rendering).
  function Get-Prop($evt, [int]$index) {
    try { if ($index -ge 0 -and $evt.Properties.Count -gt $index) { return [string]$evt.Properties[$index].Value } } catch { }
    return ''
  }

  function Clean([string]$v) { if (@('-', '', $null) -contains $v) { '' } else { $v.Trim() } }

  # The executable a service ImagePath (or any command line) starts, as a file name.
  function Get-ImageName([string]$command) {
    $c = "$command".Trim()
    if (-not $c) { return '' }
    if ($c -like '%comspec%*') { return 'cmd.exe' }
    $m = [regex]::Match($c, '^\s*"?([^"]*?\.(exe|com|bat|cmd|ps1|dll|sys|scr))\b', 'IgnoreCase')
    $path = if ($m.Success) { $m.Groups[1].Value } else { ($c.Trim('"') -split '\s+')[0] }
    return ($path -split '[\\/]')[-1]
  }

  # A scheduled task's definition (the TaskContent XML of 4698/4699): what it runs,
  # who it runs as, who registered it.
  function Read-TaskContent([string]$xmlText) {
    $out = @{ command = ''; principal = ''; author = '' }
    try {
      $t = [xml]$xmlText
      $acts = @($t.Task.Actions.Exec | Where-Object { $_ } | ForEach-Object { ("$($_.Command) $($_.Arguments)").Trim() })
      $out.command = ($acts -join '; ')
      $p = @($t.Task.Principals.Principal)[0]
      if ($p) { $out.principal = "$($p.UserId)" }
      $out.author = "$($t.Task.RegistrationInfo.Author)"
    } catch { }
    return $out
  }

  function SidToName([string]$sid) {
    try { return (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return '' }
  }

  # One event in the analyzer's normalized shape. Every key is present on every row;
  # fields that do not apply to an event are "".
  function ConvertTo-AfaEvent($evt, [string]$log) {
    $eid = [int]$evt.Id
    $d = Get-EventDataMap $evt
    $r = [ordered]@{
      ts = $evt.TimeCreated.ToUniversalTime().ToString('o'); event_id = $eid; channel = $log
      computer = $env:COMPUTERNAME; user = ''; process = ''; parent_process = ''; cmdline = ''; dst_ip = ''; detail = ''
      logon_type = ''; src_ip = ''; src_host = ''
      subject_user = ''; target_host = ''; target_info = ''; net_address = ''; service_name = ''
      target_domain = ''; auth_package = ''; logon_process = ''; logon_id = ''; subject_logon_id = ''
      task_name = ''; client_process_id = ''; rpc_locality = ''; account_hash = ''
      record_id = ''; provider = ''; status = ''; encryption_type = ''; properties = ''; target_file = ''
    }
    # the record's own number in its log (EventRecordID): with the raw .evtx export it
    # points another examiner at the exact row this one came from
    try { if ($null -ne $evt.RecordId) { $r.record_id = [long]$evt.RecordId } } catch { }
    try { if ($evt.ProviderName) { $r.provider = [string]$evt.ProviderName } } catch { }
    $label = $EventLabels[$eid]; if (-not $label) { $label = "Event $eid" }
    $vals = @($d['__values'] | Where-Object { $_ })

    if ($log -eq 'Security' -or $log -eq 'System') {
      switch ($eid) {
        4624 {
          $r.user = Get-Field $d $evt 'TargetUserName' 5; $r.target_domain = Clean (Get-Field $d $evt 'TargetDomainName' 6)
          $r.logon_id = Get-Field $d $evt 'TargetLogonId' 7; $r.logon_type = Get-Field $d $evt 'LogonType' 8
          $r.logon_process = Clean (Get-Field $d $evt 'LogonProcessName' 9); $r.auth_package = Clean (Get-Field $d $evt 'AuthenticationPackageName' 10)
          $r.src_host = Clean (Get-Field $d $evt 'WorkstationName' 11); $r.src_ip = Clean (Get-Field $d $evt 'IpAddress' 18)
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 1); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 3
        }
        4625 {
          $r.user = Get-Field $d $evt 'TargetUserName' 5; $r.target_domain = Clean (Get-Field $d $evt 'TargetDomainName' 6)
          $r.logon_type = Get-Field $d $evt 'LogonType' 10; $r.logon_process = Clean (Get-Field $d $evt 'LogonProcessName' 11)
          $r.auth_package = Clean (Get-Field $d $evt 'AuthenticationPackageName' 12)
          $r.src_host = Clean (Get-Field $d $evt 'WorkstationName' 13); $r.src_ip = Clean (Get-Field $d $evt 'IpAddress' 19)
        }
        { @(4656, 4663) -contains $eid } {   # a handle to LSASS (nothing else is kept): who, with which rights, and whether Windows gave it
          $r.user = Clean (Get-Field $d $evt 'SubjectUserName' 1); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 3
          $r.target_info = Get-Field $d $evt 'ObjectName'; $prog = Get-Field $d $evt 'ProcessName'
          $r.process = ($prog -split '\\')[-1]; $r.client_process_id = Get-Field $d $evt 'ProcessId'
          try { $r.status = $(if (([int64]$evt.Keywords -band 0x10000000000000) -ne 0) { 'refused' } else { 'granted' }) } catch { }
          $r.properties = "AccessMask=$(Get-Field $d $evt 'AccessMask'); Program=$prog"
          $r.detail = "$($r.process) $(if ($eid -eq 4656) { 'asked for' } else { 'used' }) a handle to $($r.target_info), access $(Get-Field $d $evt 'AccessMask')$(if ($r.status -eq 'refused') { ', refused' })"
        }
        { @(4610, 4614, 4622) -contains $eid } {
          $r.target_info = Clean ([string]@($vals)[0]); $r.detail = "${label}: $($r.target_info)"
        }
        12 { $r.detail = "Wininit: LSASS was started as a protected process, level $(@($vals)[0])"; $r.target_info = "$(@($vals)[0])" }
        4648 {  # explicit credentials, logged on the SOURCE of a remote logon
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 1); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 3
          $r.user = Get-Field $d $evt 'TargetUserName' 5; $r.target_domain = Clean (Get-Field $d $evt 'TargetDomainName' 6)
          $r.target_host = Clean (Get-Field $d $evt 'TargetServerName' 8); $r.target_info = Clean (Get-Field $d $evt 'TargetInfo' 9)
          $r.cmdline = Clean (Get-Field $d $evt 'ProcessName' 11); $r.net_address = Clean (Get-Field $d $evt 'IpAddress' 12)
          if ($r.cmdline) { $r.process = ($r.cmdline -split '\\')[-1] }
        }
        4672 {
          $r.user = Get-Field $d $evt 'SubjectUserName' 1; $r.target_domain = Clean (Get-Field $d $evt 'SubjectDomainName' 2)
          $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 3
        }
        4688 {  # New Process: NewProcessName, CommandLine, ParentProcessName, both subjects
          $proc = Get-Field $d $evt 'NewProcessName' 5; $r.cmdline = Get-Field $d $evt 'CommandLine' 8
          $parent = Get-Field $d $evt 'ParentProcessName' 13
          if ($proc) { $r.process = ($proc -split '\\')[-1] }
          if ($parent) { $r.parent_process = ($parent -split '\\')[-1] }
          $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 3
          # the account the new process runs as (Target), when it differs from its creator
          $tu = Clean (Get-Field $d $evt 'TargetUserName' 10)
          $r.user = if ($tu) { $tu } else { Get-Field $d $evt 'SubjectUserName' 1 }
          $tl = Get-Field $d $evt 'TargetLogonId' 12
          if ($tl -and $tl -ne '0x0') { $r.logon_id = $tl }
        }
        4697 {  # SubjectUserName, ServiceName, ServiceFileName, ServiceType, ServiceStartType, ServiceAccount
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 1); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 3
          $r.service_name = Get-Field $d $evt 'ServiceName' 4; $r.cmdline = Get-Field $d $evt 'ServiceFileName' 5
          $r.user = Get-Field $d $evt 'ServiceAccount' 8; $r.process = Get-ImageName $r.cmdline
        }
        { @(4698, 4699) -contains $eid } {
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 1); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 3
          $r.task_name = Get-Field $d $evt 'TaskName' 4
          $tc = Read-TaskContent (Get-Field $d $evt 'TaskContent' 5)
          $r.cmdline = $tc.command; $r.process = Get-ImageName $tc.command; $r.user = $tc.principal
          # Windows 10 1903 / Server 2019 and later: who made the RPC call that created it
          $r.client_process_id = Get-Field $d $evt 'ClientProcessId' 7; $r.rpc_locality = Get-Field $d $evt 'RpcCallClientLocality' 9
          $r.target_info = $tc.author
        }
        { @(4720, 4726) -contains $eid } {
          $r.user = Get-Field $d $evt 'TargetUserName' 0; $r.target_domain = Clean (Get-Field $d $evt 'TargetDomainName' 1)
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 4); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 6
        }
        { @(4728, 4732, 4756) -contains $eid } {
          $r.properties = "TargetSid=$(Get-Field $d $evt 'TargetSid' 4)"
          $member = Clean (Get-Field $d $evt 'MemberName' 0)
          if (-not $member) { $member = SidToName (Get-Field $d $evt 'MemberSid' 1) }
          if (-not $member) { $member = Get-Field $d $evt 'MemberSid' 1 }
          $r.user = $member; $r.target_info = Get-Field $d $evt 'TargetUserName' 2
          $r.target_domain = Clean (Get-Field $d $evt 'TargetDomainName' 3)
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 6); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 8
        }
        4738 {
          $r.user = Get-Field $d $evt 'TargetUserName' 1; $r.target_domain = Clean (Get-Field $d $evt 'TargetDomainName' 2)
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 5); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 7
          # only the attributes this change actually set ('-' and %%1793 mean unchanged / not set)
          $changed = foreach ($n in @('SamAccountName','DisplayName','UserPrincipalName','HomeDirectory','ScriptPath',
                                      'ProfilePath','UserWorkstations','PasswordLastSet','AccountExpires','PrimaryGroupId',
                                      'AllowedToDelegateTo','OldUacValue','NewUacValue','UserAccountControl','SidHistory')) {
            $v = Clean (Get-Field $d $evt $n)
            if ($v -and $v -ne '%%1793') { "$n=$v" }
          }
          $p = (@($changed) -join '; '); if ($p.Length -gt 600) { $p = $p.Substring(0, 600) }
          $r.properties = $p
        }
        4724 {
          $r.user = Get-Field $d $evt 'TargetUserName' 0; $r.target_domain = Clean (Get-Field $d $evt 'TargetDomainName' 1)
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 4); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 6
        }
        { @(4768, 4769, 4771) -contains $eid } {
          $r.user = Get-Field $d $evt 'TargetUserName' 0
          $r.target_info = Clean (Get-Field $d $evt 'ServiceName' $(if ($eid -eq 4768) { 3 } else { 2 }))
          $r.status = Clean (Get-Field $d $evt 'Status' $(switch ($eid) { 4768 { 6 } 4769 { 8 } default { 4 } }))
          $ip = Clean (Get-Field $d $evt 'IpAddress' $(switch ($eid) { 4768 { 9 } 4769 { 6 } default { 6 } }))
          $r.src_ip = ($ip -replace '^::ffff:', '')
          if ($eid -ne 4771) {
            $r.encryption_type = Clean (Get-Field $d $evt 'TicketEncryptionType' $(if ($eid -eq 4768) { 7 } else { 5 }))
          }
          if ($eid -eq 4768) { $r.target_domain = Clean (Get-Field $d $evt 'TargetDomainName' 1) }
          $r.properties = (@(foreach ($n in @('TicketOptions', 'PreAuthType')) {
            $v = Clean (Get-Field $d $evt $n); if ($v) { "$n=$v" } }) -join '; ')
        }
        4776 {
          $r.auth_package = Clean (Get-Field $d $evt 'PackageName' 0); $r.user = Get-Field $d $evt 'TargetUserName' 1
          $r.src_host = Clean (Get-Field $d $evt 'Workstation' 2); $r.status = Clean (Get-Field $d $evt 'Status' 3)
        }
        4662 {
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 1); $r.target_domain = Clean (Get-Field $d $evt 'SubjectDomainName' 2)
          $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 3; $r.user = $r.subject_user
          $r.target_info = Clean (Get-Field $d $evt 'ObjectName' 6)
          $props = Clean (Get-Field $d $evt 'Properties' 11)
          if ($props.Length -gt 1000) { $props = $props.Substring(0, 1000) }
          $r.properties = $props
          $rights = @($ReplicationRights.Keys | Where-Object { $props -match [regex]::Escape($_) } | ForEach-Object { $ReplicationRights[$_] })
          $r.detail = "$($EventLabels[4662]): $($r.target_info) by $($r.subject_user)"
          if ($rights.Count) { $r.detail += " (replication rights: $(@($rights | Sort-Object) -join ', '))" }
        }
        5136 {
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 4); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 6
          $r.user = $r.subject_user; $r.target_info = Clean (Get-Field $d $evt 'ObjectDN' 8)
          $op = Get-Field $d $evt 'OperationType' 14
          $opText = switch ($op) { '%%14674' { 'Value Added' } '%%14675' { 'Value Deleted' } default { $op } }
          $val = Get-Field $d $evt 'AttributeValue' 13; if ($val.Length -gt 400) { $val = $val.Substring(0, 400) }
          $r.properties = "$opText $(Get-Field $d $evt 'AttributeLDAPDisplayName' 11)=$val (class $(Get-Field $d $evt 'ObjectClass' 10))"
          $r.detail = "$($EventLabels[5136]): $($r.target_info) - $($r.properties) by $($r.subject_user)"
        }
        { @(5140, 5145) -contains $eid } {
          $r.user = Get-Field $d $evt 'SubjectUserName' 1; $r.target_domain = Clean (Get-Field $d $evt 'SubjectDomainName' 2)
          $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 3
          $r.src_ip = ((Clean (Get-Field $d $evt 'IpAddress' 5)) -replace '^::ffff:', '')
          $r.target_info = Clean (Get-Field $d $evt 'ShareName' 7)
          if ($eid -eq 5145) { $r.target_file = Clean (Get-Field $d $evt 'RelativeTargetName' 9) }
          $r.properties = "ShareLocalPath=$(Clean (Get-Field $d $evt 'ShareLocalPath' 8)); AccessMask=$(Get-Field $d $evt 'AccessMask' $(if ($eid -eq 5145) { 10 } else { 9 }))"
          $r.detail = "$($EventLabels[$eid]): $($r.target_info)"
          if ($r.target_file) { $r.detail += "\$($r.target_file)" }
          $r.detail += " by $($r.user) from $($r.src_ip)"
        }
        1102 { $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName'); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' }
        104 { $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName'); $r.target_info = Get-Field $d $evt 'Channel' }
        7045 {  # System log: ServiceName, ImagePath, ServiceType, StartType, AccountName
          $r.service_name = Get-Field $d $evt 'ServiceName' 0; $r.cmdline = Get-Field $d $evt 'ImagePath' 1
          $r.user = Get-Field $d $evt 'AccountName' 4; $r.process = Get-ImageName $r.cmdline
          # the event's UserId is the account that installed the service
          try { if ($evt.UserId) { $r.subject_user = $evt.UserId.Translate([System.Security.Principal.NTAccount]).Value } }
          catch { try { $r.subject_user = $evt.UserId.Value } catch { } }
        }
        7040 {
          $r.service_name = Get-Field $d $evt 'param1' 0
          $r.target_info = ("{0} -> {1}" -f (Get-Field $d $evt 'param2' 1), (Get-Field $d $evt 'param3' 2))
        }
      }
    } elseif ($log -eq 'Microsoft-Windows-PowerShell/Operational' -and $eid -eq 4104) {
      $text = Get-Field $d $evt 'ScriptBlockText' 2
      if ($text.Length -gt 8000) { $text = $text.Substring(0, 8000) }
      $r.cmdline = $text; $r.target_info = Get-Field $d $evt 'Path' 4
      $one = ($text -replace '\s+', ' ').Trim()
      if ($one.Length -gt 400) { $one = $one.Substring(0, 400) }
      $r.detail = "ScriptBlock: $one"
    } elseif ($log -eq $RdpLog) {
      # RDP client (mstsc) on THIS machine: 1024 the server name as typed, 1102 its
      # address, 1027 the domain it reached, 1029 hashes of the user name typed,
      # 1026 the disconnect reason
      $last = if ($vals.Count) { [string]$vals[-1] } else { '' }
      switch ($eid) {
        1024 { $r.target_host = $last; $r.detail = "RDP ClientActiveX is trying to connect to the server ($last)" }
        1102 { $r.net_address = $last; $r.detail = "The client has initiated a multi-transport connection to the server $last" }
        1027 { $r.target_info = [string]$vals[0]; $r.detail = "Connected to domain ($($vals[0])) with session $last" }
        1029 { $h = (@($vals | Where-Object { $_ -match '[A-Za-z0-9+/]{20,}=' }) + @($last))[0]
               $r.account_hash = "$h".Trim(); $r.detail = "Base64(SHA256(UserName)) is = $($r.account_hash)" }
        1026 { $r.target_info = $last; $r.detail = "RDP ClientActiveX has been disconnected (Reason= $last)" }
      }
    } elseif ($log -eq $DefenderLog) {
      # Defender's EventData names carry spaces ('Threat Name'); Path can list several
      # locations, each prefixed with its kind (file:_, containerfile:_, regkey:_)
      $r.target_info = Get-Field $d $evt 'Threat Name'; $r.cmdline = Get-Field $d $evt 'Path'
      $pn = Get-Field $d $evt 'Process Name'; if ($pn -and $pn -ne 'Unknown') { $r.process = ($pn -split '\\')[-1] }
      $r.user = Clean (Get-Field $d $evt 'Detection User')
      $r.status = Clean (Get-Field $d $evt 'Action Name')
      $r.properties = (@(foreach ($n in @('Severity Name', 'Category Name', 'Detection ID', 'Origin Name', 'Old Value', 'New Value')) {
        $v = Clean (Get-Field $d $evt $n); if ($v) { "${n}=$v" } }) -join '; ')
      if ($r.properties.Length -gt 1200) { $r.properties = $r.properties.Substring(0, 1200) }
      if (@(1121, 1122) -contains $eid) {   # attack surface reduction: ID is the rule, Path what was protected, Process Name who came
        $prog = Get-Field $d $evt 'Process Name'
        $r.target_info = (Get-Field $d $evt 'ID').Trim('{}'); $r.user = Clean (Get-Field $d $evt 'User'); $r.properties = "Rule=$($r.target_info); Program=$prog; Path=$($r.cmdline)"
        $r.detail = "Attack surface reduction rule $($r.target_info) $(if ($eid -eq 1121) { 'blocked' } else { 'would have blocked' }) $prog on $($r.cmdline)"
      }
      $sev = Get-Field $d $evt 'Severity Name'
      switch ($eid) {
        1116 { $r.detail = "Microsoft Defender detected $($r.target_info) ($sev) in $($r.cmdline)" }
        1117 { $r.detail = "Microsoft Defender took action '$($r.status)' on $($r.target_info) in $($r.cmdline)" }
        5001 { $r.detail = 'Microsoft Defender real-time protection was turned off' }
        5007 {
          $new = Get-Field $d $evt 'New Value'
          $r.target_info = $new; if ($r.target_info.Length -gt 600) { $r.target_info = $r.target_info.Substring(0, 600) }
          $r.detail = "Microsoft Defender configuration changed: $($r.target_info)"
          if ($new -match '\\Exclusions\\') { $r.detail += ' (an exclusion)' }
        }
      }
    } elseif ($log -eq $RcmLog) {
      # 1149: UserData Param1 user, Param2 domain, Param3 source address
      $r.user = Clean "$($d['Param1'])"; $r.target_domain = Clean "$($d['Param2'])"
      $r.src_ip = Clean "$($d['Param3'])"
      $r.detail = "Remote Desktop network authentication succeeded: $($r.target_domain)\$($r.user) from $($r.src_ip)"
    } elseif ($log -eq $LsmLog) {
      # 21 / 24 / 25: UserData User, SessionID, Address ('LOCAL' for a console session)
      $r.user = Clean "$($d['User'])"; $r.logon_id = Clean "$($d['SessionID'])"
      $addr = Clean "$($d['Address'])"
      if ($addr -match '^[0-9.]+$' -or $addr -match ':') { $r.src_ip = $addr } elseif ($addr -and $addr -ne 'LOCAL') { $r.src_host = $addr }
      $what = switch ($eid) { 21 { 'Remote Desktop session logon succeeded' } 24 { 'Remote Desktop session disconnected' } 25 { 'Remote Desktop session reconnection succeeded' } default { "Session event $eid" } }
      $r.detail = "${what}: $($r.user) from $addr (session $($r.logon_id))"
    } elseif ($log -eq $ClassicPsLog) {
      # 400: the engine started; the third (unnamed) value holds HostApplication=...
      $blob = if ($vals.Count -ge 3) { [string]$vals[2] } else { ($vals -join "`n") }
      $m = [regex]::Match($blob, 'HostApplication=([^\r\n]*)')
      $app = if ($m.Success) { $m.Groups[1].Value.Trim() } else { '' }
      if ($app.Length -gt 8000) { $app = $app.Substring(0, 8000) }
      $r.cmdline = $app; $r.process = Get-ImageName $app
      $ver = [regex]::Match($blob, 'EngineVersion=([^\r\n]*)'); if ($ver.Success) { $r.properties = "EngineVersion=$($ver.Groups[1].Value.Trim())" }
      $one = ($app -replace '\s+', ' ').Trim(); if ($one.Length -gt 400) { $one = $one.Substring(0, 400) }
      $r.detail = "PowerShell engine started: $one"
    } elseif ($log -eq 'Application' -or $log -eq $CiLog) {      # only events that name LSASS are read here
      $r.process = 'lsass.exe'; $one = (($vals -join '; ') -replace '\s+', ' ')
      if ($log -eq $CiLog) { $r.target_file = [string]@($vals | Where-Object { $_ -match '\\' -and $_ -notmatch 'lsass\.exe$' })[0] }
      if ($one.Length -gt 1200) { $one = $one.Substring(0, 1200) }
      $r.properties = $one
      $r.detail = $(switch ($eid) { 1000 { 'LSASS crashed' } 1001 { 'Windows Error Reporting made a report about LSASS' } 3000 { 'The end of a watched process was recorded, and it names LSASS' } 3001 { 'The end of a watched process was recorded, and it names LSASS' }
        3033 { "LSASS tried to load $($r.target_file), which is not signed as its protection asks" } 3063 { "LSASS tried to load $($r.target_file), which does not meet what its protection asks" }
        3065 { "LSASS loaded $($r.target_file), which its protection would not allow" } 3066 { "LSASS loaded $($r.target_file), which is not signed as its protection asks" } })
    } elseif ($log -eq $TaskLog) {
      $r.task_name = Get-Field $d $evt 'TaskName' 0
      $r.user = if ($d.ContainsKey('UserContext')) { [string]$d['UserContext'] } else { Get-Field $d $evt 'UserName' 1 }
      $r.detail = if ($eid -eq 106) { "User $($r.user) registered Task Scheduler task $($r.task_name)" } else { "User $($r.user) deleted Task Scheduler task $($r.task_name)" }
    }

    if (-not $r.detail) {
      $acct = $r.user
      if ($r.target_domain -and $acct -and $acct -notlike '*\*') { $acct = "$($r.target_domain)\$acct" }
      if ($eid -eq 4688) {
        $r.detail = "${label}: $($r.process)"
        if ($r.cmdline) { $r.detail += " - $($r.cmdline)" }
      } elseif (($eid -eq 4624 -or $eid -eq 4625) -and ($r.src_ip -or $r.src_host)) {
        $from = if ($r.src_host) { $r.src_host } else { $r.src_ip }
        $how = if ($r.auth_package) { ", $($r.auth_package)" } else { '' }
        $r.detail = "$label (account: $acct, type $($r.logon_type)$how) from $from"
      } elseif ($eid -eq 4648) {
        $r.detail = "${label}: $acct -> $($r.target_host)"
        if ($r.target_info) { $r.detail += " ($($r.target_info))" }
        if ($r.cmdline) { $r.detail += " by $($r.cmdline)" }
      } elseif ($eid -eq 7045 -or $eid -eq 4697) {
        $r.detail = "${label}: $($r.service_name)"
        if ($r.cmdline) { $r.detail += " ($($r.cmdline))" }
      } elseif ($eid -eq 4698 -or $eid -eq 4699) {
        $r.detail = "${label}: $($r.task_name)"
        if ($r.cmdline) { $r.detail += " -> $($r.cmdline)" }
        if ($r.subject_user) { $r.detail += " (by $($r.subject_user))" }
      } elseif (@(4728, 4732, 4756) -contains $eid) {
        $r.detail = "${label}: $($r.user) -> $($r.target_info)"
      } elseif (@(4768, 4769, 4771) -contains $eid) {
        $r.detail = "${label}: $($r.user)"
        if ($r.target_info) { $r.detail += " for $($r.target_info)" }
        if ($r.src_ip) { $r.detail += " from $($r.src_ip)" }
        if ($r.encryption_type) { $r.detail += ", encryption $($r.encryption_type)" }
        if ($r.status) { $r.detail += ", status $($r.status)" }
      } elseif ($eid -eq 4776) {
        $r.detail = "${label}: $($r.user) from $($r.src_host), status $($r.status)"
      } elseif ($eid -eq 4738 -or $eid -eq 4724) {
        $r.detail = "${label}: $acct"
        if ($r.subject_user) { $r.detail += " (by $($r.subject_user))" }
        if ($r.properties) { $r.detail += " - $($r.properties)" }
      } elseif ($eid -eq 7040) {
        $r.detail = "${label}: $($r.service_name) ($($r.target_info))"
      } elseif ($acct) {
        $r.detail = "$label (account: $acct)"
      } else {
        $r.detail = $label
      }
    }
    if (@('::1', '127.0.0.1') -contains $r.src_ip) { $r.src_ip = '' }
    if (@('::1', '127.0.0.1') -contains $r.net_address) { $r.net_address = '' }
    return $r
  }

  # SHA-256 out of a Sysmon "Hashes" string (SHA256=...,IMPHASH=...), upper-case.
  function Get-Sha256([string]$hashes) {
    $m = [regex]::Match("$hashes", 'SHA256=([0-9A-Fa-f]{64})')
    if ($m.Success) { return $m.Groups[1].Value.ToUpper() } else { return '' }
  }

  # One Sysmon event in a flat normalized shape (written to sysmon.json, read by
  # afa/sysmon.py). Every key is present on every row; fields that do not apply are "".
  # Named EventData only (Get-EventDataMap), so field-order changes between Sysmon
  # versions do not matter. Read-only and total: any failure still returns a row.
  function ConvertTo-AfaSysmonEvent($evt) {
    $eid = [int]$evt.Id
    $d = Get-EventDataMap $evt
    function F([string]$n) { if ($d.ContainsKey($n)) { Clean ([string]$d[$n]) } else { '' } }
    $r = [ordered]@{
      ts = $evt.TimeCreated.ToUniversalTime().ToString('o'); event_id = $eid; channel = 'sysmon'
      computer = $env:COMPUTERNAME; utc_time = (F 'UtcTime'); rule_name = (F 'RuleName')
      process_guid = ''; pid = ''; image = ''; user = ''
      command_line = ''; parent_image = ''; parent_pid = ''; parent_command_line = ''
      original_file_name = ''; integrity_level = ''; description = ''; product = ''; company = ''
      hashes = ''; sha256 = ''; signed = ''; signature = ''; signature_status = ''
      target_filename = ''; creation_utc = ''; previous_creation_utc = ''; ads_contents = ''
      protocol = ''; initiated = ''; src_ip = ''; src_port = ''; dest_ip = ''; dest_port = ''; dest_hostname = ''
      image_loaded = ''; device = ''
      source_image = ''; source_pid = ''; source_guid = ''; target_image = ''; target_pid = ''; target_guid = ''
      granted_access = ''; call_trace = ''; start_address = ''; start_module = ''; start_function = ''; new_thread_id = ''
      registry_event = ''; target_object = ''; details = ''; pipe_name = ''
      query_name = ''; query_status = ''; query_results = ''
      wmi_operation = ''; wmi_name = ''; wmi_type = ''; wmi_destination = ''; wmi_consumer = ''; wmi_filter = ''; wmi_query = ''
      tamper_type = ''; detail = ''
    }
    # fields common to most process-scoped Sysmon events
    $r.process_guid = (F 'ProcessGuid'); $r.pid = (F 'ProcessId'); $r.image = (F 'Image'); $r.user = (F 'User')
    switch ($eid) {
      1 {
        $r.command_line = (F 'CommandLine'); $r.parent_image = (F 'ParentImage'); $r.parent_pid = (F 'ParentProcessId')
        $r.parent_command_line = (F 'ParentCommandLine'); $r.original_file_name = (F 'OriginalFileName')
        $r.integrity_level = (F 'IntegrityLevel'); $r.description = (F 'Description'); $r.product = (F 'Product'); $r.company = (F 'Company')
        $r.hashes = (F 'Hashes'); $r.sha256 = Get-Sha256 $r.hashes
        $r.detail = "Process created: $($r.image)"; if ($r.command_line) { $r.detail += " [$($r.command_line)]" }
        if ($r.parent_image) { $r.detail += " <- $($r.parent_image)" }
      }
      2 {
        $r.target_filename = (F 'TargetFilename'); $r.creation_utc = (F 'CreationUtcTime'); $r.previous_creation_utc = (F 'PreviousCreationUtcTime')
        $r.detail = "File creation time changed: $($r.target_filename) by $($r.image) ($($r.previous_creation_utc) -> $($r.creation_utc))"
      }
      3 {
        $r.protocol = (F 'Protocol'); $r.initiated = (F 'Initiated')
        $r.src_ip = (F 'SourceIp'); $r.src_port = (F 'SourcePort')
        $r.dest_ip = (F 'DestinationIp'); $r.dest_port = (F 'DestinationPort'); $r.dest_hostname = (F 'DestinationHostname')
        $r.detail = "Network connection: $($r.image) -> $($r.dest_ip):$($r.dest_port) ($($r.protocol))"
      }
      6 {
        $r.process_guid = ''; $r.pid = ''; $r.image = ''
        $r.image_loaded = (F 'ImageLoaded'); $r.hashes = (F 'Hashes'); $r.sha256 = Get-Sha256 $r.hashes
        $r.signed = (F 'Signed'); $r.signature = (F 'Signature'); $r.signature_status = (F 'SignatureStatus')
        $r.detail = "Driver loaded: $($r.image_loaded) [signed=$($r.signed) $($r.signature_status)]"
      }
      7 {
        $r.image_loaded = (F 'ImageLoaded'); $r.original_file_name = (F 'OriginalFileName')
        $r.hashes = (F 'Hashes'); $r.sha256 = Get-Sha256 $r.hashes
        $r.signed = (F 'Signed'); $r.signature = (F 'Signature'); $r.signature_status = (F 'SignatureStatus')
        $r.description = (F 'Description'); $r.product = (F 'Product'); $r.company = (F 'Company')
        $r.detail = "Image loaded: $($r.image_loaded) into $($r.image) [signed=$($r.signed) $($r.signature_status)]"
      }
      8 {
        $r.source_image = (F 'SourceImage'); $r.source_pid = (F 'SourceProcessId'); $r.source_guid = (F 'SourceProcessGuid')
        $r.target_image = (F 'TargetImage'); $r.target_pid = (F 'TargetProcessId'); $r.target_guid = (F 'TargetProcessGuid')
        $r.start_address = (F 'StartAddress'); $r.start_module = (F 'StartModule'); $r.start_function = (F 'StartFunction'); $r.new_thread_id = (F 'NewThreadId')
        $r.image = $r.source_image; $r.pid = $r.source_pid
        $r.detail = "CreateRemoteThread: $($r.source_image) -> $($r.target_image)"
        if ($r.start_module) { $r.detail += " (start $($r.start_module))" } elseif ($r.start_address) { $r.detail += " (start 0x$($r.start_address))" }
      }
      9 {
        $r.device = (F 'Device'); $r.detail = "Raw disk access: $($r.device) by $($r.image)"
      }
      10 {
        $r.source_image = (F 'SourceImage'); $r.source_pid = (F 'SourceProcessId'); $r.source_guid = (F 'SourceProcessGUID')
        $r.target_image = (F 'TargetImage'); $r.target_pid = (F 'TargetProcessId'); $r.target_guid = (F 'TargetProcessGUID')
        $r.granted_access = (F 'GrantedAccess'); $r.call_trace = (F 'CallTrace')
        $r.image = $r.source_image; $r.pid = $r.source_pid
        $r.detail = "ProcessAccess: $($r.source_image) -> $($r.target_image) (access $($r.granted_access))"
      }
      11 {
        $r.target_filename = (F 'TargetFilename'); $r.creation_utc = (F 'CreationUtcTime')
        $r.hashes = (F 'Hashes'); $r.sha256 = Get-Sha256 $r.hashes
        $r.detail = "File created: $($r.target_filename) by $($r.image)"
      }
      { @(12, 13, 14) -contains $eid } {
        $r.registry_event = (F 'EventType'); $r.target_object = (F 'TargetObject'); $r.details = (F 'Details')
        if (-not $r.details) { $r.details = (F 'NewName') }
        $r.detail = "Registry $($r.registry_event): $($r.target_object) by $($r.image)"
        if ($r.details) { $r.detail += " = $($r.details)" }
      }
      15 {
        $r.target_filename = (F 'TargetFilename'); $r.hashes = (F 'Hash'); $r.sha256 = Get-Sha256 $r.hashes; $r.ads_contents = (F 'Contents')
        $r.detail = "Alternate data stream written: $($r.target_filename) by $($r.image)"
      }
      { @(17, 18) -contains $eid } {
        $r.registry_event = (F 'EventType'); $r.pipe_name = (F 'PipeName')
        $verb = if ($eid -eq 17) { 'created' } else { 'connected' }
        $r.detail = "Named pipe $verb : $($r.pipe_name) by $($r.image)"
      }
      19 {
        $r.image = ''; $r.pid = ''; $r.process_guid = ''
        $r.wmi_operation = (F 'Operation'); $r.wmi_name = (F 'Name'); $r.wmi_query = (F 'Query'); $r.target_object = (F 'EventNamespace')
        $r.detail = "WMI event filter $($r.wmi_operation): $($r.wmi_name) [$($r.wmi_query)]"
      }
      20 {
        $r.image = ''; $r.pid = ''; $r.process_guid = ''
        $r.wmi_operation = (F 'Operation'); $r.wmi_name = (F 'Name'); $r.wmi_type = (F 'Type'); $r.wmi_destination = (F 'Destination')
        $r.detail = "WMI consumer $($r.wmi_operation): $($r.wmi_name) ($($r.wmi_type)) -> $($r.wmi_destination)"
      }
      21 {
        $r.image = ''; $r.pid = ''; $r.process_guid = ''
        $r.wmi_operation = (F 'Operation'); $r.wmi_consumer = (F 'Consumer'); $r.wmi_filter = (F 'Filter')
        $r.detail = "WMI consumer bound to filter $($r.wmi_operation): $($r.wmi_consumer) <- $($r.wmi_filter)"
      }
      22 {
        $r.query_name = (F 'QueryName'); $r.query_status = (F 'QueryStatus'); $r.query_results = (F 'QueryResults')
        $r.detail = "DNS query: $($r.query_name) by $($r.image)"
      }
      { @(23, 26) -contains $eid } {
        $r.target_filename = (F 'TargetFilename'); $r.hashes = (F 'Hashes'); $r.sha256 = Get-Sha256 $r.hashes
        $r.detail = "File deleted: $($r.target_filename) by $($r.image)"
      }
      25 {
        $r.tamper_type = (F 'Type'); $r.detail = "Process tampering: $($r.image) ($($r.tamper_type))"
      }
      default { $r.detail = "Sysmon event $eid" }
    }
    if (-not $r.detail) { $r.detail = "Sysmon event $eid" }
    return $r
  }

  # The combination an event belongs to (who, from where, how), for the cap. The busy
  # IDs use positions (no XML rendering): this runs once per event past the cap.
  function Get-ComboKey($target, $evt) {
    if ($target.KeyIdx) {
      $p = $evt.Properties
      $parts = foreach ($i in $target.KeyIdx) { if ($p.Count -gt $i) { ([string]$p[$i].Value).ToLower() } else { '' } }
      return ($parts -join '|')
    }
    if ($target.Key) {
      $m = Get-EventDataMap $evt
      $parts = foreach ($n in $target.Key) { "$($m[$n])".ToLower() }
      $k = $parts -join '|'
      if ($k.Length -gt 512) { $k = $k.Substring(0, 512) }
      return $k
    }
    return ''
  }

  # Why an event is not read: a built-in account, a computer account (counted), or a
  # script block of this collector's own PowerShell process. '' = read it.
  function Get-SkipReason($target, $evt) {
    if ($target.Only) {
      $hit = $false
      foreach ($p in $evt.Properties) { if ("$($p.Value)".IndexOf($target.Only, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true; break } }
      if (-not $hit) { return 'other' }
      if ([int]$target.Id -eq 4656 -or [int]$target.Id -eq 4663) {            # this collector's own look at LSASS
        $m = Get-EventDataMap $evt; $n = "$($m['ProcessId'])"
        try { if ($n -and [Convert]::ToInt64($n, $(if ($n -like '0x*') { 16 } else { 10 })) -eq $PID) { return 'self' } } catch { }
      }
    }
    if ($target.Skip) {
      foreach ($k in $target.Skip.Keys) {
        if (@($target.Skip[$k]) -contains (Get-Prop $evt ([int]$k))) { return 'builtin' }
      }
    }
    if ($null -ne $target.ComputerAccountIdx -and
        ((Get-Prop $evt ([int]$target.ComputerAccountIdx)) -replace '@.*$', '').EndsWith('$')) { return 'computer' }
    if ([int]$target.Id -eq 4104) {
      if ($evt.ProcessId -eq $PID) { return 'self' }
      # an earlier run of this same collector: only a block whose whole text is, character
      # for character, part of the code now running. Nothing else can pass as the collector.
      $block = Get-Prop $evt 2
      if ($block.Length -ge 40 -and "$SelfText".Contains($block)) { return 'self' }
    }
    if ("$($target.Log)" -eq 'Windows PowerShell' -and $evt.ProcessId -eq $PID) { return 'self' }
    # Sysmon: set aside the collector's own process activity (its DLL loads, network and
    # file touches), the same way 4104 skips this process's own script blocks.
    if ($target.Sysmon) {
      $m = Get-EventDataMap $evt
      $spid = if ($m.ContainsKey('ProcessId')) { [string]$m['ProcessId'] } elseif ($m.ContainsKey('SourceProcessId')) { [string]$m['SourceProcessId'] } else { '' }
      if ($spid -and $spid -eq [string]$PID) { return 'self' }
    }
    return ''
  }

  # Read ONE event ID over the window. Newest first: the newest $cap events are kept in
  # full. If there are more, a second pass reads the rest oldest first and keeps the
  # first event of each combination, counting the repeats. Returns rows + coverage.
  function Read-AfaEvents($target, [datetime]$startUtc, [int]$cap) {
    $log = [string]$target.Log; $id = [int]$target.Id
    $cov = [ordered]@{
      log = $log; event_id = $id; window_start = $startUtc.ToString('o'); note = "$($target.Note)"
      read = 0; kept = 0; complete = $true; complete_since = ''; first_of_combination = 0
      repeats_not_kept = 0; computer_accounts_counted = 0; self_skipped = 0; others_counted = 0
      oldest_read = ''; newest_read = ''; server_filter = $false; error = ''; state = 'read'; repeats = @()
    }
    $rows = New-Object System.Collections.ArrayList
    $since = $startUtc.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'")
    $sys = "(EventID=$id) and TimeCreated[@SystemTime>='$since']"
    if ($target.Provider) { $sys = "Provider[@Name='$($target.Provider)'] and $sys" }

    $open = {
      param([string]$cond, [bool]$reverse)
      $q = $null
      if ($target.Filter) {
        try {
          $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($log, [System.Diagnostics.Eventing.Reader.PathType]::LogName,
                 "*[System[$cond]] and *[EventData[$($target.Filter)]]")
          $q.ReverseDirection = $reverse
          $rd = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
          $cov.server_filter = $true
          return $rd
        } catch [System.Diagnostics.Eventing.Reader.EventLogNotFoundException] { throw }
        catch { $cov.server_filter = $false }   # the service refused the filter: filter here instead
      }
      $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, "*[System[$cond]]")
      $q.ReverseDirection = $reverse
      return (New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q))
    }

    $oldestKeptId = $null
    $reader = $null
    try {
      $reader = & $open $sys $true
      $reader.BatchSize = 256
      while ($true) {
        $evt = $reader.ReadEvent()
        if ($null -eq $evt) { break }
        try {
          $t = $evt.TimeCreated.ToUniversalTime().ToString('o')
          $cov.read++
          if (-not $cov.newest_read) { $cov.newest_read = $t }
          $cov.oldest_read = $t
          $why = Get-SkipReason $target $evt
          if ($why -eq 'computer') { $cov.computer_accounts_counted++; continue }
          if ($why -eq 'self') { $cov.self_skipped++; continue }
          if ($why -eq 'other') { $cov.others_counted++; continue }
          if ($why) { continue }
          if ($target.All -or $rows.Count -lt $cap) {
            [void]$rows.Add($(if ($target.Sysmon) { ConvertTo-AfaSysmonEvent $evt } else { ConvertTo-AfaEvent $evt $log }))
            $oldestKeptId = $evt.RecordId
            $cov.complete_since = $t
          } else {
            $cov.complete = $false
            break
          }
        } finally { $evt.Dispose() }
      }
    } catch [System.Diagnostics.Eventing.Reader.EventLogNotFoundException] {
      $cov.error = 'log not found on this host'; $cov.state = 'absent'
    } catch {
      $cov.error = $_.Exception.Message.Trim(); $cov.state = Get-FailureState $_
      if ($cov.read) { $cov.state = 'partial'; $cov.complete = $false; $cov.complete_since = $cov.oldest_read }
    } finally { if ($reader) { $reader.Dispose() } }

    if ($cov.complete) {
      $cov.complete_since = ''
    } elseif ($null -ne $oldestKeptId) {
      # second pass: older than the oldest event kept in full, oldest first
      $seen = @{}
      $reader = $null
      try {
        $reader = & $open "$sys and (EventRecordID < $oldestKeptId)" $false
        $reader.BatchSize = 512
        $first = $true
        while ($true) {
          $evt = $reader.ReadEvent()
          if ($null -eq $evt) { break }
          try {
            $t = $evt.TimeCreated.ToUniversalTime().ToString('o')
            $cov.read++
            if ($first) { $cov.oldest_read = $t; $first = $false }
            $why = Get-SkipReason $target $evt
            if ($why -eq 'computer') { $cov.computer_accounts_counted++; continue }
            if ($why -eq 'self') { $cov.self_skipped++; continue }
          if ($why -eq 'other') { $cov.others_counted++; continue }
            if ($why) { continue }
            $k = Get-ComboKey $target $evt
            if (-not $seen.ContainsKey($k)) {
              [void]$rows.Add($(if ($target.Sysmon) { ConvertTo-AfaSysmonEvent $evt } else { ConvertTo-AfaEvent $evt $log }))
              $cov.first_of_combination++
              $seen[$k] = @{ count = 0; first = ''; last = '' }
            } else {
              $cov.repeats_not_kept++
              $s = $seen[$k]; $s.count++
              if (-not $s.first) { $s.first = $t }
              $s.last = $t
            }
          } finally { $evt.Dispose() }
        }
      } catch {
        $cov.error = "second pass: $($_.Exception.Message.Trim())"; $cov.state = 'partial'
      } finally { if ($reader) { $reader.Dispose() } }
      # for logons, say exactly which repeats were counted and not kept
      if ($id -eq 4624 -or $id -eq 4625) {
        $list = @($seen.GetEnumerator() | Where-Object { $_.Value.count -gt 0 } |
          Sort-Object { $_.Value.count } -Descending | Select-Object -First 5000 | ForEach-Object {
            $p = $_.Key -split '\|'
            [ordered]@{ account = $p[0]; domain = $p[1]; logon_type = $p[2]; src_ip = $p[3]; src_host = $p[4]
                        auth_package = $p[5]; count = $_.Value.count; first = $_.Value.first; last = $_.Value.last }
          })
        $cov.repeats = $list
      }
      if ($id -eq 5140 -or $id -eq 5145) {
        $list = @($seen.GetEnumerator() | Where-Object { $_.Value.count -gt 0 } |
          Sort-Object { $_.Value.count } -Descending | Select-Object -First 5000 | ForEach-Object {
            $p = $_.Key -split '\|'
            [ordered]@{ account = $p[0]; src_ip = ($p[1] -replace '^::ffff:', ''); share = $p[2]
                        count = $_.Value.count; first = $_.Value.first; last = $_.Value.last }
          })
        $cov.repeats = $list
      }
    }
    $cov.kept = $rows.Count
    return @{ rows = $rows; coverage = $cov }
  }

  # A log's size, mode and oldest record: whether it can hold the window at all.
  function Get-LogInfo([string]$log) {
    $i = [ordered]@{ log = $log; enabled = $null; record_count = $null; file_size = $null; max_size = $null
                     mode = ''; oldest_record = ''; error = '' }
    try {
      $l = Get-WinEvent -ListLog $log -ErrorAction Stop
      $i.enabled = [bool]$l.IsEnabled; $i.record_count = $l.RecordCount; $i.file_size = $l.FileSize
      $i.max_size = $l.MaximumSizeInBytes; $i.mode = "$($l.LogMode)"
    } catch { $i.error = $_.Exception.Message.Trim() }
    try {
      $o = Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop
      $i.oldest_record = $o.TimeCreated.ToUniversalTime().ToString('o')
    } catch { }
    return $i
  }

  # Only hash binaries that matter forensically (suspicious/non-OS locations),
  # unless -HashAll is set. This keeps the `full` profile fast.
  function Should-Hash([string]$path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { return $false }
    if ($HashAll) { return $true }
    $p = $path.ToLower()
    return ($p -like '*\users\public\*' -or $p -like '*\appdata\*' -or
            $p -like '*\windows\temp\*' -or $p -like '*\programdata\*' -or
            ($p -notlike "$($env:WINDIR.ToLower())\*" -and $p -notlike '*\program files*'))
  }

  $os = Get-CimInstance Win32_OperatingSystem
  $cs = $null; try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch { }
  $host_info = [ordered]@{
    computer   = $env:COMPUTERNAME
    os         = $os.Caption
    os_version = "$($os.Version)"
    boot_time  = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    current_user = "$env:USERDOMAIN\$env:USERNAME"
    collected_at = (Get-Date).ToUniversalTime().ToString('o')
    time_source = ''; last_sync = ''
    # whose accounts a logon can belong to: the host's own (local) or its domain's
    domain = $(if ($cs) { "$($cs.Domain)" } else { '' })
    domain_joined = $(if ($cs) { [bool]$cs.PartOfDomain } else { $null })
    domain_role = $(if ($cs) { [int]$cs.DomainRole } else { $null })   # 4/5 = domain controller
    netbios_domain = ''; time_zone = ''; utc_offsets = @(); short_date = ''
    ips = @(); profiles = @()
  }
  if ($cs -and $cs.PartOfDomain) {
    try {
      $nd = @(Get-CimInstance Win32_NTDomain -ErrorAction Stop | Where-Object { $_.DomainName -and $_.DnsForestName })
      $mine = @($nd | Where-Object { "$($_.DnsForestName)".TrimEnd('.') -ieq "$($cs.Domain)" -or "$($cs.Domain)" -ilike "*.$("$($_.DnsForestName)".TrimEnd('.'))" })
      if ($mine.Count) { $host_info.netbios_domain = "$($mine[0].DomainName)" } elseif ($nd.Count) { $host_info.netbios_domain = "$($nd[0].DomainName)" }
    } catch { }
  }
  # this host's own addresses, so a logon from it can be traced to it in a case
  try {
    $host_info.ips = @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { "$($_.IPAddress)" -replace '%\d+$', '' } |
      Where-Object { $_ -and $_ -notmatch '^(127\.|169\.254\.|::1$|fe80:|0\.0\.0\.0$)' } | Select-Object -Unique)
  } catch { }
  # the accounts that have a profile here, SID to folder: SRUM names accounts by SID only
  try {
    $host_info.profiles = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop | ForEach-Object {
      $pp = (Get-ItemProperty -LiteralPath $_.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
      if ($pp) { [ordered]@{ sid = "$($_.PSChildName)"; path = "$pp" } }
    })
  } catch { }
  # where this host takes its time from (read-only query; English output, best-effort).
  # "Local CMOS Clock" means it was not synchronizing at all.
  try {
    foreach ($line in @(& w32tm.exe /query /status 2>$null)) {
      if ($line -match '^\s*Source:\s*(.+)$') { $host_info.time_source = $Matches[1].Trim() }
      elseif ($line -match '^\s*Last Successful Sync Time:\s*(.+)$') { $host_info.last_sync = $Matches[1].Trim() }
    }
  } catch { }

  # owner lookup: ONE bulk call. A per-process `Invoke-CimMethod GetOwner` round-trip
  # is the dominant cost of collection (hundreds of seconds for a few hundred procs);
  # `Get-Process -IncludeUserName` returns DOMAIN\User for every process at once.
  # (Requires elevation — when not admin we skip it; owners stay blank.)
  $ownerById = @{}
  if ($isAdmin) {
    try {
      foreach ($gp in (Get-Process -IncludeUserName -ErrorAction Stop)) {
        if ($gp.UserName) { $ownerById[[int]$gp.Id] = [string]$gp.UserName }
      }
    } catch {
      [void]$warnings.Add("Bulk owner resolution (Get-Process -IncludeUserName) failed: $($_.Exception.Message.Trim())")
    }
  }

  # processes (read-only): pid, ppid, image, command line, owner
  $processes = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object {
    $pidInt = [int]$_.ProcessId
    [ordered]@{
      pid = $_.ProcessId; ppid = $_.ParentProcessId
      name = $_.Name; path = $_.ExecutablePath; cmdline = $_.CommandLine
      user = $(if ($ownerById.ContainsKey($pidInt)) { $ownerById[$pidInt] } else { '' })
      created = $(if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { '' })
      hash = ''
    }
  })

  Add-ListSource 'processes' 'Win32_Process' $processes.Count $srcErr; $wmiWhole = $processes.Count -gt 0 -and -not @($srcErr | Where-Object { $_ }).Count

  # ---- what a reboot erases, in the order it goes (v2.15) ----
  $procById = @{}; foreach ($p in $processes) { $procById[[int]$p.pid] = $p.name }
  $volatile = [ordered]@{ read_order = (New-Object System.Collections.ArrayList); udp = @(); neighbors = @(); pipes = @(); smb_sessions = @(); smb_open_files = @(); logon_sessions = @(); program_files = @(); program_files_checked = 0; program_files_skipped = 0; lists = $null; drivers = @() }
  $took = { param($what) [void]$volatile.read_order.Add([ordered]@{ what = $what; at = (Get-Date).ToUniversalTime().ToString('o') }) }
  # network connections joined to owning process
  $network = @(Get-NetTCPConnection -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object {
    [ordered]@{
      proto = 'tcp'; local = "$($_.LocalAddress):$($_.LocalPort)"
      remote = "$($_.RemoteAddress):$($_.RemotePort)"; state = "$($_.State)"
      pid = $_.OwningProcess; process = $procById[[int]$_.OwningProcess]
    }
  })
  Add-ListSource 'network connections' 'Get-NetTCPConnection' $network.Count $srcErr; & $took 'TCP connections'
  $volatile.udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object { [ordered]@{ local = "$($_.LocalAddress):$($_.LocalPort)"; pid = $_.OwningProcess; process = $procById[[int]$_.OwningProcess] } })
  Add-ListSource 'UDP endpoints' 'Get-NetUDPEndpoint' $volatile.udp.Count $srcErr; & $took 'UDP endpoints'
  $dnsRows = @()
  if ($CollectionProfile -eq 'full') {
    $dnsRows = @(Get-DnsClientCache -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object {
      [ordered]@{ entry = "$($_.Entry)"; data = "$($_.Data)"; type = "$($_.Type)" } })
    Add-ListSource 'DNS cache' 'Get-DnsClientCache' $dnsRows.Count $srcErr; & $took 'DNS cache'
  }
  $volatile.neighbors = @(Get-NetNeighbor -ErrorAction SilentlyContinue -ErrorVariable srcErr | Where-Object { "$($_.LinkLayerAddress)" -replace '[-:0]', '' -and "$($_.State)" -notin 'Unreachable', 'Permanent' } | ForEach-Object {
    [ordered]@{ ip = "$($_.IPAddress)" -replace '%\d+$', ''; mac = "$($_.LinkLayerAddress)"; state = "$($_.State)"; interface = "$($_.InterfaceAlias)" } })
  Add-ListSource 'local network addresses' 'Get-NetNeighbor' $volatile.neighbors.Count $srcErr; & $took 'addresses of the local network'
  if (Get-Command Get-SmbSession -ErrorAction SilentlyContinue) {
    $volatile.smb_sessions = @(Get-SmbSession -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object { [ordered]@{ client = "$($_.ClientComputerName)".Trim('[', ']'); user = "$($_.ClientUserName)"; opens = $_.NumOpens; seconds = $_.SecondsExists; idle = $_.SecondsIdle } })
    Add-ListSource 'file-share sessions' 'Get-SmbSession' $volatile.smb_sessions.Count $srcErr
    $volatile.smb_open_files = @(Get-SmbOpenFile -ErrorAction SilentlyContinue -ErrorVariable srcErr | Select-Object -First 5000 | ForEach-Object { [ordered]@{ client = "$($_.ClientComputerName)".Trim('[', ']'); user = "$($_.ClientUserName)"; path = "$($_.Path)" } })
    Add-ListSource 'open shared files' 'Get-SmbOpenFile' $volatile.smb_open_files.Count $srcErr $(if ($volatile.smb_open_files.Count -ge 5000) { 'only the first 5,000' } else { '' }); & $took 'file-share sessions and open files'
  } else { Add-Source 'file-share sessions' 'Get-SmbSession' 'absent' 0 'this Windows has no such command'; Add-Source 'open shared files' 'Get-SmbOpenFile' 'absent' 0 'this Windows has no such command' }
  try {
    $volatile.pipes = @([System.IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { ($_ -replace '^\\\\\.\\pipe\\', '') } | Sort-Object)
    Add-Source 'named pipes' '\\.\pipe\' 'read' $volatile.pipes.Count
  } catch { Add-Source 'named pipes' '\\.\pipe\' (Get-FailureState $_) 0 "$($_.Exception.GetBaseException().Message)" }
  & $took 'named pipes'
  # a running program whose file is gone, or was made after the program started
  $volatile.program_files = @(foreach ($p in $processes) {
    if ("$($p.path)" -notmatch '^[A-Za-z]:\\' -or -not $p.created) { $volatile.program_files_skipped++; continue }
    $volatile.program_files_checked++
    try {
      $f = New-Object System.IO.FileInfo "$($p.path)"
      if (-not $f.Exists) { if (-not [System.IO.Directory]::Exists($f.DirectoryName) -or $f.Directory.GetFileSystemInfos($f.Name).Count -eq 0) { [ordered]@{ pid = $p.pid; name = $p.name; path = $p.path; created = $p.created; state = 'gone'; file_created = '' } } }
      elseif ($f.CreationTimeUtc -gt [DateTime]::Parse("$($p.created)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal).AddSeconds(5)) {
        [ordered]@{ pid = $p.pid; name = $p.name; path = $p.path; created = $p.created; state = 'replaced'; file_created = $f.CreationTimeUtc.ToString('o') } }
    } catch { [ordered]@{ pid = $p.pid; name = $p.name; path = $p.path; created = $p.created; state = 'not known'; file_created = '' } }
  })
  & $took 'files of the running programs'
  try {
    $listApi = Get-NativeListApi
    try { [System.Diagnostics.Process]::EnterDebugMode() } catch { }           # Windows 11 24H2 and later gives driver addresses only with this privilege
    $volatile.lists = Compare-ProcessLists $listApi { Get-SystemLists } $(if ($wmiWhole) { @($processes | ForEach-Object { $_.pid }) } else { $null }) { try { @(Get-CimInstance Win32_Process -Property ProcessId -OperationTimeoutSec 30 -ErrorAction Stop | ForEach-Object { $_.ProcessId }) } catch { $null } } 20
    $l = $volatile.lists
    Add-Source 'process lists compared' 'the system, WMI, and every number asked for' $(if ($l.complete) { 'read' } else { 'partial' }) $l.processes_listed "$($l.control_answered) of $($l.control_asked) listed ones answered; $($l.processes_listed) processes and $($l.threads_listed) threads listed; numbers up to $($l.asked_up_to) asked for, $($l.seconds) s"
  } catch { Add-Source 'process lists compared' 'the system, WMI, and every number asked for' (Get-FailureState $_) 0 "$($_.Exception.GetBaseException().Message)" }
  & $took 'lists of processes and threads, compared'
  try {
    $volatile.drivers = Get-LoadedDrivers (Get-NativeListApi)
    Add-Source 'loaded drivers' 'EnumDeviceDrivers' $(if (@($volatile.drivers | Where-Object { $_.base -eq '0x0' }).Count) { 'partial' } else { 'read' }) $volatile.drivers.Count
  } catch { Add-Source 'loaded drivers' 'EnumDeviceDrivers' (Get-FailureState $_) 0 "$($_.Exception.GetBaseException().Message)" }
  & $took 'loaded drivers'
  try {
    $sessions = @(Get-CimInstance Win32_LogonSession -OperationTimeoutSec 60 -ErrorAction Stop); $who = @{}; $named = ''
    try { foreach ($x in @(Get-CimInstance Win32_LoggedOnUser -OperationTimeoutSec 60 -ErrorAction Stop)) { $who["$($x.Dependent.LogonId)"] = "$($x.Antecedent.Domain)\$($x.Antecedent.Name)" } } catch { $named = "whose they are could not be read: $($_.Exception.GetBaseException().Message)" }
    $volatile.logon_sessions = @($sessions | ForEach-Object {
      [ordered]@{ user = "$($who["$($_.LogonId)"])"; logon_type = "$($_.LogonType)"; logon_id = ('0x{0:x}' -f [int64]"$($_.LogonId)"); auth_package = "$($_.AuthenticationPackage)"; created = $(if ($_.StartTime) { $_.StartTime.ToUniversalTime().ToString('o') } else { '' }) } })
    Add-Source 'logon sessions' 'Win32_LogonSession' $(if ($named) { 'partial' } else { 'read' }) $volatile.logon_sessions.Count $named
  } catch { Add-Source 'logon sessions' 'Win32_LogonSession' (Get-FailureState $_) 0 "$($_.Exception.GetBaseException().Message)" }
  & $took 'logon sessions'

  # ---- the live memory tier (v2.11), only when asked for ----
  $liveMemory = $null
  if ($LiveMemorySeconds -le 0) { Add-Source 'live memory' 'running processes' 'skipped' 0 'off by default; -LiveMemorySeconds turns it on' }
  else {
    try {
      $liveMemory = @(& ([scriptblock]::Create($LiveMemoryCode)) $LiveMemorySeconds $processes)[-1]
      $refusedP = @($liveMemory.not_read | Where-Object { $_.state -eq 'denied' })
      $otherP = @($liveMemory.not_read | Where-Object { $_.state -ne 'denied' -and $_.state -ne 'skipped' })
      $what = "$($liveMemory.processes_read) of $($liveMemory.processes_listed) processes, $($liveMemory.seconds) s; no process's memory was read, only what is mapped in it"
      if ($refusedP.Count) { $what += "; refused: $(@($refusedP | ForEach-Object { "$($_.name) ($($_.pid))" }) -join ', ')" }
      if ($otherP.Count) { $what += "; not read for other reasons (ended, or out of time): $($otherP.Count)" }
      $short = @($liveMemory.processes | Where-Object { $_.threads_refused -or $null -eq $_.threads_listed })
      if ($short.Count) { $what += "; threads not all read in $($short.Count) of them" }
      if (-not $liveMemory.complete) { $what += '; the time budget ran out (raise -LiveMemorySeconds)' }
      $state = if (-not $liveMemory.processes_read) { if ($refusedP.Count) { 'denied' } else { 'failed' } }
               elseif ($refusedP.Count -or $otherP.Count -or $short.Count -or -not $liveMemory.complete) { 'partial' } else { 'read' }
      Add-Source 'live memory' 'running processes' $state $liveMemory.processes_read $what $refusedP.Count
      Add-Source 'LSASS handles' 'system handle table' "$($liveMemory.lsass.state)" @($liveMemory.lsass.holders).Count "$($liveMemory.lsass.detail)"
    } catch {
      # an antimalware product that refuses the script answers with its own error, not a permission
      $why = if ("$($_.FullyQualifiedErrorId)" -like '*ScriptContainedMaliciousContent*') { 'denied' } else { Get-FailureState $_ }
      Add-Source 'live memory' 'running processes' $why 0 "$($_.Exception.GetBaseException().Message)"
      [void]$warnings.Add("The live memory tier did not run ($why): $("$($_.Exception.GetBaseException().Message)".Trim())")
    }
  }

  # ---- reading process memory (v2.13), only when asked for ----
  $processMemory = $null
  if ($ProcessMemorySeconds -le 0) { Add-Source 'process memory' 'running processes' 'skipped' 0 'off by default; -ProcessMemorySeconds turns it on' }
  elseif (-not $liveMemory) { Add-Source 'process memory' 'running processes' 'failed' 0 'the live memory tier, which says where to look, did not run' }
  else {
    try {
      $processMemory = @(& ([scriptblock]::Create($ProcessMemoryCode)) $ProcessMemorySeconds $liveMemory $LiveMemoryCode ([bool]$NoLsassRead))[-1]
      $lsassRead = @($processMemory.processes | Where-Object { $_.code_only })
      $refusedP = @($processMemory.not_read | Where-Object { $_.state -eq 'denied' })
      $what = "process memory was READ, never changed: $($processMemory.processes_read) processes, $([math]::Round($processMemory.totals.bytes_read / 1MB, 1)) MiB in $($processMemory.totals.reads) reads, $($processMemory.seconds) s; $(if ($lsassRead.Count) { 'in LSASS code and file headers only, never its data' } else { 'LSASS was not read' })"
      if ($refusedP.Count) { $what += "; refused: $(@($refusedP | ForEach-Object { "$($_.name) ($($_.pid))" }) -join ', ')" }
      $ended = @($processMemory.not_read | Where-Object { $_.state -eq 'gone' }).Count
      if ($ended) { $what += "; ended before they were read: $ended" }
      if ($processMemory.totals.reads_refused) { $what += "; $($processMemory.totals.reads_refused) single reads refused" }
      if (@($processMemory.not_read | Where-Object { $_.state -eq 'time' }).Count) { $what += '; the time budget ran out (raise -ProcessMemorySeconds)' }
      $state = if (-not $processMemory.processes_read) { if ($refusedP.Count) { 'denied' } else { 'failed' } }
               elseif (@($processMemory.not_read | Where-Object { $_.state -notin 'gone', 'skipped' }).Count -or -not $processMemory.complete) { 'partial' } else { 'read' }
      Add-Source 'process memory' 'running processes' $state $processMemory.processes_read $what $refusedP.Count
    } catch {
      $why = if ("$($_.FullyQualifiedErrorId)" -like '*ScriptContainedMaliciousContent*') { 'denied' } else { Get-FailureState $_ }
      Add-Source 'process memory' 'running processes' $why 0 "$($_.Exception.GetBaseException().Message)"
      [void]$warnings.Add("Process memory was not read ($why): $("$($_.Exception.GetBaseException().Message)".Trim())")
    }
  }

  # optional: hash process images (slower) for the full profile
  if ($CollectionProfile -eq 'full') {
    foreach ($p in $processes) {
      if (Should-Hash $p.path) {
        try { $p.hash = (Get-FileHash -LiteralPath $p.path -Algorithm SHA256).Hash } catch {}
      }
    }
  }

  # autoruns / registry persistence (normalized rows)
  $registry = New-Object System.Collections.ArrayList
  $runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
  )
  foreach ($rk in $runKeys) {
    $before = $registry.Count
    $props = $null
    try { $props = Get-ItemProperty -LiteralPath $rk -ErrorAction Stop }
    catch { Add-Source 'run keys' $rk (Get-FailureState $_) 0 "$($_.Exception.Message)"; continue }
    if ($props) {
      foreach ($n in ($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
        $hive = if ($rk -like 'HKLM*') { 'HKLM' } else { 'HKCU' }
        [void]$registry.Add([ordered]@{
          hive = $hive; key = ($rk -replace '^HK..:\\',''); value_name = $n.Name
          value_data = "$($n.Value)"; last_write = ''; category = 'run'
        })
      }
    }
    Add-Source 'run keys' $rk 'read' ($registry.Count - $before)
  }

  # what Windows is told to load into LSASS (v2.13), and who signed each file. The lists are in the
  # registry; LSASS itself is not asked and not read.
  foreach ($at in @('SYSTEM\CurrentControlSet\Control\Lsa', @('Security Packages', 'Authentication Packages', 'Notification Packages')),
                  @('SYSTEM\CurrentControlSet\Control\Lsa\OSConfig', @('Security Packages')),
                  @('SYSTEM\CurrentControlSet\Control\SecurityProviders', @('SecurityProviders'))) {
    $before = $registry.Count
    try {
      $props = Get-ItemProperty -LiteralPath "HKLM:\$($at[0])" -ErrorAction Stop
      foreach ($value in $at[1]) {
        foreach ($one in @($props.$value | ForEach-Object { "$_" -split ',' })) {
          $name = "$one".Trim().Trim('"')
          if (-not $name) { continue }
          # as LSASS does: a name without an extension means the .dll
          $file = $(if ($name -match '^[A-Za-z]:\\') { $name } else { "$env:WINDIR\System32\$name" })
          if ($name -notmatch '\.[^.\\]*$') { $file += '.dll' }
          if (-not (Test-Path -LiteralPath $file -PathType Leaf -ErrorAction SilentlyContinue)) { $file = '' }
          $sig = $null
          if ($file) { try { $sig = Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop } catch { } }
          $subject = $(if ($sig -and $sig.SignerCertificate) { "$($sig.SignerCertificate.Subject)" } else { '' })
          [void]$registry.Add([ordered]@{ hive = 'HKLM'; key = $at[0]; value_name = $value; value_data = $name; last_write = ''; category = 'lsa'; path = $file
                                          signature = $(if ($sig) { "$($sig.Status)" } else { '' }); signer = $subject; microsoft = [bool]($sig -and $sig.IsOSBinary) })
        }
      }
      if ($at[0] -like '*\Lsa') { [void]$registry.Add([ordered]@{ hive = 'HKLM'; key = $at[0]; value_name = 'RunAsPPL'; value_data = "$($props.RunAsPPL)"; last_write = ''; category = 'lsa_setting' }) }
      Add-Source 'LSA packages' "HKLM:\$($at[0])" 'read' ($registry.Count - $before)
    } catch { Add-Source 'LSA packages' "HKLM:\$($at[0])" (Get-FailureState $_) 0 "$($_.Exception.Message)" }
  }

  # services as registry-style rows (ImagePath + start type)
  $services = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object {
    [void]$registry.Add([ordered]@{
      hive='HKLM'; key="SYSTEM\CurrentControlSet\Services\$($_.Name)";
      value_name='ImagePath'; value_data="$($_.PathName)"; last_write=''; category='service'
    })
    $signed = ''
    if ($CollectionProfile -eq 'full' -and $_.PathName) {
      $img = ($_.PathName -replace '^"','' -split '"')[0]
      if (Should-Hash $img) {
        try { $signed = (Get-AuthenticodeSignature -LiteralPath $img).Status.ToString() } catch {}
      }
    }
    [ordered]@{ name=$_.Name; display=$_.DisplayName; path=$_.PathName;
                start=$_.StartMode; state=$_.State; account=$_.StartName; signature=$signed }
  })

  Add-ListSource 'services' 'Win32_Service' $services.Count $srcErr

  # kernel and file system drivers registered on the host (v2.10), stacked across a fleet
  $drivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object {
    [ordered]@{ name=$_.Name; display=$_.DisplayName; path=$_.PathName;
                start=$_.StartMode; state=$_.State; type=$_.ServiceType }
  })
  Add-ListSource 'drivers' 'Win32_SystemDriver' $drivers.Count $srcErr
  # who signed each driver that is loaded (listed above, before anything slow), for as long as 30 seconds
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  foreach ($d in @($volatile.drivers)) {
    if (-not $d.on_disk) { continue }
    if ($sw.Elapsed.TotalSeconds -gt 30) { $d.signature = 'not reached'; continue }
    try { $g = Get-AuthenticodeSignature -LiteralPath $d.path -ErrorAction Stop; $d.signature = "$($g.Status)"; $d.microsoft = [bool]$g.IsOSBinary; if ($g.SignerCertificate) { $d.signer = "$($g.SignerCertificate.Subject)" } } catch { $d.signature = 'not read' }
  }

  # program-execution evidence: distinct process images + executables dropped in
  # user-writable directories (the high-value triage subset; full disk = $MFT/Amcache later)
  $programs = New-Object System.Collections.ArrayList
  $seen = @{}
  foreach ($p in $processes) {
    if ($p.path -and -not $seen.ContainsKey($p.path)) {
      $seen[$p.path] = $true
      $sha1 = ''
      if (Should-Hash $p.path) {
        try { $sha1 = (Get-FileHash -LiteralPath $p.path -Algorithm SHA1).Hash } catch {}
      }
      [void]$programs.Add([ordered]@{ name=$p.name; path=$p.path; sha1=$sha1; first_run=$p.created })
    }
  }
  foreach ($d in @("$env:PUBLIC", "$env:WINDIR\Temp", "$env:LOCALAPPDATA\Temp")) {
    if (-not (Test-Path $d)) { Add-Source 'executables in temp folders' $d 'absent' }
    else {
      $listed = 0
      Get-ChildItem -Path $d -Filter *.exe -Recurse -ErrorAction SilentlyContinue -ErrorVariable srcErr -Force |
        Select-Object -First 50 | ForEach-Object {
          $listed++
          if (-not $seen.ContainsKey($_.FullName)) {
            $seen[$_.FullName] = $true
            $sha1 = ''
            try { $sha1 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA1).Hash } catch {}
            [void]$programs.Add([ordered]@{ name=$_.Name; path=$_.FullName; sha1=$sha1;
              first_run=$_.CreationTimeUtc.ToString('o') })
          }
        }
      Add-ListSource 'executables in temp folders' $d $listed $srcErr $(if ($listed -ge 50) { 'only the first 50 were listed' } else { '' })
      if ($listed -ge 50) { $sources[$sources.Count - 1].state = 'partial' }
    }
  }

  # USBSTOR (removable media history)
  $usbPath = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR'
  if (-not (Test-Path $usbPath)) {
    Add-Source 'USB storage history' $usbPath 'absent' 0 'no USB storage device has been recorded'
  } else {
    $before = $registry.Count
    Get-ChildItem $usbPath -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object {
      $fn = (Get-ItemProperty (Join-Path $_.PSPath '*') -Name FriendlyName -ErrorAction SilentlyContinue).FriendlyName
      if ($fn) { [void]$registry.Add([ordered]@{
        hive='HKLM'; key=($_.PSChildName); value_name='FriendlyName'; value_data="$fn";
        last_write=''; category='usbstor' }) }
    }
    Add-ListSource 'USB storage history' $usbPath ($registry.Count - $before) $srcErr
  }

  # scheduled tasks registered on the host (an inventory, not creation events: a task
  # created during the window is the 4698 event; this is what exists at collection)
  $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object {
    $acts = @($_.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() } | Where-Object { $_ })
    [ordered]@{ path = "$($_.TaskPath)"; name = "$($_.TaskName)"; state = "$($_.State)"
                author = "$($_.Author)"; date = "$($_.Date)"; user = "$($_.Principal.UserId)"
                run_level = "$($_.Principal.RunLevel)"; action = ($acts -join '; ') }
  })

  Add-ListSource 'scheduled tasks' 'Get-ScheduledTask' $tasks.Count $srcErr

  # local users + admins (a domain controller has no local accounts: Get-LocalUser fails there)
  $users = @(Get-LocalUser -ErrorAction SilentlyContinue -ErrorVariable srcErr | ForEach-Object {
    [ordered]@{ name=$_.Name; enabled=[bool]$_.Enabled; last_logon=
      $(if ($_.LastLogon) { $_.LastLogon.ToUniversalTime().ToString('o') } else { '' }); groups='' }
  })
  if ($cs -and [int]$cs.DomainRole -ge 4) { Add-Source 'local users' 'Get-LocalUser' 'absent' 0 'a domain controller has no local accounts' }
  else { Add-ListSource 'local users' 'Get-LocalUser' $users.Count $srcErr }
  # by its well-known SID: the group's name is localized
  $admins = @((Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue -ErrorVariable srcErr).Name)
  if ($cs -and [int]$cs.DomainRole -ge 4) { Add-Source 'local administrators' 'Administrators' 'absent' 0 'a domain controller has no local groups of its own' }
  else { Add-ListSource 'local administrators' 'Administrators' @($admins | Where-Object { $_ }).Count $srcErr }
  foreach ($u in $users) { if ($admins -contains "$env:COMPUTERNAME\$($u.name)") { $u.groups = 'Administrators' } }

  # --- deeper forensic sources (read-only live triage) ---------------------

  # WMI event-subscription persistence (T1546.003): filter -> consumer bindings.
  $wmi = New-Object System.Collections.ArrayList
  try {
    $filters   = @(Get-WmiObject -Namespace 'root\subscription' -Class __EventFilter -ErrorAction Stop)
    $consumers = @(Get-WmiObject -Namespace 'root\subscription' -Class __EventConsumer -ErrorAction SilentlyContinue)
    foreach ($b in @(Get-WmiObject -Namespace 'root\subscription' -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue)) {
      $fref = "$($b.Filter)"; $cref = "$($b.Consumer)"
      $f = $filters   | Where-Object { $fref -like "*Name=`"$($_.Name)`"*" } | Select-Object -First 1
      $c = $consumers | Where-Object { $cref -like "*Name=`"$($_.Name)`"*" } | Select-Object -First 1
      $cmd = ''
      if ($c) { $cmd = if ($c.CommandLineTemplate) { $c.CommandLineTemplate } elseif ($c.ScriptText) { $c.ScriptText } else { '' } }
      [void]$wmi.Add([ordered]@{
        filter_name = $(if ($f) { $f.Name } else { '' })
        consumer_name = $(if ($c) { $c.Name } else { '' })
        consumer_type = $(if ($c) { $c.__CLASS } else { '' })
        query = $(if ($f) { "$($f.Query)" } else { '' })
        command = "$cmd" })
    }
    Add-Source 'WMI subscriptions' 'root\subscription' 'read' $wmi.Count
  } catch {
    Add-Source 'WMI subscriptions' 'root\subscription' $(if ($_.Exception.Message -match 'Invalid namespace') { 'absent' } else { Get-FailureState $_ }) 0 "$($_.Exception.Message)"
    if ($_.Exception.Message -notmatch 'Invalid namespace') {
      [void]$warnings.Add("Could not enumerate WMI subscriptions: $($_.Exception.Message.Trim())")
    }
  }

  # Prefetch (read-only listing): execution evidence. Full run-count parsing is an
  # offline step; live triage records first/last run from the .pf file timestamps.
  # Windows Server ships with prefetch off, so an empty listing there is normal.
  $prefetch = New-Object System.Collections.ArrayList
  $pfDir = Join-Path $env:WINDIR 'Prefetch'
  # whether Windows was writing prefetch files at all: EnablePrefetcher 0 = off, 1 = programs,
  # 2 = boot files only, 3 = both; and the SysMain service, which writes them
  $pfSetting = $null; $pfNote = ''; $srcErr = @()
  try {
    $pfSetting = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -ErrorAction Stop).EnablePrefetcher
  } catch { }
  $sysMain = @($services | Where-Object { $_.name -eq 'SysMain' })
  $pfNote = "EnablePrefetcher=$(if ($null -eq $pfSetting) { 'not set' } else { $pfSetting }); SysMain service $(if ($sysMain.Count) { "$($sysMain[0].state) ($($sysMain[0].start))" } else { 'not installed' })"
  if (Test-Path $pfDir) {
    Get-ChildItem -Path $pfDir -Filter *.pf -ErrorAction SilentlyContinue -ErrorVariable srcErr |
      Select-Object -First 2048 | ForEach-Object {
        [void]$prefetch.Add([ordered]@{
          name = ($_.BaseName -split '-')[0]; path = ''; run_count = ''
          last_run = $_.LastWriteTimeUtc.ToString('o'); first_run = $_.CreationTimeUtc.ToString('o')
          prefetch_file = $_.Name })
      }
  }
  $pfOff = ($null -ne $pfSetting -and @(0, 2) -contains [int]$pfSetting) -or ($sysMain.Count -and "$($sysMain[0].start)" -eq 'Disabled')
  if ($pfOff) {
    $left = if ($prefetch.Count) { '; the files listed are older than the setting' } else { '' }
    Add-Source 'prefetch' $pfDir 'off' $prefetch.Count "Windows is not writing program prefetch files ($pfNote)$left"
  } elseif (-not (Test-Path $pfDir) -and -not $srcErr.Count) { Add-Source 'prefetch' $pfDir 'absent' 0 $pfNote }
  else {
    Add-ListSource 'prefetch' $pfDir $prefetch.Count $srcErr $pfNote
    if ($prefetch.Count -ge 2048) {
      $sources[$sources.Count - 1].state = 'partial'
      $sources[$sources.Count - 1].detail = "only the first 2048 files were listed. $($sources[$sources.Count - 1].detail)".Trim()
    }
  }

  # File-system timeline of user-writable locations — a pragmatic $MFT subset that
  # pins dropper first-write times. Full $MFT parsing (MFTECmd) is an offline ingest path.
  $filesystem = New-Object System.Collections.ArrayList
  foreach ($d in @("$env:PUBLIC", "$env:WINDIR\Temp", "$env:LOCALAPPDATA\Temp",
                   "$env:ProgramData", "$env:USERPROFILE\Downloads")) {
    if (-not (Test-Path $d)) { Add-Source 'file listing' $d 'absent' }
    else {
      $before = $filesystem.Count
      Get-ChildItem -Path $d -Recurse -File -ErrorAction SilentlyContinue -ErrorVariable srcErr -Force |
        Select-Object -First 200 | ForEach-Object {
          [void]$filesystem.Add([ordered]@{
            path = $_.FullName; name = $_.Name
            created = $_.CreationTimeUtc.ToString('o'); modified = $_.LastWriteTimeUtc.ToString('o')
            mft_modified = ''; fn_created = ''; fn_modified = ''; fn_record_change = ''; times_from = ''; size = [int64]$_.Length; is_directory = $false })
        }
      $n = $filesystem.Count - $before
      Add-ListSource 'file listing' $d $n $srcErr
      if ($n -ge 200) {   # the cap is a limit of this listing, so the folder was not read whole
        $sources[$sources.Count - 1].state = 'partial'
        $sources[$sources.Count - 1].detail = ("only the first 200 files were listed. $($sources[$sources.Count - 1].detail)").Trim()
      }
    }
  }

  if ($JournalSeconds -le 0) { Add-Source 'file record times' '$MFT' 'skipped' 0 '-JournalSeconds 0' }
  else {
    try {
      $t = Add-RecordTimes $filesystem ([System.Diagnostics.Stopwatch]::StartNew()) (1000.0 * [math]::Min($JournalSeconds, 30))
      $state = $(if ($t.denied -and -not $t.read) { 'denied' } elseif ($t.missed + $t.late + $t.elsewhere) { if ($t.read) { 'partial' } else { 'failed' } } else { 'read' })
      Add-Source 'file record times' '$MFT' $state $t.read "the program files of the file listing$(if ($t.missed) { "; $($t.missed) more could not be read" })$(if ($t.late) { "; $($t.late) more were not reached in time" })$(if ($t.elsewhere) { "; $($t.elsewhere) more are on another drive than their path says" })"
    } catch { Add-Source 'file record times' '$MFT' (Get-FailureState $_) 0 "$($_.Exception.Message)" }
  }

  # Browser delivery evidence. Live history DBs are locked by the running browser;
  # triage records the Downloads folder as a delivery proxy. Full URLs/referrers are
  # an offline ingest path (e.g. BrowsingHistoryView CSV -> `--browser`).
  $browser = New-Object System.Collections.ArrayList
  $dlDir = "$env:USERPROFILE\Downloads"
  if (-not (Test-Path $dlDir)) { Add-Source 'browser downloads' $dlDir 'absent' }
  else {
    Get-ChildItem -Path $dlDir -File -ErrorAction SilentlyContinue -ErrorVariable srcErr |
      Select-Object -First 200 | ForEach-Object {
        [void]$browser.Add([ordered]@{
          type = 'download'; url = ''; title = $_.Name
          timestamp = $_.CreationTimeUtc.ToString('o'); target_path = $_.FullName; browser = '(downloads folder)' })
      }
    Add-ListSource 'browser downloads' $dlDir $browser.Count $srcErr $(if ($browser.Count -ge 200) { 'only the first 200 files were listed' } else { "the collecting account's folder only" })
    if ($browser.Count -ge 200) { $sources[$sources.Count - 1].state = 'partial' }
  }

  # Shimcache: the AppCompatCache registry value, taken whole. Windows writes it at shutdown,
  # so it shows the host as it was when it last went down. The analyzer decodes the bytes
  # (afa/execution.py), so another examiner can decode the same bytes with another tool.
  $shimcache = @()
  $appCompat = ''
  $shimKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache'
  try {
    $blob = (Get-ItemProperty -LiteralPath $shimKey -Name AppCompatCache -ErrorAction Stop).AppCompatCache
    if ($blob -and $blob.Length) {
      $appCompat = [Convert]::ToBase64String([byte[]]$blob)
      Add-Source 'shimcache' $shimKey 'read' 1 "$($blob.Length) bytes, decoded by the analyzer" 0 'registry value'
    } else { Add-Source 'shimcache' $shimKey 'absent' 0 'the value is empty' }
  } catch { Add-Source 'shimcache' $shimKey (Get-FailureState $_) 0 "$($_.Exception.Message)" }

  # ---- event logs: each event ID over the window, with its coverage recorded ----
  $events = New-Object System.Collections.ArrayList
  $sysmon = New-Object System.Collections.ArrayList   # Sysmon rows -> sysmon.json (afa/sysmon.py)
  $startUtc = (Get-Date).ToUniversalTime().AddDays(-$Days)
  $channelCounts = @{}
  $eventCoverage = New-Object System.Collections.ArrayList
  foreach ($t in $EventTargets) {
    $res = Read-AfaEvents $t $startUtc $MaxEvents
    if ($t.Sysmon) { foreach ($row in $res.rows) { [void]$sysmon.Add($row) } }
    else { foreach ($row in $res.rows) { [void]$events.Add($row) } }
    [void]$eventCoverage.Add($res.coverage)
    if (-not $channelCounts.ContainsKey($t.Log)) { $channelCounts[$t.Log] = 0 }
    $channelCounts[$t.Log] += $res.rows.Count
    $err = $res.coverage.error
    if ($err -and $err -ne 'log not found on this host' -and $t.Log -in @('Security', 'System')) {
      [void]$warnings.Add("Could not read event $($t.Id) from the '$($t.Log)' log: $err")
    }
  }
  if ($channelCounts['Security'] -eq 0) {
    [void]$warnings.Add("ZERO Security events were collected. The Security log is the most important IR source (logons, process creation, account changes, log clearing). This usually means the collector was not elevated. Results are INCOMPLETE.")
  }

  # What auditing was on when the events were (not) written: the audit policy per
  # subcategory (auditpol /r reports GUIDs, so it reads the same in every language),
  # whether 4688 carries command lines, and whether PowerShell logs every script block.
  $audit = @()
  try {
    $csv = @(& auditpol.exe /get /category:* /r 2>$null | Where-Object { $_ -and $_.Trim() })
    if ($csv.Count -gt 1) {
      $audit = @($csv | ConvertFrom-Csv | ForEach-Object {
        [ordered]@{ subcategory = "$($_.Subcategory)"; guid = "$($_.'Subcategory GUID')"
                    setting = "$($_.'Inclusion Setting')"; value = "$($_.'Setting Value')" } })
    }
  } catch { }
  $cmdLineAudit = $null
  try { $cmdLineAudit = [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction Stop).ProcessCreationIncludeCmdLine_Enabled } catch { $cmdLineAudit = $false }
  $sbl = $null
  try { $sbl = [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction Stop).EnableScriptBlockLogging } catch { $sbl = $false }

  $logInfos = @(@($EventTargets | ForEach-Object { $_.Log } | Select-Object -Unique) | ForEach-Object { Get-LogInfo $_ })
  $sysmonInfo = @($logInfos | Where-Object { $_.log -eq $SysmonLog })
  $sysmonPresent = [bool]($sysmonInfo.Count -and "$($sysmonInfo[0].error)" -eq '' -and $sysmonInfo[0].enabled)
  $coverage = [ordered]@{
    window_days = $Days; window_start = $startUtc.ToString('o'); max_events = $MaxEvents
    logs = $logInfos
    events = @($eventCoverage)
    audit_policy = $audit
    process_command_line = $cmdLineAudit
    script_block_logging = $sbl
    sysmon_present = $sysmonPresent
    sysmon_events_collected = $sysmon.Count
  }

  # ---- how LSASS was protected, and who signed the programs that opened it (v2.15) ----
  $guard = [ordered]@{ settings = @(); asr_rules = @(); security_services_running = $null; readers = @(); readers_left_out = 0 }
  $guard.settings = @(foreach ($at in @('SYSTEM\CurrentControlSet\Control\Lsa', @('RunAsPPL', 'RunAsPPLBoot', 'LsaCfgFlags', 'AuditBaseObjects')),
      @('SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', @('UseLogonCredential')),
      @('SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\lsass.exe', @('AuditLevel', 'GlobalFlag', 'Debugger')),
      @('SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\lsass.exe', @('ReportingMode', 'LocalDumpFolder', 'DumpType', 'MonitorProcess', 'IgnoreSelfExits')),
      @('SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit', @('LocalDumpFolder', 'DumpType', 'MonitorProcess')),
      @('SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps', @('DumpFolder', 'DumpType', 'DumpCount')),
      @('SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\lsass.exe', @('DumpFolder', 'DumpType', 'DumpCount'))) {
    $row = [ordered]@{ key = "HKLM\$($at[0])"; state = 'read'; values = [ordered]@{} }
    try { $k = Get-Item -LiteralPath "HKLM:\$($at[0])" -ErrorAction Stop; foreach ($n in $at[1]) { $v = $k.GetValue($n, $null); if ($null -ne $v) { $row.values[$n] = "$v" } } } catch { $row.state = Get-FailureState $_ }
    $row
  })
  try {
    $mp = Get-MpPreference -ErrorAction Stop; $ids = @($mp.AttackSurfaceReductionRules_Ids | Where-Object { $_ }); $acts = @($mp.AttackSurfaceReductionRules_Actions)
    $guard.asr_rules = @(for ($i = 0; $i -lt $ids.Count; $i++) { [ordered]@{ id = "$($ids[$i])".ToLower(); action = "$($acts[$i])" } })
  } catch { }
  try { $guard.security_services_running = @((Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop).SecurityServicesRunning | ForEach-Object { [int]$_ }) } catch { }
  $who = @{}
  foreach ($s in $sysmon) { if ($s.event_id -eq 10 -and "$($s.target_image)" -like '*\lsass.exe') { $who["$($s.source_image)"] = $true } }
  foreach ($s in $events) { if (@(4656, 4663, 1121, 1122) -contains $s.event_id -and "$($s.properties)" -match 'Program=([A-Za-z]:\\[^;]+)') { $who[$Matches[1].Trim()] = $true } }
  if ($liveMemory) { foreach ($s in @($liveMemory.lsass.holders)) { $who["$($s.path)"] = $true } }
  $guard.readers_left_out = [math]::Max(0, $who.Count - 200)
  $guard.readers = @(foreach ($p in @($who.Keys | Where-Object { $_ -match '^[A-Za-z]:\\' } | Sort-Object | Select-Object -First 200)) {
    $g = $null; $there = Test-Path -LiteralPath $p -PathType Leaf -ErrorAction SilentlyContinue
    if ($there) { try { $g = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop } catch { } }
    [ordered]@{ path = $p; on_disk = [bool]$there; signature = $(if ($g) { "$($g.Status)" } else { '' }); signer = $(if ($g -and $g.SignerCertificate) { "$($g.SignerCertificate.Subject)" } else { '' }); microsoft = [bool]($g -and $g.IsOSBinary) }
  })
  $coverage.lsass_guard = $guard

  # ---- raw event logs: every channel read above, exported whole (v2.8) ----
  # `wevtutil epl` copies a log's records, EventRecordIDs included, into a new .evtx
  # file; the live log is only read. Locally the export lands straight in the package's
  # evtx folder ($StageDir). On a remote host it goes to one temporary folder under
  # Windows\Temp, which the collecting workstation copies back, hash-checks and deletes.
  $rawLogs = New-Object System.Collections.ArrayList
  $rawStage = ''
  if ($ExportRawLogs) {
    # a remote run is given the folder's name, so that the workstation can still remove it when this run is cut off
    $rawStage = if ($StageDir -match '^AFA-[0-9a-f]{12}$') { Join-Path $env:SystemRoot "Temp\$StageDir" } elseif ($StageDir) { $StageDir } else {
      Join-Path $env:SystemRoot ('Temp\AFA-' + ([guid]::NewGuid().ToString('N').Substring(0, 12))) }
    try { New-Item -ItemType Directory -Force -Path $rawStage -ErrorAction Stop | Out-Null }
    catch {
      [void]$warnings.Add("Raw event logs were not exported: could not create $rawStage ($($_.Exception.Message.Trim()))")
      $rawStage = ''
    }
    if ($rawStage) {
      foreach ($li in $(if ($LeaveEventLogFiles) { @() } else { $logInfos })) {      # -NoEventLogFiles: SRUM, Amcache and the other files below still come along
        if ($li.error) { continue }   # the log is not on this host: nothing to export
        $file = ("$($li.log)" -replace '/', '%4') + '.evtx'   # the name Windows itself gives the file
        $dest = Join-Path $rawStage $file
        $entry = [ordered]@{ channel = "$($li.log)"; file = $file; size = 0; source_sha256 = ''; exported_at = ''; error = '' }
        try {
          $msg = & wevtutil.exe epl "$($li.log)" "$dest" '/ow:true' 2>&1
          if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dest)) { throw "wevtutil epl exited $LASTEXITCODE $msg" }
          $entry.size = (Get-Item -LiteralPath $dest).Length
          $entry.source_sha256 = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
          $entry.exported_at = (Get-Date).ToUniversalTime().ToString('o')
        } catch {
          $entry.error = "$($_.Exception.Message)".Trim()
          [void]$warnings.Add("Raw export of the '$($li.log)' log failed: $($entry.error)")
        }
        [void]$rawLogs.Add($entry)
      }
    }
  }

  # ---- Amcache.hve and SRUDB.dat, copied whole (v2.9) ----
  # Amcache lists programs and drivers Windows inventoried, with a SHA-1. SRUM (SRUDB.dat)
  # holds about a month or two of network bytes and resource use per program and account.
  # Both are parsed by the analyzer from the copies, never on the host.
  $rawFiles = New-Object System.Collections.ArrayList
  $wanted = @(
    @{ source = 'amcache'; path = (Join-Path $env:WINDIR 'appcompat\Programs\Amcache.hve'); main = $true },
    @{ source = 'amcache'; path = (Join-Path $env:WINDIR 'appcompat\Programs\Amcache.hve.LOG1') },
    @{ source = 'amcache'; path = (Join-Path $env:WINDIR 'appcompat\Programs\Amcache.hve.LOG2') },
    @{ source = 'srum'; path = (Join-Path $env:WINDIR 'System32\sru\SRUDB.dat'); main = $true }
  )
  $fileStage = if ($FileStageDir) { $FileStageDir } else { $rawStage }
  if ($ExportRawLogs -and $FileStageDir) {
    try { New-Item -ItemType Directory -Force -Path $FileStageDir -ErrorAction Stop | Out-Null } catch { $fileStage = '' }
  }
  foreach ($w in $wanted) {
    if (-not $ExportRawLogs) {
      if ($w.main) { Add-Source $w.source $w.path 'skipped' 0 '-NoRawLogs: raw files were not copied' }
      continue
    }
    if (-not $fileStage) {
      if ($w.main) { Add-Source $w.source $w.path 'failed' 0 'there was no folder to copy it into; see the warnings' }
      continue
    }
    $file = Split-Path -Leaf $w.path
    $dest = Join-Path $fileStage $file
    $c = Copy-SourceFile $w.path $dest
    if (-not $w.main -and $c.state -eq 'absent') { continue }
    $entry = [ordered]@{ source = $w.source; path = $w.path; file = $file; size = 0; source_sha256 = ''
                         exported_at = ''; method = $c.method; note = $c.detail; error = '' }
    if ($c.state -eq 'read') {
      try {
        $entry.size = (Get-Item -LiteralPath $dest).Length
        $entry.source_sha256 = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
        $entry.exported_at = (Get-Date).ToUniversalTime().ToString('o')
      } catch { $entry.error = "$($_.Exception.Message)".Trim(); $c.state = 'failed'; $c.detail = $entry.error }
    } else { $entry.error = "$($c.state): $($c.detail)" }
    if ($w.main -or $c.state -ne 'read') {
      Add-Source $w.source $w.path $c.state $(if ($c.state -eq 'read') { 1 } else { 0 }) $c.detail 0 $c.method
    }
    if ($w.main -and @('denied', 'locked', 'failed') -contains $c.state) {
      [void]$warnings.Add("$($w.path) was not collected ($($c.state)): $($c.detail)")
    }
    if ($c.state -ne 'absent') { [void]$rawFiles.Add($entry) }
  }

  # ---- a DHCP and a DNS server's own text logs (v2.16) ----
  # They say which machine held an address and which client asked for a name. Copied whole and
  # read by the analyzer. DHCP writes one file for each day of the week. DNS debug logging is off
  # by default, and the collector never turns it on.
  foreach ($s in @(@{ source = 'DHCP server log'; key = 'DHCPServer'; value = 'DhcpLogFilePath'; folder = 'System32\dhcp'; pre = 'dhcp-' }, @{ source = 'DNS server log'; key = 'DNS'; value = 'LogFilePath'; folder = 'System32\dns'; pre = 'dns-' })) {
    try { $settings = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.key)\Parameters" -ErrorAction Stop }
    catch { $state = Get-FailureState $_; Add-Source $s.source $s.key $state 0 $(if ($state -eq 'absent') { 'this host is no such server' } else { "$($_.Exception.Message)" }); continue }
    if (-not $ExportRawLogs) { Add-Source $s.source $s.key 'skipped' 0 '-NoRawLogs: raw files were not copied'; continue }
    if (-not $fileStage) { Add-Source $s.source $s.key 'failed' 0 'there was no folder to copy it into; see the warnings'; continue }
    $where = [Environment]::ExpandEnvironmentVariables("$($settings.($s.value))"); $only = 'DhcpSrvLog-*.log'
    if ($s.key -eq 'DNS') {
      if (-not $where) { $where = Join-Path $env:WINDIR 'System32\dns\dns.log' } elseif ($where -notmatch '^[A-Za-z]:\\') { $where = Join-Path $env:WINDIR "System32\$where" }
      $only = [System.IO.Path]::GetFileNameWithoutExtension($where) + '*' + [System.IO.Path]::GetExtension($where); $where = Split-Path -Parent $where
    } elseif (-not $where) { $where = Join-Path $env:WINDIR $s.folder }
    if ($where -notmatch '^[A-Za-z]:\\') { Add-Source $s.source $where 'skipped' 0 'it is written to another machine, which is not contacted'; continue }
    try { $found = @(Get-ChildItem -LiteralPath $where -Filter $only -File -Force -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending) }
    catch { Add-Source $s.source $where (Get-FailureState $_) 0 "$($_.Exception.Message)"; continue }
    if (-not $found.Count) { Add-Source $s.source $where 'off' 0 'no log file is there: this server does not write one'; continue }
    $room = 512MB; $n = 0; $lost = @()
    foreach ($f in $found) {
      if ($f.Length -gt $room) { $lost += "$($f.Name) ($([math]::Round($f.Length / 1MB)) MB) is over the limit of 512 MB for all"; continue }
      $file = "$($s.pre)$($f.Name)"; $dest = Join-Path $fileStage $file
      $c = Copy-SourceFile $f.FullName $dest
      if ($c.state -ne 'read') { $lost += "$($f.Name): $($c.state) $($c.detail)"; continue }
      $size = (Get-Item -LiteralPath $dest).Length; $room -= $size; $n++
      [void]$rawFiles.Add([ordered]@{ source = $s.source; path = $f.FullName; file = $file; size = $size; source_sha256 = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash; exported_at = (Get-Date).ToUniversalTime().ToString('o')
                                      method = $c.method; note = $c.detail; error = ''; last_written = [System.IO.File]::GetLastWriteTimeUtc($f.FullName).ToString('o') })
    }
    Add-Source $s.source $where $(if ($lost.Count -and $n) { 'partial' } elseif ($lost.Count) { 'failed' } else { 'read' }) $n ($lost -join '; ')
  }
  # the zone and the date format such a log is written in: when this host's clock changed against
  # UTC over the last 400 days, and the date pattern of the account the services run as
  try {
    $zone = [System.TimeZoneInfo]::Local; $host_info.time_zone = $zone.Id
    $at = (Get-Date).ToUniversalTime().Date.AddDays(-400); $was = $null; $list = @()
    while ($at -le (Get-Date).ToUniversalTime().AddDays(1)) {
      $now = [int]$zone.GetUtcOffset($at).TotalMinutes
      if ($now -ne $was) {
        $from = $at; if ($null -ne $was) { while ([int]$zone.GetUtcOffset($from.AddMinutes(-15)).TotalMinutes -eq $now) { $from = $from.AddMinutes(-15) } }
        $list += [ordered]@{ from = $from.ToString('o'); minutes = $now }; $was = $now
      }
      $at = $at.AddDays(1)
    }
    $host_info.utc_offsets = $list
    $host_info.short_date = "$((Get-ItemProperty -LiteralPath 'Registry::HKEY_USERS\S-1-5-18\Control Panel\International' -ErrorAction Stop).sShortDate)"
  } catch { }

  # ---- the change journal of each fixed drive (v2.14) ----
  $journals = New-Object System.Collections.ArrayList
  if ($JournalSeconds -le 0) { Add-Source 'change journal' 'fixed drives' 'skipped' 0 '-JournalSeconds 0' }
  elseif (-not $ExportRawLogs) { Add-Source 'change journal' 'fixed drives' 'skipped' 0 '-NoRawLogs: raw files were not copied' }
  elseif (-not $fileStage) { Add-Source 'change journal' 'fixed drives' 'failed' 0 'there was no folder to write it into; see the warnings' }
  else {
    try {
      $clock = [System.Diagnostics.Stopwatch]::StartNew()
      foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)) {
        if ("$($d.FileSystem)" -ne 'NTFS') { Add-Source 'change journal' "$($d.DeviceID)" 'absent' 0 "the drive is $(if ($d.FileSystem) { $d.FileSystem } else { 'not readable as a file system' }); only NTFS is read"; continue }
        $j = Read-DriveJournal "$($d.DeviceID)" $fileStage 128MB $clock (1000.0 * $JournalSeconds)
        foreach ($name in @($j.file, $j.folders_file) | Where-Object { $_ }) {
          $dest = Join-Path $fileStage $name
          [void]$rawFiles.Add([ordered]@{ source = 'change journal'; path = $(if ($name -eq $j.file) { $j.drive } else { "$($j.drive) folder names" }); file = $name; size = (Get-Item -LiteralPath $dest).Length
                                          source_sha256 = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash; exported_at = (Get-Date).ToUniversalTime().ToString('o')
                                          method = 'volume query'; note = $(if ($name -eq $j.file) { 'change records as Windows gives them (USN_RECORD_V2)' } else { 'one record per folder of the drive (USN_RECORD_V2)' }); error = '' })
        }
        [void]$journals.Add($j)
        Add-Source 'change journal' $j.drive $j.state $(if ($j.file) { 1 } else { 0 }) $j.detail 0 'volume query'
        if ($j.state -in 'denied', 'failed') { [void]$warnings.Add("The change journal of $($j.drive) was not collected ($($j.state)): $($j.detail)") }
      }
      foreach ($v in @(Get-CimInstance Win32_Volume -Filter 'DriveType=3' -ErrorAction SilentlyContinue | Where-Object { -not $_.DriveLetter -and "$($_.Name)" -match '^[A-Za-z]:\\' })) {
        Add-Source 'change journal' "$($v.Name)" 'skipped' 0 'a drive mounted in a folder; only drives with a letter are read'
      }
    } catch { Add-Source 'change journal' 'fixed drives' (Get-FailureState $_) 0 "$($_.Exception.Message)" }
  }

  # ---- the file scan and the transfer tools' settings (v2.9) ----
  $fileScan = [ordered]@{}
  if ($FileScanSeconds -le 0) { Add-Source 'file scan' 'fixed drives' 'skipped' 0 '-FileScanSeconds 0' }
  else {
    try {
      $sysDrive = "$env:SystemDrive\"
      $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop | ForEach-Object { "$($_.DeviceID)\" })
      # data drives first, then the places attackers use on the system drive, then the rest of it
      $scanRoots = @($drives | Where-Object { $_ -ne $sysDrive }) + @("${sysDrive}Users", "$env:ProgramData", "$env:WINDIR\Temp", "${sysDrive}PerfLogs") + @($sysDrive)
      $scanRoots = @($scanRoots | Where-Object { Test-Path -LiteralPath $_ })
      $scanSkip = @("$env:WINDIR", "${sysDrive}Users", "$env:ProgramData", "${sysDrive}PerfLogs", "${sysDrive}System Volume Information") + @($drives | ForEach-Object { "${_}System Volume Information" })
      # LocalDumps and SilentProcessExit can name another folder
      $dumpPlaces = @("$env:WINDIR", "$env:WINDIR\System32", "$env:WINDIR\SysWOW64", "$env:WINDIR\Minidump", "$env:WINDIR\LiveKernelReports", "$env:WINDIR\Debug", "$env:WINDIR\Tasks", "$env:WINDIR\System32\config\systemprofile\AppData\Local\CrashDumps",
        "$env:WINDIR\ServiceProfiles\LocalService\AppData\Local\CrashDumps", "$env:WINDIR\ServiceProfiles\NetworkService\AppData\Local\CrashDumps")
      $dumpTrees = @(); foreach ($s in $guard.settings) { foreach ($n in 'DumpFolder', 'LocalDumpFolder') { if ($s.values[$n]) { $dumpTrees += [Environment]::ExpandEnvironmentVariables("$($s.values[$n])") } } }
      $dumpPlaces = @($dumpPlaces | Where-Object { $_ -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $_ -PathType Container -ErrorAction SilentlyContinue) } | Select-Object -Unique)
      # folders named in the registry are read with their subfolders, unless that is a whole drive or Windows' own folder
      $dumpTrees = @($dumpTrees | Where-Object { $_ -match '^[A-Za-z]:\\[^\\]' -and $_.TrimEnd('\') -ine "$env:WINDIR" -and $_.TrimEnd('\') -ine "$env:WINDIR\System32" -and (Test-Path -LiteralPath $_ -PathType Container -ErrorAction SilentlyContinue) } | Select-Object -Unique)
      $fileScan = Read-FileScan $scanRoots $FileScanSeconds $ToolNames $scanSkip $dumpPlaces $dumpTrees
      $what = "$($fileScan.files) files in $($fileScan.folders) folders, $($fileScan.seconds) s; the Windows folder is left out except its Temp"
      if (-not $fileScan.complete) { $what += "; the time budget ran out with at least $($fileScan.folders_left) folder(s) not opened (raise -FileScanSeconds)" }
      if ($fileScan.links_not_followed) { $what += "; $($fileScan.links_not_followed) link(s) or mounted volume(s) not followed" }
      if (@($fileScan.lists_full).Count) { $what += "; too many different names to keep every one ($(@($fileScan.lists_full) -join ', '))" }
      if ($fileScan.folders_denied + $fileScan.folders_failed) { $what += "; $($fileScan.folders_denied) folder(s) refused, $($fileScan.folders_failed) unreadable, first: $($fileScan.first_error)" }
      $dp = $fileScan.dumps
      Add-Source 'memory dump files' "files of 1 MiB or more, and by name" $(if ($dp.not_reached + $dp.failed + $dp.kept_elsewhere + @($dp.places_refused).Count -or -not $fileScan.complete -or $dp.list_full) { 'partial' } else { 'read' }) @($dp.found).Count "$($dp.opened) of $($dp.candidates) files opened for their first bytes, $($dp.seconds) s; not reached: $($dp.not_reached), could not be opened: $($dp.failed), not on this disk as a whole (cloud files, container layers) and so not opened: $($dp.kept_elsewhere)$(if ($dp.kept_elsewhere_first) { ', first ' + $dp.kept_elsewhere_first })"
      $state = if ($fileScan.complete -and -not ($fileScan.folders_denied + $fileScan.folders_failed) -and -not @($fileScan.lists_full).Count) { 'read' } else { 'partial' }
      Add-Source 'file scan' ($scanRoots -join ', ') $state $fileScan.files $what $fileScan.folders_denied
    } catch { Add-Source 'file scan' 'fixed drives' (Get-FailureState $_) 0 "$($_.Exception.Message)" }
  }

  $transferTools = New-Object System.Collections.ArrayList
  $toolErr = New-Object System.Collections.ArrayList
  $configs = @{}
  foreach ($pf in @($host_info.profiles)) {
    foreach ($c in @('AppData\Roaming\rclone\rclone.conf', '.config\rclone\rclone.conf', '.rclone.conf')) { $configs[(Join-Path "$($pf.path)" $c)] = 'rclone' }
    $configs[(Join-Path "$($pf.path)" 'AppData\Roaming\WinSCP.ini')] = 'WinSCP'
  }
  foreach ($r in @($fileScan.named | Where-Object { $_ })) {
    if ($r.name -ieq 'rclone.conf') { $configs[$r.path] = 'rclone' }
    if ($r.name -ieq 'winscp.ini') { $configs[$r.path] = 'WinSCP' }
    if ($r.name -like '*rclone*.log') {
      $row = New-ToolFile 'rclone' 'log' $r.path
      if (-not $row.error) { try {
        # rclone's own totals: the sizes, the percentage and the date, nothing else of the line
        $g = Read-LogCounts $r.path 'Transferred:\s+[\d.]' 'Transferred:\s+[\d.]+\s?[KMGTPE]?i?B?(?:ytes)?\s*/\s*[\d.]+\s?[KMGTPE]?i?B?(?:ytes)?,\s*\d{1,3}%'
        $row.lines = $g.lines; $row.line_count = $g.count; $row.partial = $g.partial
      } catch { $row.error = "$($_.Exception.Message)".Trim() } }
      [void]$transferTools.Add($row)
    }
  }
  foreach ($path in @($configs.Keys | Sort-Object)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    $row = New-ToolFile $configs[$path] 'config' $path
    if ($row.error -or $row.size -gt 10485760) { [void]$transferTools.Add($row); continue }
    try {
      $lines = [System.IO.File]::ReadAllLines($path)
      if ($configs[$path] -eq 'rclone') { $g = ConvertFrom-RcloneConfig $lines; $row.encrypted = $g.encrypted; $row.remotes = $g.remotes }
      else { $row.remotes = @(ConvertFrom-WinScpIni $lines) }
    } catch { $row.error = "$($_.Exception.Message)".Trim(); [void]$toolErr.Add($_) }
    [void]$transferTools.Add($row)
  }
  # WinSCP keeps an installed copy's sites in the registry of the user, readable while that user's hive is loaded
  foreach ($hk in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notlike '*_Classes' })) {
    $key = "Registry::HKEY_USERS\$($hk.PSChildName)\SOFTWARE\Martin Prikryl\WinSCP 2\Sessions"
    if (-not (Test-Path -LiteralPath $key)) { continue }
    $found = New-Object System.Collections.ArrayList
    foreach ($sk in @(Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue)) {
      $one = [ordered]@{ name = (Get-SafeName ([uri]::UnescapeDataString($sk.PSChildName))); settings = [ordered]@{}; secrets_present = (New-Object System.Collections.ArrayList) }
      foreach ($vn in $sk.GetValueNames()) { Add-WinScpSetting $one $vn "$($sk.GetValue($vn))" }
      [void]$found.Add($one)
    }
    [void]$transferTools.Add([ordered]@{ tool = 'WinSCP'; kind = 'registry'; path = $key.Replace('Registry::', ''); size = $null; created = ''; modified = ''
                                         sha256 = ''; encrypted = $false; remotes = @($found); lines = @(); line_count = 0; partial = $false; error = '' })
  }
  # MEGAsync's log format is not documented by its maker, and its lines can hold links and keys:
  # the lines that name an upload are counted, and none of their text is kept
  foreach ($pf in @($host_info.profiles)) {
    $mega = Join-Path "$($pf.path)" 'AppData\Local\Mega Limited\MEGAsync'
    if (-not (Test-Path -LiteralPath $mega)) { continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $mega -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'megaclient_statecache*.db' -or $_.Extension -eq '.log' } | Select-Object -First 50)) {
      $row = New-ToolFile 'MEGAsync' $(if ($f.Extension -eq '.log') { 'log' } else { 'state database' }) $f.FullName
      if ($f.Extension -eq '.log' -and -not $row.error) {
        try { $g = Read-LogCounts $f.FullName 'Transfer\s\(UPLOAD\)|upload\squeue'; $row.line_count = $g.count; $row.partial = $g.partial } catch { $row.error = "$($_.Exception.Message)".Trim() }
      }
      [void]$transferTools.Add($row)
    }
  }
  Add-ListSource 'transfer tool settings' 'rclone, WinSCP and MEGAsync folders of each profile' $transferTools.Count $toolErr 'WinSCP registry settings are readable only for users whose hive is loaded'

  # each event log as one source: read, partial, absent, denied ...
  foreach ($g in @($eventCoverage | Group-Object { $_.log })) {
    $st = @($g.Group | ForEach-Object { "$($_.state)" } | Select-Object -Unique)
    $state = if ($st.Count -eq 1) { $st[0] } else { 'partial' }
    $kept = 0; foreach ($r in $g.Group) { $kept += [int]$r.kept }
    $why = @($g.Group | Where-Object { $_.error } | ForEach-Object { "$($_.error)" } | Select-Object -Unique) -join '; '
    Add-Source 'event log' "$($g.Name)" $state $kept $why
  }
  $refused = @($sources | Where-Object { @('denied', 'locked') -contains $_.state })
  if ($refused.Count) {
    [void]$warnings.Add("$($refused.Count) source(s) were refused or locked and are NOT covered by this package: $(@($refused | ForEach-Object { "$($_.source) ($($_.location))" }) -join '; ')")
  }
  $coverage.sources = @($sources)

  $extra = @{ channel_counts = $channelCounts }
  if ($CollectionProfile -eq 'full') {
    $extra.dns = $dnsRows
  }

  [ordered]@{
    host = $host_info; processes = $processes; network = $network
    registry = $registry; services = $services; drivers = $drivers; users = $users
    programs = $programs; events = $events; sysmon = $sysmon; extra = $extra
    prefetch = $prefetch; shimcache = $shimcache; filesystem = $filesystem
    browser = $browser; wmi = $wmi; tasks = $tasks; coverage = $coverage
    raw_logs = $rawLogs; raw_stage = $rawStage; raw_files = $rawFiles; app_compat_cache = $appCompat
    file_scan = $fileScan; transfer_tools = $transferTools; live_memory = $liveMemory; process_memory = $processMemory; volatile = $volatile; journals = $journals
    warnings = $warnings
  }
}

# ---- clock offset of a target against ONE reference (read-only) ----
# offset_seconds = target clock minus reference: positive means the target runs ahead.
# The analyzer subtracts it from every time the target recorded (afa/clock.py).

# Over WinRM, against this workstation's clock (Cristian's method): read the target's
# UTC clock in a minimal round trip and compare it with the midpoint of this
# workstation's clock before and after. The shortest of several round trips wins;
# half of it is the uncertainty.
function Measure-ClockOffset($Session, [int]$Samples = 5) {
  $best = $null
  for ($i = 0; $i -lt $Samples; $i++) {
    try {
      $t0 = [DateTime]::UtcNow
      $ticks = Invoke-Command -Session $Session -ScriptBlock { [DateTime]::UtcNow.Ticks } -ErrorAction Stop
      $t1 = [DateTime]::UtcNow
      $rtt = ($t1 - $t0).TotalSeconds
      $mid = $t0.AddTicks([int64](($t1 - $t0).Ticks / 2))
      $offset = ([DateTime]::new([int64]$ticks, [DateTimeKind]::Utc) - $mid).TotalSeconds
      if (-not $best -or $rtt -lt $best.rtt) { $best = @{ offset = $offset; rtt = $rtt; at = $t1 } }
    } catch { }
  }
  if (-not $best) {
    return [ordered]@{ method = 'none'; note = 'clock measurement over WinRM failed' }
  }
  return [ordered]@{
    method = 'winrm-roundtrip'; reference = "$env:COMPUTERNAME (collector workstation)"
    offset_seconds = [math]::Round($best.offset, 4); uncertainty_seconds = [math]::Round($best.rtt / 2, 4)
    samples = $Samples; measured_at = $best.at.ToString('o')
  }
}

# One NTP timestamp (seconds since 1900 + 32-bit fraction, big-endian) -> UTC DateTime.
function ConvertFrom-NtpTime([byte[]]$b, [int]$i) {
  $s = [byte[]]$b[$i..($i + 3)]; [Array]::Reverse($s)
  $f = [byte[]]$b[($i + 4)..($i + 7)]; [Array]::Reverse($f)
  $sec = [BitConverter]::ToUInt32($s, 0); $frac = [BitConverter]::ToUInt32($f, 0)
  $ticks = [int64]$sec * 10000000 + [int64](([double]$frac / 4294967296.0) * 10000000)
  return [DateTime]::new(1900, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddTicks($ticks)
}

# Locally, against an NTP server, with SNTP (RFC 4330): one UDP request per sample, no
# change to the clock. The sample with the shortest network delay wins.
function Measure-SntpOffset([string]$Server, [int]$Samples = 4) {
  $best = $null
  for ($i = 0; $i -lt $Samples; $i++) {
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
      $udp.Client.ReceiveTimeout = 2000
      $udp.Connect($Server, 123)
      $req = New-Object byte[] 48
      $req[0] = 0x1B                                   # LI 0, version 3, mode 3 (client)
      $t0 = [DateTime]::UtcNow
      [void]$udp.Send($req, $req.Length)
      $ep = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
      $resp = $udp.Receive([ref]$ep)
      $t3 = [DateTime]::UtcNow
      if ($resp.Length -lt 48) { continue }
      $srvRecv = ConvertFrom-NtpTime $resp 32          # server receive time
      $srvSend = ConvertFrom-NtpTime $resp 40          # server transmit time
      $serverMinusHost = ((($srvRecv - $t0).TotalSeconds) + (($srvSend - $t3).TotalSeconds)) / 2
      $delay = (($t3 - $t0).TotalSeconds) - (($srvSend - $srvRecv).TotalSeconds)
      if (-not $best -or $delay -lt $best.delay) { $best = @{ offset = -$serverMinusHost; delay = $delay; at = $t3 } }
    } catch { } finally { $udp.Close() }
  }
  if (-not $best) {
    return [ordered]@{ method = 'none'; note = "SNTP query to $Server failed" }
  }
  return [ordered]@{
    method = 'sntp'; reference = $Server
    offset_seconds = [math]::Round($best.offset, 4); uncertainty_seconds = [math]::Round([math]::Abs($best.delay) / 2, 4)
    samples = $Samples; measured_at = $best.at.ToString('o')
  }
}

# This workstation's own addresses (the source a target sees for the collector's session).
function Get-MyIPs {
  try {
    return @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { "$($_.IPAddress)" -replace '%\d+$', '' } |
      Where-Object { $_ -and $_ -notmatch '^(127\.|169\.254\.|::1$|fe80:|0\.0\.0\.0$)' } | Select-Object -Unique)
  } catch { return @() }
}

# ---- the method, recorded in every manifest (what ran, with which settings) ----
$CollectorSha256 = ''
try { if ($PSCommandPath) { $CollectorSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash } } catch { }
$Parameters = [ordered]@{
  profile = $CollectionProfile; case_id = $CaseId; operator = $Operator; days = $Days; max_events = $MaxEvents
  file_scan_seconds = $FileScanSeconds; journal_seconds = $JournalSeconds; live_memory_seconds = $LiveMemorySeconds; process_memory_seconds = $ProcessMemorySeconds; no_lsass_read = [bool]$NoLsassRead; hash_all = [bool]$HashAll; raw_logs = (-not $NoRawLogs); event_log_files = (-not $NoRawLogs -and -not $NoEventLogFiles); throttle_limit = $ThrottleLimit; capture_memory = "$CaptureMemory"; memory_on_host_disk = [bool]$MemoryOnHostDisk
  time_reference = "$TimeReference"; computer_name = @($ComputerName | Where-Object { $_ })
  credential_user = $(if ($Credential) { $Credential.UserName } else { '' }); output_path = "$OutputPath"
}

# ---- one package folder per host ----
function New-PackageDir([string]$targetName) {
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $safe = ($targetName -replace '[\\/:*?"<>|]', '_')
  $dir = Join-Path $OutputPath ("{0}_{1}_{2}" -f $CaseId, $safe, $stamp)
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  return $dir
}

function New-RawRecord($r, [string]$folder = 'evtx') {
  $e = [ordered]@{ channel = "$($r.channel)"; name = "$folder/$($r.file)"; sha256 = ''; source_sha256 = "$($r.source_sha256)"
                   size = $r.size; match = $false; exported_at = "$($r.exported_at)"; error = "$($r.error)" }
  if ($folder -ne 'evtx') {   # a copied file, not an event log: where it was and how it was read
    $e.Remove('channel')
    $e.source = "$($r.source)"; $e.path = "$($r.path)"; $e.method = "$($r.method)"; $e.note = "$($r.note)"
    if ($r.last_written) { $e.last_written = "$($r.last_written)" }
  }
  return $e
}

# Raw logs and files of a LOCAL run: they were written straight into the package's folders.
function Get-LocalRawLogs($res, [string]$dir) {
  $out = [ordered]@{ entries = @(); files = @(); staging = [ordered]@{ mode = 'off'; target_path = ''; removed = $null
                                                         note = '-NoRawLogs: raw event logs and files were not exported' } }
  if ($NoRawLogs) { return $out }
  foreach ($set in @(@{ rows = $res.raw_logs; folder = 'evtx'; to = 'entries' }, @{ rows = $res.raw_files; folder = 'raw'; to = 'files' })) {
    $entries = @()
    foreach ($r in @($set.rows | Where-Object { $_ })) {
      $e = New-RawRecord $r $set.folder
      if (-not $e.error) {
        $p = Join-Path (Join-Path $dir $set.folder) "$($r.file)"
        if (Test-Path -LiteralPath $p) {
          $e.sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
          $e.match = ($e.sha256 -eq $e.source_sha256)
        } else { $e.error = 'the export is not in the package folder' }
      }
      $entries += $e
    }
    $out[$set.to] = $entries
  }
  $out.staging = [ordered]@{ mode = 'package'; target_path = ''; removed = $null
                             note = "exported straight into the package's evtx and raw folders" }
  return $out
}

# Raw logs and files of a REMOTE run: staged on the target, copied back over the same
# session, hashed on this workstation and compared with the hash taken on the target, then
# the staging folder is deleted. Only a folder this collector made (Temp\AFA-<12 hex>) is touched.
function Receive-RawLogs($session, $res, [string]$dir) {
  $out = [ordered]@{ entries = @(); files = @(); staging = [ordered]@{ mode = 'off'; target_path = ''; removed = $null
                                                         note = '-NoRawLogs: raw event logs and files were not exported' } }
  if ($NoRawLogs) { return $out }
  $stage = "$($res.raw_stage)"
  if (-not $stage) {
    $out.staging = [ordered]@{ mode = 'remote-temp'; target_path = ''; removed = $null
                               note = 'the target could not create its staging folder; see the warnings' }
    return $out
  }
  foreach ($set in @(@{ rows = $res.raw_logs; folder = 'evtx'; to = 'entries' }, @{ rows = $res.raw_files; folder = 'raw'; to = 'files' })) {
    $here = Join-Path $dir $set.folder
    New-Item -ItemType Directory -Force -Path $here | Out-Null
    $entries = @()
    foreach ($r in @($set.rows | Where-Object { $_ })) {
      $e = New-RawRecord $r $set.folder
      if (-not $e.error) {
        try {
          # the target's path is built as a string: Join-Path would look for its drive on THIS machine
          Copy-Item -FromSession $session -LiteralPath ("$stage\" + "$($r.file)") -Destination (Join-Path $here "$($r.file)") -ErrorAction Stop
          $e.sha256 = (Get-FileHash -LiteralPath (Join-Path $here "$($r.file)") -Algorithm SHA256).Hash
          $e.match = ($e.sha256 -eq $e.source_sha256)
          if (-not $e.match) { $e.error = 'the hash taken on this workstation does not match the hash taken on the target' }
        } catch { $e.error = "copy from the target failed: $($_.Exception.Message.Trim())" }
      }
      if ($e.error) { Write-Warning "  $($session.ComputerName): raw copy of '$($r.file)': $($e.error)" }
      $entries += $e
    }
    $out[$set.to] = $entries
  }
  $removed = $false
  if ($stage -match '\\Temp\\AFA-[0-9a-f]{12}$') {
    try {
      $removed = [bool](Invoke-Command -Session $session -ErrorAction Stop -ArgumentList $stage -ScriptBlock {
        param($p) Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop; -not (Test-Path -LiteralPath $p) })
    } catch { Write-Warning "  $($session.ComputerName): could not remove the staging folder ${stage}: $($_.Exception.Message.Trim())" }
  }
  if (-not $removed) { Write-Warning "  $($session.ComputerName): the staging folder $stage is still on the target" }
  $out.staging = [ordered]@{ mode = 'remote-temp'; target_path = $stage; removed = $removed
                             note = 'exported on the target into this folder, copied back over the WinRM session, hash-checked on both ends, then the folder was deleted' }
  return $out
}

# A run that was cut off left its staging folder behind: remove it over a session of its own, and
# name it when that does not work. Only this run's own folder is ever touched.
function Remove-Staging([string]$name, [string]$leaf) {
  if ($leaf -notmatch '^AFA-[0-9a-f]{12}$') { return }
  $gone = $false; $j = $null
  try {
    $how = @{ ComputerName = $name; ArgumentList = $leaf; AsJob = $true; ErrorAction = 'Stop'; ScriptBlock = {
      param($leaf) $p = Join-Path $env:SystemRoot "Temp\$leaf"
      for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $p); $i++) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue; if (Test-Path -LiteralPath $p) { Start-Sleep -Seconds 3 } }
      -not (Test-Path -LiteralPath $p) } }
    if ($Credential) { $how.Credential = $Credential }
    $j = Invoke-Command @how
    if (Wait-Job -Job $j -Timeout 60) { $gone = (@(Receive-Job -Job $j -ErrorAction SilentlyContinue)[-1] -eq $true) } else { Stop-Job -Job $j -ErrorAction SilentlyContinue }
  } catch { } finally { if ($j) { Remove-Job -Job $j -Force -ErrorAction SilentlyContinue } }
  if ($gone) { Write-Host "  ${name}: the staging folder of the unfinished run was removed" }
  else { Write-Warning "  ${name}: copies of its logs may still be in %SystemRoot%\Temp\$leaf. Delete that folder there." }
}

# ---- write a normalized package with manifest + chain-of-custody ----
function Write-Package($result, [string]$dir, $clock, $collection, $raw) {
  $files = [ordered]@{
    'events.json'    = $result.events
    'registry.json'  = $result.registry
    'processes.json' = $result.processes
    'network.json'   = $result.network
    'users.json'     = $result.users
    'services.json'  = $result.services
    'drivers.json'   = $result.drivers
    'programs.json'  = $result.programs
    'prefetch.json'  = $result.prefetch
    'shimcache.json' = $result.shimcache
    'filesystem.json'= $result.filesystem
    'browser.json'   = $result.browser
    'wmi.json'       = $result.wmi
    'tasks.json'     = $result.tasks
    'sysmon.json'    = $result.sysmon
    'transfer_tools.json' = $result.transfer_tools
    'journal.json'   = $result.journals
  }
  if ($result.extra.dns) { $files['dns.json'] = $result.extra.dns }   # full profile only
  # write UTF-8 WITHOUT a BOM (PS 5.1 `Out-File -Encoding utf8` adds one, which
  # breaks strict JSON parsers); the analyzer also reads utf-8-sig as a backstop.
  # -InputObject @(...) always writes a JSON array: piping an empty list into
  # ConvertTo-Json writes nothing at all (an empty file), and a one-item list
  # comes out as a bare object.
  $utf8 = New-Object System.Text.UTF8Encoding($false)
  $entries = @()
  foreach ($name in $files.Keys) {
    $path = Join-Path $dir $name
    $rows = @($files[$name] | Where-Object { $null -ne $_ })
    [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $rows -Depth 8), $utf8)
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $entries += [ordered]@{ name=$name; sha256=$hash; count=$rows.Count }
  }
  # what the event-log reading reached, per log and per event ID (afa/coverage.py)
  $covPath = Join-Path $dir 'coverage.json'
  [System.IO.File]::WriteAllText($covPath, (ConvertTo-Json -InputObject $result.coverage -Depth 8), $utf8)
  $entries += [ordered]@{ name='coverage.json'; sha256=(Get-FileHash -LiteralPath $covPath -Algorithm SHA256).Hash; count=1 }
  # the file scan is one object, like coverage
  $scanPath = Join-Path $dir 'file_scan.json'
  [System.IO.File]::WriteAllText($scanPath, (ConvertTo-Json -InputObject $result.file_scan -Depth 8), $utf8)
  $entries += [ordered]@{ name='file_scan.json'; sha256=(Get-FileHash -LiteralPath $scanPath -Algorithm SHA256).Hash; count=1 }
  # the live memory tier and what was read of process memory, only when they ran
  foreach ($tier in 'volatile', 'live_memory', 'process_memory') {
    if (-not $result.$tier) { continue }
    $tierPath = Join-Path $dir "$tier.json"
    [System.IO.File]::WriteAllText($tierPath, (ConvertTo-Json -InputObject $result.$tier -Depth 8), $utf8)
    $entries += [ordered]@{ name="$tier.json"; sha256=(Get-FileHash -LiteralPath $tierPath -Algorithm SHA256).Hash; count=1 }
  }
  # every raw .evtx that arrived intact is a custody-checked file like any other
  foreach ($r in @($raw.entries)) {
    if ($r.sha256 -and -not $r.error) { $entries += [ordered]@{ name = $r.name; sha256 = $r.sha256; count = 0; raw = $true } }
  }

  # the copied files (Amcache.hve, SRUDB.dat) likewise, and the shimcache registry value,
  # which came back in memory and is written here
  foreach ($r in @($raw.files | Where-Object { $_ })) {
    if ($r.sha256 -and -not $r.error) { $entries += [ordered]@{ name = $r.name; sha256 = $r.sha256; count = 0; raw = $true } }
  }
  $rawFileList = @($raw.files | Where-Object { $_ })
  if ($result.app_compat_cache) {
    $rawDir = Join-Path $dir 'raw'
    New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
    $shimPath = Join-Path $rawDir 'AppCompatCache.bin'
    $bytes = [Convert]::FromBase64String("$($result.app_compat_cache)")
    [System.IO.File]::WriteAllBytes($shimPath, $bytes)
    $shimHash = (Get-FileHash -LiteralPath $shimPath -Algorithm SHA256).Hash
    $entries += [ordered]@{ name = 'raw/AppCompatCache.bin'; sha256 = $shimHash; count = 0; raw = $true }
    $rawFileList += [ordered]@{ name = 'raw/AppCompatCache.bin'; sha256 = $shimHash; source_sha256 = ''; size = $bytes.Length; match = $true
                                exported_at = "$($result.host.collected_at)"; error = ''; source = 'shimcache'; method = 'registry value'
                                path = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache\AppCompatCache'; note = '' }
  }

  if (-not $clock) { $clock = [ordered]@{ method = 'none'; note = 'not measured' } }
  $clock.time_source = $result.host.time_source
  $clock.last_sync = $result.host.last_sync
  $collection.finished_at = (Get-Date).ToUniversalTime().ToString('o')
  $manifest = [ordered]@{
    case_id = $CaseId; operator = $Operator; collector_version = $CollectorVersion
    # the exact collector that ran, so the method can be re-run and checked
    collector_sha256 = $CollectorSha256
    live_memory_sha256 = $(if ($LiveMemorySeconds -gt 0) { $LiveMemorySha256 } else { '' })
    process_memory_sha256 = $(if ($ProcessMemorySeconds -gt 0) { $ProcessMemorySha256 } else { '' })
    memory_capture_sha256 = $MemoryCaptureSha256
    # a memory image taken before this collection: where it is and its hash. It is not in the package.
    memory_capture = $MemoryCapture
    profile = $CollectionProfile; host = $result.host
    collected_at = (Get-Date).ToUniversalTime().ToString('o')
    clock = $clock
    # who collected, from where, when and with which settings: the collector's own logon
    # on the target is set aside by the analyzer, never read as an attacker's
    collection = $collection
    warnings = @($result.warnings); channel_counts = $result.extra.channel_counts
    # each event log exported whole: channel, file, hash here and on the target
    raw_logs = @($raw.entries)
    raw_logs_staging = $raw.staging
    # files copied whole (Amcache.hve, SRUDB.dat, the shimcache value), and what happened to
    # every source: a refused or locked source is named here, never silently missing
    raw_files = @($rawFileList)
    sources = @($result.coverage.sources)
    files = $entries
  }
  [System.IO.File]::WriteAllText((Join-Path $dir 'manifest.json'),
    (ConvertTo-Json -InputObject $manifest -Depth 8), $utf8)

  # surface collection warnings to the operator immediately
  foreach ($w in @($result.warnings)) { Write-Warning $w }

  $zip = "$dir.zip"
  try {
    Compress-Archive -Path "$dir\*" -DestinationPath $zip -Force -ErrorAction Stop
    Write-Host "  package: $zip"
    return $zip
  } catch {
    # Windows PowerShell 5.1's Compress-Archive cannot hold a file over 2 GB (a large
    # Security log): keep the sealed folder, which the analyzer reads the same way
    Write-Warning "  could not zip the package ($($_.Exception.Message.Trim())); the package is the folder $dir"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
    Write-Host "  package: $dir"
    return $dir
  }
}

# ---- the light check of many hosts (-Sweep, v2.16) ----

# The type of an indicator, by its form. afa/intel.py classify() does the same (a test compares
# them). It only decides where a match may begin and end, never whether a value is looked for.
function Get-IndicatorType([string]$v) {
  $v = $v.Trim()
  if (-not $v) { return 'other' }
  if ($v -match '^[a-zA-Z][a-zA-Z0-9+.\-]*://') { return 'url' }
  if ($v -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') { return 'email' }
  if ($v -match '^[0-9a-fA-F]{64}$') { return 'sha256' }
  if ($v -match '^[0-9a-fA-F]{40}$') { return 'sha1' }
  if ($v -match '^[0-9a-fA-F]{32}$') { return 'md5' }
  if ($v -match '^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$') { return 'ipv4' }
  if ($v -match '^(HKLM|HKCU|HKU|HKCR|HKEY_)') { return 'registry' }
  if ($v.Contains('\') -or ($v.StartsWith('/') -and $v.Length -gt 1)) { return 'path' }
  if (($v -split ':').Count -ge 3 -and $v -match '^[0-9a-fA-F:]+$') { return 'ipv6' }
  if ($v.Contains('.')) {
    $file = $v -match '^[^\\/:*?"<>|]+\.[A-Za-z0-9]{1,8}$'
    if ($file -and ('exe dll sys ps1 psm1 bat cmd vbs vbe js jse wsf hta scr com pif cpl msi msp jar lnk dat bin tmp log txt doc docx xls xlsx ppt pptx pdf zip rar 7z gz iso img reg inf ini conf so elf sh py php aspx asp jsp dmp' -split ' ') -contains ($v -split '\.')[-1]) { return 'filename' }
    if ($v.Length -le 253 -and $v -match '^(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$') { return 'domain' }
    if ($file) { return 'filename' }
    return 'other'
  }
  if ($v -match '^[A-Za-z0-9._$-]+$') { return 'account' }
  return 'other'
}

# One indicator per line, as afa/intel.py parse_intel() reads it: "value  # label" or "type=value".
function Read-Indicators([string[]]$lines) {
  $alias = @{ hash = 'sha256'; ip = 'ipv4'; host = 'domain'; file = 'filename'; reg = 'registry'; user = 'account' }
  $seen = @{}
  foreach ($raw in $lines) {
    $line = "$raw".Trim(); $type = ''
    if (-not $line -or $line.StartsWith('#')) { continue }
    $cut = $line.IndexOf(' #'); if ($cut -ge 0) { $line = $line.Substring(0, $cut).Trim() }
    if ($line -match '^(sha256|sha1|md5|hash|ip|ipv4|ipv6|domain|host|url|file|filename|path|registry|reg|account|user|email)\s*[=:]\s*(.+)$') { $type = $Matches[1].ToLower(); $line = $Matches[2].Trim() }
    $v = $line.Trim().Trim('"').Trim("'")
    if (-not $v -or $seen.ContainsKey($v.ToLower())) { continue }
    $seen[$v.ToLower()] = $true
    if ($alias.ContainsKey($type)) { $type = $alias[$type] }
    @{ value = $v; type = $(if ($type) { $type } else { Get-IndicatorType $v }) }
  }
}

# Text that came from a host, for the screen: no control characters, one line.
function Get-PlainText([string]$text) { return ($text -replace '[\x00-\x20\x7f-\x9f]+', ' ').Trim() }

# Why a host did not answer. The words of the error are kept beside it, in the workstation's language.
function Get-NotReachedReason($err) {
  $e = if ($err -is [System.Management.Automation.ErrorRecord]) { $err.Exception } else { $err }
  $code = 0; try { $code = [int64]$e.ErrorCode } catch { }
  $why = switch ($code) {
    5 { 'refused: the host did not accept this account' }
    -2144108526 { 'no answer on the WinRM port: remoting may be off (it is by default on Windows 10 and 11), or a firewall is in between' }
    -2144108250 { 'no answer on the WinRM port: the host may be off, remoting may be off (it is by default on Windows 10 and 11), or a firewall is in between' }
    default { 'no session' }
  }
  return "$why. $(Get-PlainText "$($e.Message)")".Trim()
}

# One sealed result per host, never mixed with a collection: its manifest says what it is.
function Write-SweepResult($res, [string]$target, [string]$folder) {
  $utf8 = New-Object System.Text.UTF8Encoding($false)
  $dir = Join-Path $folder ("SWEEP_{0}_{1}" -f ($target -replace '[\\/:*?"<>|]', '_'), (Get-Date -Format 'yyyyMMdd-HHmmss'))
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $path = Join-Path $dir 'sweep.json'
  $body = [ordered]@{}
  foreach ($k in 'host', 'days', 'seconds_allowed', 'seconds_used', 'finished_at', 'own_logons_set_aside') { $body[$k] = $res.$k }
  foreach ($k in 'indicators', 'sources', 'hits', 'hit_counts') { $body[$k] = @($res.$k | Where-Object { $null -ne $_ }) }
  [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $body -Depth 8), $utf8)
  $manifest = [ordered]@{
    kind = 'light check'; case_id = $CaseId; operator = $Operator; collector_version = $CollectorVersion; collector_sha256 = $CollectorSha256
    sweep_check_sha256 = (Get-FileHash -LiteralPath $SweepCheckPath -Algorithm SHA256).Hash
    host = $res.host; target = $target; workstation = $env:COMPUTERNAME; account = $myAccount; collected_at = (Get-Date).ToUniversalTime().ToString('o')
    files = @([ordered]@{ name = 'sweep.json'; sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash; count = $body.hits.Count })
  }
  [System.IO.File]::WriteAllText((Join-Path $dir 'manifest.json'), (ConvertTo-Json -InputObject $manifest -Depth 8), $utf8)
  Write-Host ("  {0}: {1}" -f $target, $(if ($body.hits.Count) { "HIT, $(@($body.hits | ForEach-Object { $_.value } | Select-Object -Unique).Count) indicator(s)" } else { 'clean in what was read' }))
}

function Invoke-SweepCheck([object[]]$indicators) {
  $folder = Join-Path $OutputPath 'checks'
  New-Item -ItemType Directory -Force -Path $folder | Out-Null
  $code = [scriptblock]::Create($SweepCheckCode)
  $shared = "$($CollectCore.Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-FailureState' }, $true).Extent.Text)"
  $passed = @($indicators, $Days, 50000, $SweepSeconds, [string[]]@(Get-MyIPs), $myAccount, $shared)
  $asked = @($ComputerName | Where-Object { $_ } | Sort-Object -Unique)
  $summary = [ordered]@{ kind = 'light check summary'; case_id = $CaseId; operator = $Operator; started_at = (Get-Date).ToUniversalTime().ToString('o'); finished_at = ''
                         days = $Days; seconds_per_host = $SweepSeconds; most_seconds = 0; asked = $asked; not_reached = @() }
  $file = Join-Path $folder ("sweep-summary-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
  $save = { [System.IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $summary -Depth 6), (New-Object System.Text.UTF8Encoding($false))) }
  if (-not $asked.Count) {
    Write-Host "light check of this host for $($indicators.Count) indicator(s), at most $SweepSeconds s ..."
    $summary.asked = @("$env:COMPUTERNAME"); $summary.most_seconds = $SweepSeconds
    Write-SweepResult @(& $code @passed)[-1] "$env:COMPUTERNAME" $folder
  } else {
    $each = $SweepSeconds + 75       # signing in and finishing the last step take a while beside the check itself
    $summary.most_seconds = [int][math]::Ceiling($asked.Count / $ThrottleLimit) * $each
    Write-Host ("light check of {0} host(s) for {1} indicator(s), up to {2} at a time, {3} s each; at most {4} min in all ..." -f $asked.Count, $indicators.Count, $ThrottleLimit, $SweepSeconds, [math]::Ceiling($summary.most_seconds / 60))
    & $save
    # no profile is made on the hosts, and no session stays open
    $how = @{ ComputerName = $asked; ScriptBlock = $code; ArgumentList = $passed; ThrottleLimit = $ThrottleLimit; AsJob = $true
              SessionOption = (New-PSSessionOption -NoMachineProfile -OpenTimeout 30000 -CancelTimeout 10000) }
    if ($Credential) { $how.Credential = $Credential }
    $job = Invoke-Command @how
    $open = @($job.ChildJobs); $late = @{}; $allowed = [System.Diagnostics.Stopwatch]::StartNew()
    while ($open.Count) {
      $still = @()
      foreach ($child in $open) {
        if ("$($child.State)" -in 'NotStarted', 'Running') {
          $over = $allowed.Elapsed.TotalSeconds -gt $summary.most_seconds + 30
          if ($over -or ("$($child.State)" -eq 'Running' -and $child.PSBeginTime -and ((Get-Date) - $child.PSBeginTime).TotalSeconds -gt $each)) { $late["$($child.Location)"] = $true; Stop-Job -Job $child -ErrorAction SilentlyContinue }
          else { $still += $child; continue }
        }
        $name = "$($child.Location)"
        $got = @(Receive-Job -Job $child -ErrorAction SilentlyContinue -ErrorVariable jobErrors)
        $res = @($got | Where-Object { $_ -and $_.host -and $null -ne $_.sources })[-1]
        $why = ''
        if (-not $res) {
          $first = @(@($child.JobStateInfo.Reason) + @($jobErrors) | Where-Object { $_ })[0]
          $why = if ($late[$name]) { "timed out: no result in the time allowed ($each s per host)" } elseif ($first) { Get-NotReachedReason $first } else { 'it answered without a result' }
        } elseif (-not @($res.sources | Where-Object { $_.state -in 'read', 'partial' -and $_.source -ne 'named paths' }).Count -and -not @($res.hits | Where-Object { $_ }).Count) { $why = 'it answered, and nothing on it could be read' }
        elseif ($res.unfinished) {
          $res.sources = @($res.sources) + @([ordered]@{ source = 'event logs'; location = ''; state = 'failed'; count = 0; detail = "they were not read to the end in the time allowed ($each s per host), and nothing from them is here"; back_to = '' })
        }
        if ($why) { $summary.not_reached += [ordered]@{ target = $name; reason = $why }; Write-Warning "  ${name}: NOT REACHED, $why" }
        else { Write-SweepResult $res $name $folder }
      }
      $open = $still
      if ($open.Count) { Start-Sleep -Milliseconds 500 }
    }
    Remove-Job -Job $job -Force
  }
  $summary.finished_at = (Get-Date).ToUniversalTime().ToString('o')
  & $save
  Write-Host "done: $file"
}

# ---- run locally or fan out over WinRM ----
$OutputPath = (New-Item -ItemType Directory -Force -Path $OutputPath).FullName
$Parameters.output_path = $OutputPath
$rawNote = if ($NoRawLogs) { 'raw logs off' } else { 'raw logs on' }
Write-Host "AFA triage collector v$CollectorVersion  profile=$CollectionProfile  case=$CaseId  window=${Days}d  max per event ID=$MaxEvents  $rawNote"
$myAccount = if ($Credential) { $Credential.UserName } else { "$env:USERDOMAIN\$env:USERNAME" }

if ($PSBoundParameters.ContainsKey('Sweep')) {
  if (-not $Sweep) { throw '-Sweep needs the file with the indicators' }       # never a full collection by mistake
  $indicators = @(Read-Indicators ([System.IO.File]::ReadAllLines((Resolve-Path -LiteralPath $Sweep).ProviderPath)))
  if (-not $indicators.Count) { throw "-Sweep: $Sweep holds no indicator" }
  if ($indicators.Count -gt 2000) { throw "-Sweep: $Sweep holds $($indicators.Count) indicators; 2,000 is the most one check takes" }
  Invoke-SweepCheck $indicators
} elseif ($ComputerName) {
  # one session per host; the clock is measured over it, then every host is collected in
  # parallel (up to -ThrottleLimit at a time), each into its own sealed package
  $sp = @{ ComputerName = $ComputerName; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'sessionErrors'
           ThrottleLimit = $ThrottleLimit }
  if ($Credential) { $sp.Credential = $Credential }
  $sessions = @(New-PSSession @sp)
  foreach ($e in @($sessionErrors)) { Write-Warning "  could not open a session: $("$($e.Exception.Message)".Trim())" }
  $clocks = @{}
  foreach ($session in $sessions) {
    $clocks[$session.ComputerName] = Measure-ClockOffset -Session $session
    $c = $clocks[$session.ComputerName]
    if ($c.method -ne 'none') {
      Write-Host ("  {0}: clock offset vs this workstation {1:N3}s (+/- {2:N3}s)" -f $session.ComputerName, $c.offset_seconds, $c.uncertainty_seconds)
    }
  }
  if ($sessions.Count) {
    Write-Host ("collecting from {0} host(s), up to {1} at a time ..." -f $sessions.Count, $ThrottleLimit)
    $started = (Get-Date).ToUniversalTime().ToString('o')
    $stageName = $(if ($NoRawLogs) { '' } else { 'AFA-' + [guid]::NewGuid().ToString('N').Substring(0, 12) })
    $job = Invoke-Command -Session $sessions -ScriptBlock $CollectCore -ThrottleLimit $ThrottleLimit -AsJob `
      -ArgumentList $CollectionProfile, $Days, $MaxEvents, $EventTargets, $HashAll, (-not $NoRawLogs), $stageName, '', $FileScanSeconds, $ToolNames, $LiveMemorySeconds, $LiveMemoryCode, $ProcessMemorySeconds, $ProcessMemoryCode, $JournalSeconds, ([bool]$NoLsassRead), $SweepCheckCode, $MemoryCaptureCode, ([bool]$NoEventLogFiles)
    $most = $(if ($HostTimeoutSeconds) { [int][math]::Min(2000000, [math]::Ceiling($sessions.Count / $ThrottleLimit) * $HostTimeoutSeconds) } else { 0 })
    $ended = 'did not finish in the time allowed'
    if ($StopFile) {
      $allowed = [System.Diagnostics.Stopwatch]::StartNew()
      while (@($job.ChildJobs | Where-Object { "$($_.State)" -in 'NotStarted', 'Running' }).Count) {
        if (Test-Path -LiteralPath $StopFile) { $ended = 'was stopped by the operator'; break }
        if ($most -and $allowed.Elapsed.TotalSeconds -gt $most) { break }
        Start-Sleep -Milliseconds 500
      }
    } elseif ($most) { Wait-Job -Job $job -Timeout $most | Out-Null } else { Wait-Job -Job $job | Out-Null }
    foreach ($child in @($job.ChildJobs)) {
      $cn = $child.Location
      if ("$($child.State)" -in 'NotStarted', 'Running') { Write-Warning "  ${cn}: given up, it $ended"; Stop-Job -Job $child -ErrorAction SilentlyContinue; Remove-Staging $cn $stageName; continue }
      $session = @($sessions | Where-Object { $_.ComputerName -eq $cn })[0]
      $got = @(Receive-Job -Job $child -ErrorAction SilentlyContinue -ErrorVariable jobErrors)
      foreach ($je in @($jobErrors)) { Write-Warning "  ${cn}: $(Get-PlainText "$($je.Exception.Message)")" }
      $res = @($got | Where-Object { $_ -and $_.host -and $null -ne $_.coverage })[-1]
      if (-not $res) { Write-Warning "  $cn failed: $(Get-PlainText "$($child.JobStateInfo.Reason)")"; Remove-Staging $cn $stageName; continue }
      Write-Host "collected $cn"
      $collection = [ordered]@{ method = 'winrm'; target = $cn; workstation = $env:COMPUTERNAME; workstation_ips = @(Get-MyIPs)
                                account = $myAccount; started_at = $started; finished_at = ''; parameters = $Parameters }
      $dir = New-PackageDir $cn
      $raw = Receive-RawLogs $session $res $dir
      Write-Package $res $dir $clocks[$cn] $collection $raw | Out-Null
    }
    Remove-Job -Job $job -Force
  }
  foreach ($s in $sessions) { Remove-PSSession $s }
} else {
  Write-Host "collecting from localhost ..."
  $collection = [ordered]@{ method = 'local'; workstation = $env:COMPUTERNAME; workstation_ips = @(Get-MyIPs)
                            account = $myAccount; started_at = (Get-Date).ToUniversalTime().ToString('o'); finished_at = ''
                            parameters = $Parameters }
  if ($TimeReference) {
    $clock = Measure-SntpOffset -Server $TimeReference
    if ($clock.method -ne 'none') {
      Write-Host ("  clock offset vs {0}: {1:N3}s (+/- {2:N3}s)" -f $TimeReference, $clock.offset_seconds, $clock.uncertainty_seconds)
    } else { Write-Warning "  $($clock.note); the package records no clock offset." }
  } else {
    $clock = [ordered]@{ method = 'none'; note = 'local collection without -TimeReference' }
  }
  if ($CaptureMemory) {
    Write-Host "capturing memory first ($CaptureMemory) ..."
    $MemoryCapture = Invoke-MemoryCapture $CaptureMemory $MemoryPath ("{0}_{1}_memory_{2}" -f ($CaseId -replace '[\\/:*?"<>|]', '_'), $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss')) $MemoryTool $MemoryToolSha256 "$MemoryToolArguments" $MemorySeconds
    Write-Host "  memory: $($MemoryCapture.state). $($MemoryCapture.detail)"
    foreach ($f in $MemoryCapture.files) { Write-Host "  $($f.path)  $([math]::Round($f.size / 1MB)) MB  $(if ($f.sha256) { "SHA-256 $($f.sha256)" } else { $f.note })" }
    foreach ($x in $MemoryCapture.left_behind) { Write-Warning "  left behind: $x" }
    if ($MemoryCapture.files.Count) { Write-Host "  It can hold passwords and keys: store it encrypted. Record it in the register: python -m afa.cli intake `"$(Split-Path -Parent $MemoryCapture.files[0].path)`"" }
  }
  $dir = New-PackageDir $env:COMPUTERNAME
  $stage = if ($NoRawLogs) { '' } else { Join-Path $dir 'evtx' }
  $res = & $CollectCore $CollectionProfile $Days $MaxEvents $EventTargets $HashAll (-not $NoRawLogs) $stage $(if ($NoRawLogs) { '' } else { Join-Path $dir 'raw' }) $FileScanSeconds $ToolNames $LiveMemorySeconds $LiveMemoryCode $ProcessMemorySeconds $ProcessMemoryCode $JournalSeconds ([bool]$NoLsassRead) $SweepCheckCode $MemoryCaptureCode ([bool]$NoEventLogFiles)
  $raw = Get-LocalRawLogs $res $dir
  Write-Package $res $dir $clock $collection $raw | Out-Null
}

if (-not $Sweep) { Write-Host "done. Analyze with:  python -m afa.cli attack --package <package.zip>" }
