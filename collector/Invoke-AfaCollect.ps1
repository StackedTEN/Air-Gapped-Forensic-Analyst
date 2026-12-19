<#
.SYNOPSIS
  Invoke-AfaCollect — a read-only live triage collector for the Air-Gapped
  Forensic Analyst. Gathers high-value volatile and persistence artifacts from a
  running Windows host in minutes and writes a normalized collection package
  (artifacts + a manifest with SHA-256 hashes and chain-of-custody).

  This is live triage, NOT disk imaging — the model that scales to modern IR.
  It is strictly read-only: it reads process, network, registry, and event data
  using OS-native facilities and writes only to the output folder. It never
  modifies the target system.

.PARAMETER Profile
  quick   host, processes, network, autoruns, services, tasks, users, events, WMI
          subscriptions, prefetch, file-system timeline (user-writable dirs), browser downloads
  full    quick + image-file hashes + DNS cache + shimcache/amcache offline-parse note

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
  [string]$OutputPath = (Join-Path (Get-Location) 'afa-collections')
)

$CollectorVersion = '2.4.0'

# What is read from the event logs. Every target is ONE event ID in ONE log, read on its
# own over the -Days window, newest first, so a flood of one ID (4624 on a domain
# controller) can never crowd out a rare one (4697, 4698, 1102).
#   Filter  an extra condition on EventData, applied by the event log service (and again
#           by the collector, in case the service refuses the query)
#   Skip    EventData index -> SIDs whose events are not read (built-in accounts)
#   KeyIdx  EventData positions that make one "combination" (fast path for busy IDs)
#   Key     EventData names that make one combination (everything else)
#   All     keep every event in the window, never capped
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
  @{ Log='System'; Id=7045; Key=@('ServiceName','ImagePath') },
  @{ Log='System'; Id=7040; Key=@('param1') },
  @{ Log='System'; Id=104; All=$true },
  @{ Log='Microsoft-Windows-PowerShell/Operational'; Id=4104; Key=@('ScriptBlockText')
     Note="script blocks logged by the collector's own PowerShell process are left out" },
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
  param($CollectionProfile, $Days, $MaxEvents, $EventTargets, $HashAll)

  $warnings = New-Object System.Collections.ArrayList
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
             ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
  if (-not $isAdmin) {
    [void]$warnings.Add("Collector was NOT run elevated; the Security event log (4624/4625/4688/4720/1102 …) likely could not be read. Re-run as Administrator for a complete picture.")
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
    4720 = 'A user account was created';                4726 = 'A user account was deleted'
    4732 = 'A member was added to a security-enabled local group'
    4698 = 'A scheduled task was created';              4699 = 'A scheduled task was deleted'
    1102 = 'The audit log was cleared'
    7045 = 'A new service was installed';               7040 = 'Service start type was changed'
    104  = 'Event log was cleared';                     4104 = 'PowerShell script block logged'
  }
  $RdpLog = 'Microsoft-Windows-TerminalServices-RDPClient/Operational'
  $TaskLog = 'Microsoft-Windows-TaskScheduler/Operational'
  $SysmonLog = 'Microsoft-Windows-Sysmon/Operational'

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
    }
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
        4732 {
          $member = Clean (Get-Field $d $evt 'MemberName' 0)
          if (-not $member) { $member = SidToName (Get-Field $d $evt 'MemberSid' 1) }
          if (-not $member) { $member = Get-Field $d $evt 'MemberSid' 1 }
          $r.user = $member; $r.target_info = Get-Field $d $evt 'TargetUserName' 2
          $r.target_domain = Clean (Get-Field $d $evt 'TargetDomainName' 3)
          $r.subject_user = Clean (Get-Field $d $evt 'SubjectUserName' 6); $r.subject_logon_id = Get-Field $d $evt 'SubjectLogonId' 8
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
      } elseif ($eid -eq 4732) {
        $r.detail = "${label}: $($r.user) -> $($r.target_info)"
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
    if ($target.Skip) {
      foreach ($k in $target.Skip.Keys) {
        if (@($target.Skip[$k]) -contains (Get-Prop $evt ([int]$k))) { return 'builtin' }
      }
    }
    if ($null -ne $target.ComputerAccountIdx -and (Get-Prop $evt ([int]$target.ComputerAccountIdx)).EndsWith('$')) { return 'computer' }
    if ([int]$target.Id -eq 4104 -and $evt.ProcessId -eq $PID) { return 'self' }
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
      repeats_not_kept = 0; computer_accounts_counted = 0; self_skipped = 0
      oldest_read = ''; newest_read = ''; server_filter = $false; error = ''; repeats = @()
    }
    $rows = New-Object System.Collections.ArrayList
    $since = $startUtc.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'")
    $sys = "(EventID=$id) and TimeCreated[@SystemTime>='$since']"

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
      $cov.error = 'log not found on this host'
    } catch {
      $cov.error = $_.Exception.Message.Trim()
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
        $cov.error = "second pass: $($_.Exception.Message.Trim())"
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
    netbios_domain = ''
    ips = @()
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
  $processes = @(Get-CimInstance Win32_Process | ForEach-Object {
    $pidInt = [int]$_.ProcessId
    [ordered]@{
      pid = $_.ProcessId; ppid = $_.ParentProcessId
      name = $_.Name; path = $_.ExecutablePath; cmdline = $_.CommandLine
      user = $(if ($ownerById.ContainsKey($pidInt)) { $ownerById[$pidInt] } else { '' })
      created = $(if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { '' })
      hash = ''
    }
  })

  # optional: hash process images (slower) for the full profile
  if ($CollectionProfile -eq 'full') {
    foreach ($p in $processes) {
      if (Should-Hash $p.path) {
        try { $p.hash = (Get-FileHash -LiteralPath $p.path -Algorithm SHA256).Hash } catch {}
      }
    }
  }

  # network connections joined to owning process
  $procById = @{}; foreach ($p in $processes) { $procById[[int]$p.pid] = $p.name }
  $network = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object {
    [ordered]@{
      proto = 'tcp'; local = "$($_.LocalAddress):$($_.LocalPort)"
      remote = "$($_.RemoteAddress):$($_.RemotePort)"; state = "$($_.State)"
      pid = $_.OwningProcess; process = $procById[[int]$_.OwningProcess]
    }
  })

  # autoruns / registry persistence (normalized rows)
  $registry = New-Object System.Collections.ArrayList
  $runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
  )
  foreach ($rk in $runKeys) {
    if (Test-Path $rk) {
      $props = Get-ItemProperty $rk
      foreach ($n in ($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
        $hive = if ($rk -like 'HKLM*') { 'HKLM' } else { 'HKCU' }
        [void]$registry.Add([ordered]@{
          hive = $hive; key = ($rk -replace '^HK..:\\',''); value_name = $n.Name
          value_data = "$($n.Value)"; last_write = ''; category = 'run'
        })
      }
    }
  }

  # services as registry-style rows (ImagePath + start type)
  $services = @(Get-CimInstance Win32_Service | ForEach-Object {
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
    if (Test-Path $d) {
      Get-ChildItem -Path $d -Filter *.exe -Recurse -ErrorAction SilentlyContinue -Force |
        Select-Object -First 50 | ForEach-Object {
          if (-not $seen.ContainsKey($_.FullName)) {
            $seen[$_.FullName] = $true
            $sha1 = ''
            try { $sha1 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA1).Hash } catch {}
            [void]$programs.Add([ordered]@{ name=$_.Name; path=$_.FullName; sha1=$sha1;
              first_run=$_.CreationTimeUtc.ToString('o') })
          }
        }
    }
  }

  # USBSTOR (removable media history)
  $usbPath = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR'
  if (Test-Path $usbPath) {
    Get-ChildItem $usbPath -ErrorAction SilentlyContinue | ForEach-Object {
      $fn = (Get-ItemProperty (Join-Path $_.PSPath '*') -Name FriendlyName -ErrorAction SilentlyContinue).FriendlyName
      if ($fn) { [void]$registry.Add([ordered]@{
        hive='HKLM'; key=($_.PSChildName); value_name='FriendlyName'; value_data="$fn";
        last_write=''; category='usbstor' }) }
    }
  }

  # scheduled tasks registered on the host (an inventory, not creation events: a task
  # created during the window is the 4698 event; this is what exists at collection)
  $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
    $acts = @($_.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() } | Where-Object { $_ })
    [ordered]@{ path = "$($_.TaskPath)"; name = "$($_.TaskName)"; state = "$($_.State)"
                author = "$($_.Author)"; date = "$($_.Date)"; user = "$($_.Principal.UserId)"
                run_level = "$($_.Principal.RunLevel)"; action = ($acts -join '; ') }
  })

  # local users + admins (a domain controller has no local accounts: Get-LocalUser fails there)
  $users = @(Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object {
    [ordered]@{ name=$_.Name; enabled=[bool]$_.Enabled; last_logon=
      $(if ($_.LastLogon) { $_.LastLogon.ToUniversalTime().ToString('o') } else { '' }); groups='' }
  })
  $admins = @((Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue).Name)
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
  } catch {
    if ($_.Exception.Message -notmatch 'Invalid namespace') {
      [void]$warnings.Add("Could not enumerate WMI subscriptions: $($_.Exception.Message.Trim())")
    }
  }

  # Prefetch (read-only listing): execution evidence. Full run-count parsing is an
  # offline step; live triage records first/last run from the .pf file timestamps.
  # Windows Server ships with prefetch off, so an empty listing there is normal.
  $prefetch = New-Object System.Collections.ArrayList
  $pfDir = Join-Path $env:WINDIR 'Prefetch'
  if (Test-Path $pfDir) {
    Get-ChildItem -Path $pfDir -Filter *.pf -ErrorAction SilentlyContinue |
      Select-Object -First 512 | ForEach-Object {
        [void]$prefetch.Add([ordered]@{
          name = ($_.BaseName -split '-')[0]; path = ''; run_count = ''
          last_run = $_.LastWriteTimeUtc.ToString('o'); first_run = $_.CreationTimeUtc.ToString('o')
          prefetch_file = $_.Name })
      }
  }

  # File-system timeline of user-writable locations — a pragmatic $MFT subset that
  # pins dropper first-write times. Full $MFT parsing (MFTECmd) is an offline ingest path.
  $filesystem = New-Object System.Collections.ArrayList
  foreach ($d in @("$env:PUBLIC", "$env:WINDIR\Temp", "$env:LOCALAPPDATA\Temp",
                   "$env:ProgramData", "$env:USERPROFILE\Downloads")) {
    if (Test-Path $d) {
      Get-ChildItem -Path $d -Recurse -File -ErrorAction SilentlyContinue -Force |
        Select-Object -First 200 | ForEach-Object {
          [void]$filesystem.Add([ordered]@{
            path = $_.FullName; name = $_.Name
            created = $_.CreationTimeUtc.ToString('o'); modified = $_.LastWriteTimeUtc.ToString('o')
            mft_modified = ''; size = [int64]$_.Length; is_directory = $false })
        }
    }
  }

  # Browser delivery evidence. Live history DBs are locked by the running browser;
  # triage records the Downloads folder as a delivery proxy. Full URLs/referrers are
  # an offline ingest path (e.g. BrowsingHistoryView CSV -> `--browser`).
  $browser = New-Object System.Collections.ArrayList
  $dlDir = "$env:USERPROFILE\Downloads"
  if (Test-Path $dlDir) {
    Get-ChildItem -Path $dlDir -File -ErrorAction SilentlyContinue |
      Select-Object -First 200 | ForEach-Object {
        [void]$browser.Add([ordered]@{
          type = 'download'; url = ''; title = $_.Name
          timestamp = $_.CreationTimeUtc.ToString('o'); target_path = $_.FullName; browser = '(downloads folder)' })
      }
  }

  # Shimcache/Amcache: AppCompatCache is a binary registry blob and Amcache.hve is
  # locked live; both are parsed offline. Record presence and point to the ingest path.
  $shimcache = @()
  if ($CollectionProfile -eq 'full' -and
      (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache')) {
    [void]$warnings.Add("Shimcache/Amcache need offline parsing (AppCompatCacheParser / AmcacheParser); none parsed live. Ingest the parsed CSV with --shimcache.")
  }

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

  $extra = @{ channel_counts = $channelCounts }
  if ($CollectionProfile -eq 'full') {
    $extra.dns = @(Get-DnsClientCache -ErrorAction SilentlyContinue |
      Select-Object Entry, Data, @{n='type';e={$_.Type}})
  }

  [ordered]@{
    host = $host_info; processes = $processes; network = $network
    registry = $registry; services = $services; users = $users
    programs = $programs; events = $events; sysmon = $sysmon; extra = $extra
    prefetch = $prefetch; shimcache = $shimcache; filesystem = $filesystem
    browser = $browser; wmi = $wmi; tasks = $tasks; coverage = $coverage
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

# ---- write a normalized package with manifest + chain-of-custody ----
function Write-Package($result, $targetName, $clock, $collection) {
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $dir = Join-Path $OutputPath ("{0}_{1}_{2}" -f $CaseId, $targetName, $stamp)
  New-Item -ItemType Directory -Force -Path $dir | Out-Null

  $files = [ordered]@{
    'events.json'    = $result.events
    'registry.json'  = $result.registry
    'processes.json' = $result.processes
    'network.json'   = $result.network
    'users.json'     = $result.users
    'services.json'  = $result.services
    'programs.json'  = $result.programs
    'prefetch.json'  = $result.prefetch
    'shimcache.json' = $result.shimcache
    'filesystem.json'= $result.filesystem
    'browser.json'   = $result.browser
    'wmi.json'       = $result.wmi
    'tasks.json'     = $result.tasks
    'sysmon.json'    = $result.sysmon
  }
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
    [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $rows -Depth 6), $utf8)
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $entries += [ordered]@{ name=$name; sha256=$hash; count=$rows.Count }
  }
  # what the event-log reading reached, per log and per event ID (afa/coverage.py)
  $covPath = Join-Path $dir 'coverage.json'
  [System.IO.File]::WriteAllText($covPath, (ConvertTo-Json -InputObject $result.coverage -Depth 8), $utf8)
  $entries += [ordered]@{ name='coverage.json'; sha256=(Get-FileHash -LiteralPath $covPath -Algorithm SHA256).Hash; count=1 }

  if (-not $clock) { $clock = [ordered]@{ method = 'none'; note = 'not measured' } }
  $clock.time_source = $result.host.time_source
  $clock.last_sync = $result.host.last_sync
  $collection.finished_at = (Get-Date).ToUniversalTime().ToString('o')
  $manifest = [ordered]@{
    case_id = $CaseId; operator = $Operator; collector_version = $CollectorVersion
    profile = $CollectionProfile; host = $result.host
    collected_at = (Get-Date).ToUniversalTime().ToString('o')
    clock = $clock
    # who collected, from where and when: the collector's own logon on the target is
    # set aside by the analyzer, never read as an attacker's
    collection = $collection
    warnings = @($result.warnings); channel_counts = $result.extra.channel_counts
    files = $entries
  }
  [System.IO.File]::WriteAllText((Join-Path $dir 'manifest.json'),
    (ConvertTo-Json -InputObject $manifest -Depth 8), $utf8)

  # surface collection warnings to the operator immediately
  foreach ($w in @($result.warnings)) { Write-Warning $w }

  $zip = "$dir.zip"
  Compress-Archive -Path "$dir\*" -DestinationPath $zip -Force
  Write-Host "  package: $zip"
  return $zip
}

# ---- run locally or fan out over WinRM ----
$OutputPath = (New-Item -ItemType Directory -Force -Path $OutputPath).FullName
Write-Host "AFA triage collector v$CollectorVersion  profile=$CollectionProfile  case=$CaseId  window=${Days}d  max per event ID=$MaxEvents"
$myAccount = if ($Credential) { $Credential.UserName } else { "$env:USERDOMAIN\$env:USERNAME" }

if ($ComputerName) {
  foreach ($cn in $ComputerName) {
    Write-Host "collecting from $cn ..."
    $session = $null
    $collection = [ordered]@{ method = 'winrm'; workstation = $env:COMPUTERNAME; workstation_ips = @(Get-MyIPs)
                              account = $myAccount; started_at = (Get-Date).ToUniversalTime().ToString('o'); finished_at = '' }
    try {
      # one session per host: the clock is measured over it, then the collection runs in it
      $sp = @{ ComputerName = $cn; ErrorAction = 'Stop' }
      if ($Credential) { $sp.Credential = $Credential }
      $session = New-PSSession @sp
      $clock = Measure-ClockOffset -Session $session
      if ($clock.method -ne 'none') {
        Write-Host ("  clock offset vs this workstation: {0:N3}s (+/- {1:N3}s)" -f $clock.offset_seconds, $clock.uncertainty_seconds)
      }
      $res = Invoke-Command -Session $session -ScriptBlock $CollectCore `
        -ArgumentList $CollectionProfile, $Days, $MaxEvents, $EventTargets, $HashAll -ErrorAction Stop
      Write-Package $res $cn $clock $collection | Out-Null
    } catch { Write-Warning "  $cn failed: $_" }
    finally { if ($session) { Remove-PSSession $session } }
  }
} else {
  Write-Host "collecting from localhost ..."
  $collection = [ordered]@{ method = 'local'; workstation = $env:COMPUTERNAME; workstation_ips = @(Get-MyIPs)
                            account = $myAccount; started_at = (Get-Date).ToUniversalTime().ToString('o'); finished_at = '' }
  if ($TimeReference) {
    $clock = Measure-SntpOffset -Server $TimeReference
    if ($clock.method -ne 'none') {
      Write-Host ("  clock offset vs {0}: {1:N3}s (+/- {2:N3}s)" -f $TimeReference, $clock.offset_seconds, $clock.uncertainty_seconds)
    } else { Write-Warning "  $($clock.note); the package records no clock offset." }
  } else {
    $clock = [ordered]@{ method = 'none'; note = 'local collection without -TimeReference' }
  }
  $res = & $CollectCore $CollectionProfile $Days $MaxEvents $EventTargets $HashAll
  Write-Package $res $env:COMPUTERNAME $clock $collection | Out-Null
}

Write-Host "done. Analyze with:  python -m afa.cli attack --package <package.zip>"
