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
  quick   host, processes, network, autoruns, services, tasks, users, recent events,
          WMI subscriptions, prefetch, file-system timeline (user-writable dirs), browser downloads
  full    quick + image-file hashes + DNS cache + shimcache/amcache offline-parse note

.PARAMETER ComputerName
  One or more remote hosts to triage over WinRM. Omit to collect locally. Each host's
  clock is measured against this workstation's clock over the same WinRM session and
  recorded in the manifest, so the analyzer can order events across hosts.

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
  .\Invoke-AfaCollect.ps1 -Profile quick -Operator "T.Nelson" -CaseId IR-2026-014 -TimeReference dc01.corp.example
#>
[CmdletBinding()]
param(
  [Alias('Profile')] [ValidateSet('quick','full')] [string]$CollectionProfile = 'quick',
  [string[]]$ComputerName,
  [string]$Operator = $env:USERNAME,
  [string]$CaseId = ("IR-" + (Get-Date -Format 'yyyyMMdd-HHmmss')),
  [int]$Days = 7,
  [int]$MaxEvents = 2000,
  [switch]$HashAll,
  [string]$TimeReference,
  [string]$OutputPath = (Join-Path (Get-Location) 'afa-collections')
)

$CollectorVersion = '2.2.0'

# Event IDs worth pulling for triage, by log. 4648 (explicit credentials) is logged on
# the machine that USED the credentials: the source side of lateral movement. 4697 is
# the Security-log record of a service install and names who installed it.
$EventTargets = @(
  @{ Log = 'Security'; Ids = 4624,4625,4648,4672,4688,4697,4720,4726,4732,4698,1102 },
  @{ Log = 'System';   Ids = 7045,7040,104 },
  @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Ids = 4104 }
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

  # Human-readable label per event id. Rendering $_.Message in the hot loop forces
  # Get-WinEvent to load each provider's message metadata and format the event —
  # the dominant cost of a "quick" collection. We build `detail` from this static
  # map plus cheap $_.Properties access instead, and never touch $_.Message.
  $EventLabels = @{
    4624 = 'An account was successfully logged on';     4625 = 'An account failed to log on'
    4648 = 'A logon was attempted using explicit credentials'
    4697 = 'A service was installed in the system'
    4672 = 'Special privileges assigned to new logon';  4688 = 'A new process has been created'
    4720 = 'A user account was created';                4726 = 'A user account was deleted'
    4732 = 'A member was added to a security-enabled local group'
    4698 = 'A scheduled task was created';              1102 = 'The audit log was cleared'
    7045 = 'A new service was installed';               7040 = 'Service start type was changed'
    104  = 'Event log was cleared';                     4104 = 'PowerShell script block logged'
  }

  # Logon SOURCE for 4624/4625 (the data directed lateral-movement correlation needs;
  # the account alone is in $Properties already, but not where it came from). Indices
  # vary by Windows version, so PREFER named EventData from the event XML and fall
  # back to positional $Properties only if that yields nothing. Strictly read-only
  # and bulletproof: any failure returns empty strings, never throws.
  function Get-LogonSource($evt) {
    $lt = ''; $ip = ''; $ws = ''
    try {
      $x = [xml]$evt.ToXml()
      foreach ($d in $x.Event.EventData.Data) {
        switch ($d.Name) {
          'LogonType'       { $lt = "$($d.'#text')" }
          'IpAddress'       { $ip = "$($d.'#text')" }
          'WorkstationName' { $ws = "$($d.'#text')" }
        }
      }
    } catch { }
    if (-not $lt -and -not $ip -and -not $ws) {   # positional fallback (4624 vs 4625 differ)
      try {
        $p = $evt.Properties
        if ($evt.Id -eq 4624) {
          if ($p.Count -ge 9)  { $lt = [string]$p[8].Value }
          if ($p.Count -ge 12) { $ws = [string]$p[11].Value }
          if ($p.Count -ge 19) { $ip = [string]$p[18].Value }
        } elseif ($evt.Id -eq 4625) {
          if ($p.Count -ge 11) { $lt = [string]$p[10].Value }
          if ($p.Count -ge 14) { $ws = [string]$p[13].Value }
          if ($p.Count -ge 20) { $ip = [string]$p[19].Value }
        }
      } catch { }
    }
    if (@('-', '::1', '127.0.0.1') -contains $ip) { $ip = '' }
    if ($ws -eq '-') { $ws = '' }
    return ,@("$lt", "$ip", "$ws")
  }

  # Named EventData of an event (Name -> value), from its XML. Field order differs
  # between Windows versions, so names are preferred to positions everywhere.
  # Read-only and bulletproof: any failure returns an empty table, never throws.
  function Get-EventDataMap($evt) {
    $map = @{}
    try {
      $x = [xml]$evt.ToXml()
      foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $map[[string]$d.Name] = [string]$d.'#text' } }
    } catch { }
    return $map
  }

  # The executable a service ImagePath (or any command line) starts, as a file name.
  function Get-ImageName([string]$command) {
    $c = "$command".Trim()
    if (-not $c) { return '' }
    if ($c -like '%comspec%*') { return 'cmd.exe' }
    $m = [regex]::Match($c, '^\s*"?([^"]*?\.(exe|com|bat|cmd|ps1|dll|sys|scr))\b', 'IgnoreCase')
    $path = if ($m.Success) { $m.Groups[1].Value } else { ($c.Trim('"') -split '\s+')[0] }
    return ($path -split '[\\/]')[-1]
  }

  # Positional fallback for one EventData field (index per event id; -1 = none).
  function Get-Prop($evt, [int]$index) {
    try { if ($index -ge 0 -and $evt.Properties.Count -gt $index) { return [string]$evt.Properties[$index].Value } } catch { }
    return ''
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

  $host_info = [ordered]@{
    computer   = $env:COMPUTERNAME
    os         = (Get-CimInstance Win32_OperatingSystem).Caption
    boot_time  = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')
    current_user = "$env:USERDOMAIN\$env:USERNAME"
    collected_at = (Get-Date).ToUniversalTime().ToString('o')
    time_source = ''; last_sync = ''
  }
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
  # (Requires elevation — when not admin we skip it; owners stay blank, as the
  # per-process GetOwner already did for most processes without admin.)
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
  $processes = Get-CimInstance Win32_Process | ForEach-Object {
    $pidInt = [int]$_.ProcessId
    [ordered]@{
      pid = $_.ProcessId; ppid = $_.ParentProcessId
      name = $_.Name; path = $_.ExecutablePath; cmdline = $_.CommandLine
      user = $(if ($ownerById.ContainsKey($pidInt)) { $ownerById[$pidInt] } else { '' })
      created = $(if ($_.CreationDate) { $_.CreationDate.ToString('o') } else { '' })
      hash = ''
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

  # network connections joined to owning process
  $procById = @{}; foreach ($p in $processes) { $procById[[int]$p.pid] = $p.name }
  $network = Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object {
    [ordered]@{
      proto = 'tcp'; local = "$($_.LocalAddress):$($_.LocalPort)"
      remote = "$($_.RemoteAddress):$($_.RemotePort)"; state = "$($_.State)"
      pid = $_.OwningProcess; process = $procById[[int]$_.OwningProcess]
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
  $services = Get-CimInstance Win32_Service | ForEach-Object {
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

  # scheduled tasks (as events 4698-style rows so the analyzer maps them)
  $taskEvents = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Disabled' } |
    ForEach-Object {
      $action = ($_.Actions | ForEach-Object { $_.Execute } ) -join '; '
      [ordered]@{ ts=''; event_id=4698; channel='Scheduled'; computer=$env:COMPUTERNAME;
        user=$_.Principal.UserId; process='schtasks'; parent_process=''; cmdline=$action;
        dst_ip=''; detail="Scheduled task: $($_.TaskPath)$($_.TaskName) -> $action" }
    }

  # local users + admins
  $users = Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object {
    [ordered]@{ name=$_.Name; enabled=[bool]$_.Enabled; last_logon=
      if ($_.LastLogon) { $_.LastLogon.ToString('o') } else { '' }; groups='' }
  }
  $admins = (Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue).Name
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
        filter_name = if ($f) { $f.Name } else { '' }
        consumer_name = if ($c) { $c.Name } else { '' }
        consumer_type = if ($c) { $c.__CLASS } else { '' }
        query = if ($f) { "$($f.Query)" } else { '' }
        command = "$cmd" })
    }
  } catch {
    if ($_.Exception.Message -notmatch 'Invalid namespace') {
      [void]$warnings.Add("Could not enumerate WMI subscriptions: $($_.Exception.Message.Trim())")
    }
  }

  # Prefetch (read-only listing): execution evidence. Full run-count parsing is an
  # offline step; live triage records first/last run from the .pf file timestamps.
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
  } elseif ($isAdmin) {
    [void]$warnings.Add("Prefetch is empty or disabled (SysMain off); execution-frequency evidence unavailable.")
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

  # recent events (capped) in the analyzer's normalized shape
  $events = New-Object System.Collections.ArrayList
  $after = (Get-Date).AddDays(-$Days)
  $channelCounts = @{}
  foreach ($t in $EventTargets) {
    $before = $events.Count
    try {
      Get-WinEvent -FilterHashtable @{ LogName=$t.Log; Id=$t.Ids; StartTime=$after } -MaxEvents $MaxEvents -ErrorAction Stop |
        ForEach-Object {
          # Keep the event in $evt: inside the switch below, $_ is the switch value (the
          # event id), not the event, so every event field is read through $evt.
          $evt = $_
          $eid = [int]$evt.Id
          $props = $evt.Properties             # already-parsed event data; no message rendering
          $proc = ''; $parent = ''; $cmd = ''; $acct = ''
          $logonType = ''; $srcIp = ''; $srcHost = ''
          $subject = ''; $targetHost = ''; $targetInfo = ''; $netAddr = ''; $svcName = ''
          switch ($eid) {
            4688 {  # New Process: NewProcessName, ParentProcessName, CommandLine, SubjectUserName
              if ($props.Count -ge 6)  { $proc   = [string]$props[5].Value }
              if ($props.Count -ge 9)  { $cmd    = [string]$props[8].Value }
              if ($props.Count -ge 14) { $parent = [string]$props[13].Value }
              if ($props.Count -ge 2)  { $acct   = [string]$props[1].Value }
              if ($proc)   { $proc   = ($proc   -split '\\')[-1] }
              if ($parent) { $parent = ($parent -split '\\')[-1] }
            }
            { @(4624,4625) -contains $_ } {
              if ($props.Count -ge 6) { $acct = [string]$props[5].Value }
              $logonType, $srcIp, $srcHost = Get-LogonSource $evt   # directed-correlation source
            }
            4648 {  # explicit credentials, logged on the SOURCE of a remote logon
              $d = Get-EventDataMap $evt
              $subject    = if ($d.ContainsKey('SubjectUserName'))  { $d['SubjectUserName'] }  else { Get-Prop $evt 1 }
              $acct       = if ($d.ContainsKey('TargetUserName'))   { $d['TargetUserName'] }   else { Get-Prop $evt 5 }
              $targetHost = if ($d.ContainsKey('TargetServerName')) { $d['TargetServerName'] } else { Get-Prop $evt 8 }
              $targetInfo = if ($d.ContainsKey('TargetInfo'))       { $d['TargetInfo'] }       else { Get-Prop $evt 9 }
              $cmd        = if ($d.ContainsKey('ProcessName'))      { $d['ProcessName'] }      else { Get-Prop $evt 11 }
              $netAddr    = if ($d.ContainsKey('IpAddress'))        { $d['IpAddress'] }        else { Get-Prop $evt 12 }
              if ($cmd) { $proc = ($cmd -split '\\')[-1] }
              if (@('-', '::1', '127.0.0.1') -contains $netAddr) { $netAddr = '' }
              if ($targetHost -eq '-') { $targetHost = '' }
            }
            7045 {  # System log: ServiceName, ImagePath, ServiceType, StartType, AccountName
              $d = Get-EventDataMap $evt
              $svcName = if ($d.ContainsKey('ServiceName')) { $d['ServiceName'] } else { Get-Prop $evt 0 }
              $cmd     = if ($d.ContainsKey('ImagePath'))   { $d['ImagePath'] }   else { Get-Prop $evt 1 }
              $acct    = if ($d.ContainsKey('AccountName')) { $d['AccountName'] } else { Get-Prop $evt 4 }
              $proc = Get-ImageName $cmd
              # the event's UserId is the account that installed the service
              try { if ($evt.UserId) { $subject = $evt.UserId.Translate([System.Security.Principal.NTAccount]).Value } }
              catch { try { $subject = $evt.UserId.Value } catch { } }
            }
            4697 {  # Security log: SubjectUserName, ServiceName, ServiceFileName, ServiceType, ServiceStartType, ServiceAccount
              $d = Get-EventDataMap $evt
              $subject = if ($d.ContainsKey('SubjectUserName')) { $d['SubjectUserName'] } else { Get-Prop $evt 1 }
              $svcName = if ($d.ContainsKey('ServiceName'))     { $d['ServiceName'] }     else { Get-Prop $evt 4 }
              $cmd     = if ($d.ContainsKey('ServiceFileName')) { $d['ServiceFileName'] } else { Get-Prop $evt 5 }
              $acct    = if ($d.ContainsKey('ServiceAccount'))  { $d['ServiceAccount'] }  else { Get-Prop $evt 8 }
              $proc = Get-ImageName $cmd
            }
            4672 { if ($props.Count -ge 2) { $acct = [string]$props[1].Value } }
            { @(4720,4726) -contains $_ } { if ($props.Count -ge 1) { $acct = [string]$props[0].Value } }
          }
          $label = $EventLabels[$eid]; if (-not $label) { $label = "Event $eid" }
          if ($eid -eq 4688) {
            $detail = "${label}: $proc"
            if ($cmd) { $detail += " - $cmd" }
          } elseif (($eid -eq 4624 -or $eid -eq 4625) -and ($srcIp -or $srcHost)) {
            $from = if ($srcHost) { $srcHost } else { $srcIp }
            $detail = "$label (account: $acct, type $logonType) from $from"
          } elseif ($eid -eq 4648) {
            $detail = "${label}: $acct -> $targetHost"
            if ($targetInfo) { $detail += " ($targetInfo)" }
            if ($cmd) { $detail += " by $cmd" }
          } elseif ($eid -eq 7045 -or $eid -eq 4697) {
            $detail = "${label}: $svcName"
            if ($cmd) { $detail += " ($cmd)" }
          } elseif ($acct) {
            $detail = "$label (account: $acct)"
          } else {
            $detail = $label
          }
          # logon_type/src_ip/src_host are v2 additions; subject_user/target_host/
          # target_info/net_address/service_name are v2.2 (4648 and 4697/7045). All are ""
          # where they don't apply or can't be parsed — the analyzer treats them as optional.
          [void]$events.Add([ordered]@{
            ts=$evt.TimeCreated.ToUniversalTime().ToString('o'); event_id=$eid; channel=$t.Log;
            computer=$env:COMPUTERNAME; user=$acct; process=$proc; parent_process=$parent;
            cmdline=$cmd; dst_ip=''; detail=$detail;
            logon_type="$logonType"; src_ip="$srcIp"; src_host="$srcHost";
            subject_user="$subject"; target_host="$targetHost"; target_info="$targetInfo";
            net_address="$netAddr"; service_name="$svcName" })
        }
    } catch {
      if ($_.Exception.Message -notmatch 'No events were found') {
        [void]$warnings.Add("Could not read '$($t.Log)' log: $($_.Exception.Message.Trim())")
      }
    }
    $channelCounts[$t.Log] = $events.Count - $before
  }
  $events += $taskEvents
  if (($channelCounts['Security'] | ForEach-Object { $_ }) -eq 0) {
    [void]$warnings.Add("ZERO Security events were collected. The Security log is the most important IR source (logons, process creation, account changes, log clearing). This usually means the collector was not elevated. Results are INCOMPLETE.")
  }

  $extra = @{ channel_counts = $channelCounts }
  if ($CollectionProfile -eq 'full') {
    $extra.dns = Get-DnsClientCache -ErrorAction SilentlyContinue |
      Select-Object Entry, Data, @{n='type';e={$_.Type}}
  }

  [ordered]@{
    host = $host_info; processes = $processes; network = $network
    registry = $registry; services = $services; users = $users
    programs = $programs; events = $events; extra = $extra
    prefetch = $prefetch; shimcache = $shimcache; filesystem = $filesystem
    browser = $browser; wmi = $wmi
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

# ---- write a normalized package with manifest + chain-of-custody ----
function Write-Package($result, $targetName, $clock) {
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $dir = Join-Path $OutputPath ("{0}_{1}_{2}" -f $CaseId, $targetName, $stamp)
  New-Item -ItemType Directory -Force -Path $dir | Out-Null

  $files = @{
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
  }
  # write UTF-8 WITHOUT a BOM (PS 5.1 `Out-File -Encoding utf8` adds one, which
  # breaks strict JSON parsers); the analyzer also reads utf-8-sig as a backstop.
  $utf8 = New-Object System.Text.UTF8Encoding($false)
  $entries = @()
  foreach ($name in $files.Keys) {
    $path = Join-Path $dir $name
    [System.IO.File]::WriteAllText($path, (($files[$name] | ConvertTo-Json -Depth 6)), $utf8)
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $entries += [ordered]@{ name=$name; sha256=$hash; count=@($files[$name]).Count }
  }

  if (-not $clock) { $clock = [ordered]@{ method = 'none'; note = 'not measured' } }
  $clock.time_source = $result.host.time_source
  $clock.last_sync = $result.host.last_sync
  $manifest = [ordered]@{
    case_id = $CaseId; operator = $Operator; collector_version = $CollectorVersion
    profile = $CollectionProfile; host = $result.host
    collected_at = (Get-Date).ToUniversalTime().ToString('o')
    clock = $clock
    warnings = @($result.warnings); channel_counts = $result.extra.channel_counts
    files = $entries
  }
  [System.IO.File]::WriteAllText((Join-Path $dir 'manifest.json'),
    ($manifest | ConvertTo-Json -Depth 8), $utf8)

  # surface collection warnings to the operator immediately
  foreach ($w in @($result.warnings)) { Write-Warning $w }

  $zip = "$dir.zip"
  Compress-Archive -Path "$dir\*" -DestinationPath $zip -Force
  Write-Host "  package: $zip"
  return $zip
}

# ---- run locally or fan out over WinRM ----
$OutputPath = (New-Item -ItemType Directory -Force -Path $OutputPath).FullName
Write-Host "AFA triage collector v$CollectorVersion  profile=$CollectionProfile  case=$CaseId"

if ($ComputerName) {
  foreach ($cn in $ComputerName) {
    Write-Host "collecting from $cn ..."
    $session = $null
    try {
      # one session per host: the clock is measured over it, then the collection runs in it
      $session = New-PSSession -ComputerName $cn -ErrorAction Stop
      $clock = Measure-ClockOffset -Session $session
      if ($clock.method -ne 'none') {
        Write-Host ("  clock offset vs this workstation: {0:N3}s (+/- {1:N3}s)" -f $clock.offset_seconds, $clock.uncertainty_seconds)
      }
      $res = Invoke-Command -Session $session -ScriptBlock $CollectCore `
        -ArgumentList $CollectionProfile, $Days, $MaxEvents, $EventTargets, $HashAll -ErrorAction Stop
      Write-Package $res $cn $clock | Out-Null
    } catch { Write-Warning "  $cn failed: $_" }
    finally { if ($session) { Remove-PSSession $session } }
  }
} else {
  Write-Host "collecting from localhost ..."
  if ($TimeReference) {
    $clock = Measure-SntpOffset -Server $TimeReference
    if ($clock.method -ne 'none') {
      Write-Host ("  clock offset vs {0}: {1:N3}s (+/- {2:N3}s)" -f $TimeReference, $clock.offset_seconds, $clock.uncertainty_seconds)
    } else { Write-Warning "  $($clock.note); the package records no clock offset." }
  } else {
    $clock = [ordered]@{ method = 'none'; note = 'local collection without -TimeReference' }
  }
  $res = & $CollectCore $CollectionProfile $Days $MaxEvents $EventTargets $HashAll
  Write-Package $res $env:COMPUTERNAME $clock | Out-Null
}

Write-Host "done. Analyze with:  python -m afa.cli attack --package <package.zip>"
