# AFA light host check (v2.16), run by Invoke-AfaCollect.ps1 -Sweep on each host. It looks for a
# list of indicators in what Windows already shows and returns only the matching rows, with the
# state of every source it read. It is no collection and no verdict on the host.
#
# Read-only: it writes nothing on the host, starts no program, opens no other process, changes no
# setting and contacts no other machine (a path on a share or a mapped drive is never opened).
param([object[]]$Indicators, [int]$Days, [int]$MaxEvents, [int]$Seconds, [string[]]$OwnIPs, [string]$OwnAccount, [string]$SharedCode)

$clock = [System.Diagnostics.Stopwatch]::StartNew()
. ([scriptblock]::Create($SharedCode))       # Get-FailureState, the collector's own
$KEEP = 20                                   # matching rows kept per indicator and source; the rest are counted
$sources = New-Object System.Collections.ArrayList
$hits = New-Object System.Collections.ArrayList
$counts = @{}
$setAside = 0

function Get-TimeLeft { return ($Seconds - $clock.Elapsed.TotalSeconds) }
function Add-Source([string]$source, [string]$location, [string]$state, [int]$count = 0, [string]$detail = '', [string]$backTo = '') {
  [void]$sources.Add([ordered]@{ source = $source; location = $location; state = $state; count = $count; detail = $detail.Trim(); back_to = $backTo })
}
function Add-ListState([string]$source, [string]$location, [int]$count, $errs) {
  $bad = @($errs | Where-Object { $_ -and $_ -is [System.Management.Automation.ErrorRecord] } | Where-Object { (Get-FailureState $_) -ne 'absent' })
  if (-not $bad.Count) { Add-Source $source $location 'read' $count; return }
  Add-Source $source $location $(if ($count) { 'partial' } else { Get-FailureState $bad[0] }) $count "$($bad.Count) item(s) could not be read; first error: $($bad[0].ToString())"
}

# What one indicator matches. Every indicator is looked for in every field; its type only says
# where a match may begin and end, so that 10.0.0.1 is not found in 10.0.0.11.
function Get-IndicatorPattern([string]$value, [string]$type) {
  $v = [regex]::Escape($value)
  switch -Regex ($type) {
    '^ipv4$' { return "(?<![\w.])$v(?!\w|\.\d)" }
    '^ipv6$' {
      $forms = @($v); try { $forms += [regex]::Escape([System.Net.IPAddress]::Parse($value).ToString()) } catch { }
      return "(?<![\w:])(?:$(($forms | Select-Object -Unique) -join '|'))(?![\w:])"
    }
    '^(domain|email|filename|account)$' {
      $before = if ($type -eq 'domain') { '(?<![\w-])' } else { '(?<![\w.-])' }      # a domain covers the names under it
      return "$before$v(?![\w-]|\.\w)"
    }
    '^(sha256|sha1|md5)$' { return "(?<![0-9a-fA-F])$v(?![0-9a-fA-F])" }
    '^(path|registry)$' { return "(?<!\w)$v(?![\w-]|\.\w)" }
    '^url$' {
      $name = ''; try { $name = ([uri]$value).DnsSafeHost } catch { }
      if ($name) { return "$v|(?<![\w-])$([regex]::Escape($name))(?![\w-]|\.\w)" }   # DNS and connections show only its host
    }
  }
  return $v
}

$opt = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
$wanted = @($Indicators | Where-Object { $_ -and $_.value } | ForEach-Object {
  $type = "$($_.type)"
  if ($type -eq 'path' -and "$($_.value)" -match '^[^\\/:*?"<>|%]+\\[^\\/:*?"<>|%]+$' -and "$($_.value)" -notmatch '\.(exe|dll|sys|ps1|bat|cmd|vbs|js|txt|zip|dat|tmp|bin)$') { $type = 'account' }     # DOMAIN\user
  $p = Get-IndicatorPattern "$($_.value)" $type
  @{ value = "$($_.value)"; type = $type; pattern = $p; rx = (New-Object regex($p, $opt)) } })
$withDomain = @($wanted | Where-Object { $_.value -match '[\\@]' }).Count -gt 0
$any = New-Object regex($(if ($wanted.Count) { ($wanted | ForEach-Object { "(?:$($_.pattern))" }) -join '|' } else { '(?!)' }), $opt)

# Keep a row when one of its fields matches. $row is an ordered table of short texts.
function Add-Match([string]$source, $row, [string]$ts = '', $record = '') {
  $text = @($row.Values | ForEach-Object { "$_" }) -join "`n"
  foreach ($f in @($row.Keys | Where-Object { $_ -like '*UserName' })) {        # the log keeps an account and its domain apart
    if ($by = "$($row[($f -replace 'UserName$', 'DomainName')])") { $text += "`n$by\$($row[$f])`n$($row[$f])@$by" }
  }
  if ($text.IndexOf('%') -ge 0) { $text += "`n" + [Environment]::ExpandEnvironmentVariables($text) }
  if (-not $any.IsMatch($text)) { return }
  foreach ($w in $wanted) {
    $m = $w.rx.Match($text)
    if (-not $m.Success) { continue }
    $k = "$source|$($w.value)"
    $counts[$k] = 1 + [int]$counts[$k]
    if ($counts[$k] -gt $KEEP) { continue }
    $cut = [ordered]@{}; foreach ($f in $row.Keys) { $s = "$($row[$f])"; $cut[$f] = $(if ($s.Length -gt 1000) { $s.Substring(0, 1000) + ' ...' } else { $s }) }
    [void]$hits.Add([ordered]@{ value = $w.value; type = $w.type; source = $source; matched = $m.Value; ts = $ts; record_id = $record; row = [pscustomobject]$cut })
  }
}

# A place on a fixed drive of this host, with no link on the way: a link can lead to another machine.
# '' = yes, else why not. Asking for a link's attributes does not follow it.
function Get-NotLocal([string]$path) {
  if ($path -notmatch '^[A-Za-z]:\\') { return 'not on a fixed drive of this host' }
  try { if ([System.IO.DriveInfo]::new($path.Substring(0, 1)).DriveType -ne [System.IO.DriveType]::Fixed) { return 'not on a fixed drive of this host' } } catch { return 'not on a fixed drive of this host' }
  $at = $path.Substring(0, 3)
  foreach ($part in @($path.Substring(3) -split '[\\/]' | Where-Object { $_ })) {
    if ($part -eq '..') { return 'not a plain path' }
    $at = [System.IO.Path]::Combine($at, $part)
    try { if ([int][System.IO.File]::GetAttributes($at) -band 0x400) { return "behind a link ($at)" } }
    catch { if ((Get-FailureState $_) -eq 'absent') { return '' }; return "behind a folder that could not be looked at ($at)" }
  }
  return ''
}

# ---- what goes first is read first ----
$net = @(Get-NetTCPConnection -ErrorAction SilentlyContinue -ErrorVariable e1)
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue -ErrorVariable e2)
$nameOf = @{}; foreach ($p in $procs) { $nameOf["$($p.ProcessId)"] = "$($p.Name)" }
foreach ($c in $net) { Add-Match 'network connections' ([ordered]@{ local = "$($c.LocalAddress) port $($c.LocalPort)"; remote = "$($c.RemoteAddress) port $($c.RemotePort)"; state = "$($c.State)"; process = $nameOf["$($c.OwningProcess)"]; pid = "$($c.OwningProcess)" }) }
Add-ListState 'network connections' 'Get-NetTCPConnection' $net.Count $e1
$dns = @(Get-DnsClientCache -ErrorAction SilentlyContinue -ErrorVariable e3)
foreach ($d in $dns) { Add-Match 'DNS cache' ([ordered]@{ entry = "$($d.Entry)"; name = "$($d.Name)"; data = "$($d.Data)" }) }
Add-ListState 'DNS cache' 'Get-DnsClientCache' $dns.Count $e3
foreach ($p in $procs) {
  $at = ''; if ($p.CreationDate) { $at = $p.CreationDate.ToUniversalTime().ToString('o') }
  Add-Match 'running processes' ([ordered]@{ name = "$($p.Name)"; path = "$($p.ExecutablePath)"; command = "$($p.CommandLine)"; pid = "$($p.ProcessId)" }) $at
}
Add-ListState 'running processes' 'Win32_Process' $procs.Count $e2

$services = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue -ErrorVariable e4)
foreach ($s in $services) { Add-Match 'services' ([ordered]@{ name = "$($s.Name)"; display = "$($s.DisplayName)"; program = "$($s.PathName)"; account = "$($s.StartName)"; state = "$($s.State)" }) }
Add-ListState 'services' 'Win32_Service' $services.Count $e4

$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue -ErrorVariable e5)
foreach ($t in $tasks) {
  $does = @($t.Actions | Where-Object { $_ } | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; '
  Add-Match 'scheduled tasks' ([ordered]@{ path = "$($t.TaskPath)$($t.TaskName)"; action = $does; account = "$($t.Principal.UserId)"; author = "$($t.Author)" })
}
Add-ListState 'scheduled tasks' 'Get-ScheduledTask' $tasks.Count $e5

# Run and RunOnce, for the machine and for every user whose registry is loaded
$users = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.PSChildName)" } | Where-Object { $_ -and $_ -notlike '*_Classes' })
$roots = @('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion') + @($users | ForEach-Object { "HKEY_USERS\$_\SOFTWARE\Microsoft\Windows\CurrentVersion" })
$n = 0; $bad = @()
foreach ($root in $roots) {
  foreach ($k in 'Run', 'RunOnce') {
    try {
      $props = Get-ItemProperty -LiteralPath "Registry::$root\$k" -ErrorAction Stop
      foreach ($v in @($props.PSObject.Properties | Where-Object { $_.Name -notin 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' })) {
        $n++; Add-Match 'run keys' ([ordered]@{ key = "$root\$k" -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKEY_USERS', 'HKU'; name = "$($v.Name)"; command = "$($v.Value)" })
      }
    } catch { if ((Get-FailureState $_) -ne 'absent') { $bad += $_ } }
  }
}
Add-ListState 'run keys' 'Run and RunOnce of the machine and of loaded users' $n $bad

# ---- the exact places the indicators name ----
$looked = 0; $refused = @(); $elsewhere = @()
$hashTypes = @($wanted | ForEach-Object { $_.type } | Where-Object { $_ -in 'sha256', 'sha1', 'md5' } | Select-Object -Unique)
function Get-Hashes([string]$path) {
  $out = [ordered]@{}
  foreach ($h in @(@($hashTypes) + 'sha256' | Select-Object -Unique)) { $out[$h] = (Get-FileHash -LiteralPath $path -Algorithm $h.ToUpper() -ErrorAction Stop).Hash }
  return $out
}
foreach ($w in @($wanted | Where-Object { $_.type -eq 'path' })) {
  $p = [Environment]::ExpandEnvironmentVariables($w.value)
  if ($no = Get-NotLocal $p) { $elsewhere += "$($w.value) is $no"; continue }
  $looked++
  try {
    $f = Get-Item -LiteralPath $p -Force -ErrorAction Stop
    $row = [ordered]@{ path = $w.value; kind = $(if ($f.PSIsContainer) { 'folder' } else { 'file' }); size = "$($f.Length)"; created = $f.CreationTimeUtc.ToString('o'); written = $f.LastWriteTimeUtc.ToString('o') }
    # a file that is kept in the cloud (offline, recall on open or on access) would be fetched by reading it
    if (-not $f.PSIsContainer -and $f.Length -le 209715200 -and -not ([int64]$f.Attributes -band 0x441000) -and (Get-TimeLeft) -gt 5) {
      try { foreach ($h in (Get-Hashes $p).GetEnumerator()) { $row[$h.Key] = $h.Value } } catch { $row.not_hashed = "$($_.Exception.Message)" }
    }
    Add-Match 'named paths' $row
  } catch { if ((Get-FailureState $_) -ne 'absent') { $refused += $_ } }
}
foreach ($w in @($wanted | Where-Object { $_.type -eq 'registry' })) {
  $k = $w.value -replace '^(HK[A-Z_]+):', '$1' -replace '^HKLM\\', 'HKEY_LOCAL_MACHINE\' -replace '^HKU\\', 'HKEY_USERS\' -replace '^HKCR\\', 'HKEY_CLASSES_ROOT\' -replace '^HKEY_CURRENT_USER\\', 'HKCU\'
  $try = if ($k -like 'HKCU\*') { @($users | ForEach-Object { "HKEY_USERS\$_\$($k.Substring(5))" }) } else { @($k) }
  foreach ($one in $try) {
    $looked++
    try {
      $found = Test-Path -LiteralPath "Registry::$one" -ErrorAction Stop
      $data = ''
      if (-not $found -and $one -match '^(.+)\\([^\\]+)$') {        # the last part may be a value
        $up, $name = $Matches[1], $Matches[2]
        if (Test-Path -LiteralPath "Registry::$up" -ErrorAction Stop) {
          $have = @((Get-ItemProperty -LiteralPath "Registry::$up" -ErrorAction Stop).PSObject.Properties | Where-Object { $_.Name -eq $name })
          if ($have.Count) { $found = $true; $data = "$($have[0].Value)" }
        }
      }
      if ($found) { Add-Match 'named paths' ([ordered]@{ path = $w.value; kind = 'registry'; found_at = $one; data = $data }) }
    } catch { if ((Get-FailureState $_) -ne 'absent') { $refused += $_ } }
  }
}
$away = $(if ($elsewhere.Count) { "$($elsewhere.Count) path(s) were not opened: $(@($elsewhere | Select-Object -First 5) -join '; ')" } else { '' })
if ($looked) {
  Add-ListState 'named paths' 'the exact files and registry keys the indicators name' ($looked - $refused.Count) $refused
  $last = $sources[$sources.Count - 1]
  if ($away) { $last.detail = "$($last.detail) $away".Trim(); if ($last.state -eq 'read') { $last.state = 'partial' } }
} elseif ($away) { Add-Source 'named paths' 'the exact files and registry keys the indicators name' 'skipped' 0 $away }

# ---- the hashes of what is running, for at most 40 % of the time ----
if ($hashTypes.Count) {
  $files = @($procs | ForEach-Object { "$($_.ExecutablePath)" } | Where-Object { $_ } | Sort-Object -Unique)
  $done = 0; $err = 0; $far = 0; $until = $clock.Elapsed.TotalSeconds + 0.4 * [math]::Max(0, (Get-TimeLeft)); $late = 0
  foreach ($f in $files) {
    if ($clock.Elapsed.TotalSeconds -gt $until) { $late++; continue }
    if (Get-NotLocal $f) { $far++; continue }
    try { $row = [ordered]@{ path = $f }; foreach ($h in (Get-Hashes $f).GetEnumerator()) { $row[$h.Key] = $h.Value }; $done++; Add-Match 'files of running processes' $row } catch { $err++ }
  }
  $unknown = @($procs | Where-Object { -not $_.ExecutablePath }).Count
  $why = @(); if ($late) { $why += "$late not reached in time" }; if ($err) { $why += "$err could not be read" }; if ($far) { $why += "$far not opened (not on a fixed drive, or behind a link)" }; if ($unknown) { $why += "$unknown process(es) do not show their file" }
  if (-not $files.Count) { $why = @('no running process showed its file') }
  Add-Source 'files of running processes' 'their hashes' $(if (-not $done) { 'failed' } elseif ($late -or $err -or $far) { 'partial' } else { 'read' }) $done ($why -join '; ')
}

# What there is so far goes out before the logs: one of them can take longer than the host is given,
# and what is found by now must not be lost with it.
$cs = $null; try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch { }
$ips = @(); try { $ips = @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { "$($_.IPAddress)" -replace '%\d+$', '' } | Where-Object { $_ -and $_ -notmatch '^(127\.|169\.254\.|::1$|fe80:|0\.0\.0\.0$)' } | Select-Object -Unique) } catch { }
function Get-Answer([bool]$unfinished) {
  return [ordered]@{
    unfinished = $unfinished
  host = [ordered]@{ computer = "$env:COMPUTERNAME"; domain = $(if ($cs) { "$($cs.Domain)" } else { '' }); ips = $ips }
  days = $Days; seconds_allowed = $Seconds; seconds_used = [math]::Round($clock.Elapsed.TotalSeconds, 1); finished_at = (Get-Date).ToUniversalTime().ToString('o')
  indicators = @($wanted | ForEach-Object { [ordered]@{ value = $_.value; type = $_.type } })
  sources = @($sources); hits = @($hits)
  hit_counts = @($counts.Keys | Sort-Object | ForEach-Object { $s, $v = $_ -split '\|', 2; [ordered]@{ source = $s; value = $v; count = $counts[$_] } })
  own_logons_set_aside = $setAside
}
}
Get-Answer $true

# ---- event logs, newest first, each with a share of the time that is left ----
$sysmon = 'Microsoft-Windows-Sysmon/Operational'
$logs = @(@{ log = 'System'; id = 7045; what = 'service installs' }, @{ log = $sysmon; id = 22; what = 'name lookups' }, @{ log = $sysmon; id = 3; what = 'connections' },
          @{ log = $sysmon; id = 1; what = 'process starts' }, @{ log = 'Security'; id = 4688; what = 'process starts' }, @{ log = 'Security'; id = 4624; what = 'logons' })
$since = (Get-Date).AddDays(-$Days)
$state = @{}
foreach ($log in 'System', 'Security', $sysmon) {
  try { $state[$log] = Get-WinEvent -ListLog $log -ErrorAction Stop }
  catch { $state[$log] = $(if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingLogsFound*') { 'absent' } else { Get-FailureState $_ }); $state["$log why"] = "$($_.Exception.Message)" }
}
for ($i = 0; $i -lt $logs.Count; $i++) {
  $t = $logs[$i]; $name = "$($t.what) ($($t.id)$(if ($t.log -eq $sysmon) { ', Sysmon' }))"
  $l = $state[$t.log]
  if ($l -is [string]) { Add-Source $name $t.log $l 0 $state["$($t.log) why"]; continue }
  if (-not $l.IsEnabled) { Add-Source $name $t.log 'off' 0 'this log is switched off'; continue }
  $until = $clock.Elapsed.TotalSeconds + [math]::Max(0, (Get-TimeLeft)) / ($logs.Count - $i)
  $read = 0; $last = ''; $stopped = ''
  if ((Get-TimeLeft) -le 0) { Add-Source $name $t.log 'skipped' 0 'no time was left for it'; continue }
  try {
    foreach ($once in 1) {
      Get-WinEvent -FilterHashtable @{ LogName = $t.log; Id = $t.id; StartTime = $since } -ErrorAction Stop | ForEach-Object {
        $evt = $_; $read++; $last = $evt.TimeCreated.ToUniversalTime().ToString('o')
        $flat = @($evt.Properties | ForEach-Object { "$($_.Value)" }) -join "`n"
        if ($withDomain) {       # the log keeps an account and its domain in two fields: who asked, whose it is, and for whom
          $pv = $evt.Properties
          foreach ($at in $(if ($t.id -eq 4624) { 1, 5, 22 } elseif ($t.id -eq 4688) { 1, 10 })) { if ($pv.Count -gt $at + 1) { $flat += "`n$($pv[$at + 1].Value)\$($pv[$at].Value)`n$($pv[$at].Value)@$($pv[$at + 1].Value)" } }
        }
        if ($any.IsMatch($flat) -or ($flat -match '%[A-Za-z]' -and $any.IsMatch([Environment]::ExpandEnvironmentVariables($flat)))) {
          $row = [ordered]@{}; $j = 0
          try { foreach ($d in @(([xml]$evt.ToXml()).Event.EventData.Data)) { $row[$(if ("$($d.Name)") { "$($d.Name)" } else { "Data$j" })] = "$($d.'#text')"; $j++ } } catch { $row['text'] = $flat }
          $from = "$($row['IpAddress'])" -replace '^::ffff:', ''
          if ($t.id -eq 4624 -and $OwnAccount -and $from -and $OwnIPs -contains $from -and "$($row['TargetUserName'])" -eq ($OwnAccount -replace '^.*\\', '' -replace '@.*$', '')) { $setAside++ }
          else { Add-Match $name $row $last $evt.RecordId }
        }
        if ($evt.PSObject.Methods['Dispose']) { $evt.Dispose() }
        if ($read -ge $MaxEvents) { $stopped = "the newest $read were read"; break }
        if ($clock.Elapsed.TotalSeconds -gt $until) { $stopped = "its share of the time was used after the newest $read"; break }
      }
    }
    $begin = ''
    if (-not $stopped) { try { $begin = (Get-WinEvent -LogName $t.log -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated.ToUniversalTime() } catch { } }
    if ($stopped) { Add-Source $name $t.log 'partial' $read $stopped $last }
    else { Add-Source $name $t.log 'read' $read $(if (-not $read) { 'none was recorded; its auditing may be off' }) $(if ($begin -and $begin -gt $since.ToUniversalTime()) { $begin.ToString('o') } else { $since.ToUniversalTime().ToString('o') }) }
  } catch {
    if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*') { Add-Source $name $t.log 'read' 0 'none was recorded in this time; its auditing may be off' $since.ToUniversalTime().ToString('o') }
    else { Add-Source $name $t.log $(if ($read) { 'partial' } else { Get-FailureState $_ }) $read "$($_.Exception.Message)" $last }
  }
}

Get-Answer $false
