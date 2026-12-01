#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Sysmon, [Parameter(Mandatory)][string]$AgentMsi)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Guest.ps1"
Assert-LabDomain
if ($env:COMPUTERNAME -notin 'DC01','CLIENT01','CLIENT02') { throw 'Expected a lab Windows VM' }
foreach ($file in $Sysmon,$AgentMsi) { if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing $file" } }
# English evaluation media; enable advanced audit subcategories.
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa SCENoApplyLegacyAuditPolicy -Type DWord -Value 1
foreach ($sub in 'Logon','Credential Validation','Kerberos Authentication Service','Kerberos Service Ticket Operations','Process Creation','User Account Management','Security Group Management') {
    & auditpol /set "/subcategory:$sub" /success:enable /failure:enable
    if ($LASTEXITCODE) { throw "Audit policy failed: $sub" }
}
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
if (!(Test-Path $key)) { $null = New-Item $key }
New-ItemProperty $key -Name ProcessCreationIncludeCmdLine_Enabled -PropertyType DWord -Value 1 -Force | Out-Null
$config = Join-Path $PSScriptRoot 'sysmon.xml'
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { & $Sysmon -accepteula -c $config }
else { & $Sysmon -accepteula -i $config }
if ($LASTEXITCODE) { throw 'Sysmon configuration failed' }
if (!(Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    $msiArgs = "/i ""$((Resolve-Path -LiteralPath $AgentMsi).Path)"" /qn /norestart WAZUH_MANAGER=192.0.2.30 WAZUH_REGISTRATION_SERVER=192.0.2.30 WAZUH_AGENT_NAME=$env:COMPUTERNAME"
    $p = Start-Process msiexec -ArgumentList $msiArgs -PassThru -Wait
    if ($p.ExitCode -notin 0,3010) { throw "Wazuh MSI failed: $($p.ExitCode)" }
}
$path = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\ossec.conf'
[xml]$conf = Get-Content -LiteralPath $path -Raw
if ($conf.SelectSingleNode('//client/server/address').InnerText -ne '192.0.2.30') { throw 'Agent must point to the lab manager' }
foreach ($channel in 'Security','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-WinRM/Operational') {
    # The default Security XPath excludes some high-volume IDs required here.
    foreach ($node in @($conf.SelectNodes("//localfile[location='$channel']"))) { $null = $node.ParentNode.RemoveChild($node) }
    $block = $conf.CreateElement('localfile')
    foreach ($field in @{'location'=$channel;'log_format'='eventchannel'}.GetEnumerator()) {
        $child = $conf.CreateElement($field.Key)
        $child.InnerText = $field.Value
        $null = $block.AppendChild($child)
    }
    $null = $conf.DocumentElement.AppendChild($block)
}
$conf.Save($path + '.lab-new')
[IO.File]::Replace($path + '.lab-new', $path, $path + '.lab-bak')
Restart-Service WazuhSvc
Get-Service Sysmon64,WazuhSvc
& auditpol /get /category:*
