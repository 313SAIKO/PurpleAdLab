#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Guest.ps1"
$null = Get-LabAdapter
if ($env:COMPUTERNAME -ne 'DC01' -or !(Get-NetIPAddress -IPAddress 192.0.2.10 -ErrorAction SilentlyContinue)) { throw 'Expected DC01 at .10' }
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.DomainRole -ge 4 -and $cs.Domain -eq 'corp.test') { return }
if ($cs.PartOfDomain) { throw 'This VM already belongs to a domain' }
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools -ErrorAction Stop
$dsrm = Read-Host 'New DSRM password (lab only)' -AsSecureString
Install-ADDSForest -DomainName 'corp.test' -DomainNetbiosName CORP -InstallDns -SafeModeAdministratorPassword $dsrm -Force
