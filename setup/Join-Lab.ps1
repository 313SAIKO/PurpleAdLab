#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Guest.ps1"
$null = Get-LabAdapter
if ($env:COMPUTERNAME -notin @('CLIENT01','CLIENT02')) { throw 'Expected a lab client' }
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.PartOfDomain -and $cs.Domain -eq 'corp.test') { return }
if ($cs.PartOfDomain) { throw 'Already joined to another domain' }
Resolve-DnsName -Type SRV '_ldap._tcp.dc._msdcs.corp.test' -Server 192.0.2.10 -ErrorAction Stop
Add-Computer -DomainName corp.test -Credential (Get-Credential 'CORP\Administrator') -Restart
