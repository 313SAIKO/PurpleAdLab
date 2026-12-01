#Requires -RunAsAdministrator
param([Parameter(Mandatory)][ValidateSet('DC01','CLIENT01','CLIENT02')][string]$Role)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Guest.ps1"
$nic = Get-LabAdapter
$ip = @{DC01='192.0.2.10'; CLIENT01='192.0.2.21'; CLIENT02='192.0.2.22'}[$Role]
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Dhcp Disabled
$addresses = @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
if ($addresses | Where-Object { $_.IPAddress -ne $ip -and $_.IPAddress -notlike '169.254.*' }) { throw 'Unexpected static IPv4 on lab NIC' }
if ($addresses.IPAddress -notcontains $ip) {
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $ip -PrefixLength 24
}
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '192.0.2.10'
Set-TimeZone -Id 'UTC'
if ($env:COMPUTERNAME -ne $Role) { Rename-Computer -NewName $Role -Restart -Force }
