#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Guest.ps1"
Assert-LabDomain
if ($env:COMPUTERNAME -ne 'DC01') { throw 'Expected DC01' }
Import-Module ActiveDirectory
$base = (Get-ADDomain).DistinguishedName
foreach ($unit in 'People','Services','Groups') {
    if (!(Get-ADOrganizationalUnit -Filter "Name -eq '$unit'" -SearchBase $base -SearchScope OneLevel)) {
        New-ADOrganizationalUnit -Name $unit -Path $base
    }
}
foreach ($name in 'LabReaders','LabSupport') {
    if (!(Get-ADGroup -Filter "SamAccountName -eq '$name'")) {
        New-ADGroup -Name $name -SamAccountName $name -GroupScope Global -GroupCategory Security -Path "OU=Groups,$base"
    }
}
$names = @(1..12 | ForEach-Object { 'staff{0:D2}' -f $_ }) + 'svc_report'
foreach ($name in $names) {
    $service = $name -eq 'svc_report'
    $ou = if ($service) { 'Services' } else { 'People' }
    if (!(Get-ADUser -Filter "SamAccountName -eq '$name'")) {
        $password = if ($name -eq 'staff01') {
            Read-Host 'New lab-only interactive password for staff01' -AsSecureString
        } else {
            ConvertTo-SecureString ("Aa9!" + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
        }
        $user = @{Name=$name; SamAccountName=$name; UserPrincipalName="$name@corp.test"; Path="OU=$ou,$base"; AccountPassword=$password; Enabled=$true}
        New-ADUser @user
    }
    if ($service) {
        $spn = 'HTTP/report.corp.test'
        if ((Get-ADUser $name -Properties ServicePrincipalName).ServicePrincipalName -notcontains $spn) {
            Set-ADUser $name -Add @{servicePrincipalName=$spn}
        }
    } else {
        $group = if ($name -eq 'staff12') { 'LabSupport' } else { 'LabReaders' }
        Add-ADGroupMember -Identity $group -Members $name
    }
}
Get-ADUser -SearchBase "OU=People,$base" -Filter * | Select-Object SamAccountName, Enabled
