#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Guest.ps1"
Assert-LabDomain
if ($env:COMPUTERNAME -ne 'DC01') { throw 'DC01 only' }
Import-Module ActiveDirectory
$name = 'probe-' + ([guid]::NewGuid().ToString('N').Substring(0,10))
$start = [datetime]::UtcNow
New-ADUser -Name $name -SamAccountName $name -Enabled $false -Description 'PurpleAD disabled evidence marker' -Path ('OU=People,' + (Get-ADDomain).DistinguishedName)
Start-Sleep -Seconds 2
$event = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720;StartTime=$start.ToLocalTime()} | Where-Object {
    ([xml]$_.ToXml()).Event.EventData.Data.Where({$_.Name -eq 'TargetUserName'}).'#text' -eq $name
} | Select-Object -First 1
if (!$event) { throw "Missing Security 4720 for $name; inspect audit policy" }
$dir = 'C:\PurpleAD-Evidence'
$null = New-Item -ItemType Directory $dir -Force
$event.ToXml() | Set-Content -Encoding UTF8 (Join-Path $dir "$name.xml")
[pscustomobject]@{ computer=$event.MachineName; channel=$event.LogName; event_id=4720; record=$event.RecordId; utc=$event.TimeCreated.ToUniversalTime().ToString('o'); target=$name; expected_rule=110108 } | ConvertTo-Json
