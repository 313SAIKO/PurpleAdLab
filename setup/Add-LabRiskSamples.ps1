#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Guest.ps1"
Assert-LabDomain
if ($env:COMPUTERNAME -ne 'DC01') { throw 'DC01 only' }
Import-Module ActiveDirectory
$base = (Get-ADDomain).DistinguishedName
$name = 'template-legacy'
if (!(Get-ADUser -Filter "SamAccountName -eq '$name'")) {
    New-ADUser -Name $name -SamAccountName $name -Enabled $false -Path "OU=Services,$base"
}
if ((Get-ADUser $name).Enabled) { throw 'Template must remain disabled' }
Set-ADAccountControl -Identity $name -DoesNotRequirePreAuth $true
# An unassigned policy object can be audited without changing anyone's effective policy.
$policy = 'Lab-Legacy-Example'
if (!(Get-ADFineGrainedPasswordPolicy -Filter "Name -eq '$policy'")) {
    New-ADFineGrainedPasswordPolicy -Name $policy -Precedence 100 -MinPasswordLength 6 -ComplexityEnabled $false -PasswordHistoryCount 0 -LockoutThreshold 0 -ReversibleEncryptionEnabled $false
}
if (Get-ADFineGrainedPasswordPolicySubject -Identity $policy) { throw 'The sample policy must have no subjects' }
# Excess read access on a synthetic local document. Grants no administrative rights.
$folder = 'C:\PurpleAD-Fixtures'
$null = New-Item -ItemType Directory $folder -Force
$file = Join-Path $folder 'mock-payroll.txt'
Set-Content $file 'SYNTHETIC RECORD: employee TEST-001, training units 42'
& icacls $file /grant 'CORP\Domain Users:(R)'
if ($LASTEXITCODE) { throw 'Failed to apply sample ACL' }
Get-ADUser $name -Properties DoesNotRequirePreAuth | Select-Object Name,Enabled,DoesNotRequirePreAuth
& icacls $file
