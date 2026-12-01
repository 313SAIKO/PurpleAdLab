param([Parameter(Mandatory)][ValidateSet('DC01','CLIENT01','CLIENT02','ATTACKER','WAZUH')][string]$Role, [switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$VBox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
$name = "PurpleAD-$Role"
$info = & $VBox showvminfo $name --machinereadable
if ($LASTEXITCODE -or $info -notcontains 'nic1="intnet"' -or $info -notcontains 'intnet1="PurpleAD-Offline"') {
    throw "Expected a private internal switch for $name"
}
foreach ($line in $info) {
    if ($line -match '^nic(?!1=)\d+="(?!none")' -or $line -match '^SharedFolderName') {
        throw "Unexpected NIC or shared folder: $line"
    }
}
if (!$CheckOnly) {
    & $VBox startvm $name --type gui
    if ($LASTEXITCODE) { throw "Failed to start $name" }
}
Write-Output "$name : PurpleAD-Offline"
