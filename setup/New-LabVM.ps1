[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('DC01','CLIENT01','CLIENT02','ATTACKER','WAZUH')][string]$Role,
    [Parameter(Mandatory)][string]$Media,
    [string]$BaseFolder = (Join-Path $PSScriptRoot '..\state\vms')
)
$ErrorActionPreference = 'Stop'
$VBox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
if (!(Test-Path $VBox)) { throw 'Install VirtualBox 7.x on the host first' }
function Invoke-VBox {
    & $VBox @args
    if ($LASTEXITCODE) { throw "VBoxManage failed: $($args[0])" }
}
$iso = (Resolve-Path -LiteralPath $Media).Path
$base = [IO.Path]::GetFullPath($BaseFolder)
$name = "PurpleAD-$Role"
$profiles = @{
    DC01 = @('Windows2022_64', 2048, 2, 40960)
    CLIENT01 = @('Windows10_64', 3072, 2, 40960)
    CLIENT02 = @('Windows10_64', 3072, 2, 40960)
    ATTACKER = @('Debian_64', 2048, 2, 32768)
}
$existing = Invoke-VBox list vms
if ($existing -match ('^"' + [regex]::Escape($name) + '"') -or (Test-Path (Join-Path $base $name))) {
    throw "Name or folder already exists: $name. Inspect the VM before resuming."
}
if ($Role -eq 'WAZUH') {
    Invoke-VBox import $iso --vsys 0 --vmname $name --basefolder $base --cpus 4 --memory 8192
    Invoke-VBox modifyvm $name --graphicscontroller vmsvga --rtcuseutc on
} else {
    $os,$ram,$cpu,$disk = $profiles[$Role]
    Invoke-VBox createvm --name $name --ostype $os --basefolder $base --register
    Invoke-VBox modifyvm $name --memory $ram --cpus $cpu --ioapic on --boot1 dvd --boot2 disk
    $graphics = if ($Role -eq 'ATTACKER') { 'vmsvga' } else { 'vboxsvga' }
    Invoke-VBox modifyvm $name --graphicscontroller $graphics --vram 64
    $vdi = Join-Path (Join-Path $base $name) "$Role.vdi"
    Invoke-VBox createmedium disk --filename $vdi --size $disk --format VDI
    Invoke-VBox storagectl $name --name SATA --add sata --controller IntelAhci
    Invoke-VBox storageattach $name --storagectl SATA --port 0 --device 0 --type hdd --medium $vdi
    Invoke-VBox storageattach $name --storagectl SATA --port 1 --device 0 --type dvddrive --medium $iso
}
Invoke-VBox modifyvm $name --nic1 intnet --intnet1 PurpleAD-Offline --cableconnected1 on --nic2 none --nic3 none --nic4 none --nic5 none --nic6 none --nic7 none --nic8 none
& "$PSScriptRoot\Start-LabVM.ps1" -Role $Role -CheckOnly
