param([Parameter(Mandatory)][string]$Packages)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$state = Join-Path $root 'state'
$null = New-Item -ItemType Directory $state -Force
$work = New-Item -ItemType Directory (Join-Path $state ("iso-" + [guid]::NewGuid().ToString('N')))
foreach ($dir in 'setup','detection','attacks') { Copy-Item -LiteralPath (Join-Path $root $dir) -Destination $work.FullName -Recurse }
$dest = New-Item -ItemType Directory (Join-Path $work.FullName 'packages')
Copy-Item -LiteralPath (Join-Path $root 'evidence\export-live.py') -Destination $work.FullName
foreach ($name in 'Sysmon64.exe','wazuh-agent.msi','wazuh-agent.deb') {
    $src = Join-Path $Packages $name
    if (Test-Path -LiteralPath $src -PathType Leaf) {
        Copy-Item -LiteralPath $src -Destination $dest.FullName
    } elseif ($name -eq 'wazuh-agent.deb') {
        Write-Warning "Skipping $name (not found); only needed by the ATTACKER (Kali) VM, so Stage-1 Windows-only runs omit it"
    } else {
        throw "Missing required package: $src"
    }
}
$tool = (Get-Command oscdimg.exe -ErrorAction Stop).Source
$out = Join-Path $state ("tools-" + $work.Name + '.iso')
& $tool -m -o -u2 -udfver102 -lPURPLEAD $work.FullName $out
if ($LASTEXITCODE) { throw 'Tools ISO creation failed' }
Get-FileHash $out
