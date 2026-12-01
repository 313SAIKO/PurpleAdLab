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
    Copy-Item -LiteralPath (Join-Path $Packages $name) -Destination $dest.FullName
}
$tool = (Get-Command oscdimg.exe -ErrorAction Stop).Source
$out = Join-Path $state ("tools-" + $work.Name + '.iso')
& $tool -m -o -u2 -udfver102 -lPURPLEAD $work.FullName $out
if ($LASTEXITCODE) { throw 'Tools ISO creation failed' }
Get-FileHash $out
