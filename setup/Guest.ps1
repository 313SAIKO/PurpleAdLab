function Get-LabAdapter {
    $model = (Get-CimInstance Win32_ComputerSystem).Model
    if ($model -notmatch 'VirtualBox') { throw 'Expected a VirtualBox lab guest' }
    $adapters = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    if ($adapters.Count -ne 1) { throw 'Expected exactly one active lab NIC' }
    if (Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')) {
        throw 'Unexpected default route. Check VM isolation.'
    }
    return $adapters[0]
}
function Assert-LabDomain {
    $null = Get-LabAdapter
    if ((Get-CimInstance Win32_ComputerSystem).Domain -ne 'corp.test') { throw 'Expected corp.test' }
}
