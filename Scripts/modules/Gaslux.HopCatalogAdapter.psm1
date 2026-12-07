# Adapted from Arjun-Ingole/hop@ac63adc88ce0 (MIT) for Gaslux/Libertix catalog verification.
Set-StrictMode -Version Latest

function Test-GasluxHopCatalogEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Entry
    )
    if ([string]::IsNullOrWhiteSpace($Entry.Id) -or [string]::IsNullOrWhiteSpace($Entry.IsoUrl)) {
        return $false
    }
    if ($Entry.Sha256 -notmatch '^[0-9a-fA-F]{64}$') {
        return $false
    }
    if ($Entry.MinDiskGiB -lt 20) {
        return $false
    }
    return $true
}

Export-ModuleMember -Function Test-GasluxHopCatalogEntry
