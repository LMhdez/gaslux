BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'Scripts' 'modules' 'Gaslux.HopCatalogAdapter.psm1') -Force
}

Describe 'Gaslux.HopCatalogAdapter' {
    It 'accepts a valid pinned catalog entry' {
        $ok = Test-GasluxHopCatalogEntry -Entry @{ Id = 'mint'; IsoUrl = 'https://example.invalid/mint.iso'; Sha256 = ('a' * 64); MinDiskGiB = 25 }
        $ok | Should -BeTrue
    }
    It 'fails closed on missing sha256 or undersized disk' {
        $badHash = Test-GasluxHopCatalogEntry -Entry @{ Id = 'mint'; IsoUrl = 'https://example.invalid/mint.iso'; Sha256 = 'bad'; MinDiskGiB = 25 }
        $badDisk = Test-GasluxHopCatalogEntry -Entry @{ Id = 'mint'; IsoUrl = 'https://example.invalid/mint.iso'; Sha256 = ('a' * 64); MinDiskGiB = 8 }
        $badHash | Should -BeFalse
        $badDisk | Should -BeFalse
    }
}
