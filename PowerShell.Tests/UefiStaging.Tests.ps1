BeforeAll {
    $stagingPath = Join-Path $PSScriptRoot "../Scripts/uefi/Libertix.Uefi.Staging.ps1"
    . $stagingPath
}

Describe "Adjacent UEFI mini-ISO generation" {
    BeforeAll {
        . (Join-Path $PSScriptRoot "../Scripts/uefi/Libertix.Uefi.Downloads.ps1")
        function Write-Log { param($Message, $Color) }
        function Write-LibertixProgress { param($Stage, $Percent) }
    }

    It "chooses only the verified <Name> file before any mount" -ForEach @(
        @{ Name = "gaslux-installer-uefi.iso" }
        @{ Name = "libertix-installer-uefi.iso" }
    ) {
        $RecoveryRunId = "a" * 32
        $SystemDrive = $TestDrive
        $LocalFilepoolDirectory = $TestDrive
        $InstallerIsoName = "gaslux-installer-uefi.iso"
        $InstallerIsoUrl = "https://github.com/LMhdez/gaslux/releases/download/abcdef0/$Name"
        $script:MaximumLiveIsoBytes = 1048576
        Mock Start-RobustDownload { throw "fixture stopped before mount" }
        Mock Mount-DiskImage { throw "unexpected mount" }

        { Get-VerifiedLibertixLiveMedia } | Should -Throw "*fixture stopped before mount*"
        Should -Invoke Start-RobustDownload -Times 1 -Exactly -ParameterFilter {
            $LocalFileName -ceq $Name -and $Destination.EndsWith("\gaslux-installer-uefi.iso")
        }
        Should -Invoke Mount-DiskImage -Times 0 -Exactly
    }
}

Describe "UEFI BootOrder normalization" {
    It "preserves an empty BootOrder as an empty UInt16 array" {
        [uint16[]]$result = ConvertTo-LibertixBootOrderArray -Order @()

        $result.GetType().FullName | Should -Be "System.UInt16[]"
        $result.Count | Should -Be 0
    }

    It "preserves a one-entry BootOrder as a one-element UInt16 array" {
        [uint16[]]$result = ConvertTo-LibertixBootOrderArray -Order ([uint16]7)

        $result.GetType().FullName | Should -Be "System.UInt16[]"
        $result.Count | Should -Be 1
        $result[0] | Should -Be 7
    }

    It "preserves the order and type of multiple BootOrder entries" {
        [uint16[]]$result = ConvertTo-LibertixBootOrderArray -Order @(3, 9, 12)

        $result.GetType().FullName | Should -Be "System.UInt16[]"
        $result.Count | Should -Be 3
        $result | Should -Be @(3, 9, 12)
    }
}
