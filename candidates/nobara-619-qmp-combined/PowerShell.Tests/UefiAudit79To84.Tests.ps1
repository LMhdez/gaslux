BeforeAll {
    Import-Module "$PSScriptRoot/../Scripts/modules/Libertix.Firmware.psm1" -Force
    Import-Module "$PSScriptRoot/../Scripts/modules/Libertix.FirmwareVariables.psm1" -Force
    . "$PSScriptRoot/../Scripts/uefi/Libertix.Uefi.Storage.ps1"
    . "$PSScriptRoot/../Scripts/uefi/Libertix.Uefi.Firmware.ps1"
    . "$PSScriptRoot/../Scripts/uefi/Libertix.Uefi.Transaction.ps1"
    . "$PSScriptRoot/../Scripts/uefi/Libertix.Uefi.Staging.ps1"
    function Write-Log { param($Message, $Color) }
}

Describe "AUD-79 unique Windows ESP selection" {
    BeforeEach {
        $script:SystemDriveLetter = "C"
        $script:windowsPartition = [pscustomobject]@{ DiskNumber = 0 }
        $script:espOne = [pscustomobject]@{
            DiskNumber = 0; PartitionNumber = 1
            GptType = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
        }
        $script:espTwo = [pscustomobject]@{
            DiskNumber = 0; PartitionNumber = 2
            GptType = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
        }
        Mock Get-Partition { $script:windowsPartition } -ParameterFilter {
            -not [string]::IsNullOrWhiteSpace($DriveLetter)
        }
    }

    It "rejects multiple ESPs instead of selecting the first" {
        Mock Get-Partition { @($script:espOne, $script:espTwo) } -ParameterFilter {
            $null -ne $DiskNumber
        }

        { Get-WindowsEspPartition } | Should -Throw "*exactly one ESP*"
    }

    It "returns the sole ESP on the Windows disk" {
        Mock Get-Partition { @($script:espOne) } -ParameterFilter {
            $null -ne $DiskNumber
        }

        (Get-WindowsEspPartition).PartitionNumber | Should -Be 1
    }
}

Describe "AUD-79 mounted ESP identity read-back" {
    BeforeEach {
        $script:SystemDriveLetter = "C"
        $script:EspLetter = "Y"
        $script:windowsPartition = [pscustomobject]@{ DiskNumber = 0 }
        $script:espPartition = [pscustomobject]@{
            DiskNumber = 0; PartitionNumber = 1; Guid = "11111111-2222-3333-4444-555555555555"
            GptType = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
        }
        $script:mountedPartition = $script:espPartition
        $script:letterPathChecks = 0
        Mock Get-Partition { $script:windowsPartition } -ParameterFilter {
            $DriveLetter -eq "C"
        }
        Mock Get-Partition { @($script:espPartition) } -ParameterFilter {
            $null -ne $DiskNumber
        }
        Mock Get-Partition { $script:mountedPartition } -ParameterFilter {
            $DriveLetter -eq "Y"
        }
        Mock Invoke-DiskpartScript {}
        Mock Test-Path {
            if ($Path -eq "Y:\") {
                $script:letterPathChecks++
                return ($script:letterPathChecks -gt 1)
            }
            return $false
        }
    }

    It "accepts a mounted letter that maps back to the selected ESP GUID" {
        Mount-Esp -Letter "Y" | Should -Be "Y:"
    }

    It "rejects a drive letter that resolves to a different ESP" {
        $script:mountedPartition = [pscustomobject]@{
            DiskNumber = 0; PartitionNumber = 1; Guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        }

        { Mount-Esp -Letter "Y" } | Should -Throw "*does not resolve to the unique Windows ESP*"
    }
}

Describe "AUD-79 rejects an ambiguous ESP before volume mapping" {
    It "does not map the installer volume when unique-ESP selection fails" {
        Mock Get-WindowsEspPartition { throw "multiple ESPs found" }
        Mock Set-VolumeLetterByLabel {}

        {
            Set-LibertixUefiBootEntry `
                -InstallerDrive "R:" `
                -InstallerDiskNumber 3 `
                -InstallerPartitionNumber 5
        } | Should -Throw "*multiple ESPs*"

        Should -Invoke Set-VolumeLetterByLabel -Times 0
    }
}

Describe "AUD-80 transaction-bound installer volume selection" {
    BeforeEach {
        $script:installerPartition = [Microsoft.Management.Infrastructure.CimInstance]::new("MSFT_Partition")
        $script:installerPartition | Add-Member -NotePropertyName DiskNumber -NotePropertyValue 4
        $script:installerPartition | Add-Member -NotePropertyName PartitionNumber -NotePropertyValue 7
        Mock Get-Partition { $script:installerPartition }
    }

    It "resolves the volume only through the planned disk and partition" {
        Mock Get-Volume {
            @([pscustomobject]@{ FileSystemLabel = "GASLUX"; DriveLetter = "R"; Path = $null })
        }

        Set-VolumeLetterByLabel -Label "GASLUX" -Letter "R" -DiskNumber 4 -PartitionNumber 7 |
            Should -Be "R:"
        Should -Invoke Get-Volume -Times 1 -Exactly -ParameterFilter {
            $Partition.DiskNumber -eq 4 -and $Partition.PartitionNumber -eq 7
        }
    }

    It "rejects duplicate matching labels on the planned partition" {
        Mock Get-Volume {
            @(
                [pscustomobject]@{ FileSystemLabel = "GASLUX"; DriveLetter = "R"; Path = $null }
                [pscustomobject]@{ FileSystemLabel = "GASLUX"; DriveLetter = "S"; Path = $null }
            )
        }

        {
            Set-VolumeLetterByLabel -Label "GASLUX" -Letter "R" -DiskNumber 4 -PartitionNumber 7
        } | Should -Throw "*multiple volumes*"
    }
}

Describe "AUD-81 installed firmware owner identity" {
    BeforeEach {
        $script:RecoveryRunId = "0123456789abcdef0123456789abcdef"
        $script:InstalledEspDirectory = "EFI\Libertix"
        $script:InstallerEspOwnershipFile = ".libertix-owner"
        $script:InstalledBootDescription = "Libertix"
        $script:InstalledBootLoaderPath = "\EFI\Libertix\shimx64.efi"
        $script:espPartition = [pscustomobject]@{
            DiskNumber = 0; PartitionNumber = 1
            Guid = "11111111-2222-3333-4444-555555555555"
            Offset = 1MB; Size = 100MB
        }
        $script:espDisk = [pscustomobject]@{ LogicalSectorSize = 512 }
        $directory = Join-Path $TestDrive $script:InstalledEspDirectory
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
        @(
            $script:RecoveryRunId
            "0007"
            "1"
            $script:espPartition.Guid
            $script:InstalledBootLoaderPath
        ) | Set-Content -LiteralPath (Join-Path $directory $script:InstallerEspOwnershipFile)

        Mock Get-Partition { $script:espPartition } -ParameterFilter {
            -not [string]::IsNullOrWhiteSpace($DriveLetter)
        }
        Mock Get-Disk { $script:espDisk }
        Mock Get-FirmwareVariableBytes { [byte[]](1, 2, 3) }
        Mock Get-EfiLoadOptionDescription { "Libertix" }
        Mock Test-EfiLoadOptionLoaderPath { $true }
        Mock Get-EfiLoadOptionHardDriveNodes {
            @([pscustomobject]@{
                SignatureType = 2
                PartitionGuid = $script:espPartition.Guid.ToLowerInvariant()
                PartitionNumber = 1
                PartitionStartLba = [uint64]2048
                PartitionSizeLba = [uint64](100MB / 512)
            })
        }
        Mock Remove-FirmwareBootNumberFromOrder {}
        Mock Remove-FirmwareVariable {}
        Mock Test-FirmwareVariableExists { $false }
    }

    It "refuses a marker bound to a different ESP GUID" {
        $ownerPath = Join-Path (Join-Path $TestDrive $script:InstalledEspDirectory) $script:InstallerEspOwnershipFile
        $lines = @(Get-Content $ownerPath)
        $lines[3] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        $lines | Set-Content -LiteralPath $ownerPath

        { Remove-LibertixInstalledFirmwareEntries -EspDrive $TestDrive } |
            Should -Throw "*does not match this ESP*"
        Should -Invoke Remove-FirmwareVariable -Times 0
    }

    It "refuses a Boot#### entry that points to another partition" {
        Mock Get-EfiLoadOptionHardDriveNodes {
            @([pscustomobject]@{
                SignatureType = 2
                PartitionGuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
                PartitionNumber = 1
                PartitionStartLba = [uint64]2048
                PartitionSizeLba = [uint64](100MB / 512)
            })
        }

        { Remove-LibertixInstalledFirmwareEntries -EspDrive $TestDrive } |
            Should -Throw "*does not target the ESP*"
        Should -Invoke Remove-FirmwareVariable -Times 0
    }
}

Describe "AUD-82 journal-before-create firmware ownership" {
    BeforeEach {
        $script:operationOrder = [System.Collections.Generic.List[string]]::new()
        $script:installerPartition = [pscustomobject]@{
            DiskNumber = 3; PartitionNumber = 5
            Guid = "11111111-2222-3333-4444-555555555555"
            GptType = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
        }
        $script:InstallerBootDescription = "Libertix UEFI Installer"
        Mock Get-Partition { $script:installerPartition }
        Mock Get-FirmwareVariableBytes {
            if ($Name -eq "BootOrder") { return [byte[]](9, 0) }
            return $null
        }
        Mock Test-FirmwareVariableExists { $false }
        Mock New-EfiLoadOption { [byte[]](1, 2, 3) }
        Mock Update-TransactionFirmwareState {
            $script:operationOrder.Add("journal")
        }
        Mock Set-FirmwareVariable {
            $script:operationOrder.Add("write")
        }
    }

    It "uses the captured partition identity and never resolves a stale drive letter" {
        $result = Set-NativeUefiBootOrderOnce `
            -InstallerDiskNumber 3 `
            -InstallerPartitionNumber 5 `
            -ExpectedEspGuid ([Guid]"11111111-2222-3333-4444-555555555555") `
            -LoaderPath "\EFI\LibertixInstaller\BOOTX64.EFI" `
            -EspLoaderSha256 @{} `
            -OriginalBootOrder ([uint16[]](9))

        $result | Should -Be "Boot0000"
        @($script:operationOrder) | Should -Be @("journal", "write")
        Should -Invoke Update-TransactionFirmwareState -Times 1 -Exactly -ParameterFilter {
            $BootVariable -eq "Boot0000" -and $BootNumber -eq 0
        }
        Should -Invoke Get-Partition -Times 1 -Exactly -ParameterFilter {
            $DiskNumber -eq 3 -and $PartitionNumber -eq 5 -and $null -eq $DriveLetter
        }
    }

    It "refuses a changed ESP GUID before NVRAM access or mutation" {
        $script:installerPartition.Guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

        {
            Set-NativeUefiBootOrderOnce `
                -InstallerDiskNumber 3 `
                -InstallerPartitionNumber 5 `
                -ExpectedEspGuid ([Guid]"11111111-2222-3333-4444-555555555555") `
                -LoaderPath "\EFI\LibertixInstaller\BOOTX64.EFI" `
                -EspLoaderSha256 @{} `
                -OriginalBootOrder ([uint16[]](9))
        } | Should -Throw "*identity changed*"

        Should -Invoke Get-FirmwareVariableBytes -Times 0
        Should -Invoke Update-TransactionFirmwareState -Times 0
        Should -Invoke Set-FirmwareVariable -Times 0
    }

    It "rejects a returned partition with the wrong disk number" {
        $script:installerPartition.DiskNumber = 4

        {
            Set-NativeUefiBootOrderOnce `
                -InstallerDiskNumber 3 `
                -InstallerPartitionNumber 5 `
                -ExpectedEspGuid ([Guid]"11111111-2222-3333-4444-555555555555") `
                -LoaderPath "\EFI\LibertixInstaller\BOOTX64.EFI" `
                -EspLoaderSha256 @{} `
                -OriginalBootOrder ([uint16[]](9))
        } | Should -Throw "*identity changed*"
        Should -Invoke Get-FirmwareVariableBytes -Times 0
        Should -Invoke Set-FirmwareVariable -Times 0
    }

    It "rejects a returned partition with the wrong partition number before firmware access" {
        $script:installerPartition.PartitionNumber = 6

        {
            Set-NativeUefiBootOrderOnce `
                -InstallerDiskNumber 3 `
                -InstallerPartitionNumber 5 `
                -ExpectedEspGuid ([Guid]"11111111-2222-3333-4444-555555555555") `
                -LoaderPath "\EFI\LibertixInstaller\BOOTX64.EFI" `
                -EspLoaderSha256 @{} `
                -OriginalBootOrder ([uint16[]](9))
        } | Should -Throw "*identity changed*"
        Should -Invoke Get-FirmwareVariableBytes -Times 0
        Should -Invoke Test-FirmwareVariableExists -Times 0
        Should -Invoke Update-TransactionFirmwareState -Times 0
        Should -Invoke Set-FirmwareVariable -Times 0
    }

    It "rejects a partition without a GUID before firmware access" {
        $script:installerPartition.Guid = $null

        {
            Set-NativeUefiBootOrderOnce `
                -InstallerDiskNumber 3 `
                -InstallerPartitionNumber 5 `
                -ExpectedEspGuid ([Guid]"11111111-2222-3333-4444-555555555555") `
                -LoaderPath "\EFI\LibertixInstaller\BOOTX64.EFI" `
                -EspLoaderSha256 @{} `
                -OriginalBootOrder ([uint16[]](9))
        } | Should -Throw
        Should -Invoke Get-FirmwareVariableBytes -Times 0
        Should -Invoke Test-FirmwareVariableExists -Times 0
        Should -Invoke Update-TransactionFirmwareState -Times 0
        Should -Invoke Set-FirmwareVariable -Times 0
    }

    It "rejects a non-ESP GPT type before any firmware access" {
        $script:installerPartition.GptType = "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"

        {
            Set-NativeUefiBootOrderOnce `
                -InstallerDiskNumber 3 `
                -InstallerPartitionNumber 5 `
                -ExpectedEspGuid ([Guid]"11111111-2222-3333-4444-555555555555") `
                -LoaderPath "\EFI\LibertixInstaller\BOOTX64.EFI" `
                -EspLoaderSha256 @{} `
                -OriginalBootOrder ([uint16[]](9))
        } | Should -Throw "*identity changed*"
        Should -Invoke Get-FirmwareVariableBytes -Times 0
        Should -Invoke Test-FirmwareVariableExists -Times 0
        Should -Invoke Update-TransactionFirmwareState -Times 0
        Should -Invoke Set-FirmwareVariable -Times 0
    }

    It "rejects multiple returned partitions before any firmware access" {
        Mock Get-Partition { @($script:installerPartition, $script:installerPartition) }

        {
            Set-NativeUefiBootOrderOnce `
                -InstallerDiskNumber 3 `
                -InstallerPartitionNumber 5 `
                -ExpectedEspGuid ([Guid]"11111111-2222-3333-4444-555555555555") `
                -LoaderPath "\EFI\LibertixInstaller\BOOTX64.EFI" `
                -EspLoaderSha256 @{} `
                -OriginalBootOrder ([uint16[]](9))
        } | Should -Throw "*exactly one Windows ESP*"
        Should -Invoke Get-FirmwareVariableBytes -Times 0
        Should -Invoke Test-FirmwareVariableExists -Times 0
        Should -Invoke Update-TransactionFirmwareState -Times 0
        Should -Invoke Set-FirmwareVariable -Times 0
    }

    It "does not create an unjournaled Boot#### if state persistence fails" {
        Mock Update-TransactionFirmwareState { throw "state-save-failed" }

        {
            Set-NativeUefiBootOrderOnce `
                -InstallerDiskNumber 3 `
                -InstallerPartitionNumber 5 `
                -ExpectedEspGuid ([Guid]"11111111-2222-3333-4444-555555555555") `
                -LoaderPath "\EFI\LibertixInstaller\BOOTX64.EFI" `
                -EspLoaderSha256 @{} `
                -OriginalBootOrder ([uint16[]](9))
        } | Should -Throw "*state-save-failed*"
        Should -Invoke Set-FirmwareVariable -Times 0
    }
}

Describe "AUD-83 documented firmware-variable missing error" {
    It "treats only ERROR_ENVVAR_NOT_FOUND as a missing variable" {
        Test-LibertixFirmwareVariableNotFoundError -ErrorCode 203 | Should -BeTrue
        Test-LibertixFirmwareVariableNotFoundError -ErrorCode 2 | Should -BeFalse
        Test-LibertixFirmwareVariableNotFoundError -ErrorCode 1168 | Should -BeFalse
    }
}

Describe "AUD-84 strict BootOrder byte parsing" {
    It "rejects an odd trailing byte" {
        { ConvertFrom-BootOrderBytes -Bytes ([byte[]](7, 0, 9)) } |
            Should -Throw "*odd byte length*"
    }

    It "continues to parse complete 16-bit entries" {
        @(ConvertFrom-BootOrderBytes -Bytes ([byte[]](7, 0, 9, 0))) |
            Should -Be @(7, 9)
    }
}
