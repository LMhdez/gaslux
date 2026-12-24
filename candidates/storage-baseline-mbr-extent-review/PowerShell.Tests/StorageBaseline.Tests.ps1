BeforeDiscovery {
    Import-Module "$PSScriptRoot/../Scripts/modules/Libertix.StorageBaseline.psm1" -Force
}

BeforeAll {
    Import-Module "$PSScriptRoot/../Scripts/modules/Libertix.StorageBaseline.psm1" -Force
}

Describe 'Product storage inventory and uninstall boundary' {
    InModuleScope Libertix.StorageBaseline {
        BeforeEach {
            $script:disks = @(0..2 | ForEach-Object {
                [pscustomobject]@{
                    Number = $_; UniqueId = "disk-$_"; Size = 80GB; PartitionStyle = 'GPT'
                    IsOffline = $false; IsReadOnly = $false
                    LogicalSectorSize = 512; PhysicalSectorSize = 4096
                    Guid = "12345678-1234-1234-1234-12345678900$_"; Signature = 0
                }
            })
            $script:partitions = @{}
            foreach ($disk in $script:disks) {
                $script:partitions[$disk.Number] = @(0..1 | ForEach-Object {
                    [pscustomobject]@{
                        PartitionNumber = $_ + 1
                        Offset = if ($_ -eq 0) { 1MB } else { 61GB }
                        Size = if ($_ -eq 0) { 60GB } else { 1GB }
                        Guid = "abcdef00-1234-1234-1234-12345678900$_"
                        GptType = '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'; MbrType = 0
                        IsActive = $false; IsHidden = ($_ -eq 1); IsReadOnly = $false
                        NoDefaultDriveLetter = ($_ -eq 1); AccessPaths = @()
                    }
                })
            }
            $plan = [pscustomobject]@{
                schemaVersion = 4; planId = 'baseline-test'
                disk = [pscustomobject]@{
                    number = 0; uniqueId = 'disk-0'; sizeBytes = 80GB; partitionStyle = 'GPT'
                    logicalSectorSizeBytes = 512; partitionTableId = 'gpt:12345678-1234-1234-1234-123456789000'
                    systemDrive = 'C:'; windows = [pscustomobject]@{ offsetBytes = 1MB; sizeBytes = 60GB }
                    installer = [pscustomobject]@{
                        finalOffsetBytes = 40GB + 1MB; finalSizeBytes = 20GB
                        offsetBytes = 40GB + 1MB; resizeMode = 'windows-online'
                    }
                }
            }
            Mock Get-Disk {
                if ($null -ne $Number -and @($Number).Count -gt 0) {
                    $found = @($script:disks | Where-Object Number -EQ $Number[0])
                    if ($found.Count -eq 0) { throw 'DISK_MISSING' }
                    return $found
                }
                $script:disks
            }
            Mock Get-Partition { $script:partitions[[int]$DiskNumber[0]] }
            Mock Get-Volume { [pscustomobject]@{ UniqueId = "volume-$DriveLetter"; FileSystem = 'NTFS' } }
            Mock Get-LibertixNtfsVolumeSerial { '0123456789ABCDEF' }
            $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            $null = New-Item -ItemType Directory -Path $root
        }

        It 'captures all visible disks but does not query a removed unrelated disk during uninstall' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $baseline.disks.Count | Should -Be 3
            $script:disks = @($script:disks[0])
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } | Should -Not -Throw
            Should -Invoke Get-Disk -ParameterFilter { $null -ne $Number -and @($Number).Count -gt 0 -and $Number[0] -ne 0 } -Times 0
        }

        It 'never overwrites the original inventory on retry' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $hash = (Get-FileHash "$root/storage-before-installation.json").Hash
            { Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root } | Should -Throw '*already exists*'
            (Get-FileHash "$root/storage-before-installation.json").Hash | Should -Be $hash
        }

        It 'refuses an affected disk missing before uninstall' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $script:disks = @($script:disks[1], $script:disks[2])
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Throw '*DISK_MISSING*'
        }

        It 'refuses an affected disk that became read-only before uninstall' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $script:disks[0].IsReadOnly = $true
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Throw '*read-only*'
        }

        It 'records an unreadable unrelated medium without blocking the installation' {
            Mock Get-Partition { throw 'UNRELATED_MEDIA_UNREADABLE' } -ParameterFilter { $DiskNumber[0] -eq 2 }
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $baseline.disks[2].inventoryError | Should -Match 'UNRELATED_MEDIA_UNREADABLE'
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } | Should -Not -Throw
        }

        It 'refuses a changed OEM partition field <Field>' -TestCases @(
            @{ Field = 'Offset'; Value = 62GB }, @{ Field = 'Size'; Value = 500MB },
            @{ Field = 'Guid'; Value = 'replacement' }, @{ Field = 'GptType'; Value = 'replacement' },
            @{ Field = 'IsHidden'; Value = $false }, @{ Field = 'IsReadOnly'; Value = $true },
            @{ Field = 'NoDefaultDriveLetter'; Value = $false }
        ) {
            param($Field, $Value)
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $script:partitions[0][1].$Field = $Value
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Throw
        }

        It 'accepts partition renumbering without accepting a moved partition' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $script:partitions[0][1].PartitionNumber = 7
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } | Should -Not -Throw
        }

        It 'allows only the planned Linux extent before rollback and requires its absence afterwards' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $linux = $script:partitions[0][0].PSObject.Copy()
            $linux.Offset = 40GB + 1MB; $linux.Size = 20GB
            $linux.Guid = '99999999-9999-4999-8999-999999999999'; $linux.PartitionNumber = 3; $linux.GptType = '{0fc63daf-8483-4772-8e79-3d69d8477de4}'
            $script:partitions[0][0].Size = 40GB
            $script:partitions[0] += $linux
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Not -Throw
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } | Should -Throw
            $script:partitions[0][0].Size = 41GB
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Throw '*overlap*'
            $script:partitions[0][0].Size = 40GB
            $linux.GptType = '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Throw '*unexpected partition*'
        }

        It 'verifies the secondary source independently of Windows' {
            $plan.schemaVersion = 5
            $allocation = [pscustomobject]@{
                number = 1; uniqueId = 'disk-1'; sizeBytes = 80GB; partitionStyle = 'GPT'
                logicalSectorSizeBytes = 512; partitionTableId = 'gpt:12345678-1234-1234-1234-123456789001'
                sourceDrive = 'D:'; sourcePartition = [pscustomobject]@{ offsetBytes = 1MB; sizeBytes = 60GB }
            }
            $plan | Add-Member -NotePropertyName allocation -NotePropertyValue $allocation
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $script:partitions[1][0].Size = 40GB
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Not -Throw
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } | Should -Throw '*size changed*'
            $script:partitions[1][0].Size = 60GB
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } | Should -Not -Throw
        }

        It 'refuses a source filesystem replaced without changing its partition geometry' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            Mock Get-LibertixNtfsVolumeSerial { 'FEDCBA9876543210' }
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Throw '*NTFS volume*'
        }

        It 'rejects a planned MBR logical extent when membership cannot be proven' {
            $plan.disk.partitionStyle = 'MBR'; $plan.disk.partitionTableId = 'mbr:12345678'
            $script:disks[0].PartitionStyle = 'MBR'; $script:disks[0].Guid = ''
            $script:disks[0].Signature = 0x12345678
            foreach ($partition in $script:partitions[0]) {
                $partition.Guid = ''; $partition.GptType = ''; $partition.MbrType = 7
            }
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $script:partitions[0][0].Size = 40GB - 1MB
            $container = $script:partitions[0][0].PSObject.Copy()
            $container.PartitionNumber = 3; $container.Offset = 40GB; $container.Size = 20GB + 1MB; $container.MbrType = 15
            $linux = $container.PSObject.Copy()
            $linux.PartitionNumber = 5; $linux.Offset = 40GB + 1MB; $linux.Size = 20GB; $linux.MbrType = 131
            $script:partitions[0] += @($container, $linux)
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } |
                Should -Throw '*logical container membership is not verifiable*'
        }

        It 'accepts normal non-overlapping MBR extents' {
            $script:disks[0].PartitionStyle = 'MBR'
            $partitions = @(
                [pscustomobject]@{ number = 1; offsetBytes = 1MB; sizeBytes = 20GB; mbrType = 7 },
                [pscustomobject]@{ number = 2; offsetBytes = 21GB; sizeBytes = 10GB; mbrType = 99 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $partitions } |
                Should -Not -Throw
        }

        It 'refuses overlapping ordinary MBR extents' {
            $script:disks[0].PartitionStyle = 'MBR'
            $partitions = @(
                [pscustomobject]@{ number = 1; offsetBytes = 1MB; sizeBytes = 20GB; mbrType = 7 },
                [pscustomobject]@{ number = 2; offsetBytes = 19GB; sizeBytes = 10GB; mbrType = 131 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $partitions } |
                Should -Throw '*overlapping partitions*'
        }

        It 'rejects a fully contained MBR extent without verifiable logical membership' {
            $script:disks[0].PartitionStyle = 'MBR'
            $partitions = @(
                [pscustomobject]@{ number = 1; offsetBytes = 1MB; sizeBytes = 5GB; mbrType = 7 },
                [pscustomobject]@{ number = 2; offsetBytes = 10GB; sizeBytes = 20GB; mbrType = 15 },
                [pscustomobject]@{ number = 5; offsetBytes = 10GB + 1MB; sizeBytes = 10GB; mbrType = 131 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $partitions } |
                Should -Throw '*logical container membership is not verifiable*'
        }

        It 'refuses partial MBR container overlap' {
            $script:disks[0].PartitionStyle = 'MBR'
            $partitions = @(
                [pscustomobject]@{ number = 1; offsetBytes = 10GB; sizeBytes = 20GB; mbrType = 15 },
                [pscustomobject]@{ number = 5; offsetBytes = 29GB; sizeBytes = 2GB; mbrType = 7 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $partitions } |
                Should -Throw '*overlapping partitions*'
        }

        It 'refuses nested MBR containers and unrecognized container types' {
            $script:disks[0].PartitionStyle = 'MBR'
            $nestedContainers = @(
                [pscustomobject]@{ number = 1; offsetBytes = 10GB; sizeBytes = 20GB; mbrType = 15 },
                [pscustomobject]@{ number = 2; offsetBytes = 11GB; sizeBytes = 5GB; mbrType = 5 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $nestedContainers } |
                Should -Throw '*logical container membership is not verifiable*'

            $sameExtent = @(
                [pscustomobject]@{ number = 1; offsetBytes = 10GB; sizeBytes = 20GB; mbrType = 15 },
                [pscustomobject]@{ number = 5; offsetBytes = 10GB; sizeBytes = 20GB; mbrType = 131 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $sameExtent } |
                Should -Throw '*overlapping partitions*'

            $unrecognizedContainer = @(
                [pscustomobject]@{ number = 1; offsetBytes = 10GB; sizeBytes = 20GB; mbrType = 99 },
                [pscustomobject]@{ number = 5; offsetBytes = 11GB; sizeBytes = 5GB; mbrType = 131 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $unrecognizedContainer } |
                Should -Throw '*overlapping partitions*'
        }

        It 'refuses a primary-numbered partition nested inside an extended MBR container' {
            $script:disks[0].PartitionStyle = 'MBR'
            $partitions = @(
                [pscustomobject]@{ number = 2; offsetBytes = 10GB; sizeBytes = 20GB; mbrType = 15 },
                [pscustomobject]@{ number = 3; offsetBytes = 10GB + 1MB; sizeBytes = 10GB; mbrType = 131 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $partitions } |
                Should -Throw '*overlapping partitions*'
        }

        It 'refuses unknown partition numbering for an MBR nested extent' {
            $script:disks[0].PartitionStyle = 'MBR'
            $nullNumber = @(
                [pscustomobject]@{ number = 2; offsetBytes = 10GB; sizeBytes = 20GB; mbrType = 15 },
                [pscustomobject]@{ number = $null; offsetBytes = 10GB + 1MB; sizeBytes = 10GB; mbrType = 131 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $nullNumber } |
                Should -Throw '*missing or duplicate partition number*'

            $missingNumber = @(
                [pscustomobject]@{ number = 2; offsetBytes = 10GB; sizeBytes = 20GB; mbrType = 15 },
                [pscustomobject]@{ offsetBytes = 10GB + 1MB; sizeBytes = 10GB; mbrType = 131 }
            )
            { Assert-LibertixStoragePartitionInventory -Disk $script:disks[0] -Partitions $missingNumber } |
                Should -Throw '*missing or duplicate partition number*'
        }

        It 'uses the observed MBR offset online and the final offset offline (<Mode>)' -TestCases @(
            @{ Mode = 'windows-online'; Offset = 40GB },
            @{ Mode = 'live-offline'; Offset = 40GB + 1MB }
        ) {
            param($Mode, $Offset)
            $plan.disk.partitionStyle = 'MBR'; $plan.disk.partitionTableId = 'mbr:12345678'
            $plan.disk.installer.resizeMode = $Mode
            $plan.disk.installer.offsetBytes = 40GB
            $script:disks[0].PartitionStyle = 'MBR'; $script:disks[0].Guid = ''
            $script:disks[0].Signature = 0x12345678
            foreach ($partition in $script:partitions[0]) {
                $partition.Guid = ''; $partition.GptType = ''; $partition.MbrType = 7
            }
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $linux = $script:partitions[0][0].PSObject.Copy()
            $linux.PartitionNumber = 3; $linux.Offset = $Offset; $linux.Size = 20GB; $linux.MbrType = 131
            $script:partitions[0][0].Size = $Offset - 1MB
            $script:partitions[0] += $linux
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Not -Throw
            $linux.Offset += 512
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline } | Should -Throw '*unexpected partition*'
        }

        It 'refuses overlapping GPT partitions before publishing recovery evidence' {
            $script:partitions[0][1].Offset = 60GB
            { Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root } |
                Should -Throw '*overlapping GPT partitions*'
            Test-Path "$root/storage-before-installation.json" | Should -BeFalse
        }

        It 'refuses overlapping MBR partitions before publishing recovery evidence' {
            $plan.disk.partitionStyle = 'MBR'; $plan.disk.partitionTableId = 'mbr:12345678'
            $script:disks[0].PartitionStyle = 'MBR'; $script:disks[0].Guid = ''; $script:disks[0].Signature = 0x12345678
            foreach ($partition in $script:partitions[0]) { $partition.Guid = ''; $partition.GptType = ''; $partition.MbrType = 7 }
            $script:partitions[0][1].Offset = 60GB
            { Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root } |
                Should -Throw '*overlapping partitions*'
            Test-Path "$root/storage-before-installation.json" | Should -BeFalse
        }

        It 'rejects overlapping MBR extents in persisted and current inventories' {
            $plan.disk.partitionStyle = 'MBR'; $plan.disk.partitionTableId = 'mbr:12345678'
            $script:disks[0].PartitionStyle = 'MBR'; $script:disks[0].Guid = ''; $script:disks[0].Signature = 0x12345678
            foreach ($partition in $script:partitions[0]) { $partition.Guid = ''; $partition.GptType = ''; $partition.MbrType = 7 }
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json

            $baseline.disks[0].partitions[1].offsetBytes = 60GB
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } |
                Should -Throw '*overlapping partitions*'

            $baseline.disks[0].partitions[1].offsetBytes = 61GB
            $script:partitions[0][1].Offset = 60GB
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } |
                Should -Throw '*overlapping partitions*'
        }
        It 'refuses duplicate GPT partition GUIDs before publishing recovery evidence' {
            $script:partitions[0][1].Guid = $script:partitions[0][0].Guid
            { Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root } |
                Should -Throw '*duplicate partition GUID*'
            Test-Path "$root/storage-before-installation.json" | Should -BeFalse
        }

        It 'refuses a missing GPT partition GUID before publishing recovery evidence' {
            $script:partitions[0][1].Guid = ''
            { Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root } |
                Should -Throw '*invalid partition GUID*'
            Test-Path "$root/storage-before-installation.json" | Should -BeFalse
        }

        It 'refuses forged duplicate numbers in the persisted inventory' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $baseline.disks[0].partitions[1].number = 1
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } |
                Should -Throw '*duplicate partition number*'
        }

        It 'refuses an aliased number in current partitions but allows unique renumbering' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $script:partitions[0][1].PartitionNumber = 1
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } |
                Should -Throw '*duplicate partition number*'
            $script:partitions[0][1].PartitionNumber = 7
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } |
                Should -Not -Throw
        }

        It 'refuses an out-of-bounds extent in persisted recovery evidence' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $baseline.disks[0].partitions[1].sizeBytes = 21GB
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } |
                Should -Throw '*out-of-bounds partition extent*'
        }

        It 'refuses an unaligned GPT extent in the live observation' {
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            $script:partitions[0][1].Offset += 1
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } |
                Should -Throw '*out-of-bounds partition extent*'
        }

        It 'accepts and preserves an existing fifth GPT partition' {
            $fifth = $script:partitions[0][1].PSObject.Copy()
            $fifth.PartitionNumber = 5; $fifth.Offset = 63GB; $fifth.Size = 1GB
            $fifth.Guid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
            $script:partitions[0] += $fifth
            Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root
            $baseline = Get-Content "$root/storage-before-installation.json" -Raw | ConvertFrom-Json
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } |
                Should -Not -Throw
            $fifth.Size += 1MB
            { Assert-LibertixStorageBaseline -Plan $plan -Baseline $baseline -Restored } |
                Should -Throw '*Partition size changed*'
        }

        It 'refuses unsupported disk geometry before saving the baseline' {
            $script:disks[0].LogicalSectorSize = 768
            { Save-LibertixStorageBaseline -Plan $plan -RecoveryRoot $root } | Should -Throw
            Test-Path "$root/storage-before-installation.json" | Should -BeFalse
        }
    }
}
