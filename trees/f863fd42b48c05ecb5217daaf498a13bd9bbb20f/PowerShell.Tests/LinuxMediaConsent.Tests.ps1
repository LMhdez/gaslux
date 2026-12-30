BeforeAll {
    $seedSource = Join-Path $PSScriptRoot "../auto_tests/tools/gaslux_vm_guest_seed.py"
    $raw = [IO.File]::ReadAllText($seedSource)
    $marker = 'WINDOWS_COLLECTOR_PS1 = r"""'
    $start = $raw.IndexOf($marker)
    if ($start -lt 0) { throw "The Windows collector script marker is missing" }
    $start += $marker.Length
    $end = $raw.IndexOf('"""', $start)
    if ($end -lt 0) { throw "The Windows collector script is unterminated" }
    $collectorText = $raw.Substring($start, $end - $start)
    $tokens = $null; $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput(
        $collectorText, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw "The Windows collector script does not parse" }

    foreach ($name in @("ConvertTo-GasluxDriveLetter", "Get-SystemDiskConsentKey", "Start-GasluxProduct")) {
        $function = $ast.Find({ param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq $name
        }, $true)
        if ($null -eq $function) { throw "The collector function is missing: $name" }
        . ([scriptblock]::Create($function.Extent.Text))
    }

    $script:SeedRoot = Join-Path $TestDrive "seed"
    [IO.Directory]::CreateDirectory($script:SeedRoot) | Out-Null
    $script:ProductPath = Join-Path $script:SeedRoot "Libertix.exe"
    [IO.File]::WriteAllBytes($script:ProductPath, (New-Object byte[] (2 * 1024 * 1024)))
    function Get-SeedDriveRoot { "$script:SeedRoot\" }

    # The collector binds its parameters at script scope, not per function.
    $script:Distribution = "mint"
    $script:LinuxSizeGiB = 32
    $script:LinuxUsername = "gaslux"
    $script:LinuxPassword = "Gaslux-aaaaaaaaaaaaaaaa"
    $script:ComputerName = "gaslux-lab"
    $script:ProductDeadlineSeconds = 600
    $script:ProductStageIdleSeconds = 600
    $script:ExpectedProductSha256 = "f" * 64

    # Read-only mocks: the consent must be derived from the real drive letter.
    function Get-Partition {
        [CmdletBinding()]
        param([string]$DriveLetter)
        if ($DriveLetter -cne "C") { throw "Unexpected drive letter: $DriveLetter" }
        [pscustomobject]@{ DiskNumber = 3 }
    }
    function Get-Disk {
        [CmdletBinding()]
        param([int]$Number)
        [pscustomobject]@{ Number = $Number; UniqueId = "ABC-123" }
    }
    function Send-Serial { param([string]$Line) }
    function Get-FileSha256Lower { param([string]$Path) (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
    function Start-Process { throw "The product was started before its digest was verified" }
}

Describe "Unattended system drive consent" {
    It "normalises the real SystemDrive form with a colon: <SystemDrive>" -TestCases @(
        @{ SystemDrive = "C:"; Expected = "C" }
        @{ SystemDrive = "C:\"; Expected = "C" }
        @{ SystemDrive = "d:"; Expected = "D" }
    ) {
        param($SystemDrive, $Expected)
        ConvertTo-GasluxDriveLetter $SystemDrive | Should -Be $Expected
    }

    It "rejects a path or an over-long drive value" {
        { ConvertTo-GasluxDriveLetter "C:\Windows" } | Should -Throw "*Invalid system drive letter*"
        { ConvertTo-GasluxDriveLetter "CC:" } | Should -Throw "*Invalid system drive letter*"
        { ConvertTo-GasluxDriveLetter "" } | Should -Throw "*Invalid system drive letter*"
    }

    It "binds the consent to the verified system disk for C:\" {
        $previous = $env:SystemDrive
        try {
            $env:SystemDrive = "C:\"
            Get-SystemDiskConsentKey | Should -Be "3:ABC-123"
        } finally {
            $env:SystemDrive = $previous
        }
    }
}

Describe "Pinned product digest" {
    It "refuses to start a product whose bytes do not match the pinned build" {
        { Start-GasluxProduct } | Should -Throw "*does not match the pinned build*"
    }

    It "refuses to run without a pinned digest" {
        $previous = $script:ExpectedProductSha256
        try {
            $script:ExpectedProductSha256 = ""
            { Start-GasluxProduct } | Should -Throw "*pinned product SHA-256 is required*"
        } finally {
            $script:ExpectedProductSha256 = $previous
        }
    }
}
