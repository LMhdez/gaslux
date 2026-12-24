BeforeDiscovery {
    Import-Module `
        (Join-Path $PSScriptRoot "..\Scripts\modules\Gaslux.CachyosWindowsEvidence.psm1") `
        -Force
}

BeforeAll {
    Import-Module `
        (Join-Path $PSScriptRoot "..\Scripts\modules\Gaslux.CachyosWindowsEvidence.psm1") `
        -Force
}

Describe "CachyOS Windows evidence native queries" {
    InModuleScope Gaslux.CachyosWindowsEvidence {
        BeforeEach {
            Mock Get-LibertixNativeSystemExecutable { $FileName }
        }

        It "rejects a nonzero native exit despite captured output" {
            Mock Invoke-LibertixNativeCommand {
                [pscustomobject]@{
                    ExitCode = 5
                    StandardOutput = "line one`nline two`nline three"
                    StandardError = "access denied"
                }
            }

            {
                Invoke-GasluxEvidenceNativeQuery `
                    -FileName "bcdedit.exe" `
                    -ArgumentList @("/enum", "all", "/v") `
                    -FailureMessage "BCD read failed." `
                    -MinimumLines 3
            } | Should -Throw "*BCD read failed.*exit code 5*"

            Should -Invoke Invoke-LibertixNativeCommand -Exactly -Times 1 -ParameterFilter {
                $FilePath -eq "bcdedit.exe" -and
                $TimeoutSeconds -eq 30 -and
                ($ArgumentList -join " ") -eq "/enum all /v"
            }
        }

        It "refuses successful exit with unexpected stderr instead of merging it into evidence" {
            Mock Invoke-LibertixNativeCommand {
                [pscustomobject]@{
                    ExitCode = 0
                    StandardOutput = "line one`nline two`nline three"
                    StandardError = "warning"
                }
            }

            {
                Invoke-GasluxEvidenceNativeQuery `
                    -FileName "bcdedit.exe" `
                    -ArgumentList @("/enum", "all", "/v") `
                    -FailureMessage "BCD read failed." `
                    -MinimumLines 3
            } | Should -Throw "*native command wrote to standard error*"
        }

        It "preserves interior and trailing blank lines from successful native stdout" {
            $command = '[Console]::Out.WriteLine("header"); [Console]::Out.WriteLine(); ' +
                '[Console]::Out.WriteLine("entry"); [Console]::Out.WriteLine(); exit 0'
            $lines = @(
                Invoke-GasluxEvidenceNativeQuery `
                    -FileName "powershell.exe" `
                    -ArgumentList @("-NoProfile", "-NonInteractive", "-Command", $command) `
                    -FailureMessage "BCD read failed." `
                    -MinimumLines 2
            )

            $lines.Count | Should -Be 4
            $lines[0] | Should -Be "header"
            $lines[1] | Should -Be ""
            $lines[2] | Should -Be "entry"
            $lines[3] | Should -Be ""
        }

        It "rejects incomplete stdout even when the process exits successfully" {
            Mock Invoke-LibertixNativeCommand {
                [pscustomobject]@{
                    ExitCode = 0
                    StandardOutput = "line one`nline two"
                    StandardError = ""
                }
            }

            {
                Invoke-GasluxEvidenceNativeQuery `
                    -FileName "bcdedit.exe" `
                    -ArgumentList @("/enum", "all", "/v") `
                    -FailureMessage "BCD read failed." `
                    -MinimumLines 3
            } | Should -Throw "*BCD read failed*"
        }
    }
}
