#requires -Version 5.1
$ErrorActionPreference = 'Stop'

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (!(Test-Path -LiteralPath $vswhere)) { throw 'vswhere missing on Windows build runner' }
$vstest = (& $vswhere -latest -find 'Common7\IDE\CommonExtensions\Microsoft\TestWindow\vstest.console.exe' |
    Select-Object -First 1)
if (!$vstest) { throw 'Visual Studio vstest.console missing' }
$assembly = '.\Libertix.Tests\bin\Release\Libertix.Tests.dll'
if (!(Test-Path -LiteralPath $assembly -PathType Leaf)) { throw "Compiled product contracts missing: $assembly" }
& $vstest $assembly '/Logger:console;verbosity=normal'
if ($LASTEXITCODE -ne 0) { throw "C# contract tests failed: $LASTEXITCODE" }
