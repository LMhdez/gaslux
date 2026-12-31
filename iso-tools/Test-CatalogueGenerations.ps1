#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$Runtime,
    [Parameter(Mandatory)][string]$LegacyCatalog,
    [Parameter(Mandatory)][string]$BrandedCatalog,
    [Parameter(Mandatory)][string]$PublicKey,
    [switch]$LegacyClient
)

$ErrorActionPreference = 'Stop'
$inputPath = (Resolve-Path -LiteralPath $Runtime).Path
$inputDirectory = Split-Path -Parent $inputPath
$scratch = Join-Path (Split-Path -Parent $PSScriptRoot) (".catalogue-probe-" + [Guid]::NewGuid().ToString("N"))
if ($scratch.StartsWith("$inputDirectory\", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Probe work directory would be inside the runtime input.'
}
$source = @'
using System;
using System.IO;
using System.Reflection;
using Libertix.Installation;
using Libertix.Models;

internal static class CatalogueGenerationProbe
{
    private static void Main(string[] args)
    {
        const BindingFlags methods = BindingFlags.Static | BindingFlags.NonPublic;
        var parse = typeof(DistributionCatalogLoader).GetMethod("ParseCatalog", methods);
        var origins = typeof(DistributionCatalogLoader).GetMethod("ValidatePublishedArtifactOrigins", methods);
        for (int i = 0; i < 2; ++i)
        {
            string path = args[i];
            byte[] bytes = File.ReadAllBytes(path);
            DistributionCatalogTrust.Verify(bytes, File.ReadAllText(path + ".sig"), args[2]);
            bool reject = i == 1 && args[3] == "legacy";
            var parseArgs = parse.GetParameters().Length == 1
                ? new object[] { bytes } : new object[] { bytes, false };
            DistributionCatalogJson catalog;
            try { catalog = (DistributionCatalogJson)parse.Invoke(null, parseArgs); }
            catch (TargetInvocationException error)
            {
                if (!reject || !(error.InnerException is InvalidOperationException)) throw;
                Console.WriteLine("Legacy loader rejected the signed branded catalogue.");
                continue;
            }
            if (reject) throw new InvalidDataException("Legacy loader accepted branded names.");
            origins.Invoke(null, new object[] { catalog.Artifacts });
            Console.WriteLine("Verified and accepted catalogue: " + path);
        }
    }
}
'@

try {
    New-Item -ItemType Directory -Path $scratch | Out-Null
    Get-ChildItem -LiteralPath $inputDirectory -Force | Copy-Item -Destination $scratch -Recurse -Force
    $runtimePath = Join-Path $scratch (Split-Path -Leaf $inputPath)
    $stem = Join-Path $scratch 'CatalogueGenerationProbe'
    [IO.File]::WriteAllText("$stem.cs", $source)
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe "/reference:$runtimePath" "/out:$stem.exe" "$stem.cs"
    if ($LASTEXITCODE) { throw 'Catalogue generation probe did not compile.' }
    Copy-Item -LiteralPath "$runtimePath.config" -Destination "$stem.exe.config"
    $mode = if ($LegacyClient) { 'legacy' } else { 'transition' }
    & "$stem.exe" (Resolve-Path -LiteralPath $LegacyCatalog).Path (Resolve-Path -LiteralPath $BrandedCatalog).Path (Resolve-Path -LiteralPath $PublicKey).Path $mode
    if ($LASTEXITCODE) { throw "Catalogue generation probe failed: $LASTEXITCODE." }
} finally {
    if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force }
}
