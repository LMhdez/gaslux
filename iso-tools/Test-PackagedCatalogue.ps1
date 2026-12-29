#requires -Version 5.1

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = Join-Path $env:RUNNER_TEMP "release-wpf\GASLUX-$env:TAG-windows-x64.zip"
$launcherDir = Join-Path $env:RUNNER_TEMP 'launcher'
[IO.Compression.ZipFile]::ExtractToDirectory($archive, $launcherDir)
$launcher = [Reflection.Assembly]::LoadFile((Join-Path $launcherDir 'GASLUX.exe'))
$payload = $launcher.GetManifestResourceStream('Libertix.Standalone.Payload.zip')
if (!$payload) { throw 'Packaged runtime payload is missing' }
$payloadPath = Join-Path $env:RUNNER_TEMP 'payload.zip'
$output = [IO.File]::Create($payloadPath)
try { $payload.CopyTo($output) } finally { $output.Dispose(); $payload.Dispose() }
$runtime = Join-Path $env:RUNNER_TEMP 'extracted-runtime'
[IO.Compression.ZipFile]::ExtractToDirectory($payloadPath, $runtime)
$appPath = Join-Path $runtime 'GASLUX.exe'
$probe = Join-Path $runtime 'VerifyCatalogue.exe'
$source = @"
using System;
using System.Collections;
using System.IO;
using System.Reflection;
using Libertix.Helpers;
using Libertix.Installation;
using Libertix.Models;

internal static class VerifyCatalogue
{
    private static void Main(string[] args)
    {
        byte[] manifest = File.ReadAllBytes(args[0]);
        string sig = File.ReadAllText(args[0] + ".sig");
        if (args[1] == "--embedded")
            DistributionCatalogTrust.VerifyWithApplicationKey(manifest, sig);
        else
            DistributionCatalogTrust.Verify(manifest, sig, args[1]);
        ApplicationBuild build = ApplicationBuild.Current;
        if (build.ReleaseTag != args[2])
            throw new InvalidDataException("Packaged application release tag differs.");

        Type loader = typeof(DistributionCatalogLoader);
        const BindingFlags methods = BindingFlags.Static | BindingFlags.NonPublic;
        var catalogue = (DistributionCatalogJson) loader.GetMethod("ParseCatalog", methods)
            .Invoke(null, new object[] { manifest, false });
        loader.GetMethod("ValidatePublishedArtifactOrigins", methods)
            .Invoke(null, new object[] { catalogue.Artifacts });
        var distributions = (IEnumerable) loader.GetMethod("CreateDistributions", methods)
            .Invoke(null, new object[] { catalogue, FilepoolConfig.ForBuild(build) });
        int count = 0;
        bool sawMint = false;
        foreach (DistroInfo distro in distributions)
        {
            count++;
            if (distro.Id == "mint" && distro.UefiIsoSha256 == catalogue.Artifacts.MiniIso.Uefi.Sha256 &&
                distro.IsoInstallerSha256 != distro.UefiIsoSha256)
            {
                sawMint = true;
            }
            if (distro.SecureBootMicrosoftAuthorities == null)
                throw new InvalidDataException("Distribution " + distro.Id + " has null Secure Boot authority list.");
        }
        if (!sawMint || count != catalogue.Distributions.Count)
            throw new InvalidDataException("The packaged application did not load every distribution in the signed catalogue.");
        Console.WriteLine("Verified signed catalogue and loaded " + count + " distribution(s) from the packaged application");
    }
}
"@
$sourcePath = Join-Path $env:RUNNER_TEMP 'VerifyCatalogue.cs'
[IO.File]::WriteAllText($sourcePath, $source)
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe "/reference:$appPath" "/out:$probe" $sourcePath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Copy-Item -LiteralPath "$appPath.config" -Destination "$probe.config"
$catalogPath = if ($env:CATALOG_PATH) { $env:CATALOG_PATH } else { Join-Path $env:RUNNER_TEMP 'release-metadata\lab-metadata\catalog.json' }
$keyArg = if ($env:USE_EMBEDDED_KEY -eq '1') {
    '--embedded'
} elseif ($env:PUBLIC_KEY_PATH) {
    $env:PUBLIC_KEY_PATH
} else {
    Join-Path $env:RUNNER_TEMP 'release-metadata\lab-catalog-public-key.xml'
}
& $probe $catalogPath $keyArg $env:TAG
exit $LASTEXITCODE
