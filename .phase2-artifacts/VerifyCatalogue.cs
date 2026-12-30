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