using System;
using System.IO;
using System.Reflection;
using System.Runtime.Versioning;
using System.Threading.Tasks;
using Libertix.Helpers;
using Libertix.Installation;
using Libertix.Models;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Gaslux.SignedCatalogueProbe.Tests
{
    [TestClass]
    public sealed class SignedCatalogueProbeTests
    {
        private static readonly string TestData =
            Path.Combine(AppContext.BaseDirectory, "TestData");

        private static string CatalogPath => Path.Combine(TestData, "catalog.json");
        private static string SignaturePath => Path.Combine(TestData, "catalog.json.sig");
        private static string PublicKeyPath => Path.Combine(TestData, "Libertix.CatalogPublicKey.xml");

        [TestMethod]
        public void ProbeUnderTestIsTheNetStandard20Artifact()
        {
            Assembly probe = typeof(DistributionCatalogTrust).Assembly;
            Assert.AreEqual("Gaslux.SignedCatalogueProbe", probe.GetName().Name);
            Assert.AreEqual(
                ".NETStandard,Version=v2.0",
                probe.GetCustomAttribute<TargetFrameworkAttribute>()?.FrameworkName);
            CollectionAssert.Contains(
                probe.GetManifestResourceNames(),
                "Libertix.Resources.CatalogPublicKey.xml");
        }

        [TestMethod]
        public void SignedCatalogueVerifiesWithFileAndEmbeddedKeys()
        {
            byte[] manifest = File.ReadAllBytes(CatalogPath);
            string signature = File.ReadAllText(SignaturePath);

            DistributionCatalogTrust.Verify(manifest, signature, PublicKeyPath);
            DistributionCatalogTrust.VerifyWithApplicationKey(manifest, signature);
        }

        [TestMethod]
        public void TamperedCatalogueOrSignatureIsRejected()
        {
            byte[] manifest = File.ReadAllBytes(CatalogPath);
            string signature = File.ReadAllText(SignaturePath);

            byte[] tampered = (byte[])manifest.Clone();
            tampered[0] ^= 1;
            Assert.ThrowsException<InvalidDataException>(
                () => DistributionCatalogTrust.Verify(tampered, signature, PublicKeyPath));
            Assert.ThrowsException<InvalidDataException>(
                () => DistributionCatalogTrust.VerifyWithApplicationKey(tampered, signature));

            byte[] signatureBytes = Convert.FromBase64String(signature.Trim());
            signatureBytes[0] ^= 1;
            Assert.ThrowsException<InvalidDataException>(
                () => DistributionCatalogTrust.VerifyWithApplicationKey(
                    manifest, Convert.ToBase64String(signatureBytes)));
            Assert.ThrowsException<InvalidDataException>(
                () => DistributionCatalogTrust.VerifyWithApplicationKey(manifest, "not base64!"));
        }

        [DataTestMethod]
        [DataRow("https://github.com/LMhdez/gaslux/releases/download/abcdef0/", true)]
        [DataRow("https://github.com/ekimiateam/libertix/releases/download/abcdef0/", false)]
        [DataRow("https://github.com/LMhdez/gaslux/releases/download/fedcba9/", false)]
        public void PublishedOriginRequiresBothMiniIsosFromTheExecutableRelease(
            string uefiBase, bool accepted)
        {
            const string release = "https://github.com/LMhdez/gaslux/releases/download/abcdef0/";
            var artifacts = new DistributionCatalogArtifactsJson
            {
                Wpf = new CatalogArtifactJson
                {
                    FileName = "Libertix-abcdef0.zip", Url = release + "Libertix-abcdef0.zip"
                },
                MiniIso = new MiniIsoArtifactsJson
                {
                    Bios = new CatalogArtifactJson
                    {
                        FileName = "libertix-installer-bios.iso",
                        Url = release + "libertix-installer-bios.iso"
                    },
                    Uefi = new CatalogArtifactJson
                    {
                        FileName = "libertix-installer-uefi.iso",
                        Url = uefiBase + "libertix-installer-uefi.iso"
                    }
                }
            };

            if (accepted)
                DistributionCatalogLoader.ValidatePublishedArtifactOrigins(artifacts);
            else
                Assert.ThrowsException<InvalidDataException>(
                    () => DistributionCatalogLoader.ValidatePublishedArtifactOrigins(artifacts));
        }

        [TestMethod]
        public async Task SignedLocalCatalogueIsRejectedForItsDevelopmentOnlyArchiveName()
        {
            // The fixture is genuinely signed but names Libertix-wpf.zip from the
            // upstream project. The branded loader rejects that development-only
            // placeholder before reaching published-origin validation.
            string directory = CopyFixtureToTemporaryFilepool(tamper: false);
            try
            {
                FilepoolConfig filepool = FilepoolConfig
                    .ForBuild(ApplicationBuild.Parse("0.1"))
                    .WithLocalDirectory(directory, skipWebCatalogComparison: true);

                InvalidOperationException error = await Assert.ThrowsExceptionAsync<InvalidOperationException>(
                    () => DistributionCatalogLoader.LoadAsync(filepool));
                StringAssert.Contains(error.Message, "invalid WPF artifact metadata");
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [TestMethod]
        public async Task TamperedLocalCatalogueIsRejectedBeforeOriginValidation()
        {
            string directory = CopyFixtureToTemporaryFilepool(tamper: true);
            try
            {
                FilepoolConfig filepool = FilepoolConfig
                    .ForBuild(ApplicationBuild.Parse("0.1"))
                    .WithLocalDirectory(directory, skipWebCatalogComparison: true);

                InvalidDataException error = await Assert.ThrowsExceptionAsync<InvalidDataException>(
                    () => DistributionCatalogLoader.LoadAsync(filepool));
                StringAssert.Contains(error.Message, "signature verification failed");
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [TestMethod]
        public void ProbeBuildVersionIsParserValid()
        {
            ApplicationBuild build = ApplicationBuild.Current;
            Assert.AreEqual("0.0.0-probe", build.Version);
            Assert.AreEqual("main", build.Channel);
        }

        private static string CopyFixtureToTemporaryFilepool(bool tamper)
        {
            string directory = Path.Combine(
                Path.GetTempPath(), "gaslux-signed-catalogue-probe-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            byte[] manifest = File.ReadAllBytes(CatalogPath);
            if (tamper)
                manifest[manifest.Length - 2] ^= 1;
            File.WriteAllBytes(Path.Combine(directory, "catalog.json"), manifest);
            File.Copy(SignaturePath, Path.Combine(directory, "catalog.json.sig"));
            return directory;
        }
    }
}
