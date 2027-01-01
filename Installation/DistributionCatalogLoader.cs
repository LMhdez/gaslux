using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Libertix.Helpers;
using Libertix.Models;

namespace Libertix.Installation
{
    public static class DistributionCatalogLoader
    {
        private const long MaximumCatalogBytes = 1024 * 1024;
        private const long MaximumCatalogSignatureBytes = 16 * 1024;
        private const string ReleaseTag = "(?:[0-9a-f]{7}|(?:0|[1-9][0-9]*)(?:\\.(?:0|[1-9][0-9]*)){1,2}(?:-[0-9A-Za-z.-]+)?)";
        private static readonly Regex ReleaseArchive = new Regex(
            "\\A(?:GASLUX-(?<tag>" + ReleaseTag + ")-windows-x64|Libertix-(?<tag>" + ReleaseTag + "))\\.zip\\z",
            RegexOptions.CultureInvariant);
        private static readonly HttpClient SharedHttpClient = new HttpClient(
            new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = Timeout.InfiniteTimeSpan
        };

        static DistributionCatalogLoader()
        {
            SharedHttpClient.DefaultRequestHeaders.CacheControl =
                new System.Net.Http.Headers.CacheControlHeaderValue
                {
                    NoCache = true,
                    NoStore = true
                };
            SharedHttpClient.DefaultRequestHeaders.ConnectionClose = true;
        }

        public static Task<IReadOnlyList<DistroInfo>> LoadAsync(FilepoolConfig filepool) =>
            LoadAsync(filepool, SharedHttpClient, DistributionCatalogTrust.VerifyWithApplicationKey);

        internal static async Task<IReadOnlyList<DistroInfo>> LoadAsync(
            FilepoolConfig filepool, HttpClient client, Action<byte[], string> verifySignature)
        {
            if (filepool == null)
                throw new ArgumentNullException(nameof(filepool));

            DistributionCatalogJson catalog;
            if (filepool.LocalDirectory == null)
                (_, catalog, filepool) = await DownloadCatalogAsync(filepool, client, verifySignature);
            else
                catalog = ParseCatalog(ReadLocalCatalog(filepool, verifySignature), filepool.IsDevelopmentMode);
            if (filepool.RequiresCatalogSignature)
            {
                ValidatePublishedArtifactOrigins(catalog.Artifacts);
                if (filepool.LocalDirectory != null && filepool.LegacyMetadataBaseUrl != null &&
                    IsLegacyCatalogue(catalog))
                    filepool = filepool.ForLegacyMetadata();
            }
            return CreateDistributions(catalog, filepool);
        }

        public static Task VerifyLocalFilepoolAsync(
            FilepoolConfig filepool,
            Action<string> onProgress) =>
            VerifyLocalFilepoolAsync(filepool, onProgress, SharedHttpClient,
                DistributionCatalogTrust.VerifyWithApplicationKey);

        internal static async Task VerifyLocalFilepoolAsync(
            FilepoolConfig filepool,
            Action<string> onProgress,
            HttpClient client,
            Action<byte[], string> verifySignature)
        {
            if (filepool == null || filepool.LocalDirectory == null)
                throw new ArgumentException("A local filepool must be selected.", nameof(filepool));

            byte[] localManifest = ReadLocalCatalog(filepool, verifySignature);
            DistributionCatalogJson catalog = ParseCatalog(localManifest, filepool.IsDevelopmentMode);
            if (filepool.RequiresCatalogSignature)
                ValidatePublishedArtifactOrigins(catalog.Artifacts);
            if (!filepool.SkipWebCatalogComparison)
            {
                var (onlineManifest, _, _) = await DownloadCatalogAsync(filepool, client, verifySignature);
                if (!localManifest.SequenceEqual(onlineManifest))
                    throw new InvalidDataException(
                        "The local catalog.json differs from the signed online catalog.json.");
            }

            foreach (DistroInfoJson distribution in catalog.Distributions)
                ValidateDistribution(distribution);
            var artifacts = CatalogFiles.GetAll(catalog);
            // Missing distribution ISOs are downloaded only if selected.
            var optionalFileNames = new HashSet<string>(
                catalog.Distributions.Select(distribution => distribution.IsoInstallerFileName),
                StringComparer.OrdinalIgnoreCase);
            // The lab builds and deploys the executable independently of the filepool.
            if (filepool.IsDevelopmentMode)
                optionalFileNames.Add(catalog.Artifacts.Wpf.FileName);

            await Task.Run(() =>
            {
                foreach (CatalogArtifactJson artifact in artifacts)
                {
                    if (!Regex.IsMatch(
                        artifact.FileName ?? string.Empty,
                        "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"))
                        throw new InvalidDataException("A local artifact filename is invalid.");

                    string path = Path.Combine(filepool.LocalDirectory, artifact.FileName);
                    var file = new FileInfo(path);
                    if (!file.Exists && optionalFileNames.Contains(artifact.FileName))
                    {
                        onProgress?.Invoke(
                            "CHECK=LOCAL_FILEPOOL: " + artifact.FileName +
                            (filepool.IsDevelopmentMode && artifact == catalog.Artifacts.Wpf
                                ? " absent; executable built separately"
                                : " absent; download if selected"));
                        continue;
                    }
                    if (!file.Exists || file.Length != artifact.SizeBytes ||
                        (file.Attributes & FileAttributes.ReparsePoint) != 0)
                        throw new InvalidDataException(
                            "A local filepool artifact is missing or has the wrong size: " +
                            artifact.FileName);

                    onProgress?.Invoke("CHECK=LOCAL_FILEPOOL: " + artifact.FileName);
                    using (var stream = file.OpenRead())
                    using (var sha256 = SHA256.Create())
                    {
                        string actual = BitConverter.ToString(sha256.ComputeHash(stream))
                            .Replace("-", string.Empty);
                        if (!string.Equals(
                            actual, artifact.Sha256, StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException(
                                "A local filepool artifact has the wrong SHA-256: " +
                                artifact.FileName);
                    }
                }
            });
        }

        private static byte[] ReadLocalCatalog(
            FilepoolConfig filepool, Action<byte[], string> verifySignature)
        {
            string manifestPath = Path.Combine(filepool.LocalDirectory, "catalog.json");
            string signaturePath = manifestPath + ".sig";
            var manifest = new FileInfo(manifestPath);
            var signature = new FileInfo(signaturePath);
            if (!manifest.Exists || manifest.Length > MaximumCatalogBytes ||
                (manifest.Attributes & FileAttributes.ReparsePoint) != 0 ||
                (filepool.RequiresCatalogSignature &&
                    (!signature.Exists || signature.Length > MaximumCatalogSignatureBytes ||
                    (signature.Attributes & FileAttributes.ReparsePoint) != 0)))
                throw new InvalidDataException(
                    "The local catalog.json or catalog.json.sig is missing or too large.");
            byte[] bytes = File.ReadAllBytes(manifestPath);
            if (filepool.RequiresCatalogSignature)
                verifySignature(
                    bytes,
                    File.ReadAllText(signaturePath, Encoding.UTF8));
            return bytes;
        }

        private static async Task<(byte[] Manifest, DistributionCatalogJson Catalogue, FilepoolConfig Source)> DownloadCatalogAsync(
            FilepoolConfig filepool, HttpClient client, Action<byte[], string> verifySignature)
        {
            using (var timeoutCancellation = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
            {
                var (manifest, source) = await DownloadMetadataAsync(client, filepool,
                    "catalog.json", MaximumCatalogBytes, timeoutCancellation.Token);
                if (filepool.RequiresCatalogSignature)
                {
                    using (var signatureResponse = await client.GetAsync(
                        source.CatalogSignatureUrl + "?cb=" + Guid.NewGuid().ToString("N"),
                        HttpCompletionOption.ResponseHeadersRead,
                        timeoutCancellation.Token))
                    {
                        signatureResponse.EnsureSuccessStatusCode();
                        byte[] signatureBytes = await BoundedHttpContent.ReadAsync(
                            signatureResponse.Content,
                            MaximumCatalogSignatureBytes,
                            timeoutCancellation.Token);
                        verifySignature(
                            manifest,
                            Encoding.UTF8.GetString(signatureBytes));
                    }
                }

                var catalogue = ParseCatalog(manifest, filepool.IsDevelopmentMode);
                if (filepool.RequiresCatalogSignature && IsLegacyCatalogue(catalogue) != (source != filepool))
                    throw new InvalidDataException("The signed catalogue does not match its publication generation.");
                return (manifest, catalogue, source);
            }
        }

        private static bool IsLegacyCatalogue(DistributionCatalogJson catalogue) =>
            catalogue.Artifacts.Wpf.FileName.StartsWith("Libertix-", StringComparison.Ordinal);

        internal static async Task<(byte[] Payload, FilepoolConfig Source)> DownloadMetadataAsync(
            HttpClient client, FilepoolConfig source, string name, long maximumBytes,
            CancellationToken cancellationToken)
        {
            using (var response = await client.GetAsync(
                source.BaseUrl + "/" + name + "?cb=" + Guid.NewGuid().ToString("N"),
                HttpCompletionOption.ResponseHeadersRead, cancellationToken))
            {
                if (response.StatusCode != HttpStatusCode.NotFound || source.LegacyMetadataBaseUrl == null)
                {
                    response.EnsureSuccessStatusCode();
                    return (await BoundedHttpContent.ReadAsync(response.Content, maximumBytes, cancellationToken), source);
                }
            }

            var legacy = source.ForLegacyMetadata();
            using (var response = await client.GetAsync(
                legacy.BaseUrl + "/" + name + "?cb=" + Guid.NewGuid().ToString("N"),
                HttpCompletionOption.ResponseHeadersRead, cancellationToken))
            {
                response.EnsureSuccessStatusCode();
                return (await BoundedHttpContent.ReadAsync(response.Content, maximumBytes, cancellationToken), legacy);
            }
        }

        private static DistributionCatalogJson ParseCatalog(byte[] manifest, bool isDevelopmentMode)
        {
            var options = new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            };
            var catalog = JsonSerializer.Deserialize<DistributionCatalogJson>(
                Encoding.UTF8.GetString(manifest),
                options);
            ValidateCatalog(catalog, isDevelopmentMode);
            return catalog;
        }

        private static void ValidateCatalog(DistributionCatalogJson catalog, bool isDevelopmentMode)
        {
            if (catalog == null ||
                catalog.SchemaVersion != 1 ||
                catalog.Artifacts?.MiniIso == null ||
                catalog.Artifacts.Support == null ||
                catalog.Distributions == null ||
                catalog.Distributions.Count == 0)
            {
                throw new InvalidOperationException(
                    "Distribution catalog JSON is empty or invalid.");
            }

            ValidateWpfArtifact(catalog.Artifacts.Wpf, isDevelopmentMode);
            bool isLegacy = catalog.Artifacts.Wpf.FileName.StartsWith("Libertix-", StringComparison.Ordinal);
            bool localPlaceholder = catalog.Artifacts.Wpf.FileName == "Libertix-wpf.zip";
            string isoPrefix = isLegacy && (!localPlaceholder ||
                catalog.Artifacts.MiniIso.Bios?.FileName == "libertix-installer-bios.iso")
                ? "libertix" : "gaslux";
            ValidateArtifact(
                catalog.Artifacts.MiniIso.Bios,
                isoPrefix + "-installer-bios.iso");
            ValidateArtifact(
                catalog.Artifacts.MiniIso.Uefi,
                isoPrefix + "-installer-uefi.iso");
            ValidateArtifact(catalog.Artifacts.Support.Aria2Archive, "aria2-64.zip");
            ValidateArtifact(
                catalog.Artifacts.Support.Ext4Driver,
                "ext4-win-driver.exe");
            ValidateArtifact(catalog.Artifacts.Support.Grub4DosLoader, "grldr");
            ValidateArtifact(catalog.Artifacts.Support.Grub4DosMbr, "grldr.mbr");
        }

        private static IReadOnlyList<DistroInfo> CreateDistributions(
            DistributionCatalogJson catalog,
            FilepoolConfig filepool)
        {
            CatalogArtifactJson biosMiniIso = catalog.Artifacts.MiniIso.Bios;
            CatalogArtifactJson uefiMiniIso = catalog.Artifacts.MiniIso.Uefi;
            var distributions = new List<DistroInfo>(catalog.Distributions.Count);
            var seenIds = new HashSet<string>(StringComparer.Ordinal);

            foreach (DistroInfoJson source in catalog.Distributions)
            {
                ValidateDistribution(source);
                if (!seenIds.Add(source.Id))
                {
                    throw new InvalidOperationException(
                        "Distribution manifest contains a duplicate id.");
                }

                distributions.Add(new DistroInfo
                {
                    ArtifactFilepool = filepool,
                    Id = source.Id,
                    Name = source.Name,
                    OsReleaseId = source.OsReleaseId,
                    GrubDisplayName = source.GrubDisplayName,
                    GrubIcon = source.GrubIcon,
                    SecureBootMicrosoftAuthorities =
                        source.SecureBootMicrosoftAuthorities.ToList(),
                    Description = source.Description ?? "No description available",
                    // Catalog illustrations have no signed artifact hash. Do not fetch
                    // them from external sites when the local server is selected.
                    ImageUrl = filepool.LocalServer == null ? source.ImageUrl : null,
                    IsoUrl = filepool.ResolveArtifactUrl(biosMiniIso.Url, biosMiniIso.FileName, biosMiniIso.Sha256),
                    IsoInstaller = filepool.ResolveArtifactUrl(source.IsoInstaller,
                        source.IsoInstallerFileName, source.IsoInstallerSha256),
                    IsoInstallerFileName = source.IsoInstallerFileName,
                    IsoSha256 = biosMiniIso.Sha256,
                    UefiIsoUrl = filepool.ResolveArtifactUrl(uefiMiniIso.Url, uefiMiniIso.FileName, uefiMiniIso.Sha256),
                    UefiIsoSha256 = uefiMiniIso.Sha256,
                    IsoInstallerSha256 = source.IsoInstallerSha256,
                    IsoInstallerSizeBytes = source.IsoInstallerSizeBytes,
                    SizeInGB = source.SizeInGB
                });
            }

            return distributions;
        }

        private static void ValidateDistribution(DistroInfoJson distribution)
        {
            if (!Regex.IsMatch(
                    distribution.Id ?? string.Empty,
                    "^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$") ||
                string.IsNullOrWhiteSpace(distribution.Name) ||
                !Regex.IsMatch(
                    distribution.OsReleaseId ?? string.Empty,
                    "^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$") ||
                !Regex.IsMatch(
                    distribution.GrubDisplayName ?? string.Empty,
                    "^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,79}$") ||
                !Regex.IsMatch(
                    distribution.GrubIcon ?? string.Empty,
                    "^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$") ||
                distribution.SecureBootMicrosoftAuthorities == null ||
                distribution.SecureBootMicrosoftAuthorities.Any(
                    authority => authority != "2011" && authority != "2023") ||
                distribution.SecureBootMicrosoftAuthorities
                    .Distinct(StringComparer.Ordinal).Count() !=
                    distribution.SecureBootMicrosoftAuthorities.Count ||
                string.IsNullOrWhiteSpace(distribution.IsoInstaller) ||
                string.IsNullOrWhiteSpace(distribution.IsoInstallerFileName) ||
                !Regex.IsMatch(
                    distribution.IsoInstallerSha256 ?? string.Empty,
                    "^[0-9a-fA-F]{64}$") ||
                distribution.IsoInstallerSizeBytes <= 0 ||
                distribution.SizeInGB < InstallationSizePolicy.MinimumFinalSizeGiB)
            {
                throw new InvalidOperationException(
                    "Distribution manifest contains an invalid entry.");
            }
        }

        private static void ValidateArtifact(
            CatalogArtifactJson artifact,
            string expectedFileName)
        {
            if (artifact == null ||
                !string.Equals(
                    artifact.FileName,
                    expectedFileName,
                    StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(artifact.Url) ||
                !Regex.IsMatch(artifact.Sha256 ?? string.Empty, "^[0-9a-fA-F]{64}$") ||
                artifact.SizeBytes <= 0)
            {
                throw new InvalidOperationException(
                    "Distribution catalog contains invalid artifact metadata.");
            }
        }

        internal static void ValidatePublishedArtifactOrigins(DistributionCatalogArtifactsJson artifacts)
        {
            const string releaseBase = "https://github.com/LMhdez/gaslux/releases/download/";
            Match archive = ReleaseArchive.Match(artifacts.Wpf.FileName ?? string.Empty);
            if (!archive.Success)
            {
                throw new InvalidDataException(
                    "Executable artifacts in the signed catalogue must use a recognized release naming contract.");
            }
            string tag = archive.Groups["tag"].Value;
            string expectedPrefix = releaseBase + tag + "/";
            if (string.IsNullOrWhiteSpace(tag) ||
                !string.Equals(artifacts.Wpf.Url, expectedPrefix + artifacts.Wpf.FileName, StringComparison.Ordinal) ||
                !string.Equals(artifacts.MiniIso.Bios.Url, expectedPrefix + artifacts.MiniIso.Bios.FileName, StringComparison.Ordinal) ||
                !string.Equals(artifacts.MiniIso.Uefi.Url, expectedPrefix + artifacts.MiniIso.Uefi.FileName, StringComparison.Ordinal))
            {
                throw new InvalidDataException(
                    "Executable artifacts in the signed catalogue must use the same Gaslux release.");
            }
        }

        private static void ValidateWpfArtifact(CatalogArtifactJson artifact, bool isDevelopmentMode)
        {
            // Development filepools inherit this optional archive entry from the signed fixture.
            bool isDevelopmentPlaceholder = isDevelopmentMode &&
                artifact?.FileName == "Libertix-wpf.zip" &&
                artifact.Url == "https://github.com/ekimiateam/libertix/releases/download/0.1/Libertix-wpf.zip";
            if (artifact == null ||
                (!isDevelopmentPlaceholder && !ReleaseArchive.IsMatch(artifact.FileName ?? string.Empty)) ||
                string.IsNullOrWhiteSpace(artifact.Url) ||
                !artifact.Url.EndsWith("/" + artifact.FileName, StringComparison.Ordinal) ||
                !Regex.IsMatch(artifact.Sha256 ?? string.Empty, "^[0-9a-fA-F]{64}$") ||
                artifact.SizeBytes <= 0)
            {
                throw new InvalidOperationException(
                    "Distribution catalog contains invalid WPF artifact metadata.");
            }
        }
    }
}
