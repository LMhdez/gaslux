using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Libertix.Helpers;
using Libertix.Installation;
using Libertix.Models;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Libertix.Tests
{
    [TestClass]
    public sealed class HttpCatalogTests
    {
        [TestMethod]
        public void LocalServerDoesNotReplaceOfficialMetadataOrDisableSignatures()
        {
            var official = FilepoolConfig.ForBuild(ApplicationBuild.Parse("0.3"));
            var server = official.WithLocalServer("http://127.0.0.1:18080");
            Assert.AreEqual(official.CatalogUrl, server.CatalogUrl);
            Assert.AreEqual(official.CatalogSignatureUrl, server.CatalogSignatureUrl);
            Assert.AreEqual(official.ReleasesUrl, server.ReleasesUrl);
            Assert.IsTrue(server.RequiresCatalogSignature);
            Assert.IsFalse(server.IsDevelopmentMode);
            string hash = new string('a', 64);
            Assert.AreEqual("http://127.0.0.1:18080/files/" + hash + "/mint.iso",
                server.ResolveArtifactUrl("https://example.com/mint.iso", "mint.iso", hash));
            Assert.ThrowsException<ArgumentException>(() =>
                official.WithLocalServer("https://127.0.0.1:18080"));
        }

        [DataTestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task CompatibilityChecksBytesFromTheOfficialV2Catalogue(bool sameManifest)
        {
            string seed = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "TestData", "catalog.json");
            var catalog = JsonSerializer.Deserialize<DistributionCatalogJson>(File.ReadAllText(seed));
            const string release = "https://github.com/LMhdez/gaslux/releases/download/abcdef0/";
            catalog.Artifacts.Wpf.FileName = "GASLUX-abcdef0-windows-x64.zip";
            catalog.Artifacts.MiniIso.Bios.FileName = "gaslux-installer-bios.iso";
            catalog.Artifacts.MiniIso.Uefi.FileName = "gaslux-installer-uefi.iso";
            foreach (var artifact in new[] { catalog.Artifacts.Wpf, catalog.Artifacts.MiniIso.Bios, catalog.Artifacts.MiniIso.Uefi })
                artifact.Url = release + artifact.FileName;

            string directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                using (var rsa = RSA.Create())
                using (var sha = SHA256.Create())
                {
                    foreach (var artifact in new[] { catalog.Artifacts.Wpf, catalog.Artifacts.MiniIso.Bios,
                        catalog.Artifacts.MiniIso.Uefi, catalog.Artifacts.Support.Aria2Archive,
                        catalog.Artifacts.Support.Ext4Driver, catalog.Artifacts.Support.Grub4DosLoader,
                        catalog.Artifacts.Support.Grub4DosMbr })
                    {
                        byte[] content = Encoding.UTF8.GetBytes(artifact.FileName);
                        File.WriteAllBytes(Path.Combine(directory, artifact.FileName), content);
                        artifact.SizeBytes = content.Length;
                        artifact.Sha256 = BitConverter.ToString(sha.ComputeHash(content)).Replace("-", "");
                    }

                    string json = JsonSerializer.Serialize(catalog);
                    byte[] online = Encoding.UTF8.GetBytes(json);
                    byte[] local = Encoding.UTF8.GetBytes(json + (sameManifest ? "" : "\n"));
                    string Sign(byte[] bytes) => Convert.ToBase64String(
                        rsa.SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
                    File.WriteAllBytes(Path.Combine(directory, "catalog.json"), local);
                    File.WriteAllText(Path.Combine(directory, "catalog.json.sig"), Sign(local));
                    string key = Path.Combine(directory, "lab-public.xml");
                    File.WriteAllText(key, rsa.ToXmlString(false));
                    var pool = FilepoolConfig.ForBuild(ApplicationBuild.Parse("dev_abcdef0"))
                        .WithLocalDirectory(directory, skipWebCatalogComparison: false);
                    using (var handler = new CatalogueResponses(online, Sign(online)))
                    using (var client = new HttpClient(handler))
                    {
                        Func<Task> check = () => DistributionCatalogLoader.VerifyLocalFilepoolAsync(
                            pool, null, client, (bytes, sig) => DistributionCatalogTrust.Verify(bytes, sig, key));
                        if (sameManifest)
                            await check();
                        else
                            StringAssert.Contains((await Assert.ThrowsExceptionAsync<InvalidDataException>(check)).Message,
                                "differs from the signed online catalog");
                        Assert.AreEqual(2, handler.Requests);
                    }
                }
            }
            finally { Directory.Delete(directory, recursive: true); }
        }

        private sealed class CatalogueResponses : HttpMessageHandler
        {
            private readonly byte[] manifest;
            private readonly string signature;
            internal int Requests { get; private set; }

            internal CatalogueResponses(byte[] manifest, string signature)
            {
                this.manifest = manifest;
                this.signature = signature;
            }

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                ++Requests;
                const string expected = "https://lmhdez.github.io/gaslux/dev/v2/catalog.json";
                Assert.AreEqual(Requests == 1 ? expected : expected + ".sig", request.RequestUri.AbsoluteUri);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = Requests == 1 ? (HttpContent)new ByteArrayContent(manifest) : new StringContent(signature)
                });
            }
        }

        [DataTestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task RejectsOversizedCatalogWithoutWaitingForTheBodyToFinish(bool chunked)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var release = new ManualResetEventSlim(false);
            var headersSent = new TaskCompletionSource<bool>();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Task server = Task.Run(() =>
            {
                try
                {
                    using (TcpClient peer = listener.AcceptTcpClient())
                    using (NetworkStream stream = peer.GetStream())
                    {
                        stream.ReadTimeout = 5000;
                        stream.WriteTimeout = 5000;
                        var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, true);
                        while (!string.IsNullOrEmpty(reader.ReadLine())) { }
                        string headers = "HTTP/1.1 200 OK\r\nConnection: close\r\n" +
                            (chunked ? "Transfer-Encoding: chunked\r\n" : "Content-Length: 2097152\r\n") + "\r\n";
                        byte[] headerBytes = Encoding.ASCII.GetBytes(headers);
                        stream.Write(headerBytes, 0, headerBytes.Length);
                        headersSent.TrySetResult(true);
                        if (chunked)
                        {
                            byte[] size = Encoding.ASCII.GetBytes("100001\r\n");
                            stream.Write(size, 0, size.Length);
                            byte[] body = new byte[1024 * 1024 + 1];
                            stream.Write(body, 0, body.Length);
                            stream.Write(new byte[] { 13, 10 }, 0, 2);
                        }
                        stream.Flush();
                        release.Wait(TimeSpan.FromSeconds(10));
                    }
                }
                catch (IOException) { }
                catch (SocketException) { }
            });
            try
            {
                Assert.IsTrue(FilepoolConfig.TryCreate("http://127.0.0.1:" + port, out FilepoolConfig pool, out _));
                Task load = DistributionCatalogLoader.LoadAsync(pool);
                Assert.AreSame(headersSent.Task, await Task.WhenAny(headersSent.Task, Task.Delay(TimeSpan.FromSeconds(10))),
                    "The local HTTP server did not send the response headers.");
                Assert.AreSame(load, await Task.WhenAny(load, Task.Delay(TimeSpan.FromSeconds(5))),
                    "The size guard must not buffer the unfinished response first.");
                InvalidDataException error = await Assert.ThrowsExceptionAsync<InvalidDataException>(async () => await load);
                StringAssert.Contains(error.Message, "exceeds");
            }
            finally
            {
                release.Set();
                listener.Stop();
                await server;
                release.Dispose();
            }
        }
    }
}
