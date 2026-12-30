using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Libertix.Helpers;
using Libertix.Installation;

internal static class Probe
{
    private sealed class Handler : HttpMessageHandler
    {
        private readonly string source;
        public Handler(string source) { this.source = source; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            const string url = "https://lmhdez.github.io/gaslux/dev/v2/catalog.json";
            string actual = request.RequestUri.AbsoluteUri;
            if (actual != url && actual != url + ".sig") throw new InvalidOperationException(actual);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(File.ReadAllBytes(Path.Combine(source, actual.EndsWith(".sig") ? "catalog.json.sig" : "catalog.json")))
            });
        }
    }
    private static void Main(string[] args)
    {
        string root = args[0];
        var check = typeof(DistributionCatalogLoader).GetMethod("VerifyLocalFilepoolAsync", BindingFlags.NonPublic | BindingFlags.Static);
        using (var client = new HttpClient(new Handler(Path.Combine(root, "v2"))))
            foreach (string tool in new[] { "ps", "bash" })
                foreach (string generation in new[] { "v2", "legacy" })
                {
                    var pool = FilepoolConfig.ForBuild(ApplicationBuild.Parse("dev_abcdef0"))
                        .WithLocalDirectory(Path.Combine(root, tool + "-" + generation), false);
                    Action<byte[], string> verify = (data, sig) => DistributionCatalogTrust.Verify(data, sig, Path.Combine(root, "public.xml"));
                    try { ((Task)check.Invoke(null, new object[] { pool, null, client, verify })).GetAwaiter().GetResult(); }
                    catch (InvalidDataException ex)
                    {
                        if (generation != "legacy" || !ex.Message.Contains("differs from the signed online catalog")) throw;
                        Console.WriteLine(tool + " legacy: correctly rejected by exact v2 byte comparison");
                        continue;
                    }
                    if (generation != "v2") throw new InvalidDataException("Cross-generation bytes accepted");
                    Console.WriteLine(tool + " v2: accepted by normal compatibility verification");
                }
    }
}