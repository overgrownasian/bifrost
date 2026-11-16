using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Options;

internal static class IpInfoChecks
{
    private static InvestigationResult Result(params string[] ips)
    {
        var item = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { activity = "Sign-in", username = "alex@example.com" }), "endpoint_data", new()) with { Ips = ips };
        return new("alex@example.com", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow, false, [item], [], 1);
    }
    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) => new(status) { Content = new StringContent(body) };
    private static string Answer(string ip) => JsonSerializer.Serialize(new Dictionary<string, object>
    { [ip] = new { ip, asn = "AS15169", as_name = "Google LLC", as_domain = "google.com", country = "United States", country_code = "US", continent = "North America" } });

    public static async Task Run(Action<bool, string> check)
    {
        var networks = new AuthenticationNetworks(Path.Combine(Path.GetTempPath(), "bifrost-ipinfo-" + Guid.NewGuid().ToString("N"), "networks.json"), AuthenticationNetworkChecks.Ranges);
        using var handler = new Stub(Json("""{"8.8.8.8":{"ip":"8.8.8.8","asn":"AS15169","as_name":"Google LLC","country":"United States","country_code":"US","continent":"North America","as_domain":"google.com"},"2001:4860:4860::8888":{"ip":"2001:4860:4860::8888","asn":"AS15169","country":"United States"}}"""));
        using var service = new IpInfoService(handler, Options.Create(new IpInfoOptions { ApiKey = "test-ipinfo-key" }), networks);
        var original = Result("8.8.8.8", "::ffff:8.8.8.8", "2001:4860:4860:0:0:0:0:8888", "10.0.0.2", "205.127.85.203", "204.113.154.62");
        var enriched = await service.EnrichAsync(original, default);
        var priorWarning = await service.EnrichAsync(Result("10.0.0.2") with { EnrichmentWarnings = ["Email context unavailable."] }, default);
        check(priorWarning.EnrichmentWarnings.Single() == "Email context unavailable.", "IP enrichment preserves earlier provider enrichment notices");
        check(enriched.IpDetails["8.8.8.8"].Network == "Google LLC" && enriched.IpDetails["8.8.8.8"].Asn == "AS15169" &&
            enriched.IpDetails["8.8.8.8"].CountryCode == "US" && enriched.IpDetails["8.8.8.8"].LookedUpAt is not null && enriched.EnrichmentWarnings.Count == 0,
            "IPinfo Lite country and ASN data enriches public addresses with lookup time");
        check(handler.Bodies.Single() == "[\"8.8.8.8\",\"2001:4860:4860::8888\"]" &&
            handler.Urls.Single() == "https://api.ipinfo.io/batch/lite" && handler.Authorization.Single() == "Bearer test-ipinfo-key",
            "IPinfo receives only deduplicated external public IPs, excluding configured internal ranges, with header authentication");
        check(enriched.IpDetails["::ffff:8.8.8.8"] == enriched.IpDetails["8.8.8.8"] &&
            enriched.IpDetails["2001:4860:4860:0:0:0:0:8888"].Status == "available" &&
            enriched.IpDetails["10.0.0.2"].Status == "private" && enriched.IpDetails["10.0.0.2"].Message == "Private IP address" &&
            ReferenceEquals(original.Events, enriched.Events) && ReferenceEquals(original.Warnings, enriched.Warnings),
            "IPv4-mapped and IPv6 aliases map correctly while event evidence and completeness stay unchanged");
        var cached = await service.EnrichAsync(Result("8.8.8.8"), default);
        check(handler.Bodies.Count == 1 && cached.IpDetails["8.8.8.8"].LookedUpAt == enriched.IpDetails["8.8.8.8"].LookedUpAt,
            "repeat investigations reuse cached results and retain the original lookup timestamp");
        var internalIps = await service.EnrichAsync(Result("205.124.0.0", "205.124.255.255", "205.127.0.0", "205.127.255.255",
            "204.113.154.0", "204.113.155.255", "204.113.253.0", "204.113.253.255", "::ffff:205.127.85.203"), default);
        check(internalIps.IpDetails.Values.All(ip => ip.Status == "internal" && ip.Message == "Internal Address" && ip.LookedUpAt is null && ip.Network is null) &&
            internalIps.IpDetails["::ffff:205.127.85.203"].Ip == "205.127.85.203" && handler.Bodies.Count == 1,
            "all configured CIDR boundaries and IPv4-mapped aliases are labeled Internal Address without IPinfo calls");
        var privateIps = await service.EnrichAsync(Result("10.0.0.0", "10.255.255.255", "172.16.0.0", "172.31.255.255", "192.168.0.0", "192.168.255.255",
            "fc00::1", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::ffff:192.168.1.2"), default);
        check(privateIps.IpDetails.Values.All(ip => ip.Status == "private" && ip.Message == "Private IP address") && handler.Bodies.Count == 1,
            "RFC1918 and IPv6 unique-local addresses receive the private label without external calls");
        var excluded = await service.EnrichAsync(Result("127.0.0.1", "169.254.169.254", "172.16.1.1", "192.168.1.1", "100.64.1.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
            "192.0.2.1", "198.51.100.2", "203.0.113.3", "198.18.0.1", "::1", "::", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1", "3fff::1", "2002:0a00:1::", "::ffff:10.1.1.1", "https://evil.example/", "8.8.8.8%3"), default);
        check(excluded.IpDetails.Values.All(ip => ip.Status is "not-public" or "private") &&
            excluded.IpDetails["100.64.1.1"].Status == "not-public" && excluded.IpDetails["127.0.0.1"].Status == "not-public" && handler.Bodies.Count == 1,
            "private, scoped, special-use, documentation and non-IP inputs never reach IPinfo");
        using var unconfigured = new IpInfoService(handler, Options.Create(new IpInfoOptions()), networks);
        var disabled = await unconfigured.EnrichAsync(Result("1.1.1.1", "205.127.85.203", "10.0.0.2"), default);
        var demo = await service.EnrichAsync(Result("1.1.1.1") with { IsDemo = true }, default);
        check(disabled.IpDetails["1.1.1.1"].Status == "not-configured" && demo.IpDetails.Count == 0 && handler.Bodies.Count == 1,
            "missing API credentials and sample investigations perform no external lookup");
        check(disabled.IpDetails["205.127.85.203"].Status == "internal" && disabled.IpDetails["10.0.0.2"].Status == "private",
            "local IP labels remain available without an IPinfo key");
        var adjacent = await unconfigured.EnrichAsync(Result("205.123.255.255", "205.125.0.0", "205.126.255.255", "205.128.0.0",
            "204.113.153.255", "204.113.156.0", "204.113.252.255", "204.113.254.0", "172.15.255.255", "172.32.0.0"), default);
        check(adjacent.IpDetails.Values.All(ip => ip.Status == "not-configured"), "addresses just outside internal and private CIDRs remain external");

        using var deniedHandler = new Stub(Json("provider body contains test-ipinfo-key", HttpStatusCode.Forbidden), Json(Answer("1.1.1.1")));
        using var deniedService = new IpInfoService(deniedHandler, Options.Create(new IpInfoOptions { ApiKey = "test-ipinfo-key" }), networks);
        var denied = await deniedService.EnrichAsync(Result("1.1.1.1"), default);
        check(denied.IpDetails["1.1.1.1"].Status == "unavailable" && denied.EnrichmentWarnings.Single().Contains("denied access") &&
            !JsonSerializer.Serialize(denied).Contains("test-ipinfo-key") && denied.Events.Count == 1 && denied.Warnings.Count == 0,
            "IPinfo access denial is separate from missing event evidence and never leaks response bodies or credentials");
        var recovered = await deniedService.EnrichAsync(Result("1.1.1.1"), default);
        check(recovered.IpDetails["1.1.1.1"].Status == "available" && deniedHandler.Bodies.Count == 2,
            "failed enrichments are not cached and can recover on a later search");
        using var partialHandler = new Stub(Json("""{"8.8.8.8":{"ip":"8.8.8.8","country_code":"US"},"1.1.1.1":{"ip":"8.8.4.4","asn":"wrong-address"}}"""));
        using var partialService = new IpInfoService(partialHandler, Options.Create(new IpInfoOptions { ApiKey = "test" }), networks);
        var partial = await partialService.EnrichAsync(Result("8.8.8.8", "1.1.1.1"), default);
        check(partial.IpDetails["8.8.8.8"].Country is null && partial.IpDetails["8.8.8.8"].Network is null &&
            partial.IpDetails["1.1.1.1"].Status == "unavailable" && partial.EnrichmentWarnings.Count == 1,
            "partial Lite fields stay unknown and mismatched response IPs are rejected");
        foreach (var (response, expected) in new[] { (Json("{}", HttpStatusCode.TooManyRequests), "rate limiting"),
            (Json("not JSON"), "unreadable"), (Json("[1,2]"), "unreadable"), (Json(new string('x', 1024 * 1024 + 1)), "size limit") })
        {
            using var failedHandler = new Stub(response);
            using var failedService = new IpInfoService(failedHandler, Options.Create(new IpInfoOptions { ApiKey = "test" }), networks);
            var failure = await failedService.EnrichAsync(Result("1.1.1.1"), default);
            check(failure.EnrichmentWarnings.Single().Contains(expected) && failedHandler.Bodies.Count == 1,
                "IPinfo " + expected + " failure is bounded and retains the investigation");
        }
        var cappedAddresses = Enumerable.Range(1, 101).Select(i => "8.8.0." + i).ToArray();
        using var cappedHandler = new Stub(Json(JsonSerializer.Serialize(cappedAddresses.Take(100).ToDictionary(ip => ip, ip => new { ip, country_code = "US" }))));
        using var cappedService = new IpInfoService(cappedHandler, Options.Create(new IpInfoOptions { ApiKey = "test" }), networks);
        var capped = await cappedService.EnrichAsync(Result(cappedAddresses), default);
        check(JsonDocument.Parse(cappedHandler.Bodies.Single()).RootElement.GetArrayLength() == 100 && capped.IpDetails["8.8.0.101"].Status == "limited" &&
            capped.EnrichmentWarnings.Count == 0, "IPinfo caps uncached lookups without a page warning and marks remaining addresses individually");
        using var timeoutHandler = new Stub { Timeout = true };
        using var timeoutService = new IpInfoService(timeoutHandler, Options.Create(new IpInfoOptions { ApiKey = "test" }), networks);
        var timedOut = await timeoutService.EnrichAsync(Result("8.8.8.8"), default);
        check(timedOut.EnrichmentWarnings.Single().Contains("timed out"), "IPinfo timeout does not discard retrieved event evidence");
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        try { await timeoutService.EnrichAsync(Result("8.8.8.8"), cancellation.Token); throw new Exception("Expected caller cancellation"); }
        catch (OperationCanceledException) { check(true, "caller cancellation is not converted to a provider warning"); }

        var settingsFolder = Path.Combine(Path.GetTempPath(), "bifrost-ipinfo-policy-" + Guid.NewGuid().ToString("N"));
        try
        {
            var settingsPath = Path.Combine(settingsFolder, "networks.json");
            var editable = new AuthenticationNetworks(settingsPath, AuthenticationNetworkChecks.Ranges);
            using var editingHandler = new Stub(Json(Answer("8.8.8.8")));
            using var editingService = new IpInfoService(editingHandler, Options.Create(new IpInfoOptions { ApiKey = "test" }), editable);
            await editingService.EnrichAsync(Result("8.8.8.8"), default);
            await editable.SaveAsync("8.8.8.0/24\n2001:4860::/32\n10.0.0.0/8", editable.Current.Version, default);
            var newlyInternal = await editingService.EnrichAsync(Result("8.8.8.8", "2001:4860:4860::8888", "10.0.0.2"), default);
            check(newlyInternal.IpDetails.Values.All(ip => ip.Status == "internal" && ip.LookedUpAt is null) && editingHandler.Bodies.Count == 1,
                "saved ranges override cached IPinfo data and support IPv6, with configured internal ranges taking precedence over private labels");
            await editable.SaveAsync(string.Join('\n', AuthenticationNetworkChecks.Ranges), editable.Current.Version, default);
            var removed = await editingService.EnrichAsync(Result("8.8.8.8", "10.0.0.2"), default);
            check(removed.IpDetails["8.8.8.8"].Status == "available" && removed.IpDetails["10.0.0.2"].Status == "private",
                "removed internal ranges return to external enrichment or private classification on the next search");
            NamedNetwork[] named = [new("8.8.0.0/16", "Internal parent", true), new("8.8.8.0/24", "External DNS", false),
                new("10.101.0.0/16", "District Office Network", true), new("10.0.0.0/24", "Private external peer", false),
                new("205.124.0.0/16", "District", true), new("205.124.110.0/24", "DMZ Network", true)];
            await editable.SaveAsync(named, editable.Current.Version, default);
            var labels = await editingService.EnrichAsync(Result("8.8.8.8", "10.0.0.2", "10.101.1.1", "::ffff:205.124.110.1"), default);
            check(labels.IpDetails["8.8.8.8"] is { Status: "available", NetworkLabel: "External DNS", MatchedCidr: "8.8.8.0/24", IsInternalNetwork: false } &&
                labels.IpDetails["10.101.1.1"] is { Status: "internal", NetworkLabel: "District Office Network" } &&
                labels.IpDetails["10.0.0.2"] is { Status: "private", NetworkLabel: "Private external peer" } &&
                labels.IpDetails["::ffff:205.124.110.1"].NetworkLabel == "DMZ Network" && editingHandler.Bodies.Count == 1,
                "custom names decorate cached public, internal and private IPs using the longest prefix without leaking private addresses");
            await editable.SaveAsync(named.Select(n => n.Cidr == "8.8.8.0/24" ? n with { Label = "Renamed DNS" } : n), editable.Current.Version, default);
            var renamed = await editingService.EnrichAsync(Result("8.8.8.8"), default);
            check(renamed.IpDetails["8.8.8.8"].NetworkLabel == "Renamed DNS" && editingHandler.Bodies.Count == 1 &&
                renamed.IpDetails["8.8.8.8"].LookedUpAt == labels.IpDetails["8.8.8.8"].LookedUpAt,
                "renaming a range updates cached IP context without consuming a provider lookup");
            using var externalHandler = new Stub(Json(Answer("8.8.8.8")));
            using var externalService = new IpInfoService(externalHandler, Options.Create(new IpInfoOptions { ApiKey = "test" }), editable);
            var external = await externalService.EnrichAsync(Result("8.8.8.8", "8.8.4.4", "10.0.0.2"), default);
            check(externalHandler.Bodies.Single() == "[\"8.8.8.8\"]" && external.IpDetails["8.8.4.4"].Status == "internal",
                "an external subnet exception receives provider enrichment while its internal parent and private peers stay local");
            File.WriteAllText(settingsPath, "invalid JSON");
            using var unavailableHandler = new Stub();
            using var unavailableService = new IpInfoService(unavailableHandler, Options.Create(new IpInfoOptions { ApiKey = "test" }),
                new AuthenticationNetworks(settingsPath, AuthenticationNetworkChecks.Ranges));
            var unavailable = await unavailableService.EnrichAsync(Result("205.127.85.203", "8.8.8.8", "10.0.0.2"), default);
            check(unavailableHandler.Bodies.Count == 0 && unavailable.EnrichmentWarnings.Single().Contains("internal network list") &&
                unavailable.IpDetails["205.127.85.203"].Status == "unavailable" && unavailable.IpDetails["10.0.0.2"].Status == "private",
                "an unreadable internal list skips external lookups instead of sending potentially internal addresses");
        }
        finally { if (Directory.Exists(settingsFolder)) Directory.Delete(settingsFolder, recursive: true); }
    }

    private sealed class Stub(params HttpResponseMessage[] responses) : HttpMessageHandler, IHttpClientFactory
    {
        private readonly Queue<HttpResponseMessage> queue = new(responses);
        public List<string> Bodies { get; } = [];
        public List<string> Urls { get; } = [];
        public List<string> Authorization { get; } = [];
        public bool Timeout { get; init; }
        public HttpClient CreateClient(string name) => new(this, false) { BaseAddress = new Uri("https://api.ipinfo.io/"), MaxResponseContentBufferSize = 1024 * 1024 };
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Timeout) throw new TaskCanceledException();
            Bodies.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            Urls.Add(request.RequestUri!.AbsoluteUri);
            Authorization.Add(request.Headers.Authorization!.ToString());
            if (queue.Count == 0) throw new Exception("Unexpected IPinfo request");
            return queue.Dequeue();
        }
    }
}
