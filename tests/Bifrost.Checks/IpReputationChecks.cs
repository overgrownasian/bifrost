using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Options;

internal static class IpReputationChecks
{
    private static IpReputationOptions LegacyOptions() => new() { Ipsum = false, Firehol = false, X4BVpn = false, X4BDatacenter = false, TweetFeed = false };
    private static InvestigationResult Result(params string[] ips) => new("alex@example.com", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow,
        false, [new("one", DateTimeOffset.UtcNow, "Original title", "Original evidence", "low", "endpoint_data", false, "alex@example.com", ips, [], JsonSerializer.SerializeToElement(new { original = true }))], [], 1);
    private static string Drop(string cidr, DateTimeOffset published, bool duplicate = false) => string.Concat(Enumerable.Repeat(JsonSerializer.Serialize(new { cidr, sblid = "SBL123" }) + "\n", duplicate ? 2 : 1)) +
        JsonSerializer.Serialize(new { type = "metadata", timestamp = published.ToUnixTimeSeconds(), records = duplicate ? 2 : 1, copyright = "(c) The Spamhaus Project" });
    public static async Task Run(Action<bool, string> check)
    {
        var directory = Path.Combine(Path.GetTempPath(), "bifrost-reputation-check-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var networks = new AuthenticationNetworks(Path.Combine(directory, "networks.json"), ["205.127.0.0/16"]);
        using var stub = new Stub(request => request.RequestUri!.AbsolutePath.Contains("drop_v4") ? Drop("8.8.8.0/24", DateTimeOffset.UtcNow, duplicate: true) :
            request.RequestUri.AbsolutePath.Contains("drop_v6") ? Drop("2001:4860::/32", DateTimeOffset.UtcNow) : "8.8.8.8\n9.9.9.9\n2002:9f41:8ff9::9f41:8ff9\n");
        var service = new IpReputationService(stub, Options.Create(LegacyOptions()), directory);
        check(service.Enrich(Result("8.8.8.8"), networks.Current).IpReputations["8.8.8.8"].Status == "unknown", "unavailable lists never imply a clean reputation");
        await service.RefreshAsync(true, default);
        var original = Result("8.8.8.8", "8.8.8.255", "8.8.9.0", "::ffff:8.8.8.8", "2001:4860:4860::8888", "10.0.0.1", "205.127.85.8");
        var enriched = service.Enrich(original, networks.Current);
        var managed = new ManagedIpBlocklist(Path.Combine(directory, "managed"));
        managed.Add("8.8.8.8", "Private investigation note");
        var combined = new IpReputationService(stub, Options.Create(LegacyOptions()), directory, managed).Enrich(original, networks.Current);
        check(combined.IpReputations["8.8.8.8"].Matches.Count == 3 && combined.ReputationFeeds.Count == 4 &&
            combined.IpReputations["8.8.8.8"].Matches.Any(match => match.Source == "Bifrost IP blocklist") &&
            !JsonSerializer.Serialize(combined).Contains("Private investigation note"), "managed reputation participates alongside all external matches without leaking private notes");
        check(service.Feeds.Where(feed => feed.Status != "Disabled").All(feed => feed.Status == "Current") && stub.Count == 3 &&
            service.Feeds.First().Attribution == "(c) The Spamhaus Project" && service.Feeds.First().Entries == 1,
            "validated lists allow duplicate source rows and special-use entries while deduplicating indicators and retaining dates and attribution");
        check(enriched.IpReputations["8.8.8.8"].Matches.Count == 2 && enriched.IpReputations["8.8.8.255"].Matches.Single().Indicator == "8.8.8.0/24" &&
            enriched.IpReputations["8.8.9.0"].Status == "not-listed" && enriched.IpReputations["2001:4860:4860::8888"].Matches.Count == 1 &&
            enriched.IpReputations["::ffff:8.8.8.8"].Matches.Count == 2, "local reputation matches exact IPs, CIDR boundaries, IPv6 and mapped IPv4 aliases with all sources");
        check(enriched.IpReputations["10.0.0.1"].Status == "not-public" && !enriched.IpReputations["205.127.85.8"].CanCheckAbuseIpDb &&
            ReferenceEquals(original.Events, enriched.Events) && original.Events[0].Severity == "low", "local checks preserve original evidence and prevent external checks for private and expected addresses");
        check(service.Enrich(original with { Events = [] }, networks.Current, "8.8.8.8").IpReputations["8.8.8.8"].Matches.Count == 2 &&
            service.Enrich(original with { IsDemo = true }, networks.Current).IpReputations.Count == 0, "IP investigations support reputation without event matches and demo data is not enriched");
        await service.RefreshAsync(true, default);
        check(stub.Count == 3, "manual refresh cooldown prevents repeatedly downloading the same lists");
        var restored = new IpReputationService(stub, Options.Create(LegacyOptions()), directory);
        check(restored.Enrich(Result("8.8.8.8"), networks.Current).IpReputations["8.8.8.8"].Matches.Count == 2 && stub.Count == 3,
            "saved source copies are restored without a network request");
        foreach (var path in Directory.GetFiles(directory, "*.json").Where(path => !path.EndsWith("networks.json")))
        {
            using var saved = JsonDocument.Parse(File.ReadAllText(path));
            File.WriteAllText(path, JsonSerializer.Serialize(new { Body = saved.RootElement.GetProperty("Body").GetString(),
                DownloadedAt = DateTimeOffset.UtcNow.AddDays(-4), LastModified = DateTimeOffset.UtcNow.AddDays(-4) }));
        }
        var old = new IpReputationService(stub, Options.Create(LegacyOptions()), directory);
        check(old.Feeds.Where(feed => feed.Status != "Disabled").All(feed => feed.Status == "Stale") && old.Enrich(Result("8.8.9.0"), networks.Current).IpReputations["8.8.9.0"].Status == "unknown",
            "old successful downloads become stale and suppress a misleading no-match verdict");
        stub.Body = _ => "<html>unavailable</html>";
        await old.RefreshAsync(true, default);
        check(old.Feeds.Where(feed => feed.Status != "Disabled").All(feed => feed.Error is not null) && old.Enrich(Result("8.8.8.8"), networks.Current).IpReputations["8.8.8.8"].Matches.Count == 2,
            "invalid downloads retain last-known lists and their stale match labels");
        var malformedDirectory = Path.Combine(directory, "invalid");
        stub.Body = _ => "{\"type\":\"metadata\"}";
        var malformed = new IpReputationService(stub, Options.Create(LegacyOptions()), malformedDirectory);
        await malformed.RefreshAsync(true, default);
        check(malformed.Feeds.Where(feed => feed.Status != "Disabled").All(feed => feed.Status == "Unavailable" && feed.Error is not null), "missing schema fields and non-IP feed rows fail closed without crashing refresh");
        stub.Body = request => request.RequestUri!.AbsolutePath.Contains("drop_v4") ? Drop("8.8.8.0/24", DateTimeOffset.UtcNow.AddDays(-4)) :
            request.RequestUri.AbsolutePath.Contains("drop_v6") ? Drop("2001:4860::/32", DateTimeOffset.UtcNow.AddDays(-4)) : "9.9.9.9";
        var oldPublisher = new IpReputationService(stub, Options.Create(LegacyOptions()), Path.Combine(directory, "old-source"));
        await oldPublisher.RefreshAsync(true, default);
        check(oldPublisher.Feeds.Take(2).All(feed => feed.Status == "Stale"), "a new download cannot make an old publisher timestamp fresh");
        stub.Body = _ => new string('x', IpReputationService.MaxBytes + 1);
        var oversized = new IpReputationService(stub, Options.Create(new IpReputationOptions { BlocklistDe = false }), Path.Combine(directory, "oversized"));
        await oversized.RefreshAsync(true, default);
        check(oversized.Feeds.Take(2).All(feed => feed.Status == "Unavailable"), "feed response size bounds reject oversized downloads");
        var disabled = new IpReputationService(stub, Options.Create(new IpReputationOptions { Enabled = false }), directory);
        var beforeDisabled = stub.Count;
        await disabled.RefreshAsync(true, default);
        check(stub.Count == beforeDisabled && disabled.Enrich(Result("8.8.8.8"), networks.Current).IpReputations["8.8.8.8"].Status == "disabled", "disabled sources never download or expose saved matches");

        using var api = new Stub(request => JsonSerializer.Serialize(new { data = new { ipAddress = "8.8.8.8", abuseConfidenceScore = 23, totalReports = 5,
            numDistinctUsers = 2, isp = "Example ISP", usageType = "Hosting", domain = "example.test", countryCode = "US", isTor = false, lastReportedAt = DateTimeOffset.UtcNow.AddDays(-1) } }));
        using var abuse = new AbuseIpDbService(api, Options.Create(new AbuseIpDbOptions { ApiKey = "test-only-key" }), networks);
        var checkedIp = await abuse.CheckAsync("8.8.8.8", default);
        var cached = await abuse.CheckAsync("::ffff:8.8.8.8", default);
        check(checkedIp.Status == "available" && checkedIp.ConfidenceScore == 23 && cached.Cached && cached.CheckedAt == checkedIp.CheckedAt && api.Count == 1 &&
            api.LastUrl == "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90" && api.LastKey == "test-only-key",
            "AbuseIPDB uses the check endpoint with header authentication and caches canonical IP details");
        foreach (var ip in new[] { "10.0.0.1", "::1", "203.0.113.1", "205.127.85.8", "https://evil.example/" }) await abuse.CheckAsync(ip, default);
        check(api.Count == 1, "private, reserved, internal and invalid inputs never reach AbuseIPDB");
        api.Body = _ => "{\"data\":{\"ipAddress\":\"8.8.4.4\",\"abuseConfidenceScore\":100}}";
        check((await abuse.CheckAsync("1.1.1.1", default)).Status == "unavailable", "provider results for a different IP cannot be attached to the requested IP");
        api.Code = HttpStatusCode.TooManyRequests;
        check((await abuse.CheckAsync("9.9.9.9", default)).Status == "rate-limited", "AbuseIPDB quota errors are not represented as zero reports");
        var afterRateLimit = api.Count;
        await abuse.CheckAsync("4.4.4.4", default);
        check(api.Count == afterRateLimit && (await abuse.CheckAsync("8.8.8.8", default)).Cached, "provider rate-limit cooldown applies globally while cached results remain usable");
        await networks.SaveAsync("205.127.0.0/16\n8.8.8.0/24", networks.Current.Version, default);
        check((await abuse.CheckAsync("8.8.8.8", default)).Status == "internal", "newly internal addresses are reclassified before returning cached AbuseIPDB details");
        await networks.SaveAsync(new NamedNetwork[] { new("8.8.0.0/16", "Internal", true), new("8.8.8.0/24", "External DNS", false),
            new("10.101.0.0/16", "District Office Network", false) }, networks.Current.Version, default);
        var named = service.Enrich(Result("8.8.8.8", "8.8.4.4", "10.101.1.1"), networks.Current);
        check(named.IpReputations["8.8.8.8"] is { NetworkLabel: "External DNS", MatchedCidr: "8.8.8.0/24", IsInternalNetwork: false, CanCheckAbuseIpDb: true } &&
            !named.IpReputations["8.8.4.4"].CanCheckAbuseIpDb && named.IpReputations["10.101.1.1"] is { NetworkLabel: "District Office Network", CanCheckAbuseIpDb: false } &&
            (await abuse.CheckAsync("8.8.8.8", default)).Cached && (await abuse.CheckAsync("8.8.4.4", default)).Status == "internal",
            "local reputation and AbuseIPDB honor named external exceptions while private ranges remain ineligible");
        check(LocalEnvironment.Parse("ABUSEIPDB_API=first")["AbuseIpDb:ApiKey"] == "first" &&
            LocalEnvironment.Parse("ABUSEIPDB_API_KEY=second")["AbuseIpDb:ApiKey"] == "second", "both documented AbuseIPDB environment variable names bind without exposing credentials");
    }

    private sealed class Stub(Func<HttpRequestMessage, string> body) : HttpMessageHandler, IHttpClientFactory
    {
        public Func<HttpRequestMessage, string> Body = body;
        public int Count;
        public string? LastKey, LastUrl;
        public HttpStatusCode Code = HttpStatusCode.OK;
        public HttpClient CreateClient(string name) => new(this, false) { BaseAddress = new("https://api.abuseipdb.com/api/v2/"), MaxResponseContentBufferSize = IpReputationService.MaxBytes };
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Count++; LastUrl = request.RequestUri!.AbsoluteUri;
            LastKey = request.Headers.TryGetValues("Key", out var keys) ? keys.Single() : null;
            var response = new HttpResponseMessage(Code) { Content = new StringContent(Body(request)) };
            response.Content.Headers.LastModified = DateTimeOffset.UtcNow;
            return Task.FromResult(response);
        }
    }
}
