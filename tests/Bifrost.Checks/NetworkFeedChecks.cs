using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Options;

internal static class NetworkFeedChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        var directory = Path.Combine(Path.GetTempPath(), "bifrost-network-feeds-" + Guid.NewGuid().ToString("N"));
        var now = DateTimeOffset.UtcNow;
        var policy = new AuthenticationNetworks(Path.Combine(directory, "networks.json"), ["205.127.0.0/16"]).Current;
        using var stub = new Stub();
        var options = new IpReputationOptions { Spamhaus = false, BlocklistDe = false, Ipsum = false, Firehol = false };
        IpReputationService Service(string folder = "") => new(stub, Options.Create(options), Path.Combine(directory, folder));
        InvestigationResult Result(params string[] ips) => new("user", now.AddHours(-1), now, false,
            [new("event", now, "Original", "Evidence", "low", "source", false, "user", ips, [], JsonSerializer.SerializeToElement(new { original = true }))], [], 1);
        var service = Service(); await service.RefreshAsync(true, default);
        check(stub.Calls == 5 && service.Feeds.Count == 10 && service.Feeds.Count(f => f.Status == "Current") == 5,
            "X4B IPv4/IPv6 VPN/datacenter and TweetFeed add five independent checks to the ten-feed catalog");
        check(service.Feeds.Where(f => f.Id.StartsWith("x4b-")).All(f => f.PublishedAt is null && f.DownloadedAt is not null && f.Entries == 1) &&
            service.Feeds.Single(f => f.Id == "tweetfeed").PublishedAt == stub.Published,
            "X4B deduplicates CIDRs without inventing publication dates; TweetFeed preserves its update header over HTTP metadata");
        var original = Result("8.8.8.8", "8.8.8.255", "8.8.9.0", "8.9.0.0", "::ffff:8.8.8.8", "2001:4860:1::8", "2001:4860:1:ffff:ffff:ffff:ffff:ffff", "2001:4860:2::1", "2001:4861::1", "10.0.0.1");
        var enriched = service.Enrich(original, policy);
        var ips = enriched.IpReputations;
        check(ips["8.8.8.8"].Matches.Count == 3 && ips["8.8.8.255"].Matches.Count == 2 && ips["8.8.9.0"].Matches.Single().Source == "X4B Datacenter IPv4" && ips["8.9.0.0"].Status == "not-listed",
            "IPv4 CIDR boundaries preserve overlapping VPN/datacenter/TweetFeed matches without expanding subnets");
        check(ips["2001:4860:1::8"].Matches.Count == 3 && ips["2001:4860:1:ffff:ffff:ffff:ffff:ffff"].Matches.Count == 2 &&
            ips["2001:4860:2::1"].Matches.Single().Source == "X4B Datacenter IPv6" && ips["2001:4861::1"].Status == "not-listed" && ips["::ffff:8.8.8.8"].Matches.Count == 3,
            "IPv6 CIDR boundaries and mapped IPv4 aliases match the correct feed families");
        check(ips["10.0.0.1"].Status == "not-public" && ReferenceEquals(enriched.Events, original.Events) &&
            ips["8.8.8.8"].Matches.Where(m => m.Source.StartsWith("X4B")).All(m => m.Description.Contains("Infrastructure classification")),
            "infrastructure matches preserve original severity and private IP exclusions and describe their classification");
        var before = stub.Calls;
        check(Service().Enrich(Result("8.8.8.8"), policy).IpReputations["8.8.8.8"].Matches.Count == 3 && stub.Calls == before,
            "all five new source copies restore and match without additional network requests");
        await service.RefreshAsync(true, default);
        check(stub.Calls == before, "new feeds honor refresh cooldowns");
        void AgeCopies(TimeSpan age)
        {
            foreach (var path in Directory.GetFiles(directory, "*.json"))
            {
                using var saved = JsonDocument.Parse(File.ReadAllText(path));
                File.WriteAllText(path, JsonSerializer.Serialize(new { Body = saved.RootElement.GetProperty("Body").GetString(), DownloadedAt = now - age, LastModified = (DateTimeOffset?)null }));
            }
        }
        AgeCopies(TimeSpan.FromMinutes(10));
        await Service().RefreshAsync(false, default);
        check(stub.Calls == before, "background refresh does not redownload fresh X4B or TweetFeed copies");
        await Service().RefreshAsync(true, default);
        check(stub.Calls == before + 4, "manual refresh respects TweetFeed's minimum fifteen-minute polling interval");
        AgeCopies(TimeSpan.FromDays(3)); stub.Invalid = "<html>not a list</html>";
        var retained = Service(); await retained.RefreshAsync(true, default);
        check(retained.Feeds.Count(f => f.Status == "Stale" && f.Error is not null) == 5 &&
            retained.Enrich(Result("8.8.8.8"), policy).IpReputations["8.8.8.8"].Matches is { Count: 3 } stale && stale.All(m => m.Stale),
            "failed new-feed refreshes retain stale matches and report incomplete coverage");
        foreach (var invalid in new[] { "<html>error</html>", "0.0.0.0/0", "2001:4860::/0", "not-an-ip", "8.8.8.8/24" })
        {
            stub.Invalid = invalid;
            var bad = Service(Guid.NewGuid().ToString("N")); await bad.RefreshAsync(true, default);
            check(bad.Feeds.Where(f => f.Status != "Disabled").All(f => f.Status == "Unavailable"), "invalid CIDR/address feed rejected: " + invalid);
        }
        stub.Invalid = null; stub.WrongFamily = true;
        var family = Service("wrong-family"); await family.RefreshAsync(true, default);
        check(family.Feeds.Where(f => f.Id.StartsWith("x4b-")).All(f => f.Status == "Unavailable"), "wrong-family X4B feeds cannot misclassify IPv4 or IPv6");
        stub.WrongFamily = false; stub.EntryCount = "999999999999999999999";
        var overflow = Service("overflow"); await overflow.RefreshAsync(true, default);
        check(overflow.Feeds.Single(f => f.Id == "tweetfeed").Status == "Unavailable", "oversized TweetFeed entry counts fail validation without crashing refresh");
        stub.EntryCount = "3";
        var truncated = Service("truncated"); await truncated.RefreshAsync(true, default);
        check(truncated.Feeds.Single(f => f.Id == "tweetfeed").Status == "Unavailable", "TweetFeed advertised count detects a truncated response");
        stub.EntryCount = "2"; stub.Published = now.AddDays(-2);
        var old = Service("old-publisher"); await old.RefreshAsync(true, default);
        check(old.Feeds.Single(f => f.Id == "tweetfeed").Status == "Stale", "fresh downloads do not conceal an old TweetFeed publication");
        options.X4BVpn = options.X4BDatacenter = options.TweetFeed = false; before = stub.Calls;
        var disabled = Service(); await disabled.RefreshAsync(true, default);
        check(stub.Calls == before && disabled.Feeds.All(f => f.Status == "Disabled"), "new configuration switches disable downloads and cached matches");
    }
    private sealed class Stub : HttpMessageHandler, IHttpClientFactory
    {
        public int Calls;
        public string? Invalid;
        public bool WrongFamily;
        public string EntryCount = "2";
        public DateTimeOffset Published = DateTimeOffset.UtcNow.AddMinutes(-20);
        public HttpClient CreateClient(string name) => new(this, false) { MaxResponseContentBufferSize = IpReputationService.MaxBytes };
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            var uri = request.RequestUri!;
            if (uri.Scheme != "https" || request.Headers.Authorization is not null || uri.Query.Length > 0 ||
                uri.Host is not ("raw.githubusercontent.com" or "api.tweetfeed.live")) throw new Exception("Unexpected reputation request");
            var v4 = uri.AbsolutePath.EndsWith("ipv4.txt"); var vpn = uri.AbsolutePath.Contains("/vpn/");
            var body = uri.Host == "api.tweetfeed.live"
                ? "# TweetFeed blocklist - plain IP list\n# Entries: " + EntryCount + "\n# Updated: " + Published.ToString("O") + "\n8.8.8.8\n2001:4860:1::8\n"
                : WrongFamily ? (v4 ? "2001:4860::/32" : "8.8.0.0/16")
                : v4 ? (vpn ? "8.8.8.0/24\n8.8.8.0/24\n" : "8.8.0.0/16\n") : (vpn ? "2001:4860:1::/48\n" : "2001:4860::/32\n");
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Invalid ?? body) };
            if (uri.Host == "api.tweetfeed.live") response.Content.Headers.LastModified = DateTimeOffset.UtcNow;
            return Task.FromResult(response);
        }
    }
}
