using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Options;

internal static class PrivateRelayChecks
{
    private const string Csv = "172.224.226.0/27,GB,GB-EN,London,\n172.224.226.0/31,GB,GB-EN,London,\n172.224.226.0/31,GB,GB-EN,London,\n2a04:4e41:1::/48,US,US-UT,Salt Lake City,\n2a04:4e41:1:abcd::/64,US,US-UT,Salt Lake City,\n";
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private sealed class Stub : HttpMessageHandler, IHttpClientFactory
    {
        public string Body = Csv;
        public int Calls;
        public HttpClient CreateClient(string name) => new(this, false) { MaxResponseContentBufferSize = ApplePrivateRelayService.MaxBytes };
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (request.Method != HttpMethod.Get || request.RequestUri!.AbsoluteUri != ApplePrivateRelayService.FeedUrl || request.Headers.Authorization is not null)
                throw new Exception("Unexpected Private Relay request");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Body) });
        }
    }
    public static async Task Run(Action<bool, string> check)
    {
        var clock = new Clock();
        var folder = Path.Combine(Path.GetTempPath(), "bifrost-relay-" + Guid.NewGuid().ToString("N"));
        using var stub = new Stub();
        ApplePrivateRelayService Service(bool enabled = true, string suffix = "") => new(stub, Options.Create(new ApplePrivateRelayOptions { Enabled = enabled }), Path.Combine(folder, suffix), clock);
        InvestigationResult Result(params string[] ips) => new("account", clock.Now.AddHours(-1), clock.Now, false,
            [new("event-1", clock.Now, "Original", "Original evidence", "high", "firewall", false, "account", ips, [], JsonSerializer.SerializeToElement(new { original = true }))], [], 1);
        var service = Service();
        var original = Result("172.224.226.0", "172.224.226.1", "172.224.226.31", "172.224.226.32", "::ffff:172.224.226.1",
            "2a04:4e41:1:abcd::1", "2A04:4E41:1:ABCD:FFFF:FFFF:FFFF:FFFF", "2a04:4e41:1:abce::1", "2a04:4e41:2::1", "10.0.0.1");
        check(service.Feed.Status == "Unavailable" && service.Enrich(original).IpDetails.Count == 0, "unavailable Apple ranges produce no invented relay labels");
        await service.RefreshAsync(false, default);
        var enriched = service.Enrich(original);
        check(service.Feed is { Status: "Current", Ranges: 4 } && stub.Calls == 1, "Apple CSV imports deduplicated IPv4 and IPv6 ranges from the fixed public feed without credentials");
        check(enriched.IpDetails["172.224.226.0"].PrivateRelay!.Cidr == "172.224.226.0/31" && enriched.IpDetails["172.224.226.31"].PrivateRelay!.Cidr == "172.224.226.0/27" &&
            !enriched.IpDetails.ContainsKey("172.224.226.32") && enriched.IpDetails["::ffff:172.224.226.1"].PrivateRelay!.Cidr == "172.224.226.0/31",
            "relay matching respects IPv4 boundaries, longest prefixes and IPv4-mapped aliases");
        check(enriched.IpDetails["2a04:4e41:1:abcd::1"].PrivateRelay!.Cidr.EndsWith("/64") &&
            enriched.IpDetails["2A04:4E41:1:ABCD:FFFF:FFFF:FFFF:FFFF"].PrivateRelay!.Cidr.EndsWith("/64") &&
            enriched.IpDetails["2a04:4e41:1:abce::1"].PrivateRelay!.Cidr.EndsWith("/48") && !enriched.IpDetails.ContainsKey("2a04:4e41:2::1") && !enriched.IpDetails.ContainsKey("10.0.0.1"),
            "IPv6 prefix matching handles host bits, mixed case, overlap and adjacent networks while excluding private addresses");
        var named = original with { IpDetails = new Dictionary<string, IpInformation> { ["172.224.226.1"] = new("172.224.226.1", "internal", NetworkLabel: "Custom network", IsInternalNetwork: true) },
            ReputationFeeds = [new("example", "Existing blocklist", "https://example.test", "https://example.test", "", "Current", 1, clock.Now, clock.Now, clock.Now, null, null)] };
        var context = service.Enrich(named);
        check(context.IpDetails["172.224.226.1"] is { NetworkLabel: "Custom network", IsInternalNetwork: true, PrivateRelay: not null } &&
            ReferenceEquals(context.Events, original.Events) && context.Events[0].Severity == "high" && context.ReputationFeeds.Count == 1 && context.IpReputations.Count == 0,
            "relay identification preserves custom network names, original evidence, severity and threat-list counts");
        check(service.Enrich(original with { Events = [] }, "172.224.226.1").IpDetails.Count == 1 && service.Enrich(original with { IsDemo = true }).IpDetails.Count == 0,
            "direct IP investigations label relay addresses even with no events, while demo evidence is not classified");
        var restored = Service(); await restored.RefreshAsync(false, default);
        check(restored.Enrich(original).IpDetails.Count == enriched.IpDetails.Count && stub.Calls == 1, "Apple range cache survives restart without another download");
        clock.Now += TimeSpan.FromHours(23); await restored.RefreshAsync(false, default);
        check(stub.Calls == 1, "scheduled Apple refreshes reuse the current daily copy");
        clock.Now += TimeSpan.FromHours(26); stub.Body = "<html>provider unavailable</html>";
        await restored.RefreshAsync(false, default);
        check(restored.Feed is { Status: "Stale", Error: not null } && restored.Enrich(original).IpDetails.Values.All(info => info.PrivateRelay!.Stale),
            "failed Apple refreshes preserve usable labels but explicitly mark old feed matches stale");
        clock.Now += TimeSpan.FromMinutes(6); stub.Body = "172.224.227.0/24,US,US-UT,Example,\n";
        await restored.RefreshAsync(true, default);
        check(restored.Feed.Status == "Current" && restored.Enrich(enriched).IpDetails.Values.All(info => info.PrivateRelay is null),
            "fresh feeds remove old relay labels when cached investigations are reopened");
        var disabled = Service(false); var priorCalls = stub.Calls;
        await disabled.RefreshAsync(true, default);
        check(disabled.Feed.Status == "Disabled" && stub.Calls == priorCalls && disabled.Enrich(enriched).IpDetails.Values.All(info => info.PrivateRelay is null),
            "disabled relay identification never downloads or exposes saved matches");
        stub.Body = "2a04:4e41:800::/48,IL,,,\n";
        var similarPrefix = Service(suffix: "ipv6-groups"); await similarPrefix.RefreshAsync(false, default);
        var similarAddresses = similarPrefix.Enrich(Result("2a04:4e41:80:67a2::b7aa:67a2", "2a04:4e41:800:67a2::b7aa:67a2"));
        check(!similarAddresses.IpDetails.ContainsKey("2a04:4e41:80:67a2::b7aa:67a2") &&
            similarAddresses.IpDetails["2a04:4e41:800:67a2::b7aa:67a2"].PrivateRelay!.Cidr == "2a04:4e41:800::/48",
            "IPv6 CIDR matching distinguishes the reported 0080 group from the listed 0800 group");
        foreach (var invalid in new[] { "", "0.0.0.0/0,US,,,", "10.0.0.0/8,US,,,", "172.224.226.1/27,US,,,", "bad,US,,," })
        {
            stub.Body = invalid;
            var bad = Service(suffix: Guid.NewGuid().ToString("N")); await bad.RefreshAsync(true, default);
            check(bad.Feed.Status == "Unavailable", "invalid, empty or overly broad Apple ranges cannot create relay labels");
        }
    }
}
