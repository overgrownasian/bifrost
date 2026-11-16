using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Options;

internal static class AdditionalFeedChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        var directory = Path.Combine(Path.GetTempPath(), "bifrost-extra-feeds-" + Guid.NewGuid().ToString("N"));
        var policy = new AuthenticationNetworks(Path.Combine(directory, "networks.json"), []).Current;
        var now = DateTimeOffset.UtcNow;
        using var stub = new Stub();
        var settings = new IpReputationOptions { Spamhaus = false, BlocklistDe = false, X4BVpn = false, X4BDatacenter = false, TweetFeed = false };
        IpReputationService Service(string folder = "") => new(stub, Options.Create(settings), Path.Combine(directory, folder));
        InvestigationResult Result(string ip) => new("user", now.AddDays(-1), now, false,
            [new("event", now, "Original", "Evidence", "low", "source", false, "user", [ip], [], JsonSerializer.SerializeToElement(new { original = true }))], [], 1);
        var service = Service();
        await service.RefreshAsync(true, default);
        check(stub.Calls == 2 && service.Feeds.Count(f => f.Status != "Disabled") == 2 && service.Feeds.Where(f => f.Status != "Disabled").All(f => f.Status == "Current"),
            "enabled aggregate feeds download without credentials while disabled feeds stay inactive");
        check(service.Feeds.Single(f => f.Id == "ipsum") is { Entries: 1 } && service.Feeds.Single(f => f.Id == "firehol") is { Entries: 2 },
            "IPsum filters below level 3, deduplicates indicators and parses source dates; FireHOL accepts CIDRs and comments");
        check(service.Enrich(Result("8.8.8.8"), policy).IpReputations["8.8.8.8"].Matches.Count == 2 &&
            service.Enrich(Result("9.9.9.9"), policy).IpReputations["9.9.9.9"].Status == "not-listed" &&
            service.Enrich(Result("10.0.0.1"), policy).IpReputations["10.0.0.1"].Status == "not-public",
            "overlapping feed matches retain source attribution while low-corroboration and private addresses are not flagged");
        var beforeRestore = stub.Calls;
        check(Service().Enrich(Result("8.8.8.8"), policy).IpReputations["8.8.8.8"].Matches.Count == 2 && stub.Calls == beforeRestore,
            "aggregate feed copies survive restarts without another download");
        stub.Old = true;
        var old = Service("old"); await old.RefreshAsync(true, default);
        check(old.Feeds.Where(f => f.Id is "ipsum" or "firehol").All(f => f.Status == "Stale") &&
            old.Enrich(Result("1.1.1.1"), policy).IpReputations["1.1.1.1"].Status == "unknown", "old publisher dates remain stale after a fresh aggregate-feed download");
        stub.Old = false; stub.Invalid = true;
        var invalid = Service("invalid"); await invalid.RefreshAsync(true, default);
        check(invalid.Feeds.Where(f => f.Status != "Disabled").All(f => f.Status == "Unavailable") &&
            invalid.Enrich(Result("1.1.1.1"), policy).IpReputations["1.1.1.1"].Status == "unknown", "HTML responses cannot become empty Clear aggregate lists");
        foreach (var path in Directory.GetFiles(directory, "*.json"))
        {
            using var saved = JsonDocument.Parse(File.ReadAllText(path));
            File.WriteAllText(path, JsonSerializer.Serialize(new { Body = saved.RootElement.GetProperty("Body").GetString(), DownloadedAt = now.AddDays(-3), LastModified = (DateTimeOffset?)null }));
        }
        var retained = Service(); await retained.RefreshAsync(true, default);
        check(retained.Feeds.Where(f => f.Status != "Disabled").All(f => f.Error is not null) &&
            retained.Enrich(Result("8.8.8.8"), policy).IpReputations["8.8.8.8"].Matches is { Count: 2 } matches && matches.All(m => m.Stale),
            "failed updates preserve previous aggregate matches with stale warnings");
    }
    private sealed class Stub : HttpMessageHandler, IHttpClientFactory
    {
        public int Calls;
        public bool Old, Invalid;
        public HttpClient CreateClient(string name) => new(this, false) { MaxResponseContentBufferSize = IpReputationService.MaxBytes };
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (request.RequestUri!.Host != "raw.githubusercontent.com" || request.Headers.Authorization is not null) throw new Exception("Unexpected request destination or credentials");
            var now = DateTimeOffset.UtcNow.AddDays(Old ? -5 : 0);
            var body = request.RequestUri.AbsolutePath.EndsWith("ipsum.txt")
                ? "# IPsum Threat Intelligence Feed\n# Last update: " + now.ToString("ddd, dd MMM yyyy HH:mm:ss +0000", System.Globalization.CultureInfo.InvariantCulture) + "\n8.8.8.8\t3\n9.9.9.9\t2\n8.8.8.8\t5\n"
                : "# firehol_level1\n# Source File Date: " + now.ToString("ddd MMM d HH:mm:ss 'UTC' yyyy", System.Globalization.CultureInfo.InvariantCulture) + "\n8.8.8.0/24\n10.0.0.0/8\n";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Invalid ? "<html>error</html>" : body) });
        }
    }
}
