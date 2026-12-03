using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

internal static class IpFeedControlChecks
{
    private sealed class Downloads : HttpMessageHandler, IHttpClientFactory
    {
        public List<string> Urls { get; } = [];
        public TaskCompletionSource? Entered, Continue;
        public HttpClient CreateClient(string name) => new(this, false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Urls.Add(request.RequestUri!.AbsoluteUri);
            Entered?.TrySetResult(); if (Continue is not null) await Continue.Task.WaitAsync(ct);
            var body = request.RequestUri.AbsoluteUri == ApplePrivateRelayService.FeedUrl ? "8.8.8.0/24,US,US-UT,Salt Lake City,\n" :
                JsonSerializer.Serialize(new { cidr = request.RequestUri.AbsolutePath.Contains("v6") ? "2001:4860::/32" : "8.8.8.0/24", sblid = "synthetic" }) + "\n" +
                JsonSerializer.Serialize(new { type = "metadata", timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), records = 1, copyright = "Synthetic feed" });
            return new(HttpStatusCode.OK) { Content = new StringContent(body) };
        }
    }
    private static InvestigationResult Evidence() => new("alex", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow, false,
        [new("one", DateTimeOffset.UtcNow, "Synthetic", "Synthetic", "low", "test", false, "alex", ["8.8.8.8"], [], JsonSerializer.SerializeToElement(new { synthetic = true }))], [], 1);
    private static IpReputationOptions Defaults() => new() { BlocklistDe = false, Ipsum = false, Firehol = false, X4BVpn = false, X4BDatacenter = false, TweetFeed = false };
    public static async Task Run(Action<bool, string> check)
    {
        var folder = Path.Combine(Path.GetTempPath(), "bifrost-feed-control-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, "settings.json"); var settings = new IpFeedSettings(path);
        using var downloads = new Downloads();
        var local = new ManagedIpBlocklist(Path.Combine(folder, "managed")); local.Add("8.8.8.8", "Synthetic note");
        var policy = new AuthenticationNetworks(Path.Combine(folder, "networks.json"), []).Current;
        IpReputationService Service(IpFeedSettings prefs) => new(downloads, Options.Create(Defaults()), Path.Combine(folder, "feeds"), local, prefs);
        var service = Service(settings);
        await service.RefreshSourceAsync("spamhaus-v4", default);
        check(downloads.Urls.Count == 1 && downloads.Urls[0].Contains("drop_v4") && service.Feeds.First(f => f.Id == "spamhaus-v6").DownloadedAt is null,
            "per-source refresh downloads only the requested list, including independent IPv4 and IPv6 sources");
        var before = service.Enrich(Evidence(), policy);
        check(before.IpReputations["8.8.8.8"].Matches.Count == 2, "enabled public and managed sources both participate in reputation");
        await service.SetEnabledAsync("spamhaus-v4", false, default);
        var after = service.Enrich(before, policy);
        check(after.IpReputations["8.8.8.8"].Matches.All(m => m.Source == "Bifrost IP blocklist") && !after.ReputationFeeds.Any(f => f.Id == "spamhaus-v4") && ReferenceEquals(before.Events, after.Events),
            "disabling a list removes its matches and checked-list count from cached evidence without refetching logs");
        var message = await service.RefreshSourceAsync("spamhaus-v4", default);
        check(downloads.Urls.Count == 1 && message.Contains("disabled"), "manual refresh cannot download a disabled list");
        await service.RefreshAsync(false, default);
        check(downloads.Urls.Count == 2 && downloads.Urls[1].Contains("drop_v6"), "scheduled refresh skips the disabled source while its enabled sibling still refreshes");
        var restored = Service(new IpFeedSettings(path));
        check(restored.Feeds.Single(f => f.Id == "spamhaus-v4").Status == "Disabled", "per-source choices survive service and settings restarts");
        await restored.SetEnabledAsync("spamhaus-v4", true, default);
        check(restored.Enrich(Evidence(), policy).IpReputations["8.8.8.8"].Matches.Count == 2 && downloads.Urls.Count == 2,
            "re-enabling reuses the retained validated copy without downloading other lists");
        check((await restored.RefreshSourceAsync("spamhaus-v4", default)).Contains("recently", StringComparison.OrdinalIgnoreCase) && downloads.Urls.Count == 2,
            "re-enabling a list does not bypass its manual refresh cooldown");
        await restored.SetEnabledAsync("bifrost-managed", false, default);
        check(restored.Feeds.Single(f => f.Id == "bifrost-managed") is { Enabled: false, CanRefresh: false } &&
            !restored.Enrich(before, policy).IpReputations["8.8.8.8"].Matches.Any(m => m.Source == "Bifrost IP blocklist") && local.Read().Addresses.Contains("8.8.8.8"),
            "the local-list switch affects reputation only, retaining EDL entries and providing no download action");
        var apple = new ApplePrivateRelayService(downloads, Options.Create(new ApplePrivateRelayOptions()), Path.Combine(folder, "apple"), TimeProvider.System, settings);
        await apple.RefreshSourceAsync(default); var withRelay = apple.Enrich(Evidence()); var count = downloads.Urls.Count;
        await apple.SetEnabledAsync(false, default); await apple.RefreshAsync(false, default); await apple.RefreshSourceAsync(default);
        check(withRelay.IpDetails["8.8.8.8"].PrivateRelay is not null && apple.Enrich(withRelay).IpDetails.Values.All(ip => ip.PrivateRelay is null) && downloads.Urls.Count == count,
            "disabling Apple's feed stops both refresh paths and clears relay labels from restored investigations");
        check(new ApplePrivateRelayService(downloads, Options.Create(new ApplePrivateRelayOptions()), Path.Combine(folder, "apple"), TimeProvider.System, new IpFeedSettings(path)).Feed.Status == "Disabled",
            "Apple's selection is saved with the other IP source choices");
        try { await restored.RefreshSourceAsync("https://untrusted.example/list", default); check(false, "expected unknown source rejection"); }
        catch (ArgumentException) { check(downloads.Urls.Count == count, "source IDs are allowlisted; forms cannot supply an arbitrary download URL"); }
        var locked = new IpReputationService(downloads, Options.Create(new IpReputationOptions { Enabled = false }), Path.Combine(folder, "feeds"), null, settings);
        try { await locked.SetEnabledAsync("spamhaus-v4", true, default); check(false, "expected server switch enforcement"); }
        catch (InvalidOperationException) { check(!locked.Feeds[0].CanToggle, "server-wide source disablement cannot be bypassed by a UI toggle"); }
        await Task.WhenAll(settings.SetEnabledAsync("spamhaus-v4", false, default), settings.SetEnabledAsync("spamhaus-v6", false, default));
        var concurrent = new IpFeedSettings(path);
        check(!concurrent.Enabled("spamhaus-v4") && !concurrent.Enabled("spamhaus-v6"), "concurrent edits of different source switches merge without losing changes");
        var blocked = Path.Combine(folder, "not-a-directory"); File.WriteAllText(blocked, "fixture");
        var failedSave = new IpFeedSettings(Path.Combine(blocked, "settings.json"));
        try { await failedSave.SetEnabledAsync("spamhaus-v4", false, default); check(false, "expected storage failure"); }
        catch (IOException) { check(failedSave.Enabled("spamhaus-v4"), "failed setting persistence leaves the active source selection unchanged"); }
        File.WriteAllText(path, "malformed"); var damaged = new IpFeedSettings(path);
        check(damaged.Error is not null && !damaged.Enabled("spamhaus-v4"), "damaged source preferences pause feeds instead of silently enabling them");
        using var inflight = new Downloads { Entered = new(), Continue = new() };
        var racing = new IpReputationService(inflight, Options.Create(Defaults()), Path.Combine(folder, "inflight"));
        var refresh = racing.RefreshSourceAsync("spamhaus-v4", default); await inflight.Entered.Task;
        await racing.SetEnabledAsync("spamhaus-v4", false, default); inflight.Continue.SetResult(); await refresh;
        check(racing.Feeds[0].DownloadedAt is null && !racing.Enrich(Evidence(), policy).IpReputations["8.8.8.8"].Matches.Any(),
            "turning a source off during download discards the result instead of publishing it");
        await racing.SetEnabledAsync("spamhaus-v4", true, default); await racing.RefreshSourceAsync("spamhaus-v4", default);
        check(inflight.Urls.Count == 1, "discarded in-flight downloads still count toward the refresh cooldown");
    }
    public static async Task Routes(HttpClient web, IServiceProvider services, string cookie, string csrf, Action<bool, string> check)
    {
        async Task<HttpResponseMessage> Post(string handler, string id, string? enabled = null, bool token = true)
        {
            var fields = new Dictionary<string, string> { ["SourceId"] = id };
            if (enabled is not null) fields["SourceEnabled"] = enabled;
            if (token) fields["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf);
            using var request = new HttpRequestMessage(HttpMethod.Post, "/Settings?handler=" + handler) { Content = new FormUrlEncodedContent(fields) };
            request.Headers.Add("Cookie", cookie); return await web.SendAsync(request);
        }
        check((await web.PostAsync("/Settings?handler=ToggleReputationSource", new FormUrlEncodedContent([]))).StatusCode == HttpStatusCode.Redirect,
            "source switches require administrator authentication");
        check((await Post("ToggleReputationSource", "bifrost-managed", "false", false)).StatusCode == HttpStatusCode.BadRequest &&
            (await Post("RefreshReputationSource", "spamhaus-v4", token: false)).StatusCode == HttpStatusCode.BadRequest, "both source actions enforce antiforgery");
        check((await Post("ToggleReputationSource", "bifrost-managed")).StatusCode == HttpStatusCode.BadRequest &&
            (await Post("ToggleReputationSource", "bifrost-managed", "not-a-bool")).StatusCode == HttpStatusCode.BadRequest, "missing or malformed switch values cannot disable a source");
        check((await Post("ToggleReputationSource", "not-a-source", "false")).StatusCode == HttpStatusCode.BadRequest &&
            (await Post("RefreshReputationSource", "../../unknown")).StatusCode == HttpStatusCode.BadRequest, "unknown source IDs are rejected by both handlers");
        var reputation = services.GetRequiredService<IpReputationService>();
        check((await Post("ToggleReputationSource", "bifrost-managed", "false")).StatusCode == HttpStatusCode.Redirect && !reputation.Feeds.Single(f => f.Id == "bifrost-managed").Enabled,
            "an authorized source toggle persists and applies to the active service");
        check((await Post("ToggleReputationSource", "bifrost-managed", "true")).StatusCode == HttpStatusCode.Redirect && reputation.Feeds.Single(f => f.Id == "bifrost-managed").Enabled,
            "an authorized administrator can re-enable the source");
        check((await Post("RefreshReputationSource", "spamhaus-v4")).StatusCode == HttpStatusCode.Redirect, "single-source refresh handles server-disabled sources without making a network request");
    }
}
