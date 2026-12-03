using System.Net;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

internal static class CustomIpSourceChecks
{
    private sealed class Clock : TimeProvider { public DateTimeOffset Now = DateTimeOffset.UtcNow.AddDays(-2); public override DateTimeOffset GetUtcNow() => Now; }
    private sealed class Downloads : HttpMessageHandler, IHttpClientFactory
    {
        public string Body = "# synthetic EDL\n8.8.8.0/24 subnet note\n9.9.9.1-9.9.9.5 range note\n2001:4860::1-2001:4860::3\n1.1.1.1\n1.1.1.1 duplicate\n";
        public int Calls; public HttpStatusCode Status = HttpStatusCode.OK; public Uri? Redirect;
        public TaskCompletionSource? Entered, Continue;
        public HttpClient CreateClient(string name) => new(this, false) { MaxResponseContentBufferSize = IpReputationService.MaxBytes };
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++; Entered?.TrySetResult(); if (Continue is not null) await Continue.Task.WaitAsync(ct);
            var response = new HttpResponseMessage(Status) { Content = new StringContent(Body) }; response.Headers.Location = Redirect; return response;
        }
    }
    private static InvestigationResult Evidence(params string[] ips) => new("alex", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow, false,
        [new("one", DateTimeOffset.UtcNow, "Synthetic", "Synthetic", "low", "test", false, "alex", ips, [], JsonSerializer.SerializeToElement(new { synthetic = true }))], [], 1);
    private static bool Reject(Action action) { try { action(); return false; } catch (SettingsException) { return true; } }
    public static async Task Run(Action<bool, string> check)
    {
        var folder = Path.Combine(Path.GetTempPath(), "bifrost-custom-edl-" + Guid.NewGuid().ToString("N"));
        var store = new SecureSettings(Path.Combine(folder, "settings"), new EphemeralDataProtectionProvider());
        var sources = new CustomIpSources(store);
        var source = sources.Save(null, "Partner watchlist", "http://10.1.2.3/feed.txt?token=synthetic-private-token", 5, -1, "Test admin");
        check(new CustomIpSources(store).Current.Sources.Single() == source && !Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(folder, "settings", "settings.db"))).Contains("synthetic-private-token"), "custom EDL URLs, names and intervals persist encrypted");
        check(Reject(() => sources.Save(source.Id, source.Name, source.Url, 60, -1, "Test")) && Reject(() => sources.Save(null, source.Name, source.Url, 60, sources.Current.Revision, "Test")), "custom source revisions reject stale writes and duplicate names");
        foreach (var url in new[] { "file:///etc/passwd", "ftp://example.org/list", "https://user:pass@example.org/list", "http://127.0.0.1/list", "http://[::1]/", "http://169.254.169.254/", "http://168.63.129.16/", "http://[fd00:ec2::254]/", "http://100.100.100.200/", "https://example.org/list#fragment" })
            check(Reject(() => EdlHttp.ValidateUrl(url)), "unsupported custom EDL URL is rejected: " + url.Split('?')[0]);
        check(EdlHttp.ValidateUrl("http://feed-server/list").Scheme == "http" && EdlHttp.ValidateUrl("https://192.168.1.2:8443/list").Port == 8443 &&
            EdlHttp.AllowedAddress(IPAddress.Parse("10.2.3.4")) && EdlHttp.AllowedAddress(IPAddress.Parse("100.64.1.2")) && EdlHttp.AllowedAddress(IPAddress.Parse("fd01::1")) && !EdlHttp.AllowedAddress(IPAddress.Parse("::ffff:127.0.0.1")) && !EdlHttp.AllowedAddress(IPAddress.Parse("fe80::1")),
            "public and internal EDL servers are supported while loopback and metadata addresses stay excluded after DNS resolution");
        check(Reject(() => sources.Save(null, "Bad interval", source.Url, 4, sources.Current.Revision, "Test")) && Reject(() => sources.Save(null, "Bad interval", source.Url, 10081, sources.Current.Revision, "Test")), "custom refresh schedules are bounded to five minutes through seven days");
        using var downloads = new Downloads(); var clock = new Clock();
        var options = Options.Create(new IpReputationOptions { Spamhaus = false, BlocklistDe = false, Ipsum = false, Firehol = false, X4BVpn = false, X4BDatacenter = false, TweetFeed = false });
        var policy = new AuthenticationNetworks(Path.Combine(folder, "networks.json"), []).Current;
        IpReputationService Service() => new(downloads, options, Path.Combine(folder, "feeds"), customSources: sources, clock: clock);
        var service = Service(); await service.RefreshAsync(false, default);
        var evidence = Evidence("8.8.8.255", "8.8.9.0", "9.9.9.1", "9.9.9.5", "9.9.9.6", "2001:4860::3", "2001:4860::4", "::ffff:1.1.1.1");
        var result = service.Enrich(evidence, policy);
        check(downloads.Calls == 1 && service.Feeds.Single(f => f.IsCustom).Entries == 4 && new[] { "8.8.8.255", "9.9.9.1", "9.9.9.5", "2001:4860::3", "::ffff:1.1.1.1" }.All(ip => result.IpReputations[ip].Matches.Single().Source == source.Name) &&
            new[] { "8.8.9.0", "9.9.9.6", "2001:4860::4" }.All(ip => result.IpReputations[ip].Matches.Count == 0), "custom EDL matching handles IPv4, IPv6, CIDRs, inclusive ranges, comments and deduplication");
        check(!JsonSerializer.Serialize(result).Contains("synthetic-private-token") && !JsonSerializer.Serialize(result).Contains("/feed.txt") && !JsonSerializer.Serialize(store.History()).Contains("synthetic-private-token"), "EDL URL paths and query credentials never enter investigation results or audit history");
        check(Service().Enrich(evidence, policy).IpReputations["9.9.9.5"].Matches.Count == 1, "custom feed snapshots survive a server restart without another download");
        clock.Now = clock.Now.AddMinutes(4); await service.RefreshAsync(false, default); await service.RefreshSourceAsync(source.Id, default);
        check(downloads.Calls == 1, "scheduled and manual EDL refreshes honor their cooldown");
        clock.Now = clock.Now.AddMinutes(1); await service.RefreshAsync(false, default);
        check(downloads.Calls == 2 && service.Feeds.Single(f => f.IsCustom).NextRefreshAt == clock.Now.AddMinutes(5), "due EDLs refresh independently and report their next scheduled check");
        downloads.Status = HttpStatusCode.Forbidden; clock.Now = clock.Now.AddMinutes(5); await service.RefreshSourceAsync(source.Id, default);
        check(service.Feeds.Single(f => f.IsCustom).Error!.Contains("HTTP 403") && service.Enrich(evidence, policy).IpReputations["9.9.9.5"].Matches.Count == 1, "custom feed HTTP errors explain the failure without replacing the good copy");
        downloads.Status = HttpStatusCode.OK;
        foreach (var malformed in new[] { "<html>gateway error</html>", "8.8.8.8\nnot-an-ip", "9.9.9.9-9.9.9.1", "8.8.8.1/24", "0.0.0.0/0", new string('x', IpReputationService.MaxBytes + 1) })
        {
            downloads.Body = malformed; clock.Now = clock.Now.AddMinutes(5); await service.RefreshSourceAsync(source.Id, default);
            check(service.Feeds.Single(f => f.IsCustom).Error is not null && service.Enrich(evidence, policy).IpReputations["9.9.9.5"].Matches.Count == 1, "invalid or oversized EDL retains its last valid indicators");
        }
        downloads.Body = "# intentionally empty\n"; clock.Now = clock.Now.AddMinutes(5); await service.RefreshAsync(false, default);
        check(service.Feeds.Single(f => f.IsCustom).Entries == 0 && service.Feeds.Single(f => f.IsCustom).Error is null && service.Enrich(evidence, policy).IpReputations.Values.All(r => r.Matches.Count == 0), "a valid empty EDL clears previous matches");
        await service.SetEnabledAsync(source.Id, false, default); var calls = downloads.Calls; clock.Now = clock.Now.AddDays(1); await service.RefreshAsync(false, default); await service.RefreshSourceAsync(source.Id, default);
        check(downloads.Calls == calls && !service.Enrich(evidence, policy).ReputationFeeds.Any(f => f.IsCustom) && !new CustomIpSources(store).Current.Sources.Single().Enabled, "disabled custom sources stop checks and all refreshes, including after restart");
        await service.SetEnabledAsync(source.Id, true, default); downloads.Body = "1.1.1.1"; await service.RefreshAsync(false, default);
        sources.Save(source.Id, "Renamed", "https://feeds.example.org/new.txt", 60, sources.Current.Revision, "Test");
        check(service.Feeds.Single(f => f.IsCustom).DownloadedAt is null && Service().Enrich(evidence, policy).IpReputations["::ffff:1.1.1.1"].Matches.Count == 0, "changing an EDL URL invalidates both live and saved copies of the old source");
        downloads.Entered = new(); downloads.Continue = new(); var pending = service.RefreshSourceAsync(source.Id, default); await downloads.Entered.Task;
        sources.Delete(source.Id, sources.Current.Revision, "Test"); downloads.Continue.SetResult(); await pending;
        check(service.Feeds.All(f => !f.IsCustom) && service.Enrich(evidence, policy).IpReputations.Values.All(r => r.Matches.Count == 0), "removing an in-flight custom source cannot republish its download or matches");
        downloads.Entered = null; downloads.Continue = null; downloads.Status = HttpStatusCode.Redirect; downloads.Redirect = new("http://169.254.169.254/latest/");
        try { using var response = await EdlHttp.GetAsync(downloads.CreateClient("test"), "https://feeds.example.org/redirect", default); check(false, "unsafe EDL redirect rejected"); }
        catch (SettingsException) { check(true, "every EDL redirect is validated before another request"); }
        downloads.Redirect = new("http://feeds.example.org/downgrade");
        try { using var response = await EdlHttp.GetAsync(downloads.CreateClient("test"), "https://feeds.example.org/redirect", default); check(false, "EDL HTTPS downgrade rejected"); }
        catch (HttpRequestException) { check(true, "EDL redirects cannot downgrade HTTPS to HTTP"); }
        downloads.Redirect = new("https://feeds.example.org/loop"); var redirectCalls = downloads.Calls;
        try { using var response = await EdlHttp.GetAsync(downloads.CreateClient("test"), "http://feeds.example.org/redirect", default); check(false, "EDL redirect loops stop"); }
        catch (HttpRequestException) { check(downloads.Calls - redirectCalls == 4, "EDL redirects allow HTTP to HTTPS while enforcing a three-hop limit"); }
        Directory.Delete(folder, true);
    }
    public static async Task Routes(HttpClient web, IServiceProvider services, string cookie, string csrf, Action<bool, string> check)
    {
        var sources = services.GetRequiredService<CustomIpSources>();
        async Task<HttpResponseMessage> Post(string handler, Dictionary<string, string> values, bool token = true)
        {
            values = new(values);
            if (token) values["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf);
            using var request = new HttpRequestMessage(HttpMethod.Post, "/Settings?handler=" + handler) { Content = new FormUrlEncodedContent(values) }; request.Headers.Add("Cookie", cookie); return await web.SendAsync(request);
        }
        Dictionary<string, string> Fields() => new() { ["CustomName"] = "Route test watchlist", ["CustomUrl"] = "http://10.20.30.40/test.txt", ["RefreshEvery"] = "2", ["RefreshUnit"] = "60", ["CustomVersion"] = sources.Current.Revision.ToString() };
        check((await Post("SaveCustomSource", Fields(), false)).StatusCode == HttpStatusCode.BadRequest, "custom source creation requires an antiforgery token");
        var invalid = Fields(); invalid["CustomUrl"] = "http://127.0.0.1/"; var before = sources.Current.Revision;
        await Post("SaveCustomSource", invalid); check(sources.Current.Revision == before, "invalid EDL destinations cannot be saved through Settings");
        check((await Post("SaveCustomSource", Fields())).StatusCode == HttpStatusCode.Redirect && sources.Current.Sources.Single().IntervalMinutes == 120, "administrator form adds a scheduled internal HTTP EDL");
        var source = sources.Current.Sources.Single();
        using var page = new HttpRequestMessage(HttpMethod.Get, "/Settings?section=intelligence"); page.Headers.Add("Cookie", cookie);
        var html = await (await web.SendAsync(page)).Content.ReadAsStringAsync();
        check(html.Contains("Edit source") && html.Contains("Route test watchlist") && html.Contains("Remove source") && html.Contains("Refresh interval unit for Route test watchlist"), "saved custom sources render their edit, schedule, refresh and removal controls");
        var edit = Fields(); edit["CustomId"] = source.Id; edit["CustomName"] = "Edited route test"; edit["RefreshEvery"] = "1"; edit["RefreshUnit"] = "1440";
        await Post("SaveCustomSource", edit);
        check(sources.Current.Sources.Single().Name == "Edited route test" && sources.Current.Sources.Single().IntervalMinutes == 1440, "administrator can edit a source name and daily refresh interval");
        var removal = new Dictionary<string, string> { ["CustomId"] = source.Id, ["CustomVersion"] = sources.Current.Revision.ToString() };
        check((await Post("DeleteCustomSource", removal)).StatusCode == HttpStatusCode.BadRequest && sources.Current.Sources.Length == 1, "custom source removal requires explicit confirmation");
        removal["ConfirmRemoval"] = "true";
        check((await Post("DeleteCustomSource", removal, false)).StatusCode == HttpStatusCode.BadRequest, "custom source removal requires an antiforgery token");
        check((await Post("DeleteCustomSource", removal)).StatusCode == HttpStatusCode.Redirect && sources.Current.Sources.Length == 0, "administrator can remove a custom EDL source");
    }
}
