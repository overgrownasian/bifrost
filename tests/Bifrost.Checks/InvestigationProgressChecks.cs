using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

internal static class InvestigationProgressChecks
{
    public static void Run(Action<bool, string> check)
    {
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var cache = new InvestigationCache(TimeProvider.System);
        var config = new ConfigurationBuilder().Build();
        var networks = new AuthenticationNetworks(Path.Combine(Path.GetTempPath(), "bifrost-unwritten-" + Guid.NewGuid().ToString("N"), "networks.json"), []);
        using var runner = new InvestigationRunner(provider.GetRequiredService<IServiceScopeFactory>(), cache, networks, new(config), config);
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "synthetic-owner")], "test"));
        var query = new InvestigationQuery { Account = "alex", Hours = 24 };
        var first = runner.Start(user, query, false)!;
        check(first.Result.IsLoading && first.Result.SourceStatus.Single().State == "Queued" && first.Result.End - first.Result.Start == TimeSpan.FromDays(1),
            "background searches freeze the exact window before queueing and expose provisional source status");
        check(runner.Start(user, query, false)?.Id == first.Id && runner.Start(user, query, true)?.Id == first.Id,
            "identical in-flight searches reconnect even on refresh without queueing duplicate provider work");
        cache.Update(user, first.Id, first.Result with { IsLoading = false });
        check(runner.Start(user, query, false)?.Id == first.Id && runner.Start(user, query, true)?.Id != first.Id,
            "completed recent searches are reused while explicit refresh creates a fresh capture");
        var next = runner.Start(user, new() { Account = "other", Hours = 24 }, false)!;
        var reused = runner.Start(user, query, false)!;
        check(cache.Latest(user, InvestigationKind.User)?.Id == reused.Id && reused.Id != next.Id, "reused searches become the navigation destination");
    }
    public static async Task Routes(HttpClient web, InvestigationCache cache, ClaimsPrincipal user, string cookie, string token, SavedInvestigation saved, Action<bool,string> check)
    {
        async Task<HttpResponseMessage> Get(string path) { using var request = new HttpRequestMessage(HttpMethod.Get,path); request.Headers.Add("Cookie",cookie); return await web.SendAsync(request); }
        var progress = await Get("/investigate/user?handler=Progress&investigation=" + saved.Id);
        using var payload = JsonDocument.Parse(await progress.Content.ReadAsStringAsync());
        check(progress.StatusCode == HttpStatusCode.OK && progress.Headers.CacheControl?.NoStore == true && payload.RootElement.GetProperty("result").GetProperty("events")[0].GetProperty("id").GetString() == "saved-event",
            "progress endpoint returns owned original evidence with no-store caching");
        var unchanged = await Get("/investigate/user?handler=Progress&investigation=" + saved.Id + "&revision=" + saved.Revision);
        check(!(await unchanged.Content.ReadAsStringAsync()).Contains("saved-event") && unchanged.StatusCode == HttpStatusCode.OK,
            "unchanged revision polls do not resend evidence");
        var stranger = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "stranger")], "test"));
        var inaccessible = cache.Save(stranger, saved.Query, saved.Result)!;
        check((await Get("/investigate/user?handler=Progress&investigation=" + inaccessible.Id)).StatusCode == HttpStatusCode.NotFound &&
            (await Get("/investigate/url?handler=Progress&investigation=" + saved.Id)).StatusCode == HttpStatusCode.NotFound,
            "progress polling rejects another owner and a mismatched investigation type");
        async Task<HttpResponseMessage> Post(string? csrf, string id) {
            var fields = new Dictionary<string,string> { ["Investigation"] = id, ["TargetUrl"] = "https://unobserved.example.org", ["Email"] = "analyst@example.org", ["Note"] = "Review" };
            if (csrf is not null) fields["__RequestVerificationToken"] = csrf;
            using var request = new HttpRequestMessage(HttpMethod.Post,"/IbossRecategorization") { Content = new FormUrlEncodedContent(fields) }; request.Headers.Add("Cookie",cookie); return await web.SendAsync(request);
        }
        check((await Post(null, saved.Id)).StatusCode == HttpStatusCode.BadRequest, "recategorization POST requires antiforgery validation");
        check((await Post(token, saved.Id)).StatusCode == HttpStatusCode.NotFound && (await Post(token, inaccessible.Id)).StatusCode == HttpStatusCode.NotFound,
            "recategorization rejects unobserved URLs and another investigator's evidence before contacting iboss");
    }
}
