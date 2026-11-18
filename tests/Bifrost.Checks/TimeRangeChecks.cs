using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Configuration;

internal static class TimeRangeChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        var end = DateTimeOffset.UtcNow.AddDays(-3).ToOffset(TimeSpan.FromHours(-7));
        var query = new InvestigationQuery { Account = "alex@example.com", Hours = 0, Start = end.AddHours(-3), End = end };
        bool Valid(InvestigationQuery value) => Validator.TryValidateObject(value, new ValidationContext(value), [], true);
        check(Valid(query) && query.Window(DateTimeOffset.UtcNow).Start == query.Start && query.Window(DateTimeOffset.UtcNow).End.Offset == TimeSpan.Zero,
            "custom investigations preserve historical instants and normalize offsets to UTC");
        foreach (var invalid in new[] {
            new InvestigationQuery { Hours = 0 }, new InvestigationQuery { Hours = 0, Start = end },
            new InvestigationQuery { Hours = 0, Start = end, End = end }, new InvestigationQuery { Hours = 0, Start = end, End = end.AddHours(-1) },
            new InvestigationQuery { Hours = 0, Start = end.AddDays(-8), End = end },
            new InvestigationQuery { Hours = 0, Start = DateTimeOffset.UtcNow, End = DateTimeOffset.UtcNow.AddHours(1) },
            new InvestigationQuery { Hours = -1 }, new InvestigationQuery { Hours = 169 } })
            check(!Valid(invalid), "invalid or unbounded custom/preset time range is rejected on the server");
        var preset = new InvestigationQuery { Hours = 6, Start = end, End = end.AddDays(10) };
        check(Valid(preset) && preset.Window(end) == (end.AddHours(-6), end), "presets ignore stale custom fields and stay relative to the query time");
        check(Valid(new InvestigationQuery { Hours = 0, Start = end.AddDays(-70), End = end.AddDays(-69) }),
            "Adlumin custom searches can reach older retained history without imposing Graph retention limits");

        var records = new[] { end.AddHours(-4), end.AddHours(-1), end.AddHours(1) }.Select((time, i) => new {
            id = i, event_time = time, account_used = query.Account, detection_type = "Historical activity"
        });
        using var handler = new Handler(JsonSerializer.Serialize(new { data = records, total_records = 3 }));
        using var client = new HttpClient(handler) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var options = Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["detections"], PaginationMode = "Page" });
        var networks = new AuthenticationNetworks(Path.Combine(Path.GetTempPath(), "bifrost-window-" + Guid.NewGuid(), "networks.json"), AuthenticationNetworkChecks.Ranges);
        using var ipInfo = new IpInfoService(new NoRequests(), Options.Create(new IpInfoOptions()), networks);
        var reputation = new IpReputationService(new NoRequests(), Options.Create(new IpReputationOptions { Enabled = false }), Path.GetTempPath());
        var privateRelay = new ApplePrivateRelayService(new NoRequests(), Options.Create(new ApplePrivateRelayOptions { Enabled = false }), Path.GetTempPath(), TimeProvider.System);
        var graph = new GraphEmailSummaryService(new NoRequests(), new GraphConnection(new ConfigurationBuilder().Build()), new(false));
        var service = new InvestigationService(new AdluminService(client, options), options, ipInfo, networks, reputation, privateRelay, graph);
        var result = await service.SearchAsync(query, default);
        var sent = QueryHelpers.ParseQuery(handler.Url!.Query);
        check(DateTimeOffset.Parse(sent["since"]!) == query.Start && DateTimeOffset.Parse(sent["until"]!) == query.End &&
            result.Start == query.Start && result.End == query.End && result.Events.Count == 1,
            "live investigation service sends exact custom bounds and excludes records outside the selected window");
        try { await service.SearchAsync(new InvestigationQuery { Hours = 0 }, default); throw new Exception("Expected validation failure"); }
        catch (ValidationException) { check(handler.Requests == 1, "invalid custom ranges cannot reach the provider through a direct service call"); }
    }
    private sealed class Handler(string body) : HttpMessageHandler
    {
        public Uri? Url; public int Requests;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        { Url = request.RequestUri; Requests++; return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) }); }
    }
    private sealed class NoRequests : IHttpClientFactory
    { public HttpClient CreateClient(string name) => throw new Exception("Unexpected IP lookup"); }
}
