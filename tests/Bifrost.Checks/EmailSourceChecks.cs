using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

internal static class EmailSourceChecks
{
    private const string MessageId = "11111111-2222-3333-4444-555555555555";
    public static async Task Run(Action<bool, string> check)
    {
        var end = DateTimeOffset.UtcNow;
        object Row(string integration, string id, string name = "Casey Sender") => new {
            event_type = integration, Id = id, timewritten = end.AddMinutes(-5), SenderDisplayName = name,
            SenderFromAddress = "sender@example.net", RecipientEmailAddress = id + "@example.com", Subject = "Review",
            NetworkMessageId = MessageId, Urls = new[] { "https://example.net/document" }
        };
        var rows = new[] { Row("office365_events", "microsoft"), Row("google_workspace", "google"),
            Row("unrelated", "endpoint"), Row("office365_events", "unmatched", "Other") };
        foreach (var mode in new[] { "Scroll", "Page" })
        {
            using var handler = new Handler(request => {
                var query = QueryHelpers.ParseQuery(request.RequestUri!.Query)[mode == "Scroll" ? "query" : "search"].ToString();
                return query == "sey" ? new { data = Array.Empty<object>(), total_records = 0 } : new { data = rows, total_records = rows.Length };
            });
            using var client = new HttpClient(handler) { BaseAddress = new("https://api.adlumin.com/v1/") };
            var options = Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", PaginationMode = mode,
                Endpoints = ["firewall", "detections", "endpoint_data", "network_data", "device_data"] });
            var service = new AdluminService(client, options);
            var result = await service.SearchAsync("sey sen", end.AddHours(-1), end, default, InvestigationKind.Email, EmailSearchField.SenderDisplayName);
            var queryKey = mode == "Scroll" ? "query" : "search";
            check(handler.Requests.Count == 3 && handler.Requests.All(uri => uri.AbsolutePath == "/v1/endpoint_data") &&
                handler.Requests.Select(uri => QueryHelpers.ParseQuery(uri.Query)[queryKey].ToString()).SequenceEqual(["sey", "office365_events", "google_workspace"]),
                mode + " email requests search the reported value before bounded integration coverage, never firewall, detections or unfiltered endpoint scans");
            check(result.Events.Count == 2 && result.Events.All(item => EmailMessages.AdluminIntegration(item) is not null) &&
                result.Events.Select(item => EmailMessages.Read(item).Recipients.Single()).Order().SequenceEqual(["google@example.com", "microsoft@example.com"]),
                mode + " email results enforce integration identity and literal name matching even when the provider returns unrelated rows");
            var summary = await new AdluminEmailSummaryService(service, options, new(false)).LoadAsync(EmailMessages.Group(result.Events).Single(), result, default);
            check(summary.Recipients.Length == 3 && summary.Links.Select(link => link.Url).Distinct().Single() == "https://example.net/document" &&
                handler.Requests.Count == 4 && handler.Requests.All(uri => uri.Host == "api.adlumin.com"),
                mode + " message summary retrieves all ingested recipients and URLs by the exact message ID without a direct Graph request");
        }
        using var unavailable = new Handler(_ => throw new Exception("Unexpected request"));
        using var unavailableClient = new HttpClient(unavailable) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var noSource = await new AdluminService(unavailableClient, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["firewall"] }))
            .SearchAsync("sender@example.net", end.AddHours(-1), end, default, InvestigationKind.Email);
        check(noSource.Events.Count == 0 && noSource.Warnings.Single().Contains("No other sources") && unavailable.Requests.Count == 0,
            "missing integration feed configuration reports unavailable coverage without falling back to firewall");
        using var capped = new Handler(_ => new { data = new[] { Row("office365_events", "page") }, total_records = 10, scroll_id = "next" });
        using var cappedClient = new HttpClient(capped) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var partial = await new AdluminService(cappedClient, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data"], MaxPagesPerEndpoint = 1 }))
            .SearchAsync("sender@example.net", end.AddHours(-1), end, default, InvestigationKind.Email);
        check(partial.Warnings.Count == 1 && partial.Warnings.Single().Contains("email matches: page limit") && capped.Requests.Count == 1,
            "exact-address email searches stay targeted and report incomplete coverage when their own page limit is reached");

        foreach (var field in new[] { EmailSearchField.SenderDisplayName, EmailSearchField.Subject })
        {
            using var busy = new Handler(request => {
                var query = QueryHelpers.ParseQuery(request.RequestUri!.Query)["query"].ToString();
                return query is "Sender" or "Review"
                    ? new { data = new[] { Row("office365_events", "targeted"), Row("agents", "unrelated") }, total_records = 2, scroll_id = "" }
                    : new { data = new[] { Row("office365_events", "noise", "Other") }, total_records = 1_200_000, scroll_id = "busy-feed" };
            });
            using var busyClient = new HttpClient(busy) { BaseAddress = new("https://api.adlumin.com/v1/") };
            var found = await new AdluminService(busyClient, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data"], MaxPagesPerEndpoint = 1 }))
                .SearchAsync(field == EmailSearchField.Subject ? "Review" : "Casey Sender", end.AddHours(-1), end, default, InvestigationKind.Email, field);
            check(found.Events.Any(item => EmailMessages.Read(item).Recipients.Contains("targeted@example.com")) &&
                found.Events.All(item => EmailMessages.AdluminIntegration(item) is not null) && found.Warnings.Count == 2 &&
                QueryHelpers.ParseQuery(busy.Requests[0].Query)["query"] == (field == EmailSearchField.Subject ? "Review" : "Sender"),
                field + " targeted email matches survive million-record integration scans reaching their page limits");
        }

        SecurityEvent Event(object value) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(value), "endpoint_data", new());
        var email = Event(new { event_type = "office365_events", NetworkMessageId = MessageId, Subject = "https://subject-only.test",
            AlertUrl = "https://portal-only.test", Urls = new object[] { "https://example.net/A?x=1&y=2", "https://example.net/A?x=1&y=2",
                "https://example.net/a?x=1&y=2", "javascript:alert(1)", "file:///tmp/example", new { Url = "https://docs.google.com/document/d/example", UrlLocation = "Body" } } });
        var click = Event(new { Operation = "TIUrlClickData", URL = "https://click-only.test", UserId = "user@example.com" });
        var access = Event(new { Operation = "MailItemsAccessed", Subject = "Read", Urls = new[] { "https://access-only.test" } });
        var links = EmailSummaryBuilder.Build([email, email, click, access]);
        check(links.Links.Length == 3 && links.Links.Any(link => link.Location == "Body") && links.Clicks.Single().Url == "https://click-only.test" &&
            !links.Links.Any(link => link.Url.Contains("only.test")), "email URL extraction preserves exact paths, removes duplicates and excludes click-only, narrative, access and non-web destinations");
        check(EmailSummaryBuilder.Build([Event(new { Subject = "No URL metadata" })]).Links.Length == 0,
            "missing message links remain unknown instead of being invented from unrelated evidence");
    }
    private sealed class Handler(Func<HttpRequestMessage, object> respond) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(respond(request))) });
        }
    }
}
