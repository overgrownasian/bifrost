using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Options;

internal static class UserEvidenceChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        SecurityEvent Event(object data) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(data), "endpoint_data", new());
        bool Match(object data, string query = "exampleuser") => InvestigationSearch.Matches(Event(data), query, InvestigationKind.User);
        var filename = new { event_type = "office365_events", Operation = "FileSyncUploadedFull", Workload = "OneDrive",
            UserId = "analyst@example.com", SourceFileName = "exampleuser-log-discovery.log", ObjectId = "https://example.net/Documents/exampleuser-log-discovery.log" };
        check(!Match(filename) && Match(filename, "analyst"), "a synced diagnostic filename does not associate the event with the named subject; its actual actor still matches");
        check(!Match(new { summary = "exampleuser signed in", description = "exampleuser", UserAgent = "exampleuser", Subject = "exampleuser report", url = "https://example.net/exampleuser" }),
            "narrative, subject, URL and user-agent text cannot establish a user identity");
        check(!Match(new { username_email = "exampleuser2@example.com" }) && !Match(new { username = "notexampleuser" }) &&
            Match(new { userPrincipalName = "EXAMPLEUSER@example.com" }) && Match(new { username = @"EXAMPLE\exampleuser" }),
            "bare usernames match complete account names across UPN/domain forms without substring matches");
        check(!Match(new { username_email = "exampleuser@other.example" }, "exampleuser@example.com") &&
            !Match(new { username = @"OTHER\exampleuser" }, @"EXAMPLE\exampleuser"), "qualified account searches preserve the supplied domain");
        check(Match(new { message_raw = JsonSerializer.Serialize(new { UserId = "exampleuser@example.com" }) }) &&
            Match(new { actor = new { email = "exampleuser@example.com" } }) &&
            Match(new { Actor = new[] { new { ID = "exampleuser@example.com", Type = 5 } } }),
            "embedded audit actors and structured Google/Entra actors remain searchable");
        check(Match(new { events = new[] { new { parameters = new[] { new { name = "target_user", value = "exampleuser@example.com" } } } } }) &&
            !Match(new { events = new[] { new { parameters = new[] { new { name = "doc_title", value = "exampleuser" } } } } }),
            "Google sharing targets qualify as participants while document titles do not");
        check(Match(new { Recipients = new[] { "exampleuser@example.com" }, UserId = "sender@example.net" }) &&
            Match(new { MailboxOwnerUPN = "exampleuser@example.com" }) &&
            Match(new { evidence = new[] { new { userAccount = new { userPrincipalName = "exampleuser@example.com" } } } }),
            "mail recipients, mailbox owners and Defender affected accounts retain participant evidence");
        var end = DateTimeOffset.UtcNow;
        var rows = new[] {
            new { UserId = "analyst@example.com", SourceFileName = "exampleuser-log-discovery.log", timewritten = end.AddMinutes(-1) },
            new { UserId = "exampleuser@example.com", SourceFileName = "actual-file.txt", timewritten = end.AddMinutes(-1) }
        };
        using var client = new HttpClient(new Stub(JsonSerializer.Serialize(new { total_records = 2, data = rows }))) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var service = new AdluminService(client, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data"] }));
        var result = await service.SearchAsync("exampleuser", end.AddDays(-1), end, default);
        check(result.RecordsScanned == 2 && result.Events.Count == 1 && result.Events[0].Raw.GetProperty("SourceFileName").GetString() == "actual-file.txt",
            "Adlumin broad-query candidates are filtered by identity before entering the timeline");
    }
    private sealed class Stub(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
    }
}
