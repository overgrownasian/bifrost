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
        foreach (var operation in new[] { "Send", "SendAs", "SendOnBehalf", "sendas" })
        {
            var unrelatedSend = new { event_type = "office365_events", Operation = operation, Workload = "Exchange",
                UserId = "sender@example.net", username_email = "exampleuser@example.com",
                MailboxOwnerUPN = "exampleuser@example.com", SendOnBehalfOfUserSmtp = "exampleuser@example.com",
                Item = new { To = new[] { "exampleuser@example.com" }, Cc = new[] { "exampleuser@example.com" },
                    Bcc = new[] { "exampleuser@example.com" }, Recipients = new[] { "exampleuser@example.com" } } };
            check(!Match(unrelatedSend) && !Match(new { _source = new { username_email = "exampleuser@example.com", message_raw = JsonSerializer.Serialize(unrelatedSend) } }),
                $"{operation} excludes recipient-only, mailbox-owner, on-behalf and collector associations in flat and embedded logs");
            check(Match(new { Operation = operation, UserId = "EXAMPLEUSER@example.com", ResultStatus = "Failed" }) &&
                Match(new { message_raw = JsonSerializer.Serialize(new { Operation = operation, UserId = "delegate@example.net", SendAsUserSmtp = "EXAMPLEUSER@example.com" }) }),
                $"{operation} includes the exact sending actor or send-as address, including failed attempts");
        }
        check(!Match(new { Operation = "Send", Recipients = new[] { "exampleuser@example.com" }, MailboxOwnerUPN = "exampleuser@example.com" }) &&
            !Match(new { Operation = "SendAs", UserId = "exampleuser2@example.com", SendAsUserSmtp = "notexampleuser@example.com" }) &&
            !Match(new { Operation = "SendAs", UserId = "exampleuser@other.example", SendAsUserSmtp = "exampleuser@other.example" }, "exampleuser@example.com"),
            "send logs with missing or different sender identities cannot qualify via other participants or partial names");
        check(!Match(new { UserId = "exampleuser@example.com", SendAsUserSmtp = "exampleuser@example.com",
                message_raw = JsonSerializer.Serialize(new { Operation = "SendAs", UserId = "delegate@example.net", SendAsUserSmtp = "shared@example.net" }) }) &&
            Match(new { action = "Send", UserId = @"EXAMPLE\exampleuser" }),
            "native send identities override conflicting wrapper fields and flattened action aliases still match the sender");
        check(!InvestigationSearch.Matches(Event(new { Operation = "Send", UserId = "sender@example.net" }) with {
                Account = "exampleuser@example.com", Facts = [new("Mailbox owner", "exampleuser@example.com")] }, "exampleuser", InvestigationKind.User),
            "normalized account and participant facts cannot bypass the outgoing-mail sender restriction");
        var end = DateTimeOffset.UtcNow;
        var rows = new object[] {
            new { UserId = "analyst@example.com", SourceFileName = "exampleuser-log-discovery.log", timewritten = end.AddMinutes(-1) },
            new { UserId = "exampleuser@example.com", SourceFileName = "actual-file.txt", timewritten = end.AddMinutes(-1) },
            new { Operation = "Send", UserId = "sender@example.net", Recipients = new[] { "exampleuser@example.com" }, timewritten = end.AddMinutes(-1) },
            new { Operation = "SendAs", UserId = "delegate@example.net", SendAsUserSmtp = "exampleuser@example.com", timewritten = end.AddMinutes(-1) }
        };
        using var client = new HttpClient(new Stub(JsonSerializer.Serialize(new { total_records = rows.Length, data = rows }))) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var service = new AdluminService(client, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data"] }));
        var result = await service.SearchAsync("exampleuser", end.AddDays(-1), end, default);
        check(result.RecordsScanned == 4 && result.Events.Count == 2 &&
            result.Events.Any(item => item.Raw.TryGetProperty("SourceFileName", out var name) && name.GetString() == "actual-file.txt") &&
            result.Events.Any(item => item.Raw.TryGetProperty("Operation", out var operation) && operation.GetString() == "SendAs"),
            "Adlumin broad-query candidates exclude unrelated send recipients while retaining actor and send-as evidence");
    }
    private sealed class Stub(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
    }
}
