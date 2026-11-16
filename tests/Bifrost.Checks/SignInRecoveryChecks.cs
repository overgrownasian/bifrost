using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Options;

internal static class SignInRecoveryChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        const string appId = "11111111-2222-3333-4444-555555555555";
        const string prefix = """
            {"id":"native-signin","createdDateTime":"2026-11-12T18:48:33Z","userPrincipalName":"alex@example.com","appId":"11111111-2222-3333-4444-555555555555","appDisplayName":"Network admin — portal","status":{"errorCode":0},"deviceDetail":{"browser":"Edge","operatingSystem":"Windows10","isManaged":false},"ipAddress":"192.0.2.10","
            """;
        JsonElement Raw(string body, string parser = "azure_auditlogs_signins") => JsonSerializer.SerializeToElement(new { parser, message_raw = body });
        SecurityEvent Normalize(string body, string parser = "azure_auditlogs_signins") => EventNormalizer.Normalize(Raw(body, parser), "endpoint_data", new());
        string? Fact(SecurityEvent item, string label) => item.Facts.FirstOrDefault(fact => fact.Label == label)?.Value;
        var truncated = prefix + "tail\":{\"unfinished\":\"" + new string('x', 25000 - prefix.Length - "tail\":{\"unfinished\":\"".Length);
        var recovered = Normalize(truncated);
        check(recovered.Title == "Sign-in succeeded: Network admin — portal" && recovered.SignInId == "native-signin" &&
            recovered.Account == "alex@example.com" && recovered.Timestamp == DateTimeOffset.Parse("2026-11-12T18:48:33Z") &&
            Fact(recovered, "Browser") == "Edge" && Fact(recovered, "Device managed (reported)") == "No" && recovered.SourceIps.Single() == "192.0.2.10",
            "25,000-character sign-in truncation preserves complete application, outcome, client, account, IP and native identity fields");
        check(recovered.Raw.GetProperty("message_raw").GetString() == truncated && recovered.Summary.Contains("Source record incomplete") &&
            Fact(recovered, "Source record completeness") is not null, "recovered evidence is visibly marked incomplete without changing the original payload");
        foreach (var tail in new[] { "tail\":\"unfinished", "tail\":[{\"value\":1},", "tail\":123", "tail\":", "ta" })
            check(Normalize(prefix + tail).Title == recovered.Title, "only complete top-level fields survive an unfinished string, array, scalar or property");
        var partialStatus = Normalize("""{"appDisplayName":"Portal","status":{"errorCode":0,"failureReason":"cut""");
        check(partialStatus.Title == "Sign-in result unknown: Portal" && Fact(partialStatus, "Error code") is null,
            "an incomplete status object cannot turn a partial zero into a successful sign-in");
        foreach (var invalid in new[] { prefix + "tail\":INVALID", "{\"appDisplayName\":\"Portal\"} garbage", "{not-json", "[1,2,", new string('x', 1024 * 1024 + 1) })
            check(Fact(Normalize(invalid), "Source record completeness") is null && Fact(Normalize(invalid), "Application") == "Not reported",
                "malformed tokens, completed objects with trailing garbage, wrong shapes and oversized input are not salvaged");
        check(Fact(Normalize(prefix + "tail\":\"cut", "azure_office365"), "Source record completeness") is null,
            "partial parsing is limited to the identified Entra sign-in feed");

        var auditRaw = Raw(JsonSerializer.Serialize(new { Operation = "UserLoginFailed", RecordType = 15, ApplicationId = appId,
            ErrorNumber = "70044", LogonError = "SsoArtifactExpiredDueToConditionalAccess", ResultStatus = "Success",
            CreationTime = "2026-11-12T18:48:14Z", Actor = new[] { new { ID = "alex@example.com", Type = 5 } },
            DeviceProperties = new[] { new { Name = "OS", Value = "Windows10" }, new { Name = "BrowserType", Value = "Edge" } }
        }), "azure_office365");
        // Match the feed's Office 365 marker as well as its parser.
        auditRaw = JsonSerializer.SerializeToElement(new { event_type = "office365_events", parser = "azure_office365", message_raw = auditRaw.GetProperty("message_raw").GetString() });
        var audit = EventNormalizer.Normalize(auditRaw, "endpoint_data", new());
        check(audit.Title == "Sign-in session expired" && audit.Account == "alex@example.com" && audit.Summary.Contains("sign-in frequency") &&
            Fact(audit, "Audit operation result (not sign-in outcome)") == "Success", "audit actor identity and expired-session cause survive a misleading audit Success status");
        var expired = Normalize(prefix.Replace("\"errorCode\":0", "\"errorCode\":70044,\"failureReason\":\"Session expired due to sign-in frequency checks.\"") + "tail\":\"cut");
        check(expired.Title == "Sign-in session expired: Network admin — portal" && expired.Summary.StartsWith("Error 70044: Session expired") &&
            expired.IsAuthentication && !expired.IsDetection, "recovered expired sessions expose the failure reason in the timeline without inventing a detection");

        var rows = EntraApplicationNames.Enrich([recovered, audit]);
        check(rows[1].Title.EndsWith("Network admin — portal") && Fact(rows[1], "Application name source")!.Contains(recovered.Id) &&
            rows[1].Raw.GetRawText() == audit.Raw.GetRawText() && Fact(rows[1], "Error code") == "70044",
            "same-application enrichment carries only the name with provenance, never another record's outcome or raw data");
        var conflicting = recovered with { Facts = recovered.Facts.Select(fact => fact.Label == "Application" ? fact with { Value = "Different name" } : fact).ToArray() };
        check(EntraApplicationNames.Enrich([recovered, conflicting, audit])[2].Title == audit.Title && EntraApplicationNames.Enrich([audit])[0].Title == audit.Title,
            "ambiguous and missing application names remain unresolved, with no cross-investigation name cache");
        var differentApp = audit with { Facts = audit.Facts.Select(fact => fact.Label == "Application ID" ? fact with { Value = Guid.NewGuid().ToString() } : fact).ToArray() };
        check(EntraApplicationNames.Enrich([recovered, differentApp])[1].Title == audit.Title &&
            EntraApplicationNames.Enrich(rows)[1].Title == rows[1].Title, "application-name matching requires an exact ID and is idempotent");
        var actors = JsonSerializer.Serialize(new { Operation = "UserLoggedIn", Actor = new[] { new { ID = "one@example.com", Type = 5 }, new { ID = "two@example.com", Type = 5 } } });
        check(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", message_raw = actors }), "endpoint_data", new()).Account is null,
            "multiple audit actor accounts do not get arbitrarily collapsed to one identity");

        const string nativeId = "d24f8fa5-95ff-4e0e-8b3c-0199e4fec800";
        var nativeAudit = JsonSerializer.SerializeToElement(new { event_type = "office365_events", Id = "ingestion-id", message_raw = JsonSerializer.Serialize(new {
            Operation = "UserLoginFailed", RecordType = 15, Id = nativeId, UserId = "alex@example.com", ErrorNumber = "70044"
        }) });
        var auditIdentity = EventNormalizer.Normalize(nativeAudit, "endpoint_data", new());
        check(auditIdentity.SignInAuditId == nativeId && auditIdentity.SignInId is null && auditIdentity.BehaviorId == nativeId &&
            auditIdentity.Raw.GetRawText() == nativeAudit.GetRawText(), "STS native audit IDs are available for exact matching without replacing Graph IDs or original evidence");
        check(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", Operation = "UserLoggedIn", Id = nativeId }), "endpoint_data", new()).SignInAuditId == nativeId,
            "flattened native sign-in audits expose their own attempt ID");
        foreach (var body in new[] {
            JsonSerializer.Serialize(new { Operation = "UserLoggedIn" }),
            JsonSerializer.Serialize(new { Operation = "UserLoggedIn", Id = "invalid" }),
            JsonSerializer.Serialize(new { Operation = "UserLoggedIn", Id = Guid.Empty }),
            JsonSerializer.Serialize(new { Operation = "MailItemsAccessed", Id = nativeId }),
            JsonSerializer.Serialize(new { activityDisplayName = "Update user", Id = nativeId }) })
        {
            var unknownAudit = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", Id = nativeId, message_raw = body }), "endpoint_data", new());
            check(unknownAudit.SignInAuditId is null, "missing or invalid audit IDs and unrelated operations cannot inherit the ingestion ID for deduplication");
        }

        using var client = new HttpClient(new Handler(JsonSerializer.Serialize(new { data = new[] { Raw(truncated), auditRaw }, total_records = 2 }))) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var service = new AdluminService(client, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data"] }));
        var result = await service.SearchAsync("alex@example.com", DateTimeOffset.Parse("2026-11-12T00:00:00Z"), DateTimeOffset.Parse("2026-11-13T00:00:00Z"), default);
        check(result.Events.Count == 2 && result.Events.All(item => item.Title.Contains("Network admin — portal")) && result.Warnings.Count == 0,
            "Adlumin's user investigation pipeline enriches both incomplete sign-ins and companion audit records before caching");
    }
    private sealed class Handler(string response) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(response) });
    }
}
