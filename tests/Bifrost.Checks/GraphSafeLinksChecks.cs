using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Configuration;

internal static class GraphSafeLinksChecks
{
    private static readonly DateTimeOffset End = DateTimeOffset.UtcNow;
    private static GraphSignInQuery Query(string account = "alex@example.com") => new() { Account = account, Start = End.AddDays(-1), End = End };
    private static object Row(string action = "ClickAllowed", string actor = "alex@example.com", string report = "shared", DateTimeOffset? timestamp = null, string workload = "Email", string message = "message") => new {
        Timestamp = timestamp ?? End.AddMinutes(-5), AccountUpn = actor, Url = "https://example.test/<script>alert(1)</script>", ActionType = action,
        Workload = workload, NetworkMessageId = message, ThreatTypes = "", DetectionMethods = "", IPAddress = "8.8.8.8",
        IsClickedThrough = action == "ClickBlocked" ? false : (bool?)null, UrlChain = "", ReportId = report
    };
    private static object Email(string recipient = "alex@example.com", string id = "message", DateTimeOffset? timestamp = null, string sender = "sender@example.net", string subject = "Project update") => new {
        Timestamp = timestamp ?? End.AddDays(-2), NetworkMessageId = id, RecipientEmailAddress = recipient,
        SenderFromAddress = sender, SenderDisplayName = "Sender name", SenderMailFromAddress = "bounce@example.net",
        Subject = subject, InternetMessageId = "<message@example.net>", DeliveryAction = "Delivered", DeliveryLocation = "Inbox/Folder"
    };
    private static HttpResponseMessage Json(object value, HttpStatusCode status = HttpStatusCode.OK) => new(status) { Content = new StringContent(JsonSerializer.Serialize(value)) };
    private static HttpResponseMessage Token() => Json(new { access_token = "test-token" });
    private static GraphSafeLinksService Service(Stub stub, bool demo = false, bool enabled = true) => new(stub,
        new GraphConnection(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["AzureAd:TenantId"] = "11111111-1111-1111-1111-111111111111", ["AzureAd:ClientId"] = "22222222-2222-2222-2222-222222222222",
            ["AzureAd:ClientSecret"] = "test-secret", ["MicrosoftGraph:Enabled"] = enabled.ToString()
        }).Build()), new AccessMode(demo));

    public static async Task Run(Action<bool, string> check)
    {
        using var good = new Stub(Token(), Json(new { results = new[] { Row(), Row("ClickBlocked"), Row("FutureUnknownAction") } }));
        var result = await Service(good).SearchAsync(Query(), default);
        check(result.Events.Count == 3 && result.Warnings.Count == 0 && result.Events.Select(e => e.Id).Distinct().Count() == 3,
            "Defender retains allowed, blocked and unknown actions including repeated report IDs");
        check(result.Events.All(e => e.Source == "microsoft_graph_defender" && !e.IsDetection && !e.IsAuthentication &&
            e.Ips.SequenceEqual(new[] { "8.8.8.8" }) && e.Devices.Count == 0 && e.BehaviorCategories.Count == 0),
            "Defender clicks preserve source IP evidence without inflating Adlumin behavior totals");
        check(result.Events[0].Facts.Single(f => f.Label == "Threat verdict at click time").Value == "Not reported" &&
            result.Events[0].Facts.Single(f => f.Label == "Continued through warning").Value == "Not reported" &&
            result.Events[1].Facts.Single(f => f.Label == "Continued through warning").Value == "False",
            "missing threat or click-through data is not labeled safe or allowed");
        using var query = JsonDocument.Parse(good.Bodies[1]!);
        var kql = query.RootElement.GetProperty("Query").GetString()!;
        check(good.Urls[1] == "https://graph.microsoft.com/v1.0/security/runHuntingQuery" && good.Methods[1] == "POST" &&
            good.Headers.Take(2).SequenceEqual(new string?[] { null, "Bearer test-token" }) && kql.Contains("AccountUpn =~ \"alex@example.com\"") &&
            kql.Contains("Timestamp between") && kql.Contains("take 2001") && !kql.Contains("where ActionType") && !kql.Contains("where ThreatTypes"),
            "hunting request is fixed-host, bounded by exact identity and time, with no block or threat-only filter");
        using var quoted = new Stub(Token(), Json(new { results = Array.Empty<object>() }));
        await Service(quoted).SearchAsync(Query("o'brien@example.com"), default);
        using var quotedBody = JsonDocument.Parse(quoted.Bodies[1]!);
        check(quotedBody.RootElement.GetProperty("Query").GetString()!.Contains(JsonSerializer.Serialize("o'brien@example.com")),
            "UPN is a quoted KQL string literal even when it contains an apostrophe");
        using var invalid = new Stub();
        check((await Service(invalid).SearchAsync(Query("alex\" | take 1"), default)).Warnings.Count == 1 && invalid.Urls.Count == 0,
            "invalid identities are rejected before any token or hunting request");
        check((await Service(invalid, demo: true).SearchAsync(Query(), default)).Warnings.Single().Contains("authentication") && invalid.Urls.Count == 0,
            "demo mode cannot query live click history");
        check((await Service(invalid, enabled: false).SearchAsync(Query(), default)).Warnings.Single().Contains("disabled") && invalid.Urls.Count == 0,
            "disabled Microsoft connection does not send credentials");
        using var wrong = new Stub(Token(), Json(new { results = new[] { Row(actor: "someone@example.com"), Row(timestamp: End.AddDays(-2)), Row(actor: "ALEX@example.com") } }));
        var filtered = await Service(wrong).SearchAsync(Query(), default);
        check(filtered.Events.Count == 1 && filtered.Warnings.Single().Contains("omitted"), "returned rows are verified against exact identity and requested window");
        using var capped = new Stub(Token(), Json(new { results = Enumerable.Range(0, 2001).Select(i => Row(report: i.ToString())) }));
        var partial = await Service(capped).SearchAsync(Query(), default);
        check(partial.Events.Count == 2000 && partial.Warnings.Single().Contains("partial"), "record cap has explicit partial coverage warning");
        foreach (var (code, expected) in new[] { (HttpStatusCode.Forbidden, "ThreatHunting.Read.All"), (HttpStatusCode.BadRequest, "UrlClickEvents"),
            (HttpStatusCode.Unauthorized, "rejected"), (HttpStatusCode.TooManyRequests, "rate limiting") })
        {
            using var denied = new Stub(Token(), Json(new { secret = "do-not-expose-provider-body" }, code));
            var failure = await Service(denied).SearchAsync(Query(), default);
            check(failure.Events.Count == 0 && failure.Warnings.Single().Contains(expected) && !failure.Warnings.Single().Contains("do-not-expose") && denied.Urls.Count == 2,
                "Defender " + code + " is actionable and does not leak or retry provider errors");
        }
        using var malformed = new Stub(Token(), Json(new { results = "invalid" }));
        check((await Service(malformed).SearchAsync(Query(), default)).Warnings.Single().Contains("unreadable"), "malformed results are not mistaken for zero clicks");
        using var timeout = new Stub { Timeout = true };
        check((await Service(timeout).SearchAsync(Query(), default)).Warnings.Single().Contains("timed out"), "click history timeout is explicit");
        using var canceled = new CancellationTokenSource(); canceled.Cancel();
        try { await Service(timeout).SearchAsync(Query(), canceled.Token); throw new Exception("Expected cancellation"); }
        catch (OperationCanceledException) { check(true, "click history propagates caller cancellation"); }

        using var mail = new Stub(Token(), Json(new { results = new[] { Row(), Row("ClickBlocked") } }), Json(new { results = new[] { Email(recipient: "ALEX@example.com") } }));
        var connected = await Service(mail).SearchAsync(Query(), default);
        check(connected.Events.Count == 2 && connected.Events.All(e => e.RelatedEmail?.GetProperty("Subject").GetString() == "Project update") && connected.EnrichmentWarnings.Count == 0,
            "one exact message and recipient match enriches every related click without collapsing click records");
        check(connected.Events.All(e => !e.Raw.TryGetProperty("Subject", out _) && e.Facts.Single(f => f.Label == "Email sender (From header)").Value == "sender@example.net" &&
            e.Facts.Single(f => f.Label == "Envelope sender (Return-Path)").Value == "bounce@example.net" && e.Facts.Single(f => f.Label == "Email event recorded").Timestamp == End.AddDays(-2)),
            "email context preserves separate raw evidence, distinguishes sender headers and keeps email times separate from click times");
        using var emailBody = JsonDocument.Parse(mail.Bodies[2]!);
        var emailKql = emailBody.RootElement.GetProperty("Query").GetString()!;
        check(mail.Urls.Count == 3 && mail.Urls[2] == mail.Urls[1] && mail.Headers[2] == "Bearer test-token" &&
            emailKql.Contains("RecipientEmailAddress =~ \"alex@example.com\"") && emailKql.Contains("NetworkMessageId in~ (\"message\")") &&
            emailKql.Contains(End.AddDays(-30).UtcDateTime.ToString("O")) && emailKql.Contains("arg_max(Timestamp, *)"),
            "email lookup is one bounded authenticated query for loaded message IDs, exact recipient and older email history");

        using var unsafeMail = new Stub(Token(), Json(new { results = new[] { Row() } }), Json(new { results = new[] {
            Email(recipient: "other@example.com"), Email(id: "unrelated"), Email(timestamp: End.AddDays(-31)) } }));
        var unmatched = await Service(unsafeMail).SearchAsync(Query(), default);
        check(unmatched.Events.Single().RelatedEmail is null && unmatched.EnrichmentWarnings.Count == 1 && unmatched.Warnings.Count == 0,
            "wrong-recipient, unrelated and out-of-window email records never enrich a click");
        using var ambiguousMail = new Stub(Token(), Json(new { results = new[] { Row() } }), Json(new { results = new[] { Email(), Email(sender: "different@example.net") } }));
        var ambiguousResult = await Service(ambiguousMail).SearchAsync(Query(), default);
        check(ambiguousResult.Events.Single().RelatedEmail is null && ambiguousResult.Events[0].Facts.Single(f => f.Label == "Email context").Value.Contains("Ambiguous"),
            "ambiguous email matches do not arbitrarily select a sender or subject");
        using var blankMail = new Stub(Token(), Json(new { results = new[] { Row() } }), Json(new { results = new[] { Email(sender: "", subject: "") } }));
        var blank = await Service(blankMail).SearchAsync(Query(), default);
        check(blank.Events.Single().Facts.Single(f => f.Label == "Email sender (From header)").Value == "Not reported" &&
            blank.Events[0].Facts.Single(f => f.Label == "Email subject").Value == "Not reported", "missing sender and subject remain unknown instead of substituting the envelope sender");
        using var noEmail = new Stub(Token(), Json(new { results = new[] { Row(workload: "Teams"), Row(message: ""), Row(message: Guid.Empty.ToString()) } }));
        check((await Service(noEmail).SearchAsync(Query(), default)).Events.Count == 3 && noEmail.Urls.Count == 2,
            "non-email clicks and absent or default message IDs do not trigger an email lookup");
        foreach (var emailResponse in new[] { Json(new { privateData = "do-not-expose" }, HttpStatusCode.Forbidden), Json(new { results = "invalid" }) })
        {
            using var failedMail = new Stub(Token(), Json(new { results = new[] { Row() } }), emailResponse);
            var mailFailure = await Service(failedMail).SearchAsync(Query(), default);
            check(mailFailure.Events.Count == 1 && mailFailure.Warnings.Count == 0 && mailFailure.EnrichmentWarnings.Count == 1 &&
                mailFailure.Events[0].RelatedEmail is null && !mailFailure.EnrichmentWarnings[0].Contains("do-not-expose"),
                "email access or parsing failure preserves click evidence with a separate enrichment notice");
        }
        using var slowMail = new Stub(Token(), Json(new { results = new[] { Row() } })) { TimeoutOnRequest = 3 };
        var mailTimeout = await Service(slowMail).SearchAsync(Query(), default);
        check(mailTimeout.Events.Count == 1 && mailTimeout.Warnings.Count == 0 && mailTimeout.EnrichmentWarnings.Single().Contains("timed out"),
            "slow email enrichment does not discard already returned clicks");
        check(result.Events.All(e => e.RelatedEmail is null && e.Facts.Single(f => f.Label == "Email context").Value.Contains("No email matched")),
            "missing email history is explicit while every click remains available");
    }
    private sealed class Stub(params HttpResponseMessage[] responses) : HttpMessageHandler, IHttpClientFactory
    {
        private readonly Queue<HttpResponseMessage> queue = new(responses);
        public List<string> Urls { get; } = [];
        public List<string> Methods { get; } = [];
        public List<string?> Headers { get; } = [];
        public List<string?> Bodies { get; } = [];
        public bool Timeout { get; init; }
        public int? TimeoutOnRequest { get; init; }
        public HttpClient CreateClient(string name) => new(this, false) { MaxResponseContentBufferSize = name == "GraphIdentity" ? 65536 : 8 * 1024 * 1024 };
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Timeout || TimeoutOnRequest == Urls.Count + 1) throw new TaskCanceledException();
            Urls.Add(request.RequestUri!.AbsoluteUri); Methods.Add(request.Method.Method); Headers.Add(request.Headers.Authorization?.ToString());
            Bodies.Add(request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken));
            if (queue.Count == 0 && Bodies.Last()?.Contains("EmailEvents |") == true)
                return Json(new { results = Array.Empty<object>() });
            return queue.Dequeue();
        }
    }
}
