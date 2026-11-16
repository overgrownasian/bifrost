using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;

internal static class GraphSignInChecks
{
    private static readonly DateTimeOffset End = DateTimeOffset.UtcNow;
    private static GraphSignInQuery Query(string account = "alex@example.com") => new() { Account = account, Start = End.AddHours(-1), End = End };
    private static string Record(string id = "first", string account = "alex@example.com", int code = 0, DateTimeOffset? occurred = null) => JsonSerializer.Serialize(new {
        id, userPrincipalName = account, createdDateTime = occurred ?? End.AddMinutes(-10), appDisplayName = "Bifrost",
        status = new { errorCode = code }, ipAddress = "192.0.2.1", deviceDetail = new { displayName = "WS-01" },
        correlationId = "correlation", extra = "<img src=x onerror=alert(1)>"
    });
    private static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK) => new(status) { Content = new StringContent(json) };
    private static HttpResponseMessage Token() => Json("""{"access_token":"test-token"}""");
    private static string Page(string records = "", string? next = null) => "{\"value\":[" + records + "]" +
        (next is null ? "" : ",\"@odata.nextLink\":" + JsonSerializer.Serialize(next)) + "}";
    private static GraphSignInService Service(Stub handler, bool demo = false) => new(handler,
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["AzureAd:TenantId"] = "11111111-1111-1111-1111-111111111111",
            ["AzureAd:ClientId"] = "22222222-2222-2222-2222-222222222222", ["AzureAd:ClientSecret"] = "test-secret&value"
        }).Build(), new AccessMode(demo));

    public static async Task Run(Action<bool, string> check)
    {
        const string next = "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=next";
        using var good = new Stub(Token(), Json(Page(Record(), next)), Json(Page(Record("second", code: 70016) + "," + Record())));
        var result = await Service(good).SearchAsync(Query(), default);
        var tokenForm = QueryHelpers.ParseQuery(good.Bodies[0]!);
        var filter = QueryHelpers.ParseQuery(new Uri(good.Urls[1]).Query)["$filter"].ToString();
        check(good.Urls[0] == "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/token" &&
            tokenForm["scope"] == "https://graph.microsoft.com/.default" && tokenForm["grant_type"] == "client_credentials" &&
            tokenForm["client_secret"] == "test-secret&value" && good.Headers.Skip(1).All(h => h == "Bearer test-token"),
            "Graph uses tenant-scoped client credentials and server-side bearer authentication");
        check(filter.Contains("userPrincipalName eq 'alex@example.com'") && filter.Contains("createdDateTime ge ") && filter.Contains("createdDateTime le ") &&
            result.Events.Count == 2 && result.Warnings.Count == 0 && good.Urls[2] == next,
            "Graph filters the exact account and time range, follows paging and deduplicates stable IDs");
        check(result.Events.All(e => e.Source == "microsoft_graph" && e.Provider == "Microsoft Entra (Graph)" && e.Id.StartsWith("graph:")) &&
            result.Events.Single(e => e.Id == "graph:first").Title == "Sign-in succeeded: Bifrost" &&
            result.Events.Single(e => e.Id == "graph:second").Title == "Sign-in authorization pending: Bifrost" &&
            result.Events.All(e => e.Raw.GetProperty("extra").GetString()!.StartsWith("<img") && e.Ips.Single() == "192.0.2.1" && e.Devices.Single() == "WS-01" && !e.IsDetection),
            "Graph reuses sign-in interpretation, preserves raw evidence and keeps distinct provenance");
        using var unnamedClient = new Stub(Token(), Json(Page(Record().Replace("\"appDisplayName\":\"Bifrost\"", "\"appId\":\"22222222-2222-2222-2222-222222222222\""))));
        check((await Service(unnamedClient).SearchAsync(Query(), default)).Events.Single().Title == "Sign-in succeeded: Bifrost",
            "Graph sign-ins can identify the configured Bifrost application when its display name is absent");

        using var invalid = new Stub();
        await Service(invalid).SearchAsync(Query("alex"), default);
        await Service(invalid).SearchAsync(Query("alex@example.com' or true"), default);
        var wide = Query(); wide.Start = End.AddDays(-8);
        await Service(invalid).SearchAsync(wide, default);
        await Service(invalid, demo: true).SearchAsync(Query(), default);
        check(invalid.Urls.Count == 0, "Graph rejects invalid accounts, unbounded windows and demo access before any external request");

        using var quoted = new Stub(Token(), Json(Page()));
        await Service(quoted).SearchAsync(Query("o'brien@example.com"), default);
        check(QueryHelpers.ParseQuery(new Uri(quoted.Urls[1]).Query)["$filter"].ToString().Contains("eq 'o''brien@example.com'"),
            "Graph escapes legitimate apostrophes in OData account literals");

        using var mismatch = new Stub(Token(), Json(Page(Record("wrong", "another@example.com") + "," +
            Record("old", occurred: End.AddDays(-2)) + ",{}")));
        var skipped = await Service(mismatch).SearchAsync(Query(), default);
        check(skipped.Events.Count == 0 && skipped.Warnings.Count == 1, "Graph rejects out-of-scope and malformed records instead of attaching them to the investigated user");

        foreach (var link in new[] { "https://evil.example/steal", "https://graph.microsoft.com.evil.example/v1.0/auditLogs/signIns", "http://graph.microsoft.com/v1.0/auditLogs/signIns", "https://graph.microsoft.com/v1.0/users", "https://user@graph.microsoft.com/v1.0/auditLogs/signIns" })
        {
            using var unsafeNext = new Stub(Token(), Json(Page(Record(), link)));
            var partial = await Service(unsafeNext).SearchAsync(Query(), default);
            check(unsafeNext.Urls.Count == 2 && partial.Events.Count == 1 && partial.Warnings.Single().Contains("continuation"),
                "Graph never sends bearer tokens to an unapproved continuation destination");
        }
        using var repeated = new Stub(Token(), Json(Page(Record(), next)), Json(Page(Record(), next)));
        check((await Service(repeated).SearchAsync(Query(), default)).Warnings.Single().Contains("repeated") && repeated.Urls.Count == 3,
            "Graph repeated continuation stops with partial evidence");
        using var denied = new Stub(Token(), Json(Page(Record(), next)), Json("private diagnostic", HttpStatusCode.Forbidden));
        var denial = await Service(denied).SearchAsync(Query(), default);
        check(denial.Events.Count == 1 && denial.Warnings.Single().Contains("AuditLog.Read.All") && !denial.Warnings.Single().Contains("private"),
            "Graph permission failure names the application permission and preserves earlier pages without exposing diagnostics");
        using var tokenDenied = new Stub(Json("private diagnostic", HttpStatusCode.BadRequest));
        var noToken = await Service(tokenDenied).SearchAsync(Query(), default);
        check(noToken.Events.Count == 0 && tokenDenied.Urls.Count == 1 && !noToken.Warnings.Single().Contains("private"),
            "Graph token acquisition failure never sends an unauthenticated Graph request");
        foreach (var (response, expected) in new[] { (Json("{}", HttpStatusCode.TooManyRequests), "rate limiting"),
            (Json("{}", HttpStatusCode.Unauthorized), "rejected"), (Json("{}"), "unreadable"),
            (Json("not-json"), "unreadable"), (Json(new string('x', 4 * 1024 * 1024 + 1)), "size limit") })
        {
            using var failed = new Stub(Token(), response);
            var failure = await Service(failed).SearchAsync(Query(), default);
            check(failure.Events.Count == 0 && failure.Warnings.Single().Contains(expected) && failed.Urls.Count == 2,
                "Graph " + expected + " response fails safely without automatic retries");
        }
        using var cap = new Stub(Token(), Json(Page(Record(), next)), Json(Page(Record(), next + "2")),
            Json(Page(Record(), next + "3")), Json(Page(Record(), next + "4")));
        check((await Service(cap).SearchAsync(Query(), default)).Warnings.Single().Contains("four-page") && cap.Urls.Count == 5,
            "Graph pagination has a bounded request budget and explicit completeness warning");
        using var many = new Stub(Token(), Json(Page(string.Join(",", Enumerable.Range(1, 1001).Select(i => Record(i.ToString()))))));
        var capped = await Service(many).SearchAsync(Query(), default);
        check(capped.Events.Count == 1000 && capped.Warnings.Single().Contains("1,000-record"), "Graph caps retained evidence even when a page exceeds the requested size");
        using var timeout = new Stub { Timeout = true };
        var authorizationTimeout = await Service(timeout).SearchAsync(Query(), default);
        check(authorizationTimeout.Warnings.Single().Contains("authorization timed out") && authorizationTimeout.Warnings.Single().Contains("No sign-in records"),
            "Graph distinguishes an authorization timeout before querying sign-ins");
        using var pageTimeout = new Stub(Token()) { TimeoutOnRequest = 2 };
        var firstPageTimeout = await Service(pageTimeout).SearchAsync(Query(), default);
        check(firstPageTimeout.Events.Count == 0 && firstPageTimeout.Warnings.Single().Contains("page 1 timed out") &&
            firstPageTimeout.Warnings.Single().Contains("No sign-in records"), "first Graph page timeout is explicit rather than an empty successful result");
        using var laterTimeout = new Stub(Token(), Json(Page(Record(), next))) { TimeoutOnRequest = 3 };
        var partialTimeout = await Service(laterTimeout).SearchAsync(Query(), default);
        check(partialTimeout.Events.Single().Id == "graph:first" && partialTimeout.Warnings.Single().Contains("page 2 timed out") &&
            partialTimeout.Warnings.Single().Contains("1 returned sign-in record is partial"), "a slow continuation preserves earlier Graph records and identifies the timed-out page");
        using var cancel = new CancellationTokenSource(); cancel.Cancel();
        try { await Service(timeout).SearchAsync(Query(), cancel.Token); throw new Exception("Expected cancellation"); }
        catch (OperationCanceledException) { check(true, "Graph caller cancellation is not swallowed"); }
    }

    private sealed class Stub(params HttpResponseMessage[] responses) : HttpMessageHandler, IHttpClientFactory
    {
        private readonly Queue<HttpResponseMessage> queue = new(responses);
        public List<string> Urls { get; } = [];
        public List<string?> Bodies { get; } = [];
        public List<string?> Headers { get; } = [];
        public bool Timeout { get; init; }
        public int? TimeoutOnRequest { get; init; }
        public HttpClient CreateClient(string name) => new(this, false) { MaxResponseContentBufferSize = name == "GraphIdentity" ? 64 * 1024 : 4 * 1024 * 1024 };
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Timeout || TimeoutOnRequest == Urls.Count + 1) throw new TaskCanceledException();
            Urls.Add(request.RequestUri!.AbsoluteUri);
            Headers.Add(request.Headers.Authorization?.ToString());
            Bodies.Add(request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken));
            if (queue.Count == 0) throw new Exception("Unexpected extra Graph request");
            return queue.Dequeue();
        }
    }
}
