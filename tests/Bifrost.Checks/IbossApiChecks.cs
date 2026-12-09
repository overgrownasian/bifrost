using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;

internal static class IbossApiChecks
{
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-12-01T10:00:00Z"), End = Start.AddHours(1);
    private static IbossConnection Connection(params (string Key, string Value)[] overrides)
    {
        var values = new Dictionary<string, string?> { ["Iboss:Enabled"] = "true", ["Iboss:ApiKey"] = "synthetic-iboss-key" };
        foreach (var (key, value) in overrides) values["Iboss:" + key] = value;
        return new(new ConfigurationBuilder().AddInMemoryCollection(values).Build());
    }
    private static object Row(string user = "alex@example.org", string url = "https://site.example.org/path", string timestamp = "2026-12-01T10:15:00Z", string action = "blocked") =>
        new { timestamp, userName = user, sourceIp = "192.0.2.10", destinationUrl = url, category = "Technology", action, bytesTransferred = 42,
            urlLogId = 123, iboss = "connector.ibosscloud.com", accountSettingsId = 1001 };
    private sealed class Http : HttpMessageHandler, IHttpClientFactory
    {
        public List<(Uri Uri, string Auth, string Cookie, string Xsrf, HttpMethod Method)> Requests { get; } = [];
        public object[] Accounts { get; set; } = [new { accountSettingsId = 1001 }];
        public string Reporter { get; set; } = "reporter.ibosscloud.com";
        public string Gateway { get; set; } = "gateway.ibosscloud.com";
        public string? GatewayId { get; set; } = "1234";
        public int GatewayCount { get; set; } = 1;
        public object RecatResult { get; set; } = new { success = true, responseCode = 200, status = "Complete", categoryNames = "Entertainment", requestUuid = "11111111-2222-3333-4444-555555555555" };
        public List<JsonElement> Bodies { get; } = [];
        public Func<int, object> Page { get; set; } = _ => new { results = new[] { Row() }, hasNext = false };
        public Func<Uri, CancellationToken, Task<object>>? AsyncPage { get; set; }
        private int page;
        public HttpClient CreateClient(string name) => new(this, false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Content is not null) Bodies.Add(JsonSerializer.Deserialize<JsonElement>(await request.Content.ReadAsStringAsync(cancellationToken)));
            lock (Requests) Requests.Add((request.RequestUri!, request.Headers.Authorization?.ToString() ?? "", string.Join("", request.Headers.TryGetValues("Cookie", out var cookies) ? cookies : []),
                string.Join("", request.Headers.TryGetValues("X-XSRF-TOKEN", out var xsrf) ? xsrf : []), request.Method));
            object body = request.RequestUri!.AbsolutePath switch {
                "/ibcloud/web/users/mySettings" => Accounts,
                "/ibcloud/web/account/clusters" => new object[] { new { productFamily = "reports", members = new[] { new { primary = 1, cloudNode = new { adminInterfaceDns = Reporter } } } },
                    new { productFamily = "swg", members = Enumerable.Repeat(new { primary = 1, cloudNode = new { adminInterfaceDns = Gateway, cloudNodeId = GatewayId } }, GatewayCount).ToArray() } },
                "/ibreports/web/users/me" => new { id = 1 },
                IbossService.RecategorizationPath => RecatResult,
                IbossService.LogPath or IbossService.LogPath + "/next" => AsyncPage is not null ? await AsyncPage(request.RequestUri, cancellationToken) : Page(Interlocked.Increment(ref page)),
                _ => throw new Exception("Unexpected iboss request")
            };
            if (body is HttpStatusCode code) return new HttpResponseMessage(code) { Content = new StringContent("Do not echo synthetic-iboss-key") };
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(body)) };
            if (request.RequestUri.AbsolutePath == "/ibcloud/web/users/mySettings")
            { response.Headers.Add("Set-Cookie", "XSRF-TOKEN=cloud-token; Path=/; Secure"); response.Headers.Add("Set-Cookie", "CloudSession=cloud-only; Path=/; Secure"); }
            if (request.RequestUri.AbsolutePath == "/ibreports/web/users/me")
            { response.Headers.Add("Set-Cookie", "XSRF-TOKEN=reporter-token; Path=/; Secure"); response.Headers.Add("Set-Cookie", "ReportSession=reporter-only; Path=/; Secure"); }
            return response;
        }
    }
    private static Task<InvestigationResult> Search(Http http, string term = "alex", InvestigationKind kind = InvestigationKind.User, IbossConnection? connection = null, CancellationToken ct = default) =>
        new IbossService(http, connection ?? Connection()).SearchAsync(term, Start, End, kind, ct);

    public static async Task Run(Action<bool, string> check)
    {
        using var recat = new Http();
        var accepted = await new IbossService(recat, Connection(("SubscriptionKey", "synthetic-subscription"))).RecategorizeAsync("https://site.example.org/path", "analyst@example.org", "Hidden content\nPlease review", default);
        var body = recat.Bodies.Single();
        check(body.EnumerateObject().Count() == 5 && body.GetProperty("url").GetString() == "https://site.example.org/path" &&
            body.GetProperty("subscriptionKey").GetString() == "synthetic-subscription" && body.GetProperty("cloudNodeId").GetString() == "1234" &&
            body.GetProperty("email").GetString() == "analyst@example.org" && body.GetProperty("note").GetString() == "Hidden content\nPlease review",
            "legacy recategorization sends the subscription key and discovered node ID with email separate from the reason");
        check(recat.Requests.Count == 3 && recat.Requests.Take(2).All(r => r.Method == HttpMethod.Get && r.Auth == "Bearer synthetic-iboss-key") &&
            recat.Requests[^1] is var post && post.Method == HttpMethod.Post && post.Uri.Host == "api.ibosscloud.com" && post.Uri.AbsolutePath == IbossService.RecategorizationPath &&
            post.Auth == "Token synthetic-iboss-key" && post.Xsrf == "cloud-token" && post.Cookie.Contains("CloudSession") && post.Uri.Query.Trim('?').Length == 0,
            "legacy recategorization submits once to the cloud API using Token and the cloud session without gateway lookups or URL credentials");
        check(accepted.CategoryNames == "Entertainment" && accepted.RequestId == "11111111-2222-3333-4444-555555555555",
            "accepted requests return the provider category and reference without equating Complete to a category change");
        using var missingKey = new Http(); var keyRejected = false;
        try { await new IbossService(missingKey, Connection()).RecategorizeAsync("site.example.org", "analyst@example.org", "Review", default); }
        catch (IbossException error) { keyRejected = error.Message.Contains("subscription key"); }
        check(keyRejected && missingKey.Requests.Count == 0, "missing recategorization key directs the administrator to Settings before making requests");
        foreach (var mode in new[] { "missing-node", "invalid-node", "multiple-nodes" }) {
            using var rejectedRecat = new Http { GatewayId = mode == "missing-node" ? null : mode == "invalid-node" ? "-1" : "1234", GatewayCount = mode == "multiple-nodes" ? 2 : 1 };
            var rejected = false;
            try { await new IbossService(rejectedRecat, Connection(("SubscriptionKey", "synthetic-subscription"))).RecategorizeAsync("site.example.org", "analyst@example.org", "Review", default); }
            catch (IbossException) { rejected = true; }
            check(rejected && rejectedRecat.Bodies.Count == 0, "recategorization fails closed before submission: " + mode);
        }
        foreach (var providerResult in new object[] { new { success = false, responseCode = 200 }, new { success = true, responseCode = 403 }, new { success = true }, new { success = true, responseCode = "200" }, new { success = true, responseCode = 200, error = "synthetic-iboss-key" }, new { }, HttpStatusCode.Unauthorized, HttpStatusCode.UnprocessableEntity }) {
            using var rejectedRecat = new Http { RecatResult = providerResult }; var rejected = false;
            try { await new IbossService(rejectedRecat, Connection(("SubscriptionKey", "synthetic-subscription"))).RecategorizeAsync("site.example.org", "analyst@example.org", "Review", default); }
            catch (IbossException error) { rejected = !error.Message.Contains("synthetic-iboss-key"); }
            check(rejected && rejectedRecat.Bodies.Count == 1, "legacy rejection or unsupported response cannot be reported as success, expose a credential, or trigger another submission");
        }
        using var hostnameRecat = new Http { Gateway = "untrusted.example.org" };
        await new IbossService(hostnameRecat, Connection(("SubscriptionKey", "synthetic-subscription"))).RecategorizeAsync("site.example.org", "analyst@example.org", "Review", default);
        check(hostnameRecat.Bodies.Single().GetProperty("url").GetString() == "https://site.example.org" && hostnameRecat.Requests.All(r => r.Uri.Host == "api.ibosscloud.com"),
            "hostname evidence becomes an HTTPS URL and recategorization never forwards credentials to a discovered gateway host");
        foreach (var invalid in new[] { "javascript:alert(1)", "https://name:secret@example.org", "https://example.org\nHeader:injection", "not a url" })
            check(!IbossRecategorization.ValidUrl(invalid), "recategorization rejects unsafe/non-URL targets");
        using var progressHttp = new Http { Page = page => page == 1 ? new { results = new[] { Row() }, hasNext = true, token = "next" } : new { results = new[] { Row(url: "https://site.example.org/second", timestamp: "2026-12-01T10:16:00Z") }, hasNext = false, token = "" } };
        var counts = new List<int>();
        await new IbossService(progressHttp, Connection()).SearchAsync("alex", Start, End, InvestigationKind.User, default, page => { counts.Add(page.Events.Count); return Task.CompletedTask; });
        check(counts.SequenceEqual(new[] { 1, 2 }), "iboss publishes retained evidence after each page rather than waiting for the complete scan");
        using var http = new Http(); var result = await Search(http); var row = result.Events.Single();
        check(result.Warnings.Count == 0 && result.RecordsScanned == 1 && result.SearchSources.SequenceEqual(new[] { "iboss API" }), "direct iboss reports its provenance and scanned count");
        check(row.Source == "iboss_api" && row.Provider == "iboss" && row.Account == "alex@example.org" && row.Timestamp == Start.AddMinutes(15) &&
            row.Title == "Web request blocked: site.example.org" && row.BehaviorCategories.Contains("web-browsing") && !row.IsDetection &&
            row.SourceIps.SequenceEqual(new[] { "192.0.2.10" }) && row.Facts.Any(f => f.Label == "Total bytes" && f.Value == "42") &&
            row.Facts.All(f => f.Label != "Adlumin event time"), "SDK URL rows enrich user, time, outcome, category, source IP and traffic counters without inventing detections");
        check(row.Raw.GetRawText() == JsonSerializer.Serialize(Row()) && row.WebRequestId is not null, "iboss originals remain intact with a native request identity when fully reported");
        check(http.Requests.All(r => r.Method == HttpMethod.Get && r.Auth == "Bearer synthetic-iboss-key" && !r.Uri.Query.Contains("synthetic-iboss-key")) &&
            !http.Requests[0].Uri.Query.Contains("accountSettingsId") && http.Requests[1].Uri.Query.Contains("accountSettingsId=1001"), "iboss sends the API token as Bearer on every cloud/reporter request and scopes discovery to the selected account");
        var query = QueryHelpers.ParseQuery(http.Requests[^1].Uri.Query);
        check(query["pageSize"] == "500" && query["usernames"] == "alex*" && !query.ContainsKey("url") &&
            query["sortBy"] == "DATE" && query["orderAscending"] == "false" &&
            long.Parse(query["startDate"].ToString()) == Start.ToUnixTimeMilliseconds() &&
            long.Parse(query["endDate"].ToString()) == End.ToUnixTimeMilliseconds() && query["accountSettingsId"] == "1001",
            "iboss v2 filters users and the UTC millisecond window on the server with newest events first");
        check(http.Requests[1].Cookie.Contains("CloudSession") && http.Requests[1].Xsrf == "cloud-token" &&
            http.Requests[2].Cookie == "" && http.Requests[2].Xsrf == "cloud-token" && http.Requests[3].Cookie.Contains("ReportSession") &&
            !http.Requests[3].Cookie.Contains("CloudSession") && http.Requests[3].Xsrf == "reporter-token", "iboss session cookies are host-scoped and reporter XSRF takes precedence on GET requests");
        var recent = Row(timestamp: "2026-12-01T12:10:00Z"); var boundary = Row(timestamp: "2026-12-01T11:30:00Z");
        using var chunks = new Http { AsyncPage = (uri, ct) => {
            var parameters = QueryHelpers.ParseQuery(uri.Query);
            object response = uri.AbsolutePath.EndsWith("/next") ? new { results = new[] { Row(timestamp: "2026-12-01T11:45:00Z") }, hasNext = false }
                : long.Parse(parameters["startDate"].ToString()) == Start.AddMinutes(90).ToUnixTimeMilliseconds() ? new { results = new[] { recent, boundary }, hasNext = true, token = "window-cursor" }
                : long.Parse(parameters["startDate"].ToString()) == Start.AddMinutes(30).ToUnixTimeMilliseconds() ? new { results = new[] { boundary, Row(timestamp: "2026-12-01T11:10:00Z") }, hasNext = false }
                : new { results = Array.Empty<object>(), hasNext = false };
            return Task.FromResult(response);
        } };
        var chunkCounts = new List<int>();
        var chunked = await new IbossService(chunks, Connection()).SearchAsync("alex", Start, Start.AddHours(2.5), InvestigationKind.User, default,
            page => { chunkCounts.Add(page.Events.Count); return Task.CompletedTask; });
        var windows = chunks.Requests.Where(r => r.Uri.AbsolutePath == IbossService.LogPath).Select(r => QueryHelpers.ParseQuery(r.Uri.Query)).OrderByDescending(q => long.Parse(q["startDate"].ToString())).ToArray();
        check(windows.Length == 3 && windows.Select(q => long.Parse(q["startDate"].ToString())).SequenceEqual(new[] { Start.AddMinutes(90).ToUnixTimeMilliseconds(), Start.AddMinutes(30).ToUnixTimeMilliseconds(), Start.ToUnixTimeMilliseconds() }) &&
            windows.Select(q => long.Parse(q["endDate"].ToString())).SequenceEqual(new[] { Start.AddMinutes(150).ToUnixTimeMilliseconds(), Start.AddMinutes(90).ToUnixTimeMilliseconds(), Start.AddMinutes(30).ToUnixTimeMilliseconds() }) &&
            chunks.Requests.Count(r => r.Uri.AbsolutePath.EndsWith("/next") && QueryHelpers.ParseQuery(r.Uri.Query)["token"] == "window-cursor") == 1 && windows.All(q => q["usernames"] == "alex*"),
            "iboss keeps each window's cursor independent, with no time gaps and a clipped final window");
        check(chunked.Warnings.Count == 0 && chunked.Events.Count == 4 && chunked.RecordsScanned == 5 && chunkCounts.Count == 4 && chunkCounts[^1] == 4 && chunkCounts.SequenceEqual(chunkCounts.Order()) &&
            chunked.Events.Select(e => e.Timestamp).SequenceEqual(chunked.Events.Select(e => e.Timestamp).OrderDescending()),
            "iboss streams cumulative matches across windows and removes duplicates on shared boundaries");
        using var emptyChunks = new Http { Page = _ => new { results = Array.Empty<object>(), hasNext = false } };
        var emptyWeek = await new IbossService(emptyChunks, Connection()).SearchAsync("example.org", Start, Start.AddDays(7), InvestigationKind.URL, default);
        var weekWindows = emptyChunks.Requests.Where(r => r.Uri.AbsolutePath == IbossService.LogPath).Select(r => QueryHelpers.ParseQuery(r.Uri.Query)).OrderByDescending(q => long.Parse(q["startDate"].ToString())).ToArray();
        check(emptyWeek.Warnings.Count == 0 && emptyWeek.Events.Count == 0 && weekWindows.Length == 24 &&
            weekWindows.All(q => q["url"] == "example.org" && !q.ContainsKey("usernames") && long.Parse(q["endDate"].ToString()) - long.Parse(q["startDate"].ToString()) == TimeSpan.FromHours(7).TotalMilliseconds) &&
            long.Parse(weekWindows[0]["endDate"].ToString()) == Start.AddDays(7).ToUnixTimeMilliseconds() && long.Parse(weekWindows[^1]["startDate"].ToString()) == Start.ToUnixTimeMilliseconds(),
            "empty windows are valid, URL contains filters persist and long lookbacks use at most 24 initial requests");
        using var chunkLimit = new Http { Page = _ => new { results = Array.Empty<object>(), hasNext = false } };
        var windowLimit = await new IbossService(chunkLimit, Connection(("MaxPages", "2"))).SearchAsync("alex", Start, Start.AddHours(3), InvestigationKind.User, default);
        check(windowLimit.Warnings.Single().Contains("page limit") && chunkLimit.Requests.Count == 5,
            "the page budget applies to the whole investigation rather than resetting for every window");
        var firstRetained = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var chunkTimeout = new Http { AsyncPage = async (uri, ct) => {
            if (long.Parse(QueryHelpers.ParseQuery(uri.Query)["startDate"].ToString()) == Start.AddHours(2).ToUnixTimeMilliseconds()) return new { results = new[] { recent }, hasNext = false };
            await firstRetained.Task.WaitAsync(ct); throw new TaskCanceledException();
        } };
        var failedWindow = await new IbossService(chunkTimeout, Connection()).SearchAsync("alex", Start, Start.AddHours(3), InvestigationKind.User, default,
            result => { if (result.Events.Count > 0) firstRetained.TrySetResult(); return Task.CompletedTask; });
        check(failedWindow.Events.Count == 1 && failedWindow.Warnings.Single().Contains("timed out"),
            "a later window timing out retains earlier evidence and never reports complete coverage");
        using var wrongWindow = new Http { Page = _ => new { results = new[] { Row() }, hasNext = false } };
        var enforcedWindows = await new IbossService(wrongWindow, Connection()).SearchAsync("alex", Start, Start.AddHours(2), InvestigationKind.User, default);
        check(enforcedWindows.Events.Count == 1 && enforcedWindows.Warnings.Single().Contains("1 rows"),
            "iboss verifies each smaller time window locally even if the reporter ignores the time filter");
        var fourStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var concurrent = 0; var maxConcurrent = 0;
        using var parallel = new Http { AsyncPage = async (uri, ct) => {
            var active = Interlocked.Increment(ref concurrent);
            lock (fourStarted) { maxConcurrent = Math.Max(maxConcurrent, active); if (maxConcurrent == 4) fourStarted.TrySetResult(); }
            try { await fourStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), ct); return new { results = Array.Empty<object>(), hasNext = false }; }
            finally { Interlocked.Decrement(ref concurrent); }
        } };
        var parallelResult = await new IbossService(parallel, Connection()).SearchAsync("alex", Start, Start.AddHours(8), InvestigationKind.User, default);
        check(parallelResult.Warnings.Count == 0 && maxConcurrent == 4 && parallel.Requests.Count == 11,
            "iboss processes four windows concurrently and never exceeds that request concurrency");
        var cef = EventNormalizer.Normalize(IbossChecks.Sample(IbossChecks.Extension.Replace("urlLogId=40212", "urlLogId=123")
            .Replace("logTime=2026-11-15 time=17:25:12", "logTime=2026-12-01 time=10:15:00")), "endpoint_data", new());
        check(cef.WebRequestId == row.WebRequestId, "iboss CEF and direct API identity use gateway, native log ID and request time rather than collection time");

        using var matching = new Http { Page = _ => new { results = new[] { Row(), Row("someone", "https://site.example.org/alex"), Row("alex2"), Row("alex", timestamp: "2026-12-01T09:00:00Z"), Row("alex", timestamp: "bad") }, hasNext = false } };
        var exact = await Search(matching);
        check(exact.Events.Count == 1 && exact.RecordsScanned == 5 && exact.Warnings.Single().Contains("2 rows"), "iboss ignores username substrings and URL mentions while rejecting out-of-window and invalid times");
        using var contains = new Http { Page = _ => new { results = new[] { Row(), Row("someone", "https://different.example.org/path"), Row("alex", "https://site.example.org/other") }, hasNext = false } };
        var urls = await Search(contains, "EXAMPLE.ORG/PATH", InvestigationKind.URL);
        check(urls.Events.Count == 2 && urls.Events.Select(e => e.Account).Distinct().Count() == 2 && urls.Events.All(e => e.UrlActivity?.Urls.Count > 0), "iboss URL contains search finds multiple visiting users and enriches the matched destinations");
        var urlQuery = QueryHelpers.ParseQuery(contains.Requests[^1].Uri.Query);
        check(urlQuery["url"] == "EXAMPLE.ORG/PATH" && !urlQuery.ContainsKey("usernames"), "URL investigations pass the contains fragment to iboss without a user restriction");
        using var disabled = new Http();
        check((await Search(disabled, connection: Connection(("Enabled", "false")))).Events.Count == 0 &&
            (await Search(disabled, kind: InvestigationKind.IP)).SearchSources.Count == 0 && disabled.Requests.Count == 0, "disabled iboss and unsupported investigation kinds make no requests");

        const string cursor = "opaque+/cursor?&startDate=0#value";
        using var paged = new Http { Page = page => new { results = new[] { Row(url: "https://site.example.org/" + page) }, hasNext = page == 1, token = cursor } };
        var pages = await Search(paged);
        var nextQuery = QueryHelpers.ParseQuery(paged.Requests[^1].Uri.Query);
        check(pages.Events.Count == 2 && pages.Warnings.Count == 0 && paged.Requests[^1].Uri.AbsolutePath == IbossService.LogPath + "/next" &&
            nextQuery.Count == 2 && nextQuery["token"] == cursor && nextQuery["accountSettingsId"] == "1001",
            "iboss follows opaque cursor pagination after short pages without letting tokens inject query parameters");
        using var limited = new Http { Page = _ => new { results = new[] { Row() }, hasNext = true, token = "next" } };
        var limit = await Search(limited, connection: Connection(("MaxPages", "1")));
        check(limit.Events.Count == 1 && limit.Warnings.Single().Contains("page limit"), "iboss retains partial results and explains a page limit");
        using var repeated = new Http { Page = _ => new { results = new[] { Row() }, hasNext = true, token = "next" } };
        var repeat = await Search(repeated);
        check(repeat.Events.Count == 1 && repeat.Warnings.Single().Contains("repeated") && repeated.Requests.Count == 5, "iboss repeated pages stop boundedly without duplicating evidence");
        using var failed = new Http { Page = page => page == 1 ? new { results = new[] { Row() }, hasNext = true, token = "next" } : HttpStatusCode.Unauthorized };
        var failure = await Search(failed);
        check(failure.Events.Count == 1 && failure.Warnings.Single().Contains("API token") && !failure.Warnings.Single().Contains("synthetic-iboss-key"), "later iboss failures preserve collected evidence without exposing credentials or error bodies");
        using var timeout = new Http { Page = page => page == 1 ? new { results = new[] { Row() }, hasNext = true, token = "next" } : throw new TaskCanceledException() };
        var timed = await Search(timeout);
        check(timed.Events.Count == 1 && timed.Warnings.Single().Contains("timed out"), "iboss timeouts keep already fetched matches and report partial coverage");
        using var malformed = new Http { Page = _ => new { data = new[] { Row() } } };
        check((await Search(malformed)).Warnings.Single().Contains("unsupported"), "unsupported iboss response shapes cannot masquerade as zero matches");
        using var wrongTenant = new Http { Page = _ => new { results = new[] { new { timestamp = Start.ToString("O"), userName = "alex", accountSettingsId = 2002 } }, hasNext = false } };
        var foreign = await Search(wrongTenant);
        check(foreign.Events.Count == 0 && foreign.Warnings.Count == 1, "iboss rows explicitly attributed to another account are excluded");

        using var untrusted = new Http { Reporter = "ibosscloud.com.attacker.example" };
        check((await Search(untrusted)).Warnings.Single().Contains("outside") && untrusted.Requests.Count == 2, "a discovered host cannot redirect the iboss API key outside the configured cloud domain");
        using var multi = new Http { Accounts = [new { accountSettingsId = 1001 }, new { accountSettingsId = 2002 }] };
        check((await Search(multi)).Warnings.Single().Contains("multiple accounts") && multi.Requests.Count == 1, "multi-account keys require explicit account selection");
        using var selected = new Http { Accounts = [new { accountSettingsId = 1001 }, new { accountSettingsId = 2002 }], Reporter = "reports.example.org" };
        check((await Search(selected, connection: Connection(("AccountId", "1001"), ("ReporterHost", "reports.example.org")))).Events.Count == 1 &&
            selected.Requests[^1].Uri.Host == "reports.example.org", "explicit account and reporter settings support verified alternate deployments");
        using var test = new Http(); var message = await new IbossService(test, Connection()).TestAsync(default);
        check(message.Contains("1001") && message.Contains("reporter.ibosscloud.com") && test.Requests[^1].Uri.Query.Contains("pageSize=1"), "connection test verifies discovery and a bounded filtered reporter read");
        check(SettingsCatalog.Fields.Single(f => f.Key == "Iboss:ApiKey").Secret && SettingsCatalog.Fields.Single(f => f.Key == "Iboss:SubscriptionKey").Secret &&
            new[] { "https://api.ibosscloud.com", "api.ibosscloud.com:443", "api.ibosscloud.com/path", "127.0.0.1", "api.ibosscloud.com\r\n" }.All(h => !IbossConnection.ValidHost(h)), "iboss credentials are write-only settings and host configuration rejects URL/header injection");
        check(Connection().ApiToken == "synthetic-iboss-key", "iboss retains the existing encrypted credential setting after renaming its label to API token");
        check(LocalEnvironment.Parse("IBOSS_SUBSCRIPTION_KEY=synthetic-subscription")["Iboss:SubscriptionKey"] == "synthetic-subscription",
            "new installations can bootstrap the legacy subscription key into managed encrypted settings");
        var native = new { logTime = Start.AddMinutes(15).ToUnixTimeMilliseconds(), username = "alex@example.org", sourceIpAddress = "192.0.2.10", url = "https://site.example.org/path",
            categoryNamesSeparatedBySemicolons = "Technology;Research", action = "Allowed", totalByteUsage = 42, urlLogEntryId = 123, iboss = "connector.ibosscloud.com" };
        using var nativeHttp = new Http { Page = _ => new { results = new[] { native }, hasNext = false } };
        var nativeResult = await Search(nativeHttp);
        check(nativeResult.Events.Count == 1 && nativeResult.Warnings.Count == 0 && nativeResult.Events[0].Timestamp == Start.AddMinutes(15) &&
            nativeResult.Events[0].WebRequestId == row.WebRequestId && nativeResult.Events[0].Facts.Any(f => f.Label == "Categories" && f.Value == "Technology;Research"),
            "live iboss v2 responses and epoch-millisecond timestamps enrich native usernames, categories and request IDs");
        using var nativePages = new Http { Page = page => new { results = page == 1 ? Enumerable.Range(0, IbossService.PageSize).Select(i => native with { urlLogEntryId = i }).ToArray() : [], hasNext = page == 1, token = "next" } };
        var nativePaged = await Search(nativePages);
        check(nativePaged.Events.Count == IbossService.PageSize && nativePaged.Warnings.Count == 0 && nativePages.Requests.Count == 5,
            "iboss uses hasNext rather than page length to terminate filtered pagination");
        using var invalidNative = new Http { Page = _ => new { results = new[] { native with { logTime = long.MaxValue } }, hasNext = false } };
        check((await Search(invalidNative)).Events.Count == 0, "invalid iboss epoch values cannot escape timestamp validation");
        using var missingCursor = new Http { Page = _ => new { results = new[] { Row() }, hasNext = true } };
        var missing = await Search(missingCursor);
        check(missing.Events.Count == 1 && missing.Warnings.Single().Contains("pagination token") && missingCursor.Requests.Count == 4,
            "iboss preserves matches but reports incomplete evidence when a continuation token is missing");
        using var missingStatus = new Http { Page = _ => new { results = new[] { Row() } } };
        check((await Search(missingStatus)).Warnings.Single().Contains("pagination status"), "missing pagination metadata cannot masquerade as complete evidence");
        using var emptyPage = new Http { Page = _ => new { results = Array.Empty<object>(), hasNext = true, token = "next" } };
        check((await Search(emptyPage)).Warnings.Single().Contains("empty page") && emptyPage.Requests.Count == 4, "empty continuation pages stop with an incomplete notice");
        using var unavailable = new Http { Page = _ => HttpStatusCode.NotFound };
        check((await Search(unavailable)).Warnings.Single().Contains("filtered v2") && unavailable.Requests.Count == 4, "unsupported reporters do not silently fall back to district-wide scanning");
        using var encoded = new Http();
        await Search(encoded, " alex+test@example.org&url=other ");
        var encodedQuery = QueryHelpers.ParseQuery(encoded.Requests[^1].Uri.Query);
        check(encodedQuery["usernames"] == "alex+test@example.org&url=other" && !encodedQuery.ContainsKey("url"), "user predicates are trimmed and encoded as a single value");
        using var identities = new Http { Page = _ => new { results = new[] { Row("alex"), Row("DOMAIN\\alex"), Row("alex@example.org"), Row("alex2"), Row("notalex") }, hasNext = false } };
        check((await Search(identities)).Events.Count == 3, "local identity verification accepts qualified accounts returned by the provider but rejects similar usernames");
        using var downLevel = new Http { Page = _ => new { results = new[] { Row("DOMAIN\\alex"), Row("OTHER\\alex"), Row("DOMAIN\\alex2") }, hasNext = false } };
        var downLevelResult = await Search(downLevel, "DOMAIN\\alex");
        check(downLevelResult.Events.Count == 1 && QueryHelpers.ParseQuery(downLevel.Requests[^1].Uri.Query)["usernames"] == "DOMAIN\\alex",
            "explicit DOMAIN\\user lookups keep the supplied domain and use no wildcard");
        using var qualified = new Http { Page = _ => new { results = new[] { Row("alex@example.org"), Row("alex@other.example"), Row("alex") }, hasNext = false } };
        var qualifiedResult = await Search(qualified, "alex@example.org");
        check(qualifiedResult.Events.Count == 1 && QueryHelpers.ParseQuery(qualified.Requests[^1].Uri.Query)["usernames"] == "alex@example.org",
            "qualified user searches retain the exact domain rather than merging unrelated accounts");
        foreach (var invalid in new[] { "Bearer synthetic-secret", "Token synthetic-secret", "synthetic\r\nX-Injected: header", "synthetic\ttoken", "synthetic\u00e9" })
        {
            using var rejected = new Http();
            var bad = await Search(rejected, connection: Connection(("ApiKey", invalid)));
            check(rejected.Requests.Count == 0 && bad.Warnings.Single().Contains("only the iboss API Token") && !bad.Warnings.Single().Contains(invalid),
                "invalid iboss token formatting is rejected before sending and without disclosing the supplied value");
        }
    }
}
