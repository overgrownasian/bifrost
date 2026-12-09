using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

internal static class UrlInvestigationChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        SecurityEvent Event(object raw) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(raw), "endpoint_data", new());
        bool Match(SecurityEvent item, string term) => InvestigationSearch.Matches(item, term, InvestigationKind.URL);
        var raw = new { timewritten = DateTimeOffset.UtcNow.AddMinutes(-1), id = "url-cef",
            message_raw = "CEF:0|iboss|Threat Console|10.4|WEB_LOG|||request=https://ws.chatgpt.com/path?q=Review suser=alex@example.com act=Allowed requestMethod=CONNECT src=192.0.2.10 flexString2=WEB_LOG flexString2Label=LogType" };
        var web = Event(raw);
        check(Match(web, "hatGP") && Match(web, "/path?q=Review") && Match(web, "WS.CHATGPT.COM") && !Match(web, "other.example.com"),
            "URL investigation matches case-insensitive literal substrings, including mid-word, path and query text");
        check(!Match(web, "*") && !Match(web, "alex@example.com") && !Match(web, "CONNECT"), "URL input is literal text and never matches usernames or other log fields");
        var enriched = UrlEvidence.Enrich(web, "hatgp");
        check(enriched.UrlActivity is { Kind: "request", Outcome: "allowed" } && enriched.Account == "alex@example.com" && enriched.Raw.GetRawText() == web.Raw.GetRawText(),
            "iboss URL enrichment retains actor, request outcome and original log");
        var clickRaw = new { event_type = "office365_events", Operation = "TIUrlClickData", RecordType = 41, Workload = "ThreatIntelligence",
            UserId = "casey@example.com", URL = "https://example.net/path", URLClickAction = 4, CreationTime = DateTimeOffset.UtcNow.AddMinutes(-1) };
        foreach (var click in new[] { Event(clickRaw), Event(new { message_raw = JsonSerializer.Serialize(clickRaw) }), Event(new { _source = new { content = JsonSerializer.Serialize(clickRaw) } }) })
            check(Match(click, "ample.net/pa") && UrlEvidence.Read(click) is { Kind: "click", Outcome: "overridden" } && UrlEvidence.Enrich(click, "ample.net/pa").Account == "casey@example.com",
                "Safe Links URL, actor and override outcome survive structured and embedded records");
        check(!Match(Event(new { summary = "Visited https://example.net/path", fileName = "example.net", ObjectId = "https://example.net/path" }), "example.net"),
            "descriptions, filenames and document URLs alone are not browsing evidence");
        check(!Match(web with { BehaviorCategories = [], Facts = [new("URL / filename", "example.net")] , Raw = JsonSerializer.SerializeToElement(new { filename = "example.net" }) }, "example.net"),
            "ambiguous firewall URL / filename fields do not turn filenames into web visits");
        var relative = Event(new { requestMethod = "GET", request = "/login?next=%2Fportal", username = "alex" });
        check(Match(relative, "%2Fportal") && UrlEvidence.Read(relative)?.Outcome == "unknown", "relative request paths remain searchable and missing action does not become allowed");
        check(!Match(Event(new { requestMethod = "GET", request = "javascript:alert(1)" }), "alert"), "non-web schemes do not qualify as URL destinations");
        var decoded = Event(new { requestMethod = "GET", request = "https://example.net/path?q=hello world" });
        check(Match(decoded, "q=hello world"), "reported URLs with decoded query spaces remain searchable");
        foreach (var (url, query) in new[] {
            ("https://www.google.com/search?q=school+calendar&client=chrome", "school calendar"),
            ("https://google.co.uk/search?q=caf%C3%A9%20%26%20tea", "café & tea"),
            ("www.google.com.au/search?q=C%2B%2B+tutorial", "C++ tutorial"),
            ("https://www.google.com/webhp?q=%22exact+phrase%22", "\"exact phrase\""),
            ("https://google.com/?q=%2526", "%26"),
            ("https://www.google.com/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "<script>alert(1)</script>")
        }) {
            var searchRaw = JsonSerializer.SerializeToElement(new { requestMethod = "GET", request = url });
            var search = EventNormalizer.Normalize(searchRaw, "endpoint_data", new());
            check(search.Facts.Any(f => f.Label == "Google search query" && f.Value == query) && search.Summary.StartsWith("Google search: “" + query + "”.") && search.Raw.GetRawText() == searchRaw.GetRawText(),
                "Google search enrichment decodes the q value once and preserves the original URL record");
            check(UrlEvidence.EnrichSearch(search).Summary == search.Summary, "search enrichment is idempotent");
        }
        foreach (var url in new[] { "https://www.google.com", "https://www.google.com/search?oq=previous", "https://www.google.com/search?q=",
            "https://www.google.com/search?q=one&q=two", "https://www.google.com/search?q=one%0Atwo", "https://www.google.com/url?q=https://example.org",
            "https://www.google.com/maps?q=school", "https://mail.google.com/search?q=mail", "https://www.google.com.evil.test/search?q=spoof",
            "https://google.example/search?q=spoof", "https://www.google.com@evil.test/search?q=spoof", "https://evil.test/search?q=google.com", "javascript:search?q=term" })
            check(!Event(new { requestMethod = "GET", request = url }).Facts.Any(f => f.Label == "Google search query"),
                "non-search URLs, ambiguous queries, missing terms and Google lookalike hosts cannot invent search evidence");
        check(!Event(new { summary = "https://www.google.com/search?q=mentioned", fileName = "google.com/search?q=file" }).Facts.Any(f => f.Label == "Google search query"),
            "Google URLs in unrelated narrative or filenames do not become browsing evidence");
        var clickedSearch = Event(new { Operation = "TIUrlClickData", UserId = "alex@example.org", URL = "https://www.google.com/search?q=clicked+query" });
        check(clickedSearch.Facts.Any(f => f.Label == "Google search query" && f.Value == "clicked query"), "recorded Google search link clicks share the same query enrichment");
        var escaped = web with { Facts = [new("URL", @"https://example.net/path?q\=hello"), new("HTTP method", "GET")] };
        check(Match(escaped, "q=hello"), "iboss CEF delimiter escaping does not prevent URL query-text matches");
        check(UrlEvidence.Enrich(web with { Account = "*205.127.85.27" }, "hatgp").Account is null &&
            UrlEvidence.Enrich(web with { Account = "9643351" }, "hatgp").Account == "9643351", "IP user placeholders stay unattributed while numeric account IDs remain users");
        check(InvestigationSearch.ValidationError("/path?x=a&b=2", InvestigationKind.URL) is null &&
            InvestigationSearch.ValidationError("abc\n", InvestigationKind.URL) is not null && InvestigationSearch.ValidationError(new string('a', 1025), InvestigationKind.URL) is not null,
            "URL fragments accept query punctuation while rejecting controls and oversized inputs");
        check(InvestigationSearch.ProviderQuery("hatgp", InvestigationKind.URL) is null, "URL substring search never sends an upstream token prefilter that would discard matches");
        foreach (var mode in new[] { "Scroll", "Page" })
        {
            var handler = new Handler(JsonSerializer.Serialize(new { data = new object[] { raw, new { id = "noise", summary = "hatgp" } }, total_records = 2, total_count = 2 }));
            using var client = new HttpClient(handler) { BaseAddress = new("https://api.adlumin.com/v1/") };
            var service = new AdluminService(client, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", PaginationMode = mode, Endpoints = ["endpoint_data"] }));
            var result = await service.SearchAsync("hatGP", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow, default, InvestigationKind.URL);
            var query = QueryHelpers.ParseQuery(handler.Uri!.Query);
            check(result.Events.Count == 1 && result.Events[0].UrlActivity?.Kind == "request" && result.RecordsScanned == 8 &&
                !query.ContainsKey("query") && !query.ContainsKey("search") && query["tenant_id"] == "test",
                mode + " URL search scopes by tenant/time and filters URL evidence locally before storing results");
            var roundTrip = JsonSerializer.Deserialize<InvestigationResult>(JsonSerializer.Serialize(result));
            check(roundTrip?.Events[0].UrlActivity?.Urls[0].Contains("chatgpt") == true, "saved investigation preserves URL activity metadata");
        }
    }
    private sealed class Handler(string response) : HttpMessageHandler
    {
        public Uri? Uri;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Uri = request.RequestUri;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(response) });
        }
    }
}
