using System.Net;
using System.Security.Claims;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

internal static class PhishingChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        SecurityEvent Event(object row) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(row), "endpoint_data", new());
        PhishingRecord? Read(object row) => PhishingEvidence.Read(Event(row));
        var report = Read(new { event_type = "office365_events", message_raw = JsonSerializer.Serialize(new {
            Operation = "UserSubmission", SubmissionContentType = "Mail", Subject = "Invoice", SubmissionType = 1, SubmissionReason = "Phish",
            SubmitterId = "opaque-submitter-id", UserId = "reporter@example.com", RescanResult = new { RescanVerdict = "NotSpam" } }) });
        check(report is { Provider: "Microsoft", Category: PhishingEvidence.Reports, Reason: "Phish", Verdict: "NotSpam", Reporter: "reporter@example.com" },
            "an explicit Microsoft phishing report stays visible even when the provider later returns a clean rescan verdict");
        var notSpam = new { _source = new {
            event_type = "office365_events", action = "UserSubmission", RescanVerdict = "NotSpam", OriginalVerdict = "NotSpam",
            message_raw = JsonSerializer.Serialize(new {
                Operation = "UserSubmission", SubmissionContentType = "Mail", SubmissionType = 0, SubmissionState = "Rescaned",
                DeliveryMessageInfo = new { DeliveryControlType = "NotJunk", FinalFilterVerdict = "NotSpam", FinalVerdict = "NotSpam" },
                ExtendedProperties = new[] { new { Name = "RescanVerdict", Value = "NotSpam" }, new { Name = "OriginalVerdict", Value = "NotSpam" } },
                RescanResult = new { RescanVerdict = "NotSpam" }, Subject = "Ordinary invitation" }) } };
        check(Read(notSpam) is null && !InvestigationSearch.Matches(Event(notSpam), "Phishing reports and detections", InvestigationKind.Phishing),
            "the attached NotSpam submission shape is excluded from phishing discovery and display without guessing numeric SubmissionType");
        foreach (var operation in new[] { "UserSubmission", "CustomSubmission" })
        {
            check(Read(new { event_type = "office365_events", Operation = operation, SubmissionType = 1, RescanResult = new { RescanVerdict = "Phish" } }) is null,
                operation + " with no report reason cannot become a phishing report from the provider verdict alone");
            check(Read(new { event_type = "office365_events", Operation = operation, ExtendedProperties = new[] { new { Name = "SubmissionReason", Value = "Phishing" } } }) is not null,
                operation + " recognizes an explicit phishing reason in named submission properties");
        }
        foreach (var operation in new[] { "UserSubmissionTriage", "AdminSubmissionSubmitted", "AdminSubmissionTriage", "CustomSubmission" })
            check(Read(new { event_type = "office365_events", Operation = operation, SubmissionContentType = "Mail", SubmissionReason = "Phishing" })?.Category == PhishingEvidence.Other,
                operation + " remains a related record rather than another user report");
        check(Read(new { event_type = "office365_events", Operation = "UserSubmissionTriage", RescanResult = new { RescanVerdict = "Phish" } })?.Category == PhishingEvidence.Other,
            "submission reviews with an explicit phishing verdict remain related evidence without inventing a user report reason");
        foreach (var row in new object[] {
            new { event_type = "office365_events", Operation = "AttackSimUserSubmission", Subject = "Phishing" },
            new { event_type = "office365_events", Operation = "UserSubmission", SubmissionContentType = "ChatMessage" },
            new { event_type = "office365_events", Operation = "UserSubmission", SubmissionReason = "Spam" },
            new { event_type = "office365_events", Operation = "UserSubmission", SubmissionReason = "NotSpam", RescanResult = new { RescanVerdict = "Phish" } },
            new { event_type = "office365_events", Operation = "UserSubmission", SubmissionReason = "Not Phishing" },
            new { event_type = "office365_events", Operation = "UserSubmission", Subject = "Phishing", SubmissionType = 0 },
            new { event_type = "office365_events", Operation = "UserSubmissionTriage", RescanResult = new { RescanVerdict = "NotSpam" } },
            new { event_type = "office365_events", Operation = "AdminSubmissionSubmitted" },
            new { event_type = "office365_events", Operation = "Send", Subject = "Phishing training", Verdict = "Phish" },
            new { event_type = "agents", Operation = "UserSubmission", SubmissionReason = "Phish" },
            new { event_type = "office365_events", Operation = "TIMailData", Verdict = "Not Phish" },
            new { event_type = "google_workspace", type = "User reported spam spike" },
            new { event_type = "google_workspace", type = "Suspicious message reported" }
        }) check(Read(row) is null, "phishing classification excludes simulations, unrelated providers, non-mail, spam and subject-only matches");
        check(Read(new { event_type = "office365_events", Operation = "TIMailData", Verdict = "HighConfPhish" })?.Category == PhishingEvidence.Detections,
            "Microsoft high-confidence phishing verdicts are provider detections");
        check(Read(new { parser = "azure_windef_alerts", message_raw = JsonSerializer.Serialize(new { title = "Phish delivered due to an override", classification = "truePositive" }) })?.Category == PhishingEvidence.Detections &&
            Read(new { parser = "azure_windef_alerts", message_raw = JsonSerializer.Serialize(new { title = "Email reported by user as malware or phish" }) })?.Category == PhishingEvidence.Other,
            "Defender phishing detection alerts and alerts about reports remain distinct");
        foreach (var type in new[] { "User reported phishing", "Phishing reclassification", "Gmail potential employee spoofing" })
        {
            var google = Read(new { event_type = "google_workspace", message_raw = JsonSerializer.Serialize(new {
                type, data = new { systemActionType = "REMOVED_FROM_INBOX", messages = new[] { new { subjectText = "Google report", recipient = "recipient@example.com" } } } }) });
            check(google?.Provider == "Google" && google.Email.Subject == "Google report" && google.Email.Recipients.Single() == "recipient@example.com" &&
                google.Category == (type.Contains("reported") ? PhishingEvidence.Reports : PhishingEvidence.Detections), "Google Alert Center maps " + type + " with message context");
        }
        var gmail = Read(new { event_type = "google_workspace", events = new[] { new { name = "delivery", parameters = new object[] {
            new { name = "mail_event_type", intValue = "3" }, new { name = "spam_classification", value = "PHISHING" } } } } });
        check(gmail?.Category == PhishingEvidence.Reports, "Gmail manual phishing classification is a report, not a system detection");
        check(Read(new { event_type = "google_workspace", events = new[] { new { name = "delivery", parameters = new object[] {
            new { name = "mail_event_type", intValue = "3" }, new { name = "spam_classification", value = "SPAM" } } } } }) is null,
            "Gmail manual spam classification alone does not count as a phishing report");
        check(Read(new { event_type = "google_workspace", events = new[] { new { name = "delivery", parameters = new object[] {
            new { name = "mail_event_type", intValue = "3" }, new { name = "spam_classification", value = "NOT_SPAM" },
            new { name = "classification_reason", value = "PHISHING" } } } } }) is null,
            "Gmail not-spam classification takes precedence over a phishing classification reason");

        var end = DateTimeOffset.UtcNow;
        using var handler = new Handler(new { data = new object[] {
            new { event_type = "office365_events", Id = "report", CreationTime = end.AddMinutes(-5), Operation = "UserSubmission", SubmissionReason = "Phish" },
            new { event_type = "google_workspace", id = "google", event_time = end.AddMinutes(-5), type = "Phishing reclassification" },
            new { event_type = "office365_events", Id = "old", CreationTime = end.AddDays(-8), Operation = "UserSubmission", SubmissionReason = "Phish" },
            new { event_type = "agents", Id = "unrelated", CreationTime = end.AddMinutes(-5), Operation = "UserSubmission", SubmissionReason = "Phish" },
            new { event_type = "office365_events", Id = "not-spam", CreationTime = end.AddMinutes(-5), Operation = "UserSubmission", SubmissionType = 0, RescanVerdict = "NotSpam" }
        }, total_records = 5 });
        using var client = new HttpClient(handler) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var result = await new AdluminService(client, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data", "firewall", "detections"] }))
            .SearchAsync("Phishing reports and detections", end.AddHours(-1), end, default, InvestigationKind.Phishing);
        check(result.Events.Count == 2 && handler.Requests.Count == 8 && handler.Requests.All(uri => uri.AbsolutePath.EndsWith("/endpoint_data") && QueryHelpers.ParseQuery(uri.Query)["query"].Count > 0),
            "phishing searches target cloud integration records, enforce time/provider boundaries and deduplicate across candidate searches without firewall scans");
    }

    public static async Task Routes(HttpClient web, InvestigationCache cache, ClaimsPrincipal owner, string cookie, string csrf, Action<bool, string> check)
    {
        const string path = "/investigate/phishing";
        check((await web.GetAsync(path)).StatusCode == HttpStatusCode.Redirect, "phishing investigation requires authentication");
        var end = DateTimeOffset.UtcNow.AddMinutes(-1);
        var query = new InvestigationQuery { Kind = InvestigationKind.Phishing, Account = "Phishing reports and detections", Hours = 0, Start = end.AddHours(-1), End = end };
        var result = DemoData.Search(query.Account, query.Start.Value, end, query.Kind);
        var saved = cache.Save(owner, query, result)!;
        async Task<HttpResponseMessage> Get(string url)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url); request.Headers.Add("Cookie", cookie); return await web.SendAsync(request);
        }
        var response = await Get(path + "?investigation=" + saved.Id);
        var html = await response.Content.ReadAsStringAsync();
        check(Regex.Matches(html, "class=\"email-delivery-badge\"").Count == 1 && html.Contains(">Blocked at delivery</strong>"),
            "phishing records tag explicit delivery blocks without tagging user reports or post-delivery reclassification");
        check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true && html.Contains("Phishing Investigation") &&
            !html.Contains("href=\"/investigate/shared-document-phishing\"") && html.Contains("User reports") && html.Contains("Provider detections") && html.Contains("Other records"),
            "new phishing workbench replaces the guide navigation with protected report, detection and review results");
        check(Regex.Matches(html, "class=\"phishing-record\"").Count == 5 && html.Contains("action=\"/investigate/email\"") &&
            WebUtility.HtmlDecode(html).Contains(query.Start.Value.ToString("O")) && html.Contains("name=\"__RequestVerificationToken\""),
            "phishing results retain record provenance and protected email pivots with the investigation time range");
        var filtered = await (await Get(path + "?investigation=" + saved.Id + "&provider=Google&category=" + Uri.EscapeDataString(PhishingEvidence.Detections))).Content.ReadAsStringAsync();
        check(Regex.Matches(filtered, "class=\"phishing-record\"").Count == 1 && filtered.Contains("Phishing reclassification"), "provider and category filters operate on saved evidence");
        var stranger = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "stranger")], "test"));
        var hidden = cache.Save(stranger, query, result)!;
        check((await (await Get(path + "?investigation=" + hidden.Id)).Content.ReadAsStringAsync()).Contains("expired or is unavailable"), "phishing cache remains private to its investigator");
        using var post = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["Query.Account"] = query.Account, ["Query.Kind"] = "Phishing", ["Query.Hours"] = "0", ["Query.Start"] = end.AddDays(-8).ToString("O"), ["Query.End"] = end.ToString("O"), ["__RequestVerificationToken"] = csrf }) };
        post.Headers.Add("Cookie", cookie);
        check((await (await web.SendAsync(post)).Content.ReadAsStringAsync()).Contains("up to seven days"), "phishing search validates the time window before querying providers");
        using var noToken = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["Query.Hours"] = "24" }) };
        noToken.Headers.Add("Cookie", cookie);
        check((await web.SendAsync(noToken)).StatusCode == HttpStatusCode.BadRequest, "phishing search enforces antiforgery");
    }
    private sealed class Handler(object payload) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(payload)) });
        }
    }
}
