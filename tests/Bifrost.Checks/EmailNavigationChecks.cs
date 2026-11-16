using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.WebUtilities;

internal static class EmailNavigationChecks
{
    private const string NetworkId = "11111111-2222-3333-4444-555555555555";
    private static SecurityEvent Mail(string? network = NetworkId, string internet = "<review@example.net>", string recipient = "alex@example.com") =>
        EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            event_type = "office365_events", Operation = "Send", Workload = "Exchange", Subject = "Same subject",
            NetworkMessageId = network, InternetMessageId = internet, Recipients = new[] { recipient }, UserId = "sender@example.net"
        }), "endpoint_data", new());
    public static void Run(Action<bool, string> check)
    {
        check(EmailMessages.DirectTarget(Mail()) == new EmailSearchTarget("NetworkMessageId", NetworkId) &&
            EmailMessages.DirectTarget(Mail(null)) == new EmailSearchTarget("InternetMessageId", "<review@example.net>"),
            "direct email navigation prefers network message ID and falls back to a complete internet message ID");
        check(EmailMessages.DirectTarget(Mail("not-an-id", "not-an-id")) is null &&
            EmailMessages.DirectTarget(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { Operation = "MailItemsAccessed", InternetMessageId = "<review@example.net>" }), "endpoint_data", new())) is null,
            "missing, invalid and mail-access message IDs retain the search flow instead of guessing");
        check(InvestigationSearch.Matches(Mail(), NetworkId.ToUpperInvariant(), InvestigationKind.Email, EmailSearchField.NetworkMessageId) &&
            !InvestigationSearch.Matches(Mail(), "<other@example.net>", InvestigationKind.Email, EmailSearchField.InternetMessageId) &&
            !InvestigationSearch.Matches(Mail(), "<REVIEW@example.net>", InvestigationKind.Email, EmailSearchField.InternetMessageId),
            "message ID searches verify exact identity, including case-sensitive internet IDs");
        var longId = "<" + new string('a', 300) + "@example.net>";
        check(InvestigationSearch.ValidationError(longId, InvestigationKind.Email, EmailSearchField.InternetMessageId) is null &&
            InvestigationSearch.ValidationError(new string('a', 255), InvestigationKind.User) is not null &&
            InvestigationSearch.ValidationError("<broken\n@example.net>", InvestigationKind.Email, EmailSearchField.InternetMessageId) is not null &&
            InvestigationSearch.ProviderQuery("<review OR * @example.net>", InvestigationKind.Email, EmailSearchField.InternetMessageId) == "example",
            "long message IDs remain literal and bounded while ordinary username limits stay unchanged");
    }
    public static async Task Routes(HttpClient web, InvestigationCache cache, ClaimsPrincipal owner, string version, string cookie, string csrf, Action<bool, string> check)
    {
        var mail = Mail();
        var unrelated = Mail("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "<other@example.net>");
        var now = DateTimeOffset.UtcNow;
        var result = new InvestigationResult("alex", now.AddDays(-1), now, false, [mail, unrelated], [], 2) { NetworkPolicyVersion = version };
        var source = cache.Save(owner, new() { Kind = InvestigationKind.User, Account = "alex" }, result, rememberLatest: false)!;
        async Task<HttpResponseMessage> Post(string sourceId, string eventId, bool token = true)
        {
            var fields = new Dictionary<string, string> { ["sourceInvestigation"] = sourceId, ["eventId"] = eventId };
            if (token) fields["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf);
            using var request = new HttpRequestMessage(HttpMethod.Post, "/investigate/user?handler=Email") { Content = new FormUrlEncodedContent(fields) };
            request.Headers.Add("Cookie", cookie);
            return await web.SendAsync(request);
        }
        var response = await Post(source.Id, mail.Id);
        var destination = new Uri(web.BaseAddress!, response.Headers.Location!);
        var parameters = QueryHelpers.ParseQuery(destination.Query);
        var saved = cache.Get(owner, parameters["investigation"], InvestigationKind.Email)!;
        check(response.StatusCode == HttpStatusCode.Redirect && destination.AbsolutePath == "/investigate/email" &&
            parameters.ContainsKey("message") && saved.Query.EmailField == EmailSearchField.NetworkMessageId &&
            saved.Result.Events.Count == 1 && saved.Result.Events[0].Id == mail.Id && saved.Result.Start == result.Start && saved.Result.End == result.End,
            "email action directly opens the selected message with its exact time window and excludes another email with the same subject");
        using var get = new HttpRequestMessage(HttpMethod.Get, response.Headers.Location);
        get.Headers.Add("Cookie", cookie);
        var html = await (await web.SendAsync(get)).Content.ReadAsStringAsync();
        check(html.Contains("id=\"selected-email-title\"") && !html.Contains("id=\"email-results-title\"") && html.Contains("id=\"email-summary-form\"") &&
            html.Contains("data-autoload=\"true\""), "direct navigation renders the message workbench and starts the existing ID-based summary lookup");
        check((await Post(source.Id, mail.Id, false)).StatusCode == HttpStatusCode.BadRequest &&
            (await Post(source.Id, "unknown")).StatusCode == HttpStatusCode.NotFound, "direct message navigation checks antiforgery and the original event ID");
        var otherOwner = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "other-email-owner")], "test"));
        var other = cache.Save(otherOwner, source.Query, result, rememberLatest: false)!;
        var denied = await Post(other.Id, mail.Id);
        check(new Uri(web.BaseAddress!, denied.Headers.Location!).AbsolutePath == "/investigate/user" && cache.Latest(owner, InvestigationKind.Email)!.Id == saved.Id,
            "another investigator's cached evidence cannot be used for a direct email lookup");
        var internetOnly = Mail(null, "<shared@example.net>");
        var ambiguous = cache.Save(owner, source.Query, result with { Events = [internetOnly, Mail(NetworkId, "<shared@example.net>"),
            Mail("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "<shared@example.net>")] }, rememberLatest: false)!;
        var choices = await Post(ambiguous.Id, internetOnly.Id);
        var choiceParameters = QueryHelpers.ParseQuery(new Uri(web.BaseAddress!, choices.Headers.Location!).Query);
        check(!choiceParameters.ContainsKey("message") && cache.Get(owner, choiceParameters["investigation"], InvestigationKind.Email)!.Result.Warnings.Count > 0,
            "an internet ID shared by multiple network messages opens a chooser instead of silently choosing or merging emails");
    }
}
