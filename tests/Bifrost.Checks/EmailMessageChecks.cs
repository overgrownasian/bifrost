using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

internal static class EmailMessageChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        SecurityEvent Event(object raw) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(raw), "endpoint_data", new());
        var mail = Event(new { Id = "participants", Operation = "Send", Subject = "Invoice review: Q4 & budget",
            MailboxOwnerUPN = "sender@example.net", UserId = "delegate@example.net",
            Item = new { ToRecipients = new[] { new { EmailAddress = new { Address = "alex@example.com" } } },
                Cc = "Casey <casey@example.com>; Morgan <morgan@example.com>", Bcc = "hidden@example.com" } });
        var record = EmailMessages.Read(mail);
        var targets = EmailMessages.SearchTargets(mail);
        check(targets.First() == new EmailSearchTarget("Subject", "Invoice review: Q4 & budget") &&
            targets.Contains(new("Sender", "sender@example.net")) && targets.Count(target => target.Field == "Recipient") == 4 &&
            targets.All(target => target.Value != "delegate@example.net"),
            "inspector email choices prefer the real subject and include sender/To/CC/BCC without treating the actor as sender");
        check(EmailMessages.SearchTargets(Event(new { Subject = "Identity claim", UserId = "alex@example.com", Operation = "UserLoggedIn" })).Count == 0,
            "ordinary sign-in identities and generic subject fields do not offer an email investigation");
        var accessTargets = EmailMessages.SearchTargets(Event(new { message_raw = JsonSerializer.Serialize(new {
            Operation = "MailItemsAccessed", Folders = new[] { new { FolderItems = new[] {
                new { Subject = "Budget review", InternetMessageId = "<one@example.net>" },
                new { Subject = "BUDGET REVIEW", InternetMessageId = "<two@example.net>" },
                new { Subject = "Another email", InternetMessageId = "<three@example.net>" } } } } }) }));
        check(accessTargets.Count == 2 && accessTargets.All(target => target.Field == "Subject"),
            "mail-access records can pivot by each reported message subject while duplicates are removed");
        check(EmailMessages.SearchTargets(Event(new { Subject = new string('x', 255), SenderFromAddress = "sender@example.net" }))
                .SequenceEqual(new[] { new EmailSearchTarget("Sender", "sender@example.net") }) &&
            EmailMessages.SearchTargets(Event(new { Subject = "line\nbreak", NetworkMessageId = "id" })).Count == 0,
            "email inspector choices enforce existing search limits and fall back to valid addresses");
        var related = mail with { Raw = JsonSerializer.SerializeToElement(new { Operation = "TIUrlClickData" }),
            RelatedEmail = JsonSerializer.SerializeToElement(new { Subject = "Related email", SenderFromAddress = "news@example.net", RecipientEmailAddress = "alex@example.com" }) };
        check(EmailMessages.SearchTargets(related).Contains(new("Subject", "Related email")),
            "related email evidence supplies inspector search choices for link-click records");
        bool Match(string term, EmailSearchField field) => InvestigationSearch.Matches(mail, term, InvestigationKind.Email, field);
        check(record.Recipients.Length == 4 && record.Senders.SequenceEqual(["sender@example.net"]), "email fields extract To, CC and BCC addresses, including objects and address lists");
        check(Match("SENDER@example.net", EmailSearchField.Sender) && !Match("sender@example.net", EmailSearchField.Recipient) &&
            Match("hidden@example.com", EmailSearchField.Recipient) && !Match("alex@example.com", EmailSearchField.Sender) &&
            !Match("delegate@example.net", EmailSearchField.SenderOrRecipient), "sender and recipient searches match exact addresses without conflating the actor");
        check(Match("invoice REVIEW: q4 & budget", EmailSearchField.Subject) && !Match("review: q4 &", EmailSearchField.Subject) &&
            !Match("Re: Invoice review: Q4 & budget", EmailSearchField.Subject) && !Match("Invoice review Q4 & budget", EmailSearchField.Subject) &&
            !Match("Invoice", EmailSearchField.SenderOrRecipient), "subject search requires the complete subject and punctuation, ignoring case");
        var named = Event(new { _source = new { message_raw = JsonSerializer.Serialize(new {
            Subject = "Different subject", SenderDisplayName = "Dr. Casey Sender", SenderFromAddress = "mail@example.net",
            From = new { EmailAddress = new { Address = "mail@example.net", Name = "Casey Sender" } },
            P2Sender = "\"Casey Sender\" <mail@example.net>", UserDisplayName = "Unrelated Actor",
            ToRecipients = new[] { new { Address = "recipient@example.net", Name = "Unrelated Recipient" } }
        }) } });
        var namedRecord = EmailMessages.Read(named);
        check(namedRecord.SenderDisplayNames.SequenceEqual(["Dr. Casey Sender", "Casey Sender"]) &&
            EmailMessages.Matches(namedRecord, "cAsEy SeNdEr", EmailSearchField.SenderDisplayName) &&
            !EmailMessages.Matches(namedRecord, "sey sen", EmailSearchField.SenderDisplayName) &&
            !EmailMessages.Matches(namedRecord, "Sender", EmailSearchField.SenderDisplayName) &&
            !EmailMessages.Matches(namedRecord, "mail@example.net", EmailSearchField.SenderDisplayName) &&
            !EmailMessages.Matches(namedRecord, "Unrelated", EmailSearchField.SenderDisplayName) &&
            !EmailMessages.Matches(namedRecord, "Different", EmailSearchField.SenderDisplayName),
            "sender display-name search requires a complete explicit or From name, ignoring case, without matching partial names or other fields");
        check(EmailMessages.Read(related with { RelatedEmail = JsonSerializer.SerializeToElement(new { SenderDisplayName = "Related Sender" }) })
                .SenderDisplayNames.SequenceEqual(["Related Sender"]) &&
            EmailMessages.SearchTargets(named).Contains(new("SenderDisplayName", "Casey Sender")) &&
            EmailMessages.Group([named]).Single().SenderDisplayNames.Length == 2 &&
            EmailSummaryBuilder.Build([named]).SenderDisplayNames.Length == 2,
            "display names survive related email evidence, inspector pivots, message grouping and summary building");
        check(InvestigationSearch.ValidationError("O'Brien | take 1", InvestigationKind.Email, EmailSearchField.SenderDisplayName) is null &&
            InvestigationSearch.ValidationError("李 明", InvestigationKind.Email, EmailSearchField.SenderDisplayName) is null &&
            new[] { "***", "line\nbreak", new string('x', 255) }.All(value => InvestigationSearch.ValidationError(value, InvestigationKind.Email, EmailSearchField.SenderDisplayName) is not null) &&
            InvestigationSearch.ProviderQuery("Casey Sender", InvestigationKind.Email, EmailSearchField.SenderDisplayName) == "Sender",
            "display-name validation accepts literal names and derives a safe token for targeted exact matching");
        check(InvestigationSearch.ValidationError("Invoice: (Q4) OR *", InvestigationKind.Email, EmailSearchField.Subject) is null &&
            InvestigationSearch.ProviderQuery("Invoice: (Q4) OR *", InvestigationKind.Email, EmailSearchField.Subject) == "Invoice" &&
            InvestigationSearch.ProviderQuery("AND OR NOT", InvestigationKind.Email, EmailSearchField.Subject) is null,
            "subject syntax stays literal and only a safe word is sent to the provider");
        check(new[] { "", "   ", "***", "invoice\nreview", new string('a', 255) }.All(term =>
                InvestigationSearch.ValidationError(term, InvestigationKind.Email, EmailSearchField.Subject) is not null) &&
            InvestigationSearch.ValidationError("sender@example.com", InvestigationKind.Email, (EmailSearchField)88) is not null,
            "email search validates empty, oversized, control-character and unsupported input");
        var embedded = Event(new { _source = new { message_raw = JsonSerializer.Serialize(new { Id = "embedded", Operation = "MailItemsAccessed",
            Subject = "Invoice review", SenderAddress = "sender@example.net", Recipients = new[] { "alex@example.com" }, NetworkMessageId = "net-one" }) } });
        check(Enum.GetValues<EmailSearchField>().All(field => !EmailMessages.Matches(EmailMessages.Read(embedded), field == EmailSearchField.Subject ? "Invoice" : "sender@example.net", field)) &&
            EmailMessages.Group([embedded]).Count == 0, "mail access stays excluded from every email search mode and the message list");
        SecurityEvent Message(string id, string? network, string? internet, string recipient, int minute = 0) => Event(new {
            Id = id, NetworkMessageId = network, InternetMessageId = internet, Subject = "Shared subject", P1Sender = "sender@example.net",
            Recipients = new[] { recipient }, timewritten = new DateTimeOffset(2026, 11, 13, 18, minute, 0, TimeSpan.Zero) });
        var first = Message("a", "net-one", "<one@example.net>", "alex@example.com");
        var linked = new[] { first, Message("b", "net-one", null, "casey@example.com", 1),
            Message("c", null, "<one@example.net>", "ALEX@example.com", 2), first };
        var grouped = EmailMessages.Group(linked);
        check(grouped.Count == 1 && grouped[0].EventIds.Length == 3 && grouped[0].Recipients.Length == 2 && grouped[0].Latest == linked[2].Timestamp,
            "message IDs group recipient evidence and uniquely bridge internet IDs without double-counting records or addresses");
        var separate = EmailMessages.Group(linked.Concat([Message("d", "net-two", "<two@example.net>", "alex@example.com"),
            Message("e", null, null, "alex@example.com"), Message("f", null, null, "alex@example.com")]));
        check(separate.Count == 4 && separate.Count(m => !m.HasMessageId) == 2 && separate.All(m => m.Subject == "Shared subject"),
            "same subjects never merge distinct message IDs or records missing IDs");
        var ambiguous = EmailMessages.Group([first, Message("other", "net-other", "<one@example.net>", "alex@example.com"),
            Message("unresolved", null, "<one@example.net>", "alex@example.com")]);
        check(ambiguous.Count == 3, "an internet ID shared by different network messages cannot incorrectly bridge them");
        check(EmailMessages.Group(linked.Reverse()).Single().Key == grouped[0].Key && grouped[0].Key.Length == 64,
            "message selection keys are stable and do not put raw subjects or message IDs in URLs");
        check(EmailMessages.Group([Event(new { Id = "no-metadata" })]).Single() is { HasMessageId: false, Subject: "Subject not reported", Recipients.Length: 0 },
            "missing email metadata stays explicit instead of inventing identities");

        var end = DateTimeOffset.UtcNow;
        var handler = new QueryHandler(JsonSerializer.Serialize(new { total_records = 3, data = new[] {
            new { event_type = "office365_events", Id = "match", Subject = "Invoice review", P1Sender = "sender@example.net", timewritten = end.AddMinutes(-5) },
            new { event_type = "office365_events", Id = "different", Subject = "Invoice overdue", P1Sender = "sender@example.net", timewritten = end.AddMinutes(-5) },
            new { event_type = "office365_events", Id = "body-only", Subject = "Other subject", P1Sender = "Invoice review", timewritten = end.AddMinutes(-5) } } }));
        using var client = new HttpClient(handler) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var service = new AdluminService(client, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data"] }));
        var result = await service.SearchAsync("Invoice review", end.AddHours(-1), end, default, InvestigationKind.Email, EmailSearchField.Subject);
        check(result.Events.Count == 1 && result.RecordsScanned == 3 && QueryHelpers.ParseQuery(handler.Url!.Query)["query"] == "Invoice",
            "Adlumin subject search targets one token and checks source identity and the complete subject locally");
        var nameHandler = new QueryHandler(JsonSerializer.Serialize(new { total_records = 2, data = new[] {
            new { event_type = "office365_events", Id = "sender-name", SenderDisplayName = "Casey Sender", Subject = "Other", timewritten = end.AddMinutes(-5) },
            new { event_type = "office365_events", Id = "subject-only", SenderDisplayName = "Other", Subject = "Casey Sender", timewritten = end.AddMinutes(-5) } } }));
        using var nameClient = new HttpClient(nameHandler) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var nameResult = await new AdluminService(nameClient, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data"] }))
            .SearchAsync("CASEY SENDER", end.AddHours(-1), end, default, InvestigationKind.Email, EmailSearchField.SenderDisplayName);
        check(nameResult.Events.Count == 1 && nameResult.RecordsScanned == 2 && QueryHelpers.ParseQuery(nameHandler.Url!.Query)["query"] == "SENDER",
            "Adlumin display-name discovery checks complete names within integration-scoped results and omits unrelated subjects");
    }
    public static async Task Routes(InvestigationCache cache, ClaimsPrincipal owner, string networkVersion,
        Func<string, Task<HttpResponseMessage>> get, Action<bool, string> check)
    {
        var end = DateTimeOffset.UtcNow;
        var query = new InvestigationQuery { Kind = InvestigationKind.Email, EmailField = EmailSearchField.Subject, Account = "Budget <review>", Hours = 24 };
        var events = Enumerable.Range(0, 52).Select(index => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            Id = "email-route-" + index, Operation = "TIMailData", Subject = "Budget <review> & plans",
            NetworkMessageId = "message-" + (index == 51 ? 0 : index), P1Sender = "sender@example.net", SenderDisplayName = "Casey <Sender>",
            DeliveryAction = index is 1 or 2 ? "Blocked" : index is 3 or 4 ? "Delivered" : null,
            LatestDeliveryLocation = index == 2 ? "Inbox/Folder" : index == 4 ? "Quarantine" : null,
            Recipients = new[] { "recipient" + index + "@example.com" }, Urls = new[] { "https://example.test/review?a=1&b=2" }, timewritten = end.AddMinutes(-index)
        }), "endpoint_data", new())).ToArray();
        var result = new InvestigationResult(query.Account, end.AddDays(-1), end, false, events, [], 52) { NetworkPolicyVersion = networkVersion };
        var saved = cache.Save(owner, query, result)!;
        var path = "/investigate/email?investigation=" + saved.Id;
        var response = await get(path);
        var html = await response.Content.ReadAsStringAsync();
        check(System.Text.RegularExpressions.Regex.Matches(html, "class=\"email-delivery-badge\"").Count == 2 &&
            html.Contains(">Blocked at delivery</strong>") && html.Contains(">Mixed delivery: includes blocked</strong>"),
            "email list renders blocked and mixed-delivery tags without tagging delivered or unknown messages");
        check(response.StatusCode == HttpStatusCode.OK && html.Contains("id=\"email-results-title\"") && !html.Contains("id=\"investigation-data\"") &&
            html.Contains("Budget &lt;review&gt; &amp; plans") && html.Contains("value=\"Subject\" selected=\"selected\"") &&
            html.Contains("Page 1 of 2"), "email result route restores search mode, escapes subjects and shows a paginated message list before the workbench");
        check(System.Text.RegularExpressions.Regex.Matches(html, "aria-label=\"Email results pages\"").Count == 2 &&
            html.Contains("of 51 emails") && html.IndexOf("Email results pages", StringComparison.Ordinal) < html.IndexOf("email-result-list", StringComparison.Ordinal),
            "email page controls appear above and below the list with the full result count");
        check(html.Contains("Display names: Casey &lt;Sender&gt;") && html.Contains("value=\"SenderDisplayName\""),
            "email results display encoded sender names beside addresses and expose the display-name search option");
        var selected = EmailMessages.Group(events).Single(message => message.NetworkIds.Contains("message-0"));
        var selectedPath = path + "&message=" + selected.Key + "&emailPage=2";
        var selectedHtml = await (await get(selectedPath)).Content.ReadAsStringAsync();
        check(selectedHtml.Contains("id=\"email-display-name-dialog\"") &&
            selectedHtml.Contains("aria-label=\"Investigate sender display name Casey &lt;Sender&gt;\"") &&
            selectedHtml.Contains("<strong>Casey &lt;Sender&gt;</strong>") && !selectedHtml.Contains("Display names:"),
            "selected email displays the encoded sender name in an investigation card beneath reported senders rather than a footnote");
        var nameForm = System.Text.RegularExpressions.Regex.Match(selectedHtml, "<form[^>]*id=\"email-display-name-form\"[^>]*>.*?</form>", System.Text.RegularExpressions.RegexOptions.Singleline).Value;
        var nameFields = System.Text.RegularExpressions.Regex.Matches(nameForm, "name=\"([^\"]+)\"[^>]*value=\"([^\"]*)\"")
            .ToDictionary(match => match.Groups[1].Value, match => WebUtility.HtmlDecode(match.Groups[2].Value));
        check(nameForm.Contains("action=\"/investigate/email\"") && nameForm.Contains("cancel-display-name-investigation") &&
            nameFields["Query.Kind"] == "Email" && nameFields["Query.EmailField"] == "SenderDisplayName" && nameFields["Query.Hours"] == "0" &&
            nameFields["__RequestVerificationToken"].Length > 0 && DateTimeOffset.Parse(nameFields["Query.Start"]) == result.Start && DateTimeOffset.Parse(nameFields["Query.End"]) == result.End,
            "display-name confirmation form preserves email search mode, antiforgery and the original evidence time window");
        var json = System.Text.RegularExpressions.Regex.Match(selectedHtml, "<script type=\"application/json\" id=\"investigation-data\">(.*?)</script>").Groups[1].Value;
        using var parsed = JsonDocument.Parse(json);
        check(parsed.RootElement.GetProperty("events").GetArrayLength() == 2 && selectedHtml.Contains("Back to emails") &&
            selectedHtml.Contains("emailPage=2") && selectedHtml.Contains("value=\"" + saved.Id + ":" + selected.Key + "\"") &&
            parsed.RootElement.GetProperty("evidenceCaptureId").GetString() == saved.Id,
            "selecting an email bounds the workbench to its records, preserves the back page and separates browser filters while keeping evidence-locker capture valid");
        check(selectedHtml.Contains("id=\"email-connections-title\"") && !selectedHtml.Contains("id=\"relationship-graph\"") &&
            selectedHtml.Contains("Delivery not confirmed") && selectedHtml.Contains("Timeline filters below do not change this summary"),
            "selected emails replace device/IP relationships with message participants and keep unknown delivery and summary scope explicit");
        var linkForm = System.Text.RegularExpressions.Regex.Match(selectedHtml, "<form[^>]*class=\"email-link-investigation\"[^>]*>.*?</form>", System.Text.RegularExpressions.RegexOptions.Singleline).Value;
        string LinkField(string name) => WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(linkForm, "name=\"" + name + "\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        check(LinkField("Query.Account") == "https://example.test/review?a=1&b=2" && DateTimeOffset.Parse(LinkField("Query.Start")) == result.Start &&
            DateTimeOffset.Parse(LinkField("Query.End")) == result.End && LinkField("__RequestVerificationToken").Length > 0,
            "email links can be investigated from the initial page before the asynchronous summary finishes");
        var pageTwo = await (await get(path + "&emailPage=2")).Content.ReadAsStringAsync();
        check(pageTwo.Contains("Page 2 of 2") && System.Text.RegularExpressions.Regex.Matches(pageTwo, "class=\"email-result-row\"").Count == 1 &&
            !pageTwo.Contains("id=\"investigation-data\""), "back navigation restores the second message-list page from cached evidence");
        check((await get(path + "&message=unknown")).StatusCode == HttpStatusCode.NotFound,
            "unknown message keys cannot fall through to the complete investigation");
        check((await (await get("/investigate/user?investigation=" + saved.Id)).Content.ReadAsStringAsync()).Contains("expired or is unavailable"),
            "email cache entries cannot be opened under a different investigation type");
    }
    private sealed class QueryHandler(string body) : HttpMessageHandler
    {
        public Uri? Url;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Url = request.RequestUri;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }
}
