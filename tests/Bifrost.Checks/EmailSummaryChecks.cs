using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Configuration;

internal static class EmailSummaryChecks
{
    private static readonly DateTimeOffset End = DateTimeOffset.UtcNow;
    private static SecurityEvent Event(object value) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(value), "endpoint_data", new());
    private static object Email(string id = "message-one", string recipient = "alex@example.com", string auth = "{\"SPF\":\"pass\",\"DKIM\":\"fail\",\"DMARC\":\"pass\"}") => new {
        Timestamp = End.AddMinutes(-15), NetworkMessageId = id, InternetMessageId = "<one@example.net>", RecipientEmailAddress = recipient,
        DeliveryAction = "Delivered", AuthenticationDetails = auth };
    private static object Click(string action = "ClickAllowed", string id = "message-one", string account = "alex@example.com", string workload = "Email", DateTimeOffset? time = null) => new {
        Timestamp = time ?? End.AddMinutes(-5), NetworkMessageId = id, AccountUpn = account, Workload = workload,
        ActionType = action, Url = "https://example.test/<script>unsafe</script>", ReportId = "shared-report" };
    private static object Link(string id = "message-one", string url = "https://example.test/document", DateTimeOffset? time = null) => new {
        Timestamp = time ?? End.AddMinutes(-15), NetworkMessageId = id, Url = url, UrlLocation = "Body" };
    private static HttpResponseMessage Links(params object[] rows) => Json(new { results = rows });
    private static HttpResponseMessage Json(object value, HttpStatusCode status = HttpStatusCode.OK) => new(status) { Content = new StringContent(JsonSerializer.Serialize(value)) };
    private static HttpResponseMessage Token() => Json(new { access_token = "test-token" });
    private static GraphEmailSummaryService Service(Stub stub, bool enabled = true, bool demo = false) => new(stub,
        new GraphConnection(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["AzureAd:TenantId"] = "11111111-1111-1111-1111-111111111111", ["AzureAd:ClientId"] = "22222222-2222-2222-2222-222222222222",
            ["AzureAd:ClientSecret"] = "test-secret", ["MicrosoftGraph:Enabled"] = enabled.ToString()
        }).Build()), new AccessMode(demo));
    public static async Task Run(Action<bool, string> check)
    {
        var mail = Event(new { Id = "one", NetworkMessageId = "message-one", InternetMessageId = "<one@example.net>",
            Operation = "TIMailData", Subject = "Invoice", Recipients = new[] { "alex@example.com", "casey@example.com" }, DeliveryAction = "Blocked",
            AuthDetails = new[] { new { Name = "SPF", Value = "True" }, new { Name = "DKIM", Value = "False" } } });
        var message = EmailMessages.Group([mail]).Single();
        var result = new InvestigationResult("Invoice", End.AddDays(-1), End, false, [mail], [], 1);
        var local = EmailSummaryBuilder.Build([mail, mail]);
        check(local.Recipients.Length == 2 && local.Recipients.All(recipient => recipient.Delivery.SequenceEqual(["Blocked"])) && local.Clicks.Length == 0,
            "email summary deduplicates recipients and retains blocked delivery without inventing clicks");
        check(local.Authentication.Select(value => value.Label).SequenceEqual(["Pass", "Fail", "Not reported"]) &&
            local.Authentication.Select(value => value.Tone).SequenceEqual(["pass", "review", "unknown"]),
            "audit authentication true/false values become pass/fail while missing DMARC stays unknown");
        var auditClick = Event(new { Operation = "TIUrlClickData", AppName = "Mail", SourceId = "message-one", UserId = "alex@example.com",
            URL = "https://example.net/", URLClickAction = 2, TimeOfClick = End.AddMinutes(-4) });
        var otherApp = Event(new { Operation = "TIUrlClickData", AppName = "Teams", SourceId = "message-one" });
        check(EmailMessages.Group([mail, auditClick]).Count == 1 && EmailMessages.Read(otherApp).NetworkId is null &&
            EmailMessages.Read(Event(new { NetworkMessageId = Guid.Empty })).NetworkId is null,
            "mail click SourceId correlates by network message ID while Teams and default GUIDs cannot falsely join emails");
        var wrapped = Event(new { message_raw = auditClick.Raw.GetRawText() });
        var access = Event(new { Operation = "MailItemsAccessed", Recipients = new[] { "hidden@example.com" }, AuthDetails = new[] { new { Name = "DMARC", Value = "Pass" } } });
        var combined = EmailSummaryBuilder.Build([mail, wrapped, access], [JsonSerializer.SerializeToElement(Email())],
            [JsonSerializer.SerializeToElement(Click()), JsonSerializer.SerializeToElement(Click("ClickBlocked")), JsonSerializer.SerializeToElement(Click(account: "ALEX@example.com"))]);
        check(combined.Recipients.Length == 2 && combined.Recipients[0].Delivery.Length == 2 && combined.ClickingAccounts == 1 &&
            combined.Clicks.Length == 3 && combined.Clicks.Any(click => click.Action == "Blocked"),
            "summary combines delivery evidence and groups clicking accounts without collapsing different click outcomes or counting mail access");
        var mixed = EmailSummaryBuilder.Build([], [JsonSerializer.SerializeToElement(Email()), JsonSerializer.SerializeToElement(Email(auth: "SPF=fail; DKIM=pass; DMARC=none"))]);
        check(mixed.Authentication.All(value => value.Results.Length == 2 && value.Tone == "review"),
            "conflicting authentication outcomes remain visible instead of choosing a convenient pass");
        check(EmailSummaryBuilder.Build([Event(new { ResultStatus = "Success", Operation = "Send", Recipients = new[] { "alex@example.com" } })])
            .Recipients.Single().Delivery.Length == 0, "send success never becomes confirmed recipient delivery");

        var people = EmailSummaryBuilder.Build([
            Event(new { Operation = "TIMailData", P2Sender = "Sender@example.net", P1Sender = "bounce@example.net", Recipients = new[] { "recipient@example.com" } }),
            Event(new { message_raw = JsonSerializer.Serialize(new { Operation = "SendAs", SendAsUserSmtp = "sender@example.net", UserId = "delegate@example.com" }) }),
            Event(new { Operation = "MailItemsAccessed", P2Sender = "excluded@example.net" })
        ], [JsonSerializer.SerializeToElement(new { SenderFromAddress = "sender@example.net", RecipientEmailAddress = "recipient@example.com", DeliveryAction = "Blocked" })],
        [JsonSerializer.SerializeToElement(Click(account: " CLICKER@example.com ")), JsonSerializer.SerializeToElement(Click("ClickBlocked", account: "clicker@example.com"))]);
        check(people.Senders.Length == 2 && people.Senders.Contains("bounce@example.net") && !people.Senders.Contains("delegate@example.com") &&
            people.Recipients.Single().Address == "recipient@example.com" && people.Recipients.Single().Delivery.SequenceEqual(["Blocked"]),
            "email relationships merge reported senders across sources without promoting delegates, clicks or mail access into sender or recipient roles");
        check(people.ClickingAccounts == 1 && people.Clicks.Length == 2 && people.Clicks.All(click => click.Account!.Equals("clicker@example.com", StringComparison.OrdinalIgnoreCase)),
            "clicking accounts ignore case and surrounding whitespace while preserving distinct allowed and blocked observations");

        using var good = new Stub(Token(), Json(new { results = new[] { Email(), Email(recipient: "casey@example.com") } }), Links(Link(), Link()), Json(new { results = new[] { Click(), Click("ClickBlocked") } }));
        var loaded = await Service(good).LoadAsync(message, result, default);
        check(loaded.Warnings.Length == 0 && loaded.Recipients.Length == 2 && loaded.Clicks.Length == 2 && loaded.LoadedAt is not null &&
            loaded.Links.Single() == new EmailLinkSummary("https://example.test/document", "Microsoft Defender / Graph", "Body"),
            "Graph email summary loads recipients, authentication, deduplicated reported links with provenance and every click action");
        check(good.Queries.Count == 3 && good.Queries[0].Contains("AuthenticationDetails") && good.Queries[1].StartsWith("EmailUrlInfo |") &&
            good.Queries.All(query => query.Contains("NetworkMessageId in~ (\"message-one\")") && query.Contains("take 2001") && query.Contains(End.UtcDateTime.ToString("O"))) &&
            !good.Queries[0].Contains("RecipientEmailAddress =~") && !good.Queries[2].Contains("AccountUpn =~"),
            "message hunting queries use exact message IDs and original bounds without narrowing recipients to the searched address");
        using var untrusted = new Stub(Token(), Json(new { results = new[] { Email("unrelated") } }),
            Links(Link("unrelated"), Link(time: End.AddDays(-2)), Link(url: "javascript:alert(1)"), Link()),
            Json(new { results = new[] { Click(id: "unrelated"), Click(workload: "Teams"), Click(time: End.AddDays(-2)), Click() } }));
        var filtered = await Service(untrusted).LoadAsync(message, result, default);
        check(filtered.Clicks.Length == 1 && filtered.Links.Single().Url == "https://example.test/document" && filtered.Warnings.Length == 3 && filtered.Recipients.All(recipient => recipient.Delivery.SequenceEqual(["Blocked"])),
            "returned email, reported URL and click rows are checked locally against message, workload, URL scheme and time bounds");
        var internetMail = Event(new { InternetMessageId = "<one@example.net>", Subject = "Invoice" });
        var internet = EmailMessages.Group([internetMail]).Single();
        using var resolve = new Stub(Token(), Json(new { results = new[] { Email() } }), Links(Link()), Json(new { results = new[] { Click() } }));
        check((await Service(resolve).LoadAsync(internet, result with { Events = [internetMail] }, default)).Clicks.Length == 1 &&
            resolve.Queries[0].Contains("InternetMessageId in (" + JsonSerializer.Serialize("<one@example.net>") + ")"), "internet-only messages resolve a unique network ID before retrieving clicks");
        using var ambiguous = new Stub(Token(), Json(new { results = new[] { Email(), Email("message-two") } }));
        var ambiguity = await Service(ambiguous).LoadAsync(internet, result with { Events = [internetMail] }, default);
        check(ambiguity.Clicks.Length == 0 && ambiguity.Links.Length == 0 && ambiguity.Recipients.Length == 0 && ambiguity.Warnings.Single().Contains("multiple network messages") && ambiguous.Queries.Count == 1,
            "ambiguous internet message IDs never merge recipients or query unrelated reported links and clicks");
        using var incompleteMapping = new Stub(Token(), Json(new { results = Enumerable.Range(0, 2001).Select(index => Email(recipient: index + "@example.com")) }));
        var unresolved = await Service(incompleteMapping).LoadAsync(internet, result with { Events = [internetMail] }, default);
        check(unresolved.Recipients.Length == 0 && unresolved.Clicks.Length == 0 && unresolved.Warnings.Any(warning => warning.Contains("cannot establish")) && incompleteMapping.Queries.Count == 1,
            "truncated email results cannot falsely establish a unique internet-to-network message mapping");
        using var noId = new Stub();
        var idless = EmailMessages.Group([Event(new { Subject = "Invoice" })]).Single();
        check((await Service(noId).LoadAsync(idless, result, default)).Warnings.Single().Contains("No message ID") && noId.Calls == 0 &&
            (await Service(noId, enabled: false).LoadAsync(message, result, default)).Warnings.Length > 0 &&
            (await Service(noId, demo: true).LoadAsync(message, result, default)).Warnings.Length > 0 && noId.Calls == 0,
            "missing IDs, disconnected Graph and local demo never make external summary queries");
        check((await Service(noId).LoadAsync(message, result with { Start = End.AddDays(-40) }, default)).Warnings.Single().Contains("30 days") && noId.Calls == 0,
            "unsupported hunting windows remain explicit without issuing impossible requests");
        using var denied = new Stub(Token(), Json(new { secret = "do-not-expose" }, HttpStatusCode.Forbidden), Links(Link()), Json(new { results = new[] { Click() } }));
        var deniedResult = await Service(denied).LoadAsync(message, result, default);
        check(deniedResult.Clicks.Length == 1 && deniedResult.Warnings.Single().Contains("ThreatHunting.Read.All") && !deniedResult.Warnings[0].Contains("do-not-expose"),
            "email access errors preserve independent click evidence and provide actionable permission guidance without leaking responses");
        using var slow = new Stub(Token(), Json(new { results = new[] { Email() } }), Links(Link())) { TimeoutAt = 4 };
        var timedOut = await Service(slow).LoadAsync(message, result, default);
        check(timedOut.Recipients[0].Delivery.Contains("Delivered") && timedOut.Links.Length == 1 && timedOut.Warnings.Single().Contains("timed out"),
            "click lookup timeout preserves already returned recipients and reported links with an explicit partial warning");
        using var capped = new Stub(Token(), Json(new { results = new[] { Email() } }), Links(), Json(new { results = Enumerable.Range(0, 2001).Select(index => Click(account: index + "@example.com")) }));
        var partial = await Service(capped).LoadAsync(message, result, default);
        check(partial.Clicks.Length == 2000 && partial.Warnings.Single().Contains("partial"), "oversized click responses produce a bounded partial summary");
        using var malformed = new Stub(Token(), Json(new { results = "bad" }), Links(), Links());
        check((await Service(malformed).LoadAsync(message, result, default)).Warnings.Single().Contains("unreadable"), "malformed summary responses do not masquerade as no clicks");
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        using var canceled = new Stub { TimeoutAt = 1 };
        try { await Service(canceled).LoadAsync(message, result, cancellation.Token); throw new Exception("Expected cancellation"); }
        catch (OperationCanceledException) { check(true, "navigating away can cancel a pending summary query"); }

        foreach (var brokenLinks in new[] { Json(new { secret = "do-not-expose" }, HttpStatusCode.Forbidden), Json(new { results = "bad" }) })
        {
            using var failure = new Stub(Token(), Json(new { results = new[] { Email() } }), brokenLinks, Json(new { results = new[] { Click() } }));
            var failedLinks = await Service(failure).LoadAsync(message, result, default);
            check(failedLinks.Links.Length == 0 && failedLinks.Clicks.Length == 1 && failedLinks.Warnings.Single().StartsWith("EmailUrlInfo:") &&
                !failedLinks.Warnings[0].Contains("do-not-expose"), "failed reported-link lookup retains independent clicks and reports the affected table safely");
        }
        using var linkCap = new Stub(Token(), Json(new { results = new[] { Email() } }),
            Links(Enumerable.Range(0, 2001).Select(index => Link(url: "https://example.test/" + index)).ToArray()), Links());
        var limitedLinks = await Service(linkCap).LoadAsync(message, result, default);
        check(limitedLinks.Links.Length == 2000 && limitedLinks.Warnings.Single().StartsWith("EmailUrlInfo:"),
            "reported links respect the record cap with an explicit partial coverage warning");

        var microsoft = Event(new { event_type = "office365_events", NetworkMessageId = "message-one", Subject = "Invoice",
            SenderFromAddress = "audit-sender@example.com", Recipients = new[] { "audit-recipient@example.com" }, Urls = new[] { "https://audit.example.test/" } });
        var original = EmailSummaryBuilder.Build([microsoft], warnings: ["Adlumin coverage warning"], loadedAt: End);
        using var enrich = new Stub(Token(), Json(new { results = new[] { Email() } }), Links(Link()), Json(new { results = new[] { Click() } }));
        var enriched = await Service(enrich).EnrichLinksAsync(EmailMessages.Group([microsoft]).Single(), result with { Events = [microsoft] }, original, default);
        check(enriched.Links.Length == 2 && enriched.Clicks.Length == 1 && enriched.Senders.SequenceEqual(original.Senders) &&
            enriched.Recipients.SequenceEqual(original.Recipients) && enriched.Warnings.SequenceEqual(original.Warnings),
            "Graph adds reported and clicked links to the selected Microsoft message without replacing Adlumin people or warnings");
        var google = Event(new { event_type = "google_workspace", NetworkMessageId = "message-one", Subject = "Google-only" });
        using var noGoogleGraph = new Stub();
        var googleSummary = EmailSummaryBuilder.Build([google]);
        check(ReferenceEquals(await Service(noGoogleGraph).EnrichLinksAsync(EmailMessages.Group([google]).Single(), result with { Events = [google] }, googleSummary, default), googleSummary) &&
            noGoogleGraph.Calls == 0, "Google-only selected messages never initiate Microsoft Graph enrichment");

        using var cache = new InvestigationCache(TimeProvider.System);
        ClaimsPrincipal Owner(string id) => new(new ClaimsIdentity([new Claim("oid", id), new Claim("tid", "tenant")], "test"));
        var owner = Owner("one");
        var saved = cache.Save(owner, new() { Kind = InvestigationKind.Email, Account = "Invoice", EmailField = EmailSearchField.Subject }, result)!;
        cache.SaveEmailSummary(owner, saved.Id, message.Key, loaded);
        check(cache.GetEmailSummary(owner, saved.Id, message.Key)?.Clicks.Length == 2 && cache.GetEmailSummary(Owner("two"), saved.Id, message.Key) is null &&
            cache.GetEmailSummary(owner, saved.Id, "another-message") is null, "summary cache isolates both investigator and selected message");
        await Search(check);
    }
    private static async Task Search(Action<bool, string> check)
    {
        using var phishingSearch = new Stub(Token(), Json(new { results = new[] {
            new { Timestamp = End.AddMinutes(-5), Subject = "Review", ThreatTypes = "Phish", RecipientEmailAddress = "alex@example.com" },
            new { Timestamp = End.AddMinutes(-5), Subject = "Phishing training", ThreatTypes = "", RecipientEmailAddress = "alex@example.com" },
            new { Timestamp = End.AddDays(-8), Subject = "Old", ThreatTypes = "Phish", RecipientEmailAddress = "alex@example.com" }
        } }));
        var phishing = await Service(phishingSearch).SearchPhishingAsync(End.AddDays(-1), End, default);
        check(phishing.Events.Count == 1 && phishingSearch.Queries.Single().Contains("where ThreatTypes has \"Phish\"") &&
            PhishingEvidence.Read(phishing.Events.Single())?.Category == PhishingEvidence.Detections && phishing.Warnings.Single().Contains("omitted"),
            "Graph phishing discovery filters provider verdicts and locally rejects subject-only matches and old records");
        foreach (var (field, term, clause) in new[] {
            (EmailSearchField.NetworkMessageId, "11111111-2222-3333-4444-555555555555", "NetworkMessageId =~ "),
            (EmailSearchField.InternetMessageId, "<direct@example.net>", "InternetMessageId == ")
        })
        {
            using var direct = new Stub(Token(), Json(new { results = new[] { new { Timestamp = End.AddMinutes(-5),
                NetworkMessageId = "11111111-2222-3333-4444-555555555555", InternetMessageId = "<direct@example.net>",
                Subject = "Direct message", RecipientEmailAddress = "alex@example.com" } } }));
            var exactResult = await Service(direct).SearchAsync(term, field, End.AddDays(-1), End, default);
            check(exactResult.Events.Count == 1 && direct.Queries.Single().Contains(clause + JsonSerializer.Serialize(term)),
                "Defender email ID lookup uses the exact typed identifier and verifies the returned message");
        }
        object EmailRow(string sender = "sender@example.net", string recipient = "alex@example.com", string subject = "Port update", DateTimeOffset? time = null) => new {
            Timestamp = time ?? End.AddHours(-6), NetworkMessageId = "delivery-message", InternetMessageId = "<delivery@example.net>",
            SenderFromAddress = sender, SenderMailFromAddress = "bounce@example.net", RecipientEmailAddress = recipient, Subject = subject,
            DeliveryAction = "Delivered", DeliveryLocation = "Inbox/Folder", AuthenticationDetails = "{\"SPF\":\"pass\",\"DKIM\":\"pass\",\"DMARC\":\"pass\"}", SenderIPv4 = "192.0.2.5" };
        using var senderSearch = new Stub(Token(), Json(new { results = new[] { EmailRow(), EmailRow(recipient: "casey@example.com"), EmailRow(sender: "other@example.net") } }));
        var found = await Service(senderSearch).SearchAsync("SENDER@example.net", EmailSearchField.Sender, End.AddDays(-1), End, default);
        check(found.Events.Count == 2 && EmailMessages.Group(found.Events).Count == 1 && EmailMessages.Group(found.Events).Single().Recipients.Length == 2 &&
            found.SearchSources.SequenceEqual(["Microsoft Defender"]) && found.Warnings.Single().Contains("omitted"),
            "Defender sender search discovers a delivered email, groups recipient records and rejects unrelated senders");
        var first = found.Events[0];
        check(first.Timestamp == End.AddHours(-6) && first.Source == "microsoft_graph_email" && first.Provider == "Microsoft Defender" && first.AccountLabel == "Recipient" &&
            first.Facts.Single(fact => fact.Label == "SPF").Value == "Pass" && first.Raw.GetProperty("Subject").GetString() == "Port update" && first.SourceIps.Contains("192.0.2.5"),
            "Defender email records retain original timestamps and raw metadata, with recipient, authentication and sender IP context");
        using var recipientSearch = new Stub(Token(), Json(new { results = new[] { EmailRow(), EmailRow(recipient: "casey@example.com") } }));
        var recipient = await Service(recipientSearch).SearchAsync("alex@example.com", EmailSearchField.Recipient, End.AddDays(-1), End, default);
        check(recipient.Events.Count == 1 && recipientSearch.Queries.Single().Contains("RecipientEmailAddress =~ \"alex@example.com\"") &&
            !recipientSearch.Queries.Single().Contains("where SenderFromAddress"), "recipient discovery uses the recipient field rather than sender or actor text");
        var phrase = "Port \"update\" | take 1";
        using var subjectSearch = new Stub(Token(), Json(new { results = new[] { EmailRow(subject: phrase.ToUpperInvariant()), EmailRow(subject: "Re: " + phrase), EmailRow(subject: phrase + " today"), EmailRow(subject: "Port update") } }));
        var subject = await Service(subjectSearch).SearchAsync(phrase, EmailSearchField.Subject, End.AddDays(-1), End, default);
        check(subject.Events.Count == 1 && subjectSearch.Queries.Single().Contains("Subject =~ " + JsonSerializer.Serialize(phrase)),
            "subject discovery quotes literal input and requires the complete subject ignoring case, excluding prefixes and suffixes");
        var namePhrase = "Casey \"Sender\" | take 1";
        object NamedRow(string name, string subjectText) => new { Timestamp = End.AddMinutes(-5), SenderDisplayName = name,
            SenderFromAddress = "sender@example.net", Subject = subjectText, NetworkMessageId = "named-message" };
        using var nameSearch = new Stub(Token(), Json(new { results = new[] { NamedRow(namePhrase.ToUpperInvariant(), "Invoice"), NamedRow("Dr. " + namePhrase, "Invoice"), NamedRow(namePhrase + " (Team)", "Invoice"), NamedRow("Other", namePhrase) } }));
        var byName = await Service(nameSearch).SearchAsync(namePhrase, EmailSearchField.SenderDisplayName, End.AddDays(-1), End, default);
        check(byName.Events.Count == 1 && nameSearch.Queries.Single().Contains("SenderDisplayName =~ " + JsonSerializer.Serialize(namePhrase)) &&
            nameSearch.Queries.Single().Contains("SenderFromAddress, SenderDisplayName, SenderMailFromAddress") &&
            byName.Events[0].Facts.Any(fact => fact.Label == "Sender display name" && fact.Value == namePhrase.ToUpperInvariant()),
            "Defender display-name search quotes literal input and requires the complete name ignoring case, excluding partial and subject-only matches");
        using var bounds = new Stub(Token(), Json(new { results = new[] { EmailRow(time: End.AddDays(-2)), EmailRow() } }));
        check((await Service(bounds).SearchAsync("sender@example.net", EmailSearchField.SenderOrRecipient, End.AddDays(-1), End, default)).Events.Count == 1 &&
            bounds.Queries.Single().Contains("or RecipientEmailAddress =~"), "combined address discovery includes both roles and rejects out-of-window results");
        using var invalid = new Stub();
        check((await Service(invalid).SearchAsync("not-an-address", EmailSearchField.Sender, End.AddDays(-1), End, default)).Warnings.Count > 0 &&
            (await Service(invalid, demo: true).SearchAsync("sender@example.net", EmailSearchField.Sender, End.AddDays(-1), End, default)).Events.Count == 0 && invalid.Calls == 0,
            "invalid and demo email discovery never sends external queries");
        using var denied = new Stub(Token(), Json(new { privateData = "not-for-output" }, HttpStatusCode.Forbidden));
        var failure = await Service(denied).SearchAsync("sender@example.net", EmailSearchField.Sender, End.AddDays(-1), End, default);
        check(failure.Warnings.Single().Contains("ThreatHunting.Read.All") && !failure.Warnings.Single().Contains("not-for-output"), "email discovery permission failures remain explicit without exposing response bodies");
        using var cap = new Stub(Token(), Json(new { results = Enumerable.Range(0, 2001).Select(index => EmailRow(recipient: index + "@example.com")) }));
        var limited = await Service(cap).SearchAsync("sender@example.net", EmailSearchField.Sender, End.AddDays(-1), End, default);
        check(limited.Events.Count == 2000 && limited.Warnings.Single().Contains("partial"), "email discovery truncation is bounded and labeled partial");

        using var adluminClient = new HttpClient(new EmptyAdlumin()) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var options = Microsoft.Extensions.Options.Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data"] });
        var networks = new AuthenticationNetworks(Path.Combine(Path.GetTempPath(), "bifrost-discovery-check-" + Guid.NewGuid(), "networks.json"), []);
        using var disabled = new Stub();
        using var ipInfo = new IpInfoService(disabled, Microsoft.Extensions.Options.Options.Create(new IpInfoOptions()), networks);
        var reputation = new IpReputationService(disabled, Microsoft.Extensions.Options.Options.Create(new IpReputationOptions { Enabled = false }), Path.GetTempPath());
        var relay = new ApplePrivateRelayService(disabled, Microsoft.Extensions.Options.Options.Create(new ApplePrivateRelayOptions { Enabled = false }), Path.GetTempPath(), TimeProvider.System);
        using var discovery = new Stub(Token(), Json(new { results = new[] { EmailRow(), EmailRow(recipient: "casey@example.com") } }));
        var pipeline = new InvestigationService(new AdluminService(adluminClient, options), options, ipInfo, networks, reputation, relay, Service(discovery));
        var result = await pipeline.SearchAsync(new() { Kind = InvestigationKind.Email, EmailField = EmailSearchField.Sender, Account = "sender@example.net", Hours = 0, Start = End.AddDays(-1), End = End }, default);
        check(result.Events.Count == 2 && EmailMessages.Group(result.Events).Single().Recipients.Length == 2 && result.Warnings.Count == 0 &&
            result.SearchSources.SequenceEqual(["Adlumin: Microsoft 365 / Google Workspace", "Microsoft Defender"]) && discovery.Calls == 2,
            "email investigation restores Microsoft Graph discovery alongside Adlumin and groups all recipient records for the same message");
        var selected = EmailMessages.Group(result.Events).Single();
        var summary = await new AdluminEmailSummaryService(new AdluminService(adluminClient, options), options, new(false)).LoadAsync(selected, result, default);
        check(summary.Recipients.Length == 2 && summary.Senders.Contains("sender@example.net"),
            "Adlumin summary refresh retains original Graph email participants when Adlumin has no related records");
        using var linkLookup = new Stub(Token(), Json(new { results = new[] { EmailRow() } }), Links(Link("delivery-message")), Links(Click(id: "delivery-message")));
        var withLinks = await Service(linkLookup).EnrichLinksAsync(selected, result, summary, default);
        check(withLinks.Links.Length == 1 && withLinks.Clicks.Length == 1 && linkLookup.Queries.Count == 3,
            "messages found only by Graph still load the new reported and clicked link evidence");

        using var auditClient = new HttpClient(new EmptyAdlumin(new { event_type = "office365_events", timewritten = End.AddMinutes(-5),
            NetworkMessageId = "delivery-message", Subject = "Port update", SenderFromAddress = "sender@example.net", RecipientEmailAddress = "audit@example.com" }))
            { BaseAddress = new("https://api.adlumin.com/v1/") };
        using var graphDenied = new Stub(Token(), Json(new { }, HttpStatusCode.Forbidden));
        var fallback = new InvestigationService(new AdluminService(auditClient, options), options, ipInfo, networks, reputation, relay, Service(graphDenied));
        var retained = await fallback.SearchAsync(new() { Kind = InvestigationKind.Email, EmailField = EmailSearchField.Sender, Account = "sender@example.net", Hours = 0, Start = End.AddDays(-1), End = End }, default);
        check(retained.Events.Count == 1 && retained.Warnings.Single().Contains("denied") && retained.Events.Single().Source == "endpoint_data",
            "restored email discovery retains Adlumin evidence when Graph is denied");
        using var overlap = new Stub(Token(), Json(new { results = new[] { EmailRow() } }));
        var both = new InvestigationService(new AdluminService(auditClient, options), options, ipInfo, networks, reputation, relay, Service(overlap));
        var merged = await both.SearchAsync(new() { Kind = InvestigationKind.Email, EmailField = EmailSearchField.Sender, Account = "sender@example.net", Hours = 0, Start = End.AddDays(-1), End = End }, default);
        check(merged.Events.Count == 2 && EmailMessages.Group(merged.Events).Count == 1 && EmailMessages.Group(merged.Events).Single().Recipients.Length == 2,
            "overlapping Adlumin and Graph messages retain both originals in one message group");
    }
    private sealed class EmptyAdlumin(params object[] rows) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Json(new { data = rows, total_records = rows.Length }));
    }
    public static async Task Routes(HttpClient web, InvestigationCache cache, ClaimsPrincipal owner, string cookie, string csrf, Action<bool, string> check)
    {
        var item = Event(new { Subject = "Route summary", NetworkMessageId = "message-one" });
        var result = new InvestigationResult("Route summary", End.AddDays(-1), End, false, [item], [], 1);
        var message = EmailMessages.Group([item]).Single();
        var saved = cache.Save(owner, new() { Kind = InvestigationKind.Email, Account = "Route summary", EmailField = EmailSearchField.Subject }, result)!;
        var summary = EmailSummaryBuilder.Build([item], [JsonSerializer.SerializeToElement(Email()),
            JsonSerializer.SerializeToElement(new { NetworkMessageId = "message-one", Url = "https://example.test/<script>unsafe</script>?a=1&b=2", UrlLocation = "Body" })], [
            JsonSerializer.SerializeToElement(Click(account: "<script>actor</script>")),
            JsonSerializer.SerializeToElement(Click("ClickBlocked", account: "<SCRIPT>actor</SCRIPT>")),
            JsonSerializer.SerializeToElement(Click(account: ""))], loadedAt: End) with { Senders = ["sender@example.net"], SenderDisplayNames = ["Casey \"Sender\" <review> & Co"] };
        cache.SaveEmailSummary(owner, saved.Id, message.Key, summary);
        async Task<HttpResponseMessage> Post(string investigation, string key, bool token = true)
        {
            var fields = new Dictionary<string, string> { ["Investigation"] = investigation, ["Message"] = key };
            if (token) fields["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf);
            using var request = new HttpRequestMessage(HttpMethod.Post, "/EmailSummary") { Content = new FormUrlEncodedContent(fields) };
            request.Headers.Add("Cookie", cookie);
            return await web.SendAsync(request);
        }
        var response = await Post(saved.Id, message.Key);
        var html = await response.Content.ReadAsStringAsync();
        check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true && html.Contains("SPF") && html.Contains("Recipients") &&
            html.Contains("&lt;script&gt;actor&lt;/script&gt;") && !html.Contains("<script>actor"), "summary endpoint restores cached details and HTML-encodes evidence in an uncached response");
        check(html.Contains("Reported Links") && html.Contains("Clicked Links") && html.Contains("<h4 id=\"email-links-title\">Links</h4>") && html.Contains("https://example.test/&lt;script&gt;unsafe&lt;/script&gt;?a=1&amp;b=2") &&
            !html.Contains("href=\"https://example.test"), "message links render as encoded text inside the summary without opening suspicious destinations");
        check(html.Contains("Connected evidence") && html.Contains("Reported Senders") && html.Contains("sender@example.net") &&
            System.Text.RegularExpressions.Regex.Matches(html, "class=\"email-click-person\"").Count == 1 &&
            html.Contains("3 click records") && html.Contains("Account not reported") && html.Contains("Blocked") && html.Contains("email-delivered"),
            "cached email relationships group clicks by URL under Links and keep accounts, click outcomes and delivery explicit");
        var forms = System.Text.RegularExpressions.Regex.Matches(html, "<form[^>]*class=\"email-link-investigation\"[^>]*>.*?</form>", System.Text.RegularExpressions.RegexOptions.Singleline)
            .Select(match => match.Value).ToArray();
        check(forms.Length == 2, "each reported and clicked URL gets an Investigate action after summary refresh");
        foreach (var form in forms)
        {
            var fields = System.Text.RegularExpressions.Regex.Matches(form, "name=\"([^\"]+)\"[^>]*value=\"([^\"]*)\"")
                .ToDictionary(match => match.Groups[1].Value, match => WebUtility.HtmlDecode(match.Groups[2].Value));
            check(form.Contains("action=\"/investigate/url\"") && fields["Query.Kind"] == "URL" && fields["Query.Hours"] == "0" &&
                fields["__RequestVerificationToken"].Length > 0 && DateTimeOffset.Parse(fields["Query.Start"]) == result.Start &&
                DateTimeOffset.Parse(fields["Query.End"]) == result.End &&
                (summary.Links.Any(link => link.Url == fields["Query.Account"]) || summary.Clicks.Any(click => click.Url == fields["Query.Account"])),
                "email link action posts an encoded exact URL and the original time range to Bifrost with antiforgery protection");
            using var pivot = new HttpRequestMessage(HttpMethod.Post, "/investigate/url") { Content = new FormUrlEncodedContent(fields) };
            pivot.Headers.Add("Cookie", cookie);
            var opened = await web.SendAsync(pivot);
            var id = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(opened.Headers.Location?.OriginalString.Split('?').Last() ?? "")["investigation"].ToString();
            var investigated = cache.Get(owner, id, InvestigationKind.URL);
            check(opened.StatusCode == HttpStatusCode.Redirect && investigated?.Result.Account == fields["Query.Account"] &&
                investigated.Result.Start == result.Start && investigated.Result.End == result.End,
                "reported and clicked link buttons open URL investigations without changing query text or time bounds");
            fields.Remove("__RequestVerificationToken");
            using var rejected = new HttpRequestMessage(HttpMethod.Post, "/investigate/url") { Content = new FormUrlEncodedContent(fields) };
            rejected.Headers.Add("Cookie", cookie);
            check((await web.SendAsync(rejected)).StatusCode == HttpStatusCode.BadRequest, "email link investigation cannot bypass antiforgery protection");
        }
        cache.SaveEmailSummary(owner, saved.Id, message.Key, summary with {
            Links = [new("https://docs.google.com/document/d/CaseSensitiveDocument/edit?usp=sharing", "Test", "Body")],
            Clicks = [new("alex@example.com", "https://example.sharepoint.com/:w:/r/sites/Research/Shared%20Documents/Plan.docx?web=1", "Allowed", End, "Test")] });
        var fileHtml = await (await Post(saved.Id, message.Key)).Content.ReadAsStringAsync();
        var fileForms = System.Text.RegularExpressions.Regex.Matches(fileHtml, "<form[^>]*class=\"email-file-investigation\"[^>]*>.*?</form>", System.Text.RegularExpressions.RegexOptions.Singleline)
            .Select(match => match.Value).ToArray();
        check(fileForms.Length == 2 && fileHtml.Contains("Investigate URL") &&
            System.Text.RegularExpressions.Regex.Matches(fileHtml, "class=\"email-link-investigation\"").Count == 2,
            "reported Google and clicked SharePoint links offer file investigation alongside URL investigation");
        foreach (var form in fileForms)
        {
            var fields = System.Text.RegularExpressions.Regex.Matches(form, "name=\"([^\"]+)\"[^>]*value=\"([^\"]*)\"")
                .ToDictionary(match => match.Groups[1].Value, match => WebUtility.HtmlDecode(match.Groups[2].Value));
            check(form.Contains("action=\"/investigate/file\"") && fields["Query.Kind"] == "File" && fields["Query.Hours"] == "0" &&
                fields["__RequestVerificationToken"].Length > 0 && DateTimeOffset.Parse(fields["Query.Start"]) == result.Start &&
                DateTimeOffset.Parse(fields["Query.End"]) == result.End &&
                fields["Query.Account"] is "CaseSensitiveDocument" or "https://example.sharepoint.com/sites/Research/Shared%20Documents/Plan.docx",
                "file pivots post native file identity and the email's original time range with antiforgery protection");
            using var pivot = new HttpRequestMessage(HttpMethod.Post, "/investigate/file") { Content = new FormUrlEncodedContent(fields) };
            pivot.Headers.Add("Cookie", cookie);
            var opened = await web.SendAsync(pivot);
            var id = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(opened.Headers.Location?.OriginalString.Split('?').Last() ?? "")["investigation"].ToString();
            var investigated = cache.Get(owner, id, InvestigationKind.File);
            check(opened.StatusCode == HttpStatusCode.Redirect && investigated?.Query.Account == fields["Query.Account"] &&
                investigated.Result.Start == result.Start && investigated.Result.End == result.End,
                "email file buttons open file investigations with the same time window");
            fields.Remove("__RequestVerificationToken");
            using var rejected = new HttpRequestMessage(HttpMethod.Post, "/investigate/file") { Content = new FormUrlEncodedContent(fields) };
            rejected.Headers.Add("Cookie", cookie);
            check((await web.SendAsync(rejected)).StatusCode == HttpStatusCode.BadRequest, "email file pivots reject missing antiforgery tokens");
        }
        cache.SaveEmailSummary(owner, saved.Id, message.Key, summary);
        var nameCard = System.Text.RegularExpressions.Regex.Match(html, "<button[^>]*data-display-name=\"([^\"]*)\"[^>]*>");
        var literalName = WebUtility.HtmlDecode(nameCard.Groups[1].Value);
        check(nameCard.Success && nameCard.Value.Contains("type=\"button\"") && nameCard.Value.Contains("&lt;review&gt;") &&
            nameCard.Value.Contains("aria-controls=\"email-display-name-dialog\"") && literalName == summary.SenderDisplayNames.Single(),
            "summary refresh renders a safe display-name card that opens the existing confirmation dialog with the literal name");
        var nameFields = new Dictionary<string, string> { ["Query.Kind"] = "Email", ["Query.EmailField"] = "SenderDisplayName", ["Query.Account"] = literalName,
            ["Query.Hours"] = "0", ["Query.Start"] = result.Start.ToString("O"), ["Query.End"] = result.End.ToString("O"), ["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf) };
        using var namePivot = new HttpRequestMessage(HttpMethod.Post, "/investigate/email") { Content = new FormUrlEncodedContent(nameFields) };
        namePivot.Headers.Add("Cookie", cookie);
        var nameResponse = await web.SendAsync(namePivot);
        var nameId = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(nameResponse.Headers.Location?.OriginalString.Split('?').Last() ?? "")["investigation"].ToString();
        var nameSearch = cache.Get(owner, nameId, InvestigationKind.Email);
        check(nameResponse.StatusCode == HttpStatusCode.Redirect && nameSearch?.Query.Account == summary.SenderDisplayNames.Single() &&
            nameSearch.Query.EmailField == EmailSearchField.SenderDisplayName && nameSearch.Result.Start == result.Start && nameSearch.Result.End == result.End,
            "confirming a sender-name card reaches the email investigation with the literal name and original time window");
        nameFields.Remove("__RequestVerificationToken");
        using var noNameToken = new HttpRequestMessage(HttpMethod.Post, "/investigate/email") { Content = new FormUrlEncodedContent(nameFields) };
        noNameToken.Headers.Add("Cookie", cookie);
        check((await web.SendAsync(noNameToken)).StatusCode == HttpStatusCode.BadRequest, "sender-name pivot remains protected by antiforgery validation");
        cache.SaveEmailSummary(owner, saved.Id, message.Key, summary with { Links = [new("https://example.test/" + new string('a', 1024), "Test", null)],
            Clicks = [new(null, "javascript:alert(1)", "Unknown", null, "Test"), new(null, null, "Unknown", null, "Test")], SenderDisplayNames = [new string('a', 255), "<>"] });
        var unsupported = await (await Post(saved.Id, message.Key)).Content.ReadAsStringAsync();
        check(!unsupported.Contains("<form") && System.Text.RegularExpressions.Regex.Matches(unsupported, "type=\"button\" class=\"secondary-button\" disabled").Count == 3 &&
            unsupported.Contains("No supported web URL") && unsupported.Contains("1024"),
            "unsupported, missing and oversized URLs retain their evidence and show disabled Investigate actions with an explanation");
        check(!unsupported.Contains("email-display-name-card") && unsupported.Contains(new string('a', 255)) && unsupported.Contains("254") && unsupported.Contains("letter or number"),
            "invalid and oversized display names remain evidence without offering a search that would fail validation");
        cache.SaveEmailSummary(owner, saved.Id, message.Key, summary);
        check((await Post(saved.Id, message.Key, false)).StatusCode == HttpStatusCode.BadRequest, "email summary POST requires an antiforgery token");
        check((await Post(saved.Id, new string('A', 64))).StatusCode == HttpStatusCode.NotFound &&
            (await Post(Guid.NewGuid().ToString("N"), message.Key)).StatusCode == HttpStatusCode.NotFound,
            "unknown investigations and message keys never initiate summary queries");
        var other = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "another-owner")], "test"));
        var otherSaved = cache.Save(other, new() { Kind = InvestigationKind.Email }, result)!;
        check((await Post(otherSaved.Id, message.Key)).StatusCode == HttpStatusCode.NotFound, "another investigator cannot query a private saved message's summary");
    }
    private sealed class Stub(params HttpResponseMessage[] responses) : HttpMessageHandler, IHttpClientFactory
    {
        private readonly Queue<HttpResponseMessage> queue = new(responses);
        public List<string> Queries { get; } = [];
        public int Calls;
        public int? TimeoutAt;
        public HttpClient CreateClient(string name) => new(this, false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (Calls == TimeoutAt) throw new TaskCanceledException();
            if (request.RequestUri!.Host == "graph.microsoft.com")
            {
                using var json = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                Queries.Add(json.RootElement.GetProperty("Query").GetString()!);
                if (request.Headers.Authorization?.ToString() != "Bearer test-token") throw new Exception("Missing auth");
            }
            return queue.Dequeue();
        }
    }
}
