using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed class GraphEmailSummaryService(IHttpClientFactory clients, GraphConnection connection, AccessMode access)
{
    public const int RecordLimit = 2000;
    public bool CanSearch => connection.IsConfigured && !access.LocalDemo;

    public Task<InvestigationResult> SearchAsync(string term, EmailSearchField field, DateTimeOffset start, DateTimeOffset end, CancellationToken cancellationToken)
        => SearchCoreAsync(term, field, start, end, cancellationToken, false);

    public Task<InvestigationResult> SearchPhishingAsync(DateTimeOffset start, DateTimeOffset end, CancellationToken cancellationToken)
        => SearchCoreAsync("Phishing reports and detections", EmailSearchField.Subject, start, end, cancellationToken, true);

    private async Task<InvestigationResult> SearchCoreAsync(string term, EmailSearchField field, DateTimeOffset start, DateTimeOffset end, CancellationToken cancellationToken, bool phishing)
    {
        var events = new List<SecurityEvent>();
        var warnings = new List<string>();
        var scanned = 0;
        InvestigationResult Result() => new(term, start, end, false, events, warnings, scanned) { SearchSources = ["Microsoft Defender"] };
        if (InvestigationSearch.ValidationError(term, InvestigationKind.Email, field) is { } error)
        { warnings.Add(error); return Result(); }
        if (!CanSearch) { warnings.Add("Microsoft Defender email search is unavailable."); return Result(); }
        if (start < DateTimeOffset.UtcNow.AddDays(-30) || end > DateTimeOffset.UtcNow.AddMinutes(1) || end <= start || end - start > TimeSpan.FromDays(7))
        { warnings.Add("Microsoft Defender email search requires a window of up to seven days within the last 30 days. Adlumin results remain available."); return Result(); }
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(GraphSafeLinksService.QueryTimeoutSeconds));
        var ct = deadline.Token;
        try
        {
            var token = await TokenAsync(ct);
            if (token is null) { warnings.Add("Microsoft could not authorize email search. Check app credentials and admin consent."); return Result(); }
            var literal = JsonSerializer.Serialize(field == EmailSearchField.NetworkMessageId ? Guid.Parse(term).ToString("D") : term.Trim());
            var sender = $"SenderFromAddress =~ {literal} or SenderMailFromAddress =~ {literal}";
            var domain = JsonSerializer.Serialize("@" + term.Trim().TrimStart('@'));
            var senderDomain = $"SenderFromAddress endswith {domain} or SenderMailFromAddress endswith {domain}";
            var filter = field switch {
                EmailSearchField.NetworkMessageId => $"NetworkMessageId =~ {literal}",
                EmailSearchField.InternetMessageId => $"InternetMessageId == {literal}",
                EmailSearchField.Subject => $"Subject =~ {literal}",
                EmailSearchField.SenderDisplayName => $"SenderDisplayName =~ {literal}",
                EmailSearchField.Sender => sender,
                EmailSearchField.Recipient => $"RecipientEmailAddress =~ {literal}",
                EmailSearchField.SenderDomain => senderDomain,
                EmailSearchField.RecipientDomain => $"RecipientEmailAddress endswith {domain}",
                EmailSearchField.SenderOrRecipientDomain => $"({senderDomain}) or RecipientEmailAddress endswith {domain}",
                _ => $"({sender}) or RecipientEmailAddress =~ {literal}" };
            if (phishing) filter = "ThreatTypes has \"Phish\"";
            var from = start.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
            var to = end.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
            var query = $"EmailEvents | where Timestamp between (datetime({from}) .. datetime({to})) | where {filter} " +
                "| project Timestamp, NetworkMessageId, InternetMessageId, Subject, SenderFromAddress, SenderDisplayName, SenderMailFromAddress, RecipientEmailAddress, " +
                "DeliveryAction, DeliveryLocation, AuthenticationDetails, SenderIPv4, SenderIPv6, ThreatTypes " +
                $"| order by Timestamp desc | take {RecordLimit + 1}";
            using var graph = clients.CreateClient("GraphSafeLinks");
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://graph.microsoft.com/v1.0/security/runHuntingQuery") {
                Content = JsonContent.Create(new { Query = query, Timespan = from + "/" + to }, options: JsonSerializerOptions.Default) };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await graph.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode)
            {
                warnings.Add(response.StatusCode switch {
                    HttpStatusCode.Forbidden => "Microsoft Defender email search was denied. Grant Graph application permission ThreatHunting.Read.All with admin consent and enable Defender for Office 365 hunting.",
                    HttpStatusCode.TooManyRequests => "Microsoft Defender email search was rate limited. Retry later; Adlumin results remain available.",
                    _ => "Microsoft Defender email search failed. Check Graph access and hunting availability; Adlumin results remain available." });
                return Result();
            }
            using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            var rows = EventNormalizer.Field(document.RootElement, "results");
            if (rows.ValueKind != JsonValueKind.Array) throw new JsonException();
            if (rows.GetArrayLength() > RecordLimit) warnings.Add("Microsoft Defender email search reached the 2,000-record limit. Results are partial; narrow the search or time window.");
            var omitted = false;
            foreach (var row in rows.EnumerateArray().Take(RecordLimit))
            {
                scanned++;
                if (row.ValueKind != JsonValueKind.Object || !DateTimeOffset.TryParse(EventNormalizer.First(row, ["Timestamp"]), CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time) || time < start || time > end)
                { omitted = true; continue; }
                var item = EmailEvent(row, time);
                if (phishing ? PhishingEvidence.Read(item) is null : !InvestigationSearch.Matches(item, term, InvestigationKind.Email, field)) { omitted = true; continue; }
                events.Add(item);
            }
            if (omitted) warnings.Add("Microsoft Defender returned unrelated or out-of-window email records; those rows were omitted.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        { warnings.Add("Microsoft Defender email search timed out. Results are partial; refresh or use a shorter window."); }
        catch (HttpRequestException)
        { warnings.Add("Microsoft Defender email search could not be reached or exceeded the response size limit. Adlumin results remain available."); }
        catch (JsonException)
        { warnings.Add("Microsoft returned unreadable email search results. Adlumin results remain available."); }
        return Result();
    }

    private async Task<string?> TokenAsync(CancellationToken ct)
    {
        using var identity = clients.CreateClient("GraphIdentity");
        using var credentials = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["client_id"] = connection.ClientId!, ["client_secret"] = connection.ClientSecret!,
            ["grant_type"] = "client_credentials", ["scope"] = "https://graph.microsoft.com/.default" });
        using var response = await identity.PostAsync($"https://login.microsoftonline.com/{Guid.Parse(connection.TenantId!):D}/oauth2/v2.0/token", credentials, ct);
        if (!response.IsSuccessStatusCode) return null;
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var token = EventNormalizer.First(json.RootElement, ["access_token"]);
        if (string.IsNullOrWhiteSpace(token) || token.Length > 32768 || token.Any(char.IsControl)) throw new JsonException();
        return token;
    }

    private static SecurityEvent EmailEvent(JsonElement row, DateTimeOffset timestamp)
    {
        string? Text(string field) => EventNormalizer.First(row, [field]);
        var facts = new List<EvidenceFact>();
        foreach (var (field, label) in new[] { ("Subject", "Subject"), ("SenderFromAddress", "From address"), ("SenderDisplayName", "Sender display name"), ("SenderMailFromAddress", "Envelope sender"),
            ("RecipientEmailAddress", "Recipient"), ("DeliveryAction", "Delivery action"), ("DeliveryLocation", "Delivery location"),
            ("NetworkMessageId", "Network message ID"), ("InternetMessageId", "Internet message ID"), ("ThreatTypes", "Reported threats"),
            ("SenderIPv4", "Sending mail server IPv4"), ("SenderIPv6", "Sending mail server IPv6") })
            if (Text(field) is { } value) facts.Add(new(label, value));
        var ips = EventNormalizer.SourceAddress(Text("SenderIPv4")).Concat(EventNormalizer.SourceAddress(Text("SenderIPv6"))).Distinct().ToArray();
        var id = "defender-email:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(row.GetRawText())));
        var item = new SecurityEvent(id, timestamp, "Email: " + (Text("Subject") ?? "Subject not reported"),
            $"From: {Text("SenderFromAddress") ?? "Not reported"}. Recipient: {Text("RecipientEmailAddress") ?? "Not reported"}. Delivery: {Text("DeliveryAction") ?? "Not reported"}.",
            "informational", "microsoft_graph_email", false, Text("RecipientEmailAddress"), ips, [], row.Clone()) {
            Provider = "Microsoft Defender", AccountLabel = "Recipient", SourceIps = ips, Facts = facts,
            Interpretation = "Microsoft Defender email processing record. Delivery and authentication are reported at this event's time; recipient identity does not establish a read or click. Sender IP identifies the last detected mail relay, not the sender's device." };
        facts.AddRange(EmailSummaryBuilder.Build([item]).Authentication.Where(check => check.Results.Length > 0).Select(check => new EvidenceFact(check.Protocol, check.Label)));
        return item;
    }

    public async Task<EmailSummary> EnrichLinksAsync(EmailMessage message, InvestigationResult investigation, EmailSummary summary, CancellationToken cancellationToken)
    {
        if (!investigation.Events.Any(item => message.EventIds.Contains(item.Id) &&
            (EmailMessages.AdluminIntegration(item) == "office365_events" || item.Source == "microsoft_graph_email")))
            return summary;
        var graph = await LoadAsync(message, investigation, cancellationToken);
        return summary with {
            Flow = summary.Flow.Concat(graph.Flow).DistinctBy(item => (item.Timestamp,item.Source,item.Action,string.Join(";",item.Recipients),item.Location,item.Detail)).OrderBy(item => item.Timestamp).ToArray(),
            Links = summary.Links.Concat(graph.Links).Distinct().OrderBy(link => link.Url, StringComparer.Ordinal).ThenBy(link => link.Source).ToArray(),
            Clicks = summary.Clicks.Concat(graph.Clicks)
                .DistinctBy(click => (click.Account?.ToLowerInvariant(), click.Url, click.Action, click.Timestamp, click.Source))
                .OrderByDescending(click => click.Timestamp).ToArray(),
            Warnings = summary.Warnings.Concat(graph.Warnings).Distinct().ToArray()
        };
    }

    public async Task<EmailSummary> LoadAsync(EmailMessage message, InvestigationResult investigation, CancellationToken cancellationToken)
    {
        var selected = investigation.Events.Where(item => message.EventIds.Contains(item.Id)).ToArray();
        var emails = new List<JsonElement>();
        var clicks = new List<JsonElement>();
        var urls = new List<JsonElement>();
        var warnings = new List<string>();
        EmailSummary Result() => EmailSummaryBuilder.Build(selected, emails, clicks, warnings, DateTimeOffset.UtcNow, urls);
        if (access.LocalDemo || investigation.IsDemo || !connection.IsConfigured)
        { warnings.Add("Microsoft Defender summary is unavailable. Showing loaded evidence only."); return Result(); }
        if (!message.HasMessageId)
        { warnings.Add("No message ID was reported. Related recipients and links cannot be matched reliably."); return Result(); }
        if (investigation.Start < DateTimeOffset.UtcNow.AddDays(-30) || investigation.End > DateTimeOffset.UtcNow.AddMinutes(1) ||
            investigation.End <= investigation.Start || investigation.End - investigation.Start > TimeSpan.FromDays(7))
        { warnings.Add("Microsoft Defender lookup requires a window of up to seven days within the last 30 days. Showing loaded evidence only."); return Result(); }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(GraphSafeLinksService.QueryTimeoutSeconds));
        var ct = deadline.Token;
        var start = investigation.Start.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        var end = investigation.End.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        string Values(IEnumerable<string> ids) => string.Join(",", ids.Select(id => JsonSerializer.Serialize(id)));
        try
        {
            var token = await TokenAsync(ct);
            if (token is null)
            { warnings.Add("Microsoft could not authorize the email summary. Check app credentials and admin consent."); return Result(); }
            using var graph = clients.CreateClient("GraphSafeLinks");
            var emailLookupComplete = true;
            async Task<List<JsonElement>> Hunt(string table, string filter, string columns)
            {
                try
                {
                    var query = $"{table} | where Timestamp between (datetime({start}) .. datetime({end})) | where {filter} " +
                        $"| project {columns} | order by Timestamp desc | take {RecordLimit + 1}";
                    using var request = new HttpRequestMessage(HttpMethod.Post, "https://graph.microsoft.com/v1.0/security/runHuntingQuery") {
                        Content = JsonContent.Create(new { Query = query, Timespan = start + "/" + end }, options: JsonSerializerOptions.Default) };
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                    using var response = await graph.SendAsync(request, ct);
                    if (!response.IsSuccessStatusCode)
                    {
                        if (table == "EmailEvents") emailLookupComplete = false;
                        warnings.Add(table + ": " + (response.StatusCode switch {
                            HttpStatusCode.Forbidden => "Access denied. Grant Microsoft Graph application permission ThreatHunting.Read.All with admin consent; Defender for Office 365 hunting must be available.",
                            HttpStatusCode.Unauthorized => "Microsoft rejected the app token. Check Graph credentials and consent.",
                            HttpStatusCode.TooManyRequests => "Microsoft is rate limiting queries. Retry later.",
                            _ => "Could not load records. Check Defender hunting availability and retry." }));
                        return [];
                    }
                    using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
                    var rows = EventNormalizer.Field(document.RootElement, "results");
                    if (rows.ValueKind != JsonValueKind.Array) throw new JsonException();
                    if (rows.GetArrayLength() > RecordLimit)
                    {
                        if (table == "EmailEvents") emailLookupComplete = false;
                        warnings.Add(table + ": Reached the 2,000-record limit; summary is partial. Narrow the investigation window.");
                    }
                    return rows.EnumerateArray().Take(RecordLimit).Select(row => row.Clone()).ToList();
                }
                catch (HttpRequestException)
                { warnings.Add(table + ": Could not reach Microsoft or the response exceeded the size limit. Other available evidence is retained."); }
                catch (JsonException)
                { warnings.Add(table + ": Microsoft returned unreadable results. Other available evidence is retained."); }
                if (table == "EmailEvents") emailLookupComplete = false;
                return [];
            }
            bool InWindow(JsonElement row) => row.ValueKind == JsonValueKind.Object &&
                DateTimeOffset.TryParse(EventNormalizer.First(row, ["Timestamp"]), CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time) && time >= investigation.Start && time <= investigation.End;
            string? Network(JsonElement row)
            {
                var id = EventNormalizer.First(row, ["NetworkMessageId"]);
                return Guid.TryParse(id, out var guid) ? guid == Guid.Empty ? null : guid.ToString("D") : id;
            }
            var networks = message.NetworkIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var internetIds = message.InternetIds.ToHashSet(StringComparer.Ordinal);
            var emailFilter = networks.Count > 0 ? $"NetworkMessageId in~ ({Values(networks)})" : $"InternetMessageId in ({Values(internetIds)})";
            var emailRows = await Hunt("EmailEvents", emailFilter,
                "Timestamp, NetworkMessageId, InternetMessageId, RecipientEmailAddress, SenderFromAddress, SenderDisplayName, SenderMailFromAddress, Subject, DeliveryAction, DeliveryLocation, AuthenticationDetails");
            var verifiedEmails = emailRows.Where(row => InWindow(row) && (networks.Count > 0 ? networks.Contains(Network(row) ?? "") :
                internetIds.Contains(EventNormalizer.First(row, ["InternetMessageId"]) ?? ""))).ToArray();
            if (verifiedEmails.Length != emailRows.Count)
            { emailLookupComplete = false; warnings.Add("Unrelated or out-of-window email records were omitted."); }
            if (networks.Count == 0)
            {
                if (!emailLookupComplete)
                { warnings.Add("Incomplete email results cannot establish a unique network message ID. No Defender recipients or links were combined."); return Result(); }
                networks.UnionWith(verifiedEmails.Select(Network).OfType<string>().Where(id => !string.IsNullOrWhiteSpace(id)));
                if (networks.Count > 1)
                { warnings.Add("The internet message ID matched multiple network messages. No Defender recipients or links were combined; select a message with a network message ID."); return Result(); }
            }
            emails.AddRange(verifiedEmails);
            if (networks.Count == 0)
            { warnings.Add("No network message ID could be resolved. Defender reported links and click history could not be queried."); return Result(); }
            var urlRows = await Hunt("EmailUrlInfo", $"NetworkMessageId in~ ({Values(networks)})",
                "Timestamp, NetworkMessageId, Url, UrlLocation");
            urls.AddRange(urlRows.Where(row => InWindow(row) && networks.Contains(Network(row) ?? "")));
            if (urls.Count != urlRows.Count) warnings.Add("Unrelated or out-of-window reported link records were omitted.");
            var clickRows = await Hunt("UrlClickEvents", $"Workload =~ \"Email\" and NetworkMessageId in~ ({Values(networks)})",
                "Timestamp, NetworkMessageId, AccountUpn, Url, ActionType, Workload, IsClickedThrough, ReportId");
            clicks.AddRange(clickRows.Where(row => InWindow(row) && networks.Contains(Network(row) ?? "") &&
                string.Equals(EventNormalizer.First(row, ["Workload"]), "Email", StringComparison.OrdinalIgnoreCase)));
            if (clicks.Count != clickRows.Count) warnings.Add("Unrelated, non-email or out-of-window click records were omitted.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        { warnings.Add("Microsoft Defender summary timed out. Any returned records are partial; refresh to retry."); }
        catch (HttpRequestException)
        { warnings.Add("Microsoft Defender summary could not be reached or exceeded the response size limit. Any returned records are partial."); }
        catch (JsonException)
        { warnings.Add("Microsoft returned an unreadable email summary. Any returned records are partial."); }
        return Result();
    }
}
