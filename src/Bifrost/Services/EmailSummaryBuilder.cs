using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public static class EmailSummaryBuilder
{
    public static EmailSummary Build(IEnumerable<SecurityEvent> events, IEnumerable<JsonElement>? emails = null,
        IEnumerable<JsonElement>? clicks = null, IEnumerable<string>? warnings = null, DateTimeOffset? loadedAt = null,
        IEnumerable<JsonElement>? urls = null)
    {
        var senders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var senderNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var recipients = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var auth = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase) {
            ["SPF"] = [], ["DKIM"] = [], ["DMARC"] = [] };
        var observations = new List<EmailClickSummary>();
        var links = new List<EmailLinkSummary>();
        var headers = new List<EmailMailboxCopy>();
        var flow = new List<EmailFlowEvent>();
        void Read(JsonElement row, string source, DateTimeOffset? time, bool graphClick = false)
        {
            var operation = EventNormalizer.First(row, ["Operation", "action"]);
            if (string.Equals(operation, "MailItemsAccessed", StringComparison.OrdinalIgnoreCase)) return;
            if (headers.Count < 5 && EmailHeadersService.FromEvidence(row) is { } rawHeaders && !headers.Any(copy => copy.Text == rawHeaders))
                headers.Add(new(source + (time is { } recorded ? " · " + recorded.ToString("u") : "") + " · recorded headers", rawHeaders));
            var isClick = graphClick || string.Equals(operation, "TIUrlClickData", StringComparison.OrdinalIgnoreCase);
            if (isClick)
            {
                var action = EventNormalizer.First(row, ["ActionType", "URLClickAction", "UrlClickAction"]) ??
                    EventNormalizer.Field(row, "URLClickAction").ToString();
                action = action.ToLowerInvariant() switch {
                    "clickallowed" => "Allowed", "clickblocked" or "2" or "blockpage" => "Blocked",
                    "3" or "pendingdetonationpage" => "Scan pending", "4" or "blockpageoverride" => "Block overridden",
                    "5" or "pendingdetonationpageoverride" => "Pending scan overridden", "" => "Not reported", _ => action };
                if (EventNormalizer.Field(row, "IsClickedThrough").ValueKind == JsonValueKind.True) action += " (continued through warning)";
                if (DateTimeOffset.TryParse(EventNormalizer.First(row, ["TimeOfClick", "Timestamp"]), CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var clicked)) time = clicked;
                observations.Add(new(EventNormalizer.First(row, ["AccountUpn", "UserId"])?.Trim(),
                    EventNormalizer.First(row, ["Url", "URL"]), action, time, source));
                return;
            }
            var item = new SecurityEvent("summary", time, "", "", "", source, false, null, [], [], row);
            var message = EmailMessages.Read(item);
            if (message.Subject is not null || message.NetworkId is not null || message.InternetId is not null || message.Senders.Length > 0 || message.Recipients.Length > 0)
                links.AddRange(EmailLinks.Read(row, source));
            senders.UnionWith(message.Senders);
            senderNames.UnionWith(message.SenderDisplayNames);
            var delivery = EventNormalizer.First(row, ["DeliveryAction"]);
            foreach (var recipient in message.Recipients)
            {
                if (!recipients.TryGetValue(recipient, out var values)) recipients[recipient] = values = new(StringComparer.OrdinalIgnoreCase);
                if (!string.IsNullOrWhiteSpace(delivery)) values.Add(delivery);
            }
            ReadAuthentication(EventNormalizer.Field(row, "AuthDetails"), auth);
            ReadAuthentication(EventNormalizer.Field(row, "AuthenticationDetails"), auth);
            var location = EventNormalizer.First(row, ["DeliveryLocation", "OriginalDeliveryLocation", "DeliveryMessageInfo.DeliveryLocation"]);
            if (delivery is not null || location is not null || operation is "Send" or "SendAs" or "SendOnBehalf") {
                var observed = time;
                if (DateTimeOffset.TryParse(EventNormalizer.First(row,["Timestamp","CreationTime"]),CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var recorded)) observed = recorded;
                flow.Add(new(observed,source,delivery ?? operation ?? "Delivery location reported",message.Recipients,location,
                    EventNormalizer.First(row,["Reason","DeliveryReason","ThreatTypes","DetectionMethods","PolicyName"])));
            }
        }
        foreach (var item in events)
        {
            if (EmailMessages.Read(item).IsMailAccess) continue;
            var raw = item.Raw.TryGetProperty("_source", out var source) ? source : item.Raw;
            using var embedded = EventNormalizer.ReadEmbedded(raw);
            Read(raw, item.Provider ?? "Adlumin", item.Timestamp, item.Source == "microsoft_graph_defender");
            if (embedded is not null && embedded.RootElement.ValueKind == JsonValueKind.Object)
                Read(embedded.RootElement, item.Provider ?? "Adlumin", item.Timestamp);
            if (item.RelatedEmail is { } related) Read(related, "Microsoft Defender", item.Timestamp);
        }
        foreach (var row in emails ?? []) Read(row, "Microsoft Defender", null);
        foreach (var row in clicks ?? []) Read(row, "Microsoft Defender", null, true);
        foreach (var row in urls ?? []) links.AddRange(EmailLinks.Read(row, "Microsoft Defender / Graph"));
        return new(recipients.OrderBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase)
                .Select(pair => new EmailRecipientSummary(pair.Key, pair.Value.Order().ToArray())).ToArray(),
            observations.DistinctBy(click => (click.Account?.ToLowerInvariant(), click.Url, click.Action, click.Timestamp, click.Source))
                .OrderByDescending(click => click.Timestamp).ToArray(),
            auth.Select(pair => new EmailAuthenticationSummary(pair.Key, pair.Value.Order().ToArray())).ToArray(),
            warnings?.Distinct().ToArray() ?? [], loadedAt) {
                Senders = senders.Order(StringComparer.OrdinalIgnoreCase).ToArray(),
                SenderDisplayNames = senderNames.Order(StringComparer.OrdinalIgnoreCase).ToArray(),
                Headers = headers.ToArray(),
                Flow = flow.DistinctBy(item => (item.Timestamp,item.Source,item.Action,string.Join(";",item.Recipients),item.Location,item.Detail)).OrderBy(item => item.Timestamp).ToArray(),
                Links = links.Distinct().OrderBy(link => link.Url, StringComparer.Ordinal).ThenBy(link => link.Source).ToArray() };
    }

    private static void ReadAuthentication(JsonElement value, Dictionary<string, HashSet<string>> results, int depth = 0)
    {
        if (depth > 4) return;
        void Add(string? name, string? raw)
        {
            if (name is null || !results.TryGetValue(name.Trim(), out var values) || string.IsNullOrWhiteSpace(raw)) return;
            var result = raw.Trim().ToLowerInvariant() switch {
                "pass" or "true" => "Pass", "fail" or "false" => "Fail", "softfail" => "Soft fail",
                "neutral" => "Neutral", "none" => "None", "temperror" => "Temporary error", "permerror" => "Permanent error",
                _ => raw.Trim() };
            values.Add(result);
        }
        if (value.ValueKind == JsonValueKind.Array)
            foreach (var entry in value.EnumerateArray()) ReadAuthentication(entry, results, depth + 1);
        else if (value.ValueKind == JsonValueKind.Object)
        {
            Add(EventNormalizer.First(value, ["Name", "name"]), EventNormalizer.Field(value, "Value").ToString());
            foreach (var property in value.EnumerateObject()) Add(property.Name, property.Value.ToString());
        }
        else if (value.ValueKind == JsonValueKind.String && value.GetString() is { Length: <= 65536 } text)
        {
            try { using var document = JsonDocument.Parse(text); ReadAuthentication(document.RootElement, results, depth + 1); }
            catch (JsonException)
            {
                foreach (Match match in Regex.Matches(text, @"\b(spf|dkim|dmarc)\s*=\s*([\w-]+)", RegexOptions.IgnoreCase))
                    Add(match.Groups[1].Value, match.Groups[2].Value);
            }
        }
    }
}
