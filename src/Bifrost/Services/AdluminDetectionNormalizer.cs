using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public static partial class AdluminDetectionNormalizer
{
    public static SecurityEvent Apply(SecurityEvent item, JsonElement record, string? applicationId)
    {
        var adluminDetection = item.Source == "detections" && EventNormalizer.Field(record, "detection_id").ValueKind is JsonValueKind.Number or JsonValueKind.String;
        var defenderRecord = EventNormalizer.First(record, ["parser"]) is "azure_windef_alerts" or "azure_windef_incidents";
        if (!adluminDetection && !defenderRecord) return item;
        using var payload = EventNormalizer.ReadEmbedded(record);
        var native = payload?.RootElement ?? default;
        var facts = new List<EvidenceFact>();
        void Fact(string label, string? value) { if (!string.IsNullOrWhiteSpace(value)) facts.Add(new(label, Short(value, 4096))); }
        void Time(string label, string? value)
        {
            if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date))
                facts.Add(new(label, date.ToString("O"), date));
        }
        var original = item;
        var information = Text(record, "information");
        var marker = information?.IndexOf("Raw Message:", StringComparison.OrdinalIgnoreCase) ?? -1;
        var narrative = information is null ? null : PlainText(marker < 0 ? information : information[..marker]);
        var provider = "Adlumin";
        var ips = item.Ips.Concat(new[] { EventNormalizer.CanonicalIp(Text(record, "source_host")), EventNormalizer.CanonicalIp(Text(record, "destination_host")) }.OfType<string>()).ToList();
        var riskType = Text(native, "riskEventType") ?? Text(native, "riskType");
        if (riskType is not null && Text(native, "riskState") is not null)
        {
            provider = "Microsoft Entra ID Protection";
            var account = Text(native, "userPrincipalName"); var ip = EventNormalizer.CanonicalIp(Text(native, "ipAddress"));
            var label = riskType switch { "anonymizedIPAddress" => "Anonymous IP address", "unfamiliarFeatures" => "Unfamiliar sign-in properties",
                "unlikelyTravel" or "impossibleTravel" => "Unlikely travel", "anomalousToken" => "Anomalous token", "maliciousIPAddress" => "Malicious IP address",
                "passwordSpray" => "Password spray", _ => riskType };
            item = item with { Title = "Entra risk: " + label, Account = account ?? item.Account, AccountLabel = "Account associated with risk",
                Summary = string.Join(". ", new[] { account, "Risk: " + Text(native, "riskLevel"), "State: " + Text(native, "riskState"), ip is null ? null : "Client IP: " + ip }.OfType<string>()),
                SourceIps = ip is null ? [] : [ip], Devices = [], IsAuthentication = false,
                Interpretation = "An Entra risk detection, not an authentication result. Risk state and level are the provider's assessment; this record does not establish whether a sign-in succeeded." };
            if (ip is not null) ips.Add(ip);
            foreach (var (key, labelText) in new[] { ("riskEventType", "Risk type"), ("riskLevel", "Risk level"), ("riskState", "Risk state"), ("riskDetail", "Risk detail"),
                ("activity", "Associated activity"), ("userDisplayName", "Affected user"), ("userPrincipalName", "Affected account"), ("ipAddress", "Client IP"),
                ("source", "Risk source"), ("detectionTimingType", "Detection timing"), ("id", "Risk detection ID"), ("requestId", "Related request ID"), ("correlationId", "Correlation ID") }) Fact(labelText, Text(native, key));
            Fact("Location (reported)", string.Join(", ", new[] { Text(native, "location.city"), Text(native, "location.state"), Text(native, "location.countryOrRegion") }.OfType<string>()));
            Time("Risk activity occurred", Text(native, "activityDateTime")); Time("Risk detected", Text(native, "detectedDateTime")); Time("Risk last updated", Text(native, "lastUpdatedDateTime"));
            using var additional = Json(Text(native, "additionalInfo"));
            foreach (var value in Array(additional?.RootElement ?? default))
            {
                var labelText = Text(value, "Key") switch { "userAgent" => "User agent", "mitreTechniques" => "MITRE techniques", "riskReasons" => "Risk reasons", "relatedLocation" => "Related location (reported)", _ => null };
                if (labelText is not null) Fact(labelText, Text(value, "Value"));
            }
        }
        else if ((EventNormalizer.Field(native, "evidence").ValueKind == JsonValueKind.Array && Text(native, "serviceSource") is not null) ||
            (EventNormalizer.Field(native, "alerts").ValueKind == JsonValueKind.Array && Text(native, "incidentWebUrl") is { } incidentUrl &&
                Uri.TryCreate(incidentUrl, UriKind.Absolute, out var uri) && uri.Host.Equals("security.microsoft.com", StringComparison.OrdinalIgnoreCase)))
        {
            provider = "Microsoft Defender";
            var alerts = EventNormalizer.Field(native, "alerts");
            var allAlerts = alerts.ValueKind == JsonValueKind.Array ? Array(alerts) : [native];
            var evidence = allAlerts.SelectMany(alert => Array(EventNormalizer.Field(alert, "evidence"))).ToArray();
            var messages = evidence.Where(e => Text(e, "@odata.type") == "#microsoft.graph.security.analyzedMessageEvidence").ToArray();
            var accounts = evidence.Select(e => Text(e, "userAccount.userPrincipalName") ?? Text(e, "account.userAccount.userPrincipalName")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            ips.AddRange(evidence.Select(e => EventNormalizer.CanonicalIp(Text(e, "ipAddress"))).OfType<string>());
            ips.AddRange(messages.Select(e => EventNormalizer.CanonicalIp(Text(e, "senderIp"))).OfType<string>());
            var devices = evidence.Select(e => Text(e, "deviceDnsName") ?? Text(e, "deviceName")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var nativeSeverity = KnownSeverity(Text(native, "severity"));
            item = item with { Title = "Defender: " + Short(Text(native, "title") ?? Text(native, "displayName") ?? item.Title, 200),
                Summary = string.Join(". ", new[] { "Status: " + Text(native, "status"),
                    "Severity: " + Text(native, "severity"), accounts.Length > 0 ? "Affected: " + Short(string.Join(", ", accounts), 250) : null }.OfType<string>()),
                Severity = nativeSeverity ?? item.Severity, Account = accounts.Length == 1 ? accounts[0] : item.Account,
                AccountLabel = accounts.Length == 1 ? "Affected account" : "Adlumin associated account", Devices = devices, SourceIps = [], IsAuthentication = false,
                Interpretation = "Defender alert or incident evidence. Associated IPs and accounts can have different roles; they are not all sign-in sources. Alert status, classification and remediation describe reported state, not a confirmed compromise or completed remediation." };
            foreach (var (key, labelText) in new[] { ("title", "Alert title"), ("displayName", "Incident title"), ("id", "Defender record ID"), ("incidentId", "Defender incident ID"),
                ("status", "Defender status"), ("severity", "Defender severity"), ("classification", "Classification"), ("determination", "Determination"),
                ("investigationState", "Investigation state"), ("assignedTo", "Assigned to"), ("description", "Provider description") }) Fact(labelText, Text(native, key));
            Fact("Affected accounts", string.Join(", ", accounts)); Fact("Related alert count", allAlerts.Length.ToString(CultureInfo.InvariantCulture));
            Time("Defender created", Text(native, "createdDateTime")); Time("Defender updated", Text(native, "lastUpdateDateTime"));
            Time("First activity", Text(native, "firstActivityDateTime")); Time("Last activity", Text(native, "lastActivityDateTime"));
            foreach (var (alert, index) in allAlerts.Take(20).Select((alert, index) => (alert, index + 1)))
            {
                var prefix = allAlerts.Length > 1 ? $"Alert {index}: " : "";
                Fact(prefix + "Title", Text(alert, "title")); Fact(prefix + "Severity", Text(alert, "severity")); Fact(prefix + "Category", Text(alert, "category"));
                Fact(prefix + "Detection source", Text(alert, "detectionSource")); Fact(prefix + "MITRE techniques", Join(EventNormalizer.Field(alert, "mitreTechniques")));
            }
            foreach (var (entry, index) in evidence.Take(30).Select((entry, index) => (entry, index + 1)))
            {
                var identity = Text(entry, "userAccount.userPrincipalName") ?? Text(entry, "account.userAccount.userPrincipalName") ?? Text(entry, "ipAddress") ?? Text(entry, "deviceDnsName") ?? Text(entry, "sessionId") ?? Text(entry, "requestId");
                Fact($"Evidence {index}", string.Join("; ", new[] { identity, Text(entry, "@odata.type")?.Replace("#microsoft.graph.security.", ""),
                    Text(entry, "verdict") is { } verdict ? "Verdict: " + verdict : null,
                    Text(entry, "remediationStatus") is { } remediation ? "Remediation: " + remediation : null }.OfType<string>()));
                Fact($"Evidence {index}: user agent", Text(entry, "userAgent"));
                foreach (var (key, labelText) in new[] { ("url", "URL"), ("subject", "Email subject"), ("p2Sender.emailAddress", "From address"),
                    ("p1Sender.emailAddress", "Envelope sender"), ("p2Sender.displayName", "Sender display name"), ("recipientEmailAddress", "Recipient"), ("senderIp", "Last mail relay IP"),
                    ("networkMessageId", "Network message ID"), ("internetMessageId", "Internet message ID"), ("deliveryAction", "Email delivery action"),
                    ("deliveryLocation", "Email delivery location"), ("emailCount", "Cluster email count"), ("clusterBy", "Cluster grouping"),
                    ("clusterByValue", "Cluster value"), ("fileDetails.fileName", "File name"), ("fileDetails.sha256", "SHA256"), ("processCommandLine", "Command line") })
                    Fact($"Evidence {index}: " + labelText, Text(entry, key));
                Fact($"Evidence {index}: email URLs", Join(EventNormalizer.Field(entry, "urls")));
                Time($"Evidence {index}: email received", Text(entry, "receivedDateTime"));
            }
            if (messages.Length == 1)
            {
                var mail = messages[0];
                item = item with { RelatedEmail = JsonSerializer.SerializeToElement(new { Subject = Text(mail, "subject"), P2Sender = Text(mail, "p2Sender.emailAddress"),
                    P1Sender = Text(mail, "p1Sender.emailAddress"), SenderDisplayName = Text(mail, "p2Sender.displayName"),
                    SenderFromName = Text(mail, "p1Sender.displayName"), Recipients = new[] { Text(mail, "recipientEmailAddress") }.OfType<string>().ToArray(),
                    NetworkMessageId = Text(mail, "networkMessageId"), InternetMessageId = Text(mail, "internetMessageId"),
                    DeliveryAction = Text(mail, "deliveryAction"), OriginalDeliveryLocation = Text(mail, "deliveryLocation"),
                    Urls = Array(EventNormalizer.Field(mail, "urls")).Where(value => value.ValueKind == JsonValueKind.String).Select(value => value.GetString()).ToArray() }),
                    Summary = item.Summary + ". " + string.Join(". ", new[] { Text(mail, "subject") is { } subject ? "Email: " + Short(subject, 140) : null,
                        Text(mail, "p2Sender.emailAddress") is { } sender ? "From: " + sender : null,
                        Text(mail, "deliveryAction") is { } delivery ? "Mail delivery: " + delivery : null }.OfType<string>()) };
            }
            if (allAlerts.Length > 20 || evidence.Length > 30) Fact("Additional evidence", "More alerts or evidence entries are available in the raw record.");
        }
        else if (Text(native, "Operation") is not null && Text(native, "Workload") is not null ||
            Text(native, "createdDateTime") is not null && Text(native, "userPrincipalName") is not null && EventNormalizer.Field(native, "status").ValueKind == JsonValueKind.Object)
        {
            var wrapper = JsonSerializer.SerializeToElement(new { event_type = "office365_events", message_raw = native.GetRawText() });
            item = MicrosoftSecurityNormalizer.Apply(item with { Devices = [], Ips = [] }, wrapper);
            if (item.Provider is null) item = Microsoft365Normalizer.Apply(item, wrapper, applicationId);
            provider = item.Provider ?? "Microsoft 365";
            facts.AddRange(item.Facts); ips.AddRange(item.Ips);
        }
        else
        {
            provider = defenderRecord ? "Microsoft Defender" : "Adlumin";
            item = item with { Title = defenderRecord ? Text(record, "title") ?? Text(record, "displayName") ?? item.Title : item.Title,
                Summary = Short(narrative ?? Text(record, "description") ?? item.Title, 650),
                Devices = item.Devices.Where(value => value is not ("" or "None" or "Unknown" or "OFFICE 365 GENERAL EVENTS")).ToArray(),
                Interpretation = "Adlumin detection metadata and reported narrative. A detection or queued SOAR request is not proof that a response action completed." };
            Fact("Adlumin narrative", narrative);
            if (defenderRecord) Fact("Embedded evidence", "Native Defender evidence is incomplete or unrecognized. Inspect the unchanged original record.");
        }
        if (adluminDetection)
        {
            Fact("Adlumin detection", Text(record, "detection_type")); Fact("Detection subtype", Text(record, "detection_sub_type"));
            Fact("Adlumin detection ID", Text(record, "detection_id")); Fact("Adlumin status", Text(record, "status"));
            Fact("Adlumin severity", Text(record, "severity")); Fact("Alert type", Text(record, "alert_type"));
            Fact("Adlumin associated account", Text(record, "account_used"));
            Fact("Acknowledged", Text(record, "acknowledged")); Fact("Acknowledged by", Text(record, "acknowledged_by"));
            Time("Adlumin detection recorded", Text(record, "event_time"));
        }
        else
        {
            if (DateTimeOffset.TryParse(Text(native, "createdDateTime"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var created))
                item = item with { Timestamp = created };
            Fact("Adlumin parser", Text(record, "parser")); Time("Processed by Adlumin", Text(record, "adlumin_date_time_processed"));
        }
        if (marker >= 0 && payload is null) Fact("Embedded evidence", "The embedded payload could not be parsed safely. Inspect the unchanged original record.");
        return item with { Provider = provider, IsDetection = true, Facts = facts, Raw = original.Raw,
            Ips = ips.Select(EventNormalizer.CanonicalIp).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray() };
    }

    private static string? Text(JsonElement root, string key) => EventNormalizer.Field(root, key) is { } value &&
        value.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False ? value.ToString() : null;
    private static JsonElement[] Array(JsonElement value) => value.ValueKind == JsonValueKind.Array ? value.EnumerateArray().ToArray() : [];
    private static string Join(JsonElement value) => string.Join(", ", Array(value).Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()));
    private static string? KnownSeverity(string? value) => value?.ToLowerInvariant() is "critical" or "high" or "medium" or "low" or "informational" ? value.ToLowerInvariant() : null;
    private static string Short(string value, int limit) => value.Length <= limit ? value : value[..limit] + "… (see raw record)";
    private static JsonDocument? Json(string? text) { if (text is null || text.Length > 262144) return null; try { return JsonDocument.Parse(text); } catch (JsonException) { return null; } }
    private static string PlainText(string text) => WebUtility.HtmlDecode(Tags().Replace(text, " ")).Trim();
    [GeneratedRegex("<[^>]{0,512}>", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex Tags();
}
