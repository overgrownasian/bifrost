using System.Globalization;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class MicrosoftSecurityNormalizer
{
    public static SecurityEvent Apply(SecurityEvent item, JsonElement record)
    {
        if (EventNormalizer.First(record, ["parser"]) != "azure_office365" && EventNormalizer.First(record, ["event_type"]) != "office365_events") return item;
        using var complete = EventNormalizer.ReadEmbedded(record);
        var outerOperation = EventNormalizer.First(record, ["action"]);
        using var recovered = complete is null && outerOperation == "AirInvestigationData" ? EventNormalizer.ReadCompleteProperties(record) : null;
        var native = (complete ?? recovered)?.RootElement ?? record;
        var operation = Text(native, "Operation") ?? (recovered is not null ? outerOperation : null);
        if (operation is not ("AirInvestigationData" or "AlertEntityGenerated")) return item;
        using var dataDocument = Parse(Text(native, "Data"));
        var data = dataDocument?.RootElement ?? default;
        var facts = new List<EvidenceFact>(); var ips = new List<string>();
        void Fact(string label, string? value) { if (!string.IsNullOrWhiteSpace(value)) facts.Add(new(label, value.Length > 4096 ? value[..4096] + "… (see raw record)" : value)); }
        void Time(string label, string? value)
        {
            if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time) && time.Year > 1)
                facts.Add(new(label, time.ToString("O"), time));
        }
        void Ip(string label, string? value) { if (EventNormalizer.CanonicalIp(value) is { } ip) { Fact(label, ip); ips.Add(ip); } }
        var title = ""; var summary = ""; var account = (string?)null; var accountLabel = "Affected account";
        var severity = (Text(native, "Severity") ?? Text(data, "Severity"))?.ToLowerInvariant();
        JsonElement? related = null;
        if (operation == "AirInvestigationData")
        {
            var status = Text(native, "Status");
            title = "Security investigation: " + (status ?? "State not reported");
            summary = Text(data, "AlertDisplayName") ?? Text(native, "InvestigationName") ?? "Microsoft automated investigation";
            Fact("Investigation name", Text(native, "InvestigationName")); Fact("Investigation state", status);
            Fact("Investigation type", Text(native, "InvestigationType")); Fact("Investigation ID", Text(native, "InvestigationId"));
            Time("Investigation started", Text(native, "StartTimeUtc")); Time("Investigation ended", Text(native, "EndTimeUtc")); Time("Investigation updated", Text(native, "LastUpdateTimeUtc"));
            Fact("Related alert", Text(data, "AlertDisplayName")); Fact("Provider alert ID", Text(data, "ProviderAlertId"));
            Fact("Alert state", Text(data, "Status")); Fact("Alert severity", Text(data, "Severity")); Fact("Alert description", Text(data, "Description"));
            Fact("Alert operation", Text(data, "Operation")); Fact("Alert intent", Text(data, "Intent"));
            Time("Related activity start", Text(data, "StartTimeUtc")); Time("Related activity end", Text(data, "EndTimeUtc"));
            var entities = Array(EventNormalizer.Field(data, "Entities"));
            var mail = entities.Where(e => Text(e, "Type") == "mailMessage").ToArray();
            var recipients = mail.Select(e => Text(e, "Recipient")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (recipients.Length == 1) { account = recipients[0]; accountLabel = "Related email recipient"; }
            if (recipients.Length > 0) summary += ". Related recipient: " + string.Join("; ", recipients.Take(3));
            Fact("Related recipients", string.Join("; ", recipients));
            foreach (var (entity, index) in entities.Take(20).Select((e, i) => (e, i + 1)))
            {
                var prefix = $"Entity {index}: "; Fact(prefix + "Type", Text(entity, "Type"));
                Fact(prefix + "Source type", Text(entity, "SourceEntityType")); Fact(prefix + "Source identifier", Text(entity, "SourceEntityId"));
                if (Text(entity, "Type") == "mailMessage")
                {
                    Fact(prefix + "Recipient", Text(entity, "Recipient")); Fact(prefix + "Network message ID", Text(entity, "NetworkMessageId"));
                    Ip(prefix + "Sender IP (reported)", Text(entity, "SenderIP")); Time(prefix + "Email received", Text(entity, "ReceivedDate"));
                }
                if (Text(entity, "Type") == "ip") Ip(prefix + "Associated IP", Text(entity, "Address"));
            }
            if (entities.Length > 20) Fact("Additional entities", "More entities are available in the original record.");
            if (mail.Length == 1) related = JsonSerializer.SerializeToElement(new { Recipients = recipients, NetworkMessageId = Text(mail[0], "NetworkMessageId") });
            var actions = EventNormalizer.Field(native, "Actions");
            Fact("Action entries supplied", actions.ValueKind == JsonValueKind.Array ? actions.GetArrayLength().ToString(CultureInfo.InvariantCulture) : "Not available in the supplied record");
            foreach (var (actionValue, index) in Array(actions).Take(20).Select((e, i) => (e, i + 1)))
            {
                using var actionDocument = actionValue.ValueKind == JsonValueKind.String ? Parse(actionValue.GetString()) : null;
                var action = actionDocument?.RootElement ?? actionValue;
                foreach (var (key, label) in new[] { ("ActionType", "Type"), ("Status", "Status"), ("ActionStatus", "Action status"), ("ApprovalStatus", "Approval status"),
                    ("Name", "Name"), ("ActionId", "ID"), ("EntityId", "Entity ID"), ("ExecutionCount", "Execution count") }) Fact($"Action {index}: " + label, Text(action, key));
            }
            if (actions.ValueKind == JsonValueKind.Array && actions.GetArrayLength() > 20) Fact("Additional actions", "More actions are available in the original record.");
        }
        else
        {
            title = "Security alert: " + (Text(native, "Name") ?? "Entity generated");
            account = Text(data, "trc");
            foreach (var (key, label) in new[] { ("Name", "Alert name"), ("AlertId", "Alert ID"), ("Status", "Alert state"), ("Severity", "Alert severity"),
                ("EntityType", "Entity type"), ("AlertEntityId", "Alert entity"), ("PolicyId", "Policy ID"), ("Source", "Alert source"), ("Comments", "Alert comments") }) Fact(label, Text(native, key));
            Fact("Affected account (reported)", account); Fact("Alert operation", Text(data, "lon")); Fact("Detection method", Text(data, "dm"));
            Fact("Reported outcome", Text(data, "ot")); Fact("Outcome explanation", Text(data, "od")); Fact("Related identifier (reported)", Text(data, "aii"));
            Ip("IP in alert (role not established)", Text(data, "sip"));
            Time("Related activity time", Text(data, "at")); Time("Related email time", Text(data, "md"));
            summary = string.Join(". ", new[] { account, Text(data, "ot") is { } outcome ? "Reported outcome: " + outcome : null, Text(data, "od") }.OfType<string>());
            if (summary.Length == 0) summary = Text(native, "Status") ?? "Microsoft security alert entity";
            if (Text(native, "EntityType") == "MaliciousUrl" && Text(data, "lon") == "MaliciousUrlClick" && account is not null)
                related = JsonSerializer.SerializeToElement(new { Recipients = new[] { account } });
        }
        Fact("Reporting service", Text(native, "UserId") ?? (operation == "AirInvestigationData" ? "AirInvestigation" : null));
        Fact("Audit operation", operation); Fact("Audit record ID", Text(native, "Id"));
        Time("Audit recorded", Text(native, "CreationTime")); Time("Processed by Adlumin", Text(record, "adlumin_date_time_processed"));
        if (recovered is not null)
        {
            Fact("Source record completeness", "Adlumin supplied truncated JSON. Only complete top-level fields are shown; incomplete action entries are unavailable.");
            summary += ". Source record incomplete.";
        }
        if (dataDocument is null && Text(native, "Data") is not null) Fact("Alert detail completeness", "Nested alert data could not be parsed; inspect the original record.");
        var timestamp = DateTimeOffset.TryParse(Text(native, "CreationTime"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var created) ? created : item.Timestamp;
        return item with { Provider = "Microsoft 365 Security", Title = title, Summary = summary, Account = account ?? item.Account, AccountLabel = accountLabel,
            Timestamp = timestamp, Severity = severity is "critical" or "high" or "medium" or "low" or "informational" ? severity : item.Severity,
            IsDetection = true, IsAuthentication = false, SourceIps = [], Ips = ips.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(), Devices = [], RelatedEmail = related, Facts = facts,
            Interpretation = "Security alert and investigation evidence. An alert can be generated after a click was allowed. Investigation state, each entity's verdict and remediation state are separate; pending approval does not mean remediation completed. This record is not an additional sign-in or click." };
    }

    private static string? Text(JsonElement root, string key) => EventNormalizer.Field(root, key) is { } value &&
        value.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False ? value.ToString() : null;
    private static JsonElement[] Array(JsonElement value) => value.ValueKind == JsonValueKind.Array ? value.EnumerateArray().ToArray() : [];
    private static JsonDocument? Parse(string? text) { if (text is null || text.Length > 262144) return null; try { return JsonDocument.Parse(text); } catch (JsonException) { return null; } }
}
