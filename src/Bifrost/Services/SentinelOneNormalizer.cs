using System.Globalization;
using System.Net;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class SentinelOneNormalizer
{
    public static SecurityEvent Apply(SecurityEvent item, JsonElement record)
    {
        var provider = new[] { "event_key", "adlumin_collector_version" }.Any(path =>
            string.Equals(EventNormalizer.First(record, [path]), "sentinelone", StringComparison.OrdinalIgnoreCase));
        if (!provider &&
            EventNormalizer.Field(record, "sentinelone_data").ValueKind != JsonValueKind.True) return item;

        using var embedded = EventNormalizer.ReadEmbedded(record);
        JsonElement Value(params string[] paths)
        {
            foreach (var root in new[] { record, embedded?.RootElement ?? default })
                foreach (var path in paths)
                {
                    var value = EventNormalizer.Field(root, path);
                    if (value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) continue;
                    if (value.ValueKind == JsonValueKind.String && string.IsNullOrWhiteSpace(value.GetString())) continue;
                    return value;
                }
            return default;
        }
        string? Text(params string[] paths) => Value(paths) is var value && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        string? Flag(string path, string yes, string no) => Value(path).ValueKind switch
        { JsonValueKind.True => yes, JsonValueKind.False => no, _ => null };
        var facts = new List<EvidenceFact>();
        void Fact(string label, string? value) { if (!string.IsNullOrWhiteSpace(value)) facts.Add(new(label, value)); }
        void DateFact(string label, params string[] paths)
        {
            if (DateTimeOffset.TryParse(Text(paths), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
                facts.Add(new(label, date.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture), date.ToUniversalTime()));
        }

        var type = Text("event_type", "action")?.ToLowerInvariant();
        var snapshot = !item.IsDetection && type is "agents" or "agent";
        var threat = !snapshot && (type is "threats" or "threat" || Value("threatInfo").ValueKind == JsonValueKind.Object);
        var device = Text("computerName", "computername", "hostname", "agentRealtimeInfo.agentComputerName", "data.computerName");
        var devices = item.Devices.Concat(device is null ? [] : new[] { device }).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var addresses = new List<string>(item.Ips);
        foreach (var path in new[] { "lastIpToMgmt", "externalIp", "device_address", "agentDetectionInfo.agentIpV4", "agentDetectionInfo.agentIpV6" })
            if (Text(path) is { } address) addresses.Add(address);
        var interfaces = Value("networkInterfaces", "agentRealtimeInfo.networkInterfaces");
        if (interfaces.ValueKind == JsonValueKind.Array)
            foreach (var network in interfaces.EnumerateArray())
                foreach (var key in new[] { "inet", "inet6" })
                    if (EventNormalizer.Field(network, key) is var values && values.ValueKind == JsonValueKind.Array)
                        addresses.AddRange(values.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!));

        var severity = item.Severity;
        var reportedSeverity = Text("ubascore")?.ToLowerInvariant();
        if (severity == "unknown" && reportedSeverity is "critical" or "high" or "medium" or "low" or "informational") severity = reportedSeverity;
        var account = item.Account;
        var accountLabel = item.AccountLabel;
        var title = "SentinelOne: " + (Text("primaryDescription", "summary", "description") ?? item.Title);
        var summary = Text("summary", "primaryDescription", "description", "secondaryDescription") ?? item.Summary;
        var interpretation = "SentinelOne evidence forwarded by Adlumin. Reported state applies to this record's time; it is not a live device check.";

        if (snapshot)
        {
            title = "SentinelOne agent status" + (device is null ? "" : ": " + device);
            var active = Flag("isActive", "Active", "Inactive");
            var connected = Text("networkStatus");
            var threats = Value("activeThreats");
            var threatCount = threats.ValueKind == JsonValueKind.Number && threats.TryGetInt32(out var count) && count >= 0 ? count.ToString(CultureInfo.InvariantCulture) : null;
            var sentences = new List<string>();
            if (active is not null) sentences.Add("Agent " + active.ToLowerInvariant() + ".");
            if (connected is not null) sentences.Add("Network " + connected + ".");
            if (threatCount is not null) sentences.Add(threatCount + " active threats reported.");
            summary = sentences.Count > 0 ? string.Join(" ", sentences) : "Recorded SentinelOne device status. Inspect the available agent details.";
            if (Text("lastLoggedInUserName") is { } lastUser) { account = lastUser; accountLabel = "Last logged-in user"; }
            interpretation = "Device status snapshot, not a new sign-in or threat detection. Last logged-in user is an account association. Zero reported threats does not establish that a device is safe.";
            Fact("Agent state", active); Fact("Network state", connected); Fact("Active threats reported", threatCount);
            Fact("Infected flag", Flag("infected", "Yes", "No"));
            Fact("Threat protection mode", Text("mitigationMode")); Fact("Suspicious activity mode", Text("mitigationModeSuspicious"));
            Fact("Remote shell allowed", Flag("allowRemoteShell", "Yes", "No"));
            Fact("Remote shell session active", Flag("inRemoteShellSession", "Yes", "No"));
            DateFact("Agent last seen", "lastActiveDate");
            Fact("Agent version", Text("agentVersion")); Fact("Agent up to date", Flag("isUpToDate", "Yes", "No"));
            Fact("Operating system", Text("osName")); Fact("Site", Text("siteName")); Fact("Group", Text("groupName"));
        }
        else if (threat)
        {
            title = "SentinelOne threat: " + (Text("threatInfo.threatName") ?? "Threat record");
            if (Text("threatInfo.processUser") is { } processUser) { account = processUser; accountLabel = "Process user"; }
            Fact("Threat classification", Text("threatInfo.classification")); Fact("Confidence", Text("threatInfo.confidenceLevel"));
            Fact("Analyst verdict", Text("threatInfo.analystVerdictDescription", "threatInfo.analystVerdict"));
            Fact("Incident status", Text("threatInfo.incidentStatusDescription", "threatInfo.incidentStatus"));
            Fact("Mitigation status", Text("threatInfo.mitigationStatusDescription", "threatInfo.mitigationStatus"));
            Fact("File path", Text("threatInfo.filePath")); Fact("Originating process", Text("threatInfo.originatorProcess"));
            Fact("SHA-256", Text("threatInfo.sha256")); Fact("SHA-1", Text("threatInfo.sha1"));
            Fact("Threat ID", Text("threatInfo.threatId")); Fact("Storyline ID", Text("threatInfo.storyline"));
            DateFact("Threat identified", "threatInfo.identifiedAt");
            summary = string.Join(". ", facts.Where(f => f.Label is "Threat classification" or "Incident status" or "Mitigation status").Select(f => f.Label + ": " + f.Value));
            if (summary.Length == 0) summary = "SentinelOne threat record. Review the original evidence for detection and response details.";
        }
        else
        {
            Fact("Activity description", Text("primaryDescription")); Fact("Additional context", Text("secondaryDescription"));
            Fact("Activity type", Value("activityType") is var activityType && activityType.ValueKind == JsonValueKind.Number ? activityType.GetRawText() : null);
            Fact("Reported actor", Text("data.byUser", "data.username"));
            DateFact("Activity created", "createdAt");
        }
        return item with { Provider = "SentinelOne", IsSnapshot = snapshot, IsDetection = !snapshot && (item.IsDetection || threat),
            Title = title, Summary = summary, Severity = severity, Devices = devices,
            Ips = addresses.Where(ip => IPAddress.TryParse(ip, out _)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            Account = account, AccountLabel = accountLabel, Interpretation = interpretation, Facts = facts };
    }

}
