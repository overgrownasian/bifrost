using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public static partial class SilverfortNormalizer
{
    public static SecurityEvent Apply(SecurityEvent item, JsonElement record)
    {
        var message = EventNormalizer.First(record, ["message_raw", "content"]);
        var header = message is { Length: <= 1048576 } ? CefHeader().Match(message) : Match.Empty;
        var vendor = Text(record, "cef_device_vendor");
        if (!string.Equals(vendor, "Silverfort", StringComparison.OrdinalIgnoreCase) && !header.Success) return item;
        var eventName = header.Success ? header.Groups["event"].Value : Text(record, "cef_signature_id") ?? Text(record, "cef_event_name");
        var extension = header.Success ? message![(header.Index + header.Length)..] :
            EventNormalizer.First(record, ["cef_extesion", "cef_extension"]) ?? message;
        using var payload = eventName is null or "NewIncident" ? ReadPayload(extension) : null;
        var root = payload?.RootElement ?? default;
        var data = EventNormalizer.Field(root, "data");
        if (data.ValueKind != JsonValueKind.Object) data = root;
        var newIncident = eventName == "NewIncident" || Text(root, "eventType") == "com.silverfort.risk.newIncident";
        if (!newIncident) return ApplyCef(item, record, eventName, extension);

        var facts = new List<EvidenceFact>();
        void Fact(string label, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value)) facts.Add(new(label, Short(value, 4096)));
        }
        DateTimeOffset? Time(string label, string? value)
        {
            if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time))
            { facts.Add(new(label, time.ToString("O"), time)); return time; }
            return null;
        }
        var kind = Text(data, "kind");
        var kindLabel = IncidentName(kind);
        var summary = Text(data, "summary")?.Replace("**", "", StringComparison.Ordinal);
        var users = Items(data, "users");
        var accounts = users.Select(user => Text(user, "upn") ?? Text(user, "samAccountName") ?? Text(user, "displayName"))
            .OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var sources = Items(data, "sources");
        var destinations = Items(data, "destinations");
        var sourceIps = sources.SelectMany(EntityIps).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        // ImpossibleTravel reports its historical login IPs in prose even when sources is empty.
        var narrativeIps = kind == "ImpossibleTravel" && summary is not null
            ? ParenthesizedAddress().Matches(summary).Select(match => Address(match.Groups[1].Value)).OfType<string>().Distinct().ToArray() : [];
        var ips = sourceIps.Concat(destinations.SelectMany(EntityIps)).Concat(narrativeIps).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

        Fact("Incident type", kindLabel); Fact("Incident status", Text(data, "status"));
        Fact("Affected accounts", string.Join(", ", accounts));
        Fact("Affected users", Join(users, "displayName")); Fact("Account names", Join(users, "samAccountName"));
        Fact("Domains", Join(users, "domainName"));
        Fact("Destination resources", Join(destinations, "displayName", "identifier"));
        Fact("Source entities", Join(sources, "displayName", "identifier"));
        Fact("Reported source IPs", string.Join(", ", sourceIps));
        Fact("IPs in incident summary", string.Join(", ", narrativeIps));
        var count = Text(data, "authCount");
        if (ulong.TryParse(count, NumberStyles.None, CultureInfo.InvariantCulture, out var authCount))
            Fact("Authentications reported by Silverfort", authCount.ToString(CultureInfo.InvariantCulture));
        Time("Incident window start", Text(data, "startTime")); Time("Incident window end", Text(data, "endTime"));
        var eventTime = Time("Incident reported at", Text(root, "eventTime"));
        Fact("Incident summary", summary);
        var severity = Text(data, "severity");
        Fact("Silverfort severity (reported)", severity);
        Fact("CEF severity (reported)", header.Success ? header.Groups["severity"].Value : Text(record, "cef_severity"));
        Fact("Adlumin severity (reported)", Text(record, "severity_name") ?? Text(record, "severity"));
        Fact("Incident ID", Text(data, "id")); Fact("Event ID", Text(root, "eventId"));
        Fact("Silverfort version", Text(record, "cef_device_version"));
        Fact("Reporting host", Text(record, "hostname")); Fact("Reporting host IP", Text(record, "log_source_address"));
        Fact("Forwarder IP", Text(record, "forwarder_app_ip"));
        Time("Processed by Adlumin", Text(record, "adlumin_date_time_processed"));
        if (payload is null) Fact("Incident enrichment", "The incident payload could not be read safely. Inspect the original record.");

        // Syslog transport severity and undocumented numeric incident scores are not interchangeable.
        var normalizedSeverity = severity?.ToLowerInvariant();
        if (normalizedSeverity is not ("critical" or "high" or "medium" or "low" or "informational")) normalizedSeverity = "unknown";
        var accountSummary = accounts.Length == 1 ? accounts[0] : accounts.Length > 1 ? $"{accounts.Length} affected accounts" : "Account not reported";
        var destinationSummary = Join(destinations, "displayName", "identifier");
        return item with {
            Provider = "Silverfort", IsDetection = true, IsAuthentication = false, Severity = normalizedSeverity,
            Title = "Silverfort: " + Short(kindLabel, 150),
            Summary = accountSummary + (destinationSummary.Length == 0 ? "" : ". Resource: " + Short(destinationSummary, 150)) +
                (Text(data, "status") is { } status ? ". Status: " + Short(status, 40) : "") +
                (summary is null ? ". Inspect the original incident for details." : ". " + Short(summary, 600)),
            Timestamp = eventTime ?? item.Timestamp, Account = accounts.Length == 1 ? accounts[0] : null,
            AccountLabel = "Affected account", Ips = ips, SourceIps = sourceIps, Devices = [], Facts = facts,
            Interpretation = "Silverfort incident, not an individual sign-in or proof of compromise." +
                (kind == "ImpossibleTravel" ? " The alert reports logins from distant locations within a short period; IP locations alone do not establish physical travel." : "") +
                (narrativeIps.Length > 0 ? " Summary IPs are historical addresses reported by the incident; they are not a structured source-IP field." : "")
        };
    }

    private static SecurityEvent ApplyCef(SecurityEvent item, JsonElement record, string? eventName, string? extension)
    {
        if (eventName is not ("EntityRiskLevel" or "ServiceAccount" or "Authentication" or "MFA" or "Audit" or "DailyInsights")) return item;
        var fields = ReadExtensions(extension);
        string? Field(string key) => fields is not null && fields.TryGetValue(key, out var value) &&
            !string.IsNullOrWhiteSpace(value) && !value.Equals("n/a", StringComparison.OrdinalIgnoreCase) && value != "-" ? value : null;
        string? Custom(string slot, string label) => Field(slot + "Label") == label ? Field(slot) : null;
        var facts = new List<EvidenceFact>();
        void Fact(string label, string? value) { if (value is not null) facts.Add(new(label, Short(value, 4096))); }
        var authentication = eventName is "Authentication" or "ServiceAccount";
        var account = eventName == "ServiceAccount" ? Field("serviceAccount") ?? Field("suser") : Field("suser");
        var sourceIp = Address(Field("src"));
        var destinationIp = Address(Field("dst"));
        var sourceHost = Field("shost"); var destinationHost = Field("dhost");
        var risk = Custom("cs1", "SilverfortReqRisk");
        var result = Custom("cs2", "SilverfortReqResult");
        var policyAction = Custom("cs3", "SilverfortPolicyAction");
        var policyName = Custom("cs8", "SilverfortPolicyName");
        var mfa = Custom("cs5", "SilverfortMfaResponse");
        var title = eventName switch {
            "EntityRiskLevel" => "Risk level changed", "ServiceAccount" => "Service-account authentication",
            "Authentication" => "Authentication", "MFA" => "MFA response", "Audit" => "System audit", _ => "Daily insights"
        };
        var summary = Field("msg");
        var interpretation = "Silverfort system audit activity; this record does not establish an account sign-in.";
        if (eventName == "EntityRiskLevel")
        {
            var previous = Field("previous_risk_level"); var current = Field("new_risk_level");
            title += ": " + (previous ?? "Unknown") + " → " + (current ?? "Unknown");
            summary = Field("entity_name") ?? "Entity not reported";
            Fact("Affected entity", Field("entity_name")); Fact("Previous risk level", previous); Fact("New risk level", current);
            Fact("Risk indicators", Field("risk_indicators"));
            interpretation = "A change to Silverfort's assessment of an entity, not a new incident or an individual authentication. The entity name alone does not identify its type.";
        }
        else if (authentication || eventName == "MFA")
        {
            // A policy action and an MFA response are separate from the request's reported result.
            var outcome = eventName == "MFA" ? mfa : result;
            if (outcome is not null) title += ": " + Short(outcome, 80);
            summary = string.Join(". ", new[] { account ?? "Account not reported",
                sourceHost is not null || sourceIp is not null || destinationHost is not null || destinationIp is not null ?
                    (sourceHost ?? sourceIp ?? "Unknown source") + " → " + (destinationHost ?? destinationIp ?? "Unknown destination") : null,
                Field("app"), Field("destinationServiceName"), policyName is null ? null : "Policy: " + Short(policyName, 120),
                Field("mode") is { } mode ? "Mode: " + mode : null }.OfType<string>());
            interpretation = eventName == "MFA" ? "An MFA response is one step in authentication; it does not by itself establish the final sign-in outcome." :
                "Silverfort's reported authentication result is shown separately from policy action and MFA response. A policy action alone is not proof that access was blocked or completed.";
        }
        else if (eventName == "DailyInsights") interpretation = "Silverfort's aggregate daily insight, not an individual authentication or incident.";
        Fact("Event type", eventName); Fact("Account", account);
        Fact("Request result", result); Fact("Request risk", risk); Fact("Policy action", policyAction);
        Fact("Policy", policyName); Fact("Policy ID", Custom("cs4", "SilverfortPolicyId")); Fact("Mode", Field("mode"));
        Fact("MFA response", mfa); Fact("MFA response time (reported)", Custom("cs6", "SilverfortMfaResponseTime"));
        Fact("Request risk indicators", Custom("cs7", "SilverfortReqRiskIndicators"));
        Fact("Source IP", sourceIp); Fact("Source host", sourceHost); Fact("Source domain", Field("sntdom"));
        Fact("Destination IP", destinationIp); Fact("Destination host", destinationHost); Fact("Destination domain", Field("dntdom"));
        Fact("Protocol / application", Field("app")); Fact("Destination service", Field("destinationServiceName"));
        Fact("Country (reported)", Custom("cs9", "Country")); Fact("City (reported)", Custom("cs10", "City"));
        Fact("Request ID", Field("request_id") ?? Custom("cs12", "RequestID")); Fact("Domain controller", Field("domain_controller"));
        Fact("Silverfort node", Field("silverfort_node")); Fact("Message", Field("msg"));
        Fact("CEF severity (reported)", Text(record, "cef_severity")); Fact("Reporting host", Text(record, "hostname"));
        Fact("Reporting host IP", Text(record, "log_source_address")); Fact("Forwarder IP", Text(record, "forwarder_app_ip"));
        if (fields is null) Fact("CEF enrichment", "The CEF fields could not be read safely. Inspect the original record.");
        var timestamp = item.Timestamp;
        var time = Field("rt");
        if (long.TryParse(time, NumberStyles.None, CultureInfo.InvariantCulture, out var milliseconds) && milliseconds is >= 0 and <= 253402300799999)
            timestamp = DateTimeOffset.FromUnixTimeMilliseconds(milliseconds);
        else if (DateTimeOffset.TryParse(time, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed)) timestamp = parsed;
        if (DateTimeOffset.TryParse(Text(record, "adlumin_date_time_processed"), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var processed)) facts.Add(new("Processed by Adlumin", processed.ToString("O"), processed));
        return item with { Provider = "Silverfort", Title = "Silverfort: " + title, Summary = Short(summary ?? "Inspect the original record for details.", 700),
            Account = account, AccountLabel = authentication || eventName == "MFA" ? "Requesting account" : "Reported actor", Timestamp = timestamp,
            IsAuthentication = authentication, IsSnapshot = eventName == "DailyInsights", Severity = "unknown",
            Ips = new[] { sourceIp, destinationIp }.OfType<string>().Distinct().ToArray(), SourceIps = sourceIp is null ? [] : [sourceIp],
            Devices = new[] { sourceHost, destinationHost }.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray(), Facts = facts, Interpretation = interpretation };
    }

    // Quoted CEF values can contain spaces and key=value text; do not split inside them.
    private static Dictionary<string, string>? ReadExtensions(string? text)
    {
        if (text is null || text.Length > 1024 * 1024) return null;
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        var position = 0;
        while (position < text.Length)
        {
            var key = ExtensionKey().Match(text, position);
            if (!key.Success) return string.IsNullOrWhiteSpace(text[position..]) ? fields : null;
            if (!string.IsNullOrWhiteSpace(text[position..key.Index])) return null;
            var start = key.Index + key.Length;
            var delimiter = text.AsSpan(start).StartsWith("\"\"") && start + 2 < text.Length && !char.IsWhiteSpace(text[start + 2])
                ? "\"\"" : text.AsSpan(start).StartsWith("\"") ? "\"" : "";
            var end = start;
            if (delimiter.Length > 0)
            {
                start += delimiter.Length;
                end = start;
                while (true)
                {
                    end = text.IndexOf(delimiter, end, StringComparison.Ordinal);
                    if (end < 0) return null;
                    var escapes = 0;
                    for (var back = end - 1; back >= start && text[back] == '\\'; back--) escapes++;
                    var after = end + delimiter.Length;
                    if (escapes % 2 == 0 && (after == text.Length || char.IsWhiteSpace(text[after]))) break;
                    end++;
                }
                position = end + delimiter.Length;
            }
            else
            {
                var next = ExtensionKey().Match(text, start);
                end = next.Success ? next.Index : text.Length;
                position = end;
            }
            var value = text[start..end].Trim();
            var decoded = new StringBuilder(value.Length);
            for (var i = 0; i < value.Length; i++)
            {
                if (value[i] == '\\' && i + 1 < value.Length && value[i + 1] is '\\' or '"' or '=' or '|' or 'n' or 'r')
                    decoded.Append(value[++i] switch { 'n' => '\n', 'r' => '\r', var c => c });
                else decoded.Append(value[i]);
            }
            if (fields.Count >= 512 || !fields.TryAdd(key.Groups["key"].Value, decoded.ToString())) return null;
        }
        return fields;
    }

    private static string IncidentName(string? kind) => kind switch {
        null => "New incident", "ImpossibleTravel" => "Impossible travel", "UserBruteForce" => "User brute force",
        "MfaRequestGeneration" => "Repeated denied MFA prompts", "SuspiciousDeniedMfa" => "Denied MFA with risk indicators",
        "MaliciousIp" => "Authentication from a flagged IP", "AsRepRoasting" => "AS-REP roasting", "NtdsDitDump" => "NTDS.dit dump",
        "SmbEnumeration" => "SMB enumeration", "Log4Shell" => "Log4Shell", "NoPac_Breach" => "noPac exploitation",
        _ => Words().Replace(kind, " $1")
    };

    private static string? Text(JsonElement root, string path)
    {
        var value = EventNormalizer.Field(root, path);
        return value.ValueKind == JsonValueKind.String ? (string.IsNullOrWhiteSpace(value.GetString()) ? null : value.GetString()!.Trim()) :
            value.ValueKind == JsonValueKind.Number ? value.GetRawText() : null;
    }
    private static JsonElement[] Items(JsonElement root, string path) => EventNormalizer.Field(root, path) is { ValueKind: JsonValueKind.Array } array
        ? array.EnumerateArray().Where(value => value.ValueKind == JsonValueKind.Object).Take(100).ToArray() : [];
    private static string Join(JsonElement[] items, string path, string? fallback = null) => string.Join(", ", items
        .Select(item => Text(item, path) ?? (fallback is null ? null : Text(item, fallback))).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase));
    private static string Short(string value, int limit) => value.Length <= limit ? value : value[..limit] + "… (see raw record)";
    private static string? Address(string? value)
    {
        if (value is null || value.Contains('%') || !value.Contains(':') && (value.Count(c => c == '.') != 3 || value.Any(c => !char.IsAsciiDigit(c) && c != '.') ||
            value.Split('.').Any(part => part.Length > 1 && part[0] == '0')) || !IPAddress.TryParse(value, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ? null : ip.ToString();
    }
    private static IEnumerable<string> EntityIps(JsonElement entity) => new[] {
        Text(entity, "ipAddress"), Text(entity, "ip"), Text(entity, "identifierType") == "ip" ? Text(entity, "identifier") : null
    }.Select(Address).OfType<string>();

    private static JsonDocument? ReadPayload(string? text)
    {
        if (text is null || text.Length > 1024 * 1024) return null;
        text = text.Trim();
        try
        {
            if (text.StartsWith('{')) return JsonDocument.Parse(text);
            var marker = MessageField().Match(text);
            if (!marker.Success) return null;
            var value = text[(marker.Index + marker.Length)..];
            var objectBody = value.Length >= 2 ? value.AsSpan(2).TrimStart() : [];
            var quotes = value.StartsWith("\"\"{") ? 2 : value.StartsWith("\"{") && (objectBody.StartsWith("\"") || objectBody.StartsWith("}")) ? 1 : 0;
            var bytes = Encoding.UTF8.GetBytes(value[quotes..]);
            var reader = new Utf8JsonReader(bytes);
            // Parse one complete JSON value; braces, equals and escaped paths inside strings remain intact.
            using var parsed = JsonDocument.ParseValue(ref reader);
            var suffix = Encoding.UTF8.GetString(bytes.AsSpan((int)reader.BytesConsumed));
            if (!suffix.StartsWith(new string('"', quotes), StringComparison.Ordinal)) return null;
            suffix = suffix[quotes..];
            if (suffix.Length > 0 && !char.IsWhiteSpace(suffix[0]) || MessageField().IsMatch(suffix)) return null;
            if (parsed.RootElement.ValueKind == JsonValueKind.Object) return JsonDocument.Parse(parsed.RootElement.GetRawText());
            if (parsed.RootElement.ValueKind == JsonValueKind.String) return JsonDocument.Parse(parsed.RootElement.GetString()!);
        }
        catch (JsonException) { }
        return null;
    }

    [GeneratedRegex(@"(?:^|\s)CEF:[01]\|Silverfort\|Admin Console\|[^|\r\n]*\|(?<event>[^|\r\n]*)\|[^|\r\n]*\|(?<severity>[^|\r\n]*)\|", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex CefHeader();
    [GeneratedRegex(@"(?:^|\s)msg=", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex MessageField();
    [GeneratedRegex("(?:^|\\s)(?<key>[A-Za-z][A-Za-z0-9_.]{0,127})(?:=|:(?=\"))", RegexOptions.CultureInvariant)]
    private static partial Regex ExtensionKey();
    [GeneratedRegex(@"\(([0-9A-Fa-f:.]+)\)", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex ParenthesizedAddress();
    [GeneratedRegex(@"(?<=[a-z])([A-Z])", RegexOptions.CultureInvariant)]
    private static partial Regex Words();
}
