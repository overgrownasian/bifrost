using System.Globalization;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class IbossNormalizer
{
    public static SecurityEvent Apply(SecurityEvent item, JsonElement record)
    {
        using var embedded = EventNormalizer.ReadEmbedded(record);
        var roots = new[] { embedded?.RootElement ?? default, record };
        string? Text(params string[] keys)
        {
            foreach (var root in roots)
                foreach (var key in keys)
                {
                    var value = EventNormalizer.Field(root, key);
                    if (value.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False && Clean(value.ToString()) is { } text) return text;
                }
            return null;
        }
        var message = Text("message_raw", "content", "message", "firewall_data");
        var cef = FirewallNormalizer.ReadCef(message);
        var vendor = cef?.Header[1] ?? Text("cef_device_vendor", "deviceVendor", "vendor");
        var nativeJson = Text("iboss")?.EndsWith(".ibosscloud.com", StringComparison.OrdinalIgnoreCase) == true && Text("urlLogId") is not null;
        var direct = item.Source == "iboss_api";
        if (!direct && !string.Equals(vendor, "iboss", StringComparison.OrdinalIgnoreCase) && !nativeJson) return item;
        if (cef is null && Text("cef_extesion", "cef_extension") is { } extension)
            cef = FirewallNormalizer.ReadCef("CEF:0|iboss|Threat Console|unknown|unknown|||" + extension);
        string? Field(string key, params string[] aliases) => cef is { } parsed && parsed.Fields.TryGetValue(key, out var value)
            ? Clean(value) : Text(new[] { key }.Concat(aliases).ToArray());
        string? Custom(string key, string label, params string[] aliases) =>
            Field(key + "Label") is { } actual && !actual.Equals(label, StringComparison.OrdinalIgnoreCase) ? Text(aliases) : Field(key, aliases);
        var facts = new List<EvidenceFact>();
        void Fact(string label, string? value) { if (Clean(value) is { } text) facts.Add(new(label, Short(text, 4096))); }
        DateTimeOffset? Time(string label, string? value)
        {
            if (!DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time)) return null;
            facts.Add(new(label, time.ToString("O"), time)); return time;
        }
        var account = Field("suser", "username", "userName", "source_username", "src_user_name");
        var subject = Field("subjectId");
        var device = Field("computerName", "COMP_NAME");
        var clientIp = EventNormalizer.CanonicalIp(Field("src", "sourceIpAddress", "sourceIp", "source_address", "source_ip_address"));
        var publicIp = EventNormalizer.CanonicalIp(Field("publicIp"));
        var privateIp = EventNormalizer.CanonicalIp(Field("privateIp"));
        var destinationIp = EventNormalizer.CanonicalIp(Field("dst", "ipAddress", "destination_address", "destination_ip_address"));
        var request = Field("request", "fullUrl", "url", "destinationUrl", "request_url");
        var host = Field("dhost", "host", "destination_hostname");
        if (host is null && Uri.TryCreate(request, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https") host = uri.Host;
        var method = Field("requestMethod");
        var action = Field("act", "action");
        var logType = Custom("flexString2", "LogType", "logType");
        var webRequest = logType != "AUDIT" && (logType == "WEB_LOG" || request is not null || host is not null && method is not null);
        var malware = Custom("cn1", "Malware", "malware", "malwareFlag");
        var cnc = Custom("cn2", "CncFlag", "cncFlag", "cncCallbackFlag");
        var threat = malware == "1" || cnc == "1" || logType is "MALWARE" or "DLP";
        var categories = Custom("cs2", "CategoryNames", "categoryNamesSeparatedBySemicolons", "categoryName", "category");
        var group = Custom("cs4", "GroupName", "filteringGroupName");
        var actionTitle = action?.ToLowerInvariant() switch {
            "allow" or "allowed" => "Web request allowed", "block" or "blocked" or "deny" or "denied" => "Web request blocked",
            "connect request" => "Proxy connection requested",
            _ => logType == "AUDIT" ? "iboss audit" : action is null ? "Web filter activity" : "Web filter " + Short(action, 80)
        };
        if (threat) actionTitle = "iboss " + (logType == "DLP" ? "DLP event" : "threat event") + (action is null ? "" : " (" + Short(action, 80) + ")");
        var summary = string.Join(". ", new[] { account is null ? "User not reported" : Short(account, 160), method is null ? null : "Method: " + Short(method, 30),
            categories is null ? null : "Categories: " + Short(categories, 200), group is null ? null : "Policy group: " + Short(group, 120),
            Field("responseCode") is { } code ? "HTTP " + code : null }.Where(v => v is not null));
        Fact("Reported user", account); Fact("User subject ID", subject); Fact("Client device", device);
        Fact("Web action", action); Fact("Server action", Field("s-act", "sAction"));
        Fact("URL", request); Fact("Destination host", host); Fact("HTTP method", method); Fact("HTTP response code", Field("responseCode"));
        Fact("Categories", categories); Fact("Policy group", group);
        Fact("Client IP", clientIp); Fact("Client public IP", publicIp); Fact("Client private IP", privateIp);
        Fact("Destination IP", destinationIp); Fact("Source port", Number(Field("spt", "sourcePort"), 65535)); Fact("Destination port", Number(Field("dpt", "destinationPort"), 65535));
        Fact("Direction", Field("deviceDirection", "direction") switch { "0" => "Undetermined", "1" => "Inbound", "2" => "Outbound", _ => Field("directionName") });
        Fact("Bytes sent", Number(Field("out", "upstreamByteUsage"))); Fact("Bytes received", Number(Field("in", "downstreamByteUsage")));
        Fact("Total bytes", Number(Field("totalByteUsage", "totalByteCount", "bytesTransferred"))); Fact("Request duration (ms)", Number(Field("useTime")));
        Fact("Referrer URL", Field("requestContext", "referrerUrl")); Fact("User agent", Field("requestClientApplication", "userAgent"));
        Fact("Client application", Field("applicationName")); Fact("URL scheme", Field("scheme")); Fact("URL path", Field("uriPath")); Fact("URL query", Field("uriQuery"));
        Fact("Content type", Field("contentTypeHeader")); Fact("TLS version", Field("tlsVersion"));
        Fact("SSL decrypted", Flag(Field("mitm"))); Fact("Policy layers", Field("policyLayers"));
        Fact("Zero Trust policy", Field("ztPolicyName")); Fact("Zero Trust policy ID", Field("ztPolicyId")); Fact("Zero Trust score (reported)", Field("ztScore"));
        Fact("Authentication step-up used", Flag(Field("authStepUp"))); Fact("Identity provider", Field("identityProviderName"));
        Fact("Log type", logType); Fact("Log subtype", Field("logSubType")); Fact("Audit flag", Flag(Custom("cn3", "Audit", "audit")));
        Fact("Malware flag", Flag(malware)); Fact("Command-and-control flag", Flag(cnc));
        Fact("Malware signature", Custom("cs1", "MDE", "mde")); Fact("SHA-256", Custom("cs3", "SHA256Sum", "sha256Sum"));
        Fact("Filename", Field("fname", "filename")); Fact("File type", Field("fileType")); Fact("DLP rule", Custom("flexString1", "DlpRuleName", "sandBoxDecoded"));
        Fact("DLP policies", Field("dlpPolicyNames")); Fact("Content analysis rules", Field("contentAnalysisRules")); Fact("Data labels", Field("dataLabels"));
        Fact("Connection failure", Field("connectionFailureType")); Fact("TLS failure", Field("sslConnectFailureMessage")); Fact("Description", Field("description"));
        Fact("iboss gateway", Field("iboss")); Fact("Gateway location", Field("location")); Fact("Client MAC", Field("smac", "macAddress"));
        var nativeId = Field("urlLogId", "urlLogEntryId");
        Fact("URL log ID", nativeId); Fact("Product version", Field("productVersion") ?? cef?.Header[3]);
        var logDate = Field("logTime"); var logTime = Field("time");
        var requestTime = Time("iboss request time", direct ? Field("timestamp") ?? EpochMilliseconds(logDate) : logDate is not null && logTime is not null ? logDate + "T" + logTime + "Z" : Custom("deviceCustomDate1", "LogTime"));
        if (!direct && item.Timestamp is { } collected) facts.Add(new("Adlumin event time", collected.ToString("O"), collected));
        Time("Processed by Adlumin", Text("adlumin_date_time_processed", "adlumin_parsed_time"));
        if (cef is null && message?.Contains("CEF:", StringComparison.Ordinal) == true)
            Fact("CEF enrichment", "The CEF payload could not be parsed safely. Only structured fields are shown; inspect the original record.");
        var severity = item.Severity;
        if (!threat && !item.IsDetection && severity == "unknown") severity = "informational";
        return item with {
            Provider = "iboss", Account = account ?? subject, AccountLabel = "Web request user (reported)",
            Title = actionTitle + (host is null ? "" : ": " + Short(host, 160)), Summary = summary, Facts = facts,
            Timestamp = item.Timestamp ?? requestTime, IsAuthentication = false, IsDetection = item.IsDetection || threat, Severity = severity,
            WebRequestId = nativeId is { } logId && Field("iboss") is { } gateway && requestTime is { } exactTime
                ? JsonSerializer.Serialize(new[] { gateway.ToLowerInvariant(), logId, exactTime.ToUniversalTime().ToString("O") }) : null,
            BehaviorCategories = webRequest ? ["web-browsing"] : [],
            SourceIps = new[] { publicIp, clientIp, privateIp }.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            Ips = item.Ips.Concat(new[] { publicIp, clientIp, privateIp, destinationIp }.OfType<string>()).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            Devices = device is null ? [] : [device],
            Interpretation = ""
        };
    }
    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) || value.Trim() == "-" ? null : value.Trim();
    private static string? EpochMilliseconds(string? value)
    {
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var milliseconds)) return null;
        try { return DateTimeOffset.FromUnixTimeMilliseconds(milliseconds).ToString("O", CultureInfo.InvariantCulture); }
        catch (ArgumentOutOfRangeException) { return null; }
    }
    private static string Short(string value, int length) => value.Length <= length ? value : value[..length] + "…";
    private static string? Number(string? value, ulong max = ulong.MaxValue) => ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n <= max ? n.ToString(CultureInfo.InvariantCulture) : null;
    private static string? Flag(string? value) => value?.ToLowerInvariant() switch { "1" or "true" => "Yes", "0" or "false" => "No", _ => null };
}
