using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public static partial class FirewallNormalizer
{
    public static SecurityEvent Apply(SecurityEvent item, JsonElement record)
    {
        var message = EventNormalizer.First(record, ["message_raw", "firewall_data"]);
        var cef = ReadCef(message);
        var paloAlto = cef is { } parsed && Whitespace().Replace(parsed.Header[1], " ").Equals("Palo Alto Networks", StringComparison.OrdinalIgnoreCase) &&
            parsed.Header[2].Equals("PAN-OS", StringComparison.OrdinalIgnoreCase);
        if (item.Source != "firewall" && EventNormalizer.Field(record, "firewall_data").ValueKind != JsonValueKind.True && !paloAlto) return item;

        using var embedded = EventNormalizer.ReadEmbedded(record);
        string? Text(params string[] paths)
        {
            foreach (var root in new[] { record, embedded?.RootElement ?? default })
                foreach (var path in paths)
                {
                    var value = EventNormalizer.Field(root, path);
                    var text = value.ValueKind == JsonValueKind.String ? value.GetString() : value.ValueKind == JsonValueKind.Number ? value.GetRawText() : null;
                    if (Clean(text) is { } found) return found;
                }
            return null;
        }
        string? Cef(string key) => cef is { } current && current.Fields.TryGetValue(key, out var value) ? Clean(value) : null;
        string? Labeled(string key, params string[] labels) => Cef(key + "Label") is { } label &&
            labels.Contains(label, StringComparer.OrdinalIgnoreCase) ? Cef(key) : null;
        var facts = new List<EvidenceFact>();
        void Fact(string label, string? value)
        {
            if (Clean(value) is { } text) facts.Add(new(label, text.Length <= 2048 ? text : text[..2048] + "… (see raw record)"));
        }

        // Prefer the original CEF values: this tenant's wrapper can turn proto=tcp into http and act=allow into Reset.
        var originalAction = Cef("act");
        var mappedAction = Text("action", "event.action");
        var action = originalAction ?? mappedAction;
        var protocol = Cef("proto") ?? Text("protocol", "network.transport");
        var application = Cef("app") ?? Text("application_protocol", "application", "network.application");
        var sourceIp = Address(Cef("src") ?? Text("source_address", "source_ip_address", "source.ip"));
        var destinationIp = Address(Cef("dst") ?? Text("destination_address", "destination_ip_address", "destination.ip"));
        var sourcePort = Port(Cef("spt") ?? Text("source_port", "source.port"));
        var destinationPort = Port(Cef("dpt") ?? Text("destination_port", "destination.port"));
        var sourceUser = Cef("suser") ?? Text("source_username", "src_user_name", "username", "username_email", "account_used") ?? item.Account;
        var destinationUser = Cef("duser") ?? Text("destination_username");
        var sourceHost = Cef("shost") ?? Cef("PanOSSourceDeviceHost") ?? Text("source_hostname", "source_host", "source.domain");
        var destinationHost = Cef("dhost") ?? Cef("PanOSDestinationDeviceHost") ?? Text("destination_hostname", "destination_host", "destination.domain");
        var firewall = Cef("dvchost") ?? Text("device_hostname", "dvchost", "hostname");
        var rule = Labeled("cs1", "Rule", "Rule Name") ?? Text("rule_name", "rule.name", "rule");
        var fromZone = Labeled("cs4", "Source Zone", "FromZone") ?? Text("source_zone");
        var toZone = Labeled("cs5", "Destination Zone", "ToZone") ?? Text("destination_zone");
        var reason = Cef("reason") ?? Text("session_end_reason", "reason");
        var logType = paloAlto ? cef!.Value.Header[5] : Text("event_category", "event_type");
        var signature = paloAlto ? cef!.Value.Header[4] : Text("cef_signature_id");
        var threat = paloAlto && logType!.Equals("THREAT", StringComparison.OrdinalIgnoreCase);
        var actionTitle = action?.ToLowerInvariant() switch
        {
            "allow" when threat => "Firewall alert",
            "allow" or "allowed" or "accept" or "permit" => "Firewall allowed",
            "deny" or "denied" => "Firewall denied",
            "drop" or "dropped" or "drop-all" or "drop-all-packets" => "Firewall dropped",
            "block" or "blocked" or "block-url" or "block-ip" => "Firewall blocked",
            "reset" or "reset-client" or "reset-server" or "reset-both" => "Firewall reset",
            "alert" or "detect" => "Firewall alert",
            _ => threat ? "Firewall threat log" : "Firewall activity"
        };
        var target = threat ? signature : application is not (null or "not-applicable") ? application :
            protocol is not null ? Protocol(protocol) + (destinationPort is null ? "" : " / " + destinationPort) : null;
        var title = actionTitle + (target is null ? "" : ": " + Short(target, 150));
        var route = sourceIp is not null || destinationIp is not null
            ? Endpoint(sourceIp, sourcePort) + " → " + Endpoint(destinationIp, destinationPort) : null;
        var summary = string.Join(". ", new[] { route,
            protocol is null ? null : Protocol(protocol),
            fromZone is null && toZone is null ? null : (fromZone ?? "Unknown zone") + " → " + (toZone ?? "Unknown zone"),
            rule is null ? null : "Rule: " + Short(rule, 120), reason is null ? null : "Ended: " + Short(reason, 100) }.Where(v => v is not null));
        if (summary.Length == 0) summary = "Firewall record; connection details were not provided in mapped fields.";

        Fact(originalAction is null ? "Reported action" : "Firewall action (original)", action);
        if (originalAction is not null && mappedAction is not null && !originalAction.Equals(mappedAction, StringComparison.OrdinalIgnoreCase))
            Fact("Adlumin action", mappedAction);
        Fact("Log type", logType); Fact(threat ? "Threat / content signature" : "Event subtype", signature);
        Fact("Source IP", sourceIp); Fact("Source port", sourcePort); Fact("Source host", sourceHost);
        Fact("Destination IP", destinationIp); Fact("Destination port", destinationPort); Fact("Destination host", destinationHost);
        Fact("Protocol", protocol is null ? null : Protocol(protocol)); Fact("Application", application);
        if (Cef("proto") is { } nativeProtocol && Text("protocol") is { } mappedProtocol && !nativeProtocol.Equals(mappedProtocol, StringComparison.OrdinalIgnoreCase))
            Fact("Adlumin protocol", mappedProtocol);
        Fact("Source user", sourceUser); Fact("Destination user", destinationUser);
        Fact("Rule", rule); Fact("Rule ID", Cef("PanOSRuleUUID") ?? Text("rule_id", "rule.id"));
        Fact("Source zone", fromZone); Fact("Destination zone", toZone);
        Fact("Inbound interface", Cef("deviceInboundInterface") ?? Text("deviceInboundInterface", "source_interface"));
        Fact("Outbound interface", Cef("deviceOutboundInterface") ?? Text("deviceOutboundInterface", "destination_interface"));
        Fact("Session end reason", reason);
        var natSource = Address(Cef("sourceTranslatedAddress") ?? Text("sourceTranslatedAddress", "source_translated_address"));
        var natDestination = Address(Cef("destinationTranslatedAddress") ?? Text("destinationTranslatedAddress", "destination_translated_address"));
        Fact("Translated source IP", natSource); Fact("Translated destination IP", natDestination);
        if (natSource is not null) Fact("Translated source port", Port(Cef("sourceTranslatedPort") ?? Text("sourceTranslatedPort")));
        if (natDestination is not null) Fact("Translated destination port", Port(Cef("destinationTranslatedPort") ?? Text("destinationTranslatedPort")));
        Fact("Session ID", Labeled("cn1", "SessionID", "Session ID") ?? Text("session_id"));
        Fact("Duration (seconds)", NonNegative(Labeled("cn3", "Elapsed time in seconds", "SessionDuration") ?? Text("duration_seconds")));
        Fact("Total bytes", NonNegative(Cef("PanOSBytes") ?? Labeled("flexNumber1", "Total bytes") ?? Text("bytes")));
        Fact("Bytes sent", NonNegative(Cef("out") ?? Text("bytes_sent")));
        Fact("Bytes received", NonNegative(Cef("in") ?? Text("bytes_received")));
        Fact("Packets", NonNegative(Labeled("cn2", "Packets", "PacketsTotal") ?? Text("packets")));
        Fact("Category", Cef("cat") ?? Text("category")); Fact("Threat category", Cef("PanOSThreatCategory"));
        Fact("URL category", Labeled("cs2", "URL Category", "URLCategory"));
        Fact("Reported direction", Labeled("flexString2", "Direction", "DirectionOfAttack"));
        Fact("URL / filename", Cef("request") ?? Text("request_url", "filename"));
        Fact("Firewall", firewall); Fact("Firewall serial", Cef("deviceExternalId") ?? Text("deviceExternalId"));
        Fact("Virtual system", Labeled("cs3", "Virtual System", "VirtualLocation"));
        Fact("Source country (record)", Text("source_country_code")); Fact("Destination country (record)", Text("destination_country_code"));
        Fact("CEF severity (reported)", cef?.Header[6] ?? Text("cef_severity"));
        Fact("Adlumin severity (reported)", Text("severity_name", "severity")); Fact("Adlumin UBA score", Text("ubascore"));
        if (cef is null && message?.Contains("CEF:", StringComparison.Ordinal) == true)
            Fact("CEF enrichment", "The original CEF could not be parsed safely; structured Adlumin fields are shown. Inspect the raw record.");
        if (DateTimeOffset.TryParse(Text("adlumin_date_time_processed", "adlumin_parsed_time"), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var processed))
            facts.Add(new("Processed by Adlumin", processed.ToString("O"), processed));

        var interpretation = "The firewall reports a traffic decision or observation, not an account sign-in. A user mapped to a connection is not proof of who initiated it.";
        if (paloAlto && originalAction?.Equals("alert", StringComparison.OrdinalIgnoreCase) == true)
            interpretation += " Palo Alto's alert action records a match without blocking it; the signature alone does not establish a compromise.";
        else if (threat && originalAction?.Equals("allow", StringComparison.OrdinalIgnoreCase) == true)
            interpretation += " In a Palo Alto threat log, allow can represent a flood detection alert; it does not establish a completed session.";
        else if (action?.Equals("allow", StringComparison.OrdinalIgnoreCase) == true)
            interpretation += " An allow action is not proof that the connection completed or that the traffic was safe.";
        if (cef is not null) interpretation += " Connection details use the original CEF; differing Adlumin action and protocol labels are listed separately.";
        var reportedSeverity = Text("severity_name")?.ToLowerInvariant();
        var severity = item.Severity == "unknown" && reportedSeverity is "info" or "information" or "notice" ? "informational" : item.Severity;
        return item with { Provider = paloAlto ? "Palo Alto Networks" : "Firewall", Title = title, Summary = summary,
            SourceIps = sourceIp is null ? [] : [sourceIp],
            Account = sourceUser, AccountLabel = "Source user (reported)", Interpretation = interpretation, Facts = facts, Severity = severity,
            Ips = item.Ips.Select(Address).Concat(new[] { sourceIp, destinationIp, natSource, natDestination }).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            Devices = item.Devices.Concat(new[] { sourceHost, destinationHost }.OfType<string>()).Distinct(StringComparer.OrdinalIgnoreCase).ToArray() };
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) || value.Trim() == "-" ? null : value.Trim();
    private static string Short(string value, int limit) => value.Length <= limit ? value : value[..limit] + "…";
    private static string Protocol(string value) => value.ToLowerInvariant() switch { "6" => "TCP (6)", "17" => "UDP (17)", "1" => "ICMP (1)", "58" => "ICMPv6 (58)", _ => value.ToUpperInvariant() };
    private static string? Address(string? value)
    {
        if (value is null || value.Contains('%') || !value.Contains(':') && (value.Count(c => c == '.') != 3 || value.Any(c => !char.IsAsciiDigit(c) && c != '.') || value.Split('.').Any(part => part.Length > 1 && part[0] == '0')) ||
            !IPAddress.TryParse(value, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ? null : ip.ToString();
    }
    private static string? Port(string? value) => int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 0 and <= 65535 ? port.ToString(CultureInfo.InvariantCulture) : null;
    private static string? NonNegative(string? value) => ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number.ToString(CultureInfo.InvariantCulture) : null;
    private static string Endpoint(string? ip, string? port) => ip is null ? "Unknown IP" : (ip.Contains(':') && port is not null ? "[" + ip + "]" : ip) + (port is null ? "" : ":" + port);

    internal static (string[] Header, Dictionary<string, string> Fields)? ReadCef(string? message)
    {
        if (message is null || message.Length > 1024 * 1024) return null;
        var start = message.IndexOf("CEF:", StringComparison.Ordinal);
        if (start < 0) return null;
        var header = new List<string>();
        var fieldStart = start;
        var cursor = start;
        for (; cursor < message.Length && header.Count < 7; cursor++)
        {
            if (message[cursor] == '\\') { cursor++; continue; }
            if (message[cursor] != '|') continue;
            header.Add(Unescape(message[fieldStart..cursor]));
            fieldStart = cursor + 1;
        }
        if (header.Count != 7 || header[0] is not ("CEF:0" or "CEF:1")) return null;
        var extension = message[cursor..];
        var keys = ExtensionKeys().Matches(extension);
        if (keys.Count > 512 || keys.Count == 0 && !string.IsNullOrWhiteSpace(extension) ||
            keys.Count > 0 && !string.IsNullOrWhiteSpace(extension[..keys[0].Index])) return null;
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < keys.Count; i++)
        {
            var match = keys[i];
            var end = i + 1 < keys.Count ? keys[i + 1].Index : extension.Length;
            // Duplicate keys make the original action/route ambiguous; retain only structured fields in that case.
            if (!fields.TryAdd(match.Groups[1].Value, Unescape(extension[(match.Index + match.Length)..end].Trim()))) return null;
        }
        return (header.ToArray(), fields);
    }

    private static string Unescape(string value)
    {
        var text = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '\\' && i + 1 < value.Length)
            {
                var next = value[i + 1];
                if (next is '\\' or '|' or '=') { text.Append(next); i++; continue; }
                if (next is 'n' or 'r') { text.Append(next == 'n' ? '\n' : '\r'); i++; continue; }
            }
            text.Append(value[i]);
        }
        return text.ToString().Trim();
    }

    [GeneratedRegex(@"(?:^|\s)([A-Za-z][A-Za-z0-9_.-]{0,127})=", RegexOptions.NonBacktracking)]
    private static partial Regex ExtensionKeys();
    [GeneratedRegex(@"\s+", RegexOptions.NonBacktracking)]
    private static partial Regex Whitespace();
}
