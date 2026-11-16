using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public static partial class DnsNormalizer
{
    public static SecurityEvent Apply(SecurityEvent item, JsonElement record)
    {
        using var document = EventNormalizer.ReadEmbedded(record);
        var native = document?.RootElement ?? record;
        string? Text(params string[] keys) => EventNormalizer.First(native, keys);
        if (Text("SourceModuleName") != "dns_log") return item;
        var message = Text("Message");
        var packet = message is { Length: <= 16384 } ? Packet().Match(message) : Match.Empty;
        var direction = packet.Success ? packet.Groups["direction"].Value : Text("direction", "action");
        if (direction is not ("Rcv" or "Snd")) direction = null;
        var peer = EventNormalizer.CanonicalIp(packet.Success ? packet.Groups["peer"].Value : Text("source_ip", "src"));
        var serverIp = EventNormalizer.CanonicalIp(Text("dst"));
        var server = Text("DNSServer", "SourceName");
        var encodedName = packet.Success ? packet.Groups["name"].Value.Trim() : Text("query_name");
        var name = DecodeName(encodedName) ?? Text("Hostname");
        var type = RecordType(packet.Success ? packet.Groups["type"].Value : Text("query_type"));
        var response = packet.Success && packet.Groups["response"].Success;
        var flags = packet.Success ? packet.Groups["flags"].Value.Trim() : Text("resp_code");
        var code = response ? flags?.Split(' ', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() : null;
        var label = packet.Success ? response ? "response" : "query" : "packet";
        var facts = new List<EvidenceFact>();
        void Fact(string labelText, string? value) { if (!string.IsNullOrWhiteSpace(value)) facts.Add(new(labelText, value)); }
        Fact("Query name", name); Fact("Record type", type); Fact("Packet kind", label);
        Fact("Direction at DNS server", direction == "Rcv" ? "Received" : direction == "Snd" ? "Sent" : null);
        Fact("Peer IP", peer); Fact("DNS server", server); Fact("DNS server IP (collector)", serverIp);
        Fact("Transport", packet.Success ? packet.Groups["protocol"].Value : Text("protocol"));
        Fact("Transaction ID", packet.Success ? packet.Groups["id"].Value : null);
        Fact("Packet flags", flags); Fact("Response code", code);
        Fact("DNS log time (zone not supplied)", packet.Success ? packet.Groups["time"].Value.Trim() : null);
        Fact("Encoded query name", encodedName);
        var summary = string.Join(". ", new[] { direction == "Rcv" ? "Received from " + peer : direction == "Snd" ? "Sent to " + peer : peer,
            server is null ? null : "Server: " + server, type, code is null ? null : "Response: " + code }.Where(v => !string.IsNullOrWhiteSpace(v)));
        return item with { Provider = "Windows DNS", Title = "DNS " + label + ": " + (name ?? "Name not parsed"), Summary = summary,
            Facts = facts, Account = null, Devices = server is null ? [] : [server], IsAuthentication = false,
            Ips = new[] { peer, serverIp }.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            SourceIps = direction == "Rcv" && peer is not null ? [peer] : direction == "Snd" && serverIp is not null && serverIp != peer ? [serverIp] : [],
            Interpretation = "DNS packet evidence. Query flags do not establish that an answer was returned, and an answer does not prove a connection. The timeline uses the collector timestamp; the DNS log's own time has no time zone." };
    }

    private static string? DecodeName(string? value)
    {
        if (value is null || value.Length > 1024) return null;
        var labels = new List<string>(); var offset = 0;
        while (offset < value.Length && value[offset] == '(')
        {
            var end = value.IndexOf(')', offset + 1);
            if (end < 0 || !int.TryParse(value.AsSpan(offset + 1, end - offset - 1), out var length) || length is < 0 or > 63) return null;
            offset = end + 1;
            if (length == 0) return offset == value.Length && labels.Sum(label => label.Length + 1) <= 254 ? labels.Count == 0 ? "." : string.Join('.', labels) : null;
            if (offset + length > value.Length) return null;
            var label = value.Substring(offset, length);
            if (label.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c is '(' or ')')) return null;
            labels.Add(label); offset += length;
        }
        return null;
    }

    private static string? RecordType(string? value) => value?.ToUpperInvariant() switch {
        "1" => "A", "2" => "NS", "5" => "CNAME", "6" => "SOA", "12" => "PTR", "15" => "MX", "16" => "TXT",
        "28" => "AAAA", "33" => "SRV", "64" => "SVCB", "65" => "HTTPS", "255" => "ANY", _ => value
    };

    [GeneratedRegex(@"(?<time>\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\s+[AP]M)?)\s+\S+\s+PACKET\s+\S+\s+(?<protocol>UDP|TCP)\s+(?<direction>Rcv|Snd)\s+(?<peer>[\da-fA-F:.]+)\s+(?<id>[\da-fA-F]+)\s+(?:(?<response>R)\s+)?Q\s+\[(?<flags>[^\]]+)\]\s+(?<type>\w+)\s+(?<name>[^\r\n]+)", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex Packet();
}
