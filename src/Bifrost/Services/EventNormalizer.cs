using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class EventNormalizer
{
    public static SecurityEvent Normalize(JsonElement raw, string source, FieldMapping fields, string? bifrostApplicationId = null)
    {
        var record = raw.TryGetProperty("_source", out var inner) && inner.ValueKind == JsonValueKind.Object ? inner : raw;
        var time = First(record, fields.Timestamp);
        DateTimeOffset? timestamp = DateTimeOffset.TryParse(time, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed) ? parsed : null;
        var severity = First(record, fields.Severity)?.ToLowerInvariant();
        if (severity is not ("critical" or "high" or "medium" or "low" or "informational")) severity = "unknown";
        var id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(source + raw.GetRawText())))[..20];
        var item = new SecurityEvent(id, timestamp, First(record, fields.Title) ?? "Unmapped event",
            First(record, fields.Summary) ?? "Inspect the original record for additional evidence.",
            severity, source, source == "detections", First(record, fields.Account),
            Values(record, fields.Ips).Where(v => IPAddress.TryParse(v, out _)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            Values(record, fields.Devices).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(), raw.Clone());
        item = AdluminDetectionNormalizer.Apply(item, record, bifrostApplicationId);
        if (item.Provider is null) item = SentinelOneNormalizer.Apply(item, record);
        if (item.Provider is null) item = MicrosoftSecurityNormalizer.Apply(item, record);
        if (item.Provider is null) item = Microsoft365Normalizer.Apply(item, record, bifrostApplicationId);
        if (item.Provider is null) item = GoogleWorkspaceNormalizer.Apply(item, record);
        if (item.Provider is null) item = SilverfortNormalizer.Apply(item, record);
        if (item.Provider is null) item = DnsNormalizer.Apply(item, record);
        if (item.Provider is null) item = IbossNormalizer.Apply(item, record);
        if (item.Provider is null) item = FirewallNormalizer.Apply(item, record);
        item = UrlEvidence.EnrichSearch(item);
        // Collectors can put an address in a host field; keep it as IP evidence, not a device identity.
        var hostAddresses = item.Devices.Where(value => value.Contains('.') || value.Contains(':'))
            .Select(value => (Value: value, Addresses: SourceAddress(value.Trim()))).Where(pair => pair.Addresses.Length > 0).ToArray();
        return item with {
            Devices = item.Devices.Except(hostAddresses.Select(pair => pair.Value), StringComparer.OrdinalIgnoreCase).ToArray(),
            Ips = item.Ips.Concat(hostAddresses.SelectMany(pair => pair.Addresses)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
        };
    }

    public static bool Matches(JsonElement value, string account) => value.ValueKind switch
    {
        JsonValueKind.Object => value.EnumerateObject().Any(p => Matches(p.Value, account)),
        JsonValueKind.Array => value.EnumerateArray().Any(v => Matches(v, account)),
        JsonValueKind.String => value.GetString()!.Contains(account, StringComparison.OrdinalIgnoreCase),
        _ => false
    };

    public static string? First(JsonElement record, string[] paths) => Values(record, paths).FirstOrDefault();

    internal static string[] SourceAddress(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return [];
        if (IPAddress.TryParse(value, out var ip)) return [ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString()];
        if (IPEndPoint.TryParse(value, out var endpoint)) return [endpoint.Address.IsIPv4MappedToIPv6 ? endpoint.Address.MapToIPv4().ToString() : endpoint.Address.ToString()];
        return [];
    }

    private static IEnumerable<string> Values(JsonElement record, string[] paths)
    {
        foreach (var path in paths)
        {
            var current = Field(record, path);
            if (current.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(current.GetString()))
                yield return current.GetString()!;
        }
    }

    internal static JsonElement Field(JsonElement record, string path)
    {
        if (record.ValueKind != JsonValueKind.Object) return default;
        // A literal dotted key takes precedence over a nested path.
        if (record.TryGetProperty(path, out var literal)) return literal;
        foreach (var segment in path.Split('.'))
            if (record.ValueKind != JsonValueKind.Object || !record.TryGetProperty(segment, out record)) return default;
        return record;
    }

    internal static JsonDocument? ReadEmbedded(JsonElement record)
    {
        var text = First(record, ["message_raw", "content"]);
        if (text is null && Field(record, "detection_id").ValueKind is JsonValueKind.Number or JsonValueKind.String)
            return DetectionPayload.Read(First(record, ["information"]));
        if (text is null || text.Length > 1024 * 1024) return null;
        try { return JsonDocument.Parse(text); }
        catch (JsonException) { return null; }
    }

    internal static string? CanonicalIp(string? text)
    {
        if (text is null || text.Contains('%') || !text.Contains(':') && (text.Count(c => c == '.') != 3 || text.Any(c => !char.IsAsciiDigit(c) && c != '.') ||
            text.Split('.').Any(part => part.Length > 1 && part[0] == '0')) || !IPAddress.TryParse(text, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ? null : ip.ToString();
    }

    internal static JsonDocument? ReadCompleteProperties(JsonElement record)
    {
        var text = First(record, ["message_raw", "content"]);
        if (text is null || text.Length > 1024 * 1024) return null;
        var bytes = Encoding.UTF8.GetBytes(text);
        try
        {
            var reader = new Utf8JsonReader(bytes, isFinalBlock: false, state: default);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject) return null;
            using var output = new MemoryStream();
            using var writer = new Utf8JsonWriter(output);
            writer.WriteStartObject();
            var count = 0;
            var names = new HashSet<string>(StringComparer.Ordinal);
            while (reader.Read())
            {
                // Recover complete top-level properties only; never repair a partial value.
                if (reader.TokenType != JsonTokenType.PropertyName) return null;
                var name = reader.GetString()!;
                if (!names.Add(name)) return null;
                if (!reader.Read()) break;
                var start = (int)reader.TokenStartIndex;
                if (!reader.TrySkip()) break;
                writer.WritePropertyName(name);
                writer.WriteRawValue(bytes.AsSpan(start, (int)reader.BytesConsumed - start));
                count++;
            }
            if (count == 0) return null;
            writer.WriteEndObject();
            writer.Flush();
            return JsonDocument.Parse(output.ToArray());
        }
        catch (JsonException) { return null; }
    }
}
