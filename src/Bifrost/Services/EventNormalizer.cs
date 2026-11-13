using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class EventNormalizer
{
    public static SecurityEvent Normalize(JsonElement raw, string source, FieldMapping fields)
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
        item = SentinelOneNormalizer.Apply(item, record);
        if (item.Provider is null) item = Microsoft365Normalizer.Apply(item, record);
        if (item.Provider is null) item = GoogleWorkspaceNormalizer.Apply(item, record);
        return item.Provider is null ? FirewallNormalizer.Apply(item, record) : item;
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
        if (text is null || text.Length > 1024 * 1024) return null;
        try { return JsonDocument.Parse(text); }
        catch (JsonException) { return null; }
    }
}
