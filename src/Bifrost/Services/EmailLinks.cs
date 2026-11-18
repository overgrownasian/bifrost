using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class EmailLinks
{
    public static IEnumerable<EmailLinkSummary> Read(JsonElement row, string source)
    {
        // Only explicit message URL fields; never infer body links from a click, subject or alert portal URL.
        foreach (var path in new[] { "Urls", "URLs", "urls", "EmailUrls", "MessageUrls", "UrlsInMessage", "EmailUrlInfo", "Item.Urls", "Url", "URL", "url" })
            foreach (var link in Values(EventNormalizer.Field(row, path), source, EventNormalizer.First(row, ["UrlLocation"])))
                yield return link;
    }

    private static IEnumerable<EmailLinkSummary> Values(JsonElement value, string source, string? location)
    {
        if (value.ValueKind == JsonValueKind.Array)
        {
            foreach (var child in value.EnumerateArray())
                foreach (var link in Values(child, source, location)) yield return link;
            yield break;
        }
        var text = value.ValueKind == JsonValueKind.String ? value.GetString() : EventNormalizer.First(value, ["Url", "URL", "url"]);
        if (text?.Trim() is not { Length: > 0 and <= 16384 } url || url.Any(char.IsWhiteSpace) || url.Any(char.IsControl) ||
            !Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || string.IsNullOrEmpty(uri.Host)) yield break;
        yield return new(url, source, EventNormalizer.First(value, ["UrlLocation", "Location", "location"]) ?? location);
    }
}
