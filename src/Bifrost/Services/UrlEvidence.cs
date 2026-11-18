using System.Net;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

// Search activity destinations, not URLs in email bodies, file metadata or narrative text.
public static class UrlEvidence
{
    public static UrlActivity? Read(SecurityEvent item)
    {
        if (item.UrlActivity is not null) return item.UrlActivity;
        var record = item.Raw.TryGetProperty("_source", out var source) ? source : item.Raw;
        using var embedded = EventNormalizer.ReadEmbedded(record);
        string? Text(params string[] keys)
        {
            foreach (var root in new[] { embedded?.RootElement ?? default, record })
                foreach (var key in keys)
                {
                    var value = EventNormalizer.Field(root, key);
                    if (value.ValueKind is JsonValueKind.String or JsonValueKind.Number && Clean(value.ToString()) is { } text) return text;
                }
            return null;
        }
        string? Fact(string label) => item.Facts.FirstOrDefault(f => f.Label == label)?.Value;
        var operation = Text("Operation", "operation");
        var click = Fact("Clicked URL") is not null || operation == "TIUrlClickData" || Text("RecordType") == "41" || Text("ActionType") is "ClickAllowed" or "ClickBlocked";
        var request = item.BehaviorCategories.Contains("web-browsing") || Fact("HTTP method") is not null ||
            Text("requestMethod", "http_method", "http.request.method") is not null ||
            Fact("URL / filename") is { } destination && AbsoluteWebUrl(destination);
        if (!click && !request) return null;
        var urls = new[] {
            click ? Fact("Clicked URL") ?? Text("URL", "Url", "url") : null,
            request ? Fact("URL") ?? Text("request", "request_url", "url", "URL", "url.original", "url.full") : null,
            request && Fact("URL / filename") is { } urlOrFilename && AbsoluteWebUrl(urlOrFilename) ? urlOrFilename : null,
            request ? Fact("Destination host") ?? Text("dhost", "destination_hostname") : null
        }.Where(value => value is not null && WebDestination(value)).Select(value => item.Provider == "iboss" ? value!.Replace(@"\=", "=") : value!)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (urls.Length == 0) return null;
        var action = click ? Fact("Safe Links action") ?? Fact("Action at click time") ?? Text("ActionType") ?? (Text("URLClickAction") switch {
            "2" => "Blocked", "3" => "Scan pending", "4" => "Block overridden", "5" => "Pending scan overridden", _ => null
        }) : Fact("Web action") ?? Fact("Action") ?? Text("act", "action");
        var outcome = action?.Trim().ToLowerInvariant() switch {
            "allowed" or "allow" or "clickallowed" => "allowed",
            "blocked" or "block" or "deny" or "denied" or "drop" or "dropped" or "clickblocked" => "blocked",
            "block overridden" or "pending scan overridden" => "overridden",
            "scan pending" => "pending",
            _ => "unknown"
        };
        // A click-through flag is an override, even when the initial action was blocked.
        if (click && string.Equals(Text("IsClickedThrough"), "true", StringComparison.OrdinalIgnoreCase)) outcome = "overridden";
        return new(click ? "click" : "request", outcome, urls);
    }

    public static bool Matches(SecurityEvent item, string term) => Read(item)?.Urls.Any(url => url.Contains(term.Trim(), StringComparison.OrdinalIgnoreCase)) == true;

    public static SecurityEvent Enrich(SecurityEvent item, string term)
    {
        var activity = Read(item);
        if (activity is null) return item;
        var urls = activity.Urls.Where(url => url.Contains(term.Trim(), StringComparison.OrdinalIgnoreCase)).ToArray();
        if (urls.Length == 0) return item;
        var account = Clean(item.Account);
        if (string.IsNullOrWhiteSpace(account))
        {
            var record = item.Raw.TryGetProperty("_source", out var source) ? source : item.Raw;
            using var embedded = EventNormalizer.ReadEmbedded(record);
            var keys = activity.Kind == "click" ? new[] { "UserId", "AccountUpn" } : ["suser", "username", "source_username"];
            account = new[] { embedded?.RootElement ?? default, record }.SelectMany(root => keys.Select(key => EventNormalizer.Field(root, key)))
                .Where(value => value.ValueKind == JsonValueKind.String).Select(value => Clean(value.GetString())).FirstOrDefault(value => value is not null);
        }
        // Some web filters use *IP as an unauthenticated user placeholder. Numeric
        // account IDs are real identities here; never parse a bare number as an IP.
        var possibleIp = account?.TrimStart('*');
        if (possibleIp is not null && (possibleIp.Contains('.') || possibleIp.Contains(':')) && IPAddress.TryParse(possibleIp, out _)) account = null;
        return item with {
            Account = account,
            UrlActivity = activity with { Urls = urls },
            Facts = item.Facts.Concat(urls.Where(url => !item.Facts.Any(f => f.Value == url)).Select(url => new EvidenceFact("Matching URL / host", url))).ToArray()
        };
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) || value.Trim() == "-" ? null : value.Trim();
    private static bool AbsoluteWebUrl(string value) => Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" && !string.IsNullOrEmpty(uri.Host);
    private static bool WebDestination(string value)
    {
        if (value.Length > 16384 || value.Any(char.IsControl)) return false;
        // Web filters may report a bare host, host:port, path, or an absolute URL.
        if (value.StartsWith('/')) return true;
        if (Uri.TryCreate(value, UriKind.Absolute, out var absolute) && absolute.Scheme is "http" or "https") return !string.IsNullOrEmpty(absolute.Host);
        return !value.Contains("://") && Uri.TryCreate("https://" + value, UriKind.Absolute, out var uri) &&
            uri.Host.Contains('.') && !value.Contains('@') && !value.Contains('\\');
    }
}
