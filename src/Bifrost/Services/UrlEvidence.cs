using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.AspNetCore.WebUtilities;

namespace Bifrost.Services;

// Search activity destinations, not URLs in email bodies, file metadata or narrative text.
public static class UrlEvidence
{
    // Google's supported search domains: https://www.google.com/supported_domains
    private static readonly HashSet<string> GoogleDomains = """
        com ad ae com.af com.ag al am co.ao com.ar as at com.au az ba com.bd be bf bg com.bh bi bj com.bn com.bo com.br bs bt co.bw by com.bz
        ca cd cf cg ch ci co.ck cl cm cn com.co co.cr com.cu cv com.cy cz de dj dk dm com.do dz com.ec ee com.eg es com.et fi com.fj fm fr
        ga ge gg com.gh com.gi gl gm gr com.gt gy com.hk hn hr ht hu co.id ie co.il im co.in iq is it je com.jm jo co.jp co.ke com.kh ki kg co.kr
        com.kw kz la com.lb li lk co.ls lt lu lv com.ly co.ma md me mg mk ml com.mm mn com.mt mu mv mw com.mx com.my co.mz com.na com.ng com.ni
        ne nl no com.np nr nu co.nz com.om com.pa com.pe com.pg com.ph com.pk pl pn com.pr ps pt com.py com.qa ro ru rw com.sa com.sb sc se com.sg
        sh si sk com.sl sn so sm sr st com.sv td tg co.th com.tj tl tm tn to com.tr tt com.tw co.tz com.ua co.ug co.uk com.uy co.uz com.vc co.ve co.vi
        com.vn vu ws rs co.za co.zm co.zw cat
        """.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select(suffix => "google." + suffix).ToHashSet(StringComparer.OrdinalIgnoreCase);

    public static SecurityEvent EnrichSearch(SecurityEvent item)
    {
        if (item.Facts.Any(fact => fact.Label == "Google search query") || Read(item) is not { } activity) return item;
        var query = activity.Urls.Select(GoogleSearchQuery).FirstOrDefault(value => value is not null);
        if (query is null) return item;
        var preview = query.Length > 200 ? query[..200] + "…" : query;
        return item with {
            Summary = "Google search: “" + preview + "”. " + item.Summary,
            Facts = new[] { new EvidenceFact("Google search query", query.Length > 4096 ? query[..4096] + "…" : query) }.Concat(item.Facts).ToArray()
        };
    }

    private static string? GoogleSearchQuery(string value)
    {
        if (value.Length > 16384 || value.Any(char.IsControl) || value.StartsWith('/')) return null;
        if (!Uri.TryCreate(value.Contains("://") ? value : "https://" + value, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") || uri.UserInfo.Length > 0 || uri.AbsolutePath is not ("/search" or "/webhp" or "/")) return null;
        var host = uri.IdnHost.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? uri.IdnHost[4..] : uri.IdnHost;
        if (!GoogleDomains.Contains(host)) return null;
        if (!QueryHelpers.ParseQuery(uri.Query).TryGetValue("q", out var query)) return null;
        return query.Count == 1 && !string.IsNullOrWhiteSpace(query[0]) && !query[0]!.Any(char.IsControl) ? query[0]!.Trim() : null;
    }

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
