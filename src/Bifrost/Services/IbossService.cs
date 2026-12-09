using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

// Discovery follows the SDK; filtered v2 reporting follows the iboss reporting console.
public sealed class IbossService(IHttpClientFactory clients, IbossConnection connection)
{
    public const int PageSize = 500;
    public const string LogPath = "/ibreports/web/log/url/v2/entries";
    public const string RecategorizationPath = "/ibcloud/api/cloudapi/categorizeUrl";
    private static string? Text(JsonElement value, string name) => EventNormalizer.Field(value, name) is var field &&
        field.ValueKind is JsonValueKind.String or JsonValueKind.Number ? field.ToString() : null;
    private sealed class Session(HttpClient client, IbossConnection connection) : IDisposable
    {
        private readonly CookieContainer cookies = new();
        private readonly Dictionary<string, string> xsrfTokens = new(StringComparer.OrdinalIgnoreCase);
        private readonly Uri cloud = new("https://" + connection.CloudHost);
        public string? AccountId { get; private set; }
        public Uri? Reporter { get; private set; }
        public string? GatewayId { get; private set; }
        public async Task<JsonElement> Get(Uri origin, string path, CancellationToken ct, string query = "", bool scoped = true, object? body = null)
        {
            var uri = new Uri(origin, path + "?" + (scoped && AccountId is not null ? "accountSettingsId=" + Uri.EscapeDataString(AccountId) + "&" : "") + query);
            using var request = new HttpRequestMessage(body is null ? HttpMethod.Get : HttpMethod.Post, uri);
            if (body is not null) request.Content = JsonContent.Create(body);
            // The legacy categorization API uses Token; discovery and reporting use Bearer.
            request.Headers.Authorization = new AuthenticationHeaderValue(path == RecategorizationPath ? "Token" : "Bearer", connection.ApiToken);
            request.Headers.UserAgent.ParseAdd("ibossAPI");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            lock (cookies) {
                var jar = cookies.GetCookieHeader(uri); if (jar.Length > 0) request.Headers.Add("Cookie", jar);
                var token = cookies.GetCookies(uri)["XSRF-TOKEN"]?.Value ?? xsrfTokens.GetValueOrDefault(uri.Host) ?? xsrfTokens.GetValueOrDefault(cloud.Host);
                if (!string.IsNullOrEmpty(token)) request.Headers.Add("X-XSRF-TOKEN", token);
            }
            using var response = await client.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) throw new IbossException(response.StatusCode switch {
                HttpStatusCode.Unauthorized => "iboss rejected its API token. Check expiry, access and the cloud hostname in Settings.",
                HttpStatusCode.Forbidden => "iboss denied this lookup. Check reporter access and API session/XSRF permissions.",
                HttpStatusCode.TooManyRequests => "iboss rate-limited the lookup. Wait before refreshing.",
                HttpStatusCode.UnprocessableEntity when path == RecategorizationPath => "iboss rejected the recategorization request. Check the subscription key in Settings and this account's categorization access.",
                HttpStatusCode.UnprocessableEntity => "iboss rejected the reporting query. Check the reporting subscription and API support.",
                HttpStatusCode.NotFound when body is null => "This iboss reporter does not expose filtered v2 URL logs. Check its version and reporting access; no district-wide scan was attempted.",
                HttpStatusCode.NotFound => "This iboss cloud host does not expose the legacy categorization API. Check its hostname and API access.",
                _ => "iboss returned HTTP " + (int)response.StatusCode + ". Check the configured cloud/reporter hosts and retry."
            });
            lock (cookies) {
                if (response.Headers.TryGetValues("Set-Cookie", out var headers))
                    foreach (var header in headers) try { cookies.SetCookies(uri, header); } catch (CookieException) { throw new IbossException("iboss returned invalid session cookies."); }
                if (cookies.GetCookies(uri)["XSRF-TOKEN"] is { } xsrf) xsrfTokens[uri.Host] = xsrf.Value;
            }
            var responseBody = await response.Content.ReadAsStringAsync(ct);
            using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(responseBody) ? "{}" : responseBody);
            return document.RootElement.Clone();
        }
        public async Task Discover(CancellationToken ct, bool recategorization = false)
        {
            var accounts = await Get(cloud, "/ibcloud/web/users/mySettings", ct, scoped: false);
            if (accounts.ValueKind != JsonValueKind.Array || accounts.GetArrayLength() == 0) throw new IbossException("The iboss key has no visible account.");
            var ids = accounts.EnumerateArray().Select(account => Text(account, "accountSettingsId")).OfType<string>().Distinct().ToArray();
            if (ids.Length != accounts.GetArrayLength() || ids.Any(id => !IbossConnection.ValidAccountId(id))) throw new IbossException("iboss returned an invalid account list.");
            AccountId = connection.AccountId ?? (ids.Length == 1 ? ids[0] : throw new IbossException("This iboss key exposes multiple accounts. Set the intended account ID in Settings."));
            if (!ids.Contains(AccountId, StringComparer.Ordinal)) throw new IbossException("The configured iboss account is not available to this key.");
            var clusters = await Get(cloud, "/ibcloud/web/account/clusters", ct);
            if (clusters.ValueKind != JsonValueKind.Array) throw new IbossException("iboss returned an invalid cluster inventory.");
            if (recategorization) {
                var gateways = clusters.EnumerateArray().Where(cluster => Text(cluster, "productFamily") == "swg")
                    .SelectMany(cluster => EventNormalizer.Field(cluster, "members") is var members && members.ValueKind == JsonValueKind.Array ? members.EnumerateArray().ToArray() : [])
                    .Where(member => Text(member, "primary") == "1").Select(member => Text(EventNormalizer.Field(member, "cloudNode"), "cloudNodeId"))
                    .ToArray();
                if (gateways.Length != 1 || gateways[0] is not { } id || !IbossConnection.ValidAccountId(id))
                    throw new IbossException("A single primary iboss gateway with a valid node ID is required to submit a recategorization request. Check this account's gateway inventory.");
                GatewayId = id;
                return;
            }
            var reporters = clusters.EnumerateArray().Where(cluster => Text(cluster, "productFamily") == "reports")
                .SelectMany(cluster => EventNormalizer.Field(cluster, "members") is var members && members.ValueKind == JsonValueKind.Array ? members.EnumerateArray().ToArray() : [])
                .Where(member => Text(member, "primary") == "1").Select(member => Text(EventNormalizer.Field(member, "cloudNode"), "adminInterfaceDns"))
                .OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var host = connection.ReporterHost ?? (reporters.Length switch {
                0 => throw new IbossException("This iboss account has no primary reporting node."),
                1 => reporters[0], _ => throw new IbossException("Multiple iboss reporters were discovered. Choose the intended reporter hostname in Settings.")
            });
            if (!connection.TrustedReporter(host)) throw new IbossException("The discovered reporter is outside the configured iboss cloud domain. Verify and set its hostname explicitly in Settings.");
            Reporter = new Uri("https://" + host);
            await Get(Reporter, "/ibreports/web/users/me", ct, scoped: false);
        }
        public void Dispose() => client.Dispose();
    }
    private Session NewSession()
    {
        if (!connection.Enabled) throw new IbossException("Enable iboss in Settings → Data connections first.");
        if (connection.Error is { } error) throw new IbossException(error);
        return new(clients.CreateClient("Iboss"), connection);
    }
    public async Task<string> TestAsync(CancellationToken ct)
    {
        using var session = NewSession(); await session.Discover(ct);
        var end = DateTimeOffset.UtcNow; var query = Window(end.AddMinutes(-1), end) + "&pageSize=1&sortBy=DATE&orderAscending=false";
        var response = await session.Get(session.Reporter!, LogPath, ct, query);
        ReadEntries(response);
        NextToken(response);
        return "Connected to iboss account " + session.AccountId + ". Reporter " + session.Reporter!.Host + " accepted a read-only URL-log query.";
    }

    public async Task<IbossRecategorizationResult> RecategorizeAsync(string url, string email, string note, CancellationToken ct)
    {
        IbossRecategorization.Validate(url, email, note);
        if (string.IsNullOrEmpty(connection.SubscriptionKey))
            throw new IbossException("Add the iboss recategorization subscription key in Settings → Data connections → iboss first.");
        using var session = NewSession(); await session.Discover(ct, recategorization: true);
        var target = url.Contains("://", StringComparison.Ordinal) ? url : "https://" + url;
        var result = await session.Get(new Uri("https://" + connection.CloudHost), RecategorizationPath, ct, scoped: false,
            body: new { url = target, subscriptionKey = connection.SubscriptionKey, cloudNodeId = session.GatewayId, email = email.Trim(), note = note.Trim() });
        var code = EventNormalizer.Field(result, "responseCode");
        if (EventNormalizer.Field(result, "success").ValueKind != JsonValueKind.True || code.ValueKind != JsonValueKind.Number || !code.TryGetInt32(out var status) || status is < 200 or >= 300 ||
            Text(result, "status") is "ERROR" or "FAILURE" || Text(result, "error") is { Length: > 0 })
            throw new IbossException("iboss did not confirm acceptance of the recategorization request. Check iboss before submitting again.");
        return new(Guid.TryParse(Text(result, "requestUuid"), out var requestId) ? requestId.ToString() : null,
            Text(result, "categoryNames") is { Length: > 0 and <= 512 } categories ? categories : null);
    }
    private static string Window(DateTimeOffset start, DateTimeOffset end) => "startDate=" + start.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture) +
        "&endDate=" + end.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
    private static JsonElement[] ReadEntries(JsonElement response)
    {
        var entries = EventNormalizer.Field(response, "results");
        if (entries.ValueKind != JsonValueKind.Array) throw new IbossException("iboss returned an unsupported filtered URL-log response. Expected a results array; no results were assumed.");
        return entries.EnumerateArray().ToArray();
    }
    private static string? NextToken(JsonElement response)
    {
        var more = EventNormalizer.Field(response, "hasNext");
        if (more.ValueKind == JsonValueKind.False) return null;
        if (more.ValueKind != JsonValueKind.True) throw new IbossException("iboss omitted its pagination status. Results may be incomplete.");
        var token = EventNormalizer.Field(response, "token");
        if (token.ValueKind != JsonValueKind.String || token.GetString() is not { Length: > 0 and <= 16384 } value || value.Any(char.IsControl))
            throw new IbossException("iboss returned an invalid pagination token. Results are incomplete.");
        return value;
    }
    public async Task<InvestigationResult> SearchAsync(string term, DateTimeOffset start, DateTimeOffset end, InvestigationKind kind, CancellationToken cancellationToken,
        Func<InvestigationResult, Task>? progress = null)
    {
        var events = new List<SecurityEvent>(); var warnings = new List<string>(); var scanned = 0; long retainedBytes = 0;
        if (!connection.Enabled || kind is not (InvestigationKind.User or InvestigationKind.URL)) return new(term, start, end, false, [], [], 0) { SearchSources = [] };
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken); budget.CancelAfter(TimeSpan.FromSeconds(90));
        try {
            using var session = NewSession(); await session.Discover(budget.Token);
            var seen = new HashSet<string>(StringComparer.Ordinal); var requests = 0; var dropped = 0;
            var predicate = term.Trim();
            // Prefix searches cover bare names and UPNs; DOMAIN\user must be searched explicitly.
            if (kind == InvestigationKind.User && !predicate.Contains('@') && !predicate.Contains('\\')) predicate += "*";
            var filter = "&" + (kind == InvestigationKind.User ? "usernames=" : "url=") + Uri.EscapeDataString(predicate);
            // One-hour windows for a typical lookup, at most 24 windows for longer lookbacks.
            var windowSize = TimeSpan.FromTicks(Math.Max(TimeSpan.TicksPerHour, ((end - start).Ticks + 23) / 24));
            var windows = new List<(DateTimeOffset Start, DateTimeOffset End)>();
            for (var windowEnd = end; windowEnd > start;) {
                var windowStart = windowEnd - start > windowSize ? windowEnd - windowSize : start;
                windows.Add((windowStart, windowEnd)); windowEnd = windowStart;
            }
            using var evidenceGate = new SemaphoreSlim(1);
            await Parallel.ForEachAsync(windows, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = budget.Token }, async (window, ct) => {
                var pages = new HashSet<string>(StringComparer.Ordinal); string? next = null;
                do {
                    ct.ThrowIfCancellationRequested();
                    if (Interlocked.Increment(ref requests) > connection.MaxPages) throw new IbossException("iboss reached its page limit. Narrow the time range or increase the iboss page limit in Settings; results are incomplete.");
                    var response = await session.Get(session.Reporter!, next is null ? LogPath : LogPath + "/next", ct,
                        next is null ? Window(window.Start, window.End) + filter + "&pageSize=" + PageSize + "&sortBy=DATE&orderAscending=false" : "token=" + Uri.EscapeDataString(next));
                    var entries = ReadEntries(response);
                    if (entries.Length > PageSize) throw new IbossException("iboss exceeded the requested page size. Returned evidence is incomplete.");
                    var pageBody = EventNormalizer.Field(response, "results");
                    if (!pages.Add(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(pageBody.GetRawText())))))
                        throw new IbossException("iboss repeated a log page. Returned evidence is incomplete.");
                    await evidenceGate.WaitAsync(ct);
                    try {
                        foreach (var raw in entries) {
                            scanned++;
                            if (raw.ValueKind != JsonValueKind.Object) { dropped++; continue; }
                            if (Text(raw, "accountSettingsId") is { } rowAccount && rowAccount != session.AccountId) { dropped++; continue; }
                            var item = EventNormalizer.Normalize(raw, "iboss_api", new());
                            if (item.Timestamp is null || item.Timestamp < window.Start || item.Timestamp > window.End) { dropped++; continue; }
                            // Keep exact account attribution and literal URL-contains checks even when the provider's filter is broader.
                            if (!InvestigationSearch.Matches(item, term, kind) || !seen.Add(item.Id)) continue;
                            var size = Encoding.UTF8.GetByteCount(raw.GetRawText());
                            if (events.Count >= 5000 || retainedBytes + size > 16 * 1024 * 1024) throw new IbossException("iboss reached the 5,000-match or 16 MiB evidence limit. Narrow the time range; results are incomplete.");
                            retainedBytes += size;
                            if (kind == InvestigationKind.URL) item = UrlEvidence.Enrich(item, term);
                            events.Add(item);
                        }
                        next = NextToken(response);
                        if (progress is not null) await progress(new(term, start, end, false, events.OrderByDescending(item => item.Timestamp).ToArray(), warnings.ToArray(), scanned) { SearchSources = ["iboss API"] });
                    } finally { evidenceGate.Release(); }
                    if (next is not null && entries.Length == 0) throw new IbossException("iboss returned an empty page while reporting more matches. Results are incomplete.");
                } while (next is not null);
            });
            if (dropped > 0) warnings.Add("iboss omitted " + dropped + " rows with missing/invalid timestamps, outside the time window, or belonging to another account.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { warnings.Add("iboss lookup timed out. Returned records are partial; narrow the time range and refresh."); }
        catch (IbossException error) { warnings.Add(error.Message); }
        catch (Exception error) when (error is HttpRequestException or JsonException or IOException or FormatException) { warnings.Add("iboss could not complete the lookup. Check the connection in Settings; returned records are partial."); }
        return new(term, start, end, false, events.OrderByDescending(item => item.Timestamp).ToArray(), warnings, scanned) { SearchSources = ["iboss API"] };
    }
}
