using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class AdluminService(HttpClient client, IOptions<AdluminOptions> configuration, IConfiguration? appConfiguration = null)
{
    public const int MaxRecords = 5000;
    public const long MaxEvidenceBytes = 32 * 1024 * 1024;
    private readonly AdluminOptions options = configuration.Value;

    public async Task<InvestigationResult> SearchAsync(string account, DateTimeOffset start, DateTimeOffset end, CancellationToken cancellationToken, InvestigationKind kind = InvestigationKind.User, EmailSearchField emailField = EmailSearchField.SenderOrRecipient)
    {
        if (InvestigationSearch.ValidationError(account, kind, emailField) is { } error) throw new ArgumentException(error, nameof(account));
        var providerQuery = InvestigationSearch.ProviderQuery(account, kind, emailField);
        var events = new List<SecurityEvent>();
        var warnings = new List<string>();
        var scanned = 0;
        long evidenceBytes = 0;
        var resultLimitReached = false;
        var retained = new HashSet<string>();
        // Find the reported email first. Integration-wide scans can exhaust their page budget on unrelated cloud activity.
        // Contains searches also check integration pages because Adlumin's token search misses partial words.
        var emailQueries = new[] { providerQuery }.OfType<string>().Concat(
            providerQuery is null || emailField is EmailSearchField.SenderDisplayName or EmailSearchField.Subject
                ? new[] { "office365_events", "google_workspace" } : []).Distinct(StringComparer.OrdinalIgnoreCase);
        var searches = kind == InvestigationKind.Phishing
            ? new[] { "UserSubmission", "phishing", "phish", "UserSubmissionTriage", "AdminSubmissionSubmitted", "AdminSubmissionTriage", "CustomSubmission", "google_workspace" }
                .SelectMany(query => options.Endpoints.Where(endpoint => endpoint is "endpoint_data" or "complete_endpoint_data")
                    .Select(endpoint => (Endpoint: endpoint, Query: (string?)query, Candidate: false))).ToArray()
            : kind == InvestigationKind.Email
            ? emailQueries.SelectMany(query =>
                options.Endpoints.Where(endpoint => endpoint is "endpoint_data" or "complete_endpoint_data")
                    .Select(endpoint => (Endpoint: endpoint, Query: (string?)query, Candidate: false))).ToArray()
            : kind == InvestigationKind.URL
            ? new[] { "iboss", "TIUrlClickData", InvestigationSearch.UrlCandidateQuery(account) }.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase)
                .SelectMany(query => options.Endpoints.Where(endpoint => endpoint != "detections").Select(endpoint => (Endpoint: endpoint, Query: (string?)query, Candidate: true)))
                .Concat(options.Endpoints.Select(endpoint => (Endpoint: endpoint, Query: (string?)null, Candidate: false))).ToArray()
            : options.Endpoints.Select(endpoint => (Endpoint: endpoint, Query: providerQuery, Candidate: false)).ToArray();
        if (kind == InvestigationKind.Email && searches.Length == 0)
            warnings.Add("Email search requires an Adlumin endpoint_data or complete_endpoint_data source for the Microsoft 365 and Google Workspace integrations. No other sources were searched.");
        if (kind == InvestigationKind.Phishing && searches.Length == 0)
            warnings.Add("Phishing reports require an Adlumin endpoint_data or complete_endpoint_data feed. Microsoft and Google audit coverage is unavailable.");
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(90));
        for (var searchIndex = 0; searchIndex < searches.Length; searchIndex++)
        {
            var (endpoint, searchQuery, candidatePass) = searches[searchIndex];
            var scope = kind == InvestigationKind.Phishing ? endpoint + " / " + searchQuery : kind == InvestigationKind.Email ? endpoint + " / " + (searchQuery switch {
                "office365_events" => "Microsoft 365 contains coverage", "google_workspace" => "Google Workspace contains coverage",
                _ => "Microsoft 365 / Google Workspace email matches" }) : endpoint;
            var pageLimit = candidatePass ? 1 : options.MaxPagesPerEndpoint;
            try
            {
                string? scroll = null;
                var seenRecords = new HashSet<string>();
                var received = 0;
                var windowEnd = end;
                var windowStart = options.PaginationMode == "Scroll" && end - start > TimeSpan.FromDays(1)
                    ? end.AddDays(-1) : start;
                for (var page = 1; page <= pageLimit; page++)
                {
                    var parameters = new Dictionary<string, string?> { ["tenant_id"] = options.TenantId };
                    if (options.PaginationMode == "Page")
                    {
                        parameters["page"] = page.ToString(CultureInfo.InvariantCulture);
                        parameters["per_page"] = "100";
                        parameters["since"] = start.ToString("O");
                        parameters["until"] = end.ToString("O");
                        if (kind == InvestigationKind.User) parameters["search"] = account;
                        else if (searchQuery is not null) parameters["search"] = searchQuery;
                    }
                    else if (scroll is not null) parameters["scroll_id"] = scroll;
                    else
                    {
                        parameters["start"] = windowStart.ToString("O");
                        parameters["end"] = windowEnd.ToString("O");
                        if (searchQuery is not null) parameters["query"] = searchQuery;
                    }
                    var url = QueryHelpers.AddQueryString(endpoint, parameters);
                    if (Encoding.UTF8.GetByteCount(url) >= 8192)
                        throw new InvalidDataException("Request exceeds the API query length limit. Narrow the time range.");
                    using var document = await RequestAsync(url, scroll is not null, budget.Token);
                    var root = document.RootElement;
                    var records = ReadRecords(root);
                    var total = ReadTotal(root);
                    if (options.PaginationMode == "Scroll" && root.ValueKind == JsonValueKind.Object &&
                        root.TryGetProperty("page", out _) && ReadScroll(root) is null)
                        throw new InvalidDataException("The API returned numbered pages. Set Adlumin:PaginationMode to Page.");
                    var added = 0;
                    foreach (var raw in records)
                    {
                        scanned++;
                        received++;
                        var item = EventNormalizer.Normalize(raw, endpoint, options.Fields, appConfiguration?["AzureAd:ClientId"]);
                        if (!seenRecords.Add(item.Id)) continue;
                        added++;
                        if ((kind != InvestigationKind.Email || EmailMessages.AdluminIntegration(item) is not null) &&
                            InvestigationSearch.Matches(item, account, kind, emailField) &&
                            (item.Timestamp is null || item.Timestamp >= start && item.Timestamp <= end))
                        {
                            if (retained.Contains(item.Id)) continue;
                            var recordBytes = Encoding.UTF8.GetByteCount(raw.GetRawText());
                            if (events.Count >= MaxRecords || evidenceBytes + recordBytes > MaxEvidenceBytes)
                            {
                                resultLimitReached = true;
                                var limit = events.Count >= MaxRecords ? "record limit reached (5,000 records)" : "size limit reached (32 MiB)";
                                throw new InvalidDataException(FormattableString.Invariant($"Investigation {limit}. Retained {events.Count:N0} records ({evidenceBytes / 1048576d:0.0} MiB). Narrow the time range; results are incomplete."));
                            }
                            evidenceBytes += recordBytes;
                            if (kind == InvestigationKind.URL) item = UrlEvidence.Enrich(item, account);
                            events.Add(item);
                            retained.Add(item.Id);
                        }
                    }
                    if (records.Count > 0 && added == 0 && scroll is not null)
                        throw new InvalidDataException("The API repeated a page. Results may be incomplete; verify the pagination mode.");
                    scroll = ReadScroll(root);
                    bool more;
                    if (options.PaginationMode == "Page")
                        more = records.Count > 0 && (total is { } count ? received < count : records.Count >= 100);
                    else
                    {
                        more = records.Count > 0 && !string.IsNullOrWhiteSpace(scroll) && (total is null || received < total);
                        if (string.IsNullOrWhiteSpace(scroll) && (total > received || total is null && records.Count >= 500))
                            warnings.Add(scope + ": no continuation token was returned; results may be incomplete.");
                    }
                    if (!more)
                    {
                        if (options.PaginationMode != "Scroll" || windowStart == start) break;
                        // Keep legacy cursors small: this tenant rejects continuation of multi-day queries.
                        windowEnd = windowStart;
                        windowStart = windowEnd - start > TimeSpan.FromDays(1) ? windowEnd.AddDays(-1) : start;
                        scroll = null;
                        received = 0;
                    }
                    if (page == pageLimit && !candidatePass)
                        warnings.Add(scope + ": page limit reached. Narrow the time range for more complete results.");
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                warnings.Add(scope + ": request timed out. Results may be incomplete; narrow the time range and try again.");
            }
            catch (HttpRequestException)
            {
                warnings.Add(scope + ": connection failed. Check connectivity and retry.");
            }
            catch (JsonException)
            {
                warnings.Add(scope + ": invalid JSON response. Verify the API contract.");
            }
            catch (InvalidDataException exception)
            {
                warnings.Add(scope + ": " + exception.Message);
            }
            if (resultLimitReached)
            {
                var remaining = searches.Skip(searchIndex + 1).Select(search => search.Endpoint).Distinct().ToArray();
                if (remaining.Length > 0) warnings.Add("Sources not queried after the investigation limit: " + string.Join(", ", remaining) + ".");
                break;
            }
        }
        if (events.Any(e => e.Timestamp is null))
            warnings.Add("Some records have no mapped timestamp. They appear at the end and are excluded from the activity chart.");
        return new(account, start, end, false, EntraApplicationNames.Enrich(events.DistinctBy(e => e.Id).OrderByDescending(e => e.Timestamp).ToArray()), warnings.Distinct().ToArray(), scanned) {
            SearchSources = kind is InvestigationKind.Email or InvestigationKind.Phishing ? ["Adlumin: Microsoft 365 / Google Workspace"] : ["Adlumin"] };
    }

    private async Task<JsonDocument> RequestAsync(string url, bool continuation, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Add("x-api-key", options.ApiKey);
            request.Headers.Accept.ParseAdd("application/json");
            using var response = await client.SendAsync(request, cancellationToken);
            if (response.StatusCode == HttpStatusCode.TooManyRequests && attempt < 3 ||
                attempt == 0 && response.StatusCode is HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout)
            {
                var delay = response.Headers.RetryAfter?.Delta ??
                    (response.Headers.RetryAfter?.Date - DateTimeOffset.UtcNow) ?? TimeSpan.FromSeconds(Math.Pow(2, attempt));
                if (delay > TimeSpan.FromSeconds(5))
                    throw new InvalidDataException("API rate limit or outage. Wait before retrying.");
                await Task.Delay(delay > TimeSpan.Zero ? delay : TimeSpan.FromSeconds(1), cancellationToken);
                continue;
            }
            if (!response.IsSuccessStatusCode)
                throw new InvalidDataException(response.StatusCode switch
                {
                    HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden when continuation =>
                        $"Adlumin rejected a continuation request (HTTP {(int)response.StatusCode}) after accepting the initial query. Retrieved evidence is retained. Try a shorter time range.",
                    HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden =>
                        $"Access denied by Adlumin (HTTP {(int)response.StatusCode}) on the initial request. Check the server API key and tenant permissions.",
                    HttpStatusCode.TooManyRequests => "Adlumin rate limit reached. Wait before retrying.",
                    HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity => "Adlumin rejected the request. Verify pagination mode and date parameters.",
                    _ => $"Adlumin returned HTTP {(int)response.StatusCode}. Retry or check the endpoint configuration."
                });
            return JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        }
    }

    public static IReadOnlyList<JsonElement> ReadRecords(JsonElement root)
    {
        var candidate = root;
        if (root.ValueKind == JsonValueKind.Object)
        {
            if (root.TryGetProperty("failed", out var failure))
            {
                if (failure.ValueKind == JsonValueKind.String &&
                    string.Equals(failure.GetString(), "No records found", StringComparison.OrdinalIgnoreCase))
                    return [];
                throw new InvalidDataException("Adlumin reported a failed request. Verify the API key, tenant and query settings.");
            }
            if (root.TryGetProperty("data", out candidate) || root.TryGetProperty("results", out candidate) ||
                root.TryGetProperty("records", out candidate)) { }
            else if (root.TryGetProperty("hits", out var hits) && hits.ValueKind == JsonValueKind.Object &&
                     hits.TryGetProperty("hits", out candidate)) { }
            else throw new InvalidDataException("Unrecognized response envelope. No records were interpreted; verify the API contract.");
        }
        if (candidate.ValueKind != JsonValueKind.Array || candidate.EnumerateArray().Any(r => r.ValueKind != JsonValueKind.Object))
            throw new InvalidDataException("Expected a list of records. Summary endpoints cannot be placed on an investigation timeline.");
        return candidate.EnumerateArray().ToArray();
    }

    private static string? ReadScroll(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        foreach (var key in new[] { "scroll_id", "_scroll_id" })
            if (root.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String)
                return string.IsNullOrWhiteSpace(value.GetString()) ? null : value.GetString();
        return null;
    }

    private static int? ReadTotal(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        foreach (var key in new[] { "total_count", "total_records" })
            if (root.TryGetProperty(key, out var total) && total.ValueKind == JsonValueKind.Number && total.TryGetInt32(out var count))
                return count;
        return null;
    }
}
