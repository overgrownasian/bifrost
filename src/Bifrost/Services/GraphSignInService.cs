using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed class GraphSignInService(IHttpClientFactory clients, IConfiguration config, AccessMode access)
{
    private readonly GraphConnection connection = new(config);
    public const int PageTimeoutSeconds = 60;
    public const int QueryTimeoutSeconds = 120;
    private const string Endpoint = "https://graph.microsoft.com/v1.0/auditLogs/signIns";

    public async Task<InvestigationResult> SearchAsync(GraphSignInQuery query, CancellationToken cancellationToken)
    {
        var events = new Dictionary<string, SecurityEvent>(StringComparer.Ordinal);
        var warnings = new List<string>();
        var scanned = 0;
        InvestigationResult Result() => new(query.Account, query.Start, query.End, false,
            events.Values.OrderByDescending(e => e.Timestamp).ToArray(), warnings, scanned);
        if (!Validator.TryValidateObject(query, new ValidationContext(query), [], true))
        { warnings.Add("Enter a full Entra sign-in name and a valid investigation time window."); return Result(); }
        if (access.LocalDemo)
        { warnings.Add("Live Microsoft Graph sign-ins require investigator authentication. Demo records cannot use this connection."); return Result(); }
        if (!connection.IsConfigured)
        { warnings.Add("Microsoft Graph is disabled or not configured for this deployment. Other investigation evidence remains available."); return Result(); }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(QueryTimeoutSeconds));
        var ct = deadline.Token;
        var authorizing = true;
        var currentPage = 0;
        try
        {
            // Acquire only when requested; tokens and the existing Entra secret stay on the server.
            using var identity = clients.CreateClient("GraphIdentity");
            using var tokenBody = new FormUrlEncodedContent(new Dictionary<string, string> {
                ["client_id"] = connection.ClientId!, ["client_secret"] = connection.ClientSecret!,
                ["grant_type"] = "client_credentials", ["scope"] = "https://graph.microsoft.com/.default"
            });
            using var tokenResponse = await identity.PostAsync(
                $"https://login.microsoftonline.com/{Guid.Parse(connection.TenantId!):D}/oauth2/v2.0/token", tokenBody, ct);
            if (!tokenResponse.IsSuccessStatusCode)
            { warnings.Add("Microsoft could not authorize Bifrost. Check the server's Entra app credentials and admin consent."); return Result(); }
            using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync(ct));
            var token = EventNormalizer.First(tokenJson.RootElement, ["access_token"]);
            if (string.IsNullOrWhiteSpace(token) || token.Length > 32768 || token.Any(char.IsControl)) throw new JsonException();
            authorizing = false;

            using var graph = clients.CreateClient("GraphSignIns");
            var filter = $"userPrincipalName eq '{query.Account.Replace("'", "''")}' and createdDateTime ge {query.Start.UtcDateTime.ToString("O", CultureInfo.InvariantCulture)} and createdDateTime le {query.End.UtcDateTime.ToString("O", CultureInfo.InvariantCulture)}";
            string? next = Endpoint + "?$top=250&$filter=" + Uri.EscapeDataString(filter);
            var visited = new HashSet<string>(StringComparer.Ordinal);
            long bytes = 0;
            for (var page = 0; next is not null && page < 4; page++)
            {
                currentPage = page + 1;
                if (!ValidNextLink(next) || !visited.Add(next))
                { warnings.Add("Microsoft Graph returned an invalid or repeated continuation. Results are partial."); break; }
                using var request = new HttpRequestMessage(HttpMethod.Get, next);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await graph.SendAsync(request, ct);
                if (!response.IsSuccessStatusCode)
                {
                    warnings.Add(response.StatusCode switch {
                        HttpStatusCode.Forbidden => "Microsoft Graph denied access. Grant Microsoft Graph application permission AuditLog.Read.All and admin consent to Bifrost. Sign-in log access also requires Entra ID P1 or P2.",
                        HttpStatusCode.Unauthorized => "Microsoft Graph rejected the app token. Check Bifrost's Entra configuration and admin consent.",
                        HttpStatusCode.TooManyRequests => "Microsoft Graph is rate limiting sign-in queries. Wait before retrying.",
                        _ => "Microsoft Graph could not complete the sign-in query. Try again later."
                    });
                    break;
                }
                var body = await response.Content.ReadAsByteArrayAsync(ct);
                bytes += body.Length;
                if (bytes > 8 * 1024 * 1024)
                { warnings.Add("Microsoft Graph evidence reached the size limit. Results are partial; use a shorter time range."); break; }
                using var json = JsonDocument.Parse(body);
                var values = EventNormalizer.Field(json.RootElement, "value");
                if (values.ValueKind != JsonValueKind.Array) throw new JsonException();
                foreach (var raw in values.EnumerateArray())
                {
                    if (++scanned > 1000) break;
                    var id = EventNormalizer.First(raw, ["id"]);
                    if (id is null || !string.Equals(EventNormalizer.First(raw, ["userPrincipalName"]), query.Account, StringComparison.OrdinalIgnoreCase) ||
                        !DateTimeOffset.TryParse(EventNormalizer.First(raw, ["createdDateTime"]), CultureInfo.InvariantCulture,
                            DateTimeStyles.AssumeUniversal, out var time) || time < query.Start || time > query.End)
                    { if (!warnings.Contains("Microsoft Graph returned records outside the requested account/time scope or missing identifiers; those records were skipped.")) warnings.Add("Microsoft Graph returned records outside the requested account/time scope or missing identifiers; those records were skipped."); continue; }
                    var item = EventNormalizer.Normalize(raw, "microsoft_graph", new(), config["AzureAd:ClientId"]);
                    events[id] = item with { Id = "graph:" + id, Provider = "Microsoft Entra (Graph)" };
                }
                var continuation = EventNormalizer.Field(json.RootElement, "@odata.nextLink");
                if (continuation.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.String)) throw new JsonException();
                next = continuation.ValueKind == JsonValueKind.String ? continuation.GetString() : null;
                if (scanned >= 1000 && (next is not null || scanned > 1000))
                { warnings.Add("Microsoft Graph reached the 1,000-record limit. Results are partial; use a shorter time range."); next = null; }
                if (page == 3 && next is not null) warnings.Add("Microsoft Graph reached the four-page limit. Results are partial; use a shorter time range.");
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            var reason = authorizing ? "Microsoft authorization timed out before the sign-in query started." :
                deadline.IsCancellationRequested ? "Microsoft Graph sign-in query timed out after reaching the two-minute limit." :
                $"Microsoft Graph sign-in page {currentPage} timed out after {PageTimeoutSeconds} seconds.";
            warnings.Add(reason + (events.Count == 0 ? " No sign-in records were returned." :
                $" The {events.Count} returned sign-in record{(events.Count == 1 ? " is" : "s are")} partial."));
        }
        catch (HttpRequestException)
        { warnings.Add("Microsoft Graph could not be reached or exceeded the response size limit. Any returned records are partial."); }
        catch (JsonException)
        { warnings.Add("Microsoft Graph returned an unreadable response. Any returned records are partial."); }
        return Result();
    }

    private static bool ValidNextLink(string value) => value.Length <= 16384 &&
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == "https" &&
        uri.Host == "graph.microsoft.com" && uri.Port == 443 && uri.UserInfo.Length == 0 &&
        uri.AbsolutePath == "/v1.0/auditLogs/signIns" && uri.Fragment.Length == 0;
}
