using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed class GraphSafeLinksService(IHttpClientFactory clients, GraphConnection connection, AccessMode access)
{
    public const int QueryTimeoutSeconds = 120;
    public const int RecordLimit = 2000;

    public async Task<InvestigationResult> SearchAsync(GraphSignInQuery query, CancellationToken cancellationToken)
    {
        var events = new List<SecurityEvent>();
        var warnings = new List<string>();
        var enrichmentWarnings = new List<string>();
        var scanned = 0;
        InvestigationResult Result() => new(query.Account, query.Start, query.End, false,
            events.OrderByDescending(e => e.Timestamp).ToArray(), warnings, scanned) { EnrichmentWarnings = enrichmentWarnings };
        if (!Validator.TryValidateObject(query, new ValidationContext(query), [], true))
        { warnings.Add("Enter a full Entra sign-in name and a window of up to seven days within the last 31 days."); return Result(); }
        if (access.LocalDemo)
        { warnings.Add("Live Safe Links history requires investigator authentication."); return Result(); }
        if (!connection.IsConfigured)
        { warnings.Add("Microsoft Graph is disabled or not configured. Review Connections."); return Result(); }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(QueryTimeoutSeconds));
        var ct = deadline.Token;
        try
        {
            using var identity = clients.CreateClient("GraphIdentity");
            using var credentials = new FormUrlEncodedContent(new Dictionary<string, string> {
                ["client_id"] = connection.ClientId!, ["client_secret"] = connection.ClientSecret!,
                ["grant_type"] = "client_credentials", ["scope"] = "https://graph.microsoft.com/.default"
            });
            using var tokenResponse = await identity.PostAsync(
                $"https://login.microsoftonline.com/{Guid.Parse(connection.TenantId!):D}/oauth2/v2.0/token", credentials, ct);
            if (!tokenResponse.IsSuccessStatusCode)
            { warnings.Add("Microsoft could not authorize Bifrost. Check the server's app credentials and admin consent."); return Result(); }
            using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync(ct));
            var token = EventNormalizer.First(tokenJson.RootElement, ["access_token"]);
            if (string.IsNullOrWhiteSpace(token) || token.Length > 32768 || token.Any(char.IsControl)) throw new JsonException();

            // JSON string quoting also forms a KQL double-quoted string literal; never accept caller-supplied KQL.
            var account = JsonSerializer.Serialize(query.Account);
            var start = query.Start.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
            var end = query.End.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
            var kql = $"UrlClickEvents | where Timestamp between (datetime({start}) .. datetime({end})) " +
                $"| where AccountUpn =~ {account} " +
                "| project Timestamp, AccountUpn, Url, ActionType, Workload, NetworkMessageId, ThreatTypes, DetectionMethods, IPAddress, IsClickedThrough, UrlChain, ReportId " +
                $"| order by Timestamp desc | take {RecordLimit + 1}";
            using var graph = clients.CreateClient("GraphSafeLinks");
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://graph.microsoft.com/v1.0/security/runHuntingQuery") {
                Content = JsonContent.Create(new { Query = kql, Timespan = start + "/" + end }, options: JsonSerializerOptions.Default)
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await graph.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode)
            {
                warnings.Add(response.StatusCode switch {
                    HttpStatusCode.Forbidden => "Microsoft denied Safe Links history access. Grant Microsoft Graph application permission ThreatHunting.Read.All and admin consent to Bifrost. Defender for Office 365 advanced hunting must also be available in this tenant.",
                    HttpStatusCode.Unauthorized => "Microsoft rejected the app token. Check the Graph connection and admin consent.",
                    HttpStatusCode.TooManyRequests => "Microsoft is rate limiting hunting queries. Wait before refreshing.",
                    HttpStatusCode.BadRequest => "Microsoft could not query UrlClickEvents. Check that Defender for Office 365 is deployed with advanced hunting and click tracking enabled.",
                    _ => "Microsoft could not load Safe Links history. Try again later."
                });
                return Result();
            }
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            var rows = EventNormalizer.Field(json.RootElement, "results");
            if (rows.ValueKind != JsonValueKind.Array) throw new JsonException();
            if (rows.GetArrayLength() > RecordLimit)
                warnings.Add("Safe Links history reached the 2,000-record limit. Results are partial; use a shorter lookback.");
            var rejected = false;
            foreach (var raw in rows.EnumerateArray().Take(RecordLimit))
            {
                scanned++;
                var actor = EventNormalizer.First(raw, ["AccountUpn"]);
                if (!string.Equals(actor, query.Account, StringComparison.OrdinalIgnoreCase) ||
                    !DateTimeOffset.TryParse(EventNormalizer.First(raw, ["Timestamp"]), CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time) || time < query.Start || time > query.End)
                { rejected = true; continue; }
                var action = EventNormalizer.First(raw, ["ActionType"]) ?? "Not reported";
                var url = EventNormalizer.First(raw, ["Url"]) ?? "Not reported";
                var ip = EventNormalizer.First(raw, ["IPAddress"]);
                var ips = IPAddress.TryParse(ip, out var address) ? new[] { address.ToString() } : [];
                var facts = new List<EvidenceFact>();
                foreach (var (field, label) in new[] {
                    ("ActionType", "Action at click time"), ("ThreatTypes", "Threat verdict at click time"),
                    ("IsClickedThrough", "Continued through warning"), ("Url", "Clicked URL"),
                    ("Workload", "Application"), ("DetectionMethods", "Detection methods at click time"),
                    ("IPAddress", "Client IP"), ("NetworkMessageId", "Network message ID"),
                    ("ReportId", "Click report ID"), ("UrlChain", "Redirect chain") })
                {
                    var value = EventNormalizer.Field(raw, field);
                    facts.Add(new(label, value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined ||
                        string.IsNullOrWhiteSpace(value.ToString()) ? "Not reported" : value.ToString()));
                }
                // ReportId can be shared by a block and its click-through. Preserve each returned record.
                events.Add(new SecurityEvent("defender-click:" + scanned, time, "Safe Links click: " + action,
                    url, "Info", "microsoft_graph_defender", false, actor, ips, [], raw.Clone()) {
                    Provider = "Microsoft Defender", AccountLabel = "Clicking account", SourceIps = ips, Facts = facts,
                    Interpretation = "Action and threat verdict are recorded at click time, not a current URL verdict. A block and warning override can share a click report ID. Coverage depends on Safe Links tracking and retention."
                });
            }
            if (rejected) warnings.Add("Microsoft returned rows outside the requested identity or time window; those rows were omitted. Results may be incomplete.");
            await EnrichEmailsAsync(graph, token, query, events, enrichmentWarnings, ct, cancellationToken);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        { warnings.Add("Microsoft Safe Links history timed out. Try a shorter lookback or refresh again."); }
        catch (HttpRequestException)
        { warnings.Add("Microsoft Safe Links history could not be reached or exceeded the response size limit. Try a shorter lookback."); }
        catch (JsonException)
        { warnings.Add("Microsoft returned an unreadable Safe Links response. Any returned records are partial."); }
        return Result();
    }

    private static string? EmailMessageId(SecurityEvent item)
    {
        if (!string.Equals(EventNormalizer.First(item.Raw, ["Workload"]), "Email", StringComparison.OrdinalIgnoreCase)) return null;
        var id = EventNormalizer.First(item.Raw, ["NetworkMessageId"]);
        return string.IsNullOrWhiteSpace(id) || id.Length > 256 || id.Any(char.IsControl) ||
            (Guid.TryParse(id, out var guid) && guid == Guid.Empty) ? null : id;
    }

    private static async Task EnrichEmailsAsync(HttpClient graph, string token, GraphSignInQuery query,
        List<SecurityEvent> events, List<string> warnings, CancellationToken deadline, CancellationToken caller)
    {
        var ids = events.Select(EmailMessageId).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (ids.Count == 0) return;
        var matched = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        var ambiguous = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var complete = false;
        var start = query.End.AddDays(-30);
        try
        {
            // Email processing can predate the click window. Look back further without broadening click results.
            var from = start.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
            var to = query.End.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
            var kql = $"EmailEvents | where Timestamp between (datetime({from}) .. datetime({to})) " +
                $"| where RecipientEmailAddress =~ {JsonSerializer.Serialize(query.Account)} " +
                $"| where NetworkMessageId in~ ({string.Join(",", ids.Select(id => JsonSerializer.Serialize(id)))}) " +
                "| project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, SenderDisplayName, SenderMailFromAddress, Subject, InternetMessageId, DeliveryAction, DeliveryLocation " +
                "| extend MessageKey = tolower(NetworkMessageId), RecipientKey = tolower(RecipientEmailAddress) " +
                "| summarize arg_max(Timestamp, *) by MessageKey, RecipientKey | project-away MessageKey, RecipientKey " +
                $"| take {RecordLimit + 1}";
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://graph.microsoft.com/v1.0/security/runHuntingQuery") {
                Content = JsonContent.Create(new { Query = kql, Timespan = from + "/" + to }, options: JsonSerializerOptions.Default)
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await graph.SendAsync(request, deadline);
            if (!response.IsSuccessStatusCode)
                warnings.Add("Email context could not be loaded from Microsoft Defender EmailEvents. Click records remain available. Check email hunting access and service availability.");
            else
            {
                using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(deadline));
                var rows = EventNormalizer.Field(json.RootElement, "results");
                if (rows.ValueKind != JsonValueKind.Array) throw new JsonException();
                complete = rows.GetArrayLength() <= RecordLimit;
                if (!complete) warnings.Add("Email context reached the record limit. Some clicks may have no matched email details.");
                var rejected = false;
                foreach (var row in rows.EnumerateArray().Take(RecordLimit))
                {
                    var id = EventNormalizer.First(row, ["NetworkMessageId"]);
                    if (id is null || !ids.Contains(id) ||
                        !string.Equals(EventNormalizer.First(row, ["RecipientEmailAddress"]), query.Account, StringComparison.OrdinalIgnoreCase) ||
                        !DateTimeOffset.TryParse(EventNormalizer.First(row, ["Timestamp"]), CultureInfo.InvariantCulture,
                            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var timestamp) || timestamp < start || timestamp > query.End)
                    { rejected = true; continue; }
                    if (!matched.TryAdd(id, row.Clone())) ambiguous.Add(id);
                }
                foreach (var id in ambiguous) matched.Remove(id);
                if (rejected || ambiguous.Count > 0)
                    warnings.Add("Some email records did not uniquely match the requested message, recipient or time range. Those email details were omitted; clicks remain available.");
            }
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested)
        { warnings.Add("Email context lookup timed out. Click records remain available; refresh to retry email details."); }
        catch (HttpRequestException)
        { warnings.Add("Email context lookup failed or exceeded the response size limit. Click records remain available."); }
        catch (JsonException)
        { warnings.Add("Microsoft returned unreadable email context. Click records remain available."); }

        for (var i = 0; i < events.Count; i++)
        {
            var item = events[i];
            if (EmailMessageId(item) is not { } id) continue;
            if (!matched.TryGetValue(id, out var email))
            {
                var reason = ambiguous.Contains(id) ? "Ambiguous email records; no sender or subject selected." :
                    complete ? "No email matched this message ID and recipient in the available 30-day email history. Aliases and shared mailboxes are not inferred." :
                    "Email lookup unavailable or incomplete; sender and subject unknown.";
                events[i] = item with { Facts = [.. item.Facts, new("Email context", reason)] };
                continue;
            }
            var facts = new List<EvidenceFact>(item.Facts) { new("Email context", "Matched NetworkMessageId and recipient address in Microsoft Defender EmailEvents.") };
            foreach (var (field, label) in new[] { ("SenderFromAddress", "Email sender (From header)"), ("SenderDisplayName", "Email sender display name"),
                ("Subject", "Email subject"), ("RecipientEmailAddress", "Email recipient"), ("SenderMailFromAddress", "Envelope sender (Return-Path)"),
                ("InternetMessageId", "Internet message ID"), ("DeliveryAction", "Email delivery action"), ("DeliveryLocation", "Email delivery location") })
                facts.Add(new(label, EventNormalizer.First(email, [field]) ?? "Not reported"));
            var recorded = DateTimeOffset.Parse(EventNormalizer.First(email, ["Timestamp"])!, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
            facts.Add(new("Email event recorded", recorded.ToString("O"), recorded));
            events[i] = item with { RelatedEmail = email, Facts = facts,
                Interpretation = item.Interpretation + " Email context uses the latest available processing record for the exact message ID and recipient. Sender headers do not verify the sender's identity; delivery metadata is separate from the click-time verdict." };
        }
    }
}
