using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class AbuseIpDbService(IHttpClientFactory clients, IOptions<AbuseIpDbOptions> options, AuthenticationNetworks networks) : IDisposable
{
    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = 1024 });
    private readonly SemaphoreSlim gate = new(1, 1);
    private DateTimeOffset retryAt;
    public async Task<AbuseIpDbResult> CheckAsync(string address, CancellationToken cancellationToken)
    {
        if (!IpInfoService.TryPublicAddress(address, out var ip)) return new(address, "not-public", "Private or special-use address. Not sent to AbuseIPDB.");
        if (!options.Value.IsConfigured) return new(ip, "not-configured", "AbuseIPDB is not configured. Add its API key on the server.");
        await gate.WaitAsync(cancellationToken);
        try
        {
            var policy = networks.Current;
            if (policy.Error is not null) return new(ip, "unavailable", "Review expected networks on Connections before using external reputation lookups.");
            if (policy.Match(IPAddress.Parse(ip))?.IsInternal == true)
                return new(ip, "internal", "Internal Address. Not sent to AbuseIPDB.");
            if (cache.TryGetValue<AbuseIpDbResult>(ip, out var found)) return found! with { Cached = true };
            if (DateTimeOffset.UtcNow < retryAt) return new(ip, "rate-limited", "AbuseIPDB lookup is cooling down after a rate limit. Try later.");
            AbuseIpDbResult result;
            try
            {
                using var client = clients.CreateClient("AbuseIpDb");
                using var request = new HttpRequestMessage(HttpMethod.Get, "check?ipAddress=" + Uri.EscapeDataString(ip) + "&maxAgeInDays=90");
                request.Headers.Add("Key", options.Value.ApiKey);
                request.Headers.Accept.ParseAdd("application/json");
                using var response = await client.SendAsync(request, cancellationToken);
                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    var wait = response.Headers.RetryAfter?.Delta ?? response.Headers.RetryAfter?.Date - DateTimeOffset.UtcNow ?? TimeSpan.FromHours(1);
                    retryAt = DateTimeOffset.UtcNow.AddSeconds(Math.Clamp(wait.TotalSeconds, 60, 86400));
                    result = new(ip, "rate-limited", "AbuseIPDB quota reached. Cached results remain available; new checks will resume after the provider's cooldown.");
                }
                else if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                    result = new(ip, "unavailable", "AbuseIPDB denied access. Check the API key and account permissions on the server.");
                else if (!response.IsSuccessStatusCode) result = new(ip, "unavailable", "AbuseIPDB is unavailable. No reputation verdict was returned.");
                else
                {
                    using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
                    var data = json.RootElement.GetProperty("data");
                    string? Text(string name) => data.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String &&
                        value.GetString() is { Length: > 0 and <= 512 } text ? text : null;
                    int Number(string name, int max = int.MaxValue) => data.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) && number >= 0 && number <= max
                        ? number : throw new JsonException();
                    DateTimeOffset? Date(string name) => Text(name) is { } text && DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal, out var parsed) ? parsed : null;
                    if (!IpInfoService.TryPublicAddress(Text("ipAddress") ?? "", out var returned) || returned != ip) throw new JsonException();
                    var score = Number("abuseConfidenceScore", 100); var reports = Number("totalReports"); var reporters = Number("numDistinctUsers");
                    result = new(ip, "available", "AbuseIPDB community reports for the past 90 days. Confidence is the provider's score, not a finding that this activity was malicious.",
                        DateTimeOffset.UtcNow, score, reports, reporters, Date("lastReportedAt"), Text("countryCode"), Text("usageType"), Text("isp"), Text("domain"),
                        data.TryGetProperty("isTor", out var tor) && tor.ValueKind is JsonValueKind.True or JsonValueKind.False ? tor.GetBoolean() : null);
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { result = new(ip, "unavailable", "AbuseIPDB timed out. Try again later."); }
            catch (Exception error) when (error is HttpRequestException or JsonException or InvalidOperationException or KeyNotFoundException)
            { result = new(ip, "unavailable", "AbuseIPDB could not be reached or returned unusable data. No reputation verdict was returned."); }
            cache.Set(ip, result, new MemoryCacheEntryOptions { Size = 1, AbsoluteExpirationRelativeToNow = result.Status == "available" ? TimeSpan.FromHours(12) : TimeSpan.FromMinutes(5) });
            return result;
        }
        finally { gate.Release(); }
    }
    public void Dispose() { cache.Dispose(); gate.Dispose(); }
}
