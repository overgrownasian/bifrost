using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class IpInfoService(IHttpClientFactory clients, IOptions<IpInfoOptions> options, AuthenticationNetworks networks) : IDisposable
{
    private const int MaxLookups = 100;
    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = 2048 });
    // Conservatively exclude special-use blocks, including their public protocol exceptions.
    private static readonly IPNetwork[] SpecialUse = new[] {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"
    }.Select(IPNetwork.Parse).ToArray();
    private static readonly IPNetwork V6Global = IPNetwork.Parse("2000::/3");
    private static readonly IPNetwork[] Private = new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7" }.Select(IPNetwork.Parse).ToArray();

    public async Task<InvestigationResult> EnrichAsync(InvestigationResult result, CancellationToken cancellationToken)
    {
        if (result.IsDemo) return result;
        var details = new Dictionary<string, IpInformation>(StringComparer.OrdinalIgnoreCase);
        var canonical = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var pending = new List<string>();
        var notices = new List<string>(result.EnrichmentWarnings);
        var policy = networks.Current;
        var addresses = result.Events.SelectMany(e => e.Ips).GroupBy(ip => ip, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(group => group.Count()).Select(group => group.Key);
        foreach (var address in addresses)
        {
            // Apply the current local list before the provider cache so saved changes take effect on the next search.
            if (TryAddress(address, out var parsed))
            {
                if (policy.Match(parsed!)?.IsInternal == true)
                {
                    details[address] = new(parsed!.ToString(), "internal", "Internal Address");
                    continue;
                }
                if (Private.Any(network => network.Contains(parsed!)))
                {
                    details[address] = new(parsed!.ToString(), "private", "Private IP address");
                    continue;
                }
            }
            if (!TryPublicAddress(address, out var ip))
            {
                details[address] = new(address, "not-public", "Special-use or non-public address. Not sent to IPinfo.");
                continue;
            }
            if (policy.Error is not null)
            {
                details[address] = new(ip, "unavailable", "IP lookup skipped: the internal network list is unavailable. Review Connections.");
                continue;
            }
            canonical[address] = ip;
            if (!options.Value.IsConfigured)
                details[address] = new(ip, "not-configured", "IPinfo Lite is not configured.");
            else if (cache.TryGetValue<IpInformation>(ip, out var cached)) details[address] = cached!;
            else if (!pending.Contains(ip, StringComparer.Ordinal)) pending.Add(ip);
        }
        var requested = pending.Take(MaxLookups).ToArray();
        if (policy.Error is not null && details.Values.Any(info => info.Status == "unavailable"))
            notices.Add("IPinfo lookups were skipped because the internal network list could not be loaded. Review and save the list on Connections.");
        var fetched = new Dictionary<string, IpInformation>(StringComparer.Ordinal);
        if (pending.Count > MaxLookups)
            notices.Add($"IPinfo enrichment is limited to {MaxLookups} uncached public IPs per investigation. The most frequent addresses are looked up first.");
        if (requested.Length > 0)
        {
            string? failure = null;
            try
            {
                using var client = clients.CreateClient("IpInfo");
                using var request = new HttpRequestMessage(HttpMethod.Post, "batch/lite") { Content = JsonContent.Create(requested) };
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", options.Value.ApiKey);
                using var response = await client.SendAsync(request, cancellationToken);
                if (!response.IsSuccessStatusCode)
                    failure = response.StatusCode switch
                    {
                        HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => "IPinfo denied access. Check the server's IPinfo Lite API key.",
                        HttpStatusCode.TooManyRequests => "IPinfo is rate limiting lookups. Try a new investigation later.",
                        _ => "IPinfo is unavailable. Event evidence is still available."
                    };
                else
                {
                    using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
                    if (json.RootElement.ValueKind != JsonValueKind.Object) throw new JsonException();
                    var lookupTime = DateTimeOffset.UtcNow;
                    foreach (var ip in requested)
                    {
                        if (!json.RootElement.TryGetProperty(ip, out var item) || item.ValueKind != JsonValueKind.Object) continue;
                        string? Text(string key) => item.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String &&
                            value.GetString() is { Length: > 0 and <= 512 } text ? text : null;
                        // Never attach a provider result for a different IP to the investigated address.
                        if (!TryPublicAddress(Text("ip") ?? "", out var returnedIp) || returnedIp != ip) continue;
                        var entry = new IpInformation(ip, "available", Asn: Text("asn"), Network: Text("as_name"), Domain: Text("as_domain"),
                            Country: Text("country"), CountryCode: Text("country_code"), Continent: Text("continent"), LookedUpAt: lookupTime);
                        if (entry.Asn is null && entry.Network is null && entry.Country is null && entry.CountryCode is null && entry.Continent is null) continue;
                        fetched[ip] = entry;
                        cache.Set(ip, entry, new MemoryCacheEntryOptions { AbsoluteExpirationRelativeToNow = TimeSpan.FromHours(24), Size = 1 });
                    }
                    if (fetched.Count != requested.Length)
                        notices.Add($"IPinfo returned no usable data for {requested.Length - fetched.Count} public IP address(es). Event evidence is unchanged.");
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { failure = "IPinfo lookup timed out. Event evidence is still available."; }
            catch (HttpRequestException) { failure = "IPinfo could not be reached or its response exceeded the size limit. Event evidence is still available."; }
            catch (JsonException) { failure = "IPinfo returned an unreadable response. Event evidence is still available."; }
            if (failure is not null) notices.Add(failure);
            foreach (var ip in requested)
                fetched.TryAdd(ip, new(ip, "unavailable", failure ?? "No usable IPinfo Lite data returned for this address."));
        }
        foreach (var (address, ip) in canonical)
            if (!details.ContainsKey(address))
                details[address] = fetched.GetValueOrDefault(ip) ?? new(ip, "limited", "Not looked up: this investigation reached the IP enrichment limit.");
        foreach (var address in details.Keys.ToArray())
            if (TryAddress(address, out var parsed) && policy.Match(parsed!) is { } named)
                details[address] = details[address] with { NetworkLabel = named.Label, MatchedCidr = named.Cidr, IsInternalNetwork = named.IsInternal };
        return result with { IpDetails = details, EnrichmentWarnings = notices };
    }

    internal static bool TryPublicAddress(string text, out string canonical)
    {
        canonical = "";
        if (!TryAddress(text, out var address)) return false;
        if (address!.AddressFamily == AddressFamily.InterNetworkV6 && !V6Global.Contains(address)) return false;
        if (SpecialUse.Any(network => network.Contains(address))) return false;
        canonical = address.ToString();
        return true;
    }

    private static bool TryAddress(string text, out IPAddress? address)
    {
        address = null;
        if (text.Contains('%') || !text.Contains(':') && (text.Count(c => c == '.') != 3 || text.Any(c => !char.IsAsciiDigit(c) && c != '.') ||
            text.Split('.').Any(part => part.Length > 1 && part[0] == '0')) || !IPAddress.TryParse(text, out address)) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return true;
    }

    public void Dispose() => cache.Dispose();
}
