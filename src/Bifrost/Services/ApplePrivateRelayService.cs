using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class ApplePrivateRelayService
{
    public const string SourceId = "apple-private-relay";
    public const string FeedUrl = "https://mask-api.icloud.com/egress-ip-ranges.csv";
    public const string SourceUrl = "https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/";
    public const int MaxBytes = 32 * 1024 * 1024;
    private sealed record Download(string Body, DateTimeOffset DownloadedAt);
    private sealed record PrefixGroup(int Length, HashSet<IPNetwork> Networks);
    private sealed record Snapshot(DateTimeOffset DownloadedAt, int Count, PrefixGroup[] V4, PrefixGroup[] V6);
    private sealed record State(Snapshot? Snapshot = null, DateTimeOffset? AttemptedAt = null, string? Error = null);
    private readonly IHttpClientFactory clients;
    private readonly bool configuredEnabled;
    private readonly IpFeedSettings settings;
    private bool enabled => configuredEnabled && settings.Enabled(SourceId);
    public bool CanToggle => configuredEnabled;
    public string? SettingsError => settings.Error;
    private readonly string path;
    private readonly TimeProvider clock;
    private readonly SemaphoreSlim refreshLock = new(1, 1);
    private State current = new();

    public ApplePrivateRelayService(IHttpClientFactory clients, IOptions<ApplePrivateRelayOptions> options, string directory, TimeProvider clock, IpFeedSettings? settings = null)
    {
        this.clients = clients; configuredEnabled = options.Value.Enabled; this.clock = clock;
        this.settings = settings ?? new IpFeedSettings(Path.Combine(directory, "source-settings.json"));
        path = Path.Combine(directory, "apple-private-relay.json");
        if (!File.Exists(path)) return;
        try
        {
            if (new FileInfo(path).Length > MaxBytes * 3) throw new FormatException();
            var download = JsonSerializer.Deserialize<Download>(File.ReadAllText(path)) ?? throw new FormatException();
            current = new(Parse(download), download.DownloadedAt);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or FormatException or ArgumentException)
        { current = new(Error: "Saved Apple ranges could not be loaded. Refresh the feed."); }
    }

    private bool Stale(Snapshot snapshot) => clock.GetUtcNow() - snapshot.DownloadedAt > TimeSpan.FromHours(48);
    public PrivateRelayFeed Feed
    {
        get
        {
            var state = Volatile.Read(ref current);
            return new(!enabled ? "Disabled" : state.Snapshot is null ? "Unavailable" : Stale(state.Snapshot) ? "Stale" : state.Error is not null ? "Refresh failed" : "Current",
                state.Snapshot?.Count ?? 0, state.Snapshot?.DownloadedAt, state.Error);
        }
    }

    public Task SetEnabledAsync(bool value, CancellationToken ct, string actor = "Server")
    {
        if (!configuredEnabled) throw new InvalidOperationException("Apple's feed is disabled by the server's ApplePrivateRelay:Enabled setting.");
        return settings.SetEnabledAsync(SourceId, value, ct, actor);
    }
    public Task RefreshAsync(bool requested, CancellationToken cancellationToken) => RefreshCoreAsync(requested, cancellationToken);
    public Task<string> RefreshSourceAsync(CancellationToken ct) => RefreshCoreAsync(true, ct);
    private async Task<string> RefreshCoreAsync(bool requested, CancellationToken cancellationToken)
    {
        if (!enabled) return "Apple iCloud Private Relay is disabled; no download was requested.";
        if (!await refreshLock.WaitAsync(0, cancellationToken)) return "Apple's feed is already refreshing. Try again when it finishes.";
        try
        {
            var before = Volatile.Read(ref current);
            var now = clock.GetUtcNow();
            if (now - before.AttemptedAt < (requested ? TimeSpan.FromMinutes(5) : TimeSpan.FromHours(24))) return "Apple's feed was recently checked. Manual refreshes are limited to once every five minutes.";
            Volatile.Write(ref current, before with { AttemptedAt = now });
            try
            {
                using var client = clients.CreateClient("ApplePrivateRelay");
                using var response = await client.GetAsync(FeedUrl, cancellationToken);
                response.EnsureSuccessStatusCode();
                var download = new Download(await response.Content.ReadAsStringAsync(cancellationToken), now);
                var snapshot = Parse(download);
                if (!enabled) return "Apple's feed was disabled; its download was discarded.";
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                await File.WriteAllTextAsync(path + ".tmp", JsonSerializer.Serialize(download), cancellationToken);
                File.Move(path + ".tmp", path, overwrite: true);
                Volatile.Write(ref current, new(snapshot, now));
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { Volatile.Write(ref current, before with { AttemptedAt = now, Error = "Apple range download timed out. The last good copy is retained." }); }
            catch (Exception error) when (error is HttpRequestException or IOException or UnauthorizedAccessException or FormatException or ArgumentException)
            { Volatile.Write(ref current, before with { AttemptedAt = now, Error = "Apple range download or validation failed. The last good copy is retained." }); }
            return Volatile.Read(ref current).Error is null ? "Apple iCloud Private Relay refreshed." : "Apple's feed could not be refreshed. The last good copy was retained.";
        }
        finally { refreshLock.Release(); }
    }

    private Snapshot Parse(Download download)
    {
        if (download.Body is null || Encoding.UTF8.GetByteCount(download.Body) > MaxBytes || download.DownloadedAt > clock.GetUtcNow().AddMinutes(5)) throw new FormatException();
        var networks = new HashSet<IPNetwork>();
        using var reader = new StringReader(download.Body);
        var rows = 0;
        while (reader.ReadLine() is { } line)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (++rows > 500000 || line.Length > 4096) throw new FormatException();
            // Only the first CSV column is used; Apple's location hints are not user location evidence.
            var comma = line.IndexOf(',');
            if (comma <= 0 || line.Count(c => c == ',') < 3) throw new FormatException();
            var prefix = line[..comma].Trim().TrimStart('\uFEFF');
            var slash = prefix.IndexOf('/');
            if (slash <= 0 || !IPNetwork.TryParse(prefix, out var network) || network.PrefixLength == 0 ||
                !IpInfoService.TryPublicAddress(prefix[..slash], out var address) || !network.BaseAddress.Equals(IPAddress.Parse(address)) ||
                network.BaseAddress.IsIPv4MappedToIPv6) throw new FormatException();
            networks.Add(network);
        }
        if (networks.Count == 0) throw new FormatException();
        PrefixGroup[] Index(AddressFamily family) => networks.Where(n => n.BaseAddress.AddressFamily == family)
            .GroupBy(n => n.PrefixLength).OrderByDescending(g => g.Key).Select(g => new PrefixGroup(g.Key, g.ToHashSet())).ToArray();
        return new(download.DownloadedAt, networks.Count, Index(AddressFamily.InterNetwork), Index(AddressFamily.InterNetworkV6));
    }

    private PrivateRelayMatch? Match(string address, Snapshot snapshot)
    {
        if (!IpInfoService.TryPublicAddress(address, out var canonical)) return null;
        var ip = IPAddress.Parse(canonical);
        var groups = ip.AddressFamily == AddressFamily.InterNetwork ? snapshot.V4 : snapshot.V6;
        Span<byte> bytes = stackalloc byte[16];
        // Prefix buckets avoid scanning hundreds of thousands of Apple ranges for every IP.
        foreach (var group in groups)
        {
            ip.TryWriteBytes(bytes, out var length);
            for (var i = 0; i < length; i++) bytes[i] &= (byte)(255 << (8 - Math.Clamp(group.Length - i * 8, 0, 8)));
            var network = new IPNetwork(new IPAddress(bytes[..length]), group.Length);
            if (group.Networks.Contains(network)) return new(network.ToString(), snapshot.DownloadedAt, Stale(snapshot));
        }
        return null;
    }

    public InvestigationResult Enrich(InvestigationResult result, string? investigatedIp = null)
    {
        if (result.IsDemo) return result;
        var snapshot = enabled ? Volatile.Read(ref current).Snapshot : null;
        var details = result.IpDetails.ToDictionary(pair => pair.Key, pair => pair.Value with { PrivateRelay = null }, StringComparer.OrdinalIgnoreCase);
        if (snapshot is not null)
            foreach (var ip in result.Events.SelectMany(e => e.Ips).Concat(investigatedIp is null ? [] : new[] { investigatedIp }).Distinct(StringComparer.OrdinalIgnoreCase))
                if (Match(ip, snapshot) is { } match)
                    details[ip] = (details.GetValueOrDefault(ip) ?? new IpInformation(ip, "not-looked-up")) with { PrivateRelay = match };
        return result with { IpDetails = details };
    }
}
