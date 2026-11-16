using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class IpReputationService
{
    public const int MaxBytes = 5 * 1024 * 1024;
    private const int MaxEntries = 250000;
    private enum Format { Spamhaus, Addresses, Ipsum, Firehol, Networks, TweetFeed }
    private sealed record Feed(string Id, string Name, string Url, string SourceUrl, string Description, Format Format,
        AddressFamily? Family, TimeSpan Interval, TimeSpan MaxAge);
    private static readonly Feed[] Catalog = [
        new("spamhaus-v4", "Spamhaus DROP IPv4", "https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
            "Networks listed by The Spamhaus Project for cybercrime infrastructure.", Format.Spamhaus, AddressFamily.InterNetwork, TimeSpan.FromHours(1), TimeSpan.FromHours(48)),
        new("spamhaus-v6", "Spamhaus DROP IPv6", "https://www.spamhaus.org/drop/drop_v6.json", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
            "Networks listed by The Spamhaus Project for cybercrime infrastructure.", Format.Spamhaus, AddressFamily.InterNetworkV6, TimeSpan.FromHours(1), TimeSpan.FromHours(48)),
        new("blocklist-de", "blocklist.de", "https://lists.blocklist.de/lists/all.txt", "https://www.blocklist.de/en/export.html",
            "IP addresses reported attacking participating systems in the preceding 48 hours.", Format.Addresses, null, TimeSpan.FromMinutes(30), TimeSpan.FromHours(6)),
        new("ipsum", "IPsum (level 3)", "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", "https://github.com/stamparm/ipsum",
            "IP addresses reported by at least three of IPsum's aggregated lists. May overlap other enabled sources.", Format.Ipsum, null, TimeSpan.FromHours(6), TimeSpan.FromHours(48)),
        new("firehol", "FireHOL Level 1", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "https://iplists.firehol.org/firehol_level1.html",
            "Aggregates DROP, DShield, Feodo and fullbogons. Includes unallocated space; a match is not necessarily observed abuse. Private addresses are excluded from reputation checks.", Format.Firehol, AddressFamily.InterNetwork, TimeSpan.FromHours(1), TimeSpan.FromHours(48)),
        new("x4b-vpn-v4", "X4B VPN IPv4", "https://raw.githubusercontent.com/X4BNet/lists_vpn/refs/heads/main/output/vpn/ipv4.txt", "https://github.com/X4BNet/lists_vpn",
            "VPN provider network range. Infrastructure classification, not evidence of malicious activity.", Format.Networks, AddressFamily.InterNetwork, TimeSpan.FromHours(24), TimeSpan.FromHours(48)),
        new("x4b-vpn-v6", "X4B VPN IPv6", "https://raw.githubusercontent.com/X4BNet/lists_vpn/refs/heads/main/output/vpn/ipv6.txt", "https://github.com/X4BNet/lists_vpn",
            "VPN provider network range. Infrastructure classification, not evidence of malicious activity.", Format.Networks, AddressFamily.InterNetworkV6, TimeSpan.FromHours(24), TimeSpan.FromHours(48)),
        new("x4b-datacenter-v4", "X4B Datacenter IPv4", "https://raw.githubusercontent.com/X4BNet/lists_vpn/refs/heads/main/output/datacenter/ipv4.txt", "https://github.com/X4BNet/lists_vpn",
            "Datacenter or hosting network range. Infrastructure classification, not evidence of malicious activity.", Format.Networks, AddressFamily.InterNetwork, TimeSpan.FromHours(24), TimeSpan.FromHours(48)),
        new("x4b-datacenter-v6", "X4B Datacenter IPv6", "https://raw.githubusercontent.com/X4BNet/lists_vpn/refs/heads/main/output/datacenter/ipv6.txt", "https://github.com/X4BNet/lists_vpn",
            "Datacenter or hosting network range. Infrastructure classification, not evidence of malicious activity.", Format.Networks, AddressFamily.InterNetworkV6, TimeSpan.FromHours(24), TimeSpan.FromHours(48)),
        new("tweetfeed", "TweetFeed IPs", "https://api.tweetfeed.live/v1/blocklist/ips.txt", "https://github.com/0xDanielLopez/TweetFeed",
            "IP indicators shared by the security community in TweetFeed's 30-day blocklist. Reports require investigation and can include shared infrastructure.", Format.TweetFeed, null, TimeSpan.FromMinutes(30), TimeSpan.FromHours(6))
    ];
    private sealed record Download(string Body, DateTimeOffset DownloadedAt, DateTimeOffset? LastModified);
    private sealed record Snapshot(Download Download, DateTimeOffset? PublishedAt, string Attribution, IPNetwork[] Networks, HashSet<string> Addresses)
    { public int Count => Networks.Length + Addresses.Count; }
    private sealed record State(Feed Feed, Snapshot? Snapshot = null, DateTimeOffset? AttemptedAt = null, string? Error = null);
    private readonly IHttpClientFactory clients;
    private readonly IpReputationOptions options;
    private readonly string directory;
    private readonly ManagedIpBlocklist? managed;
    private readonly SemaphoreSlim refreshLock = new(1, 1);
    private State[] current;

    public IpReputationService(IHttpClientFactory clients, IOptions<IpReputationOptions> options, string directory, ManagedIpBlocklist? managed = null)
    {
        this.clients = clients; this.options = options.Value; this.directory = directory; this.managed = managed;
        current = Catalog.Select(feed => {
            if (!Enabled(feed)) return new State(feed);
            try
            {
                var path = Path.Combine(directory, feed.Id + ".json");
                if (!File.Exists(path)) return new State(feed);
                if (new FileInfo(path).Length > MaxBytes * 3) throw new FormatException();
                var download = JsonSerializer.Deserialize<Download>(File.ReadAllText(path)) ?? throw new FormatException();
                return new State(feed, Parse(feed, download), download.DownloadedAt);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or FormatException or ArgumentException or KeyNotFoundException or InvalidOperationException)
            { return new State(feed, Error: "Saved list could not be loaded. Awaiting a successful refresh."); }
        }).ToArray();
    }

    private bool Enabled(Feed feed) => options.Enabled && (feed.Format switch {
        Format.Spamhaus => options.Spamhaus, Format.Addresses => options.BlocklistDe, Format.Ipsum => options.Ipsum,
        Format.Firehol => options.Firehol, Format.Networks => feed.Id.StartsWith("x4b-vpn-", StringComparison.Ordinal) ? options.X4BVpn : options.X4BDatacenter,
        Format.TweetFeed => options.TweetFeed, _ => false });
    private static bool Stale(State state, DateTimeOffset now) => state.Snapshot is not { } snapshot ||
        now - snapshot.PublishedAt > state.Feed.MaxAge || now - snapshot.Download.DownloadedAt > state.Feed.MaxAge;
    public IReadOnlyList<ReputationFeed> Feeds => Volatile.Read(ref current).Select(state => Describe(state, DateTimeOffset.UtcNow))
        .Concat(ManagedSnapshot().Feed is { } feed ? [feed] : []).ToArray();
    private (ReputationFeed? Feed, HashSet<string> Addresses) ManagedSnapshot()
    {
        if (managed is null) return (null, []);
        var addresses = new HashSet<string>(StringComparer.Ordinal);
        string? error = null;
        try { addresses.UnionWith(managed.Read().Addresses); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        { error = "The managed blocklist could not be read. Check its server storage and permissions."; }
        return (new("bifrost-managed", "Bifrost IP blocklist", ManagedIpBlocklist.FeedPath, "/Blocklist",
            "Addresses manually listed by Bifrost investigators.", error is null ? "Current" : "Unavailable", addresses.Count,
            null, null, null, null, error), addresses);
    }
    private ReputationFeed Describe(State state, DateTimeOffset now) => new(state.Feed.Id, state.Feed.Name, state.Feed.Url, state.Feed.SourceUrl,
        state.Feed.Description, !Enabled(state.Feed) ? "Disabled" : state.Snapshot is null ? "Unavailable" : Stale(state, now) ? "Stale" : state.Error is not null ? "Refresh failed" : "Current",
        state.Snapshot?.Count ?? 0, state.Snapshot?.PublishedAt, state.Snapshot?.Download.DownloadedAt, state.AttemptedAt, state.Snapshot?.Attribution, state.Error);

    public async Task RefreshAsync(bool requested, CancellationToken cancellationToken)
    {
        if (!await refreshLock.WaitAsync(0, cancellationToken)) return;
        try
        {
            foreach (var previous in Volatile.Read(ref current))
            {
                var now = DateTimeOffset.UtcNow;
                var interval = requested ? TimeSpan.FromMinutes(previous.Feed.Format == Format.TweetFeed ? 15 : 5) : previous.Feed.Interval;
                if (!Enabled(previous.Feed) || now - previous.AttemptedAt < interval) continue;
                State next;
                try
                {
                    using var client = clients.CreateClient("ReputationFeeds");
                    using var response = await client.GetAsync(previous.Feed.Url, cancellationToken);
                    if (!response.IsSuccessStatusCode) throw new HttpRequestException();
                    var body = await response.Content.ReadAsStringAsync(cancellationToken);
                    var download = new Download(body, now, response.Content.Headers.LastModified);
                    var snapshot = Parse(previous.Feed, download);
                    Directory.CreateDirectory(directory);
                    var path = Path.Combine(directory, previous.Feed.Id + ".json");
                    var temporary = path + ".tmp";
                    await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(download), cancellationToken);
                    File.Move(temporary, path, overwrite: true);
                    next = new(previous.Feed, snapshot, now);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                { next = previous with { AttemptedAt = now, Error = "Download timed out. The last good copy is retained." }; }
                catch (Exception error) when (error is HttpRequestException or IOException or UnauthorizedAccessException or JsonException or FormatException or ArgumentException or KeyNotFoundException or InvalidOperationException)
                { next = previous with { AttemptedAt = now, Error = "Download, validation or storage failed. The last good copy is retained." }; }
                Volatile.Write(ref current, Volatile.Read(ref current).Select(state => state.Feed.Id == next.Feed.Id ? next : state).ToArray());
            }
        }
        finally { refreshLock.Release(); }
    }

    private static Snapshot Parse(Feed feed, Download download)
    {
        if (download.Body is null || System.Text.Encoding.UTF8.GetByteCount(download.Body) > MaxBytes ||
            download.DownloadedAt > DateTimeOffset.UtcNow.AddMinutes(5)) throw new FormatException();
        var networks = new HashSet<IPNetwork>();
        var addresses = new HashSet<string>(StringComparer.Ordinal);
        DateTimeOffset? published = null;
        string attribution = "Source: " + feed.Name + ". A match is an investigation lead, not a verdict about every connection.";
        int? expectedCount = null;
        using var reader = new StringReader(download.Body);
        var rows = 0; var indicatorRows = 0;
        while (reader.ReadLine() is { } line)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (++rows > MaxEntries + 100 || line.Length > 8192) throw new FormatException();
            if (feed.Format != Format.Spamhaus)
            {
                var value = line.Trim();
                if (feed.Format is Format.Ipsum or Format.Firehol or Format.Networks or Format.TweetFeed && value.StartsWith('#'))
                {
                    if (feed.Format == Format.Ipsum && value.StartsWith("# Last update:", StringComparison.Ordinal))
                        published = SourceDate(value[14..]);
                    if (feed.Format == Format.Firehol && value.StartsWith("# Source File Date:", StringComparison.Ordinal))
                        published = DateTimeOffset.ParseExact(value[19..].Trim(), "ddd MMM d HH:mm:ss 'UTC' yyyy", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
                    if (feed.Format == Format.TweetFeed && value.StartsWith("# Updated:", StringComparison.Ordinal))
                        published = SourceDate(value[10..]);
                    if (feed.Format == Format.TweetFeed && value.StartsWith("# Entries:", StringComparison.Ordinal))
                    {
                        if (!int.TryParse(value[10..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var total) || total > MaxEntries) throw new FormatException();
                        expectedCount = total;
                    }
                    continue;
                }
                var count = 1;
                if (feed.Format == Format.Ipsum)
                {
                    var parts = value.Split('\t');
                    if (parts.Length != 2 || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out count) || count < 1) throw new FormatException();
                    value = parts[0];
                }
                if (feed.Format is Format.Firehol or Format.Networks && value.Contains('/'))
                {
                    if (!IPNetwork.TryParse(value, out var network) || network.PrefixLength == 0 || network.BaseAddress.AddressFamily != feed.Family) throw new FormatException();
                    if (feed.Format == Format.Networks && !network.BaseAddress.Equals(IPAddress.Parse(value[..value.IndexOf('/')]))) throw new FormatException();
                    networks.Add(network);
                    continue;
                }
                if (InvestigationSearch.ValidationError(value, InvestigationKind.IP) is not null) throw new FormatException();
                var ip = IPAddress.Parse(value);
                if (feed.Family is not null && ip.AddressFamily != feed.Family) throw new FormatException();
                if (feed.Format == Format.Ipsum && count < 3) continue;
                addresses.Add((ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString());
                if (feed.Format == Format.TweetFeed) indicatorRows++;
                continue;
            }
            using var json = JsonDocument.Parse(line);
            var item = json.RootElement;
            if (item.TryGetProperty("type", out var type) && type.GetString() == "metadata")
            {
                if (published is not null) throw new FormatException();
                published = DateTimeOffset.FromUnixTimeSeconds(item.GetProperty("timestamp").GetInt64());
                expectedCount = item.GetProperty("records").GetInt32();
                attribution = item.GetProperty("copyright").GetString() ?? throw new FormatException();
                if (attribution.Length > 512) throw new FormatException();
            }
            else
            {
                var value = item.GetProperty("cidr").GetString();
                if (value is null || !IPNetwork.TryParse(value, out var network) || network.PrefixLength == 0 ||
                    network.BaseAddress.AddressFamily != feed.Family || !IpInfoService.TryPublicAddress(network.BaseAddress.ToString(), out _)) throw new FormatException();
                networks.Add(network);
                indicatorRows++;
            }
        }
        published ??= feed.Format is Format.Addresses or Format.Networks or Format.TweetFeed ? download.LastModified : null;
        // X4B supplies no publication timestamp; only download age can establish freshness.
        if (published is null && feed.Format != Format.Networks || published > DateTimeOffset.UtcNow.AddMinutes(5) ||
            networks.Count + addresses.Count == 0 || feed.Format == Format.Spamhaus && expectedCount != indicatorRows ||
            feed.Format == Format.TweetFeed && expectedCount is not null && expectedCount != indicatorRows) throw new FormatException();
        return new(download, published, attribution, networks.ToArray(), addresses);
    }

    private static DateTimeOffset SourceDate(string value)
    {
        // IPsum uses RFC-like offsets without a colon; .NET expects +01:00.
        value = value.Trim();
        if (value.Length >= 5 && value[^5] is '+' or '-' && !value[^5..].Contains(':')) value = value.Insert(value.Length - 2, ":");
        return DateTimeOffset.Parse(value.Replace(" UTC", " +00:00"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
    }

    public InvestigationResult Enrich(InvestigationResult result, AuthenticationNetworkPolicy policy, string? investigatedIp = null)
    {
        if (result.IsDemo) return result;
        var states = Volatile.Read(ref current).Where(state => Enabled(state.Feed)).ToArray();
        var now = DateTimeOffset.UtcNow;
        var local = ManagedSnapshot();
        var details = new Dictionary<string, IpReputation>(StringComparer.OrdinalIgnoreCase);
        foreach (var address in result.Events.SelectMany(item => item.Ips).Concat(investigatedIp is null ? [] : new[] { investigatedIp }).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var named = IPAddress.TryParse(address, out var parsedAddress) ? policy.Match(parsedAddress) : null;
            var isPublic = IpInfoService.TryPublicAddress(address, out var ip);
            if (!isPublic)
            {
                if (parsedAddress is null)
                { details[address] = new(address, "not-public", "Invalid IP address.", [], now, false, PublicFeedsApplicable: false); continue; }
                ip = (parsedAddress.IsIPv4MappedToIPv6 ? parsedAddress.MapToIPv4() : parsedAddress).ToString();
                if (local.Feed is null)
                { details[address] = new(ip, "not-public", "Private or special-use address. Public reputation checks do not apply.", [], now, false, named?.Label, named?.Cidr, named?.IsInternal, false); continue; }
            }
            var parsed = IPAddress.Parse(ip);
            var canCheck = isPublic && policy.Error is null && named?.IsInternal != true;
            var matches = new List<ReputationMatch>();
            if (local.Addresses.Contains(ip) && local.Feed is { } localFeed)
                matches.Add(new(localFeed.Name, localFeed.SourceUrl, ip, localFeed.Description, null, now, false));
            foreach (var state in isPublic ? states : [])
            {
                if (state.Snapshot is not { } snapshot) continue;
                var indicators = snapshot.Networks.Where(network => network.Contains(parsed)).Select(network => network.ToString());
                if (snapshot.Addresses.Contains(ip)) indicators = indicators.Append(ip);
                foreach (var indicator in indicators) matches.Add(new(state.Feed.Name, state.Feed.SourceUrl, indicator, state.Feed.Description,
                    snapshot.PublishedAt, snapshot.Download.DownloadedAt, Stale(state, now)));
            }
            var incomplete = local.Feed?.Error is not null || (isPublic && states.Any(state => Stale(state, now) || state.Error is not null));
            var status = matches.Count > 0 ? "listed" : states.Length == 0 && local.Feed is null ? "disabled" : incomplete ? "unknown" : "not-listed";
            var message = status switch {
                "listed" => "Matched IP reputation lists." + (incomplete ? " Some sources are stale or unavailable." : ""),
                "disabled" => "Local reputation lists are disabled.",
                "unknown" => "No matches in available copies. Coverage is incomplete: a list is stale or unavailable.",
                _ => "No matches in the checked lists. This does not establish that the IP is safe."
            };
            if (!isPublic) message += " Private or special-use address: only the managed list is checked.";
            else if (!canCheck) message += policy.Error is null ? " Internal Address: no external reputation lookup." : " External lookup paused until expected networks are configured.";
            details[address] = new(ip, status, message, matches, now, canCheck, named?.Label, named?.Cidr, named?.IsInternal, isPublic);
        }
        return result with { IpReputations = details, ReputationFeeds = states.Select(state => Describe(state, now)).Concat(local.Feed is { } feed ? [feed] : []).ToArray() };
    }
}

public sealed class ReputationRefreshWorker(IpReputationService reputation, ApplePrivateRelayService privateRelay, AccessMode access) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (access.LocalDemo) return;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.WhenAll(reputation.RefreshAsync(false, stoppingToken), privateRelay.RefreshAsync(false, stoppingToken));
                await Task.Delay(TimeSpan.FromMinutes(5), stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }
}
