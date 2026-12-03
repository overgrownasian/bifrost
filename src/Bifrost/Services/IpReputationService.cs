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
    private enum Format { Spamhaus, Addresses, Ipsum, Firehol, Networks, TweetFeed, Edl }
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
    private sealed record Download(string Body, DateTimeOffset DownloadedAt, DateTimeOffset? LastModified, string? SourceHash = null);
    private sealed record Snapshot(Download Download, DateTimeOffset? PublishedAt, string Attribution, IPNetwork[] Networks, HashSet<string> Addresses)
    { public EdlRange[] Ranges { get; init; } = []; public int Count => Networks.Length + Addresses.Count + Ranges.Length; }
    private sealed record EdlRange(IPAddress Start, IPAddress End)
    {
        public bool Contains(IPAddress ip) => ip.AddressFamily == Start.AddressFamily && ip.GetAddressBytes().AsSpan().SequenceCompareTo(Start.GetAddressBytes()) >= 0 && ip.GetAddressBytes().AsSpan().SequenceCompareTo(End.GetAddressBytes()) <= 0;
        public override string ToString() => Start + "-" + End;
    }
    private sealed record State(Feed Feed, Snapshot? Snapshot = null, DateTimeOffset? AttemptedAt = null, string? Error = null);
    private readonly IHttpClientFactory clients;
    private readonly IpReputationOptions options;
    private readonly string directory;
    private readonly ManagedIpBlocklist? managed;
    private readonly IpFeedSettings settings;
    private readonly CustomIpSources? customSources;
    private readonly TimeProvider clock;
    private readonly object stateLock = new();
    private long customRevision = long.MinValue;
    private readonly SemaphoreSlim refreshLock = new(1, 1);
    private State[] current;

    public IpReputationService(IHttpClientFactory clients, IOptions<IpReputationOptions> options, string directory, ManagedIpBlocklist? managed = null, IpFeedSettings? settings = null, CustomIpSources? customSources = null, TimeProvider? clock = null)
    {
        this.clients = clients; this.options = options.Value; this.directory = directory; this.managed = managed;
        this.settings = settings ?? new IpFeedSettings(Path.Combine(directory, "source-settings.json"));
        this.customSources = customSources; this.clock = clock ?? TimeProvider.System;
        current = Catalog.Select(Load).ToArray();
        ReadStates();
    }
    private static string SourceHash(Feed feed) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(feed.Url)));
    private State Load(Feed feed)
    {
            try
            {
                var path = Path.Combine(directory, feed.Id + ".json");
                if (!File.Exists(path)) return new State(feed);
                if (new FileInfo(path).Length > MaxBytes * 3) throw new FormatException();
                var download = JsonSerializer.Deserialize<Download>(File.ReadAllText(path)) ?? throw new FormatException();
                if (feed.Format == Format.Edl && download.SourceHash != SourceHash(feed)) return new State(feed);
                return new State(feed, Parse(feed, download), download.DownloadedAt);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or FormatException or ArgumentException or KeyNotFoundException or InvalidOperationException)
            { return new State(feed, Error: "Saved list could not be loaded. Awaiting a successful refresh."); }
    }
    private State[] ReadStates()
    {
        lock (stateLock)
        {
            if (customSources is null || customRevision == customSources.Current.Revision) return current;
            var saved = customSources.Current;
            current = current.Where(s => s.Feed.Format != Format.Edl).Concat(saved.Sources.Select(source => {
                var feed = new Feed(source.Id, source.Name, source.Url, new Uri(source.Url).GetLeftPart(UriPartial.Authority), "Custom IP watchlist.", Format.Edl, null,
                    TimeSpan.FromMinutes(source.IntervalMinutes), TimeSpan.FromMinutes(Math.Max(60, source.IntervalMinutes * 2)));
                var existing = current.FirstOrDefault(s => s.Feed.Id == source.Id && s.Feed.Url == source.Url);
                return existing is null ? Load(feed) : existing with { Feed = feed };
            })).ToArray();
            customRevision = saved.Revision;
            return current;
        }
    }
    private void Update(State next)
    {
        lock (stateLock) current = ReadStates().Select(s => s.Feed == next.Feed ? next : s).ToArray();
    }

    private bool Enabled(Feed feed) => options.Enabled && (feed.Format == Format.Edl ? customSources?.Current.Sources.Any(s => s.Id == feed.Id && s.Enabled) == true : settings.Enabled(feed.Id, feed.Format switch {
        Format.Spamhaus => options.Spamhaus, Format.Addresses => options.BlocklistDe, Format.Ipsum => options.Ipsum,
        Format.Firehol => options.Firehol, Format.Networks => feed.Id.StartsWith("x4b-vpn-", StringComparison.Ordinal) ? options.X4BVpn : options.X4BDatacenter,
        Format.TweetFeed => options.TweetFeed, _ => false }));
    public string? SettingsError => settings.Error;
    public async Task SetEnabledAsync(string id, bool enabled, CancellationToken ct, string actor = "Server")
    {
        if (!ReadStates().Any(state => state.Feed.Id == id) && !(id == "bifrost-managed" && managed is not null)) throw new ArgumentException("Unknown IP source.");
        if (id != "bifrost-managed" && !options.Enabled) throw new InvalidOperationException("External IP sources are disabled by the server's IpReputation:Enabled setting.");
        if (id.StartsWith("custom-", StringComparison.Ordinal)) customSources!.SetEnabled(id, enabled, actor);
        else await settings.SetEnabledAsync(id, enabled, ct, actor);
    }
    private static bool Stale(State state, DateTimeOffset now) => state.Snapshot is not { } snapshot ||
        now - snapshot.PublishedAt > state.Feed.MaxAge || now - snapshot.Download.DownloadedAt > state.Feed.MaxAge;
    public IReadOnlyList<ReputationFeed> Feeds => ReadStates().Select(state => Describe(state, clock.GetUtcNow()))
        .Concat(ManagedSnapshot(includeDisabled: true).Feed is { } feed ? [feed] : []).ToArray();
    private (ReputationFeed? Feed, HashSet<string> Addresses) ManagedSnapshot(bool includeDisabled = false)
    {
        if (managed is null) return (null, []);
        var enabled = settings.Enabled("bifrost-managed");
        if (!enabled && !includeDisabled) return (null, []);
        var addresses = new HashSet<string>(StringComparer.Ordinal);
        string? error = null;
        try { addresses.UnionWith(managed.Read().Addresses); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        { error = "The managed blocklist could not be read. Check its server storage and permissions."; }
        return (new("bifrost-managed", "Bifrost IP blocklist", ManagedIpBlocklist.FeedPath, "/Blocklist",
            "Addresses manually listed by Bifrost investigators.", !enabled ? "Disabled" : error is null ? "Current" : "Unavailable", addresses.Count,
            null, null, null, null, error), addresses);
    }
    private ReputationFeed Describe(State state, DateTimeOffset now) => new(state.Feed.Id, state.Feed.Name, state.Feed.Format == Format.Edl ? state.Feed.SourceUrl : state.Feed.Url, state.Feed.SourceUrl,
        state.Feed.Description, !Enabled(state.Feed) ? "Disabled" : state.Snapshot is null ? "Unavailable" : Stale(state, now) ? "Stale" : state.Error is not null ? "Refresh failed" : "Current",
        state.Snapshot?.Count ?? 0, state.Snapshot?.PublishedAt, state.Snapshot?.Download.DownloadedAt, state.AttemptedAt, state.Feed.Format == Format.Edl ? null : state.Snapshot?.Attribution, state.Error) {
            CanToggle = options.Enabled, IsCustom = state.Feed.Format == Format.Edl, RefreshMinutes = (int)state.Feed.Interval.TotalMinutes,
            NextRefreshAt = Enabled(state.Feed) ? (state.AttemptedAt + state.Feed.Interval ?? now) : null };

    public Task RefreshAsync(bool requested, CancellationToken cancellationToken) => RefreshCoreAsync(requested, null, cancellationToken);
    public Task<string> RefreshSourceAsync(string id, CancellationToken ct)
    {
        if (!ReadStates().Any(state => state.Feed.Id == id)) throw new ArgumentException("Unknown downloadable IP source.");
        return RefreshCoreAsync(true, id, ct);
    }
    private async Task<string> RefreshCoreAsync(bool requested, string? sourceId, CancellationToken cancellationToken)
    {
        if (!await refreshLock.WaitAsync(0, cancellationToken)) return "An IP source refresh is already running. Try again when it finishes.";
        var message = "IP source refresh finished.";
        try
        {
            foreach (var previous in ReadStates().Where(state => sourceId is null || state.Feed.Id == sourceId))
            {
                var now = clock.GetUtcNow();
                var interval = requested ? TimeSpan.FromMinutes(previous.Feed.Format == Format.TweetFeed ? 15 : 5) : previous.Feed.Interval;
                if (!Enabled(previous.Feed)) { message = previous.Feed.Name + " is disabled; no download was requested."; continue; }
                if (now - previous.AttemptedAt < interval)
                { message = previous.Feed.Name + $" was recently checked. Manual refreshes are limited to once every {interval.TotalMinutes:0} minutes."; continue; }
                State next;
                Update(previous with { AttemptedAt = now });
                try
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken); timeout.CancelAfter(TimeSpan.FromSeconds(30));
                    using var client = clients.CreateClient(previous.Feed.Format == Format.Edl ? "CustomEdlFeeds" : "ReputationFeeds");
                    using var response = previous.Feed.Format == Format.Edl ? await EdlHttp.GetAsync(client, previous.Feed.Url, timeout.Token) : await client.GetAsync(previous.Feed.Url, timeout.Token);
                    if (!response.IsSuccessStatusCode)
                    {
                        if (previous.Feed.Format == Format.Edl) throw new SettingsException($"Feed returned HTTP {(int)response.StatusCode}. Check the URL and the feed server's access rules.");
                        throw new HttpRequestException();
                    }
                    var body = await response.Content.ReadAsStringAsync(cancellationToken);
                    var download = new Download(body, now, response.Content.Headers.LastModified, previous.Feed.Format == Format.Edl ? SourceHash(previous.Feed) : null);
                    var snapshot = Parse(previous.Feed, download);
                    // A source switched off during a download must not publish that download.
                    if (!Enabled(previous.Feed) || !ReadStates().Any(s => s.Feed == previous.Feed)) { message = previous.Feed.Name + " changed or was disabled; its download was discarded."; continue; }
                    Directory.CreateDirectory(directory);
                    var path = Path.Combine(directory, previous.Feed.Id + ".json");
                    var temporary = path + ".tmp";
                    await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(download), cancellationToken);
                    File.Move(temporary, path, overwrite: true);
                    next = new(previous.Feed, snapshot, now);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                { next = previous with { AttemptedAt = now, Error = "Download timed out. The last good copy is retained." }; }
                catch (SettingsException error) when (previous.Feed.Format == Format.Edl)
                { next = previous with { AttemptedAt = now, Error = error.Message + " The last good copy is retained." }; }
                catch (FormatException) when (previous.Feed.Format == Format.Edl)
                { next = previous with { AttemptedAt = now, Error = "The feed is not a valid IP EDL. Check its format and size. The last good copy is retained." }; }
                catch (Exception error) when (error is HttpRequestException or IOException or UnauthorizedAccessException or JsonException or FormatException or ArgumentException or KeyNotFoundException or InvalidOperationException or SettingsException)
                { next = previous with { AttemptedAt = now, Error = "Download, validation or storage failed. The last good copy is retained." }; }
                Update(next);
                message = next.Feed.Name + (next.Error is null ? " refreshed." : " could not be refreshed. The last good copy was retained.");
            }
            return message;
        }
        finally { refreshLock.Release(); }
    }

    private static Snapshot Parse(Feed feed, Download download)
    {
        if (download.Body is null || System.Text.Encoding.UTF8.GetByteCount(download.Body) > MaxBytes ||
            download.DownloadedAt > DateTimeOffset.UtcNow.AddMinutes(5)) throw new FormatException();
        if (feed.Format == Format.Edl) return ParseEdl(feed, download);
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

    private static Snapshot ParseEdl(Feed feed, Download download)
    {
        var networks = new HashSet<IPNetwork>(); var addresses = new HashSet<string>(StringComparer.Ordinal); var ranges = new HashSet<EdlRange>();
        using var reader = new StringReader(download.Body.TrimStart('\uFEFF'));
        var rows = 0;
        while (reader.ReadLine() is { } line)
        {
            if (++rows > MaxEntries + 100 || line.Length > 8192) throw new FormatException();
            var trimmed = line.Trim(); if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;
            var token = trimmed.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries)[0];
            IPAddress Address(string value)
            {
                if (InvestigationSearch.ValidationError(value, InvestigationKind.IP) is not null) throw new FormatException();
                var ip = IPAddress.Parse(value); return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
            }
            if (token.Contains('/'))
            {
                var ip = Address(token[..token.IndexOf('/')]);
                if (!IPNetwork.TryParse(token, out var network) || network.PrefixLength == 0 || !network.BaseAddress.Equals(ip)) throw new FormatException();
                networks.Add(network);
            }
            else if (token.Contains('-'))
            {
                var pair = token.Split('-'); if (pair.Length != 2) throw new FormatException();
                var first = Address(pair[0]); var last = Address(pair[1]);
                if (first.AddressFamily != last.AddressFamily || first.GetAddressBytes().AsSpan().SequenceCompareTo(last.GetAddressBytes()) > 0) throw new FormatException();
                ranges.Add(new(first, last));
            }
            else addresses.Add(Address(token).ToString());
            if (networks.Count + addresses.Count + ranges.Count > MaxEntries) throw new FormatException();
        }
        // Empty EDLs intentionally clear their prior indicators after a successful download.
        return new(download, null, "Custom source: " + feed.Name, networks.ToArray(), addresses) { Ranges = ranges.ToArray() };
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
        var states = ReadStates().Where(state => Enabled(state.Feed)).ToArray();
        var now = clock.GetUtcNow();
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
                indicators = indicators.Concat(snapshot.Ranges.Where(range => range.Contains(parsed)).Select(range => range.ToString()));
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
                await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }
}
