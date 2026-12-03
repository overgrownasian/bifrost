using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed record AuthenticationNetworkPolicy(IReadOnlyList<NamedNetwork> Networks, string Version, string? Error = null)
{
    private readonly (NamedNetwork Entry, IPNetwork Range)[] ordered = Networks.Select(entry => (Entry: entry, Range: IPNetwork.Parse(entry.Cidr)))
        .OrderByDescending(pair => pair.Range.PrefixLength).ToArray();
    public IReadOnlyList<string> Ranges => Networks.Where(entry => entry.IsInternal).Select(entry => entry.Cidr).ToArray();
    public NamedNetwork? Match(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return ordered.FirstOrDefault(pair => pair.Range.Contains(address)).Entry;
    }
}

public sealed class AuthenticationNetworks
{
    private sealed record NetworkFile(int SchemaVersion, NamedNetwork[] Networks);
    private readonly string filePath;
    private readonly SecureSettings? settings;
    private long settingsRevision = -1;
    private readonly SemaphoreSlim saveLock = new(1, 1);
    private AuthenticationNetworkPolicy current;
    public AuthenticationNetworkPolicy Current => Volatile.Read(ref current);

    public AuthenticationNetworks(SecureSettings settings, string legacyPath, IEnumerable<string> defaults) : this(legacyPath, defaults)
    {
        this.settings = settings;
        if (settings.Read("networks") is { } saved)
        {
            settingsRevision = saved.Revision;
            var document = JsonSerializer.Deserialize<NetworkFile>(saved.Json) ?? throw new SettingsException("The saved network settings are invalid.");
            if (document.SchemaVersion != 1) throw new SettingsException("The saved network settings version is unsupported.");
            current = Policy(document.Networks);
        }
        else if (current.Error is null)
            settingsRevision = settings.Write("networks", JsonSerializer.Serialize(new NetworkFile(1, current.Networks.ToArray())), -1, "Server migration", "networks", ["Named networks"]);
    }

    public AuthenticationNetworks(string filePath, IEnumerable<string> defaults)
    {
        this.filePath = filePath;
        try
        {
            if (File.Exists(filePath) && new FileInfo(filePath).Length > 131072) throw new FormatException();
            if (!File.Exists(filePath) && !defaults.Any())
            {
                current = new([], "unconfigured", "No expected networks are configured. Add this organization's ranges in Settings to enable network checks and public IP enrichment.");
                return;
            }
            if (!File.Exists(filePath)) current = Policy(Legacy(defaults));
            else
            {
                using var json = JsonDocument.Parse(File.ReadAllText(filePath));
                if (json.RootElement.ValueKind == JsonValueKind.Array)
                    current = Policy(Legacy(json.RootElement.Deserialize<string[]>() ?? throw new FormatException()));
                else
                {
                    var saved = json.RootElement.Deserialize<NetworkFile>();
                    if (saved is null || saved.SchemaVersion != 1 || saved.Networks is null) throw new FormatException();
                    current = Policy(saved.Networks);
                }
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or FormatException or InvalidOperationException)
        { current = new([], "unavailable", "Expected authentication networks could not be loaded. Review and save the list in Settings; network checks are unavailable until it is fixed."); }
    }

    public static string[] Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > 8192) throw new FormatException("Enter at least one CIDR range, up to 8,192 characters.");
        var entries = text.Split(['\r', '\n', ' ', '\t', ',', ';'], StringSplitOptions.RemoveEmptyEntries);
        if (entries.Length == 0) throw new FormatException("Enter at least one CIDR range.");
        if (entries.Length > 128) throw new FormatException("Use at most 128 CIDR ranges.");
        var result = new List<string>();
        foreach (var entry in entries)
        {
            if (!entry.Contains('/') || !IPNetwork.TryParse(entry, out var network) ||
                InvestigationSearch.ValidationError(entry[..entry.IndexOf('/')], InvestigationKind.IP) is not null ||
                !IPAddress.TryParse(entry[..entry.IndexOf('/')], out var address) || address.IsIPv4MappedToIPv6 || !address.Equals(network.BaseAddress))
                throw new FormatException($"Invalid CIDR range: {entry}. Use a network address such as 204.113.154.0/23.");
            var value = network.ToString();
            if (!result.Contains(value, StringComparer.OrdinalIgnoreCase)) result.Add(value);
        }
        return result.ToArray();
    }

    private static NamedNetwork[] Legacy(IEnumerable<string> ranges)
    {
        var values = ranges.ToArray();
        if (values.Any(string.IsNullOrWhiteSpace)) throw new FormatException("A saved CIDR range is empty.");
        return Parse(string.Join('\n', values)).Select(cidr => new NamedNetwork(cidr, "Internal Address", true)).ToArray();
    }
    private static AuthenticationNetworkPolicy Policy(IEnumerable<NamedNetwork> entries)
    {
        var values = entries.ToArray();
        if (values.Length is < 1 or > 128) throw new FormatException("Use between 1 and 128 named CIDR ranges.");
        var canonical = new List<NamedNetwork>();
        foreach (var entry in values)
        {
            if (entry is null || string.IsNullOrWhiteSpace(entry.Cidr) || entry.Cidr.Trim().Length > 49 ||
                string.IsNullOrWhiteSpace(entry.Label) || entry.Label.Length > 80 || entry.Label.Any(char.IsControl))
                throw new FormatException("Each range needs one CIDR and a label of 1–80 characters, without control characters.");
            var cidr = entry.Cidr.Trim();
            if (cidr.Any(char.IsWhiteSpace) || cidr.Contains(',') || cidr.Contains(';'))
                throw new FormatException("Enter one CIDR range per row.");
            var parsed = Parse(cidr);
            if (canonical.Any(existing => existing.Cidr == parsed[0])) throw new FormatException($"Duplicate CIDR range: {parsed[0]}. Keep one label and classification for each range.");
            canonical.Add(entry with { Cidr = parsed[0], Label = entry.Label.Trim() });
        }
        return new(Array.AsReadOnly(canonical.ToArray()), Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(canonical)))));
    }

    public Task SaveAsync(string text, string version, CancellationToken cancellationToken) =>
        SaveAsync(Parse(text).Select(cidr => new NamedNetwork(cidr, "Internal Address", true)), version, cancellationToken);

    public async Task SaveAsync(IEnumerable<NamedNetwork> entries, string version, CancellationToken cancellationToken, string actor = "Server")
    {
        var next = Policy(entries);
        await saveLock.WaitAsync(cancellationToken);
        string? temporary = null;
        try
        {
            if (version != Current.Version) throw new InvalidOperationException("The network list changed while you were editing. Reload Settings and try again.");
            if (settings is not null)
            {
                settingsRevision = settings.Write("networks", JsonSerializer.Serialize(new NetworkFile(1, next.Networks.ToArray())), settingsRevision, actor, "networks", ["Named networks"]);
                Volatile.Write(ref current, next);
                return;
            }
            Directory.CreateDirectory(Path.GetDirectoryName(filePath)!);
            temporary = filePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(new NetworkFile(1, next.Networks.ToArray()), new JsonSerializerOptions { WriteIndented = true }), cancellationToken);
            File.Move(temporary, filePath, overwrite: true);
            Volatile.Write(ref current, next);
        }
        finally
        {
            if (temporary is not null && File.Exists(temporary))
                try { File.Delete(temporary); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            saveLock.Release();
        }
    }

    public InvestigationResult Assess(InvestigationResult result)
    {
        var policy = Current;
        SecurityEvent AssessEvent(SecurityEvent item)
        {
            if (item.IsSnapshot) return item;
            if (policy.Error is not null) return item with { SourceNetwork = new("unavailable", []) };
            var addresses = new List<SourceIpMatch>();
            foreach (var value in item.SourceIps.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!IPAddress.TryParse(value, out var ip)) continue;
                if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                var matching = policy.Match(ip);
                addresses.Add(new(ip.ToString(), matching?.IsInternal == true ? matching.Cidr : null, IpInfoService.TryPublicAddress(ip.ToString(), out _), matching?.Label, matching?.Cidr));
            }
            var status = addresses.Count == 0 ? "unknown" : addresses.Any(address => address.MatchedRange is null && address.IsPublic) ? "outside" :
                addresses.All(address => address.MatchedRange is not null) ? "expected" : "non-public";
            return item with { SourceNetwork = new(status, addresses) };
        }
        return result with { Events = result.Events.Select(AssessEvent).ToArray(), NetworkPolicyVersion = policy.Version, NetworkPolicyWarning = policy.Error };
    }
}
