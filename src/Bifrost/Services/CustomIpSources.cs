using System.Text.Json;

namespace Bifrost.Services;

public sealed record CustomIpSource(string Id, string Name, string Url, int IntervalMinutes, bool Enabled = true);
public sealed record CustomIpSourceState(CustomIpSource[] Sources, long Revision);

public sealed class CustomIpSources
{
    public const int Limit = 32;
    private readonly SecureSettings settings;
    private readonly object gate = new();
    private CustomIpSourceState current;
    public CustomIpSourceState Current => Volatile.Read(ref current);

    public CustomIpSources(SecureSettings settings)
    {
        this.settings = settings;
        var saved = settings.Read("custom-ip-sources");
        try
        {
            var sources = saved is null ? [] : JsonSerializer.Deserialize<CustomIpSource[]>(saved.Json) ?? throw new JsonException();
            if (sources.Length > Limit || sources.Select(s => s.Id).Distinct().Count() != sources.Length) throw new JsonException();
            foreach (var source in sources) Validate(source);
            current = new(sources, saved?.Revision ?? -1);
        }
        catch (Exception error) when (error is JsonException or ArgumentException or SettingsException)
        { throw new SettingsException("Custom IP sources could not be loaded. Restore the settings database before restarting."); }
    }

    public CustomIpSource Save(string? id, string name, string url, int minutes, long version, string actor)
    {
        lock (gate)
        {
            var before = Current;
            CheckVersion(before, version);
            var existing = before.Sources.SingleOrDefault(s => s.Id == id);
            if (!string.IsNullOrEmpty(id) && existing is null) throw new SettingsException("This custom source no longer exists. Reload Settings.");
            if (existing is null && before.Sources.Length >= Limit) throw new SettingsException($"Use at most {Limit} custom sources.");
            var next = new CustomIpSource(existing?.Id ?? "custom-" + Guid.NewGuid().ToString("N"), name.Trim(), url.Trim(), minutes, existing?.Enabled ?? true);
            Validate(next);
            if (before.Sources.Any(s => s.Id != next.Id && s.Name.Equals(next.Name, StringComparison.OrdinalIgnoreCase)))
                throw new SettingsException("Choose a different name; a custom source already uses this name.");
            Persist(before.Sources.Where(s => s.Id != next.Id).Append(next).ToArray(), actor, next.Id);
            return next;
        }
    }

    public void Delete(string id, long version, string actor)
    {
        lock (gate)
        {
            var before = Current; CheckVersion(before, version);
            if (!before.Sources.Any(s => s.Id == id)) throw new SettingsException("This custom source no longer exists. Reload Settings.");
            Persist(before.Sources.Where(s => s.Id != id).ToArray(), actor, id);
        }
    }
    public void SetEnabled(string id, bool enabled, string actor)
    {
        lock (gate)
        {
            if (!Current.Sources.Any(s => s.Id == id)) throw new ArgumentException("Unknown custom IP source.");
            Persist(Current.Sources.Select(s => s.Id == id ? s with { Enabled = enabled } : s).ToArray(), actor, id);
        }
    }
    private void Persist(CustomIpSource[] sources, string actor, string id)
    {
        var revision = settings.Write("custom-ip-sources", JsonSerializer.Serialize(sources), Current.Revision, actor, "intelligence", ["Custom IP source " + id]);
        Volatile.Write(ref current, new(sources, revision));
    }
    private static void CheckVersion(CustomIpSourceState before, long version)
    { if (before.Revision != version) throw new SettingsException("Custom sources changed while you were editing. Reload Settings and try again."); }
    private static void Validate(CustomIpSource source)
    {
        if (string.IsNullOrEmpty(source.Id) || !source.Id.StartsWith("custom-", StringComparison.Ordinal) || !Guid.TryParseExact(source.Id[7..], "N", out _)) throw new SettingsException("Invalid custom source ID.");
        if (string.IsNullOrWhiteSpace(source.Name) || source.Name.Length > 100 || source.Name.Any(char.IsControl)) throw new SettingsException("Enter a source name of 1–100 characters.");
        EdlHttp.ValidateUrl(source.Url);
        if (source.IntervalMinutes is < 5 or > 10080) throw new SettingsException("Choose a refresh interval between 5 minutes and 7 days.");
    }
}
