using System.Text.Json;

namespace Bifrost.Services;

public sealed class IpFeedSettings
{
    private sealed record State(Dictionary<string, bool> Overrides, string? Error = null);
    private readonly string path;
    private readonly SecureSettings? settings;
    private long settingsRevision = -1;
    private readonly SemaphoreSlim saveLock = new(1, 1);
    private State current = new(new(StringComparer.Ordinal));
    public IpFeedSettings(SecureSettings settings, string legacyPath) : this(legacyPath)
    {
        this.settings = settings;
        if (settings.Read("feeds") is { } saved)
        {
            settingsRevision = saved.Revision;
            var values = JsonSerializer.Deserialize<Dictionary<string, bool>>(saved.Json) ?? throw new SettingsException("Saved feed settings are invalid.");
            if(values.Count > 64 || values.Keys.Any(key=>!ValidId(key))) throw new SettingsException("Saved feed settings are invalid.");
            current = new(values);
        }
        else if (current.Error is null)
            settingsRevision = settings.Write("feeds", JsonSerializer.Serialize(current.Overrides), -1, "Server migration", "intelligence", ["Feed controls"]);
    }
    public IpFeedSettings(string path)
    {
        this.path = path;
        if (!File.Exists(path)) return;
        try
        {
            if (new FileInfo(path).Length > 16384) throw new FormatException();
            var saved = JsonSerializer.Deserialize<Dictionary<string, bool>>(File.ReadAllText(path)) ?? throw new FormatException();
            if (saved.Count > 64 || saved.Keys.Any(key => !ValidId(key))) throw new FormatException();
            current = new(saved);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or FormatException)
        { current = new(new(), "IP source settings could not be read. Sources are paused; restore the settings file or its permissions and restart Bifrost."); }
    }
    private static bool ValidId(string id) => id.Length is > 0 and <= 64 && id.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-');
    public string? Error => Volatile.Read(ref current).Error;
    public bool Enabled(string id, bool fallback = true)
    {
        var state = Volatile.Read(ref current);
        return state.Error is null && state.Overrides.GetValueOrDefault(id, fallback);
    }
    public async Task SetEnabledAsync(string id, bool enabled, CancellationToken ct, string actor = "Server")
    {
        if (!ValidId(id)) throw new ArgumentException("Unknown IP source.");
        await saveLock.WaitAsync(ct);
        try
        {
            var before = Volatile.Read(ref current);
            if (before.Error is not null) throw new InvalidOperationException(before.Error);
            var next = new Dictionary<string, bool>(before.Overrides, StringComparer.Ordinal) { [id] = enabled };
            if (settings is not null)
            {
                settingsRevision = settings.Write("feeds", JsonSerializer.Serialize(next), settingsRevision, actor, "intelligence", [id]);
                Volatile.Write(ref current, new(next));
                return;
            }
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temporary = path + ".tmp";
            try
            {
                await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(next), ct);
                File.Move(temporary, path, overwrite: true);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
            Volatile.Write(ref current, new(next));
        }
        finally { saveLock.Release(); }
    }
}
