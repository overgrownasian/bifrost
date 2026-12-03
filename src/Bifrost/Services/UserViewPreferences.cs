using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed record DashboardWidgetPreference(string Id, int Width, int? Height);
public sealed record ViewPreferences(DashboardWidgetPreference[] Widgets, Dictionary<string, bool> Collapsed)
{
    public static ViewPreferences Default => new([], []);
}

public sealed class UserViewPreferences(string directory, AccessMode access)
{
    public const int MaxBytes = 32768;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly string[] WidgetIds = ["connected-evidence", "user-behavior", "activity", "user-remediation", "resource-response", "sign-in-logs", "timeline", "inspector"];
    private readonly SemaphoreSlim writeLock = new(1, 1);

    public static bool ValidScope(string? scope) => scope is { Length: > 0 and <= 100 } &&
        Regex.IsMatch(scope, @"^/[A-Za-z][A-Za-z0-9/]*(?::(?:User|Device|IP|URL|Email|File))?$", RegexOptions.CultureInvariant);

    public static bool Valid(ViewPreferences? value) => value is { Widgets: not null, Collapsed: not null } &&
        value.Widgets.Length <= WidgetIds.Length && value.Widgets.All(widget => widget is not null && WidgetIds.Contains(widget.Id) &&
            widget.Width is >= 4 and <= 12 && (widget.Height is null or >= 180 and <= 1600)) &&
        value.Widgets.Select(widget => widget.Id).Distinct(StringComparer.Ordinal).Count() == value.Widgets.Length &&
        value.Collapsed.Count <= 256 && value.Collapsed.Keys.All(key => Regex.IsMatch(key, @"^[a-z][a-z0-9:_.-]{0,119}$", RegexOptions.CultureInvariant));

    private string PathFor(ClaimsPrincipal user, string scope)
    {
        if (!ValidScope(scope)) throw new ArgumentException("Invalid view.");
        var owner = InvestigationCache.Owner(user) ?? (access.LocalDemo ? "local-demo" : throw new UnauthorizedAccessException());
        var view = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(scope)));
        return Path.Combine(directory, owner, view + ".json");
    }

    public async Task<ViewPreferences> ReadAsync(ClaimsPrincipal user, string scope, CancellationToken cancellationToken = default)
    {
        var path = PathFor(user, scope);
        if (!File.Exists(path)) return ViewPreferences.Default;
        if (new FileInfo(path).Length > MaxBytes) throw new InvalidDataException("Saved view is too large.");
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var value = await JsonSerializer.DeserializeAsync<ViewPreferences>(file, Json, cancellationToken);
        return Valid(value) ? value! : throw new InvalidDataException("Invalid saved view.");
    }

    public async Task SaveAsync(ClaimsPrincipal user, string scope, ViewPreferences value, CancellationToken cancellationToken = default)
    {
        var path = PathFor(user, scope);
        if (!Valid(value)) throw new ArgumentException("Invalid view preferences.");
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, Json);
        if (bytes.Length > MaxBytes) throw new ArgumentException("View preferences are too large.");
        await writeLock.WaitAsync(cancellationToken);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            await File.WriteAllBytesAsync(temporary, bytes, cancellationToken);
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(temporary)) File.Delete(temporary); }
            finally { writeLock.Release(); }
        }
    }
}
