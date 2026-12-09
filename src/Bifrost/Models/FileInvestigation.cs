namespace Bifrost.Models;

public sealed record FileIdentity(string Provider, string Name, string? DocumentId = null, string? Location = null,
    string? SiteUrl = null, string? Device = null, string? Hash = null)
{
    public string SearchValue => DocumentId ?? Location ?? Hash ?? Name;
}

public sealed record FileObservation(FileIdentity File, string EventId, DateTimeOffset? Timestamp, string Action,
    string Category, string? Actor, string? Owner = null, string? AccessTarget = null, string? Permission = null,
    string? AccessChange = null, string? Visibility = null, DateTimeOffset? CreatedAt = null, bool Failed = false);

public sealed record InvestigatedFile(string Key, FileIdentity Identity, IReadOnlyList<FileObservation> Observations)
{
    public string[] EventIds => Observations.Select(item => item.EventId).Distinct().ToArray();
    public string[] Names => Observations.Select(item => item.File.Name).Distinct(StringComparer.Ordinal).ToArray();
    public string[] Owners => Observations.Select(item => item.Owner).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    public DateTimeOffset? FirstSeen => Observations.Min(item => item.Timestamp);
    public DateTimeOffset? LastSeen => Observations.Max(item => item.Timestamp);
    public DateTimeOffset? CreatedAt => Observations.Where(item => !item.Failed).Select(item => item.CreatedAt).Min();
}

public sealed record FilePermission(string Principal, string Type, string Role, string Scope, DateTimeOffset? ExpiresAt = null)
{
    public bool? AllowFileDiscovery { get; init; }
    public string? LinkScope { get; init; }
    public string? View { get; init; }
    public bool PreventsDownload { get; init; }
}
public sealed record FileSharingAudience(string Audience, string Access, string Detail);
public sealed record FileSharingSummary(string Heading, string Note, IReadOnlyList<FileSharingAudience> Audiences);
public sealed record FileAccessSnapshot(string Status, string Provider, DateTimeOffset CheckedAt, string Message,
    IReadOnlyList<FilePermission> Permissions, DateTimeOffset? CreatedAt = null, string? Name = null,
    string? Location = null, IReadOnlyList<string>? Owners = null)
{
    public string? CheckedAs { get; init; }
    public string? DriveId { get; init; }
    public string? ItemId { get; init; }
    public string? DocumentId { get; init; }
}
