namespace Bifrost.Models;

public sealed class ApplePrivateRelayOptions
{
    public bool Enabled { get; set; } = true;
}

public sealed record PrivateRelayMatch(string Cidr, DateTimeOffset DownloadedAt, bool Stale);
public sealed record PrivateRelayFeed(string Status, int Ranges, DateTimeOffset? DownloadedAt, string? Error);
