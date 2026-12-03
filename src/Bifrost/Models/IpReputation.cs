namespace Bifrost.Models;

public sealed class IpReputationOptions
{
    public bool Enabled { get; set; } = true;
    public bool Spamhaus { get; set; } = true;
    public bool BlocklistDe { get; set; } = true;
    public bool Ipsum { get; set; } = true;
    public bool Firehol { get; set; } = true;
    public bool X4BVpn { get; set; } = true;
    public bool X4BDatacenter { get; set; } = true;
    public bool TweetFeed { get; set; } = true;
}

public sealed class AbuseIpDbOptions
{
    public string ApiKey { get; set; } = "";
    public bool IsConfigured => !string.IsNullOrWhiteSpace(ApiKey);
    public bool IsValid() => ApiKey.Length <= 512 && !ApiKey.Any(char.IsControl);
}

public sealed record ReputationFeed(string Id, string Name, string Url, string SourceUrl, string Description,
    string Status, int Entries, DateTimeOffset? PublishedAt, DateTimeOffset? DownloadedAt, DateTimeOffset? AttemptedAt,
    string? Attribution, string? Error)
{
    public bool Enabled => Status != "Disabled";
    public bool CanToggle { get; init; } = true;
    public bool CanRefresh => Enabled && Id != "bifrost-managed";
    public bool IsCustom { get; init; }
    public int? RefreshMinutes { get; init; }
    public DateTimeOffset? NextRefreshAt { get; init; }
}
public sealed record ReputationMatch(string Source, string SourceUrl, string Indicator, string Description,
    DateTimeOffset? PublishedAt, DateTimeOffset DownloadedAt, bool Stale);
public sealed record IpReputation(string Ip, string Status, string Message, IReadOnlyList<ReputationMatch> Matches,
    DateTimeOffset CheckedAt, bool CanCheckAbuseIpDb, string? NetworkLabel = null, string? MatchedCidr = null, bool? IsInternalNetwork = null,
    bool PublicFeedsApplicable = true);
public sealed record AbuseIpDbResult(string Ip, string Status, string Message, DateTimeOffset? CheckedAt = null,
    int? ConfidenceScore = null, int? TotalReports = null, int? DistinctReporters = null,
    DateTimeOffset? LastReportedAt = null, string? CountryCode = null, string? UsageType = null,
    string? Isp = null, string? Domain = null, bool? IsTor = null, bool Cached = false);
