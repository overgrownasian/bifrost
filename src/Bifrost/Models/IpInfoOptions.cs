namespace Bifrost.Models;

public sealed class IpInfoOptions
{
    public string ApiKey { get; set; } = "";
    public bool IsConfigured => !string.IsNullOrWhiteSpace(ApiKey);
    public bool IsValid() => ApiKey.Length <= 512 && !ApiKey.Any(char.IsControl);
}

public sealed record IpInformation(string Ip, string Status, string? Message = null,
    string? Asn = null, string? Network = null, string? Domain = null,
    string? Country = null, string? CountryCode = null, string? Continent = null,
    DateTimeOffset? LookedUpAt = null, string? NetworkLabel = null, string? MatchedCidr = null, bool? IsInternalNetwork = null,
    PrivateRelayMatch? PrivateRelay = null);
