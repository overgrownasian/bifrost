using System.ComponentModel.DataAnnotations;
using System.Text.Json;

namespace Bifrost.Models;

public enum EmailSearchField { SenderOrRecipient, Sender, Recipient, Subject, NetworkMessageId, InternetMessageId, SenderDisplayName, SenderDomain, RecipientDomain, SenderOrRecipientDomain }

public sealed class InvestigationQuery : IValidatableObject
{
    [Required, StringLength(1024)]
    public string Account { get; set; } = "alex.morgan@example.com";
    public InvestigationKind Kind { get; set; } = InvestigationKind.User;
    public EmailSearchField EmailField { get; set; } = EmailSearchField.SenderOrRecipient;
    [Range(0, 168)]
    public int Hours { get; set; } = 24;
    public DateTimeOffset? Start { get; set; }
    public DateTimeOffset? End { get; set; }
    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Bifrost.Services.InvestigationSearch.ValidationError(Account, Kind, EmailField) is { } error)
            yield return new(error, [nameof(Account)]);
        if (Hours == 0)
        {
            if (Start is null || End is null)
                yield return new("Choose both a start and end for the custom time range.");
            else if (Start >= End)
                yield return new("The end of the time range must be after the start.");
            else if (End - Start > TimeSpan.FromDays(7))
                yield return new("Use a custom time range of up to seven days per investigation.");
            else if (End > DateTimeOffset.UtcNow.AddMinutes(1))
                yield return new("The time range cannot end in the future.");
        }
    }
    public (DateTimeOffset Start, DateTimeOffset End) Window(DateTimeOffset now) => Hours == 0
        ? (Start!.Value.ToUniversalTime(), End!.Value.ToUniversalTime()) : (now.AddHours(-Hours), now);
}
public sealed record SecurityEvent(string Id, DateTimeOffset? Timestamp, string Title, string Summary,
    string Severity, string Source, bool IsDetection, string? Account,
    IReadOnlyList<string> Ips, IReadOnlyList<string> Devices, JsonElement Raw)
{
    public string? Provider { get; init; }
    public UrlActivity? UrlActivity { get; init; }
    public string? SignInId { get; init; }
    public string? SignInAuditId { get; init; }
    public string? WebRequestId { get; init; }
    public string? BehaviorId { get; init; }
    public IReadOnlyList<string> BehaviorCategories { get; init; } = [];
    public bool IsAuthentication { get; init; }
    public IReadOnlyList<string> SourceIps { get; init; } = [];
    public SourceNetworkAssessment? SourceNetwork { get; init; }
    public IReadOnlyList<string> OutsideSourceIps => SourceNetwork?.Addresses.Where(a => a.MatchedRange is null && a.IsPublic).Select(a => a.Address).ToArray() ?? [];
    public IReadOnlyList<string> AuthenticationIps => IsAuthentication ? SourceIps : [];
    public SourceNetworkAssessment? AuthenticationNetwork => IsAuthentication ? SourceNetwork : null;
    public IReadOnlyList<string> OutsideAuthenticationIps => IsAuthentication ? OutsideSourceIps : [];
    public bool IsSnapshot { get; init; }
    public string KindLabel => IsSnapshot ? "Device status" : IsDetection ? "Detection" : "Activity";
    public string AccountLabel { get; init; } = "Account in record";
    public string Interpretation { get; init; } = "A matching record is an investigation lead. Verify the subject and context in the original record.";
    public IReadOnlyList<EvidenceFact> Facts { get; init; } = [];
    public JsonElement? RelatedEmail { get; init; }
}
public sealed record EvidenceFact(string Label, string Value, DateTimeOffset? Timestamp = null);
public sealed record UrlActivity(string Kind, string Outcome, IReadOnlyList<string> Urls);
public sealed record SourceIpMatch(string Address, string? MatchedRange, bool IsPublic, string? NetworkLabel = null, string? NamedRange = null);
public sealed record SourceNetworkAssessment(string Status, IReadOnlyList<SourceIpMatch> Addresses);
public sealed record InvestigationResult(string Account, DateTimeOffset Start, DateTimeOffset End,
    bool IsDemo, IReadOnlyList<SecurityEvent> Events, IReadOnlyList<string> Warnings, int RecordsScanned)
{
    public FileIdentity? FileTarget { get; init; }
    public bool IsLoading { get; init; }
    public IReadOnlyList<InvestigationSourceStatus> SourceStatus { get; init; } = [];
    public IReadOnlyList<string> SearchSources { get; init; } = ["Adlumin"];
    public string? EvidenceCaptureId { get; init; }
    public IReadOnlyDictionary<string, IpInformation> IpDetails { get; init; } = new Dictionary<string, IpInformation>();
    public IReadOnlyDictionary<string, IpReputation> IpReputations { get; init; } = new Dictionary<string, IpReputation>();
    public IReadOnlyList<ReputationFeed> ReputationFeeds { get; init; } = [];
    public IReadOnlyList<string> EnrichmentWarnings { get; init; } = [];
    public string NetworkPolicyVersion { get; init; } = "";
    public string? NetworkPolicyWarning { get; init; }
}
public sealed record InvestigationSourceStatus(string Name, string State, int Records = 0);
