using System.Security.Claims;
using Bifrost.Services;

namespace Bifrost.Models;

public sealed record AdAccountVerification(string Id, string Login, string Sid, string Server, string SearchBase);
public sealed record RemediationAccount(string Provider, string Id, string Login, string Name,
    bool? Enabled, DateTimeOffset? PasswordChangedAt, bool Synced = false, string? Sid = null, string? BlockReason = null,
    AdAccountVerification? AdVerification = null, string? DistinguishedName = null, string? AccountType = null);
public sealed record RemediationDirectoryStatus(string Provider, RemediationAccount? Account, string Message, DateTimeOffset? LastBifrostPasswordResetAt = null,
    string State = "Unknown", DateTimeOffset? VerifiedAt = null);
public sealed record RemediationResult(string Provider, string Status, string Message, DateTimeOffset? PasswordChangedAt = null, string? AccountId = null, string? AccountLogin = null,
    string? Action = null, string? Outcome = null, bool? PreviousEnabled = null);
public sealed record RemediationOperation(string Key, string Action, RemediationAccount Target);
public sealed record RemediationChoice(string Key, string Action, string Provider, string Login, bool Available, string? UnavailableReason);
public sealed record RemediationPlan(string Id, string Investigation, string Account, string Action, string Reason,
    DateTimeOffset ExpiresAt, RemediationAccount[] Targets, string[] Notices, string? TargetAccount = null,
    RemediationOperation[]? Operations = null, string? CaseReference = null);
public sealed record RemediationAudit(string Id, string At, string Actor, string Action, string Reason, string Stage, string Details,
    string? Investigation = null, string? CaseReference = null, string? TargetAccount = null);
public sealed record RemediationProgress(RemediationPlan Plan, RemediationResult[] Results, bool Started, bool Finished);

public static class RemediationRules
{
    public const string Role = "Bifrost.Remediator";
    public static readonly string[] Actions = ["ResetPassword", "Disable", "Enable", "RevokeSessions"];
    public static string Label(string action) => action switch {
        "ResetPassword" => "Reset password", "Disable" => "Disable account", "Enable" => "Re-enable account",
        "RevokeSessions" => "Revoke sessions", _ => "Unknown action"
    };
    public static bool Allowed(ClaimsPrincipal user, AccessMode access, IConfiguration config) =>
        !access.LocalDemo && config.GetValue<bool>("Remediation:Enabled") && user.Identity?.IsAuthenticated == true &&
        user.IsInRole("Bifrost.Investigator") && (access.Provider == "Entra" ? user.IsInRole(Role) :
        (config.GetSection("Remediation:GoogleRemediators").Get<string[]>() ?? []).Contains(user.FindFirst("email")?.Value, StringComparer.OrdinalIgnoreCase));
    public static bool Email(string? value) => value is { Length: > 3 and <= 254 } && value.Contains('@') &&
        InvestigationSearch.ValidationError(value, InvestigationKind.Email) is null;
    public static bool Password(string? value) => value is { Length: >= 16 and <= 128 } && !value.Any(char.IsControl);
    public static bool SameIdentity(RemediationAccount a, RemediationAccount b) =>
        a.Provider == b.Provider && a.Id == b.Id && a.Login.Equals(b.Login, StringComparison.OrdinalIgnoreCase) && a.Synced == b.Synced && a.Sid == b.Sid &&
        a.AdVerification == b.AdVerification;
}
