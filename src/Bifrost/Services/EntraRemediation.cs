using Bifrost.Models;
using System.Text.Json;
using System.Text.RegularExpressions;
using static Bifrost.Services.RemediationHttp;

namespace Bifrost.Services;

public interface IRemediationDirectory
{
    string Provider { get; }
    Task<RemediationDirectoryStatus> Lookup(string account, CancellationToken ct);
    Task<RemediationResult> Execute(RemediationAccount account, string action, string? password, CancellationToken ct);
}

public sealed class EntraRemediation(RemediationHttp http, GraphConnection graph, IConfiguration config, IActiveDirectoryLookup? activeDirectory = null) : IRemediationDirectory
{
    public string Provider => "Entra";
    private const string Users = "https://graph.microsoft.com/v1.0/users/";
    public const string LegacyAdVerified = "Verified through on-premises AD - legacy account type unspecified. Password resets use AD; Entra receives them through your configured synchronization.";
    private async Task<string> AccessToken(CancellationToken ct)
    {
        if (!config.GetValue("Remediation:EntraEnabled", true) || !graph.IsConfigured)
            throw new RemediationException("Entra remediation is disabled or Microsoft Graph is not configured.");
        return Token(await http.Send($"https://login.microsoftonline.com/{Guid.Parse(graph.TenantId!):D}/oauth2/v2.0/token", HttpMethod.Post, null,
            new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = graph.ClientId!, ["client_secret"] = graph.ClientSecret!,
                ["grant_type"] = "client_credentials", ["scope"] = "https://graph.microsoft.com/.default" }), ct));
    }
    private async Task<RemediationAccount> Read(string key, string token, CancellationToken ct)
    {
        var json = await http.Send(Users + Uri.EscapeDataString(key) + "?$select=id,userPrincipalName,displayName,accountEnabled,lastPasswordChangeDateTime,onPremisesSyncEnabled,onPremisesSecurityIdentifier,userType", HttpMethod.Get, token, null, ct);
        if (!Guid.TryParse(Text(json, "id"), out var id) || id == Guid.Empty || !RemediationRules.Email(Text(json, "userPrincipalName")))
            throw new RemediationException("Microsoft Graph did not return a valid account ID and sign-in name. Verify the tenant and account being looked up.");
        var type = Text(json, "userType");
        var blankType = json.TryGetProperty("userType", out var typeValue) &&
            (typeValue.ValueKind == JsonValueKind.Null || typeValue.ValueKind == JsonValueKind.String && string.IsNullOrWhiteSpace(type));
        var blockReason = type == "Member" ? null : string.IsNullOrWhiteSpace(type)
            ? "Entra did not report an account type (userType). Check User.Read.All with admin consent. Legacy accounts need a current matching user in the configured AD search base; otherwise these details remain read-only."
            : "Only verified member accounts can be remediated. Guest accounts and unsupported account types are read-only in Bifrost.";
        AdAccountVerification? verification = null;
        var login = Text(json, "userPrincipalName")!;
        var synced = Flag(json, "onPremisesSyncEnabled") == true;
        var sid = Text(json, "onPremisesSecurityIdentifier");
        if (blankType && synced && sid is not null && Regex.IsMatch(sid, @"^S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}$"))
        {
            var server = config["Remediation:ActiveDirectory:Server"]?.Trim();
            var searchBase = config["Remediation:ActiveDirectory:SearchBase"]?.Trim();
            if (activeDirectory is not null && config.GetValue("Remediation:ActiveDirectory:Enabled", true) &&
                Uri.CheckHostName(server ?? "") == UriHostNameType.Dns && !string.IsNullOrWhiteSpace(searchBase))
            {
                try
                {
                    // A blank type alone is never sufficient. The AD connector enforces unique, scoped, non-protected users.
                    var status = await activeDirectory.Lookup(login, ct);
                    var ad = status.Account;
                    if (status.Provider == "Active Directory" && ad is { Provider: "Active Directory", BlockReason: null } &&
                        Guid.TryParse(ad.Id, out var adId) && adId != Guid.Empty && ad.Login.Equals(login, StringComparison.OrdinalIgnoreCase) && ad.Sid == sid)
                    {
                        verification = new(adId.ToString("D"), ad.Login.ToLowerInvariant(), sid, server!.ToLowerInvariant(), searchBase.ToLowerInvariant());
                        blockReason = null;
                    }
                    else blockReason = "Legacy account could not be verified against a unique, permitted AD user with the same UPN and SID. Details remain read-only; review AD status and search scope.";
                }
                catch (Exception error) when (error is RemediationException or IOException or UnauthorizedAccessException or JsonException or System.ComponentModel.Win32Exception)
                { blockReason = "AD verification is unavailable for this legacy account. Check the AD module, Windows process identity, connection and search scope. Details remain read-only."; }
            }
        }
        return new(Provider, id.ToString("D"), login, Text(json, "displayName") ?? "",
            Flag(json, "accountEnabled"), DateTimeOffset.TryParse(Text(json, "lastPasswordChangeDateTime"), out var date) ? date : null,
            synced, sid, blockReason, verification, AccountType: type);
    }
    public async Task<RemediationDirectoryStatus> Lookup(string account, CancellationToken ct)
    {
        if (!config.GetValue("Remediation:EntraEnabled", true)) return new(Provider, null, "Entra remediation is not enabled.", State: "NotConfigured");
        if (!RemediationRules.Email(account)) return new(Provider, null, "A full Entra sign-in name is required to resolve this account.", State: "Unavailable");
        var found = await Read(account, await AccessToken(ct), ct);
        if (!found.Login.Equals(account, StringComparison.OrdinalIgnoreCase)) throw new RemediationException("The directory returned a different sign-in name. Resolve the exact account before continuing.");
        return new(Provider, found, found.BlockReason ?? (found.AdVerification is not null ? LegacyAdVerified : found.Synced ? "Synchronized from AD. Reset the password in AD; Entra receives it through your configured synchronization." : "Cloud account"));
    }
    public async Task<RemediationResult> Execute(RemediationAccount account, string action, string? password, CancellationToken ct)
    {
        var token = await AccessToken(ct);
        var current = await Read(account.Id, token, ct);
        if (current.BlockReason is not null) throw new RemediationException(current.BlockReason);
        if (!RemediationRules.SameIdentity(account, current)) throw new RemediationException("The account identity or source of authority changed. Refresh and confirm again.");
        if (action == "ResetPassword" && (current.Synced || !RemediationRules.Password(password)))
            throw new RemediationException("Reset synchronized passwords in AD. Cloud passwords must be 16–128 characters.");
        object? body = action switch {
            "ResetPassword" => new { passwordProfile = new { password, forceChangePasswordNextSignIn = true } },
            "Disable" => new { accountEnabled = false }, "Enable" => new { accountEnabled = true },
            "RevokeSessions" => null, _ => throw new RemediationException("Unsupported action.")
        };
        var response = await http.Send(Users + Uri.EscapeDataString(current.Id) + (action == "RevokeSessions" ? "/revokeSignInSessions" : ""),
            action == "RevokeSessions" ? HttpMethod.Post : HttpMethod.Patch, token, body, ct);
        if (action == "RevokeSessions" && Flag(response, "value") != true)
            return new(Provider, "Unknown", "Microsoft did not confirm revocation. Verify sign-in sessions before retrying.");
        try
        {
            if (action is "Disable" or "Enable")
            {
                var verified = await Read(current.Id, token, ct);
                if (verified.BlockReason is not null || !RemediationRules.SameIdentity(current, verified) || verified.Enabled != (action == "Enable"))
                    return new(Provider, "Unknown", "Microsoft accepted the change, but the current account identity and status have not confirmed it yet.");
            }
            if (action == "ResetPassword")
            {
                var verified = await Read(current.Id, token, ct);
                return new(Provider, "Succeeded", "Password reset accepted; the user must change it at next sign-in.",
                    current.PasswordChangedAt is null || verified.PasswordChangedAt > current.PasswordChangedAt ? verified.PasswordChangedAt : null);
            }
        }
        catch (Exception error) when (error is RemediationException or HttpRequestException or OperationCanceledException or System.Text.Json.JsonException)
        { return new(Provider, "Unknown", "Microsoft accepted the action, but verification failed. Check the directory before retrying."); }
        return new(Provider, "Succeeded", action == "RevokeSessions" ? "Refresh tokens and sign-in cookies revoked. Existing access tokens can remain valid until expiry or reevaluation." :
            "Account status verified in Entra.");
    }
}
