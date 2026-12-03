using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed class UserRemediationService(IEnumerable<IRemediationDirectory> directories, RemediationStore store,
    IConfiguration config, AccessMode access, TimeProvider clock)
{
    private void Demand(ClaimsPrincipal user)
    {
        if (!RemediationRules.Allowed(user, access, config) || InvestigationCache.Owner(user) is null)
            throw new RemediationException("An authorized Bifrost Remediator is required.");
    }
    private static string Actor(ClaimsPrincipal user) => (user.FindFirst("preferred_username")?.Value ?? user.FindFirst("email")?.Value ?? user.Identity?.Name ?? "Investigator") +
        " [" + (user.FindFirst("oid")?.Value ?? user.FindFirst("sub")?.Value ?? InvestigationCache.Owner(user)) + "]";
    private void Protect(ClaimsPrincipal user, RemediationAccount account)
    {
        if (account.BlockReason is not null) throw new RemediationException(account.BlockReason);
        var names = new[] { user.FindFirst("preferred_username")?.Value, user.FindFirst("email")?.Value, user.FindFirst(ClaimTypes.Upn)?.Value };
        if (names.Contains(account.Login, StringComparer.OrdinalIgnoreCase) || account.Provider == "Entra" && account.Id == user.FindFirst("oid")?.Value ||
            (config.GetSection("Remediation:ProtectedAccounts").Get<string[]>() ?? []).Any(value => value.Equals(account.Login, StringComparison.OrdinalIgnoreCase) || value == account.Id))
            throw new RemediationException("Your own account and configured protected accounts cannot be remediated here.");
    }
    private string ResolveAccount(SavedInvestigation saved, string? accountOverride)
    {
        var input = string.IsNullOrWhiteSpace(accountOverride) ? saved.Result.Account : accountOverride.Trim();
        if (accountOverride?.Any(char.IsControl) == true || InvestigationSearch.ValidationError(input, InvestigationKind.User) is not null || input.Contains('@') && !RemediationRules.Email(input))
            throw new RemediationException("Enter a username, full email address or DOMAIN\\username without spaces or query operators.");
        return InvestigationIdentity.WithDefaultDomain(input, config["Organization:DefaultDomain"]) ??
            throw new RemediationException("The default domain is invalid or the resulting address is too long. Enter a full email address or correct Organization:DefaultDomain on the server.");
    }
    public async Task<RemediationDirectoryStatus[]> Load(ClaimsPrincipal user, SavedInvestigation saved, CancellationToken ct, string? accountOverride = null)
    {
        Demand(user);
        if (saved.Query.Kind != InvestigationKind.User || saved.Result.IsDemo) throw new RemediationException("A saved live user investigation is required.");
        var result = new List<RemediationDirectoryStatus>();
        var query = ResolveAccount(saved, accountOverride);
        var corrected = !query.Equals(InvestigationIdentity.WithDefaultDomain(saved.Result.Account, config["Organization:DefaultDomain"]), StringComparison.OrdinalIgnoreCase);
        // Resolve AD first so a bare sAMAccountName can become an exact UPN, without inventing an email domain.
        foreach (var directory in directories.OrderBy(d => d.Provider == "Active Directory" ? 0 : 1))
        {
            var candidate = query;
            if (directory.Provider != "Active Directory" && !RemediationRules.Email(candidate))
                candidate = result.FirstOrDefault(r => r.Provider == "Active Directory")?.Account?.Login ??
                    (corrected || query.Contains('\\') ? "" : InvestigationIdentity.ObservedAccount(query, saved.Result.Events,
                        directory.Provider == "Entra" ? ["Microsoft 365", "Microsoft Entra (Graph)"] : ["Google Workspace"]));
            try { result.Add(await directory.Lookup(candidate, ct)); }
            catch (Exception error) when (Expected(error)) { result.Add(new(directory.Provider, null, Message(error, false), State: error is RemediationException failure ? failure.Category : "Error")); }
        }
        return result.Select(status => status with { LastBifrostPasswordResetAt = status.Account is null ? null :
            store.LastPasswordReset(saved.Result.Account, status.Provider, status.Account.Id),
            State = status.Account?.Enabled is true ? "Enabled" : status.Account?.Enabled is false ? "Disabled" : status.State,
            VerifiedAt = status.Account is null ? null : clock.GetUtcNow() }).ToArray();
    }
    private static bool Supports(RemediationAccount account, string action) => action switch {
        "RevokeSessions" => account.Provider is "Entra" or "Google Workspace",
        "ResetPassword" => account.Provider == "Active Directory" || account.Provider == "Entra" && !account.Synced,
        _ => account.Provider is "Active Directory" or "Entra" or "Google Workspace"
    };
    public RemediationChoice[] Choices(ClaimsPrincipal user, RemediationDirectoryStatus[] statuses)
    {
        Demand(user);
        var choices = new List<RemediationChoice>();
        var ad = statuses.FirstOrDefault(s => s.Provider == "Active Directory")?.Account;
        var entra = statuses.FirstOrDefault(s => s.Provider == "Entra")?.Account;
        foreach (var row in statuses)
        foreach (var action in RemediationRules.Actions)
        {
            var account = row.Account;
            if (account is null || !Supports(account, action)) continue;
            string? reason = null;
            try { Protect(user, account); } catch (RemediationException error) { reason = error.Message; }
            if (account.Provider == "Active Directory" && entra?.AdVerification?.Id == account.Id)
                try { Protect(user, entra); } catch (RemediationException error) { reason ??= error.Message; }
            if (entra?.Synced == true && ad is not null && (entra.Sid is null || entra.Sid != ad.Sid))
                reason ??= "Entra and AD do not have a verified matching SID. Refresh and verify the linked identities.";
            if (action == "Enable" && account.Enabled != false) reason ??= "Only verified disabled or suspended accounts can be restored.";
            if (action == "Disable" && account.Enabled == false) reason ??= "Already disabled or suspended.";
            if (account.Provider == "Entra" && account.Synced && action == "Enable" && statuses.All(s => s.Provider != "Active Directory" || s.Account is null))
                reason ??= "Verify the source AD account before restoring synchronized Entra access.";
            choices.Add(new(account.Provider + ":" + action, action, account.Provider, account.Login, reason is null, reason));
        }
        return choices.ToArray();
    }
    public async Task<RemediationPlan> Prepare(ClaimsPrincipal user, SavedInvestigation saved, string action, string reason, CancellationToken ct, string? accountOverride = null,
        string[]? selectedOperations = null, string? caseReference = null)
    {
        Demand(user);
        if (!(RemediationRules.Actions.Contains(action) || action is "Contain" or "Restore") || string.IsNullOrWhiteSpace(reason) || reason.Length > 500 || reason.Any(char.IsControl))
            throw new RemediationException("Choose an action and enter a reason of up to 500 characters.");
        if (caseReference is { Length: > 200 } || caseReference?.Any(char.IsControl) == true)
            throw new RemediationException("Case reference must be at most 200 characters without control characters.");
        if (action is "Contain" or "Restore" or "Enable" && selectedOperations is not { Length: > 0 })
            throw new RemediationException("Explicitly select the provider operations to execute.");
        var statuses = await Load(user, saved, ct, accountOverride);
        var targetAccount = ResolveAccount(saved, accountOverride);
        var ad = statuses.FirstOrDefault(s => s.Provider == "Active Directory")?.Account;
        var entra = statuses.FirstOrDefault(s => s.Provider == "Entra")?.Account;
        if (entra?.Synced == true && ad is not null && (entra.Sid is null || !entra.Sid.Equals(ad.Sid, StringComparison.Ordinal)))
            throw new RemediationException("Entra and AD do not have a verified matching SID. No action was prepared.");
        var kinds = action == "Contain" ? new[] { "Disable", "RevokeSessions" } : new[] { action == "Restore" ? "Enable" : action };
        var operations = statuses.Select(s => s.Account).OfType<RemediationAccount>().Where(a => a.BlockReason is null)
            .SelectMany(a => kinds.Where(k => Supports(a, k)).Select(k => new RemediationOperation(a.Provider + ":" + k, k, a))).ToArray();
        if (selectedOperations is not null)
        {
            if (selectedOperations.Length is < 1 or > 8 || selectedOperations.Distinct().Count() != selectedOperations.Length ||
                selectedOperations.Any(key => !operations.Any(o => o.Key == key))) throw new RemediationException("The selected operations are unavailable. Refresh account status and review the selection.");
            operations = operations.Where(o => selectedOperations.Contains(o.Key)).ToArray();
            if (operations.Any(o => o.Action == "Enable" && o.Target.Enabled != false)) throw new RemediationException("Restore only explicitly selected accounts whose disabled state was verified.");
            if (operations.Any(o => o.Target.Provider == "Entra" && o.Target.Synced && o.Action == "Enable") && ad?.Enabled != true &&
                !operations.Any(o => o.Target.Provider == "Active Directory" && o.Action == "Enable"))
                throw new RemediationException("The source AD account is disabled. Explicitly select its restoration too, or restore it before Entra.");
        }
        if (action == "ResetPassword" && operations.Length > 1) throw new RemediationException("Select one authoritative password provider.");
        var targets = operations.Select(o => o.Target).DistinctBy(a => a.Provider).ToArray();
        if (targets.Length == 0) throw new RemediationException("No configured, verified account supports this action. Review the directory status and connection settings.");
        if (entra?.AdVerification is { } proof && targets.Any(t => t.Provider == "Active Directory" && t.Id == proof.Id))
            Protect(user, entra); // Also protect the linked Entra object ID when a synced reset targets AD only.
        foreach (var target in targets) Protect(user, target);
        var notices = statuses.Where(s => s.Account is null || s.Account.BlockReason is not null).Select(s => s.Provider + ": " + (s.Account?.BlockReason ?? s.Message)).ToList();
        if (targets.Any(t => t.AdVerification is not null)) notices.Add(EntraRemediation.LegacyAdVerified + " The AD identity and scope will be checked again before execution.");
        if (!targetAccount.Equals(saved.Result.Account, StringComparison.OrdinalIgnoreCase))
            notices.Add("Account to remediate: " + targetAccount + ". Investigation evidence remains under " + saved.Result.Account + ".");
        if (action == "ResetPassword" && entra?.Synced == true)
            notices.Add("The password will be reset in AD only. Entra receives it through your existing password synchronization; Bifrost cannot confirm that synchronization completed.");
        if (action is "Disable" or "Contain") notices.Add("Selected accounts lose access to email and other authenticated applications. Existing sessions may persist. If AD is unavailable, a later sync may overwrite a cloud-only change.");
        if (action is "Enable" or "Restore") notices.Add("Only explicitly selected accounts are restored. Confirm that accounts disabled before this incident should regain access. Revoked sessions are not restored.");
        if (targets.Any(t => t.Provider == "Google Workspace") && action is "Disable" or "Enable" or "Contain" or "Restore")
            notices.Add(action is "Disable" or "Contain" ? "The Google Workspace account will be suspended." : "The Google Workspace account's suspension will be removed.");
        if (kinds.Contains("RevokeSessions")) notices.Add("Session revocation requests can take time to be enforced. Existing access tokens, AD Kerberos tickets, application sessions and third-party Google OAuth grants are not all revoked by these APIs.");
        if (action == "ResetPassword") notices.Add("Use a temporary password with at least 16 characters. It is sent only during execution and is never saved in Bifrost. Directory password policies still apply.");
        var plan = new RemediationPlan(Guid.NewGuid().ToString("N"), saved.Id, saved.Result.Account, action, reason.Trim(), clock.GetUtcNow().AddMinutes(5), targets, notices.ToArray(), targetAccount, operations, caseReference?.Trim());
        store.Save(InvestigationCache.Owner(user)!, plan);
        return plan;
    }
    public async Task<RemediationResult[]> Execute(ClaimsPrincipal user, string id, string confirmation, string? password)
    {
        Demand(user);
        var owner = InvestigationCache.Owner(user)!;
        var plan = store.Get(owner, id) ?? throw new RemediationException("This confirmation is unavailable or belongs to another investigator.");
        if (plan.ExpiresAt <= clock.GetUtcNow() || !(plan.TargetAccount ?? plan.Account).Equals(confirmation.Trim(), StringComparison.OrdinalIgnoreCase))
            throw new RemediationException("Confirmation expired or the account name does not match. Refresh and confirm again.");
        if (plan.Action == "ResetPassword" && !RemediationRules.Password(password)) throw new RemediationException("Enter a temporary password of 16–128 characters without control characters.");
        foreach (var target in plan.Targets) Protect(user, target);
        var actor = Actor(user);
        if (!store.Begin(owner, actor, plan, clock.GetUtcNow())) throw new RemediationException("This operation was already submitted. Review its audit results; it will not run again.");
        var results = new List<RemediationResult>();
        var operations = plan.Operations ?? plan.Targets.Select(t => new RemediationOperation(t.Provider + ":" + plan.Action, plan.Action, t)).ToArray();
        foreach (var operation in operations.OrderBy(o => o.Target.Provider == "Active Directory" ? 0 : 1))
        {
            var target = operation.Target;
            var action = operation.Action;
            // Finish auditing after a browser disconnect, with an independent time budget for each provider operation.
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(120));
            store.Record(actor, plan, clock.GetUtcNow(), new(target.Provider, "Running", "Operation started.", AccountId: target.Id, AccountLogin: target.Login, Action: action, Outcome: "Running", PreviousEnabled: target.Enabled));
            RemediationResult result;
            if (action == "Enable" && target.Provider == "Entra" && target.Synced && results.Any(r => r.Provider == "Active Directory" && r.Action == "Enable" && r.Status != "Succeeded"))
                result = new(target.Provider, "Skipped", "AD was not successfully re-enabled. The synchronized Entra account was left unchanged.");
            else
            {
                try
                {
                    if (action == "Enable" && target.Provider == "Entra" && target.Synced)
                    {
                        var source = await directories.Single(d => d.Provider == "Active Directory").Lookup(target.Login, timeout.Token);
                        if (source.Account is not { Enabled: true, BlockReason: null } verified || verified.Sid is null || verified.Sid != target.Sid)
                            throw new RemediationException("The source AD account is not verified enabled. Refresh AD status before restoring Entra access.");
                        Protect(user, verified);
                    }
                    result = await directories.Single(d => d.Provider == target.Provider).Execute(target, action, password, timeout.Token);
                }
                catch (Exception error) when (Expected(error)) { result = new(target.Provider, error is RemediationException { Uncertain: false } ? "Failed" : "Unknown", Message(error, true)); }
            }
            if (result.Status == "Blocked") result = result with { Status = "Failed" };
            var outcome = result.Status == "Succeeded" ? action is "RevokeSessions" or "ResetPassword" ? "RequestAccepted" : "VerifiedSuccessful"
                : result.Status == "Unknown" ? "VerificationPending" : result.Status;
            if (result.Status == "Succeeded" && action == "ResetPassword" && target.Provider == "Active Directory" && plan.Notices.Any(n => n.Contains("Entra receives it"))) outcome = "PendingSynchronization";
            result = result with { AccountId = target.Id, AccountLogin = target.Login, Action = action, Outcome = outcome, PreviousEnabled = target.Enabled };
            store.Record(actor, plan, clock.GetUtcNow(), result);
            results.Add(result);
        }
        return results.ToArray();
    }
    public RemediationAudit[] History(ClaimsPrincipal user, string account) { Demand(user); return store.History(account); }
    public RemediationAudit[] AccountHistory(ClaimsPrincipal user, SavedInvestigation saved, string? accountOverride)
    { Demand(user); return store.AccountHistory(ResolveAccount(saved, accountOverride)); }
    public RemediationProgress Progress(ClaimsPrincipal user, string id)
    { Demand(user); return store.Progress(InvestigationCache.Owner(user)!, id) ?? throw new RemediationException("This response is unavailable or belongs to another investigator."); }
    private static bool Expected(Exception error) => error is RemediationException or HttpRequestException or OperationCanceledException or JsonException or IOException or UnauthorizedAccessException or CryptographicException or System.ComponentModel.Win32Exception;
    private static string Message(Exception error, bool mutation) => error is RemediationException ? error.Message : mutation
        ? "Completion could not be confirmed. The action may have taken effect. Check the directory and audit history before retrying."
        : "The directory could not be read. Check its connection settings, permissions and availability.";
}
