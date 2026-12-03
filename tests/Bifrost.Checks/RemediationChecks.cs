using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

internal static class RemediationChecks
{
    internal sealed class DirectoryStub(string provider, RemediationAccount? account) : IRemediationDirectory, IActiveDirectoryLookup
    {
        public string Provider => provider;
        public RemediationAccount? Account { get; set; } = account;
        public string Outcome { get; set; } = "Succeeded";
        public int Writes { get; private set; }
        public List<string> Lookups { get; } = [];
        public Exception? LookupError { get; set; }
        public Func<RemediationAccount, string, Task<RemediationResult>>? ExecuteHandler { get; set; }
        public Queue<RemediationAccount?> LookupReplies { get; } = new();
        public Task<RemediationDirectoryStatus> Lookup(string login, CancellationToken ct)
        {
            Lookups.Add(login);
            if (LookupError is not null) throw LookupError;
            return Task.FromResult(new RemediationDirectoryStatus(Provider, LookupReplies.Count > 0 ? LookupReplies.Dequeue() : Account, "Synthetic directory"));
        }
        public Task<RemediationResult> Execute(RemediationAccount target, string action, string? password, CancellationToken ct)
        { Writes++; return ExecuteHandler?.Invoke(target, action) ?? Task.FromResult(new RemediationResult(Provider, Outcome, "Synthetic result")); }
    }
    private sealed class Clock : TimeProvider { public DateTimeOffset Now = DateTimeOffset.UtcNow; public override DateTimeOffset GetUtcNow() => Now; }
    private static ClaimsPrincipal User(bool remediator = true, string id = "operator") => new(new ClaimsIdentity(
        new[] { new Claim("oid", id), new Claim("tid", "tenant"), new Claim("preferred_username", id + "@example.org"), new Claim("roles", "Bifrost.Investigator") }
            .Concat(remediator ? [new Claim("roles", RemediationRules.Role)] : []), "Test", "preferred_username", "roles"));
    private static IConfiguration Settings() => new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
        ["Remediation:Enabled"] = "true", ["AzureAd:TenantId"] = "11111111-1111-1111-1111-111111111111",
        ["AzureAd:ClientId"] = "22222222-2222-2222-2222-222222222222", ["AzureAd:ClientSecret"] = "synthetic" }).Build();
    private static async Task<bool> Denied(Func<Task> action) { try { await action(); return false; } catch (RemediationException) { return true; } }
    public static async Task Run(Action<bool, string> check)
    {
        var folder = Path.Combine(Path.GetTempPath(), "bifrost-remediation-check-" + Guid.NewGuid().ToString("N"));
        var store = new RemediationStore(folder); var config = Settings(); var clock = new Clock(); var user = User();
        var ad = new DirectoryStub("Active Directory", new("Active Directory", "ad-id", "alex@example.org", "Alex", true, clock.Now, false, "S-1-5-21-1"));
        var entra = new DirectoryStub("Entra", new("Entra", "entra-id", "alex@example.org", "Alex", true, clock.Now, true, "S-1-5-21-1"));
        var google = new DirectoryStub("Google Workspace", new("Google Workspace", "12345", "alex@example.org", "Alex", true, null));
        var service = new UserRemediationService([ad, entra, google], store, config, new(false), clock);
        var query = new InvestigationQuery { Account = "alex", Kind = InvestigationKind.User };
        var saved = new SavedInvestigation("saved", query, new("alex", clock.Now.AddHours(-24), clock.Now, false, [], [], 0), clock.Now, clock.Now.AddMinutes(30));
        check(!RemediationRules.Allowed(User(false), new(false), config) && !RemediationRules.Allowed(user, new(true), config), "remediation requires a separate role and is never available in anonymous demo");
        config["Remediation:Enabled"] = "false";
        check(!RemediationRules.Allowed(user, new(false), config), "global remediation switch overrides an assigned role"); config["Remediation:Enabled"] = "true";
        check(await Denied(() => service.Prepare(User(false), saved, "Disable", "test", default)), "service authorization rejects investigators even outside page handlers");
        check(await Denied(() => service.Prepare(user, saved with { Result = saved.Result with { IsDemo = true } }, "Disable", "test", default)), "fictional evidence cannot prepare live remediation");
        var reset = await service.Prepare(user, saved, "ResetPassword", "IR-1", default);
        check(reset.Targets.Length == 1 && reset.Targets[0].Provider == "Active Directory" && reset.Notices.Any(n => n.Contains("synchronization")), "synchronized passwords reset only at the AD source, with explicit cloud synchronization limits");
        check(await Denied(() => service.Execute(User(id: "other"), reset.Id, "alex", "synthetic-temporary-password")), "confirmations are bound to the authenticated investigator");
        check(await Denied(() => service.Execute(user, reset.Id, "wrong", "synthetic-temporary-password")) && ad.Writes == 0, "typed account confirmation must match before any directory mutation");
        var receipts = await service.Execute(user, reset.Id, "alex", "synthetic-temporary-password");
        check(receipts.Single().Status == "Succeeded" && ad.Writes == 1 && entra.Writes == 0, "a hybrid password reset calls AD exactly once and never independently changes Entra's password");
        check(await Denied(() => service.Execute(user, reset.Id, "alex", "synthetic-temporary-password")) && ad.Writes == 1, "replaying a submitted confirmation cannot reset a password again");
        var history = new RemediationStore(folder).History("alex");
        check(await Denied(() => new UserRemediationService([ad, entra, google], new RemediationStore(folder), config, new(false), clock)
            .Execute(user, reset.Id, "alex", "synthetic-temporary-password")), "consumed confirmations stay consumed after reopening the audit database");
        check(history.Length == 4 && history.Any(h => h.Stage == "Started") && history.All(h => !JsonSerializer.Serialize(h).Contains("synthetic-temporary-password")), "durable audit records intent and provider results without retaining the password");
        store.Record("synthetic operator", reset, clock.Now, new("Active Directory", "Succeeded", "Reset confirmed", clock.Now, ad.Account!.Id));
        for (var i = 0; i < 35; i++) store.Record("synthetic operator", reset with { Action = "Disable" }, clock.Now, new("Entra", "Succeeded", "Synthetic status", null, entra.Account!.Id));
        check(store.History("alex").Length == 30 && store.LastPasswordReset("alex", "Active Directory", ad.Account.Id) == clock.Now &&
            store.LastPasswordReset("alex", "Active Directory", "different-object") is null, "last-reset lookup survives history pagination and remains bound to the immutable directory ID");
        var expired = await service.Prepare(user, saved, "Disable", "IR-2", default); clock.Now = clock.Now.AddMinutes(6);
        check(expired.Targets.Length == 3 && expired.Targets.Any(t => t.Provider == "Google Workspace") && expired.Notices.Any(n => n.Contains("suspended")),
            "disable confirmation includes Google suspension alongside verified Entra and AD accounts");
        check(await Denied(() => service.Execute(user, expired.Id, "alex", null)), "expired plans cannot change directory accounts");
        entra.Account = entra.Account! with { Sid = "different" };
        check(await Denied(() => service.Prepare(user, saved, "Disable", "IR-3", default)), "different AD and Entra SIDs block cross-directory remediation");
        entra.Account = entra.Account! with { Sid = ad.Account!.Sid }; ad.Outcome = "Unknown";
        ad.Account = ad.Account! with { Enabled = false }; entra.Account = entra.Account! with { Enabled = false }; google.Account = google.Account! with { Enabled = false };
        var enable = await service.Prepare(user, saved, "Enable", "IR-4", default, selectedOperations: ["Active Directory:Enable", "Entra:Enable", "Google Workspace:Enable"]);
        var enabled = await service.Execute(user, enable.Id, "alex", null);
        check(enabled.Any(r => r.Provider == "Entra" && r.Status == "Skipped") && entra.Writes == 0, "uncertain AD enablement cannot enable the synchronized Entra account");
        check(enabled.Any(r => r.Provider == "Google Workspace" && r.Status == "Succeeded"), "Google re-enablement is independent of AD synchronization failures");
        var revoke = await service.Prepare(user, saved, "RevokeSessions", "IR-5", default);
        check(revoke.Targets.Select(t => t.Provider).Order().SequenceEqual(new[] { "Entra", "Google Workspace" }), "session revocation targets Entra and Google while excluding AD Kerberos tickets");
        config["Remediation:ProtectedAccounts:0"] = "alex@example.org";
        check(await Denied(() => service.Prepare(user, saved, "Disable", "IR-6", default)), "protected-account policy applies to the resolved directory identity");
        config["Remediation:ProtectedAccounts:0"] = "";
        check(await Denied(() => service.Prepare(User(id: "alex"), saved, "Disable", "IR-6", default)), "self-remediation cannot lock out the signed-in operator");
        check((await service.Load(User(id: "alex"), saved, default)).Any(s => s.Provider == "Entra" && s.Account?.Login == "alex@example.org"),
            "self-remediation protection does not hide the signed-in operator's directory details");
        entra.Account = entra.Account! with { BlockReason = "Membership not verified" };
        check((await service.Load(user, saved, default)).Single(s => s.Provider == "Entra").Account?.BlockReason is not null,
            "unverified membership remains available as read-only account details");
        var limited = await service.Prepare(user, saved, "RevokeSessions", "IR-7", default);
        check(limited.Targets.All(t => t.Provider != "Entra") && limited.Notices.Contains("Entra: Membership not verified"),
            "unverified Entra accounts are excluded from action targets with an explicit confirmation notice");
        var entraOnly = new UserRemediationService([entra], store, config, new(false), clock);
        check(await Denied(() => entraOnly.Prepare(user, saved, "Disable", "IR-8", default)), "read-only directory details cannot prepare an Entra mutation");
        entra.Account = entra.Account! with { BlockReason = null };
        var googleOnly = new UserRemediationService([google], store, config, new(false), clock);
        foreach (var action in new[] { "Disable", "Enable" })
        {
            google.Account = google.Account! with { Enabled = action != "Enable" };
            var plan = await googleOnly.Prepare(user, saved, action, "Google-only organization", default, selectedOperations: ["Google Workspace:" + action]);
            var outcome = await googleOnly.Execute(user, plan.Id, "alex", null);
            check(plan.Targets.Single().Provider == "Google Workspace" && outcome.Single().Status == "Succeeded" &&
                store.History("alex").Any(h => h.Action == action && h.Details.Contains("12345")),
                "Google-only " + action + " works without an Entra/AD account and records the confirmed Google ID in audit history");
        }
        await Graph(check);
        await LegacyGraph(folder, check);
        await Google(folder, check);
        await AccountResolution(folder, check);
        await ResponseFlows(folder, check);
        // The folder is an isolated synthetic fixture created by this test.
        Directory.Delete(folder, recursive: true);
    }
    private static async Task ResponseFlows(string folder, Action<bool, string> check)
    {
        var config = Settings(); config["Organization:DefaultDomain"] = "example.org";
        var clock = new Clock(); var user = User(); var store = new RemediationStore(Path.Combine(folder, "responses"));
        var ad = new DirectoryStub("Active Directory", new("Active Directory", "ad-alex", "alex@example.org", "Alex", true, null, Sid: "matching-sid"));
        var entra = new DirectoryStub("Entra", new("Entra", "entra-alex", "alex@example.org", "Alex", true, null, true, "matching-sid"));
        var google = new DirectoryStub("Google Workspace", new("Google Workspace", "google-alex", "alex@example.org", "Alex", true, null));
        var service = new UserRemediationService([ad, entra, google], store, config, new(false), clock);
        var saved = new SavedInvestigation("response-investigation", new() { Account = "alex", Kind = InvestigationKind.User },
            new("alex", clock.Now.AddHours(-1), clock.Now, false, [], [], 0), clock.Now, clock.Now.AddMinutes(30));
        string[] contain = ["Active Directory:Disable", "Entra:Disable", "Entra:RevokeSessions", "Google Workspace:Disable", "Google Workspace:RevokeSessions"];
        check(await Denied(() => service.Prepare(user, saved, "Contain", "Test", default)), "containment requires an explicit operation selection");
        check(await Denied(() => service.Prepare(user, saved, "Restore", "Test", default)) &&
            await Denied(() => service.Prepare(user, saved, "Restore", "Test", default, selectedOperations: ["Entra:Enable"])), "restore cannot implicitly enable accounts or target a currently enabled account");
        foreach (var keys in new[] { new[] { "Entra:ResetPassword" }, new[] { "Entra:Disable", "Entra:Disable" }, new[] { "Injected:Disable" }, Array.Empty<string>() })
            check(await Denied(() => service.Prepare(user, saved, "Contain", "Test", default, selectedOperations: keys)), "containment rejects unsupported, duplicate, tampered or empty operation selections");
        check(await Denied(() => service.Prepare(user, saved, "Contain", " ", default, selectedOperations: contain)) &&
            await Denied(() => service.Prepare(user, saved, "Contain", "Test", default, selectedOperations: contain, caseReference: new string('x', 201))), "response reason and case reference are validated server-side");
        var statuses = await service.Load(user, saved, default);
        check(statuses.All(s => s.State == "Enabled" && s.VerifiedAt == clock.Now) && service.Choices(user, statuses).Count(c => c.Action == "Enable" && c.Available) == 0,
            "directory states and verification times are explicit and restore availability follows verified state");
        check(service.Choices(User(id: "alex"), statuses).All(c => !c.Available) &&
            await Denied(() => service.Prepare(User(id: "alex"), saved, "Contain", "Test", default, selectedOperations: contain)), "playbooks retain self-remediation protection in choices and server preparation");
        var plan = await service.Prepare(user, saved, "Contain", "Suspected compromise", default, selectedOperations: contain, caseReference: "INC-42");
        check(plan.Operations?.Length == 5 && plan.Targets.Length == 3 && plan.CaseReference == "INC-42", "containment pins each selected operation under one confirmed response");
        var gate = new TaskCompletionSource<RemediationResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        ad.ExecuteHandler = (_, _) => gate.Task;
        entra.ExecuteHandler = (_, action) => action == "Disable" ? throw new RemediationException("Synthetic permission rejection") : Task.FromResult(new RemediationResult("Entra", "Succeeded", "Accepted"));
        var task = service.Execute(user, plan.Id, "alex@example.org", null);
        var progress = service.Progress(user, plan.Id);
        check(progress.Started && !progress.Finished && progress.Results.Count(r => r.Status == "Running") == 1 && progress.Results.Count(r => r.Status == "Queued") == 4,
            "progress exposes independently queued and running operations while a connector is executing");
        check(await Denied(() => Task.FromResult(service.Progress(User(id: "another"), plan.Id))) &&
            await Denied(() => Task.FromResult(service.Progress(User(false), plan.Id))), "progress is owner-bound and remediator-only");
        check(await Denied(() => service.Execute(user, plan.Id, "alex@example.org", null)) && ad.Writes == 1, "a duplicate submission cannot restart a response already running");
        gate.SetResult(new("Active Directory", "Succeeded", "Verified"));
        var results = await task;
        check(results.Length == 5 && results.Single(r => r.Provider == "Entra" && r.Action == "Disable").Outcome == "Failed" && google.Writes == 2,
            "one failed containment operation does not prevent independent providers or session revocations");
        check(results.Where(r => r.Action == "RevokeSessions").All(r => r.Outcome == "RequestAccepted") &&
            results.Single(r => r.Provider == "Active Directory").Outcome == "VerifiedSuccessful", "session acceptance is distinct from a verified account change");
        check(results.All(r => r.PreviousEnabled == true) && service.Progress(user, plan.Id).Finished, "execution records the pre-confirmation account state for each operation");
        var audit = service.AccountHistory(user, saved with { Id = "another-investigation", Result = saved.Result with { Account = "alex@example.org" } }, null);
        check(audit.Length == 16 && audit.All(r => r.Investigation == saved.Id && r.CaseReference == "INC-42") && audit.Count(r => r.Stage == "Failed") == 1,
            "account-wide history includes all operation stages across username and full-UPN investigations");
        var retry = await service.Prepare(user, saved, "Disable", "Retry after permissions fixed", default, selectedOperations: ["Entra:Disable"]);
        check(retry.Operations is { Length: 1 } && retry.Targets.Single().Provider == "Entra", "a fresh retry confirmation targets only the failed operation");
        ad.ExecuteHandler = null;
        ad.Account = ad.Account! with { Enabled = false }; entra.Account = entra.Account! with { Enabled = false }; google.Account = google.Account! with { Enabled = false };
        check(await Denied(() => service.Prepare(user, saved, "Restore", "Restore Entra only", default, selectedOperations: ["Entra:Enable"])),
            "restoring synced Entra cannot ignore a disabled source AD identity");
        var restore = await service.Prepare(user, saved, "Restore", "Restore selected providers", default, selectedOperations: ["Active Directory:Enable", "Entra:Enable"]);
        ad.ExecuteHandler = (_, _) => { ad.Account = ad.Account! with { Enabled = true }; return Task.FromResult(new RemediationResult(ad.Provider, "Succeeded", "Verified")); };
        entra.ExecuteHandler = null; var googleWrites = google.Writes;
        var restored = await service.Execute(user, restore.Id, "alex@example.org", null);
        check(restored.All(r => r.Outcome == "VerifiedSuccessful") && google.Writes == googleWrites && google.Account.Enabled == false,
            "explicit restoration re-verifies AD before Entra and leaves unselected disabled accounts unchanged");
        ad.Account = null;
        var googleRestore = await service.Prepare(user, saved, "Restore", "Google only", default, selectedOperations: ["Google Workspace:Enable"]);
        check(googleRestore.Targets.Single().Provider == "Google Workspace", "unavailable AD does not prevent explicitly restoring an independent Google identity");
        google.LookupError = new RemediationException("Not found", category: "NotFound"); entra.LookupError = new RemediationException("Permission denied");
        statuses = await service.Load(user, saved, default);
        check(statuses.Single(s => s.Provider == "Google Workspace").State == "NotFound" && statuses.Single(s => s.Provider == "Entra").State == "Error" &&
            statuses.All(s => s.VerifiedAt is null), "not found and provider errors are distinguished and cannot receive verification timestamps");
    }
    private static async Task AccountResolution(string folder, Action<bool, string> check)
    {
        var config = Settings(); config["Organization:DefaultDomain"] = "example.org";
        check(LocalEnvironment.Parse("default_domain=example.org")["Organization:DefaultDomain"] == "example.org",
            "lowercase default_domain binds to the organization domain");
        check(InvestigationIdentity.WithDefaultDomain("alex", "example.org") == "alex@example.org" &&
            InvestigationIdentity.WithDefaultDomain("alex@other.org", "example.org") == "alex@other.org" &&
            InvestigationIdentity.WithDefaultDomain(@"DOMAIN\alex", "example.org") == @"DOMAIN\alex" &&
            InvestigationIdentity.WithDefaultDomain("alex", "") == "alex" && InvestigationIdentity.WithDefaultDomain("alex", "https://example.org") is null,
            "default domains qualify only bare usernames and reject malformed domains");
        var clock = new Clock(); var user = User(); var store = new RemediationStore(Path.Combine(folder, "corrections"));
        var entra = new DirectoryStub("Entra", new("Entra", "alex-id", "alex@example.org", "Alex", true, null));
        var google = new DirectoryStub("Google Workspace", new("Google Workspace", "12345", "alex@example.org", "Alex", true, null));
        var service = new UserRemediationService([entra, google], store, config, new(false), clock);
        var query = new InvestigationQuery { Account = "alex" };
        var saved = new SavedInvestigation("correction", query, new("alex", clock.Now.AddHours(-24), clock.Now, false, [], [], 0), clock.Now, clock.Now.AddMinutes(30));
        await service.Load(user, saved, default);
        check(entra.Lookups.Single() == "alex@example.org" && google.Lookups.Single() == "alex@example.org" && saved.Query.Account == "alex",
            "short remediation usernames resolve with the default domain even without logs or AD, preserving the evidence search");
        entra.Account = entra.Account! with { Id = "robin-id", Login = "robin@example.org" };
        google.Account = google.Account! with { Id = "67890", Login = "robin@example.org" };
        var plan = await service.Prepare(user, saved, "Disable", "Corrected username", default, "robin");
        check(plan.TargetAccount == "robin@example.org" && plan.Account == "alex" && entra.Lookups.Last() == "robin@example.org" && google.Lookups.Last() == "robin@example.org",
            "manual corrections are freshly resolved in every directory and pinned separately from the investigation account");
        check(await Denied(() => service.Execute(user, plan.Id, "alex", null)) && entra.Writes == 0 && google.Writes == 0,
            "typing the original investigation account cannot confirm an action against a corrected account");
        var results = await service.Execute(user, plan.Id, "robin@example.org", null);
        check(results.All(r => r.AccountLogin == "robin@example.org") && store.History("alex").Any(h => h.Details.Contains("robin@example.org")),
            "corrected actions record their actual account logins in the original investigation's audit history");
        check(await Denied(() => service.Prepare(user, saved, "Disable", "bad input", default, "robin OR admin")) &&
            await Denied(() => service.Load(user, saved, default, "robin@@example.org")), "invalid corrections are rejected before directory queries");
        config["Remediation:ProtectedAccounts:0"] = "robin@example.org";
        check(await Denied(() => service.Prepare(user, saved, "Disable", "protected", default, "robin")), "manual account corrections cannot bypass protected accounts");
        config["Remediation:ProtectedAccounts:0"] = null;
        config["Organization:DefaultDomain"] = "bad/domain";
        check(await Denied(() => service.Load(user, saved, default)), "an invalid default domain gives an actionable error before lookup");
        await service.Load(user, saved, default, "robin@example.org");
        check(entra.Lookups.Last() == "robin@example.org", "a full manual email can resolve without using a malformed default domain");
        config["Organization:DefaultDomain"] = null;
        await service.Load(user, saved, default, "robin");
        check(entra.Lookups.Last() == "" && google.Lookups.Last() == "", "a corrected bare name without a domain or AD result never falls back to the original evidence identity");
    }
    private static async Task Google(string folder, Action<bool, string> check)
    {
        var config = Settings(); using var rsa = RSA.Create(2048);
        var keyPath = Path.Combine(folder, "synthetic-google-key.json");
        await File.WriteAllTextAsync(keyPath, JsonSerializer.Serialize(new { type = "service_account", client_email = "synthetic@project.iam.gserviceaccount.com", private_key = rsa.ExportRSAPrivateKeyPem() }));
        config["Remediation:Google:Enabled"] = "true"; config["Remediation:Google:ServiceAccountPath"] = keyPath;
        config["Remediation:Google:DelegatedAdmin"] = "security@example.org"; config["Remediation:Google:Domains:0"] = "example.org";
        const string userJson = "{\"id\":\"12345\",\"primaryEmail\":\"alex@example.org\",\"name\":{\"fullName\":\"Alex\"},\"suspended\":false}";
        using var http = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(userJson), Json("", HttpStatusCode.NoContent));
        var google = new GoogleUserRemediation(new(http), config);
        var result = await google.Execute(new("Google Workspace", "12345", "alex@example.org", "Alex", true, null), "RevokeSessions", null, default);
        var form = http.Calls[0].Body.Split('&').Select(v => v.Split('=', 2)).ToDictionary(v => v[0], v => Uri.UnescapeDataString(v[1]));
        var payload = form["assertion"].Split('.')[1].Replace('-', '+').Replace('_', '/');
        using var claims = JsonDocument.Parse(Convert.FromBase64String(payload.PadRight((payload.Length + 3) / 4 * 4, '=')));
        check(result.Status == "Succeeded" && http.Calls[2].Url.EndsWith("/users/12345/signOut") && http.Calls[2].Body == "", "Google sign-out uses the verified immutable ID with an empty request body");
        check(claims.RootElement.GetProperty("sub").GetString() == "security@example.org" && claims.RootElement.GetProperty("scope").GetString() ==
            "https://www.googleapis.com/auth/admin.directory.user https://www.googleapis.com/auth/admin.directory.user.security",
            "Google requests user-write and session-security delegation under the configured administrator");
        check((await google.Lookup("alex@another.org", default)).Account is null && http.Calls.Count == 3, "Google does not send out-of-domain account lookups or silently map unrelated users");
        var account = new RemediationAccount("Google Workspace", "12345", "alex@example.org", "Alex", true, null);
        check(await Denied(() => google.Execute(account, "ResetPassword", null, default)) && http.Calls.Count == 3, "Google password resets are rejected before sending a request");
        var suspendedJson = userJson.Replace("\"suspended\":false", "\"suspended\":true");
        foreach (var action in new[] { "Disable", "Enable" })
        {
            using var state = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(action == "Disable" ? userJson : suspendedJson),
                Json(action == "Disable" ? suspendedJson : userJson), Json(action == "Disable" ? suspendedJson : userJson));
            var outcome = await new GoogleUserRemediation(new(state), config).Execute(account, action, null, default);
            check(outcome.Status == "Succeeded" && state.Calls.Count == 4 && state.Calls[2].Method == "PUT" &&
                state.Calls[2].Url.EndsWith("/users/12345") && state.Calls[2].Body == (action == "Disable" ? "{\"suspended\":true}" : "{\"suspended\":false}") && state.Calls[3].Method == "GET",
                "Google " + action + " updates only suspension by immutable ID and verifies the new state");
        }
        using var changed = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(userJson.Replace("alex@example.org", "someone-else@example.org")));
        check(await Denied(() => new GoogleUserRemediation(new(changed), config).Execute(account, "Disable", null, default)) && changed.Calls.All(c => c.Method != "PUT"),
            "a changed Google identity prevents suspension before any write");
        foreach (var verification in new[] { Json(userJson), Json(suspendedJson.Replace("12345", "54321")), Json("", HttpStatusCode.Forbidden) })
        {
            using var unverified = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(userJson), Json(suspendedJson), verification);
            check((await new GoogleUserRemediation(new(unverified), config).Execute(account, "Disable", null, default)).Status == "Unknown" && unverified.Calls.Count(c => c.Method == "PUT") == 1,
                "Google suspension remains uncertain when verification is unchanged, mismatched or unavailable, without retrying the write");
        }
        using var rejected = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(userJson), Json("private provider error", HttpStatusCode.Forbidden));
        check(await Denied(() => new GoogleUserRemediation(new(rejected), config).Execute(account, "Disable", null, default)) && rejected.Calls.Count == 3,
            "denied Google suspension does not report success or retry the write");
        using var unauthorized = new Handler(Json("{\"error\":\"unauthorized_client\",\"error_description\":\"secret assertion must never appear\"}", HttpStatusCode.Unauthorized));
        try { await new GoogleUserRemediation(new(unauthorized), config).Lookup(account.Login, default); check(false, "expected delegation denial"); }
        catch (RemediationException error) { check(error.Message.Contains("numeric client ID") && error.Message.Contains("admin.directory.user.security") && !error.Message.Contains("secret assertion") && unauthorized.Calls.Count == 1,
            "Google token authorization failures identify delegation setup without exposing provider text or attempting user lookup"); }
    }
    private sealed class Handler(params HttpResponseMessage[] replies) : HttpMessageHandler, IHttpClientFactory
    {
        private readonly Queue<HttpResponseMessage> responses = new(replies);
        public List<(string Method, string Url, string Body)> Calls { get; } = [];
        public HttpClient CreateClient(string name) => new(this, false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls.Add((request.Method.Method, request.RequestUri!.ToString(), request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct)));
            if (responses.Count == 0) throw new InvalidOperationException("Unexpected request");
            return responses.Dequeue();
        }
    }
    private static HttpResponseMessage Json(string text, HttpStatusCode status = HttpStatusCode.OK) => new(status) { Content = new StringContent(text) };
    private static string Account(bool enabled = true, bool synced = false, string login = "alex@example.org", string? userType = "Member", string? sid = null) => JsonSerializer.Serialize(new {
        id = "33333333-3333-3333-3333-333333333333", userPrincipalName = login, displayName = "Alex", userType, accountEnabled = enabled,
        lastPasswordChangeDateTime = "2026-11-20T12:00:00Z", onPremisesSyncEnabled = synced, onPremisesSecurityIdentifier = sid });
    private static async Task Graph(Action<bool, string> check)
    {
        var config = Settings();
        using var http = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(Account()), Json("", HttpStatusCode.NoContent), Json(Account(false)));
        var provider = new EntraRemediation(new(http), new(config), config);
        var account = new RemediationAccount("Entra", "33333333-3333-3333-3333-333333333333", "alex@example.org", "Alex", true, null);
        foreach (var type in new string?[] { null, "", "Guest", "Unexpected" })
        {
            using var readOnly = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(Account(userType: type)));
            var details = await new EntraRemediation(new(readOnly), new(config), config).Lookup(account.Login, default);
            check(details.Account?.Login == account.Login && details.Account.Enabled == true && details.Account.PasswordChangedAt.HasValue &&
                details.Account.BlockReason is not null && details.Message.Contains("read-only"),
                "Graph " + (type ?? "null") + " userType retains status and password date for read-only display");
            using var incomplete = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(Account(userType: type)));
            try { await new EntraRemediation(new(incomplete), new(config), config).Execute(account, "Disable", null, default); check(false, "expected member verification denial"); }
            catch (RemediationException error) { check(incomplete.Calls.Count == 2 && incomplete.Calls.All(c => c.Method != "PATCH") &&
                (!string.IsNullOrWhiteSpace(type) ? error.Message.Contains("Guest accounts") : error.Message.Contains("User.Read.All") && error.Message.Contains("admin consent")),
                "Graph " + (type ?? "null") + " userType blocks writes and distinguishes incomplete permissions from a guest account"); }
        }
        var result = await provider.Execute(account, "Disable", null, default);
        check(result.Status == "Succeeded" && http.Calls.Count(c => c.Method == "PATCH") == 1 && http.Calls[2].Body == "{\"accountEnabled\":false}" && http.Calls[2].Url.Contains(account.Id), "Graph disable sends only accountEnabled to the confirmed immutable ID and verifies the new state");
        using var reset = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(Account()), Json("", HttpStatusCode.NoContent), Json(Account().Replace("2026-11-20", "2026-11-25")));
        var resetResult = await new EntraRemediation(new(reset), new(config), config).Execute(account, "ResetPassword", "synthetic-temporary-password", default);
        using var resetBody = JsonDocument.Parse(reset.Calls[2].Body);
        check(resetResult.Status == "Succeeded" && resetResult.PasswordChangedAt?.Day == 25 && resetBody.RootElement.GetProperty("passwordProfile").GetProperty("forceChangePasswordNextSignIn").GetBoolean(),
            "cloud-only reset forces a password change and records the newly returned password date");
        using var changed = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(Account(login: "someone-else@example.org")));
        check(await Denied(() => new EntraRemediation(new(changed), new(config), config).Execute(account, "Disable", null, default)) && changed.Calls.All(c => c.Method != "PATCH"), "a renamed or substituted Graph account is rejected before mutation");
        using var sync = new Handler(Json("{\"access_token\":\"synthetic\"}"), Json(Account(synced: true)));
        check(await Denied(() => new EntraRemediation(new(sync), new(config), config).Execute(account with { Synced = true }, "ResetPassword", "synthetic-temporary-password", default)) && sync.Calls.All(c => c.Method != "PATCH"), "the Graph provider itself rejects synced password resets");
        using var denied = new Handler(Json("secret-provider-error", HttpStatusCode.Forbidden));
        try { await new EntraRemediation(new(denied), new(config), config).Lookup(account.Login, default); check(false, "expected provider denial"); }
        catch (RemediationException error) { check(!error.Message.Contains("secret-provider-error"), "provider errors cannot echo credentials or password bodies to the browser"); }
    }
    private static async Task LegacyGraph(string folder, Action<bool, string> check)
    {
        const string sid = "S-1-5-21-111-222-333-1234";
        var config = Settings();
        config["Remediation:ActiveDirectory:Enabled"] = "true";
        config["Remediation:ActiveDirectory:Server"] = "dc.example.org";
        config["Remediation:ActiveDirectory:SearchBase"] = "OU=Staff,DC=example,DC=org";
        var original = new RemediationAccount("Active Directory", "44444444-4444-4444-4444-444444444444", "alex@example.org", "Alex", true, null, false, sid);
        var ad = new DirectoryStub("Active Directory", original);
        var legacy = Account(synced: true, userType: null, sid: sid);
        HttpResponseMessage TokenReply() => Json("{\"access_token\":\"synthetic\"}");
        async Task<RemediationDirectoryStatus> Lookup(string json)
        {
            using var response = new Handler(TokenReply(), Json(json));
            return await new EntraRemediation(new(response), new(config), config, ad).Lookup(original.Login, default);
        }
        var status = await Lookup(legacy);
        var verified = status.Account!;
        check(verified.BlockReason is null && status.Message.Contains("Verified through on-premises AD") && verified.AdVerification is { } proof &&
            proof.Id == original.Id && proof.Login == original.Login && proof.Sid == sid && proof.Server == "dc.example.org" && proof.SearchBase == "ou=staff,dc=example,dc=org",
            "legacy Entra account is verified by matching a scoped AD UPN/SID and pins the AD GUID, DC and search base");
        foreach (var type in new[] { "", "  " })
            check((await Lookup(Account(synced: true, userType: type, sid: sid))).Account is { BlockReason: null, AdVerification: not null }, "blank legacy account type can use the same strict AD fallback");
        foreach (var type in new[] { "Guest", "guest", "Unexpected" })
        {
            ad.Lookups.Clear();
            check((await Lookup(Account(synced: true, userType: type, sid: sid))).Account is { BlockReason: not null, AdVerification: null } && ad.Lookups.Count == 0,
                "explicit " + type + " account cannot use AD verification to bypass membership restrictions");
        }
        ad.Lookups.Clear();
        check((await Lookup(Account(synced: true, sid: sid))).Account is { BlockReason: null, AdVerification: null } && ad.Lookups.Count == 0,
            "explicit Entra Member accounts retain their existing verification path");
        foreach (var json in new[] { Account(userType: null, sid: sid), Account(synced: true, userType: null),
            Account(synced: true, userType: null, sid: "malformed"), legacy.Replace("\"userType\":null,", ""), legacy.Replace("\"userType\":null", "\"userType\":123") })
        {
            ad.Lookups.Clear();
            check((await Lookup(json)).Account is { BlockReason: not null, AdVerification: null } && ad.Lookups.Count == 0,
                "cloud-only, missing SID or missing/malformed Graph classification cannot qualify for the legacy fallback");
        }
        foreach (var account in new RemediationAccount?[] { null, original with { Sid = "S-1-5-21-111-222-333-9999" },
            original with { Login = "someone-else@example.org" }, original with { Id = Guid.Empty.ToString() },
            original with { Provider = "Other" }, original with { BlockReason = "Protected" } })
        {
            ad.Account = account;
            check((await Lookup(legacy)).Account is { BlockReason: not null, AdVerification: null }, "missing, mismatched or protected AD identity leaves legacy details read-only");
        }
        ad.Account = original; ad.LookupError = new RemediationException("Synthetic AD outage");
        check((await Lookup(legacy)).Account is { BlockReason: not null, AdVerification: null }, "AD outage cannot unlock a legacy account and does not hide its readable Graph details");
        ad.LookupError = null;
        config["Remediation:ActiveDirectory:Enabled"] = "false"; ad.Lookups.Clear();
        check((await Lookup(legacy)).Account is { BlockReason: not null, AdVerification: null } && ad.Lookups.Count == 0, "disabled AD connector cannot verify legacy membership");
        config["Remediation:ActiveDirectory:Enabled"] = "true";

        foreach (var action in new[] { "Disable", "Enable" })
        {
            ad.Lookups.Clear();
            using var responses = new Handler(TokenReply(), Json(legacy), Json("", HttpStatusCode.NoContent),
                Json(Account(enabled: action == "Enable", synced: true, userType: null, sid: sid)));
            var result = await new EntraRemediation(new(responses), new(config), config, ad).Execute(verified, action, null, default);
            check(result.Status == "Succeeded" && ad.Lookups.Count == 2 && responses.Calls.Count(c => c.Method == "PATCH") == 1 &&
                responses.Calls[2].Url.Contains(verified.Id), "legacy " + action + " verifies AD again before the immutable-ID Graph write and on readback");
        }
        ad.Lookups.Clear();
        using (var responses = new Handler(TokenReply(), Json(legacy), Json("{\"value\":true}")))
        {
            var result = await new EntraRemediation(new(responses), new(config), config, ad).Execute(verified, "RevokeSessions", null, default);
            check(result.Status == "Succeeded" && ad.Lookups.Count == 1 && responses.Calls[2].Url.Contains(verified.Id + "/revokeSignInSessions") && ad.Writes == 0,
                "legacy session revocation uses fresh AD identity verification without changing AD");
        }
        using (var responses = new Handler(TokenReply(), Json(legacy)))
            check(await Denied(() => new EntraRemediation(new(responses), new(config), config, ad).Execute(verified, "ResetPassword", "synthetic-temporary-password", default)) && responses.Calls.Count == 2,
                "AD-verified legacy passwords still cannot be reset directly in Entra");
        foreach (var json in new[] { legacy, Account(synced: true, userType: "Guest", sid: sid), Account(synced: true, sid: sid),
            Account(userType: null, sid: sid), legacy.Replace(verified.Id, "55555555-5555-5555-5555-555555555555") })
        {
            ad.Account = json == legacy ? original with { Id = "55555555-5555-5555-5555-555555555555" } : original;
            using var responses = new Handler(TokenReply(), Json(json));
            check(await Denied(() => new EntraRemediation(new(responses), new(config), config, ad).Execute(verified, "Disable", null, default)) && responses.Calls.Count == 2,
                "changed AD GUID, Entra type, sync state or Entra object ID invalidates the prior legacy confirmation before a write");
        }
        ad.Account = original;
        ad.LookupError = new RemediationException("Synthetic AD unavailable after confirmation");
        using (var responses = new Handler(TokenReply(), Json(legacy)))
            check(await Denied(() => new EntraRemediation(new(responses), new(config), config, ad).Execute(verified, "Disable", null, default)) && responses.Calls.Count == 2,
                "losing AD access after confirmation prevents the legacy Graph mutation");
        ad.LookupError = null;
        ad.Account = original with { Sid = "S-1-5-21-111-222-333-9999" };
        using (var responses = new Handler(TokenReply(), Json(Account(synced: true, userType: null, sid: ad.Account.Sid))))
            check(await Denied(() => new EntraRemediation(new(responses), new(config), config, ad).Execute(verified, "Disable", null, default)) && responses.Calls.Count == 2,
                "a newly matching SID cannot replace the SID in the confirmed legacy identity");
        ad.Account = original;
        foreach (var key in new[] { "Remediation:ActiveDirectory:Server", "Remediation:ActiveDirectory:SearchBase" })
        {
            var previous = config[key]; config[key] = key.EndsWith(":Server") ? "other.example.org" : "OU=Other,DC=example,DC=org";
            using var responses = new Handler(TokenReply(), Json(legacy));
            check(await Denied(() => new EntraRemediation(new(responses), new(config), config, ad).Execute(verified, "Disable", null, default)) && responses.Calls.Count == 2,
                "changing the AD verification scope requires fresh confirmation");
            config[key] = previous;
        }
        ad.LookupReplies.Enqueue(original); ad.LookupReplies.Enqueue(null);
        using (var responses = new Handler(TokenReply(), Json(legacy), Json("", HttpStatusCode.NoContent), Json(Account(enabled: false, synced: true, userType: null, sid: sid))))
        {
            var result = await new EntraRemediation(new(responses), new(config), config, ad).Execute(verified, "Disable", null, default);
            check(result.Status == "Unknown" && responses.Calls.Count == 4, "AD verification lost after a write reports uncertainty without repeating the action");
        }

        var clock = new Clock(); var store = new RemediationStore(Path.Combine(folder, "legacy"));
        var saved = new SavedInvestigation("legacy", new InvestigationQuery { Account = "alex@example.org", Kind = InvestigationKind.User },
            new("alex@example.org", clock.Now.AddHours(-1), clock.Now, false, [], [], 0), clock.Now, clock.Now.AddMinutes(30));
        using var preparation = new Handler(TokenReply(), Json(legacy), TokenReply(), Json(legacy), Json("{\"value\":true}"),
            TokenReply(), Json(legacy), TokenReply(), Json(legacy), TokenReply(), Json(legacy), TokenReply(), Json(legacy), TokenReply(), Json(legacy));
        var entra = new EntraRemediation(new(preparation), new(config), config, ad);
        var service = new UserRemediationService([ad, entra], store, config, new(false), clock);
        var plan = await service.Prepare(User(), saved, "RevokeSessions", "Legacy verification check", default);
        check(plan.Targets.Single().AdVerification == verified.AdVerification && plan.Notices.Any(n => n.Contains("legacy account type unspecified")),
            "legacy verification evidence is pinned in confirmation and explained to the remediator");
        var reopened = new UserRemediationService([ad, entra], new RemediationStore(Path.Combine(folder, "legacy")), config, new(false), clock);
        var receipt = await reopened.Execute(User(), plan.Id, saved.Result.Account, null);
        check(receipt.Single().Status == "Succeeded" && store.History(saved.Result.Account).Any(row =>
            row.Stage == "Started" && row.Details.Contains(original.Id) && row.Details.Contains("AdVerification") && row.Details.Contains("dc.example.org")),
            "stored legacy confirmation survives reopening and audit history retains AD verification identity and scope");
        check(await Denied(() => service.Prepare(User(id: "alex"), saved, "RevokeSessions", "Self check", default)), "AD fallback cannot bypass self-remediation protection");
        check(await Denied(() => service.Prepare(User(id: verified.Id), saved, "RevokeSessions", "Self ID check", default)), "legacy self-remediation is blocked by Entra object ID even when the login claim differs");
        check(await Denied(() => service.Prepare(User(id: verified.Id), saved, "ResetPassword", "Self AD check", default)), "legacy AD-only password reset also protects the signed-in Entra object ID");
        config["Remediation:ProtectedAccounts:0"] = verified.Id;
        check(await Denied(() => service.Prepare(User(), saved, "RevokeSessions", "Protected check", default)), "AD fallback cannot bypass protected Entra object IDs");
        check(await Denied(() => service.Prepare(User(), saved, "ResetPassword", "Protected AD check", default)), "protected legacy Entra IDs also protect the verified AD account from a synced reset");
    }
    public static async Task Routes(HttpClient web, IServiceProvider services, ClaimsPrincipal user, Func<string> cookie,
        string csrf, SavedInvestigation saved, Action<bool, string> check)
    {
        var config = services.GetRequiredService<IConfiguration>();
        async Task<HttpResponseMessage> Post(string handler, Dictionary<string, string>? fields = null, bool token = true)
        {
            fields ??= new(); fields["Investigation"] = saved.Id;
            if (token) fields["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf);
            using var request = new HttpRequestMessage(HttpMethod.Post, "/Remediation?handler=" + handler) { Content = new FormUrlEncodedContent(fields) };
            request.Headers.Add("Cookie", cookie());
            return await web.SendAsync(request);
        }
        check((await web.PostAsync("/Remediation?handler=Execute", new FormUrlEncodedContent([]))).StatusCode == HttpStatusCode.Redirect,
            "anonymous callers cannot access remediation endpoints");
        config["Remediation:Enabled"] = "true";
        check((await Post("Status")).StatusCode == HttpStatusCode.Redirect, "an authenticated investigator without Remediator cannot read or execute remediation endpoints");
        var identity = (ClaimsIdentity)user.Identity!; var role = new Claim(identity.RoleClaimType, RemediationRules.Role); identity.AddClaim(role);
        try
        {
            using var pageRequest = new HttpRequestMessage(HttpMethod.Get, "/investigate/user?investigation=" + saved.Id);
            pageRequest.Headers.Add("Cookie", cookie());
            var page = await web.SendAsync(pageRequest);
            var html = await page.Content.ReadAsStringAsync();
            if (Environment.GetEnvironmentVariable("BIFROST_REMEDIATION_PREVIEW") is { Length: > 0 } preview) await File.WriteAllTextAsync(preview, html);
            csrf = System.Text.RegularExpressions.Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
            check(html.Contains("remediation-status-form") && html.Contains("remediation-confirm"), "the user page renders the remediation controls and confirmation dialog for authorized operators");
            check(html.Contains("id=\"remediation-account\"") && html.Contains("name=\"AccountOverride\""), "authorized remediation includes an editable account correction field");
            check((await Post("Prepare", new() { ["Action"] = "Disable", ["Reason"] = "Route check" }, false)).StatusCode == HttpStatusCode.BadRequest,
                "remediation preparation requires antiforgery even for authorized remediators");
            using var status = await Post("Status");
            check(status.StatusCode == HttpStatusCode.OK && status.Headers.CacheControl?.NoStore == true, "authorized remediation status loads privately without changing directory state");
            check((await Post("Status", new() { ["AccountOverride"] = "bad OR account" })).StatusCode == HttpStatusCode.BadRequest,
                "manual identity corrections are validated at the HTTP boundary");
            using var prepared = await Post("Prepare", new() { ["Action"] = "Disable", ["Reason"] = "Route check", ["SelectedOperations"] = "Entra:Disable" });
            check(prepared.StatusCode == HttpStatusCode.OK, "the endpoint prepares explicitly selected provider operations");
            using var json = JsonDocument.Parse(await prepared.Content.ReadAsStringAsync()); var id = json.RootElement.GetProperty("id").GetString()!;
            check((await Post("Execute", new() { ["Operation"] = id, ["Confirmation"] = saved.Result.Account }, false)).StatusCode == HttpStatusCode.BadRequest,
                "the live mutation endpoint also enforces antiforgery");
            check((await Post("Execute", new() { ["Operation"] = id, ["Confirmation"] = saved.Result.Account })).StatusCode == HttpStatusCode.OK,
                "a confirmed remediation runs through the authorized Razor endpoint with stubbed directory connections");
            check((await Post("Execute", new() { ["Operation"] = id, ["Confirmation"] = saved.Result.Account })).StatusCode == HttpStatusCode.BadRequest,
                "repeated HTTP submission cannot repeat a directory mutation");
            using var progressRequest = new HttpRequestMessage(HttpMethod.Get, "/Remediation?handler=Progress&operation=" + id);
            progressRequest.Headers.Add("Cookie", cookie());
            using var progress = await web.SendAsync(progressRequest);
            using var progressJson = JsonDocument.Parse(await progress.Content.ReadAsStringAsync());
            check(progress.StatusCode == HttpStatusCode.OK && progress.Headers.CacheControl?.NoStore == true && progressJson.RootElement.GetProperty("finished").GetBoolean(),
                "authorized progress exposes finished results without browser caching or further mutations");
            config["Remediation:Enabled"] = "false";
            check((await Post("Status")).StatusCode == HttpStatusCode.Redirect, "turning off remediation blocks an already signed-in remediator");
        }
        finally { foreach (var assigned in identity.FindAll(identity.RoleClaimType).Where(c => c.Value == RemediationRules.Role).ToArray()) identity.RemoveClaim(assigned); config["Remediation:Enabled"] = "false"; }
    }
}
