using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class InvestigationCacheChecks
{
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private static ClaimsPrincipal User(string id, string tenant = "tenant-a") => new(new ClaimsIdentity([
        new Claim("oid", id), new Claim("tid", tenant), new Claim("iss", "issuer")], "test"));
    public static void Run(Action<bool, string> check)
    {
        var clock = new Clock();
        using var cache = new InvestigationCache(clock);
        var user = User("investigator-a");
        var query = new InvestigationQuery { Account = "alex@example.com", Hours = 0, Start = clock.Now.AddHours(-2), End = clock.Now };
        var events = new List<SecurityEvent> { new("event-1", clock.Now, "Signed in", "Evidence", "low", "office365", false,
            query.Account, ["8.8.8.8"], [], JsonSerializer.SerializeToElement(new { original = true })) };
        var result = new InvestigationResult(query.Account, query.Start.Value, clock.Now, false, events, ["Partial evidence"], 1) { NetworkPolicyVersion = "version-a" };
        var saved = cache.Save(user, query, result)!;
        query.Account = "changed@example.com"; events.Clear();
        var restored = cache.Get(user, saved.Id, InvestigationKind.User)!;
        check(restored.Query.Account == "alex@example.com" && restored.Result.Events.Single().Raw.GetProperty("original").GetBoolean() &&
            restored.Result.Warnings.Single() == "Partial evidence" && restored.Result.NetworkPolicyVersion == "version-a" && restored.Query.Start == query.Start,
            "navigation cache preserves an immutable evidence snapshot, custom bounds and partial-result warnings");
        restored.Query.Account = "another-change@example.com";
        check(cache.Get(user, saved.Id, InvestigationKind.User)!.Query.Account == "alex@example.com", "restored evidence cannot mutate the saved investigation");
        check(cache.Get(User("investigator-b"), saved.Id, InvestigationKind.User) is null && cache.Get(User("investigator-a", "tenant-b"), saved.Id, InvestigationKind.User) is null &&
            cache.Get(new ClaimsPrincipal(), saved.Id, InvestigationKind.User) is null && cache.Get(user, saved.Id, InvestigationKind.IP) is null,
            "saved investigations are isolated by investigator, tenant and investigation type");
        check(cache.Save(new ClaimsPrincipal(new ClaimsIdentity([new Claim("name", "display only")], "test")), query, result) is null &&
            cache.Get(user, "not-an-id", InvestigationKind.User) is null, "cache requires a stable authenticated subject and opaque valid IDs");
        var second = cache.Save(user, query, result)!;
        check(second.Id != saved.Id && cache.Latest(user, InvestigationKind.User)!.Id == second.Id && cache.Get(user, saved.Id, InvestigationKind.User) is not null &&
            cache.Latest(user, InvestigationKind.IP) is null, "fresh searches get new IDs while Back can still restore an earlier investigation");
        var recentQuery = new InvestigationQuery { Account = "alex@example.com", Hours = 24 };
        var recent = cache.Save(user, recentQuery, result with { IsLoading = true, SourceStatus = [new("Adlumin", "Loading")] })!;
        cache.RememberSearch(user, recent, "config-a");
        check(cache.Recent(user, recentQuery, "config-a")?.Id == recent.Id && cache.Recent(User("other"), recentQuery, "config-a") is null &&
            cache.Recent(user, recentQuery, "config-b") is null && cache.Recent(user, new() { Account = recentQuery.Account, Hours = 6 }, "config-a") is null,
            "recent search reuse is isolated by owner, exact query, lookback and configuration");
        var update = cache.Update(user, recent.Id, result with { Events = restored.Result.Events, IsLoading = false });
        check(update?.Revision == 1 && cache.GetForEvidence(user, recent.Id)?.Result.Events.Count == 1 &&
            update.ExpiresAt == recent.ExpiresAt && cache.Update(User("other"), recent.Id, result) is null,
            "progress updates preserve ownership, original evidence, revision and fixed retention");
        clock.Now += TimeSpan.FromMinutes(5);
        check(cache.Recent(user, recentQuery, "config-a") is null && cache.GetForEvidence(user, recent.Id) is not null,
            "automatic reuse ends at five minutes while navigation remains available");
        clock.Now -= TimeSpan.FromMinutes(5);
        clock.Now += TimeSpan.FromMinutes(29);
        check(cache.Get(user, saved.Id, InvestigationKind.User) is not null, "navigation results remain available within the retention window");
        clock.Now += TimeSpan.FromMinutes(1);
        check(cache.Get(user, saved.Id, InvestigationKind.User) is null && cache.Latest(user, InvestigationKind.User) is null,
            "cache expires after 30 minutes even when results were recently reopened");
    }
}
