using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using Bifrost.Models;

namespace Bifrost.Services;

// A bounded, app-owned queue survives navigation without capturing the request's scoped services.
public sealed class InvestigationRunner(IServiceScopeFactory scopes, InvestigationCache cache, AuthenticationNetworks networks,
    IbossConnection iboss, IConfiguration configuration) : BackgroundService
{
    private sealed record Work(ClaimsPrincipal User, SavedInvestigation Saved, bool Iboss);
    private readonly Channel<Work> queue = Channel.CreateBounded<Work>(new BoundedChannelOptions(8) { FullMode = BoundedChannelFullMode.Wait });
    private readonly object gate = new();
    public SavedInvestigation? Start(ClaimsPrincipal user, InvestigationQuery query, bool refresh)
    {
        System.ComponentModel.DataAnnotations.Validator.ValidateObject(query, new(query), validateAllProperties: true);
        var fingerprint = networks.Current.Version + Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
            configuration.AsEnumerable().Where(pair => pair.Key.StartsWith("Iboss:") || pair.Key.StartsWith("Adlumin:") || pair.Key.StartsWith("IpInfo:"))
                .OrderBy(pair => pair.Key).ToArray())));
        lock (gate) {
            var recent = cache.Recent(user, query, fingerprint);
            if (recent is not null && (!refresh || recent.Result.IsLoading)) { cache.RememberLatest(user, recent); return recent; }
            var (start, end) = query.Window(DateTimeOffset.UtcNow);
            var useIboss = iboss.Enabled;
            var status = new List<InvestigationSourceStatus> { new("Adlumin", "Queued") };
            if (useIboss) status.Add(new("iboss API", "Queued"));
            var result = networks.Assess(new(query.Account, start, end, false, [], [], 0) {
                IsLoading = true, SourceStatus = status, SearchSources = status.Select(item => item.Name).ToArray()
            });
            var saved = cache.Save(user, query, result, "Live investigation");
            if (saved is null) return null;
            // Clone mutable request data through the cache before handing work to the background service.
            saved = cache.Get(user, saved.Id, query.Kind)!;
            if (!queue.Writer.TryWrite(new(new ClaimsPrincipal(user.Identities.Select(identity => new ClaimsIdentity(identity))), saved, useIboss))) {
                return cache.Update(user, saved.Id, result with { IsLoading = false, SourceStatus = [],
                    Warnings = ["The investigation queue is full. Refresh evidence in a moment."] });
            }
            cache.RememberSearch(user, saved, fingerprint);
            return saved;
        }
    }
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => Task.WhenAll(Consume(stoppingToken), Consume(stoppingToken));
    private async Task Consume(CancellationToken stoppingToken)
    {
        await foreach (var work in queue.Reader.ReadAllAsync(stoppingToken)) {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            budget.CancelAfter(TimeSpan.FromMinutes(3));
            try {
                if (cache.GetForEvidence(work.User, work.Saved.Id) is null) continue;
                using var scope = scopes.CreateScope();
                var service = scope.ServiceProvider.GetRequiredService<InvestigationService>();
                var query = new InvestigationQuery { Account = work.Saved.Query.Account, Kind = work.Saved.Query.Kind,
                    EmailField = work.Saved.Query.EmailField, Hours = 0, Start = work.Saved.Result.Start, End = work.Saved.Result.End };
                await service.SearchProgressivelyAsync(query, work.Iboss, result => {
                    if (cache.Update(work.User, work.Saved.Id, result) is null) throw new InvalidOperationException("Investigation cache unavailable.");
                    return Task.CompletedTask;
                }, budget.Token);
            }
            catch (Exception) {
                if (cache.GetForEvidence(work.User, work.Saved.Id) is { } saved)
                    cache.Update(work.User, saved.Id, saved.Result with { IsLoading = false,
                        SourceStatus = saved.Result.SourceStatus.Select(source => source.State is "Loading" or "Queued" ? source with { State = "Partial" } : source).ToArray(),
                        Warnings = saved.Result.Warnings.Append("Investigation stopped before all evidence was loaded. Refresh evidence to retry.").Distinct().ToArray() });
            }
        }
    }
}
