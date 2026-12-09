using Bifrost.Models;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class InvestigationService(AdluminService adlumin, IOptions<AdluminOptions> options, IpInfoService ipInfo, AuthenticationNetworks networks, IpReputationService reputation, ApplePrivateRelayService privateRelay, GraphEmailSummaryService emails, IbossService? iboss = null)
{
    public bool IsDemo => !options.Value.HasCredentials;

    public async Task SearchProgressivelyAsync(InvestigationQuery query, bool useIboss, Func<InvestigationResult, Task> publish, CancellationToken ct)
    {
        System.ComponentModel.DataAnnotations.Validator.ValidateObject(query, new(query), validateAllProperties: true);
        var (start, end) = query.Window(DateTimeOffset.UtcNow);
        var results = new Dictionary<string, InvestigationResult>();
        var statuses = new Dictionary<string, InvestigationSourceStatus> { ["Adlumin"] = new("Adlumin", "Loading") };
        if (useIboss && iboss is not null) statuses["iboss API"] = new("iboss API", "Loading");
        using var gate = new SemaphoreSlim(1);
        InvestigationResult Snapshot() => privateRelay.Enrich(reputation.Enrich(networks.Assess(new(query.Account, start, end, false,
            results.Values.SelectMany(value => value.Events).DistinctBy(item => item.Id).OrderByDescending(item => item.Timestamp).ToArray(),
            results.Values.SelectMany(value => value.Warnings).Distinct().ToArray(), results.Values.Sum(value => value.RecordsScanned)) {
                IsLoading = true, SearchSources = statuses.Keys.ToArray(), SourceStatus = statuses.Values.ToArray()
            }), networks.Current));
        async Task Accept(string source, InvestigationResult result, bool complete)
        {
            await gate.WaitAsync(ct);
            try {
                results[source] = result;
                statuses[source] = new(source, complete ? result.Warnings.Count > 0 ? "Partial" : "Complete" : "Loading", result.Events.Count);
                await publish(Snapshot());
            } finally { gate.Release(); }
        }
        async Task Read(string name, Func<Task<InvestigationResult>> fetch)
        {
            InvestigationResult result;
            try { result = await fetch(); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception) {
                // Do not discard pages already received or expose provider exception bodies.
                await gate.WaitAsync(ct);
                try { result = results.GetValueOrDefault(name) ?? new(query.Account, start, end, false, [], [], 0); }
                finally { gate.Release(); }
                result = result with { Warnings = result.Warnings.Append(name + " could not finish. Refresh evidence to retry.").ToArray() };
            }
            await Accept(name, result, true);
        }
        await publish(Snapshot());
        var tasks = new List<Task> { Read("Adlumin", () => adlumin.SearchAsync(query.Account, start, end, ct, query.Kind, query.EmailField)) };
        if (useIboss && iboss is not null) tasks.Add(Read("iboss API", () => iboss.SearchAsync(query.Account, start, end, query.Kind, ct, result => Accept("iboss API", result, false))));
        await Task.WhenAll(tasks);
        var combined = Snapshot();
        await publish(combined with { SourceStatus = combined.SourceStatus.Append(new("IP enrichment", "Loading")).ToArray() });
        var enriched = await ipInfo.EnrichAsync(combined, ct);
        await publish(enriched with { IsLoading = false, SourceStatus = combined.SourceStatus.Append(new("IP enrichment", enriched.EnrichmentWarnings.Count > 0 ? "Partial" : "Complete")).ToArray() });
    }

    public async Task<InvestigationResult> SearchAsync(InvestigationQuery query, CancellationToken cancellationToken)
    {
        System.ComponentModel.DataAnnotations.Validator.ValidateObject(query, new(query), validateAllProperties: true);
        var (start, end) = query.Window(DateTimeOffset.UtcNow);
        if (IsDemo) return networks.Assess(DemoData.Search(query.Account, start, end, query.Kind, query.EmailField));
        var adluminSearch = adlumin.SearchAsync(query.Account, start, end, cancellationToken, query.Kind, query.EmailField);
        if (query.Kind is InvestigationKind.Email or InvestigationKind.Phishing)
        {
            var microsoftSearch = query.Kind == InvestigationKind.Phishing
                ? emails.SearchPhishingAsync(start, end, cancellationToken)
                : emails.SearchAsync(query.Account, query.EmailField, start, end, cancellationToken);
            await Task.WhenAll(adluminSearch, microsoftSearch);
            var audit = await adluminSearch;
            var microsoft = await microsoftSearch;
            return networks.Assess(audit with {
                Events = audit.Events.Concat(microsoft.Events).DistinctBy(item => item.Id).OrderByDescending(item => item.Timestamp).ToArray(),
                Warnings = audit.Warnings.Concat(microsoft.Warnings).Distinct().ToArray(),
                SearchSources = audit.SearchSources.Concat(microsoft.SearchSources).Distinct().ToArray(),
                RecordsScanned = audit.RecordsScanned + microsoft.RecordsScanned
            });
        }
        var ibossSearch = iboss?.SearchAsync(query.Account, start, end, query.Kind, cancellationToken);
        var result = await adluminSearch;
        if (ibossSearch is not null) {
            var web = await ibossSearch;
            result = result with {
                Events = result.Events.Concat(web.Events).DistinctBy(item => item.Id).OrderByDescending(item => item.Timestamp).ToArray(),
                Warnings = result.Warnings.Concat(web.Warnings).Distinct().ToArray(),
                SearchSources = result.SearchSources.Concat(web.SearchSources).Distinct().ToArray(),
                RecordsScanned = result.RecordsScanned + web.RecordsScanned
            };
        }
        var investigatedIp = query.Kind == InvestigationKind.IP ? query.Account : null;
        return privateRelay.Enrich(reputation.Enrich(await ipInfo.EnrichAsync(networks.Assess(result), cancellationToken), networks.Current,
            investigatedIp), investigatedIp);
    }
}
