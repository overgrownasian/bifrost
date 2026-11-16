using Bifrost.Models;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class InvestigationService(AdluminService adlumin, IOptions<AdluminOptions> options, IpInfoService ipInfo, AuthenticationNetworks networks, IpReputationService reputation, ApplePrivateRelayService privateRelay, GraphEmailSummaryService? email = null)
{
    public bool IsDemo => !options.Value.HasCredentials;

    public async Task<InvestigationResult> SearchAsync(InvestigationQuery query, CancellationToken cancellationToken)
    {
        System.ComponentModel.DataAnnotations.Validator.ValidateObject(query, new(query), validateAllProperties: true);
        var (start, end) = query.Window(DateTimeOffset.UtcNow);
        if (IsDemo) return networks.Assess(DemoData.Search(query.Account, start, end, query.Kind, query.EmailField));
        var adluminTask = adlumin.SearchAsync(query.Account, start, end, cancellationToken, query.Kind, query.EmailField);
        var emailTask = query.Kind == InvestigationKind.Email && email?.CanSearch == true
            ? email.SearchAsync(query.Account, query.EmailField, start, end, cancellationToken) : null;
        if (emailTask is not null) await Task.WhenAll(adluminTask, emailTask);
        var result = await adluminTask;
        if (emailTask is not null)
        {
            var defender = await emailTask;
            result = result with { Events = result.Events.Concat(defender.Events).DistinctBy(item => item.Id).OrderByDescending(item => item.Timestamp).ToArray(),
                Warnings = result.Warnings.Concat(defender.Warnings).ToArray(), RecordsScanned = result.RecordsScanned + defender.RecordsScanned,
                SearchSources = result.SearchSources.Concat(defender.SearchSources).Distinct().ToArray() };
        }
        var investigatedIp = query.Kind == InvestigationKind.IP ? query.Account : null;
        return privateRelay.Enrich(reputation.Enrich(await ipInfo.EnrichAsync(networks.Assess(result), cancellationToken), networks.Current,
            investigatedIp), investigatedIp);
    }
}
