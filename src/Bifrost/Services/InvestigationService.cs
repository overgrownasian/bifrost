using Bifrost.Models;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class InvestigationService(AdluminService adlumin, IOptions<AdluminOptions> options, IpInfoService ipInfo, AuthenticationNetworks networks, IpReputationService reputation, ApplePrivateRelayService privateRelay, GraphEmailSummaryService emails)
{
    public bool IsDemo => !options.Value.HasCredentials;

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
        var result = await adluminSearch;
        var investigatedIp = query.Kind == InvestigationKind.IP ? query.Account : null;
        return privateRelay.Enrich(reputation.Enrich(await ipInfo.EnrichAsync(networks.Assess(result), cancellationToken), networks.Current,
            investigatedIp), investigatedIp);
    }
}
