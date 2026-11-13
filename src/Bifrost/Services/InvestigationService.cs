using Bifrost.Models;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class InvestigationService(AdluminService adlumin, IOptions<AdluminOptions> options, IpInfoService ipInfo, AuthenticationNetworks networks, IpReputationService reputation, ApplePrivateRelayService privateRelay)
{
    public bool IsDemo => !options.Value.HasCredentials;

    public async Task<InvestigationResult> SearchAsync(InvestigationQuery query, CancellationToken cancellationToken)
    {
        System.ComponentModel.DataAnnotations.Validator.ValidateObject(query, new(query), validateAllProperties: true);
        var (start, end) = query.Window(DateTimeOffset.UtcNow);
        if (IsDemo) return networks.Assess(DemoData.Search(query.Account, start, end, query.Kind));
        var result = await adlumin.SearchAsync(query.Account, start, end, cancellationToken, query.Kind);
        var investigatedIp = query.Kind == InvestigationKind.IP ? query.Account : null;
        return privateRelay.Enrich(reputation.Enrich(await ipInfo.EnrichAsync(networks.Assess(result), cancellationToken), networks.Current,
            investigatedIp), investigatedIp);
    }
}
