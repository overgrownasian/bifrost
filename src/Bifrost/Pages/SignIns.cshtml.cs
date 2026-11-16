using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

public sealed class SignInsModel(GraphSignInService graph, IpInfoService ipInfo, AccessMode access, AuthenticationNetworks networks, ApplePrivateRelayService privateRelay, InvestigationCache cache) : PageModel
{
    [BindProperty] public GraphSignInQuery Query { get; set; } = new();
    [BindProperty] public string NetworkPolicyVersion { get; set; } = "";
    public IActionResult OnGet() => NotFound();
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (access.LocalDemo) return new JsonResult(new { error = "Live sign-ins require investigator authentication." }) { StatusCode = 403 };
        if (!ModelState.IsValid) return new JsonResult(new { error = "Enter a full Entra sign-in name and a valid investigation time window." }) { StatusCode = 400 };
        if (NetworkPolicyVersion != networks.Current.Version)
            return new JsonResult(new { error = "Expected authentication networks changed. Run the investigation again before loading Graph sign-ins." }) { StatusCode = 409 };
        var result = await graph.SearchAsync(Query, cancellationToken);
        var assessed = networks.Assess(result);
        if (assessed.NetworkPolicyVersion != NetworkPolicyVersion)
            return new JsonResult(new { error = "Expected authentication networks changed. Run the investigation again before loading Graph sign-ins." }) { StatusCode = 409 };
        var enriched = privateRelay.Enrich(await ipInfo.EnrichAsync(assessed, cancellationToken));
        var saved = cache.Save(User, new InvestigationQuery { Account = Query.Account, Hours = 0, Start = enriched.Start, End = enriched.End }, enriched, "Microsoft Graph sign-ins", false);
        return new JsonResult(enriched with { EvidenceCaptureId = saved?.Id });
    }
}
