using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class SafeLinksModel(GraphSafeLinksService graph, IpInfoService ipInfo, AccessMode access, AuthenticationNetworks networks, ApplePrivateRelayService privateRelay, InvestigationCache cache) : PageModel
{
    [BindProperty] public GraphSignInQuery Query { get; set; } = new();
    [BindProperty] public string NetworkPolicyVersion { get; set; } = "";
    public IActionResult OnGet() => NotFound();
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (access.LocalDemo) return new JsonResult(new { error = "Live Safe Links history requires investigator authentication." }) { StatusCode = 403 };
        if (!ModelState.IsValid) return new JsonResult(new { error = "Enter a full Entra sign-in name and a valid investigation time window." }) { StatusCode = 400 };
        if (NetworkPolicyVersion != networks.Current.Version)
            return new JsonResult(new { error = "Network ranges changed. Run the investigation again before loading Safe Links history." }) { StatusCode = 409 };
        var assessed = networks.Assess(await graph.SearchAsync(Query, cancellationToken));
        if (assessed.NetworkPolicyVersion != NetworkPolicyVersion)
            return new JsonResult(new { error = "Network ranges changed. Run the investigation again before loading Safe Links history." }) { StatusCode = 409 };
        var enriched = privateRelay.Enrich(await ipInfo.EnrichAsync(assessed, cancellationToken));
        var saved = cache.Save(User, new InvestigationQuery { Account = Query.Account, Hours = 0, Start = enriched.Start, End = enriched.End }, enriched, "Microsoft Defender Safe Links", false);
        return new JsonResult(enriched with { EvidenceCaptureId = saved?.Id });
    }
}
