using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class IndexModel(InvestigationService investigations, GraphConnection graph, InvestigationCache cache,
    AuthenticationNetworks networks, IpReputationService reputation, ApplePrivateRelayService privateRelay) : PageModel
{
    [BindProperty] public InvestigationQuery Query { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string Kind { get; set; } = "user";
    [BindProperty(SupportsGet = true)] public string? Investigation { get; set; }
    public SavedInvestigation? Saved { get; private set; }
    public string? CacheNotice { get; private set; }
    public InvestigationType Type { get; private set; } = InvestigationType.All[0];
    public InvestigationResult? Result { get; private set; }
    public bool IsDemo => investigations.IsDemo;
    public bool GraphConfigured => graph.IsConfigured;
    public string GraphAccount
    {
        get
        {
            if (Result is null || Type.Kind != InvestigationKind.User) return "";
            return InvestigationIdentity.ObservedAccount(Result.Account, Result.Events, "Microsoft 365", "Microsoft Entra (Graph)");
        }
    }
    public string ResultJson => JsonSerializer.Serialize(Result, new JsonSerializerOptions(JsonSerializerDefaults.Web));
    private bool SelectType()
    {
        var type = InvestigationType.All.FirstOrDefault(type => type.Slug.Equals(Kind, StringComparison.OrdinalIgnoreCase));
        if (type is null) return false;
        Type = type;
        return true;
    }
    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        if (!SelectType()) return NotFound();
        Query.Kind = Type.Kind;
        if (Investigation is not null)
        {
            Saved = cache.Get(User, Investigation, Type.Kind);
            if (Saved is null)
            {
                Query.Account = "";
                CacheNotice = "This saved investigation expired or is unavailable. Run a new search.";
                return Page();
            }
            Query = Saved.Query;
            if (Saved.Result.NetworkPolicyVersion != networks.Current.Version)
            {
                Saved = null;
                CacheNotice = "Network ranges changed. Run this investigation again to apply the updated settings.";
                return Page();
            }
            var investigatedIp = Type.Kind == InvestigationKind.IP ? Query.Account : null;
            Result = privateRelay.Enrich(reputation.Enrich(Saved.Result, networks.Current, investigatedIp), investigatedIp);
            return Page();
        }
        if (cache.Latest(User, Type.Kind) is { } latest)
            return RedirectToPage("/Index", new { kind = Type.Slug, investigation = latest.Id });
        if (IsDemo) { Query.Account = Type.Sample; Result = await investigations.SearchAsync(Query, cancellationToken); }
        else Query.Account = "";
        return Page();
    }
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!SelectType()) return NotFound();
        if (Query.Kind != Type.Kind) ModelState.AddModelError("Query.Kind", "The search type changed. Open the investigation from the navigation and try again.");
        if (!ModelState.IsValid) return Page();
        Result = await investigations.SearchAsync(Query, cancellationToken);
        Saved = cache.Save(User, Query, Result);
        if (Saved is not null) return RedirectToPage("/Index", new { kind = Type.Slug, investigation = Saved.Id });
        if (!Result.IsDemo) CacheNotice = "Results are available below, but could not be saved for navigation. The investigation may exceed the cache size limit or the cache may be full.";
        return Page();
    }
}
