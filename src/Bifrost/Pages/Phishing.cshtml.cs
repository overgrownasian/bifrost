using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class PhishingModel(InvestigationService investigations, InvestigationCache cache) : PageModel
{
    public const string SearchName = "Phishing reports and detections";
    [BindProperty] public InvestigationQuery Query { get; set; } = new() { Kind = InvestigationKind.Phishing, Account = SearchName };
    [BindProperty(SupportsGet = true)] public string? Investigation { get; set; }
    [BindProperty(SupportsGet = true)] public string? Provider { get; set; }
    [BindProperty(SupportsGet = true)] public string? Category { get; set; }
    [BindProperty(SupportsGet = true)] public int ResultPage { get; set; } = 1;
    public bool IsDemo => investigations.IsDemo;
    public SavedInvestigation? Saved { get; private set; }
    public InvestigationResult? Result { get; private set; }
    public string? Notice { get; private set; }
    public IReadOnlyList<PhishingRecord> Records { get; private set; } = [];
    public IReadOnlyList<PhishingRecord> Filtered { get; private set; } = [];
    public int Pages => Math.Max(1, (Filtered.Count + 49) / 50);

    public void OnGet()
    {
        Saved = Investigation is null ? cache.Latest(User, InvestigationKind.Phishing) : cache.Get(User, Investigation, InvestigationKind.Phishing);
        if (Saved is null)
        {
            if (Investigation is not null) Notice = "This saved investigation expired or is unavailable. Run a new search.";
            return;
        }
        Query = Saved.Query;
        Result = Saved.Result;
        Prepare();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        Query.Kind = InvestigationKind.Phishing;
        Query.Account = SearchName;
        if (!ModelState.IsValid) return Page();
        Result = await investigations.SearchAsync(Query, cancellationToken);
        Query = new() { Kind = InvestigationKind.Phishing, Account = SearchName, Hours = 0, Start = Result.Start, End = Result.End };
        Saved = cache.Save(User, Query, Result, "Phishing investigation");
        if (Saved is not null) return RedirectToPage(new { investigation = Saved.Id });
        Notice = "Results could not be saved for navigation. Refresh to retry.";
        ModelState.Clear();
        Prepare();
        return Page();
    }

    private void Prepare()
    {
        Records = Result!.Events.Select(PhishingEvidence.Read).OfType<PhishingRecord>().ToArray();
        Provider = Provider is "Microsoft" or "Google" ? Provider : null;
        Category = PhishingEvidence.Categories.Contains(Category) ? Category : null;
        Filtered = Records.Where(record => (Provider is null || record.Provider == Provider) && (Category is null || record.Category == Category)).ToArray();
        ResultPage = Math.Clamp(ResultPage, 1, Pages);
    }
}
