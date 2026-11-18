using System.ComponentModel.DataAnnotations;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class EmailSummaryModel(InvestigationCache cache, AdluminEmailSummaryService adlumin, GraphEmailSummaryService graph, AccessMode access) : PageModel
{
    [BindProperty, Required, StringLength(32, MinimumLength = 32)] public string Investigation { get; set; } = "";
    [BindProperty, Required, StringLength(64, MinimumLength = 64)] public string Message { get; set; } = "";
    [BindProperty] public bool Refresh { get; set; }
    public IActionResult OnGet() => NotFound();
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (access.LocalDemo) return StatusCode(403);
        if (!ModelState.IsValid) return BadRequest();
        if (cache.Get(User, Investigation, InvestigationKind.Email) is not { } saved) return NotFound();
        var message = EmailMessages.Group(saved.Result.Events).FirstOrDefault(item => item.Key == Message);
        if (message is null) return NotFound();
        var summary = Refresh ? null : cache.GetEmailSummary(User, Investigation, Message);
        if (summary is null)
        {
            summary = await adlumin.LoadAsync(message, saved.Result, cancellationToken);
            summary = await graph.EnrichLinksAsync(message, saved.Result, summary, cancellationToken);
            cache.SaveEmailSummary(User, Investigation, Message, summary);
        }
        var partial = Partial("_EmailSummary", summary);
        partial.ViewData["EmailLinkStart"] = saved.Result.Start;
        partial.ViewData["EmailLinkEnd"] = saved.Result.End;
        return partial;
    }
}
