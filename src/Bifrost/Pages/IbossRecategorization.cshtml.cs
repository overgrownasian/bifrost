using System.ComponentModel.DataAnnotations;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class IbossRecategorizationModel(InvestigationCache cache, IbossService iboss, AccessMode access) : PageModel
{
    [BindProperty, Required, StringLength(32, MinimumLength = 32)] public string Investigation { get; set; } = "";
    [BindProperty, Required, StringLength(2048)] public string TargetUrl { get; set; } = "";
    [BindProperty, Required, StringLength(254)] public string Email { get; set; } = "";
    [BindProperty, Required, StringLength(3000)] public string Note { get; set; } = "";
    public IActionResult OnGet() => NotFound();
    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (access.LocalDemo) return StatusCode(403);
        if (!ModelState.IsValid) return Error("Complete the contact email and reason, and select a URL from this investigation.");
        var saved = cache.GetForEvidence(User, Investigation);
        if (saved is null || saved.Result.IsDemo || !saved.Result.Events.SelectMany(item => IbossRecategorization.Targets(item, saved.Query.Kind)).Contains(TargetUrl, StringComparer.Ordinal)) return NotFound();
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct); budget.CancelAfter(TimeSpan.FromSeconds(90));
        try {
            var result = await iboss.RecategorizeAsync(TargetUrl, Email, Note, budget.Token);
            var message = "Request accepted by iboss.";
            if (result.CategoryNames is { } categories) message += " Returned category: " + categories + ".";
            if (result.RequestId is { } id) message += " Reference: " + id + ".";
            return new JsonResult(new { message });
        }
        catch (IbossException error) { return Error(error.Message); }
        catch (Exception error) when (error is OperationCanceledException or HttpRequestException or System.Text.Json.JsonException or IOException) {
            return Error("iboss did not confirm completion. The request may have reached iboss; check its console before submitting again.");
        }
    }
    private JsonResult Error(string message) => new(new { error = message }) { StatusCode = 400 };
}
