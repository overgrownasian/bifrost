using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[Authorize(Policy = "Remediate")]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[RequestSizeLimit(8192)]
public sealed class RemediationModel(InvestigationCache cache, UserRemediationService remediation) : PageModel
{
    [BindProperty] public string Investigation { get; set; } = "";
    [BindProperty] public string Action { get; set; } = "";
    [BindProperty] public string Reason { get; set; } = "";
    [BindProperty] public string Operation { get; set; } = "";
    [BindProperty] public string Confirmation { get; set; } = "";
    [BindProperty] public string? Password { get; set; }
    [BindProperty] public string? AccountOverride { get; set; }
    [BindProperty] public string[]? SelectedOperations { get; set; }
    [BindProperty] public string? CaseReference { get; set; }
    public IActionResult OnGet() => NotFound();
    public async Task<IActionResult> OnGetProgressAsync(string operation) => await Respond(() => Task.FromResult<object>(remediation.Progress(User, operation)));
    private SavedInvestigation? Saved => cache.Get(User, Investigation, InvestigationKind.User) is { Result.IsDemo: false } saved ? saved : null;
    public async Task<IActionResult> OnPostStatusAsync(CancellationToken ct)
    {
        if (Saved is not { } saved) return NotFound();
        return await Respond(async () => {
            var accounts = await remediation.Load(User, saved, ct, AccountOverride);
            return new { accounts, choices = remediation.Choices(User, accounts), history = remediation.AccountHistory(User, saved, AccountOverride), investigation = saved.Id };
        });
    }
    public async Task<IActionResult> OnPostPrepareAsync(CancellationToken ct)
    {
        if (Saved is not { } saved) return NotFound();
        return await Respond(async () => await remediation.Prepare(User, saved, Action, Reason, ct, AccountOverride, SelectedOperations, CaseReference));
    }
    public async Task<IActionResult> OnPostExecuteAsync()
    {
        try { return await Respond(async () => new { results = await remediation.Execute(User, Operation, Confirmation, Password) }); }
        finally { Password = null; ModelState.Clear(); }
    }
    private async Task<IActionResult> Respond(Func<Task<object>> work)
    {
        try { return new JsonResult(await work()); }
        catch (RemediationException error) { return new JsonResult(new { error = error.Message }) { StatusCode = 400 }; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        { return new JsonResult(new { error = "The remediation audit store is unavailable. No further actions will run. Check directory state and the audit store before retrying." }) { StatusCode = 503 }; }
    }
}
