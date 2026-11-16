using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class FileAccessModel(InvestigationCache cache, FileAccessService files, AccessMode access) : PageModel
{
    [BindProperty] public string Investigation { get; set; } = "";
    [BindProperty] public string FileKey { get; set; } = "";
    public IActionResult OnGet() => NotFound();
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (access.LocalDemo) return StatusCode(403);
        if (cache.Get(User, Investigation, InvestigationKind.File) is not { } saved || saved.Result.IsDemo) return NotFound();
        var file = Services.FileEvidence.Group(saved.Result.Events).FirstOrDefault(file => file.Key == FileKey);
        if (file is null) return NotFound();
        var snapshot = await files.LoadAsync(file.Identity, cancellationToken);
        cache.SaveFileAccess(User, Investigation, file.Key, snapshot);
        return Partial("_FileAccess", snapshot);
    }
}
