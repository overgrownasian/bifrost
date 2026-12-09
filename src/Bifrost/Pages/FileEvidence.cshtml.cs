using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class FileEvidenceModel(InvestigationCache cache, FileInvestigationService files, AuthenticationNetworks networks) : PageModel
{
    [BindProperty] public string Investigation { get; set; } = "";
    [BindProperty] public string FileKey { get; set; } = "";
    public IActionResult OnGet() => NotFound();
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        var source = cache.Get(User, Investigation, InvestigationKind.File);
        if (source is null || source.Result.NetworkPolicyVersion != networks.Current.Version) return NotFound();
        var file = Services.FileEvidence.Group(source.Result).FirstOrDefault(file => file.Key == FileKey);
        if (file is null) return NotFound();
        var result = networks.Assess(await files.LoadAsync(file, source.Result, cancellationToken));
        var saved = cache.Save(User, source.Query, result, "File investigation");
        if (saved is null) return StatusCode(503);
        var groups = Services.FileEvidence.Group(result);
        var selected = file.Identity.DocumentId is null && file.Identity.Location is null && file.Identity.Hash is null && groups.Count > 1
            ? null : Services.FileEvidence.FindSelected(groups, file)?.Key;
        if (selected is not null && cache.GetFileAccess(User, source.Id, file.Key) is { } snapshot)
            cache.SaveFileAccess(User, saved.Id, selected, snapshot);
        var url = Url.Page("/Index", new { kind = "file", investigation = saved.Id, fileKey = selected });
        return Request.Headers.Accept.Any(value => value?.Contains("application/json") == true) ? new JsonResult(new { url }) : LocalRedirect(url!);
    }
}
