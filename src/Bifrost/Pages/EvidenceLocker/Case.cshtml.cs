using System.Text;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages.EvidenceLocker;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[RequestSizeLimit(32768)]
public sealed class CaseModel(Services.EvidenceLocker locker) : PageModel
{
    [BindProperty(SupportsGet = true)] public string Id { get; set; } = "";
    [BindProperty] public long Version { get; set; }
    [BindProperty] public string? Title { get; set; } = "";
    [BindProperty] public string? Summary { get; set; } = "";
    [BindProperty] public bool Shared { get; set; }
    [BindProperty] public bool Closed { get; set; }
    [BindProperty] public string? EvidenceId { get; set; } = "";
    [BindProperty] public string? Note { get; set; } = "";
    [BindProperty] public bool Excluded { get; set; }
    [BindProperty] public string? SectionId { get; set; } = "";
    [BindProperty] public string? Text { get; set; } = "";
    [BindProperty] public string[] EvidenceIds { get; set; } = [];
    [BindProperty] public string? StoryAction { get; set; } = "save";
    public LockerDetail Detail { get; private set; } = null!;
    public bool IsOwner { get; private set; }
    private IActionResult Run(Func<Investigator, IActionResult> action)
    {
        try { if (!ModelState.IsValid) throw new LockerException(400, "Review the case fields and try again."); return action(Investigator.From(User)); }
        catch (LockerException error) { return new JsonResult(new { error = error.Message }) { StatusCode = error.Status }; }
    }
    public IActionResult OnGet() => Run(actor => { Detail = locker.Get(actor, Id); IsOwner = Detail.Case.OwnerId == actor.Id; return Page(); });
    public IActionResult OnGetExport() => Run(actor => File(EvidenceExport.Zip(locker.Get(actor, Id, "ZIP")), "application/zip", "bifrost-case-" + Id + ".zip"));
    public IActionResult OnGetRaw(string evidenceId) => Run(actor => {
        var detail = locker.Get(actor, Id, "Original JSON");
        var evidence = detail.Evidence.FirstOrDefault(e => e.Id == evidenceId) ?? throw new LockerException(404, "Evidence not found.");
        return File(Encoding.UTF8.GetBytes(evidence.Snapshot.RawJson), "application/json", $"evidence-{evidence.Number:D4}.json");
    });
    public IActionResult OnPostSettings() => Run(actor => { locker.Settings(actor, Id, Version, Title ?? "", Summary ?? "", Shared, Closed); return new JsonResult(new { saved = true }); });
    public IActionResult OnPostAnnotate() => Run(actor => { locker.Annotate(actor, Id, Version, EvidenceId ?? "", Note ?? "", Excluded); return new JsonResult(new { saved = true }); });
    public IActionResult OnPostStory() => Run(actor => { locker.Story(actor, Id, Version, SectionId ?? "", Title ?? "", Text ?? "", EvidenceIds, StoryAction ?? "save"); return new JsonResult(new { saved = true }); });
}
