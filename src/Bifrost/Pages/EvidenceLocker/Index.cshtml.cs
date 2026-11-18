using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages.EvidenceLocker;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[RequestSizeLimit(131072)]
public sealed class IndexModel(Services.EvidenceLocker locker, InvestigationCache cache) : PageModel
{
    public IReadOnlyList<LockerCase> Cases { get; private set; } = [];
    public string? Error { get; private set; }
    [BindProperty] public string? Title { get; set; } = "";
    [BindProperty] public string? Summary { get; set; } = "";
    [BindProperty] public string? CaseId { get; set; } = "";
    [BindProperty] public string? Records { get; set; } = "";
    [BindProperty] public string? Note { get; set; } = "";
    private IActionResult Run(Func<Investigator, IActionResult> action)
    {
        try { if (!ModelState.IsValid) throw new LockerException(400, "Review the case fields and try again."); return action(Investigator.From(User)); }
        catch (LockerException error) { return new JsonResult(new { error = error.Message }) { StatusCode = error.Status }; }
    }
    public IActionResult OnGet()
    {
        try { Cases = locker.List(Investigator.From(User)); }
        catch (LockerException error) { Error = error.Message; Response.StatusCode = error.Status; }
        return Page();
    }
    public IActionResult OnGetChoices() => Run(actor => new JsonResult(new { cases = locker.List(actor).Where(c => !c.Closed).Select(c => new { c.Id, c.Title, c.Shared }) }));
    public IActionResult OnPostCreate() => Run(actor => {
        var id = locker.Create(actor, Title ?? "", Summary ?? ""); return new JsonResult(new { id, title = Title!.Trim(), url = Url.Page("/EvidenceLocker/Case", new { id }) });
    });
    public IActionResult OnPostSave() => Run(actor => {
        EvidenceReference[] references;
        try { references = JsonSerializer.Deserialize<EvidenceReference[]>(Records ?? "", new JsonSerializerOptions(JsonSerializerDefaults.Web)) ?? []; }
        catch (JsonException) { throw new LockerException(400, "Choose evidence from an investigation."); }
        if (references.Length is < 1 or > Services.EvidenceLocker.MaxCaptureRecords)
            throw new LockerException(400, $"Select up to {Services.EvidenceLocker.MaxCaptureRecords} source records.");
        var records = new List<(SavedInvestigation, SecurityEvent)>();
        foreach (var reference in references)
        {
            if (reference is null) throw new LockerException(400, "Invalid evidence selection.");
            var capture = cache.GetForEvidence(User, reference.CaptureId) ?? throw new LockerException(409, "This investigation expired. Refresh its evidence before saving to a case.");
            if (capture.Result.IsDemo) throw new LockerException(400, "Demo records cannot be saved as case evidence.");
            var item = capture.Result.Events.FirstOrDefault(e => e.Id == reference.EventId) ?? throw new LockerException(404, "The selected record is unavailable in this investigation.");
            records.Add((capture, item));
        }
        var count = locker.Capture(actor, CaseId ?? "", records, Note ?? "");
        return new JsonResult(new { added = count, url = Url.Page("/EvidenceLocker/Case", new { id = CaseId }) });
    });
}
