using Bifrost.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages.EvidenceLocker;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class ReportModel(Services.EvidenceLocker locker) : PageModel
{
    public LockerDetail Detail { get; private set; } = null!;
    public IActionResult OnGet(string id)
    {
        try { Detail = locker.Get(Investigator.From(User), id, "Printable report"); return Page(); }
        catch (LockerException error) { return new JsonResult(new { error = error.Message }) { StatusCode = error.Status }; }
    }
}
