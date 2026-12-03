using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
namespace Bifrost.Pages;
[Authorize(Policy="Admin")]
public sealed class ConnectionsModel : PageModel
{
    public IActionResult OnGet() => RedirectToPage("/Settings", new { section="connections" });
}
