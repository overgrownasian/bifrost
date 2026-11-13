using System.ComponentModel.DataAnnotations;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class IpReputationModel(AbuseIpDbService abuse, AccessMode access) : PageModel
{
    [BindProperty, Required, StringLength(45)] public string Ip { get; set; } = "";
    public IActionResult OnGet() => NotFound();
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (access.LocalDemo) return new JsonResult(new { error = "Live reputation checks require investigator authentication." }) { StatusCode = 403 };
        if (!ModelState.IsValid || InvestigationSearch.ValidationError(Ip, InvestigationKind.IP) is not null)
            return new JsonResult(new { error = "Enter one valid IPv4 or IPv6 address." }) { StatusCode = 400 };
        return new JsonResult(await abuse.CheckAsync(Ip, cancellationToken));
    }
}
