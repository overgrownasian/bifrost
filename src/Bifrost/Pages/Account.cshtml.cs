using Bifrost.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
namespace Bifrost.Pages;
[AllowAnonymous]
public sealed class AccountModel(AccessMode access) : PageModel
{
    public string ProviderLabel => access.ProviderLabel;
    public bool Google => access.Provider == "Google";
    public bool Failed { get; private set; }
    public void OnGet(bool failure) => Failed = failure;
    public IActionResult OnPostSignIn() => access.LocalDemo ? RedirectToPage("/Index") :
        Challenge(new AuthenticationProperties { RedirectUri = "/" }, OpenIdConnectDefaults.AuthenticationScheme);
    public IActionResult OnPostSignOut() => access.LocalDemo ? RedirectToPage("/Index") :
        access.Provider == "Google" ? SignOut(new AuthenticationProperties { RedirectUri = "/Account" }, CookieAuthenticationDefaults.AuthenticationScheme) :
        SignOut(new AuthenticationProperties { RedirectUri = "/Account" },
            CookieAuthenticationDefaults.AuthenticationScheme, OpenIdConnectDefaults.AuthenticationScheme);
}
