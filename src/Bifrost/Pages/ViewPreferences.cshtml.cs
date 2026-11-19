using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[RequestSizeLimit(UserViewPreferences.MaxBytes)]
public sealed class ViewPreferencesModel(UserViewPreferences preferences) : PageModel
{
    public async Task<IActionResult> OnGetAsync(string scope, CancellationToken cancellationToken)
    {
        if (!UserViewPreferences.ValidScope(scope)) return BadRequest();
        try { return new JsonResult(await preferences.ReadAsync(User, scope, cancellationToken)); }
        catch (UnauthorizedAccessException) { return StatusCode(403); }
        catch (Exception error) when (error is IOException or System.Text.Json.JsonException)
        { return StatusCode(503, new { error = "Your saved view could not be loaded." }); }
    }

    public async Task<IActionResult> OnPostAsync(string scope, [FromBody] ViewPreferences? value, CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid || !UserViewPreferences.ValidScope(scope) || !UserViewPreferences.Valid(value)) return BadRequest();
        try
        {
            await preferences.SaveAsync(User, scope, value!, cancellationToken);
            return new JsonResult(new { saved = true });
        }
        catch (UnauthorizedAccessException) { return StatusCode(403); }
        catch (ArgumentException) { return BadRequest(); }
        catch (IOException) { return StatusCode(503, new { error = "Your view could not be saved." }); }
    }
}
