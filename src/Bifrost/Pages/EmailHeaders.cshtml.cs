using System.ComponentModel.DataAnnotations;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class EmailHeadersModel(InvestigationCache cache, EmailHeadersService headers, AccessMode access) : PageModel
{
    [BindProperty, Required, StringLength(32, MinimumLength = 32)] public string Investigation { get; set; } = "";
    [BindProperty, Required, StringLength(64, MinimumLength = 64)] public string Message { get; set; } = "";
    [BindProperty, StringLength(254)] public string? Mailbox { get; set; }
    [BindProperty, StringLength(16)] public string? Provider { get; set; }
    public IActionResult OnGet() => NotFound();
    public Task<IActionResult> OnPostAsync(CancellationToken cancellationToken) => Read(false, cancellationToken);
    public Task<IActionResult> OnPostContentAsync(CancellationToken cancellationToken) => Read(true, cancellationToken);
    private async Task<IActionResult> Read(bool content, CancellationToken cancellationToken)
    {
        if (access.LocalDemo) return StatusCode(403);
        if (!ModelState.IsValid) return BadRequest();
        if (cache.Get(User, Investigation, InvestigationKind.Email) is not { } saved || saved.Result.IsDemo) return NotFound();
        var message = EmailMessages.Group(saved.Result.Events).FirstOrDefault(item => item.Key == Message);
        if (message is null) return NotFound();
        var summary = cache.GetEmailSummary(User, Investigation, Message) ??
            EmailSummaryBuilder.Build(saved.Result.Events.Where(item => message.EventIds.Contains(item.Id)));
        if (Mailbox is null)
        {
            var mailboxes = EmailHeadersService.Mailboxes(message, summary);
            var preferred = User.FindFirst("preferred_username")?.Value;
            return new JsonResult(new { copies = content ? [] : summary.Headers, mailboxes = mailboxes.OrderByDescending(mailbox => mailbox.Equals(preferred, StringComparison.OrdinalIgnoreCase)),
                microsoft = headers.MicrosoftAvailable, google = headers.GoogleAvailable,
                preferGoogle = saved.Result.Events.Any(item => message.EventIds.Contains(item.Id) && EmailMessages.AdluminIntegration(item) == "google_workspace"),
                canLookup = message.InternetIds.Length == 1 && MailResponder.ValidMessageId(message.InternetIds[0]),
                note = content ? "Images, links and attachments are disabled in the preview." : "Recorded headers when available; mailbox headers are loaded by exact Internet Message-ID." });
        }
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            var copies = await headers.LoadAsync(message, summary, Mailbox, Provider ?? "", budget.Token, content);
            return new JsonResult(new { copies, note = content ? "Images, links and attachments are disabled. Viewing does not mark the message as read." : "Headers returned by the mailbox provider. Original line folding may differ; message bodies are not requested." });
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        { return Error("Mailbox lookup timed out. Try again or choose another recipient."); }
        catch (RemediationException error) { return Error(error.Message); }
        catch (Exception error) when (InvestigationResponseService.Expected(error))
        { return Error("Could not load the mailbox copy. Check the connection and retry."); }
    }
    private JsonResult Error(string message) => new(new { error = message }) { StatusCode = 400 };
}
