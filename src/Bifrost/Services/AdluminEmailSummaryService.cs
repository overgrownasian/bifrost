using Bifrost.Models;
using Microsoft.Extensions.Options;

namespace Bifrost.Services;

public sealed class AdluminEmailSummaryService(AdluminService adlumin, IOptions<AdluminOptions> options, AccessMode access)
{
    public async Task<EmailSummary> LoadAsync(EmailMessage message, InvestigationResult investigation, CancellationToken cancellationToken)
    {
        var selected = investigation.Events.Where(item => message.EventIds.Contains(item.Id) &&
            (EmailMessages.AdluminIntegration(item) is not null || item.Source == "microsoft_graph_email")).ToArray();
        var warnings = new List<string>();
        EmailSummary Result(IEnumerable<SecurityEvent> events) => EmailSummaryBuilder.Build(events, warnings: warnings, loadedAt: DateTimeOffset.UtcNow);
        if (access.LocalDemo || investigation.IsDemo || !options.Value.HasCredentials)
        { warnings.Add("Adlumin email lookup is unavailable. Showing loaded evidence only."); return Result(selected); }
        var field = EmailSearchField.NetworkMessageId;
        var value = message.NetworkIds.FirstOrDefault(id => InvestigationSearch.ValidationError(id, InvestigationKind.Email, field) is null);
        if (value is null)
        {
            field = EmailSearchField.InternetMessageId;
            value = message.InternetIds.FirstOrDefault(id => InvestigationSearch.ValidationError(id, InvestigationKind.Email, field) is null);
        }
        if (value is null)
        { warnings.Add("No supported message ID was reported. Related email records cannot be looked up reliably."); return Result(selected); }
        var found = await adlumin.SearchAsync(value, investigation.Start, investigation.End, cancellationToken, InvestigationKind.Email, field);
        warnings.AddRange(found.Warnings);
        var groups = EmailMessages.Group(selected.Concat(found.Events));
        if (field == EmailSearchField.InternetMessageId && (found.Warnings.Count > 0 || groups.Count > 1))
        { warnings.Add("This internet message ID did not establish one complete message group. Additional records were not combined."); return Result(selected); }
        return Result(selected.Concat(found.Events).DistinctBy(item => item.Id));
    }
}
