using System.Text;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed class FileInvestigationService(InvestigationService investigations)
{
    public async Task<InvestigationResult> LoadAsync(InvestigatedFile file, InvestigationResult source, CancellationToken cancellationToken)
    {
        if (source.IsDemo) return source;
        var events = source.Events.Where(item => file.EventIds.Contains(item.Id)).ToDictionary(item => item.Id);
        var warnings = new List<string>();
        var ipDetails = source.IpDetails.ToDictionary(pair => pair.Key, pair => pair.Value);
        var enrichmentWarnings = new List<string>();
        var scanned = 0;
        var terms = new[] { file.Identity.SearchValue }.Concat(file.Identity.Provider == "Google Drive" && file.Identity.DocumentId is not null
            ? [] : new[] { file.Identity.Location }.Concat(file.Observations.Select(item => item.File.Location)).OfType<string>())
            .Where(term => InvestigationSearch.ValidationError(term, InvestigationKind.File) is null).Distinct(StringComparer.Ordinal).ToArray();
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(120));
        try
        {
            foreach (var term in terms.Take(3))
            {
                var result = await investigations.SearchAsync(new() { Kind = InvestigationKind.File, Account = term, Hours = 0,
                    Start = source.Start, End = source.End }, budget.Token);
                scanned += result.RecordsScanned;
                warnings.AddRange(result.Warnings);
                enrichmentWarnings.AddRange(result.EnrichmentWarnings);
                foreach (var pair in result.IpDetails) ipDetails[pair.Key] = pair.Value;
                foreach (var item in result.Events) events.TryAdd(item.Id, item);
            }
            if (terms.Length > 3) warnings.Add("Only three file identifiers or locations were queried. Older locations may have additional records.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        { warnings.Add("File evidence lookup timed out. Returned records and the original evidence are retained; refresh or use a shorter time range."); }
        var groups = FileEvidence.Group(source with { Events = events.Values.ToArray() });
        var selected = FileEvidence.FindSelected(groups, file);
        // A name alone cannot establish a file identity. Keep candidates separate for the picker.
        var ids = file.Identity.DocumentId is null && file.Identity.Location is null && file.Identity.Hash is null
            ? events.Keys.ToHashSet() : (selected?.EventIds ?? file.EventIds).ToHashSet();
        var retained = new List<SecurityEvent>();
        long bytes = 0;
        foreach (var item in events.Values.Where(item => ids.Contains(item.Id)).OrderByDescending(item => item.Timestamp))
        {
            bytes += Encoding.UTF8.GetByteCount(item.Raw.GetRawText());
            if (retained.Count >= 5000 || bytes > 32 * 1024 * 1024)
            { warnings.Add("File evidence reached the investigation limit. Results are incomplete; narrow the time range."); break; }
            retained.Add(item);
        }
        return source with { Account = file.Identity.SearchValue, Events = retained, RecordsScanned = scanned,
            Warnings = warnings.Distinct().ToArray(), IpDetails = ipDetails, EnrichmentWarnings = enrichmentWarnings.Distinct().ToArray(), EvidenceCaptureId = null };
    }
}
