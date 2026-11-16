using Bifrost.Models;

namespace Bifrost.Services;

public static class EntraApplicationNames
{
    public static SecurityEvent[] Enrich(IReadOnlyList<SecurityEvent> events)
    {
        string? Fact(SecurityEvent item, string label) => item.Facts.FirstOrDefault(fact => fact.Label == label)?.Value;
        Guid? ApplicationId(SecurityEvent item) => item.Provider == "Microsoft 365" && item.IsAuthentication &&
            Guid.TryParse(Fact(item, "Application ID"), out var id) && id != Guid.Empty ? id : null;
        bool HasName(SecurityEvent item) => Fact(item, "Application") is { Length: > 0 } name && name is not ("Name not reported" or "Not reported");

        // Names are scoped to this investigation; conflicting names are left unresolved.
        var names = events.Where(item => ApplicationId(item) is not null && HasName(item) && Fact(item, "Application name source") is null)
            .GroupBy(item => ApplicationId(item)!.Value)
            .Where(group => group.Select(item => Fact(item, "Application")).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1)
            .ToDictionary(group => group.Key, group => group.First());
        return events.Select(item =>
        {
            if (ApplicationId(item) is not { } id || HasName(item) || !names.TryGetValue(id, out var source)) return item;
            var name = Fact(source, "Application")!;
            return item with {
                Title = item.Title + ": " + (name.Length > 120 ? name[..120] + "…" : name),
                Facts = item.Facts.Select(fact => fact.Label == "Application" ? fact with { Value = name } : fact)
                    .Append(new EvidenceFact("Application name source", "Same application ID in this investigation; evidence record " + source.Id)).ToArray()
            };
        }).ToArray();
    }
}
