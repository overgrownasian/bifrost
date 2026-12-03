using Bifrost.Models;

namespace Bifrost.Services;

public static class InvestigationIdentity
{
    public static string? WithDefaultDomain(string account, string? domain)
    {
        account = account.Trim();
        if (account.Length == 0 || account.Contains('@') || account.Contains('\\') || string.IsNullOrWhiteSpace(domain)) return account;
        domain = domain.Trim();
        var qualified = account + "@" + domain;
        return domain.Contains('.') && !domain.EndsWith('.') && Uri.CheckHostName(domain) == UriHostNameType.Dns &&
            InvestigationSearch.ValidationError(qualified, InvestigationKind.Email) is null ? qualified : null;
    }

    public static string ObservedAccount(string query, IEnumerable<SecurityEvent> events, params string[] providers)
    {
        var name = query.Split('\\').Last();
        var candidates = events.Where(e => providers.Contains(e.Provider)).Select(e => e.Account)
            .Where(account => account is not null && account.Contains('@') &&
                string.Equals(query.Contains('@') ? account : account.Split('@')[0], query.Contains('@') ? query : name, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        return candidates.Length == 1 ? candidates[0]! : "";
    }
}
