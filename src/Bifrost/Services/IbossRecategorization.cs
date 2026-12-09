using System.Net.Mail;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed record IbossRecategorizationResult(string? RequestId, string? CategoryNames);

public static class IbossRecategorization
{
    public static bool ValidUrl(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 2048 || value.Any(char.IsWhiteSpace) || value.Any(char.IsControl) || value.Contains('\\')) return false;
        var candidate = value.Contains("://", StringComparison.Ordinal) ? value : "https://" + value;
        return Uri.TryCreate(candidate, UriKind.Absolute, out var url) && url.Scheme is "http" or "https" &&
            url.UserInfo.Length == 0 && (url.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 || url.HostNameType == UriHostNameType.Dns && url.Host.Contains('.'));
    }
    public static string[] Targets(SecurityEvent item, InvestigationKind kind) => kind == InvestigationKind.URL || item.Provider == "iboss"
        ? (UrlEvidence.Read(item)?.Urls ?? []).Where(ValidUrl).Distinct(StringComparer.Ordinal).ToArray() : [];
    public static void Validate(string url, string email, string note)
    {
        if (!ValidUrl(url)) throw new IbossException("Select a complete HTTP(S) URL or hostname from the evidence.");
        if (email.Length > 254 || email.Any(char.IsControl) || !MailAddress.TryCreate(email, out var address) || address.Address != email || !email.Contains('@'))
            throw new IbossException("Enter a valid contact email address.");
        if (string.IsNullOrWhiteSpace(note) || note.Length > 3000 || note.Any(value => char.IsControl(value) && value is not ('\r' or '\n' or '\t')))
            throw new IbossException("Add a reason for recategorization (up to 3,000 characters).");
    }
}
