using System.Net;
using System.Net.Mail;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public static class InvestigationSearch
{
    private static readonly HashSet<string> DeviceFields = new(StringComparer.OrdinalIgnoreCase)
        { "hostname", "computerName", "agentComputerName", "deviceName", "source_host", "destination_host", "source_hostname", "destination_hostname" };

    public static string? ValidationError(string? term, InvestigationKind kind, EmailSearchField emailField = EmailSearchField.SenderOrRecipient)
    {
        if (!Enum.IsDefined(kind)) return "Choose a supported investigation type.";
        var messageId = kind == InvestigationKind.Email && emailField is EmailSearchField.NetworkMessageId or EmailSearchField.InternetMessageId;
        var limit = messageId || kind is InvestigationKind.File or InvestigationKind.URL ? 1024 : 254;
        if (string.IsNullOrWhiteSpace(term) || term.Length > limit || term.Any(char.IsControl)) return $"Enter a search value of 1 to {limit} characters.";
        if (kind == InvestigationKind.Email)
        {
            if (!Enum.IsDefined(emailField)) return "Choose a supported email search field.";
            if (emailField is EmailSearchField.SenderDomain or EmailSearchField.RecipientDomain or EmailSearchField.SenderOrRecipientDomain)
                return Regex.IsMatch(term.Trim().TrimStart('@'), @"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
                    ? null : "Enter an email domain such as example.org, without a URL, wildcard or email address.";
            if (emailField == EmailSearchField.NetworkMessageId)
                return Guid.TryParse(term, out var networkId) && networkId != Guid.Empty ? null : "Enter a valid network message ID.";
            if (emailField == EmailSearchField.InternetMessageId)
                return Regex.IsMatch(term, @"^<[^<>\s@]+@[^<>\s@]+>$") ? null : "Enter the complete internet message ID, including angle brackets.";
            if (emailField == EmailSearchField.Subject)
                return Regex.IsMatch(term, @"[\p{L}\p{N}]") ? null : "Enter a subject containing a word or number.";
            if (emailField == EmailSearchField.SenderDisplayName)
                return Regex.IsMatch(term, @"[\p{L}\p{N}]") ? null : "Enter a sender display name containing a letter or number.";
        }
        return kind switch {
            InvestigationKind.User when !Regex.IsMatch(term, @"^[\p{L}\p{N}_.@+\\\-]+$") => "Enter a username or email address, without spaces or query operators.",
            InvestigationKind.Device when !Regex.IsMatch(term, @"^[\p{L}\p{N}][\p{L}\p{N}_.\-]*$") => "Enter a hostname without spaces or query operators.",
            InvestigationKind.IP when !TryIp(term, out _) => "Enter one valid IPv4 or IPv6 address, without a port or CIDR range.",
            InvestigationKind.Email when !Regex.IsMatch(term, @"^[\p{L}\p{N}_.+'#\-]+@[\p{L}\p{N}.\-]+$") || !MailAddress.TryCreate(term, out _) => "Enter a sender or recipient email address.",
            InvestigationKind.File when FileEvidence.WebUrl(term) is null && (term.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0 || PlainToken(term.Replace('\\', '/').Split('/')[^1]).Length == 0) => "Enter a filename, path, document ID or hash without wildcards or query operators.",
            _ => null
        };
    }

    // The API gets a plain token; the full typed value is checked locally against returned evidence.
    public static string? ProviderQuery(string term, InvestigationKind kind, EmailSearchField emailField = EmailSearchField.SenderOrRecipient)
    {
        // Adlumin's token search (including *wrapped* tokens) misses mid-word URL substrings.
        // Scan the bounded window and match literal URL text locally, as for equivalent IPv6 forms.
        if (kind is InvestigationKind.URL or InvestigationKind.Phishing) return null;
        if (kind == InvestigationKind.User) return term.Split('@')[0].Split('\\')[^1];
        if (kind == InvestigationKind.Email && emailField is EmailSearchField.SenderDomain or EmailSearchField.RecipientDomain or EmailSearchField.SenderOrRecipientDomain)
            return PlainToken(term.Trim().TrimStart('@'));
        if (kind == InvestigationKind.Email) return (emailField is EmailSearchField.Subject or EmailSearchField.SenderDisplayName or EmailSearchField.NetworkMessageId or EmailSearchField.InternetMessageId
            ? PlainToken(term) : PlainToken(term.Split('@')[0])) is { Length: > 0 } token ? token : null;
        if (kind == InvestigationKind.IP)
        {
            TryIp(term, out var address);
            // IPv6 has equivalent textual forms. Scan the bounded window instead of excluding equivalent addresses upstream.
            return address!.AddressFamily == AddressFamily.InterNetwork ? address.ToString() : null;
        }
        if (kind == InvestigationKind.File && FileEvidence.WebUrl(term) is { } url) term = Uri.UnescapeDataString(new Uri(url).AbsolutePath.TrimEnd('/'));
        return PlainToken(kind == InvestigationKind.File ? term.Replace('\\', '/').Split('/')[^1] : term);
    }

    private static string PlainToken(string value) => Regex.Matches(value, @"[\p{L}\p{N}_]+")
        .Select(match => match.Value).Where(value => value is not ("AND" or "OR" or "NOT"))
        .OrderByDescending(value => value.Length).FirstOrDefault() ?? "";

    // An optional first pass finds common site/path tokens quickly. It never replaces
    // the unfiltered URL scan, because a token search cannot establish contains coverage.
    public static string? UrlCandidateQuery(string value) => PlainToken(value) is { Length: > 0 } token ? token : null;

    public static bool Matches(SecurityEvent item, string term, InvestigationKind kind, EmailSearchField emailField = EmailSearchField.SenderOrRecipient)
    {
        if (kind == InvestigationKind.Phishing) return PhishingEvidence.Read(item) is not null;
        if (kind == InvestigationKind.User) return UserEvidence.Matches(item, term.Trim());
        if (kind == InvestigationKind.Email) return EmailMessages.Matches(EmailMessages.Read(item), term.Trim(), emailField);
        if (kind == InvestigationKind.File) return FileEvidence.Matches(item, term);
        if (kind == InvestigationKind.URL) return UrlEvidence.Matches(item, term);
        var record = item.Raw.TryGetProperty("_source", out var inner) ? inner : item.Raw;
        using var embedded = EventNormalizer.ReadEmbedded(record);
        IEnumerable<string> Fields(HashSet<string>? keys) => ReadValues(record, keys)
            .Concat(embedded is null ? [] : ReadValues(embedded.RootElement, keys));
        if (kind == InvestigationKind.Device)
            return item.Devices.Concat(Fields(DeviceFields)).Any(value => DeviceMatches(value, term));
        if (kind == InvestigationKind.IP)
            return item.Ips.Concat(item.SourceIps).Concat(Fields(null)).Any(value => SameIp(value, term));
        return false;
    }

    private static IEnumerable<string> ReadValues(JsonElement node, HashSet<string>? keys, bool matched = false)
    {
        if (node.ValueKind == JsonValueKind.Object)
            foreach (var property in node.EnumerateObject())
                foreach (var value in ReadValues(property.Value, keys, matched || keys is null || keys.Contains(property.Name))) yield return value;
        if (node.ValueKind == JsonValueKind.Array)
            foreach (var child in node.EnumerateArray())
                foreach (var value in ReadValues(child, keys, matched)) yield return value;
        if (node.ValueKind == JsonValueKind.String && (matched || keys is null)) yield return node.GetString()!;
    }
    private static bool DeviceMatches(string value, string term) => value.Equals(term, StringComparison.OrdinalIgnoreCase) ||
        !term.Contains('.') && value.Split('.')[0].Equals(term, StringComparison.OrdinalIgnoreCase);
    private static bool TryIp(string value, out IPAddress? address)
    {
        address = null;
        if ((!value.Contains(':') && (value.Count(c => c == '.') != 3 || value.Any(c => !char.IsAsciiDigit(c) && c != '.') || value.Split('.').Any(part => part.Length > 1 && part[0] == '0'))) ||
            value.Contains('%') || value.Contains('[') || !IPAddress.TryParse(value, out address)) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return true;
    }
    private static bool SameIp(string value, string term)
    {
        if (!TryIp(term, out var target)) return false;
        if (TryIp(value, out var candidate)) return target!.Equals(candidate);
        if (!value.Contains(':') || !(value.Contains('.') || value.StartsWith('[')) || !IPEndPoint.TryParse(value, out var endpoint)) return false;
        candidate = endpoint.Address.IsIPv4MappedToIPv6 ? endpoint.Address.MapToIPv4() : endpoint.Address;
        return target!.Equals(candidate);
    }
}
