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
    private static readonly HashSet<string> EmailFields = new(StringComparer.OrdinalIgnoreCase)
        { "P1Sender", "P2Sender", "Recipients", "recipientList", "ToRecipients", "CcRecipients", "BccRecipients", "SenderAddress", "RecipientAddress", "sender_email", "recipient_email", "from", "to", "cc", "bcc", "MailboxOwnerUPN", "SendAsUserSmtp", "SendOnBehalfOfUserSmtp" };
    private static readonly HashSet<string> FileFields = new(StringComparer.OrdinalIgnoreCase)
        { "SourceFileName", "DestinationFileName", "fileName", "file_name", "filePath", "file_path", "sha256", "sha1", "md5", "fileHash", "file_id" };
    private static readonly HashSet<string> EmailFacts = new(StringComparer.OrdinalIgnoreCase)
        { "Envelope sender", "From address", "Recipients", "To", "CC", "BCC", "Mailbox owner", "Send as address", "On behalf of address" };
    private static readonly HashSet<string> FileFacts = new(StringComparer.OrdinalIgnoreCase)
        { "File name", "Destination file", "File path", "File title", "File ID", "SHA-256", "SHA-1", "MD5" };

    public static string? ValidationError(string? term, InvestigationKind kind)
    {
        if (!Enum.IsDefined(kind)) return "Choose a supported investigation type.";
        if (string.IsNullOrWhiteSpace(term) || term.Length > 254 || term.Any(char.IsControl)) return "Enter a search value of 1 to 254 characters.";
        return kind switch {
            InvestigationKind.User when !Regex.IsMatch(term, @"^[\p{L}\p{N}_.@+\\\-]+$") => "Enter a username or email address, without spaces or query operators.",
            InvestigationKind.Device when !Regex.IsMatch(term, @"^[\p{L}\p{N}][\p{L}\p{N}_.\-]*$") => "Enter a hostname without spaces or query operators.",
            InvestigationKind.IP when !TryIp(term, out _) => "Enter one valid IPv4 or IPv6 address, without a port or CIDR range.",
            InvestigationKind.Email when !Regex.IsMatch(term, @"^[\p{L}\p{N}_.+'#\-]+@[\p{L}\p{N}.\-]+$") || !MailAddress.TryCreate(term, out _) => "Enter a sender or recipient email address.",
            InvestigationKind.File when term.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0 || PlainToken(term.Replace('\\', '/').Split('/')[^1]).Length == 0 => "Enter a filename, path, file ID or hash without wildcards or query operators.",
            _ => null
        };
    }

    // The API gets a plain token; the full typed value is checked locally against returned evidence.
    public static string? ProviderQuery(string term, InvestigationKind kind)
    {
        if (kind == InvestigationKind.User) return term.Split('@')[0].Split('\\')[^1];
        if (kind == InvestigationKind.Email) return PlainToken(term.Split('@')[0]);
        if (kind == InvestigationKind.IP)
        {
            TryIp(term, out var address);
            // IPv6 has equivalent textual forms. Scan the bounded window instead of excluding equivalent addresses upstream.
            return address!.AddressFamily == AddressFamily.InterNetwork ? address.ToString() : null;
        }
        return PlainToken(kind == InvestigationKind.File ? term.Replace('\\', '/').Split('/')[^1] : term);
    }

    private static string PlainToken(string value) => Regex.Matches(value, @"[\p{L}\p{N}_]+")
        .Select(match => match.Value).Where(value => value is not ("AND" or "OR" or "NOT"))
        .OrderByDescending(value => value.Length).FirstOrDefault() ?? "";

    public static bool Matches(SecurityEvent item, string term, InvestigationKind kind)
    {
        if (kind == InvestigationKind.User) return EventNormalizer.Matches(item.Raw, term);
        var record = item.Raw.TryGetProperty("_source", out var inner) ? inner : item.Raw;
        using var embedded = EventNormalizer.ReadEmbedded(record);
        IEnumerable<string> Fields(HashSet<string>? keys) => ReadValues(record, keys)
            .Concat(embedded is null ? [] : ReadValues(embedded.RootElement, keys));
        if (kind == InvestigationKind.Device)
            return item.Devices.Concat(Fields(DeviceFields)).Any(value => DeviceMatches(value, term));
        if (kind == InvestigationKind.IP)
            return item.Ips.Concat(item.SourceIps).Concat(Fields(null)).Any(value => SameIp(value, term));
        if (kind == InvestigationKind.Email)
            return item.Facts.Where(f => EmailFacts.Contains(f.Label)).Select(f => f.Value).Concat(Fields(EmailFields)).Any(value => EmailMatches(value, term));
        if (kind == InvestigationKind.File)
            return item.Facts.Where(f => FileFacts.Contains(Regex.Replace(f.Label, @"^Event \d+: ", "")))
                .Select(f => f.Value).Concat(Fields(FileFields)).Any(value => FileMatches(value, term));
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
    private static bool EmailMatches(string value, string term) => value.Split([',', ';', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
        .Any(part => MailAddress.TryCreate(part, out var address) && address.Address.Equals(term, StringComparison.OrdinalIgnoreCase));
    private static bool FileMatches(string value, string term)
    {
        value = value.Replace('\\', '/'); term = term.Replace('\\', '/');
        return value.Equals(term, StringComparison.OrdinalIgnoreCase) || !term.Contains('/') && value.Split('/')[^1].Equals(term, StringComparison.OrdinalIgnoreCase);
    }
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
