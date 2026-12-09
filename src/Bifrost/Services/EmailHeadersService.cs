using System.Text;
using System.Text.Json;
using System.Net;
using System.Text.RegularExpressions;
using Bifrost.Models;
using static Bifrost.Services.ResourceHttp;
using static Bifrost.Services.RemediationHttp;

namespace Bifrost.Services;

public sealed class EmailHeadersService(ResourceHttp http, GraphConnection graph, IConfiguration config)
{
    public const int MaximumCharacters = 256 * 1024;
    public bool MicrosoftAvailable => graph.IsConfigured;
    public bool GoogleAvailable => GoogleServiceCredential.Configured(config, "Remediation:Google") &&
        config.GetSection("Remediation:Google:Domains").Get<string[]>() is { Length: > 0 };

    public static string[] Mailboxes(EmailMessage message, EmailSummary? summary) => message.Recipients
        .Concat(summary?.Recipients.Select(recipient => recipient.Address) ?? [])
        .Where(RemediationRules.Email).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToArray();

    // Explicit mail-header fields only: generic "headers" can describe an HTTP request instead.
    public static string? FromEvidence(JsonElement row)
    {
        foreach (var name in new[] { "RawHeaders", "raw_headers", "InternetMessageHeaders", "MessageHeaders", "EmailHeaders" })
        {
            var value = EventNormalizer.Field(row, name);
            if (value.ValueKind == JsonValueKind.Array && FromPairs(value) is { } pairs) return pairs;
            if (value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: > 0 and <= MaximumCharacters } text) continue;
            // Some exports put the MIME body after the header terminator. Never display or copy it.
            var boundary = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (boundary < 0) boundary = text.IndexOf("\n\n", StringComparison.Ordinal);
            if (boundary >= 0) text = text[..boundary];
            if (text.Contains(':') && !text.Contains('\0')) return text;
        }
        return null;
    }

    public static string? FromPairs(JsonElement headers)
    {
        if (headers.ValueKind != JsonValueKind.Array) return null;
        var text = new StringBuilder();
        foreach (var header in headers.EnumerateArray())
        {
            var nameField = EventNormalizer.Field(header, "name"); var valueField = EventNormalizer.Field(header, "value");
            var name = nameField.ValueKind == JsonValueKind.String ? nameField.GetString() : null;
            var value = valueField.ValueKind == JsonValueKind.String ? valueField.GetString() : null;
            if (string.IsNullOrEmpty(name) || value is null || name.Any(c => c < 33 || c > 126 || c == ':') || value.Contains('\0')) return null;
            // Preserve ordered duplicates (especially Received) and folding returned by the provider.
            if (text.Length + name.Length + value.Length + 4 > MaximumCharacters) return null;
            text.Append(name).Append(": ").Append(value).Append("\r\n");
        }
        return text.Length == 0 ? null : text.ToString();
    }

    public async Task<EmailMailboxCopy[]> LoadAsync(EmailMessage message, EmailSummary? summary, string mailbox, string provider, CancellationToken ct, bool content = false)
    {
        if (!Mailboxes(message, summary).Contains(mailbox, StringComparer.OrdinalIgnoreCase))
            throw new RemediationException("Choose a recipient recorded for this email.");
        if (message.InternetIds.Length != 1 || !MailResponder.ValidMessageId(message.InternetIds[0]))
            throw new RemediationException("Mailbox lookup needs one Internet Message-ID. A subject or network message ID alone cannot identify the mailbox copy.");
        var google = provider == "google";
        if (provider is not ("microsoft" or "google") || (google ? !GoogleAvailable || !http.GoogleDomain(mailbox) : !MicrosoftAvailable))
            throw new RemediationException("This mailbox provider is not configured for the selected recipient.");
        var internetId = message.InternetIds[0];
        var token = google ? await http.GoogleToken("Remediation:Google", mailbox,
            config.GetValue<bool>("Remediation:Mail:GoogleEnabled") ? "https://www.googleapis.com/auth/gmail.modify" : "https://www.googleapis.com/auth/gmail.readonly", ct)
            : await http.MicrosoftToken(ct);
        var endpoint = (google ? "https://gmail.googleapis.com/gmail/v1/users/" : "https://graph.microsoft.com/v1.0/users/") + Esc(mailbox) + "/messages";
        var found = await http.Get(endpoint + (google ? "?includeSpamTrash=true&maxResults=11&q=" + Esc("rfc822msgid:" + internetId)
            : "?$top=11&$select=id,internetMessageId&$filter=" + Esc("internetMessageId eq '" + internetId.Replace("'", "''") + "'")), token, ct);
        var copies = Items(found, google ? "messages" : "value");
        if (copies.Length > 10 || Text(found, google ? "nextPageToken" : "@odata.nextLink") is not null)
            throw new RemediationException("More than ten mailbox copies match this Message-ID. Choose another recipient to inspect its copy.");
        var results = new List<EmailMailboxCopy>();
        foreach (var copy in copies)
        {
            if (Text(copy, "id") is not { Length: > 0 and <= 2048 } id) throw new RemediationException("The provider returned an invalid mailbox copy.");
            var detail = await http.Get(endpoint + "/" + Esc(id) + (google ? (content ? "?format=full&fields=id,payload" : "?format=metadata&fields=id,payload/headers")
                : (content ? "?$select=id,internetMessageId,internetMessageHeaders,body,hasAttachments" : "?$select=id,internetMessageId,internetMessageHeaders")), token, ct,
                content && !google ? "outlook.body-content-type=\"html\"" : null);
            var headers = google ? EventNormalizer.Field(EventNormalizer.Field(detail, "payload"), "headers") : EventNormalizer.Field(detail, "internetMessageHeaders");
            var actualId = google ? (headers.ValueKind == JsonValueKind.Array ? headers.EnumerateArray()
                .Where(h => string.Equals(Text(h, "name"), "Message-ID", StringComparison.OrdinalIgnoreCase)).Select(h => Text(h, "value")).ToArray() : [])
                : new[] { Text(detail, "internetMessageId") };
            if (Text(detail, "id") != id || actualId.Length != 1 || !string.Equals(actualId[0]?.Trim(), internetId, StringComparison.Ordinal))
                throw new RemediationException("The returned mailbox copy does not match the selected Internet Message-ID.");
            var preview = content ? ReadPreview(detail, google) : (Text: FromPairs(headers) ?? throw new RemediationException("The mailbox did not return usable headers, or they exceeded the 256 KB display limit."), Html: (string?)null);
            results.Add(new((google ? "Google Gmail" : "Microsoft 365") + " · " + mailbox + (copies.Length > 1 ? " · copy " + (results.Count + 1) : ""), preview.Text, preview.Html));
        }
        if (results.Count == 0) throw new RemediationException("No matching copy remains in this mailbox. Try another recorded recipient; blocked, deleted or quarantined mail may be unavailable.");
        return results.ToArray();
    }

    public static string ReadContent(JsonElement message, bool google) => ReadPreview(message, google).Text;

    public static (string Text, string? Html) ReadPreview(JsonElement message, bool google)
    {
        const int limit = 1024 * 1024;
        var payload = google ? EventNormalizer.Field(message, "payload") : default;
        var headers = google ? EventNormalizer.Field(payload, "headers") : EventNormalizer.Field(message, "internetMessageHeaders");
        var envelope = headers.ValueKind == JsonValueKind.Array ? headers.EnumerateArray()
            .Where(header => new[] { "From", "To", "Cc", "Subject", "Date" }.Contains(Text(header, "name"), StringComparer.OrdinalIgnoreCase))
            .Select(header => Text(header, "name") + ": " + Text(header, "value")).ToArray() : [];
        var parts = new List<(string Type, string Text)>(); var characters = 0;
        void ReadPart(JsonElement part, int depth = 0)
        {
            if (depth > 12) throw new RemediationException("The MIME structure is too deeply nested to preview.");
            // Attachments, including attached messages, are not fetched or rendered.
            if (!string.IsNullOrEmpty(Text(part, "filename"))) return;
            var type = Text(part, "mimeType");
            if (type is "text/plain" or "text/html" && Text(EventNormalizer.Field(part, "body"), "data") is { } encoded)
            {
                string decoded;
                try {
                    var bytes = Convert.FromBase64String(encoded.Replace('-', '+').Replace('_', '/') + new string('=', (4 - encoded.Length % 4) % 4));
                    var contentType = Items(part, "headers").FirstOrDefault(header => string.Equals(Text(header,"name"), "Content-Type", StringComparison.OrdinalIgnoreCase));
                    var charset = Regex.Match(Text(contentType,"value") ?? "", "charset=[\"']?([^;\\s\"']+)", RegexOptions.IgnoreCase).Groups[1].Value.ToLowerInvariant();
                    var encoding = charset switch { "" or "utf-8" or "utf8" or "us-ascii" => new UTF8Encoding(false,true), "iso-8859-1" or "latin1" => Encoding.Latin1, _ => throw new RemediationException("This message uses an unsupported character encoding: " + charset + ".") };
                    decoded = encoding.GetString(bytes);
                } catch (Exception error) when (error is FormatException or DecoderFallbackException) { throw new RemediationException("The mailbox returned an unreadable message body."); }
                characters += decoded.Length;
                if (characters > limit) throw new RemediationException("Message content exceeds the 1 MB preview limit.");
                parts.Add((type, decoded));
            }
            foreach (var child in Items(part, "parts")) ReadPart(child, depth + 1);
        }
        if (google) ReadPart(payload);
        else {
            var body = EventNormalizer.Field(message, "body");
            var value = EventNormalizer.Field(body,"content");
            if (value.ValueKind == JsonValueKind.String && value.GetString() is { } bodyText) {
                if (bodyText.Length > limit) throw new RemediationException("Message content exceeds the 1 MB preview limit.");
                parts.Add((string.Equals(Text(body,"contentType"),"html",StringComparison.OrdinalIgnoreCase) ? "text/html" : "text/plain",bodyText));
            }
        }
        if (parts.Count == 0) throw new RemediationException("The mailbox did not return a previewable body. The message may be encrypted or contain only attachments.");
        var plain = parts.Where(part => part.Type == "text/plain").Select(part => part.Text).ToArray();
        string HtmlText(string html) {
            var timeout = TimeSpan.FromSeconds(1);
            // Text conversion only. The result is never interpreted as HTML by the browser.
            html = Regex.Replace(html, @"<(script|style)\b[^>]*>.*?</\1\s*>", "", RegexOptions.Singleline | RegexOptions.IgnoreCase, timeout);
            html = Regex.Replace(html, @"</?(?:p|div|br|tr|li|h[1-6])\b[^>]*>", "\n", RegexOptions.IgnoreCase, timeout);
            return WebUtility.HtmlDecode(Regex.Replace(html, @"<[^>]*>", "", RegexOptions.None, timeout));
        }
        try {
            var html = parts.Where(part => part.Type == "text/html").Select(part => part.Text).ToArray();
            return (string.Join("\n", envelope) + "\n\n" + string.Join("\n\n", plain.Length > 0 ? plain : parts.Select(part => HtmlText(part.Text))),
                html.Length > 0 ? string.Join("<hr>", html) : null);
        }
        catch (RegexMatchTimeoutException) { throw new RemediationException("The HTML body could not be converted within the preview limit."); }
    }
}
