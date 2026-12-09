using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed record EmailRecord(string EventId, string? Subject, string[] Senders, string[] Recipients,
    string? NetworkId, string? InternetId, DateTimeOffset? Timestamp, bool IsMailAccess)
{
    public string[] SenderDisplayNames { get; init; } = [];
    public EmailDeliveryOutcome Delivery { get; init; }
}
public sealed record EmailSearchTarget(string Field, string Value);
public sealed record EmailMessage(string Key, string[] Subjects, string[] Senders, string[] Recipients,
    string[] EventIds, string[] NetworkIds, string[] InternetIds, DateTimeOffset? Latest)
{
    public string[] SenderDisplayNames { get; init; } = [];
    public EmailDeliveryOutcome Delivery { get; init; }
    public string Subject => Subjects.FirstOrDefault() ?? "Subject not reported";
    public bool HasMessageId => NetworkIds.Length > 0 || InternetIds.Length > 0;
}

public static class EmailMessages
{
    public static string? AdluminIntegration(SecurityEvent item)
    {
        if (item.Source is not ("endpoint_data" or "complete_endpoint_data")) return null;
        var record = item.Raw.TryGetProperty("_source", out var inner) ? inner : item.Raw;
        foreach (var integration in new[] { "office365_events", "google_workspace" })
            if (string.Equals(EventNormalizer.First(record, ["event_type"]), integration, StringComparison.OrdinalIgnoreCase) ||
                integration == "google_workspace" && EventNormalizer.Field(record, "google_workspace").ValueKind == JsonValueKind.True ||
                integration == "office365_events" && (EventNormalizer.Field(record, "o365_data").ValueKind == JsonValueKind.True ||
                    EventNormalizer.Field(record, "0365_data").ValueKind == JsonValueKind.True)) return integration;
        return null;
    }

    public static EmailSearchTarget? DirectTarget(SecurityEvent item)
    {
        var email = Read(item);
        if (email.IsMailAccess) return null;
        if (InvestigationSearch.ValidationError(email.NetworkId, InvestigationKind.Email, EmailSearchField.NetworkMessageId) is null)
            return new(nameof(EmailSearchField.NetworkMessageId), email.NetworkId!);
        if (InvestigationSearch.ValidationError(email.InternetId, InvestigationKind.Email, EmailSearchField.InternetMessageId) is null)
            return new(nameof(EmailSearchField.InternetMessageId), email.InternetId!);
        return null;
    }

    private static readonly string[] SenderPaths = ["P2Sender", "P1Sender", "SenderFromAddress", "SenderMailFromAddress", "SenderAddress", "sender_email", "from", "From", "Item.From"];
    private static readonly string[] RecipientPaths = ["Recipients", "recipientList", "ToRecipients", "CcRecipients", "BccRecipients", "RecipientAddress", "RecipientEmailAddress", "recipient_email", "to", "cc", "bcc", "To", "CC", "BCC", "Item.Recipients", "Item.ToRecipients", "Item.CcRecipients", "Item.BccRecipients", "Item.To", "Item.Cc", "Item.Bcc"];

    public static IReadOnlyList<EmailSearchTarget> SearchTargets(SecurityEvent item)
    {
        var email = Read(item);
        var targets = new List<EmailSearchTarget>();
        void Add(EmailSearchField field, string? value)
        {
            if (InvestigationSearch.ValidationError(value, InvestigationKind.Email, field) is null)
                targets.Add(new(field.ToString(), value!.Trim()));
        }
        var hasMailContext = email.IsMailAccess || email.NetworkId is not null || email.InternetId is not null ||
            email.Senders.Length > 0 || email.SenderDisplayNames.Length > 0 || email.Recipients.Length > 0 || item.BehaviorCategories.Contains("email-sent");
        if (hasMailContext) Add(EmailSearchField.Subject, email.Subject);
        if (email.IsMailAccess)
        {
            var record = item.Raw.TryGetProperty("_source", out var inner) ? inner : item.Raw;
            using var embedded = EventNormalizer.ReadEmbedded(record);
            foreach (var root in new[] { record, embedded?.RootElement ?? default })
                if (EventNormalizer.Field(root, "Folders") is { ValueKind: JsonValueKind.Array } folders)
                    foreach (var folder in folders.EnumerateArray())
                        if (EventNormalizer.Field(folder, "FolderItems") is { ValueKind: JsonValueKind.Array } messages)
                            foreach (var message in messages.EnumerateArray())
                                Add(EmailSearchField.Subject, EventNormalizer.First(message, ["Subject"]));
        }
        foreach (var sender in email.Senders) Add(EmailSearchField.Sender, sender);
        foreach (var name in email.SenderDisplayNames) Add(EmailSearchField.SenderDisplayName, name);
        foreach (var recipient in email.Recipients) Add(EmailSearchField.Recipient, recipient);
        return targets.DistinctBy(target => (target.Field, target.Value.ToUpperInvariant())).ToArray();
    }

    public static EmailRecord Read(SecurityEvent item)
    {
        var record = item.Raw.TryGetProperty("_source", out var inner) ? inner : item.Raw;
        using var embedded = EventNormalizer.ReadEmbedded(record);
        var roots = new[] { record, embedded?.RootElement ?? default, item.RelatedEmail ?? default };
        string? Text(params string[] paths) => roots.Select(root => EventNormalizer.First(root, paths)).FirstOrDefault(value => value is not null)?.Trim();
        string[] Addresses(IEnumerable<string> paths) => roots.SelectMany(root => paths.SelectMany(path => ReadAddresses(EventNormalizer.Field(root, path))))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var senders = Addresses(SenderPaths);
        var operation = Text("Operation", "action");
        if (new[] { "Send", "SendAs", "SendOnBehalf" }.Contains(operation, StringComparer.OrdinalIgnoreCase))
            senders = senders.Concat(Addresses(["SendAsUserSmtp", "SendOnBehalfOfUserSmtp", "MailboxOwnerUPN"]))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var access = roots.Any(root => string.Equals(EventNormalizer.First(root, ["Operation", "action"]), "MailItemsAccessed", StringComparison.OrdinalIgnoreCase));
        var networkId = Text("NetworkMessageId", "networkMessageId");
        if (networkId is null && string.Equals(operation, "TIUrlClickData", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Text("AppName"), "Mail", StringComparison.OrdinalIgnoreCase)) networkId = Text("SourceId");
        if (Guid.TryParse(networkId, out var guid)) networkId = guid == Guid.Empty ? null : guid.ToString("D");
        return new(item.Id, Text("Item.Subject", "Subject", "subject"), senders, Addresses(RecipientPaths),
            Identifier(networkId), Identifier(Text("Item.InternetMessageId", "InternetMessageId", "internetMessageId")), item.Timestamp, access) {
            Delivery = access ? EmailDeliveryOutcome.Unknown : EmailDelivery.Read(roots, AdluminIntegration(item) == "google_workspace"),
            SenderDisplayNames = roots.SelectMany(root => new[] { "SenderDisplayName", "senderDisplayName", "SenderFromName", "SenderName", "sender_display_name", "sender_name" }
                .Select(path => EventNormalizer.First(root, [path]))
                .Concat(SenderPaths.SelectMany(path => ReadDisplayNames(EventNormalizer.Field(root, path)))))
                .OfType<string>().Select(value => value.Trim()).Where(value => value.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray() };
    }

    private static IEnumerable<string> ReadDisplayNames(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Array) return value.EnumerateArray().SelectMany(ReadDisplayNames).ToArray();
        if (value.ValueKind == JsonValueKind.Object)
            return EventNormalizer.First(value, ["Name", "name", "DisplayName", "displayName", "emailAddress.name", "EmailAddress.Name"]) is { } name ? [name] : [];
        if (value.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(value.GetString())) return [];
        try
        {
            var addresses = new MailAddressCollection();
            addresses.Add(value.GetString()!.Replace(';', ',').Replace('\n', ','));
            return addresses.Where(address => address.Address.Contains('@') && address.DisplayName.Length > 0)
                .Select(address => address.DisplayName).ToArray();
        }
        catch (FormatException) { return []; }
    }

    private static string? Identifier(string? value) => string.IsNullOrWhiteSpace(value) || value.Length > 1024 || value.Any(char.IsControl) ? null : value;
    private static IEnumerable<string> ReadAddresses(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Array) return value.EnumerateArray().SelectMany(ReadAddresses).ToArray();
        var text = value.ValueKind == JsonValueKind.String ? value.GetString() : EventNormalizer.First(value, ["Address", "address", "email", "emailAddress.address", "EmailAddress.Address"]);
        if (string.IsNullOrWhiteSpace(text)) return [];
        try
        {
            var addresses = new MailAddressCollection();
            addresses.Add(text.Replace(';', ',').Replace('\n', ','));
            return addresses.Where(address => address.Address.Contains('@')).Select(address => address.Address).ToArray();
        }
        catch (FormatException) { return []; }
    }

    public static bool Matches(EmailRecord record, string term, EmailSearchField field) => !record.IsMailAccess && (field switch {
        EmailSearchField.NetworkMessageId => Guid.TryParse(term, out var id) && string.Equals(record.NetworkId, id.ToString("D"), StringComparison.OrdinalIgnoreCase),
        EmailSearchField.InternetMessageId => string.Equals(record.InternetId, term, StringComparison.Ordinal),
        EmailSearchField.Subject => string.Equals(record.Subject, term, StringComparison.OrdinalIgnoreCase),
        EmailSearchField.SenderDisplayName => record.SenderDisplayNames.Contains(term, StringComparer.OrdinalIgnoreCase),
        EmailSearchField.Sender => record.Senders.Contains(term, StringComparer.OrdinalIgnoreCase),
        EmailSearchField.Recipient => record.Recipients.Contains(term, StringComparer.OrdinalIgnoreCase),
        EmailSearchField.SenderOrRecipient => record.Senders.Concat(record.Recipients).Contains(term, StringComparer.OrdinalIgnoreCase),
        EmailSearchField.SenderDomain => record.Senders.Any(address => DomainMatches(address, term)),
        EmailSearchField.RecipientDomain => record.Recipients.Any(address => DomainMatches(address, term)),
        EmailSearchField.SenderOrRecipientDomain => record.Senders.Concat(record.Recipients).Any(address => DomainMatches(address, term)),
        _ => false
    });

    private static bool DomainMatches(string address, string domain) => address.EndsWith("@" + domain.Trim().TrimStart('@'), StringComparison.OrdinalIgnoreCase);

    public static IReadOnlyList<EmailMessage> Group(IEnumerable<SecurityEvent> events)
    {
        var records = events.Select(Read).Where(record => !record.IsMailAccess).ToArray();
        var networksByInternet = records.Where(record => record.InternetId is not null && record.NetworkId is not null)
            .GroupBy(record => record.InternetId!, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Select(record => record.NetworkId!).Distinct(StringComparer.Ordinal).ToArray(), StringComparer.Ordinal);
        string Key(EmailRecord record)
        {
            if (record.NetworkId is not null) return "network:" + record.NetworkId;
            if (record.InternetId is not null)
            {
                if (networksByInternet.TryGetValue(record.InternetId, out var ids) && ids.Length == 1) return "network:" + ids[0];
                return "internet:" + record.InternetId;
            }
            // No message ID: keep each record separate, even when its subject and sender match.
            return "record:" + record.EventId;
        }
        return records.GroupBy(Key, StringComparer.Ordinal).Select(group => new EmailMessage(
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(group.Key))),
            group.Select(record => record.Subject).OfType<string>().Where(value => value.Length > 0).Distinct(StringComparer.Ordinal).ToArray(),
            group.SelectMany(record => record.Senders).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            group.SelectMany(record => record.Recipients).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            group.Select(record => record.EventId).Distinct(StringComparer.Ordinal).ToArray(),
            group.Select(record => record.NetworkId).OfType<string>().Distinct(StringComparer.Ordinal).ToArray(),
            group.Select(record => record.InternetId).OfType<string>().Distinct(StringComparer.Ordinal).ToArray(),
            group.Max(record => record.Timestamp)) {
                SenderDisplayNames = group.SelectMany(record => record.SenderDisplayNames).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
                Delivery = group.Aggregate(EmailDeliveryOutcome.Unknown, (outcome, record) => outcome | record.Delivery)
            }).OrderByDescending(message => message.Latest).ThenBy(message => message.Key).ToArray();
    }
}
