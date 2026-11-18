using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public static class UserEvidence
{
    private static readonly HashSet<string> AccountFields = new(StringComparer.OrdinalIgnoreCase) {
        "account_used", "username", "username_email", "username_email_list", "username_list", "userPrincipalName", "upn", "samAccountName",
        "UserId", "UserKey", "SubjectUserName", "TargetUserName", "source_username", "destination_username", "sourceUserName", "destinationUserName",
        "MailboxOwnerUPN", "SendAsUserSmtp", "SendOnBehalfOfUserSmtp", "lastLoggedInUserName", "lastLoggedInUser",
        "RecipientEmailAddress", "RecipientAddress", "primaryAddress", "serviceAccount"
    };
    private static readonly HashSet<string> AccountParameters = new(StringComparer.OrdinalIgnoreCase) {
        "USER_EMAIL", "GROUP_EMAIL", "affected_email_address", "owner", "target_user", "recipient_email"
    };
    private static readonly HashSet<string> AccountFacts = new(StringComparer.OrdinalIgnoreCase) {
        "Reported actor", "Affected account", "Affected accounts", "Affected account (reported)", "Related recipients",
        "File owner", "Sharing target", "Mailbox owner", "User accounts", "Adlumin associated account", "User subject ID"
    };

    public static bool Matches(SecurityEvent item, string query)
    {
        var record = item.Raw.TryGetProperty("_source", out var source) ? source : item.Raw;
        using var embedded = EventNormalizer.ReadEmbedded(record);
        string? SendField(params string[] paths) => EventNormalizer.First(embedded?.RootElement ?? default, paths) ?? EventNormalizer.First(record, paths);
        var operation = SendField("Operation", "action");
        // A send audit belongs to its actor or explicit send-as address, not its recipients or mailbox owner.
        if (new[] { "Send", "SendAs", "SendOnBehalf" }.Contains(operation, StringComparer.OrdinalIgnoreCase))
            return AccountMatches(SendField("UserId"), query) || AccountMatches(SendField("SendAsUserSmtp"), query);
        if (AccountMatches(item.Account, query)) return true;
        var email = EmailMessages.Read(item);
        if (email.Senders.Concat(email.Recipients).Any(account => AccountMatches(account, query))) return true;
        if (ReadAccounts(record).Concat(embedded is null ? [] : ReadAccounts(embedded.RootElement)).Any(account => AccountMatches(account, query))) return true;
        return item.Facts.Where(fact => AccountFacts.Contains(Regex.Replace(fact.Label, @"^Event \d+: ", "")))
            .Any(fact => AccountMatches(fact.Value, query));
    }

    private static IEnumerable<string> ReadAccounts(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Array)
            foreach (var child in value.EnumerateArray())
                foreach (var account in ReadAccounts(child)) yield return account;
        if (value.ValueKind != JsonValueKind.Object) yield break;
        foreach (var property in value.EnumerateObject())
        {
            if (AccountFields.Contains(property.Name))
                foreach (var account in Strings(property.Value)) yield return account;
            if (property.Name.Equals("actor", StringComparison.OrdinalIgnoreCase))
            {
                if (EventNormalizer.First(property.Value, ["email"]) is { } actor) yield return actor;
                if (property.Value.ValueKind == JsonValueKind.Array)
                    foreach (var entry in property.Value.EnumerateArray())
                        if (EventNormalizer.First(entry, ["ID"]) is { } id) yield return id;
            }
            foreach (var account in ReadAccounts(property.Value)) yield return account;
        }
        if (EventNormalizer.First(value, ["name", "Name"]) is { } parameter && AccountParameters.Contains(parameter))
            foreach (var key in new[] { "value", "Value", "multiValue" })
                foreach (var account in Strings(EventNormalizer.Field(value, key))) yield return account;
    }

    private static IEnumerable<string> Strings(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.String) yield return value.GetString()!;
        if (value.ValueKind == JsonValueKind.Array)
            foreach (var child in value.EnumerateArray())
                if (child.ValueKind == JsonValueKind.String) yield return child.GetString()!;
    }

    private static bool AccountMatches(string? value, string query)
    {
        if (value is null) return false;
        foreach (var entry in value.Split([';', ','], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var account = entry.StartsWith("i:0#.f|membership|", StringComparison.OrdinalIgnoreCase) ? entry["i:0#.f|membership|".Length..] : entry;
            if (account.Equals(query, StringComparison.OrdinalIgnoreCase)) return true;
            if (!query.Contains('@') && !query.Contains('\\') &&
                account.Split('\\')[^1].Split('@')[0].Equals(query, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}
