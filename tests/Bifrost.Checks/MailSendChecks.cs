using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class MailSendChecks
{
    public static void Run(Action<bool, string> check)
    {
        SecurityEvent Normalize(object payload) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            event_type = "office365_events", parser = "azure_office365", record_id = "collector-id",
            message_raw = JsonSerializer.Serialize(payload) }), "endpoint_data", new());
        string? Fact(SecurityEvent item, string label) => item.Facts.SingleOrDefault(f => f.Label == label)?.Value;
        var sent = Normalize(new {
            Operation = "Send", Workload = "Exchange", ResultStatus = "Succeeded", UserId = "sender@example.org",
            MailboxOwnerUPN = "sender@example.org", CreationTime = "2026-11-12T18:15:46", Id = "native-audit-id",
            ClientIP = "192.0.2.10", DeviceId = "device-id", ClientInfoString = "Client=OWA;Browser details;",
            AppId = "app-id", ClientAppId = "client-app-id", SessionId = "session-id", AuthType = "Bearer", SaveToSentItems = true,
            Item = new { Subject = "Re: Support request", Id = "item-id", ImmutableId = "immutable-id",
                InternetMessageId = "<message@example.org>", ParentFolder = new { Path = "\\Drafts" },
                Recipients = new[] { new { Address = "recipient@example.org", Name = "Casey Recipient" } },
                RecipientsCount = 1, SizeInBytes = 15608 }
        });
        check(sent.Title == "Mail sent: Re: Support request" && sent.Summary.Contains("Recipients: Casey Recipient <recipient@example.org>") &&
            sent.Account == "sender@example.org" && sent.AccountLabel == "Sending actor" && sent.Timestamp == DateTimeOffset.Parse("2026-11-12T18:15:46Z"),
            "embedded Exchange sends expose subject and named recipients in the timeline using native occurrence time");
        check(Fact(sent, "Subject") == "Re: Support request" && Fact(sent, "To") == "Not reported" && Fact(sent, "CC") == "Not reported" &&
            Fact(sent, "BCC") == "Not reported" && sent.Interpretation.Contains("untyped Recipients list cannot distinguish"),
            "untyped recipients never become To, CC or BCC and missing fields never assert no recipients");
        check(Fact(sent, "Recipient count (reported)") == "1" && Fact(sent, "Message size (bytes)") == "15,608" &&
            Fact(sent, "Internet message ID") == "<message@example.org>" && Fact(sent, "Folder at operation") == "\\Drafts" &&
            Fact(sent, "Save to Sent Items (requested)") == "Yes" && Fact(sent, "Session ID") == "session-id" &&
            Fact(sent, "Device ID") == "device-id" && Fact(sent, "Client application ID") == "client-app-id" && Fact(sent, "Authentication type") == "Bearer",
            "send metadata preserves reported counts, size, message identifiers, folder, requested flags and client context");
        check(sent.BehaviorCategories.SequenceEqual(["email-sent"]) && sent.BehaviorId == "native-audit-id" && !sent.IsAuthentication &&
            JsonDocument.Parse(sent.Raw.GetProperty("message_raw").GetString()!).RootElement.GetProperty("Item").GetProperty("Subject").GetString() == "Re: Support request",
            "mail enrichment preserves native behavior identity, event type and original evidence");
        var delegated = Normalize(new {
            Operation = "SendAs", Workload = "Exchange", ResultStatus = "Succeeded", UserId = "delegate@example.org",
            MailboxOwnerUPN = "shared@example.org", SendAsUserSmtp = "shared@example.org", SaveToSentItems = false,
            Item = new { Subject = "Shared mailbox update", ToRecipients = new[] { "to@example.org" },
                CcRecipients = new[] { new { Address = "cc@example.org", Name = "Copy Recipient" } },
                BccRecipients = new[] { new { emailAddress = new { address = "bcc@example.org", name = "Blind Copy" } } } }
        });
        check(delegated.Title.StartsWith("Mail sent as another user:") && delegated.Account == "delegate@example.org" &&
            Fact(delegated, "Mailbox owner") == "shared@example.org" && Fact(delegated, "Send as address") == "shared@example.org" &&
            Fact(delegated, "Save to Sent Items (requested)") == "No" && Fact(delegated, "To") == "to@example.org" &&
            Fact(delegated, "CC") == "Copy Recipient <cc@example.org>" && Fact(delegated, "BCC") == "Blind Copy <bcc@example.org>" &&
            delegated.Summary.Contains("BCC:"), "explicit recipient categories and delegated sender identity remain separate, including false flags");
        check(new[] { "to@example.org", "cc@example.org", "bcc@example.org", "shared@example.org" }.All(address => InvestigationSearch.Matches(delegated, address, InvestigationKind.Email)) &&
            !InvestigationSearch.Matches(delegated, "delegate@example.org", InvestigationKind.Email),
            "email investigation searches explicit message participants without treating a delegate actor as the sender mailbox");
        var flattened = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            event_type = "office365_events", Operation = "SendOnBehalf", Workload = "Exchange", ResultStatus = "Success",
            Subject = "Flattened record", recipientList = new[] { new { Address = "flat@example.org", Name = "Flat Recipient" } },
            recipientCount = 4, SendOnBehalfOfUserSmtp = "owner@example.org"
        }), "endpoint_data", new());
        check(flattened.Title == "Mail sent on behalf: Flattened record" && Fact(flattened, "Recipients") == "Flat Recipient <flat@example.org>" &&
            Fact(flattened, "Recipient count (reported)") == "4" && Fact(flattened, "On behalf of address") == "owner@example.org",
            "flattened audit recipientList and declared counts are preserved without guessing list completeness");
        var failed = Normalize(new { Operation = "Send", Workload = "Exchange", ResultStatus = "Failed", Item = new { Subject = "Attempt" } });
        var missing = Normalize(new { Operation = "Send", Workload = "Exchange" });
        check(failed.Title == "Mail send attempt (Failed): Attempt" && failed.BehaviorCategories.Count == 0 &&
            missing.Title == "Mail send recorded: Subject not reported" && missing.Summary.Contains("Recipients not reported"),
            "failed and missing send results are not presented as successful mail sends");
        var malformed = Normalize(new { Operation = "Send", Workload = "Exchange", Item = new {
            Subject = 42, Recipients = new object[] { 4, false, new { Address = 17 }, "valid@example.org" },
            RecipientsCount = -1, SizeInBytes = "not-a-size", CcRecipients = Array.Empty<string>() } });
        check(Fact(malformed, "Subject") == "Not reported" && Fact(malformed, "Recipients") == "valid@example.org" &&
            Fact(malformed, "CC") == "No entries recorded" && Fact(malformed, "Recipient count (reported)") is null && Fact(malformed, "Message size (bytes)") is null,
            "malformed mail metadata is ignored safely while explicit empty lists remain distinct from missing fields");
        var large = Normalize(new { Operation = "Send", Workload = "Exchange", Item = new {
            Subject = new string('x', 1000), Recipients = Enumerable.Range(0, 20).Select(i => new { Address = $"recipient{i}@example.org", Name = new string('n', 500) }).ToArray() } });
        check(large.Title.Length < 200 && large.Summary.Length < 300 && large.Summary.Contains("(+18 more)") &&
            Fact(large, "Recipients")!.EndsWith("8 more in raw record") && Fact(large, "Subject")!.Length == 1000,
            "large recipient lists and subjects have compact previews with explicit overflow and original detail retained");
    }
}
