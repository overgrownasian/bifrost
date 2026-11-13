using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class MailAccessChecks
{
    public static void Run(Action<bool, string> check)
    {
        SecurityEvent Normalize(object payload) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            event_type = "office365_events", parser = "azure_office365", username = "outer-match@example.org", UserAgent = "Collector client fallback",
            timewritten = "2026-11-12T18:22:11Z", message_raw = JsonSerializer.Serialize(payload) }), "endpoint_data", new());
        string? Fact(SecurityEvent item, string label) => item.Facts.SingleOrDefault(f => f.Label == label)?.Value;
        var bind = Normalize(new {
            Operation = "MailItemsAccessed", Workload = "Exchange", RecordType = 50, ResultStatus = "Succeeded",
            UserId = "actor@example.org", MailboxOwnerUPN = "owner@example.org", MailboxGuid = "mailbox-id", LogonType = 2, ExternalAccess = false,
            ActorInfoString = "Outlook-Android/2.0", ClientInfoString = "Client=OutlookService;Outlook-Android/2.0;", ClientIPAddress = "8.8.8.8",
            DeviceId = "device-id", AppId = "app-id", AppAccessContext = new { AADSessionId = "session-id", ClientAppId = "client-app-id" },
            CreationTime = "2026-11-12T17:37:27", OperationCount = 1,
            OperationProperties = new[] { new { Name = "MailAccessType", Value = "Bind" } },
            Folders = new[] { new { Path = "\\Inbox", Id = "inbox-id", FolderItems = new[] { new {
                Subject = "Sample training videos", InternetMessageId = "<message@example.org>", SizeInBytes = 176946,
                Id = "item-id", ImmutableId = "immutable-id", CreationTime = "2026-11-12T17:37:20", ClientRequestId = "282" } } } }
        });
        check(bind.Title == "Mail access (Bind): Sample training videos" && bind.Summary.Contains("Outlook-Android/2.0") &&
            bind.Summary.Contains("Folder: \\Inbox") && bind.Summary.Contains("1 message entry listed") && Fact(bind, "Mail access type") == "Bind",
            "MailItemsAccessed timeline identifies Bind, message subject, client and folder from embedded audit data");
        check(Fact(bind, "Message 1: Subject") == "Sample training videos" && Fact(bind, "Message 1: Internet message ID") == "<message@example.org>" &&
            Fact(bind, "Message 1: Size (bytes)") == "176,946" && Fact(bind, "Message 1: Folder ID") == "inbox-id" &&
            Fact(bind, "Message 1: Immutable ID") == "immutable-id" && Fact(bind, "Message 1: Client request ID") == "282",
            "mail access inspector retains associated message, folder, size and request identifiers");
        check(bind.Account == "actor@example.org" && bind.AccountLabel == "Accessing actor" && Fact(bind, "Mailbox owner") == "owner@example.org" &&
            Fact(bind, "Logon role") == "Delegated" && Fact(bind, "External access") == "No" && Fact(bind, "Session ID") == "session-id" &&
            Fact(bind, "Client application ID") == "client-app-id" && bind.SourceIps.Single() == "8.8.8.8",
            "mail access keeps delegate, mailbox owner, session, app and external-access flag separate from source IP evidence");
        check(bind.Timestamp == DateTimeOffset.Parse("2026-11-12T17:37:27Z") &&
            bind.Facts.Single(f => f.Label == "Message 1: Reported time").Timestamp == DateTimeOffset.Parse("2026-11-12T17:37:20Z") &&
            bind.Interpretation.Contains("not proof of a human read") && bind.BehaviorCategories.Count == 0 && !bind.IsAuthentication && !bind.IsDetection,
            "mail access preserves native audit and item timestamps without creating read, send or file behavior claims");
        var aggregate = Normalize(new { Operation = "MailItemsAccessed", Workload = "Exchange", OperationCount = 5,
            OperationProperties = new[] { new { Name = "MailAccessType", Value = "Bind" } }, Folders = new[] {
                new { Path = "\\Inbox", FolderItems = new[] { new { Subject = "First message", InternetMessageId = "same-id" } } },
                new { Path = "\\Archive", FolderItems = new[] { new { Subject = "Second entry", InternetMessageId = "same-id" } } } } });
        check(Fact(aggregate, "Operation count (reported)") == "5" && Fact(aggregate, "Message entries listed") == "2" &&
            Fact(aggregate, "Folder entries listed") == "2" && Fact(aggregate, "Message 2: Folder") == "\\Archive" &&
            aggregate.Title.EndsWith("(+1 more entry)") && Fact(aggregate, "Message 2: Subject") == "Second entry",
            "aggregated operation counts remain separate from listed entries and duplicate message IDs retain their folder associations");
        var sync = Normalize(new { Operation = "MailItemsAccessed", Workload = "Exchange", OperationCount = 400,
            OperationProperties = new[] { new { Name = "MailAccessType", Value = "Sync" } }, Folders = new[] { new { Path = "\\Inbox", Id = "folder-only" } } });
        check(sync.Title == "Mail folder sync: \\Inbox" && Fact(sync, "Message entries listed") == "Individual messages not listed" &&
            Fact(sync, "Operation count (reported)") == "400" && sync.Interpretation.Contains("cover messages not individually listed"),
            "folder sync never invents individual messages or converts operation totals to message reads");
        var malformed = Normalize(new { Operation = "MailItemsAccessed", Workload = "Exchange", ResultStatus = "Failed",
            OperationProperties = new object[] { 4, new { Name = "MailAccessType", Value = 7 } },
            OperationCount = -1, Folders = new object[] { false, new { Path = 5, FolderItems = new object[] { 2, new { Subject = 5, SizeInBytes = -4 } } } } });
        check(malformed.Account is null && malformed.Title == "Mail access: 1 message entry" && Fact(malformed, "Mail access type") == "Not reported" &&
            Fact(malformed, "Message 1: Subject") == "Not reported" && Fact(malformed, "Message 1: Size (bytes)") is null &&
            Fact(malformed, "Operation count (reported)") is null && malformed.Summary.Contains("Result: Failed"),
            "malformed access metadata, missing actor and failed outcomes are presented without fabricated access type or size");
        var conflicting = Normalize(new { Operation = "MailItemsAccessed", Workload = "Exchange",
            OperationProperties = new[] { new { Name = "MailAccessType", Value = "Bind" }, new { Name = "MailAccessType", Value = "Sync" } } });
        check(conflicting.Title == "Mail access" && Fact(conflicting, "Mail access type") == "Conflicting values: Bind; Sync" &&
            Fact(conflicting, "Folder entries listed") == "Not reported", "conflicting access-type properties and missing folders remain explicit");
        var large = Normalize(new { Operation = "MailItemsAccessed", Workload = "Exchange",
            OperationProperties = new[] { new { Name = "MailAccessType", Value = "Bind" } }, Folders = Enumerable.Range(0, 20).Select(i => new {
                Path = "\\Folder " + i, FolderItems = new[] { new { Subject = new string('x', 1000), InternetMessageId = "message-" + i } } }).ToArray() });
        check(large.Title.Length < 200 && Fact(large, "Message entries listed") == "20" && Fact(large, "Additional messages") == "8 more message entries in raw record" &&
            Fact(large, "Additional folders") == "8 more folder entries in raw record" && Fact(large, "Message 12: Internet message ID") == "message-11" &&
            Fact(large, "Message 13: Subject") is null && Fact(large, "Message 1: Subject")!.Length == 1000,
            "large mail access batches bound display details and previews while retaining full subjects and explicit overflow");
        using var original = JsonDocument.Parse(large.Raw.GetProperty("message_raw").GetString()!);
        check(original.RootElement.GetProperty("Folders").GetArrayLength() == 20 && original.RootElement.GetProperty("Operation").GetString() == "MailItemsAccessed",
            "mail access enrichment preserves all original grouped evidence beyond the inspector display limit");
    }
}
