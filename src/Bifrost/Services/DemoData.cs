using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class DemoData
{
    public static InvestigationResult Search(string account, DateTimeOffset start, DateTimeOffset end, InvestigationKind kind = InvestigationKind.User, EmailSearchField emailField = EmailSearchField.SenderOrRecipient)
    {
        if (kind == InvestigationKind.Phishing)
        {
            var time = start + (end - start) / 2;
            object[] records = [
                new { event_type = "office365_events", Id = "demo-phish-report", CreationTime = time, Operation = "UserSubmission", SubmissionContentType = "Mail", SubmissionReason = "Phish", Subject = "Shared document review", P2Sender = "sender@example.net", Recipients = new[] { "alex@example.com" }, SubmitterId = "alex@example.com", InternetMessageId = "<demo-phish@example.net>", RescanResult = new { RescanVerdict = "Phish" } },
                new { event_type = "office365_events", Id = "demo-phish-detection", CreationTime = time, Operation = "TIMailData", Subject = "Shared document review", Verdict = "Phish", DeliveryAction = "Blocked", P2Sender = "sender@example.net", Recipients = new[] { "alex@example.com" }, InternetMessageId = "<demo-phish@example.net>" },
                new { event_type = "office365_events", Id = "demo-phish-review", CreationTime = time, Operation = "UserSubmissionTriage", SubmissionContentType = "Mail", Subject = "Shared document review", RescanResult = new { RescanVerdict = "Phish" } },
                new { event_type = "google_workspace", id = "demo-google-report", event_time = time, type = "User reported phishing", Subject = "Document access request", from = "sender@example.net", to = "casey@example.com", actor = new { email = "casey@example.com" } },
                new { event_type = "google_workspace", id = "demo-google-detection", event_time = time, type = "Phishing reclassification", Subject = "Document access request", from = "sender@example.net", to = "casey@example.com", data = new { systemActionType = "REMOVED_FROM_INBOX" } }
            ];
            var phishing = records.Select(record => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(record), "endpoint_data", new())).ToArray();
            return new(account, start, end, true, phishing, [], phishing.Length) { SearchSources = ["Fictional Microsoft and Google records"] };
        }
        var samples = new (double Hours, string Title, string Summary, string Severity, string Source, string Device, string Ip)[]
        {
            (0.15, "Unusual sign-in location", "A sign-in from a new network followed repeated authentication failures.", "high", "detections", "FIELD-LT-042", "203.0.113.84"),
            (0.22, "Sign-in accepted", "A successful session was recorded for the investigated account.", "informational", "endpoint_data", "FIELD-LT-042", "203.0.113.84"),
            (0.31, "Repeated authentication failures", "Multiple failed sign-ins were observed in a short window.", "medium", "detections", "FIELD-LT-042", "203.0.113.84"),
            (0.45, "Authentication failed", "The supplied credentials were rejected.", "low", "endpoint_data", "FIELD-LT-042", "203.0.113.84"),
            (1.3, "Outbound connection blocked", "The firewall denied an outbound connection associated with this account.", "low", "firewall", "OPS-WS-017", "198.51.100.26"),
            (2.1, "Privileged group activity", "A directory group change was associated with the investigated account.", "medium", "detections", "OPS-WS-017", "10.24.8.17"),
            (3.4, "Workstation unlocked", "An interactive session resumed on the usual workstation.", "informational", "endpoint_data", "OPS-WS-017", "10.24.8.17"),
            (4.2, "Network session established", "A permitted connection was recorded from the workstation.", "informational", "firewall", "OPS-WS-017", "10.24.8.17"),
            (5.0, "Sign-in accepted", "A successful sign-in was recorded on the usual workstation.", "informational", "endpoint_data", "OPS-WS-017", "10.24.8.17"),
            (6.8, "Session closed", "The account's workstation session ended.", "informational", "endpoint_data", "OPS-WS-017", "10.24.8.17"),
            (9.4, "Network session established", "A permitted connection was recorded from the field laptop.", "informational", "firewall", "FIELD-LT-042", "192.0.2.42"),
            (12.2, "Sign-in accepted", "A successful sign-in was recorded on the field laptop.", "informational", "endpoint_data", "FIELD-LT-042", "192.0.2.42"),
            (18.1, "Workstation unlocked", "An interactive session resumed.", "informational", "endpoint_data", "OPS-WS-017", "10.24.8.17"),
            (22.3, "Sign-in accepted", "A successful sign-in was recorded.", "informational", "endpoint_data", "OPS-WS-017", "10.24.8.17")
        };
        var events = samples.Select((s, i) =>
        {
            var raw = JsonSerializer.SerializeToElement(new
            {
                demo = true, id = $"sample-{i + 1:000}", event_time = end.AddHours(-s.Hours),
                detection_type = s.Title, information = s.Summary, severity = s.Severity,
                account_used = "alex.morgan@example.com", source_host = s.Device, source_address = s.Ip,
                message_raw = s.Source == "firewall" ? "CEF:0|Palo Alto Networks|PAN-OS|11.2|end|TRAFFIC|1|" +
                    $"src={s.Ip} dst=198.51.100.80 spt=52123 dpt=443 proto=tcp act={(i == 4 ? "deny" : "allow")} app=web-browsing " +
                    $"suser=alex.morgan@example.com shost={s.Device} cs1Label=Rule cs1={(i == 4 ? "Block restricted destinations" : "Staff web access")} " +
                    "cs4Label=Source Zone cs4=Staff cs5Label=Destination Zone cs5=Internet dvchost=DEMO-FW-01" : null
            });
            return EventNormalizer.Normalize(raw, s.Source, new FieldMapping());
        }).ToList();
        if (kind == InvestigationKind.User)
            foreach (var (operation, index) in new[] { "Send", "SharingSet", "FileDeleted", "FileDownloaded", "FileUploaded", "FileModified", "FileAccessed", "FileAccessedExtended", "FilePreviewed" }.Select((operation, index) => (operation, index)))
                events.Add(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
                    demo = true, event_type = "office365_events", Id = "sample-behavior-" + index,
                    CreationTime = end.AddHours(-2 - index * .2), Operation = operation,
                    Workload = operation == "Send" ? "Exchange" : operation.StartsWith("FileAccessed", StringComparison.Ordinal) ? "OneDrive" : "SharePoint", UserId = "alex.morgan@example.com", ResultStatus = "Succeeded",
                    SourceFileName = operation == "Send" ? null : "Sample report.pdf", ObjectId = "https://example.com/documents/Sample-report.pdf",
                    MailboxOwnerUPN = operation == "Send" ? "alex.morgan@example.com" : null,
                    Item = operation == "Send" ? new { Subject = "Quarterly report review", InternetMessageId = "<sample-send@example.com>",
                        Recipients = new[] { new { Address = "recipient@example.net", Name = "Casey Recipient" } }, RecipientsCount = 1, SizeInBytes = 15608 } : null,
                    ClientIP = "205.127.85.203", TargetUserOrGroupName = operation == "SharingSet" ? "recipient@example.net" : null
                }), "endpoint_data", new()));
        if (kind == InvestigationKind.User)
            foreach (var (operation, index) in new[] { "view", "preview" }.Select((operation, index) => (operation, index)))
                events.Add(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
                    demo = true, event_type = "google_workspace", actor = new { email = "alex.morgan@example.com" },
                    id = new { applicationName = "drive", customerId = "demo", uniqueQualifier = "sample-drive-" + index, time = end.AddHours(-2.4 - index * .1) },
                    events = new[] { new { name = operation, type = "access", parameters = new object[] {
                        new { name = "primary_event", boolValue = true }, new { name = "doc_type", value = "document" },
                        new { name = "doc_title", value = index == 0 ? "Project planning notes" : "Staff meeting agenda" },
                        new { name = "doc_id", value = "sample-google-document-" + index }, new { name = "owner", value = "casey@example.com" }
                    } } }
                }), "endpoint_data", new()));
        if (kind == InvestigationKind.User)
            events.Add(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
                demo = true, event_type = "office365_events", Id = "sample-safe-links-click", Operation = "TIUrlClickData",
                Workload = "ThreatIntelligence", RecordType = 41, UserId = "alex.morgan@example.com",
                CreationTime = end.AddHours(-3), TimeOfClick = end.AddHours(-3.1), URLClickAction = 2,
                URL = "https://example.net/document-review", UserIp = "192.0.2.42", AppName = "Mail", SourceId = "sample-mail-source-id"
            }), "endpoint_data", new()));
        if (kind == InvestigationKind.User)
            events.Add(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
                demo = true, event_type = "office365_events", Id = "sample-mail-access", Operation = "MailItemsAccessed",
                Workload = "Exchange", UserId = "alex.morgan@example.com", MailboxOwnerUPN = "alex.morgan@example.com",
                CreationTime = end.AddHours(-2.5), ResultStatus = "Succeeded", OperationCount = 1,
                ActorInfoString = "Outlook-Android/2.0", ClientIPAddress = "192.0.2.42", LogonType = 0,
                OperationProperties = new[] { new { Name = "MailAccessType", Value = "Bind" } },
                Folders = new[] { new { Path = "\\Inbox", FolderItems = new[] { new {
                    Subject = "Quarterly report review", InternetMessageId = "<sample-access@example.com>", SizeInBytes = 176946 } } } }
            }), "endpoint_data", new()));
        if (kind == InvestigationKind.Email)
            foreach (var index in Enumerable.Range(0, 4))
                events.Add(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
                    demo = true, event_type = "office365_events", Id = "sample-email-" + index, timewritten = end.AddMinutes(-30 - index * 10),
                    Operation = "TIMailData", Workload = "ThreatIntelligence", Subject = index == 3 ? "Sample invoice follow-up" : "Sample invoice review",
                    P1Sender = "sender@example.net", SenderDisplayName = "Casey Sender", Recipients = new[] { index == 1 ? "casey@example.com" : "alex.morgan@example.com" },
                    Urls = new[] { new { Url = "https://docs.google.com/document/d/sample-shared-document/edit", UrlLocation = "Body" },
                        new { Url = "https://example.net/document-review", UrlLocation = "Body" } },
                    NetworkMessageId = index < 2 ? "sample-message-001" : index == 2 ? "sample-message-002" : null,
                    Verdict = index < 2 ? "Phish" : "None", DeliveryAction = index < 2 ? "Blocked" : "Delivered", SenderIp = "203.0.113.84"
                }), "endpoint_data", new()));
        if (kind == InvestigationKind.File)
            events.Add(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
                demo = true, event_type = "office365_events", timewritten = end.AddMinutes(-45),
                Operation = "FileDownloaded", Workload = "SharePoint", SourceFileName = "report.pdf",
                ObjectId = "https://example.com/documents/report.pdf", UserId = "alex.morgan@example.com",
                ClientIP = "203.0.113.84", source_host = "FIELD-LT-042"
            }), "endpoint_data", new()));
        if (kind is InvestigationKind.URL or InvestigationKind.User)
        {
            foreach (var index in Enumerable.Range(0, 6))
                events.Add(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
                    demo = true, id = "sample-url-" + index, timewritten = end.AddMinutes(-15 - index * 12),
                    message_raw = "CEF:0|iboss|Threat Console|10.4|WEB_LOG|||" +
                        $"request=https://example.net/{(index < 3 ? "document-review" : "news")} suser={(index % 2 == 0 ? "alex.morgan@example.com" : "casey@example.com")} " +
                        $"act={(index == 2 ? "Blocked" : "Allowed")} requestMethod=GET src=192.0.2.42 dst=203.0.113.84 computerName=FIELD-LT-042 flexString2=WEB_LOG flexString2Label=LogType"
                }), "endpoint_data", new()));
            if (kind == InvestigationKind.URL) events.Add(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
                demo = true, Id = "sample-url-click", event_type = "office365_events", Operation = "TIUrlClickData", RecordType = 41,
                Workload = "ThreatIntelligence", UserId = "alex.morgan@example.com", CreationTime = end.AddMinutes(-20),
                TimeOfClick = end.AddMinutes(-20), URLClickAction = 2, URL = "https://example.net/document-review", UserIp = "192.0.2.42"
            }), "endpoint_data", new()));
        }
        return new(account, start, end, true, events.Where(e => e.Timestamp >= start && InvestigationSearch.Matches(e, account, kind, emailField))
            .Select(e => kind == InvestigationKind.URL ? UrlEvidence.Enrich(e, account) : e).OrderByDescending(e => e.Timestamp).ToArray(), [], events.Count);
    }
}
