using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class MicrosoftSecurityChecks
{
    public static void Run(Action<bool, string> check)
    {
        JsonElement Wrap(string payload, string parser, string? action = null) => JsonSerializer.SerializeToElement(new {
            parser, action, event_type = "office365_events", message_raw = payload, timewritten = "2026-11-13T22:36:00Z", username_email = "alex@example.com"
        });
        SecurityEvent Normalize(string payload, string parser = "azure_office365", string? action = null) => EventNormalizer.Normalize(Wrap(payload, parser, action), "endpoint_data", new());
        string? Fact(SecurityEvent item, string label) => item.Facts.FirstOrDefault(f => f.Label == label)?.Value;
        var alert = """
            {"id":"alert-1","title":"A potentially malicious URL click was detected","status":"inProgress","severity":"high",
             "serviceSource":"microsoftDefenderForOffice365","investigationState":"pendingApproval","createdDateTime":"2026-11-13T22:34:51Z",
             "evidence":[{"@odata.type":"#microsoft.graph.security.userEvidence","userAccount":{"userPrincipalName":"alex@example.com"}},
               {"@odata.type":"#microsoft.graph.security.analyzedMessageEvidence","subject":"Review request","p2Sender":{"emailAddress":"sender@example.net","displayName":"Casey Sender"},
                "recipientEmailAddress":"alex@example.com","networkMessageId":"11111111-2222-3333-4444-555555555555","internetMessageId":"<review@example.net>",
                "senderIp":"192.0.2.20","deliveryAction":"delivered","deliveryLocation":"inbox","verdict":"noThreatsFound","remediationStatus":"pendingApproval","urls":["https://example.net/document"]},
               {"@odata.type":"#microsoft.graph.security.urlEvidence","url":"https://example.net/review","verdict":"malicious","remediationStatus":"remediated"}]}
            """;
        var raw = Wrap(alert, "azure_windef_alerts");
        var defender = EventNormalizer.Normalize(raw, "endpoint_data", new());
        check(defender.Provider == "Microsoft Defender" && defender.IsDetection && defender.Severity == "high" && defender.Title.Contains("malicious URL click") &&
            defender.Timestamp == DateTimeOffset.Parse("2026-11-13T22:34:51Z"), "endpoint Defender security alerts receive native enrichment and appear as detections");
        check(defender.Summary.Contains("Email: Review request") && defender.Summary.Contains("From: sender@example.net") && Fact(defender, "Evidence 2: Email delivery action") == "delivered" &&
            Fact(defender, "Evidence 3: URL") == "https://example.net/review", "Defender mail and URL evidence explain the associated message and delivery separately");
        check(Fact(defender, "Investigation state") == "pendingApproval" && Fact(defender, "Evidence 2")!.Contains("Verdict: noThreatsFound") &&
            Fact(defender, "Evidence 3")!.Contains("Verdict: malicious") && Fact(defender, "Evidence 2")!.Contains("Remediation: pendingApproval"),
            "Defender message verdict, URL verdict and pending remediation retain their own evidence roles");
        check(defender.Ips.Contains("192.0.2.20") && defender.SourceIps.Count == 0 && defender.BehaviorCategories.Count == 0 && !defender.IsAuthentication &&
            defender.Raw.GetRawText() == raw.GetRawText(), "mail relay IP is evidence, not a login source, and an alert adds no duplicate click count");
        var targets = EmailMessages.SearchTargets(defender);
        check(targets.Contains(new("Subject", "Review request")) && targets.Contains(new("Sender", "sender@example.net")) && targets.Contains(new("Recipient", "alex@example.com")),
            "a Defender alert with one related message offers the existing email-investigation action");
        check(InvestigationSearch.Matches(defender, "casey sender", InvestigationKind.Email, EmailSearchField.SenderDisplayName) &&
            targets.Contains(new("SenderDisplayName", "Casey Sender")) && Fact(defender, "Evidence 2: Sender display name") == "Casey Sender",
            "Adlumin Defender alerts preserve nested sender names for email discovery and navigation");
        check(EmailSummaryBuilder.Build([defender]).Links.Single().Url == "https://example.net/document",
            "nested message URLs survive normalization without promoting separate alert URL evidence into message links");
        var incident = Normalize("{\"id\":\"incident-1\",\"displayName\":\"URL click incident\",\"incidentWebUrl\":\"https://security.microsoft.com/incidents/1\",\"alerts\":[" + alert + "]}", "azure_windef_incidents");
        check(incident.Provider == "Microsoft Defender" && incident.IsDetection && Fact(incident, "Related alert count") == "1" && incident.RelatedEmail is not null,
            "endpoint Defender incidents expose nested alert and mail evidence");
        var incidentEmail = EmailMessages.Read(incident);
        check(EmailMessages.DirectTarget(incident) == new EmailSearchTarget("NetworkMessageId", "11111111-2222-3333-4444-555555555555") &&
            incidentEmail.Subject == "Review request" && incidentEmail.Senders.Contains("sender@example.net") && incidentEmail.Recipients.Contains("alex@example.com") &&
            incidentEmail.InternetId == "<review@example.net>",
            "Defender URL-click incidents open their nested email by message ID with subject, sender and recipient preserved");
        var multi = Normalize(alert.Replace("\"evidence\":[", "\"evidence\":[{\"@odata.type\":\"#microsoft.graph.security.analyzedMessageEvidence\",\"subject\":\"Different message\"},"), "azure_windef_alerts");
        check(multi.RelatedEmail is null, "multiple message evidence entries are not collapsed into a guessed single email");
        check(!InvestigationSearch.Matches(multi, "Casey Sender", InvestigationKind.Email, EmailSearchField.SenderDisplayName),
            "multiple nested messages do not attach one sender name to an unrelated message");
        check(Normalize("{\"evidence\":[", "azure_windef_alerts").Facts.Any(f => f.Label == "Embedded evidence"), "incomplete native Defender payload retains an explicit evidence notice");

        var data = JsonSerializer.Serialize(new { AlertDisplayName = "A potentially malicious URL click was detected", Severity = "High", Status = "New",
            ProviderAlertId = "alert-1", Operation = "MaliciousUrlClick", Entities = new object[] {
                new { Type = "mailMessage", Recipient = "alex@example.com", NetworkMessageId = "11111111-2222-3333-4444-555555555555", SenderIP = "192.0.2.20",
                    SourceEntityType = "MaliciousUrl", SourceEntityId = "https://example.net/review", ReceivedDate = "2026-11-13T21:55:29Z" },
                new { Type = "ip", Address = "192.0.2.20" }
            } });
        var air = JsonSerializer.Serialize(new { InvestigationId = "investigation-1", InvestigationName = "URL verdict changed", InvestigationType = "UrlVerdictChangeInvestigation",
            Status = "Pending Action", StartTimeUtc = "2026-11-13T22:34:48", EndTimeUtc = "0001-01-01T00:00:00", LastUpdateTimeUtc = "2026-11-13T22:35:00",
            Data = data, Actions = new[] { JsonSerializer.Serialize(new { ActionType = "EmailRemediation", Status = "Pending", ExecutionCount = 0 }) },
            Operation = "AirInvestigationData", Workload = "AirInvestigation", UserId = "AirInvestigation", CreationTime = "2026-11-13T22:35:00" });
        var investigation = Normalize(air);
        check(investigation.Title == "Security investigation: Pending Action" && investigation.IsDetection && investigation.Account == "alex@example.com" &&
            Fact(investigation, "Reporting service") == "AirInvestigation" && Fact(investigation, "Action 1: Status") == "Pending" && Fact(investigation, "Action 1: Execution count") == "0",
            "automated investigations show affected recipient and pending action without claiming completed remediation");
        check(Fact(investigation, "Investigation ended") is null && investigation.Facts.Single(f => f.Label == "Investigation started").Timestamp == DateTimeOffset.Parse("2026-11-13T22:34:48Z") &&
            investigation.BehaviorCategories.Count == 0 && investigation.SourceIps.Count == 0, "AIR sentinel end dates stay absent and lifecycle records do not count as clicks");
        var truncated = air[..air.IndexOf("\"Actions\":", StringComparison.Ordinal)] + "\"Actions\":[\"unfinished";
        var partial = Normalize(truncated, action: "AirInvestigationData");
        check(partial.Title == "Security investigation: Pending Action" && partial.Account == "alex@example.com" && partial.Summary.Contains("Source record incomplete") &&
            Fact(partial, "Action entries supplied") == "Not available in the supplied record" && Fact(partial, "Source record completeness") is not null && partial.Facts.All(f => !f.Label.StartsWith("Action 1:")),
            "truncated AIR records retain complete metadata and nested alert data while discarding the incomplete actions array");
        check(partial.Raw.GetProperty("message_raw").GetString() == truncated && EmailMessages.SearchTargets(partial).Contains(new("Recipient", "alex@example.com")),
            "recovered security records preserve truncated originals and offer a recipient email pivot");
        check(Normalize(truncated, action: "unrelated").Provider != "Microsoft 365 Security", "partial recovery is restricted to the known AIR log type");
        var entity = Normalize(JsonSerializer.Serialize(new { Operation = "AlertEntityGenerated", Workload = "SecurityComplianceCenter", UserId = "SecurityComplianceAlerts",
            Name = "A potentially malicious URL click was detected", EntityType = "MaliciousUrl", Severity = "High", Status = "Investigating", ResultStatus = "Succeeded",
            Data = JsonSerializer.Serialize(new { lon = "MaliciousUrlClick", trc = "alex@example.com", ot = "Allowed", od = "URL identified as potentially malicious at a later time.",
                sip = "192.0.2.20", at = "2026-11-13T22:32:27Z" }) }));
        check(entity.IsDetection && entity.Summary.Contains("Reported outcome: Allowed") && entity.Summary.Contains("at a later time") && Fact(entity, "Reporting service") == "SecurityComplianceAlerts" &&
            entity.Account == "alex@example.com" && !entity.IsAuthentication && entity.SourceIps.Count == 0 && entity.BehaviorCategories.Count == 0,
            "security alert entity explains initially allowed clicks and later verdict changes without inventing a successful login or another click");
        var direct = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", Operation = "AlertEntityGenerated",
            Name = "Native alert", Severity = "High" }), "endpoint_data", new());
        check(direct.Provider == "Microsoft 365 Security" && direct.IsDetection && direct.Title == "Security alert: Native alert",
            "security enrichment supports direct provider fields as well as embedded records");
    }
}
