using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class CommonLogChecks
{
    public static void Run(Action<bool, string> check)
    {
        string? Fact(SecurityEvent item, string label) => item.Facts.FirstOrDefault(f => f.Label == label)?.Value;
        JsonElement Detection(string? payload, string narrative = "Reported detection", string sourceHost = "OFFICE 365 GENERAL EVENTS") => JsonSerializer.SerializeToElement(new {
            detection_id = 123, detection_type = "Example detection", detection_sub_type = "Custom", severity = "High", status = "Awaiting Investigation",
            event_time = "2026-11-13T20:00:00Z", account_used = "alex@example.com", source_host = sourceHost,
            acknowledged = false, acknowledged_by = "Unacknowledged", information = payload is null ? narrative : narrative + "<br><br><b>Raw Message:</b> " + payload + "."
        });
        SecurityEvent Detect(string? payload, string narrative = "Reported detection") => EventNormalizer.Normalize(Detection(payload, narrative), "detections", new());
        SecurityEvent Office(object data) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", message_raw = JsonSerializer.Serialize(data) }), "endpoint_data", new());
        var riskText = """
            {'id': 'risk-1', 'riskEventType': 'anonymizedIPAddress', 'riskState': 'atRisk', 'riskLevel': 'medium', 'riskDetail': 'none',
             'userPrincipalName': 'alex@example.com', 'userDisplayName': 'Alex O\'Brien', 'activity': 'signin', 'ipAddress': '::ffff:192.0.2.10',
             'activityDateTime': '2026-11-13T19:00:00Z', 'detectedDateTime': '2026-11-13T19:05:00Z', 'source': 'IdentityProtection',
             'resourceTenantId': None, 'isDeleted': False, 'enabled': True, 'location': {'city': 'Example City', 'countryOrRegion': 'US'},
             'additionalInfo': '[{"Key":"userAgent","Value":"Browser/1.0"},{"Key":"mitreTechniques","Value":"T1090.003"}]'}
            """;
        var riskRaw = Detection(riskText);
        var risk = EventNormalizer.Normalize(riskRaw, "detections", new());
        check(risk.Provider == "Microsoft Entra ID Protection" && risk.Title == "Entra risk: Anonymous IP address" && risk.IsDetection && !risk.IsAuthentication,
            "risk detections have provider context without inventing a sign-in outcome");
        check(risk.Account == "alex@example.com" && Fact(risk, "Affected user") == "Alex O'Brien" && Fact(risk, "User agent") == "Browser/1.0" && Fact(risk, "MITRE techniques") == "T1090.003",
            "Adlumin Python-style risk literals preserve escaped names and nested JSON details");
        check(risk.SourceIps.SequenceEqual(new[] { "192.0.2.10" }) && risk.Ips.SequenceEqual(new[] { "192.0.2.10" }) && risk.Devices.Count == 0 && risk.AuthenticationIps.Count == 0,
            "risk client IP supports outside-network filtering without becoming an authentication or placeholder device");
        check(risk.Timestamp == DateTimeOffset.Parse("2026-11-13T20:00:00Z") && risk.Facts.Single(f => f.Label == "Risk activity occurred").Timestamp == DateTimeOffset.Parse("2026-11-13T19:00:00Z") &&
            Fact(risk, "Risk level") == "medium" && risk.Severity == "high", "risk assessment, Adlumin severity and activity/detection timestamps stay distinct");
        check(risk.Raw.GetRawText() == riskRaw.GetRawText() && Fact(risk, "Acknowledged") == "False", "enrichment preserves original detection evidence and explicit false values");
        var network = new AuthenticationNetworks(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "networks.json"), ["205.127.0.0/16"]);
        check(network.Assess(new InvestigationResult("alex@example.com", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow, false, [risk with { SourceIps = ["8.8.8.8"] }], [], 1)).Events[0].OutsideSourceIps.Contains("8.8.8.8"),
            "risk detections participate in outside-network filtering using the native client IP");
        foreach (var malformed in new[] {
            "{'riskEventType': __import__('os').system('echo unsafe'), 'riskState': 'atRisk'}",
            "{'riskEventType': 'x', 'riskState': 'atRisk', 'riskState': 'dismissed'}",
            "{'riskEventType': 'x', 'riskState': 'atRisk'", "{'riskEventType': 'x', 'riskState': 'atRisk'}; unexpected()",
            "{'riskEventType':'x','riskState':'atRisk','x':'bad\\q'}", "{'x':'\\uD800'}", "{\"x\":" + new string('[', 65) + "0" + new string(']', 65) + "}"
        })
        {
            var item = Detect(malformed);
            check(item.Provider == "Adlumin" && Fact(item, "Embedded evidence") is not null && !item.IsAuthentication, "unsafe or malformed embedded detection payload stays unparsed");
        }
        check(Fact(Detect("{\"x\":\"" + new string('x', 1024 * 1024) + "\"}"), "Embedded evidence") is not null,
            "oversized detection payload is bounded and falls back to the original evidence");
        var pending = Detect(null, "<b>Windows SOAR:</b> Request has been generated and is pending fulfillment by the endpoint agent.");
        check(pending.Provider == "Adlumin" && pending.Summary.Contains("pending fulfillment") && !pending.Summary.Contains("<b>") && pending.Devices.Count == 0,
            "generic detections show readable reported narrative without turning a queued SOAR request into completed remediation");
        var alert = new { id = "alert-1", title = "Password spray", status = "new", severity = "high", serviceSource = "azureAdIdentityProtection",
            detectionSource = "azureAdIdentityProtection", category = "CredentialAccess", classification = "unknown", determination = "unknown",
            mitreTechniques = new[] { "T1110.003" }, firstActivityDateTime = "2026-11-13T19:01:00Z", investigationState = "unsupportedAlertType",
            evidence = new object[] {
                new Dictionary<string, object> { ["@odata.type"] = "#microsoft.graph.security.userEvidence", ["userAccount"] = new { userPrincipalName = "alex@example.com" }, ["verdict"] = "suspicious" },
                new Dictionary<string, object> { ["@odata.type"] = "#microsoft.graph.security.ipEvidence", ["ipAddress"] = "192.0.2.10", ["verdict"] = "suspicious", ["remediationStatus"] = "none" }
            } };
        var defender = Detect(JsonSerializer.Serialize(alert));
        check(defender.Provider == "Microsoft Defender" && defender.Title == "Defender: Password spray" && Fact(defender, "MITRE techniques") == "T1110.003" &&
            defender.Facts.Any(f => f.Value.Contains("Remediation: none")), "Defender alert exposes title, technique, verdict and remediation state");
        check(defender.Account == "alex@example.com" && defender.SourceIps.Count == 0 && defender.Ips.Contains("192.0.2.10") && !defender.IsAuthentication,
            "Defender associated evidence IPs are not assumed to be login sources");
        var incident = Detect(JsonSerializer.Serialize(new { id = "incident-1", displayName = "Multiple alerts", status = "active", severity = "high",
            incidentWebUrl = "https://security.microsoft.com/incidents/1", alerts = new[] { alert, alert } }));
        check(incident.Provider == "Microsoft Defender" && Fact(incident, "Related alert count") == "2" && Fact(incident, "Alert 2: Title") == "Password spray",
            "Defender incident unwraps nested alerts and evidence");
        check(Detect("""{"alerts":[],"incidentWebUrl":"https://example.net/incident"}""").Provider == "Adlumin", "generic alert arrays do not imply Microsoft Defender");
        var rule = new { Operation = "New-InboxRule", Workload = "Exchange", CreationTime = "2026-11-13T19:10:00Z", UserId = "alex@example.com",
            ClientIP = "192.0.2.20:443", ResultStatus = "Success", Parameters = new object[] {
                new { Name = "Name", Value = "Invoices" }, new { Name = "From", Value = "billing@example.net" },
                new { Name = "MoveToFolder", Value = "Invoices" }, new { Name = "ForwardTo", Value = new[] { "archive@example.com" } },
                new { Name = "DeleteMessage", Value = false }, new { Name = "StopProcessingRules", Value = "False" }
            } };
        var inbox = Office(rule); var detectionRule = Detect(JsonSerializer.Serialize(rule));
        check(inbox.Title == "Inbox rule created: Invoices" && inbox.Summary.Contains("Matches sender: billing@example.net") && inbox.Summary.Contains("Forward to: archive@example.com") &&
            Fact(inbox, "Rule: delete message") == "False" && Fact(inbox, "Rule: stop processing other rules") == "False", "inbox-rule summary and inspector show conditions, actions and false flags");
        check(detectionRule.Provider == "Microsoft 365" && detectionRule.Title == inbox.Title && detectionRule.IsDetection &&
            Fact(detectionRule, "Adlumin detection ID") == "123" && detectionRule.SourceIps.Contains("192.0.2.20") && !inbox.IsAuthentication && inbox.BehaviorCategories.Count == 0,
            "embedded Office evidence reuses normal enrichment while retaining detection provenance and avoiding mail-send counts");
        var sentLimit = Office(new { Operation = "AlertTriggered", Workload = "SecurityComplianceCenter", Name = "Email sending limit exceeded", Severity = "Medium", Status = "Active",
            UserId = "SecurityComplianceAlerts", Data = JsonSerializer.Serialize(new { op = "EmailSendingLimitExceeded", f3u = "alex@example.com",
                rs = "InternalRecipientCountToday=15;ExternalRecipientCountToday=570;LastMessageRcptCount=1", ts = "2026-11-13T18:00:00Z" }) });
        check(sentLimit.IsDetection && sentLimit.Title.Contains("Email sending limit exceeded") && Fact(sentLimit, "External recipients today (reported)") == "570" &&
            sentLimit.Account == "SecurityComplianceAlerts" && Fact(sentLimit, "Affected account (reported)") == "alex@example.com" && sentLimit.BehaviorCategories.Count == 0,
            "email-limit alert separates the affected user from the service actor and recipient totals from sent-message events");
        check(Office(new { Operation = "AlertTriggered", Workload = "SecurityComplianceCenter", Data = "malformed" }).IsDetection, "malformed alert details preserve the alert metadata");
        var file = Office(new { Operation = "FileModifiedExtended", Workload = "OneDrive", SourceFileName = "Budget.xlsx", SourceRelativeUrl = "Documents/Finance",
            UserId = "alex@example.com", IsManagedDevice = false, Platform = "WinDesktop", ApplicationDisplayName = "OneDrive SyncEngine",
            AppAccessContext = new { ClientAppId = "app-1", RequestMethod = "POST", CorrelationId = "corr-1" }, ListItemUniqueId = "file-1",
            DeviceDisplayName = "2001:db8::2", ClientIP = "192.0.2.30" });
        check(file.Title == "File modification continued: Budget.xlsx" && file.Summary.Contains("OneDrive SyncEngine") && file.Summary.Contains("Managed device: No") &&
            Fact(file, "List item ID") == "file-1" && Fact(file, "Client correlation ID") == "corr-1" && file.BehaviorCategories.Contains("file-edited"),
            "OneDrive file activity explains application, platform, management state, file identity and folder");
        check(file.Devices.Count == 0 && file.SourceIps.SequenceEqual(new[] { "192.0.2.30" }) && Fact(file, "Device label (reported)") == "2001:db8::2",
            "IP-shaped Microsoft device labels do not become physical devices or client sources");
        DnsChecks(check, Fact);
    }

    private static void DnsChecks(Action<bool, string> check, Func<SecurityEvent, string, string?> fact)
    {
        SecurityEvent Dns(string direction, string response, string name = "(7)example(3)com(0)", string peer = "192.0.2.1", string module = "dns_log") =>
            EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { hostname = "example.com", timewritten = "2026-11-13T20:00:00Z", message_raw = JsonSerializer.Serialize(new {
                SourceModuleName = module, SourceName = "DNS-01", dst = "10.1.2.3", query_name = name,
                Message = $"11/11/2026 8:19:59 PM 11AC PACKET 0000026BF64138A0 UDP {direction} {peer} f332 {response}Q [0001 D NOERROR] 65 {name}"
            }) }), "endpoint_data", new());
        var query = Dns("Rcv", "");
        check(query.Provider == "Windows DNS" && query.Title == "DNS query: example.com" && fact(query, "Record type") == "HTTPS" && fact(query, "Response code") is null,
            "DNS query names and HTTPS record types are decoded without treating NOERROR query flags as a successful answer");
        check(query.Devices.SequenceEqual(new[] { "DNS-01" }) && query.Account is null && query.SourceIps.SequenceEqual(new[] { "192.0.2.1" }) && !query.IsAuthentication,
            "DNS queried domain is not a device or actor and received peer is the source");
        check(query.Timestamp == DateTimeOffset.Parse("2026-11-13T20:00:00Z") && fact(query, "DNS log time (zone not supplied)") == "11/11/2026 8:19:59 PM" &&
            query.Facts.Single(f => f.Label == "DNS log time (zone not supplied)").Timestamp is null,
            "DNS local debug-log time is retained without guessing a time zone or replacing the collector timestamp");
        var response = Dns("Snd", "R ");
        check(response.Title == "DNS response: example.com" && fact(response, "Response code") == "NOERROR" && response.SourceIps.SequenceEqual(new[] { "10.1.2.3" }),
            "DNS replies expose response code and retain server-to-peer direction");
        check(Dns("Rcv", "", "(99)bad(0)").Title == "DNS query: Name not parsed" && Dns("Rcv", "", peer: "127.1").SourceIps.Count == 0,
            "malformed DNS lengths and abbreviated IPs do not produce invented names or addresses");
        check(Dns("Rcv", "", module: "unrelated").Provider is null, "unrelated JSON records are not classified as DNS");
    }
}
