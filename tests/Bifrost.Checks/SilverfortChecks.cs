using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class SilverfortChecks
{
    public static void Run(Action<bool, string> check)
    {
        var data = new {
            id = "incident-1", kind = "ImpossibleTravel", status = "Open", severity = 3, authCount = 1,
            startTime = "2026-11-13T19:50:39Z", endTime = "2026-11-13T20:23:50Z",
            sources = Array.Empty<object>(), destinations = new[] { new { type = "resource", identifierType = "guid", identifier = "resource-1", displayName = "focus" } },
            users = new[] { new { displayName = "Alex Morgan", upn = "alex@example.com", samAccountName = "alex", domainName = "example.com" } },
            summary = "Impossible travel detected for **alex@example.com**, who authenticated from **Canada (38.96.254.210)** following recent logins from **Canada (38.96.254.210)** and **United States (2607:fb91:3f11:597:951e:415f:8cd9:aaf1)**.",
            mainEntities = new[] { new { path = @"Students\alex", risk_level = 3 } }
        };
        var payload = JsonSerializer.Serialize(new { eventId = "event-1", eventTime = "2026-11-13T20:37:38.984Z", eventType = "com.silverfort.risk.newIncident", data });
        string Cef(string value, string vendor = "Silverfort", string eventName = "NewIncident") =>
            "<134>Nov 13 20:37:38 sf-tower CEF:0|" + vendor + "|Admin Console|6.1.4.52|" + eventName + "|" + eventName + "|2|rt=\"11/13/2026 20:37:38.984\" server_name=\"Adlumin Forwarder\" msg=" + value + " syslog_id=6060";
        JsonElement Wrap(string message) => JsonSerializer.SerializeToElement(new { message_raw = message, cef_device_vendor = "Silverfort", cef_signature_id = "NewIncident",
            cef_severity = "2", severity_name = "info", ubascore = "Informational", hostname = "sf-tower", log_source_address = "10.245.12.102", forwarder_app_ip = "10.245.12.2",
            timewritten = "2026-11-13T20:38:07Z", adlumin_date_time_processed = "2026-11-13T20:38:36.219086Z" });
        SecurityEvent Normalize(string value) => EventNormalizer.Normalize(Wrap(Cef(value)), "endpoint_data", new());
        string? Fact(SecurityEvent item, string label) => item.Facts.SingleOrDefault(f => f.Label == label)?.Value;
        var raw = Wrap(Cef("\"\"" + payload + "\"\""));
        var item = EventNormalizer.Normalize(raw, "endpoint_data", new());
        check(item.Provider == "Silverfort" && item.Title == "Silverfort: Impossible travel" && item.IsDetection && !item.IsAuthentication && item.AuthenticationIps.Count == 0,
            "Silverfort new incidents become detections, not individual authentication attempts");
        check(item.Account == "alex@example.com" && item.AccountLabel == "Affected account" && Fact(item, "Affected users") == "Alex Morgan" &&
            Fact(item, "Destination resources") == "focus" && Fact(item, "Incident status") == "Open" && item.Summary.Contains("Resource: focus") && !item.Summary.Contains("**"),
            "Silverfort timeline and inspector explain the affected account, resource and incident status");
        check(item.Ips.Count == 2 && item.Ips.Contains("38.96.254.210") && item.Ips.Contains("2607:fb91:3f11:597:951e:415f:8cd9:aaf1") &&
            InvestigationSearch.Matches(item, "2607:fb91:3f11:597:951e:415f:8cd9:aaf1", InvestigationKind.IP),
            "Silverfort summary IPs are deduplicated and support enrichment and IPv6 investigation pivots");
        check(item.Devices.Count == 0 && item.SourceIps.Count == 0 && Fact(item, "Reporting host IP") == "10.245.12.102" &&
            Fact(item, "Forwarder IP") == "10.245.12.2" && !item.Ips.Contains("10.245.12.102") && item.Interpretation.Contains("historical addresses"),
            "Silverfort collector addresses and resources are not client devices or login sources, and summary IP provenance is explicit");
        check(item.Severity == "unknown" && Fact(item, "Silverfort severity (reported)") == "3" && Fact(item, "CEF severity (reported)") == "2" &&
            Fact(item, "Adlumin severity (reported)") == "info", "Silverfort numeric incident severity is preserved without guessing a scale or using syslog severity");
        check(item.Timestamp == DateTimeOffset.Parse("2026-11-13T20:37:38.984Z") && item.Facts.Single(f => f.Label == "Incident window start").Timestamp ==
            DateTimeOffset.Parse("2026-11-13T19:50:39Z") && item.Facts.Single(f => f.Label == "Incident window end").Timestamp == DateTimeOffset.Parse("2026-11-13T20:23:50Z") &&
            Fact(item, "Authentications reported by Silverfort") == "1" && item.Raw.GetRawText() == raw.GetRawText(),
            "Silverfort occurrence time, localizable incident window and reported authentication count preserve original evidence");
        foreach (var value in new[] { payload, "\"" + payload + "\"", JsonSerializer.Serialize(payload) })
            check(Normalize(value).Account == item.Account, "Silverfort reads unquoted, quoted and JSON-escaped message wrappers");
        var tricky = JsonSerializer.Serialize(new { kind = "ImpossibleTravel", summary = "Text } msg=ignore x=y path C:\\Users\\alex, quoted \"{test}\" (38.96.254.210)", users = data.users });
        check(Fact(Normalize("\"\"" + tricky + "\"\""), "Incident summary") == "Text } msg=ignore x=y path C:\\Users\\alex, quoted \"{test}\" (38.96.254.210)",
            "Silverfort legacy incident payload preserves braces, equals, quotes and backslashes inside JSON strings");
        foreach (var value in new[] { "\"\"" + payload[..^4], "\"\"" + payload + "\"", payload + " msg=" + payload, "{\"kind\":bad}", new string('x', 1024 * 1024 + 1) })
        {
            var invalid = Normalize(value);
            check(invalid.Provider == "Silverfort" && invalid.IsDetection && invalid.Account is null && invalid.Ips.Count == 0 && Fact(invalid, "Incident enrichment") is not null,
                "Silverfort malformed, partial, duplicate or oversized payload retains raw evidence without inventing incident facts");
        }
        var other = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { message_raw = Cef(payload, "Other vendor") }), "endpoint_data", new());
        var differentEvent = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { message_raw = Cef(tricky, eventName: "Authentication") }), "endpoint_data", new());
        check(other.Provider is null && differentEvent.Provider == "Silverfort" && !differentEvent.IsDetection && differentEvent.IsAuthentication,
            "Silverfort does not claim other vendors or classify an authentication as an incident");
        var extensionOnly = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { cef_device_vendor = "Silverfort", cef_signature_id = "NewIncident", cef_extesion = "msg=\"\"" + payload + "\"\"" }), "endpoint_data", new());
        check(extensionOnly.Account == item.Account && extensionOnly.Ips.Count == 2, "Silverfort accepts Adlumin's misspelled CEF extension field without message_raw");
        var multi = Normalize(JsonSerializer.Serialize(new { kind = "OtherIncident", severity = "High", authCount = 0, sources = new[] { new { ipAddress = "38.96.254.210" } },
            users = new[] { new { upn = "alex@example.com" }, new { upn = "casey@example.com" } }, summary = "Resource (1.1.1.1)" }));
        check(multi.Account is null && multi.Summary.StartsWith("2 affected accounts") && multi.SourceIps.SequenceEqual(new[] { "38.96.254.210" }) &&
            multi.Ips.Count == 1 && multi.Severity == "high" && Fact(multi, "Authentications reported by Silverfort") == "0",
            "Silverfort preserves multiple affected users without arbitrary attribution and limits narrative IP parsing to impossible travel");
        var invalidIps = Normalize(JsonSerializer.Serialize(new { kind = "ImpossibleTravel", summary = "(123) (010.1.2.3) (0.0.0.0) (::) (1.2.3.999) (fe80::1%1)" }));
        check(invalidIps.Ips.Count == 0, "Silverfort rejects shorthand, octal-looking, unspecified, invalid and scoped narrative addresses");

        SecurityEvent Flat(string type, string fields) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            message_raw = "CEF:0|Silverfort|Admin Console|6.1|" + type + "|" + type + "|2|" + fields,
            timewritten = "2026-11-13T14:00:06Z", log_source_address = "10.0.0.10", hostname = "collector", ubascore = "Informational"
        }), "endpoint_data", new());
        const string request = "rt=\"1794578400813\" serviceAccount=\"sync@example.com\" src=\"192.168.153.103\" shost=\"SYNC-01\" dhost=\"DC-01\" destinationServiceName=\"ldap\" app=\"Kerberos\" " +
            "cs1Label=SilverfortReqRisk cs1=\"Medium\" cs2Label=SilverfortReqResult cs2=\"Denied\" cs3Label=SilverfortPolicyAction cs3=\"Deny\" " +
            "cs4Label=SilverfortPolicyId cs4=\"915\" cs5Label=SilverfortMfaResponse cs5=\"n/a\" cs7Label=SilverfortReqRiskIndicators cs7=\"Password-based,Suspected_service_account,\" " +
            "cs8Label=SilverfortPolicyName cs8=\"Service Account Policy\" request_id=\"request-1\" mode=\"Protecting\"";
        var service = Flat("ServiceAccount", request);
        check(service.Title == "Silverfort: Service-account authentication: Denied" && service.Account == "sync@example.com" && service.IsAuthentication && !service.IsDetection &&
            service.Summary.Contains("SYNC-01 → DC-01") && Fact(service, "Protocol / application") == "Kerberos" && Fact(service, "Destination service") == "ldap",
            "Silverfort service-account requests explain account, hosts, protocol, service and explicit request outcome");
        check(Fact(service, "Policy") == "Service Account Policy" && Fact(service, "Policy action") == "Deny" && Fact(service, "Mode") == "Protecting" &&
            Fact(service, "MFA response") is null && Fact(service, "Request risk") == "Medium" && Fact(service, "Request ID") == "request-1" &&
            service.Timestamp == DateTimeOffset.FromUnixTimeMilliseconds(1794578400813), "Silverfort preserves policy context, risk and millisecond occurrence time without inventing MFA");
        check(service.AuthenticationIps.SequenceEqual(new[] { "192.168.153.103" }) && service.Devices.Count == 2 && !service.Ips.Contains("10.0.0.10"),
            "Silverfort authentication sources support network filtering and collector addresses do not become client evidence");
        var observed = Flat("Authentication", "suser=alex@example.com src=1.1.1.1 cs3Label=SilverfortPolicyAction cs3=Deny mode=Monitoring");
        check(observed.Title == "Silverfort: Authentication" && observed.IsAuthentication && Fact(observed, "Request result") is null &&
            Fact(observed, "Policy action") == "Deny", "Silverfort deny policy in monitoring mode does not invent a denied request outcome");
        var mfa = Flat("MFA", "suser=alex@example.com cs2Label=SilverfortReqResult cs2=Allowed cs5Label=SilverfortMfaResponse cs5=\"Timed Out\" cs6Label=SilverfortMfaResponseTime cs6=30");
        check(mfa.Title == "Silverfort: MFA response: Timed Out" && !mfa.IsAuthentication && !mfa.IsDetection && Fact(mfa, "Request result") == "Allowed" &&
            Fact(mfa, "MFA response time (reported)") == "30", "Silverfort MFA outcome is distinct from request outcome and does not double count authentication attempts");
        var riskChange = Flat("EntityRiskLevel", "rt= server_name=\"Collector\" entity_name=\"Morgan, Alex\" new_risk_level=\"critical\" previous_risk_level=\"high\" risk_indicators= syslog_id=6070");
        check(riskChange.Title == "Silverfort: Risk level changed: high → critical" && riskChange.Summary == "Morgan, Alex" && riskChange.Account is null &&
            !riskChange.IsDetection && !riskChange.IsAuthentication && riskChange.Devices.Count == 0,
            "Silverfort risk changes preserve old and new levels without assuming entity type, incident or sign-in");
        var audit = Flat("Audit", "server_name=\"Collector\" suser= msg=\"\"A connector credential expires soon. key=value within message.\"\" syslog_id:\"6131\"");
        check(audit.Title == "Silverfort: System audit" && audit.Summary == "A connector credential expires soon. key=value within message." && audit.Account is null &&
            !audit.IsAuthentication && Fact(audit, "CEF enrichment") is null, "Silverfort audit double quotes and colon syslog metadata preserve full messages containing key=value text");
        var daily = Flat("DailyInsights", "msg=\"Authentication count: 42\"");
        check(daily.IsSnapshot && !daily.IsAuthentication && daily.Summary == "Authentication count: 42", "Silverfort aggregate insights are snapshots rather than 42 invented authentication events");
        var escaped = Flat("Authentication", "suser=\"EXAMPLE\\\\alex\" cs8Label=SilverfortPolicyName cs8=\"Policy with a\\=b and \\\"quotes\\\"\" msg=\"\" src=1.1.1.1");
        check(escaped.Account == @"EXAMPLE\alex" && Fact(escaped, "Policy") == "Policy with a=b and \"quotes\"" && escaped.SourceIps.Single() == "1.1.1.1",
            "Silverfort CEF handles escaped paths, equals, quotes and empty quoted fields");
        foreach (var fields in new[] { "suser=alex suser=casey", "suser=\"unfinished", new string('x', 1048577) })
        {
            var bad = Flat("Authentication", fields);
            check(bad.Provider is null || bad.Account is null && Fact(bad, "CEF enrichment") is not null,
                "Silverfort invalid CEF fails safely without partial account attribution");
        }
        var wrongLabel = Flat("Authentication", "cs2Label=SomethingElse cs2=Allowed cs5Label=Unrelated cs5=Blocked");
        check(wrongLabel.Title == "Silverfort: Authentication" && Fact(wrongLabel, "Request result") is null && Fact(wrongLabel, "MFA response") is null,
            "Silverfort custom CEF slots require verified labels before assigning authentication or MFA outcomes");
        foreach (var kind in new[] { "UserBruteForce", "SuspiciousDeniedMfa", "MfaRequestGeneration", "MaliciousIp", "Kerberoasting", "LateralMovement" })
        {
            var incident = Normalize(JsonSerializer.Serialize(new { kind, users = data.users, summary = "Provider incident narrative", status = "Open" }));
            check(incident.IsDetection && !incident.IsAuthentication && incident.Account == "alex@example.com" && Fact(incident, "Incident status") == "Open",
                "Silverfort " + kind + " uses the shared incident envelope without inventing an individual sign-in");
        }
    }
}
