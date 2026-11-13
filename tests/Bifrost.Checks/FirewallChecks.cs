using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class FirewallChecks
{
    public static void Run(Action<bool, string> check)
    {
        string Cef(string fields, string signature = "end", string type = "TRAFFIC", string vendor = "Palo Alto Networks") =>
            "<190>Nov 12 10:00:00 FW-01 CEF:0|" + vendor + "|PAN-OS|11.2|" + signature + "|" + type + "|1|" + fields;
        JsonElement Wrap(string cef) => JsonSerializer.SerializeToElement(new { timewritten = "2026-11-12T17:00:00Z",
            firewall_data = true, parser = "cef_generic", message_raw = cef, action = "Reset", protocol = "http", severity = 6,
            severity_name = "info", ubascore = "0", hostname = "FW-01", adlumin_date_time_processed = "2026-11-12T17:00:12Z" });
        SecurityEvent Normalize(string cef) => EventNormalizer.Normalize(Wrap(cef), "firewall", new());
        string? Fact(SecurityEvent item, string label) => item.Facts.SingleOrDefault(f => f.Label == label)?.Value;
        var original = Wrap(Cef(@"src=10.1.2.3 dst=198.51.100.9 spt=52123 dpt=443 proto=tcp act=allow app=web-browsing suser=EXAMPLE\\alex duser= cs1Label=Rule cs1=Staff Web Access cs4Label=Source Zone cs4=Internal cs5Label=Destination Zone cs5=External sourceTranslatedAddress=203.0.113.10 sourceTranslatedPort=61234 destinationTranslatedAddress=198.51.100.9 destinationTranslatedPort=443 dvchost=FW-01 cn1Label=SessionID cn1=123456 cn3Label=Elapsed time in seconds cn3=0 flexNumber1Label=Total bytes flexNumber1=6000 out=2000 in=4000 reason=tcp-rst-from-client"));
        var allowed = EventNormalizer.Normalize(original, "firewall", new());
        check(allowed.Provider == "Palo Alto Networks" && allowed.Title == "Firewall allowed: web-browsing" &&
            Fact(allowed, "Firewall action (original)") == "allow" && Fact(allowed, "Adlumin action") == "Reset" &&
            Fact(allowed, "Protocol") == "TCP" && Fact(allowed, "Adlumin protocol") == "http",
            "firewall CEF action and protocol override conflicting Adlumin labels while preserving both");
        check(allowed.Summary.Contains("10.1.2.3:52123 → 198.51.100.9:443") && allowed.Summary.Contains("Internal → External") &&
            allowed.Summary.Contains("Rule: Staff Web Access") && Fact(allowed, "Session end reason") == "tcp-rst-from-client",
            "firewall timeline explains route, application, policy, zones and session end reason");
        check(Fact(allowed, "Translated source IP") == "203.0.113.10" && Fact(allowed, "Translated source port") == "61234" &&
            allowed.Ips.Count == 3 && InvestigationSearch.Matches(allowed, "203.0.113.10", InvestigationKind.IP),
            "NAT addresses join IP enrichment and exact IP investigation without duplicates");
        check(allowed.Account == @"EXAMPLE\alex" && allowed.AccountLabel == "Source user (reported)" &&
            Fact(allowed, "Destination user") is null && Fact(allowed, "Firewall") == "FW-01" && allowed.Devices.Count == 0 &&
            !allowed.IsAuthentication && allowed.AuthenticationIps.Count == 0,
            "firewall user attribution is separate from authentication and the reporting firewall is not a client device");
        check(Fact(allowed, "Duration (seconds)") == "0" && Fact(allowed, "Total bytes") == "6000" &&
            Fact(allowed, "Bytes sent") == "2000" && Fact(allowed, "Bytes received") == "4000" && allowed.Severity == "informational" &&
            Fact(allowed, "CEF severity (reported)") == "1" && Fact(allowed, "Adlumin UBA score") == "0" && !allowed.IsDetection,
            "firewall counters retain zero values and numeric CEF or UBA scores do not create severity or detections");
        check(allowed.Raw.GetRawText() == original.GetRawText() && allowed.Timestamp == DateTimeOffset.Parse("2026-11-12T17:00:00Z") &&
            allowed.Facts.Single(f => f.Label == "Processed by Adlumin").Timestamp == DateTimeOffset.Parse("2026-11-12T17:00:12Z"),
            "firewall original evidence and occurrence time are unchanged while processing time supports local display");
        var dropped = Normalize(Cef("src=192.0.2.1 dst=10.0.0.1 spt=33333 dpt=445 proto=tcp act=drop cs1Label=Rule cs1=interzone-default sourceTranslatedAddress=0.0.0.0 sourceTranslatedPort=0 destinationTranslatedAddress=:: reason=policy-deny", "drop"));
        check(dropped.Title == "Firewall dropped: TCP / 445" && Fact(dropped, "Rule") == "interzone-default" &&
            Fact(dropped, "Translated source IP") is null && Fact(dropped, "Translated source port") is null && dropped.Ips.Count == 2,
            "dropped traffic names its policy and skips unspecified NAT placeholders");
        var alert = Normalize(Cef("src=10.0.0.1 dst=198.51.100.2 act=alert proto=tcp spt=1234 dpt=443 app=ssl cat=vulnerability PanOSThreatCategory=info-leak", "TLS extension detection(93031)", "THREAT", "Palo Alto\nNetworks"));
        check(alert.Provider == "Palo Alto Networks" && alert.Title == "Firewall alert: TLS extension detection(93031)" &&
            Fact(alert, "Threat category") == "info-leak" && alert.Interpretation.Contains("without blocking") && !alert.IsDetection,
            "Palo Alto threat signatures and multiline vendor names map without treating an alert as a block or compromise");
        var flood = Normalize(Cef("act=allow", "Flood detected(1)", "THREAT"));
        check(flood.Title == "Firewall alert: Flood detected(1)" && flood.Interpretation.Contains("flood detection alert"),
            "Palo Alto threat allow is not confused with an allowed traffic session");
        var explicitDetection = EventNormalizer.Normalize(Wrap(Cef("act=reset-both", "Test threat(1)", "THREAT")), "detections", new());
        check(explicitDetection.IsDetection && explicitDetection.Title == "Firewall reset: Test threat(1)", "explicit Adlumin detection classification survives firewall enrichment");
        var escaped = Normalize(Cef(@"act=deny cs1Label=Rule cs1=Rule with spaces and a\=b \\ folder request=https://example.test/a?x\=1&y\=2 suser=EXAMPLE\\alex", @"name\|with pipe", "THREAT"));
        check(Fact(escaped, "Rule") == @"Rule with spaces and a=b \ folder" && Fact(escaped, "URL / filename") == "https://example.test/a?x=1&y=2" &&
            Fact(escaped, "Threat / content signature") == "name|with pipe", "CEF escaped pipes, equals, backslashes and spaced values parse correctly");
        var malformed = Normalize("CEF:0|broken|header");
        var duplicates = Normalize(Cef("act=allow act=deny src=10.0.0.1"));
        var oversized = Normalize(Cef("act=allow msg=" + new string('x', 1024 * 1024)));
        check(new[] { malformed, duplicates, oversized }.All(e => Fact(e, "CEF enrichment") is not null &&
            Fact(e, "Firewall action (original)") is null && Fact(e, "Reported action") == "Reset"),
            "malformed, duplicate and oversized CEF safely fall back to structured fields with an explicit note");
        var ipv6 = Normalize(Cef("src=2001:db8::1 dst=2001:db8::2 spt=123 dpt=53 act=allow proto=17 cs1Label=Unrelated cs1=not-a-rule cn3Label=Unrelated cn3=99 out=-1 in=oops"));
        check(ipv6.Summary.Contains("[2001:db8::1]:123 → [2001:db8::2]:53") && Fact(ipv6, "Protocol") == "UDP (17)" &&
            Fact(ipv6, "Rule") is null && Fact(ipv6, "Duration (seconds)") is null && Fact(ipv6, "Bytes sent") is null && Fact(ipv6, "Bytes received") is null,
            "IPv6 endpoints remain unambiguous and custom slots require matching labels with valid counters");
        var invalid = Normalize(Cef("src=invalid dst=0.0.0.0 spt=-1 dpt=65536 act=new-action"));
        check(invalid.Ips.Count == 0 && Fact(invalid, "Source port") is null && Fact(invalid, "Destination port") is null &&
            invalid.Title.StartsWith("Firewall activity") && Fact(invalid, "Firewall action (original)") == "new-action",
            "invalid endpoints and unknown actions do not become invented connection outcomes");
        var ambiguous = Normalize(Cef("src=12 dst=010.1.2.3 sourceTranslatedAddress=fe80::1%1 act=allow"));
        check(ambiguous.Ips.Count == 0, "firewall enrichment rejects shorthand, octal-looking and scoped addresses");
        var structured = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { action = "Deny", protocol = "udp", source_address = "192.0.2.10",
            destination_address = "198.51.100.20", source_port = 10000, destination_port = 53, source_username = "alex", destination_username = "service",
            source_hostname = "CLIENT-01", rule_name = "DNS policy", severity = 97, ubascore = "97" }), "firewall", new());
        check(structured.Provider == "Firewall" && structured.Title == "Firewall denied: UDP / 53" && structured.Account == "alex" &&
            Fact(structured, "Destination user") == "service" && structured.Devices.Single() == "CLIENT-01" && structured.Severity == "unknown",
            "structured firewall records enrich without CEF and without treating destination user or numeric risk as source attribution");
        var unrelated = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { message_raw = "CEF:0|Other Vendor|Identity|1|1|Login|5|act=allow", action = "allow" }), "endpoint_data", new());
        var native = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { message_raw = Cef("act=deny") }), "endpoint_data", new());
        check(unrelated.Provider is null && native.Provider == "Palo Alto Networks", "firewall enrichment recognizes native PAN-OS CEF without claiming unrelated providers");
        var missing = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { firewall_data = true, message_raw = "not CEF" }), "firewall", new());
        check(missing.Title == "Firewall activity" && missing.Account is null && missing.Severity == "unknown" && missing.Ips.Count == 0 &&
            !missing.IsDetection && !missing.IsAuthentication, "missing firewall facts remain unknown without deriving users, risk or authentication");
    }
}
