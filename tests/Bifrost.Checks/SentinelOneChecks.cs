using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class SentinelOneChecks
{
    public static void Run(Action<bool, string> check)
    {
        var raw = JsonSerializer.SerializeToElement(new
        {
            event_key = "sentinelone", event_type = "agents", timewritten = "2026-11-12T13:23:07+0000",
            computerName = "WORKSTATION-01", hostname = "WORKSTATION-01", username = "alex",
            lastLoggedInUserName = "alex", ubascore = "Informational", isActive = true,
            networkStatus = "connected", activeThreats = 0, infected = false,
            allowRemoteShell = true, inRemoteShellSession = false,
            mitigationMode = "protect", mitigationModeSuspicious = "detect", agentVersion = "26.1.2",
            lastActiveDate = "2026-11-12T13:22:43Z", lastIpToMgmt = "192.0.2.10", externalIp = "198.51.100.1",
            networkInterfaces = new[] { new { inet = new[] { "192.0.2.10", "not-an-ip" }, inet6 = new[] { "2001:db8::1" } } }
        });
        var agent = EventNormalizer.Normalize(raw, "endpoint_data", new());
        check(agent.Provider == "SentinelOne" && agent.IsSnapshot && !agent.IsDetection && agent.KindLabel == "Device status" &&
            agent.Title == "SentinelOne agent status: WORKSTATION-01" && agent.Severity == "informational",
            "SentinelOne agent records have meaningful titles and snapshot classification");
        check(agent.Account == "alex" && agent.AccountLabel == "Last logged-in user" && agent.Interpretation.Contains("not a new sign-in"),
            "agent account association is not described as a new login");
        check(agent.Devices.SequenceEqual(["WORKSTATION-01"]) && agent.Ips.Count == 3 && agent.Ips.Contains("2001:db8::1") && !agent.Ips.Contains("not-an-ip"),
            "SentinelOne devices and valid interface addresses join the relationship graph");
        check(agent.Facts.Single(f => f.Label == "Remote shell allowed").Value == "Yes" &&
            agent.Facts.Single(f => f.Label == "Remote shell session active").Value == "No" &&
            agent.Facts.Single(f => f.Label == "Active threats reported").Value == "0",
            "agent permissions, active sessions and reported threat counts remain separate facts");
        check(agent.Timestamp == DateTimeOffset.Parse("2026-11-12T13:23:07Z") &&
            agent.Facts.Single(f => f.Label == "Agent last seen").Value == "2026-11-12 13:22:43 UTC" &&
            agent.Facts.Single(f => f.Label == "Agent last seen").Timestamp == DateTimeOffset.Parse("2026-11-12T13:22:43Z") && agent.Raw.GetRawText() == raw.GetRawText(),
            "recorded time, last-seen time and unmodified raw evidence are preserved");
        var explicitDetection = EventNormalizer.Normalize(raw, "detections", new());
        check(explicitDetection.IsDetection && !explicitDetection.IsSnapshot,
            "explicit Adlumin detections remain detections even when they include agent metadata");

        var missing = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_key = "sentinelone", event_type = "agents", ubascore = "97", activeThreats = (int?)null }), "endpoint_data", new());
        check(missing.IsSnapshot && missing.Severity == "unknown" && !missing.Facts.Any(f => f.Label is "Active threats reported" or "Infected flag") && !missing.Summary.Contains("0 active"),
            "missing status fields and numeric risk scores never become healthy defaults or severity");
        var embedded = JsonSerializer.SerializeToElement(new
        {
            event_key = "other", adlumin_collector_version = "sentinelone", event_type = "agents", isActive = false,
            message_raw = JsonSerializer.Serialize(new { computerName = "EMBEDDED-01", isActive = true, activeThreats = 3, lastLoggedInUserName = "alex" })
        });
        var fallback = EventNormalizer.Normalize(embedded, "endpoint_data", new());
        check(fallback.Devices.Single() == "EMBEDDED-01" && fallback.Account == "alex" && fallback.Summary.Contains("Agent inactive.") &&
            fallback.Summary.Contains("3 active threats") && fallback.Severity == "unknown" && !fallback.IsDetection,
            "embedded SentinelOne JSON is a fallback while explicit outer status takes precedence");
        var malformed = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { sentinelone_data = true, event_type = "agents", message_raw = "not valid JSON" }), "endpoint_data", new());
        check(malformed.IsSnapshot && malformed.Facts.Count == 0 && malformed.Raw.GetProperty("message_raw").GetString() == "not valid JSON",
            "malformed embedded JSON preserves the original record without inventing details");

        var threat = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new
        {
            sentinelone_data = true, event_type = "threats", agentRealtimeInfo = new { agentComputerName = "THREAT-01" },
            threatInfo = new { threatName = "example.exe", classification = "Trojan", confidenceLevel = "malicious",
                analystVerdict = "undefined", incidentStatus = "unresolved", mitigationStatus = "not_mitigated",
                filePath = "C:\\Example\\example.exe", processUser = "alex", sha256 = new string('a', 64), storyline = "story-123" }
        }), "endpoint_data", new());
        check(threat.IsDetection && !threat.IsSnapshot && threat.Title == "SentinelOne threat: example.exe" &&
            threat.Severity == "unknown" && threat.AccountLabel == "Process user" && threat.Devices.Single() == "THREAT-01" &&
            threat.Facts.Single(f => f.Label == "Storyline ID").Value == "story-123" && threat.Summary.Contains("not_mitigated"),
            "SentinelOne threats expose investigation details without inferring severity or successful mitigation");
        var activity = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new
        { event_key = "sentinelone", event_type = "activities", primaryDescription = "Agent policy changed", activityType = 123,
            data = new { byUser = "analyst" }, createdAt = "2026-11-12T12:00:00Z" }), "endpoint_data", new());
        check(!activity.IsSnapshot && !activity.IsDetection && activity.Title == "SentinelOne: Agent policy changed" &&
            activity.Facts.Single(f => f.Label == "Reported actor").Value == "analyst",
            "SentinelOne activity uses the source description and retains the reported actor");
        var unrelated = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "agents", summary = "Unrelated provider" }), "endpoint_data", new());
        check(unrelated.Provider is null && !unrelated.IsSnapshot && unrelated.Facts.Count == 0,
            "generic agents records are not mistaken for SentinelOne");
    }
}
