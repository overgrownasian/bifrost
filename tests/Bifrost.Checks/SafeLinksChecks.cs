using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class SafeLinksChecks
{
    public static void Run(Action<bool, string> check)
    {
        SecurityEvent Normalize(object payload) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            event_type = "office365_events", username = "wrong-outer-user@example.com", id = "collector-id",
            source_address = "205.127.85.203", message_raw = JsonSerializer.Serialize(payload) }), "endpoint_data", new());
        string? Fact(SecurityEvent item, string label) => item.Facts.SingleOrDefault(f => f.Label == label)?.Value;
        var blocked = Normalize(new { Operation = "TIUrlClickData", Workload = "ThreatIntelligence", RecordType = 41,
            Id = "native-click-id", UserId = "alex@example.com", ResultStatus = "Failed", URLClickAction = 2,
            URL = "https://example.org/review?reference=1", UserIp = "8.8.8.8", AppName = "Mail", SourceId = "message-source-id",
            TimeOfClick = "2026-11-12T17:15:00Z", CreationTime = "2026-11-12T18:00:00Z" });
        check(blocked.BehaviorCategories.SequenceEqual(["safe-links-clicked"]) && blocked.BehaviorId == "native-click-id" &&
            blocked.Account == "alex@example.com" && blocked.AccountLabel == "Clicking account" && !blocked.IsAuthentication && !blocked.IsDetection,
            "Safe Links blocks count as recorded clicks even with a failed result, attributed only to the native clicking account");
        check(blocked.Title == "Safe Links click: Blocked — example.org" && Fact(blocked, "Clicked URL") == "https://example.org/review?reference=1" &&
            Fact(blocked, "Safe Links action") == "Blocked" && Fact(blocked, "Source message or service ID") == "message-source-id" &&
            blocked.Timestamp == DateTimeOffset.Parse("2026-11-12T17:15:00Z") && blocked.Facts.Single(f => f.Label == "Time of click").Timestamp == blocked.Timestamp,
            "Safe Links presents the reported URL, policy action and native click time rather than collection time");
        var networks = new AuthenticationNetworks(Path.Combine(Path.GetTempPath(), "bifrost-safe-links-" + Guid.NewGuid() + ".json"), ["205.127.0.0/16"]);
        var assessed = networks.Assess(new("alex", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow, false, [blocked], [], 1)).Events.Single();
        check(assessed.SourceIps.Single() == "8.8.8.8" && assessed.OutsideSourceIps.Single() == "8.8.8.8" && assessed.AuthenticationIps.Count == 0,
            "Safe Links network assessment uses the clicking user's IP, not collector or URL destination addresses");
        foreach (var (value, expected) in new[] { ("3", "Scan pending"), ("4", "Block overridden"), ("5", "Pending scan overridden"), ("BlockPageOverride", "Block overridden") })
        {
            var click = Normalize(new { Operation = "TIUrlClickData", UserId = "alex@example.com", UrlClickAction = value, Url = "https://example.org" });
            check(Fact(click, "Safe Links action") == expected && click.BehaviorCategories.Single() == "safe-links-clicked",
                "Safe Links action " + value + " remains distinct in click evidence");
        }
        var unknown = Normalize(new { Operation = "TIUrlClickData", URLClickAction = 99, URL = "javascript:alert(1)", CreationTime = "2026-11-12T18:00:00Z" });
        check(unknown.Account is null && unknown.SourceIps.Count == 0 && unknown.BehaviorId is null && Fact(unknown, "Safe Links action") == "Unrecognized action: 99" &&
            Fact(unknown, "URL host") is null && Fact(unknown, "Clicked URL") == "javascript:alert(1)" && !unknown.Summary.Contains("wrong-outer-user"),
            "unknown click actions and missing actor/IP remain unknown; URL text never becomes a fabricated host or actor");
        var typed = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", RecordType = "41", Id = "typed-click",
            UserId = "alex@example.com", Url = "https://example.org", UrlClickAction = "Blockpage" }), "endpoint_data", new());
        check(typed.BehaviorCategories.Single() == "safe-links-clicked" && typed.BehaviorId == "typed-click" && Fact(typed, "Safe Links action") == "Blocked",
            "documented ThreatIntelligenceUrl record type recognizes flattened click records without an operation name");
        var missingAction = Normalize(new { Operation = "TIUrlClickData", RecordType = 41, UserId = "alex@example.com", Url = "https://example.org", TimeOfClick = "2026-11-12T17:15:00Z" });
        check(missingAction.BehaviorCategories.Single() == "safe-links-clicked" && missingAction.Title.StartsWith("Safe Links click: Action not reported") &&
            Fact(missingAction, "Safe Links action") == "Not reported", "observed click records without an action remain counted without implying allowed or blocked navigation");
        check(new[] { "TIMailData", "UrlRewrite", "LinkClicked", "PhishSimulationClick" }.All(operation =>
            Normalize(new { Operation = operation, Workload = "ThreatIntelligence", URL = "https://example.org", UserId = "alex@example.com" }).BehaviorCategories.Count == 0),
            "mail verdicts, link rewrites and simulation operations do not inflate Safe Links click counts");
        check(blocked.Raw.GetProperty("message_raw").GetString()!.Contains("native-click-id") && blocked.Raw.GetProperty("id").GetString() == "collector-id",
            "Safe Links normalization preserves original provider and ingestion evidence");
    }
}
