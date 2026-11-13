using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class GoogleWorkspaceChecks
{
    public static void Run(Action<bool, string> check)
    {
        JsonElement Wrap(object payload) => JsonSerializer.SerializeToElement(new { event_type = "google_workspace", hostname = "example.com",
            username = "matched-target", ubascore = "Informational", timewritten = "2026-11-12T17:47:17Z",
            adlumin_date_time_processed = "2026-11-12T18:03:09Z", message_raw = JsonSerializer.Serialize(payload) });
        SecurityEvent Normalize(object payload) => EventNormalizer.Normalize(Wrap(payload), "endpoint_data", new());
        string? Fact(SecurityEvent item, string label) => item.Facts.SingleOrDefault(f => f.Label == label)?.Value;
        var raw = Wrap(new { kind = "admin#reports#activity", id = new { time = "2026-11-12T17:47:17.436Z", applicationName = "login", uniqueQualifier = "example-id" },
            actor = new { email = "alex@example.com", profileId = "actor-id" }, ipAddress = "192.0.2.10", isAgenticAction = false,
            networkInfo = new { ipAsn = new[] { 210 }, regionCode = "US", subdivisionCode = "US-UT" },
            events = new[] { new { type = "login", name = "login_success", parameters = new object[] {
                new { name = "login_type", value = "reauth" }, new { name = "login_challenge_method", multiValue = new[] { "none" } },
                new { name = "is_suspicious", boolValue = false } }, resourceIds = new[] { "user-resource" } } },
            resourceDetails = new[] { new { id = "user-resource", title = "alex@example.com", type = "USER" } } });
        var success = EventNormalizer.Normalize(raw, "endpoint_data", new());
        check(success.Provider == "Google Workspace" && success.Title == "Google reauthorization succeeded" &&
            Fact(success, "Reported outcome") == "Succeeded" && Fact(success, "Login type") == "Reauthorization (reauth)" &&
            success.Severity == "informational" && !success.IsDetection,
            "Google reauthorization has a readable title and preserves the reported successful outcome");
        check(Fact(success, "Challenge methods (reported)") == "none" && Fact(success, "Suspicious flag (Google)") == "No" &&
            Fact(success, "Agentic action (reported)") == "No" && success.Interpretation.Contains("none does not establish") &&
            success.Summary.Contains("already-authenticated"), "Google false flags and no reported challenge do not become safety or MFA-enrollment conclusions");
        check(success.Account == "alex@example.com" && success.AccountLabel == "Sign-in account" && success.Ips.Single() == "192.0.2.10" &&
            success.Devices.Count == 0 && Fact(success, "Resources in record") == "alex@example.com (USER)" && Fact(success, "Google network ASNs") == "210",
            "Google actor, resource and network context are mapped without treating the tenant domain as a device");
        check(success.Timestamp == DateTimeOffset.Parse("2026-11-12T17:47:17.436Z") &&
            success.Facts.Single(f => f.Label == "Processed by Adlumin").Timestamp == DateTimeOffset.Parse("2026-11-12T18:03:09Z") &&
            success.Raw.GetRawText() == raw.GetRawText(), "Google occurrence time keeps milliseconds and processing time supports local display with raw evidence unchanged");

        var missing = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { google_workspace = true, ubascore = "97",
            events = new[] { new { type = "login", name = "login_success", parameters = Array.Empty<object>() } } }), "endpoint_data", new());
        check(missing.Severity == "unknown" && missing.Account is null && Fact(missing, "Suspicious flag (Google)") is null &&
            Fact(missing, "Challenge methods (reported)") is null, "missing Google flags and numeric UBA scores stay unknown");
        var failed = Normalize(new { id = new { applicationName = "login" }, events = new[] { new { name = "login_failure", type = "login",
            parameters = new[] { new { name = "login_failure_type", value = "invalid_password" } } } } });
        check(failed.Title == "Google sign-in failed" && Fact(failed, "Reported outcome") == "Failed" && Fact(failed, "Failure type") == "invalid_password" && !failed.IsDetection,
            "Google login failures retain their reason without inventing a detection");
        var challenge = Normalize(new { id = new { applicationName = "login" }, events = new[] { new { name = "login_challenge", type = "login",
            parameters = new[] { new { name = "login_challenge_status", value = "Challenge Passed." } } } } });
        check(challenge.Title == "Google sign-in challenge" && Fact(challenge, "Reported outcome") == "Challenge recorded" && Fact(challenge, "Challenge result") == "Challenge Passed.",
            "a passed Google challenge is not promoted into an overall successful sign-in");

        var drive = Normalize(new { id = new { applicationName = "drive" }, actor = new { email = "editor@example.com" },
            events = new[] { new { name = "change_user_access", type = "acl_change", parameters = new object[] {
                new { name = "doc_title", value = "Budget.xlsx" }, new { name = "owner", value = "owner@example.com" },
                new { name = "target_user", value = "recipient@example.net" }, new { name = "old_value", value = "none" },
                new { name = "new_value", value = "reader" }, new { name = "visibility", value = "shared_externally" },
                new { name = "primary_event", boolValue = false } } } } });
        check(drive.Title == "Drive sharing permissions changed: Budget.xlsx" && drive.Account == "editor@example.com" &&
            Fact(drive, "File owner") == "owner@example.com" && Fact(drive, "Sharing target") == "recipient@example.net" &&
            Fact(drive, "Previous permission") == "none" && Fact(drive, "New permission") == "reader" && Fact(drive, "Primary event (reported)") == "No",
            "Drive sharing changes keep actor, owner, target and permission transition separate");
        var admin = Normalize(new { id = new { applicationName = "admin" }, actor = new { email = "admin@example.com" },
            events = new[] { new { name = "CREATE_USER", type = "USER_SETTINGS", parameters = new[] {
                new { name = "USER_EMAIL", value = "new-user@example.com" }, new { name = "NEW_VALUE", value = "not-promoted" } } } } });
        check(admin.Title == "Google Admin: Create user: new-user@example.com" && admin.Account == "admin@example.com" &&
            Fact(admin, "Affected user") == "new-user@example.com" && !admin.Facts.Any(f => f.Value.Contains("not-promoted")),
            "Google admin changes identify affected users without substituting them for actors or exposing arbitrary changed values");
        var token = Normalize(new { id = new { applicationName = "token" }, events = new[] { new { name = "authorize", parameters = new object[] {
            new { name = "app_name", value = "Example client" }, new { name = "client_id", intValue = "1234567890123456789" },
            new { name = "scope", multiValue = new[] { "scope-one", "scope-two" } }, new { name = "access_token", value = "never-promoted" } } } } });
        check(token.Title == "Google app access authorized: Example client" && Fact(token, "OAuth client ID") == "1234567890123456789" &&
            Fact(token, "OAuth scopes") == "scope-one; scope-two" && !token.Facts.Any(f => f.Value.Contains("never-promoted")),
            "OAuth audit details preserve large numeric identifiers and multiple scopes without promoting token values");

        var mixed = Normalize(new { id = new { applicationName = "login" }, events = new[] {
            new { name = "login_failure", type = "login", parameters = new[] { new { name = "is_suspicious", boolValue = true } } },
            new { name = "login_success", type = "login", parameters = new[] { new { name = "is_suspicious", boolValue = false } } } } });
        check(mixed.Title == "Google Workspace activity: 2 events" && Fact(mixed, "Reported outcome") is null &&
            Fact(mixed, "Event 1: Reported outcome") == "Failed" && Fact(mixed, "Event 2: Reported outcome") == "Succeeded" &&
            Fact(mixed, "Event 1: Suspicious flag (Google)") == "Yes" && Fact(mixed, "Event 2: Suspicious flag (Google)") == "No" && !mixed.IsDetection,
            "Google multi-event records retain separate outcomes and flags instead of collapsing to the first or last event");
        var many = Normalize(new { events = Enumerable.Range(1, 13).Select(i => new { name = "custom_event_" + i }).ToArray() });
        check(many.Title == "Google Workspace activity: 13 events" && Fact(many, "Additional events") == "1 more in the raw record" &&
            Fact(many, "Event 12: Event name") == "custom_event_12", "Google event detail rendering is bounded and explicitly identifies omitted details");
        var outer = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { google_workspace = true,
            actor = new { email = "outer@example.com" }, content = JsonSerializer.Serialize(new { actor = new { email = "embedded@example.com" },
                ipAddress = "2001:db8::1", id = new { applicationName = "drive" }, events = new[] { new { name = "download" } } }) }), "detections", new());
        check(outer.Account == "outer@example.com" && outer.Title == "Drive file downloaded" && outer.Ips.Single() == "2001:db8::1" && outer.IsDetection,
            "outer Google fields take precedence while embedded content supplies missing fields and explicit detections remain detections");
        var malformed = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "google_workspace", message_raw = "not JSON", action = "custom_event", ipAddress = "invalid" }), "endpoint_data", new());
        check(malformed.Provider == "Google Workspace" && malformed.Title == "Google Workspace: Custom event" && malformed.Ips.Count == 0 &&
            malformed.Raw.GetProperty("message_raw").GetString() == "not JSON", "malformed Google embedded JSON uses a safe labeled fallback and preserves the record");
        var native = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { kind = "admin#reports#activity", actor = new { email = "alex@example.com" },
            id = new { applicationName = "login" }, events = new[] { new { name = "login_success" } } }), "endpoint_data", new());
        var unrelated = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { events = new[] { new { name = "login_success" } } }), "endpoint_data", new());
        check(native.Provider == "Google Workspace" && native.Title == "Google sign-in succeeded" && unrelated.Provider is null,
            "native Google Reports records are recognized while generic event arrays are not misclassified");
    }
}
