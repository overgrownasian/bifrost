using System.Globalization;
using System.Net;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class GoogleWorkspaceNormalizer
{
    public static SecurityEvent Apply(SecurityEvent item, JsonElement record)
    {
        if (!string.Equals(EventNormalizer.First(record, ["event_type"]), "google_workspace", StringComparison.OrdinalIgnoreCase) &&
            EventNormalizer.Field(record, "google_workspace").ValueKind != JsonValueKind.True &&
            EventNormalizer.First(record, ["kind"]) != "admin#reports#activity") return item;
        using var embedded = EventNormalizer.ReadEmbedded(record);
        JsonElement Value(params string[] paths)
        {
            foreach (var root in new[] { record, embedded?.RootElement ?? default })
                foreach (var path in paths)
                {
                    var value = EventNormalizer.Field(root, path);
                    if (value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) continue;
                    if (value.ValueKind == JsonValueKind.String && string.IsNullOrWhiteSpace(value.GetString())) continue;
                    return value;
                }
            return default;
        }
        string? Text(params string[] paths) => Value(paths) is var value && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        var facts = new List<EvidenceFact>();
        void Fact(string label, string? value) { if (!string.IsNullOrWhiteSpace(value)) facts.Add(new(label, value)); }
        var application = Text("id.applicationName");
        var service = application switch { "login" => "Google sign-in", "drive" => "Google Drive", "admin" => "Google Admin", "token" => "Google OAuth", _ => "Google Workspace" };
        var actor = Text("actor.email");
        var eventsValue = Value("events");
        var events = eventsValue.ValueKind == JsonValueKind.Array ? eventsValue.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object).ToArray() : [];
        var title = "Google Workspace: " + Humanize(Text("action") ?? "audit_record");
        var summary = "Google Workspace audit record. Inspect the original record for details not mapped here.";
        var interpretation = "Google Workspace activity forwarded by Adlumin. The reported actor and affected resources can be different accounts. A text match does not establish that the investigated account performed the action.";
        Fact("Service", service);
        if (events.Length > 1) Fact("Events in this record", events.Length.ToString(CultureInfo.InvariantCulture));
        for (var index = 0; index < Math.Min(events.Length, 12); index++)
        {
            var current = events[index];
            var name = EventNormalizer.First(current, ["name"]) ?? "unknown_event";
            var type = EventNormalizer.First(current, ["type"]);
            var prefix = events.Length > 1 ? $"Event {index + 1}: " : "";
            void EventFact(string label, string? value) => Fact(prefix + label, value);
            string? Param(string key) => ParameterText(current, key);
            var loginType = Param("login_type");
            var eventTitle = ActionTitle(application, name, loginType);
            var target = Param("doc_title") ?? (application == "drive" ? Param("doc_id") : application == "admin" ? Param("USER_EMAIL") ?? Param("GROUP_EMAIL") :
                application == "token" ? Param("app_name") : null);
            if (target is not null) eventTitle += ": " + target;
            EventFact("Event name", name); EventFact("Event type", type);
            var login = application == "login" || type == "login";
            if (login)
            {
                EventFact("Reported outcome", name switch { "login_success" => "Succeeded", "login_failure" => "Failed",
                    "login_challenge" => "Challenge recorded", "login_verification" => "Verification recorded", "logout" => "Signed out", _ => null });
                EventFact("Login type", LoginType(loginType));
                EventFact("Challenge methods (reported)", Param("login_challenge_method"));
                EventFact("Challenge result", Param("login_challenge_status"));
                EventFact("Failure type", Param("login_failure_type"));
                EventFact("Suspicious flag (Google)", Bool(Parameter(current, "is_suspicious")));
                EventFact("Second factor (reported)", Bool(Parameter(current, "is_second_factor")));
                EventFact("Affected account", Param("affected_email_address"));
            }
            foreach (var (key, label) in new[] {
                ("doc_title", "File title"), ("doc_id", "File ID"), ("doc_type", "File type"), ("owner", "File owner"),
                ("visibility", "Visibility"), ("visibility_change", "Visibility change"), ("target_user", "Sharing target"),
                ("USER_EMAIL", "Affected user"), ("GROUP_EMAIL", "Affected group"), ("SETTING_NAME", "Setting name"),
                ("app_name", "Application"), ("client_id", "OAuth client ID"), ("scope", "OAuth scopes"),
                ("api_name", "API name"), ("method_name", "API method") }) EventFact(label, Param(key));
            if (application == "drive" && name is "change_user_access" or "change_user_access_hierarchy_reconciled")
            {
                EventFact("Previous permission", Param("old_value")); EventFact("New permission", Param("new_value"));
            }
            EventFact("Primary event (reported)", Bool(Parameter(current, "primary_event")));
            EventFact("Reported result", Param("event_result"));
            EventFact("Resource IDs", ScalarList(EventNormalizer.Field(current, "resourceIds")));
            if (events.Length == 1)
            {
                title = eventTitle;
                if (login)
                {
                    summary = string.Join(". ", new[] { loginType == "reauth" ? "Reauthorization of an already-authenticated account" :
                        loginType is null ? null : "Login type: " + LoginType(loginType),
                        Bool(Parameter(current, "is_suspicious")) is { } suspicious ? "Google suspicious flag: " + suspicious : null,
                        Param("login_challenge_method") is { } challenge ? "Challenge methods: " + challenge : null }.Where(v => v is not null));
                    interpretation = "Google reports the outcome of this event. Reauthorization means an already-authenticated user had to reauthorize. Challenge methods describe this event; none does not establish that 2-Step Verification is disabled. The suspicious flag is not a safety verdict.";
                }
                else
                    summary = string.Join(". ", new[] { actor is null ? "Actor not reported" : "Actor: " + actor,
                        Param("owner") is { } owner ? "File owner: " + owner : null,
                        Param("visibility") is { } visibility ? "Visibility: " + visibility : null,
                        Param("target_user") is { } sharingTarget ? "Sharing target: " + sharingTarget : null }.Where(v => v is not null));
                if (summary.Length == 0) summary = "Google reported " + name + ". Inspect the event details for context.";
            }
        }
        if (events.Length > 1)
        {
            title = $"Google Workspace activity: {events.Length} events";
            summary = string.Join("; ", events.Take(3).Select(e => ActionTitle(application, EventNormalizer.First(e, ["name"]) ?? "unknown_event", ParameterText(e, "login_type")) +
                ((ParameterText(e, "doc_title") ?? ParameterText(e, "doc_id")) is { } document ? ": " + document : ""))) +
                (events.Length > 3 ? $"; {events.Length - 3} more events" : "");
            interpretation = "This Google Reports activity contains multiple events. Each numbered event has its own outcome and parameters; there is no combined sign-in result. The original record retains every event.";
        }
        if (events.Length > 12) Fact("Additional events", $"{events.Length - 12} more in the raw record");
        var resources = Value("resourceDetails");
        if (resources.ValueKind == JsonValueKind.Array)
            Fact("Resources in record", Join(resources.EnumerateArray().Select(resource =>
            {
                var label = EventNormalizer.First(resource, ["title", "id"]);
                var type = EventNormalizer.First(resource, ["type"]);
                return label is null ? null : label + (type is null ? "" : " (" + type + ")");
            })));
        Fact("Reports application", application); Fact("Actor profile ID", Text("actor.profileId")); Fact("Actor type", Text("actor.callerType"));
        Fact("Agentic action (reported)", Bool(Value("isAgenticAction")));
        Fact("Google network ASNs", ScalarList(Value("networkInfo.ipAsn")));
        Fact("Google network country", Text("networkInfo.regionCode")); Fact("Google network region", Text("networkInfo.subdivisionCode"));
        Fact("Google activity ID", Text("id.uniqueQualifier"));
        if (DateTimeOffset.TryParse(Text("adlumin_date_time_processed", "adlumin_parsed_time"), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var collected))
            facts.Add(new("Processed by Adlumin", collected.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture), collected));
        var timestamp = DateTimeOffset.TryParse(Text("id.time"), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var occurred) ? occurred : item.Timestamp;
        var ips = item.Ips.ToList();
        foreach (var path in new[] { "ipAddress", "source_ip_address" })
            if (Text(path) is { } address && IPAddress.TryParse(address, out var ip)) ips.Add(ip.ToString());
        var severity = item.Severity;
        var reportedSeverity = Text("ubascore")?.ToLowerInvariant();
        if (severity == "unknown" && reportedSeverity is "critical" or "high" or "medium" or "low" or "informational") severity = reportedSeverity;
        var isAuthentication = events.Any(e => EventNormalizer.First(e, ["name"]) is "login_success" or "login_failure" or "login_challenge" or "login_verification") ||
            events.Length == 0 && Text("action") is "login_success" or "login_failure" or "login_challenge" or "login_verification";
        var sourceIps = EventNormalizer.SourceAddress(Text("ipAddress") ?? Text("source_ip_address"));
        var behavior = application == "drive" ? events.Select(BehaviorCategory).OfType<string>().Distinct().ToArray() : [];
        var qualifier = ScalarList(Value("id.uniqueQualifier"));
        return item with { Provider = "Google Workspace", IsAuthentication = isAuthentication,
            BehaviorCategories = behavior,
            BehaviorId = (behavior.Length == 0 && !isAuthentication) || qualifier is null ? null : JsonSerializer.Serialize(new[] { Text("id.customerId"), application, Text("id.time"), qualifier }),
            SourceIps = sourceIps,
            Title = title, Summary = summary, Timestamp = timestamp,
            Account = actor, AccountLabel = application == "login" ? "Sign-in account" : "Reported actor", Facts = facts,
            Interpretation = interpretation, Severity = severity, Ips = ips.Concat(sourceIps).Distinct(StringComparer.OrdinalIgnoreCase).ToArray() };
    }

    private static string? BehaviorCategory(JsonElement current)
    {
        if (Parameter(current, "primary_event").ValueKind == JsonValueKind.False) return null;
        var name = EventNormalizer.First(current, ["name"]);
        if (name == "change_user_access" && ParameterText(current, "old_value") == "none" &&
            ParameterText(current, "new_value") is "can_comment" or "can_edit" or "can_respond" or "can_view" or "can_view_published" or "organizer" or "owner") return "sharing";
        if (name == "change_document_visibility" && ParameterText(current, "visibility_change") == "external") return "sharing";
        if (ParameterText(current, "doc_type") is "folder" or "shared_drive") return null;
        if (name is "view" or "preview")
        {
            var result = ParameterText(current, "event_result")?.Trim().ToLowerInvariant();
            return string.IsNullOrEmpty(result) || result is "success" or "succeeded" or "true" or "0" ? "file-opened" : null;
        }
        return name switch
        {
            "delete" or "trash" => "file-deleted", "download" => "file-downloaded",
            "upload" => "file-uploaded", "edit" => "file-edited", _ => null
        };
    }

    private static JsonElement Parameter(JsonElement current, string name)
    {
        var parameters = EventNormalizer.Field(current, "parameters");
        if (parameters.ValueKind != JsonValueKind.Array) return default;
        foreach (var parameter in parameters.EnumerateArray())
            if (string.Equals(EventNormalizer.First(parameter, ["name"]), name, StringComparison.OrdinalIgnoreCase))
                foreach (var key in new[] { "value", "boolValue", "intValue", "multiValue", "multiIntValue" })
                {
                    var value = EventNormalizer.Field(parameter, key);
                    if (value.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)) return value;
                }
        return default;
    }
    private static string? ParameterText(JsonElement current, string name) => ScalarList(Parameter(current, name));
    private static string? Bool(JsonElement value) => value.ValueKind switch { JsonValueKind.True => "Yes", JsonValueKind.False => "No", _ => null };
    private static string? ScalarList(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString(), JsonValueKind.Number => value.GetRawText(),
        JsonValueKind.True => "Yes", JsonValueKind.False => "No",
        JsonValueKind.Array => Join(value.EnumerateArray().Where(v => v.ValueKind is JsonValueKind.String or JsonValueKind.Number).Select(ScalarList)),
        _ => null
    };
    private static string? Join(IEnumerable<string?> values)
    {
        var list = values.Where(v => !string.IsNullOrWhiteSpace(v)).ToArray();
        return list.Length == 0 ? null : string.Join("; ", list.Take(12)) + (list.Length > 12 ? $"; {list.Length - 12} more in raw record" : "");
    }
    private static string? LoginType(string? type) => type switch
    { "reauth" => "Reauthorization (reauth)", "google_password" => "Google password", "saml" => "SAML", "exchange" => "Credential exchange", _ => type };
    private static string Humanize(string value)
    {
        var text = value.Replace('_', ' ').ToLowerInvariant();
        return text.Length == 0 ? "Audit record" : char.ToUpperInvariant(text[0]) + text[1..];
    }
    private static string ActionTitle(string? application, string name, string? loginType) => (application, name) switch
    {
        (_, "login_success") => loginType == "reauth" ? "Google reauthorization succeeded" : "Google sign-in succeeded",
        (_, "login_failure") => loginType == "reauth" ? "Google reauthorization failed" : "Google sign-in failed",
        (_, "login_challenge") => "Google sign-in challenge", (_, "login_verification") => "Google sign-in verification",
        (_, "logout") => "Google sign-out",
        ("drive", "view") => "Drive file viewed", ("drive", "preview") => "Drive file previewed", ("drive", "edit") => "Drive file edited", ("drive", "download") => "Drive file downloaded",
        ("drive", "create") => "Drive file created", ("drive", "upload") => "Drive file uploaded", ("drive", "delete") => "Drive file deleted",
        ("drive", "trash") => "Drive file trashed", ("drive", "untrash") => "Drive file restored", ("drive", "rename") => "Drive file renamed",
        ("drive", "move") => "Drive file moved", ("drive", "copy") => "Drive file copied", ("drive", "print") => "Drive file printed",
        ("drive", "change_user_access") => "Drive sharing permissions changed", ("drive", "change_document_visibility") => "Drive visibility changed",
        ("token", "authorize") => "Google app access authorized", ("token", "revoke") => "Google app access revoked",
        _ => (application == "admin" ? "Google Admin: " : "Google Workspace: ") + Humanize(name)
    };
}
