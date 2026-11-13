using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class Microsoft365Checks
{
    public static void Run(Action<bool, string> check)
    {
        SecurityEvent Normalize(object payload, string parser = "azure_auditlogs_signins") => EventNormalizer.Normalize(
            JsonSerializer.SerializeToElement(new { event_type = "office365_events", parser, username = "target@example.com",
                timewritten = "2026-11-12T12:30:00Z", message_raw = JsonSerializer.Serialize(payload) }), "endpoint_data", new());
        string? Fact(SecurityEvent item, string label) => item.Facts.SingleOrDefault(f => f.Label == label)?.Value;
        var success = Normalize(new
        {
            createdDateTime = "2026-11-12T12:00:00Z", appDisplayName = "Helpdesk SSO", resourceDisplayName = "Microsoft Graph",
            userPrincipalName = "alex@example.com", ipAddress = "192.0.2.10", isInteractive = true,
            clientAppUsed = "Browser", conditionalAccessStatus = "success", authenticationRequirement = "singleFactorAuthentication",
            authenticationMethodsUsed = Array.Empty<string>(), riskLevelDuringSignIn = "none",
            status = new { errorCode = 0, failureReason = "Other.", additionalDetails = "MFA requirement satisfied by claim in the token" },
            deviceDetail = new { displayName = "WS-01", browser = "Chrome 157.0.0", operatingSystem = "Windows10",
                isManaged = false, isCompliant = false, trustType = "Hybrid Azure AD joined" },
            appliedConditionalAccessPolicies = new[] {
                new { displayName = "Session policy", result = "success", authenticationStrengthResult = "notApplied" },
                new { displayName = "MFA policy", result = "notApplied", authenticationStrengthResult = "satisfied" } }
        });
        check(success.Provider == "Microsoft 365" && success.Title == "Sign-in succeeded: Helpdesk SSO" &&
            Fact(success, "Sign-in result") == "Succeeded" && Fact(success, "Failure reason") is null,
            "Microsoft sign-in error code zero wins over placeholder failure reason");
        check(Fact(success, "Authentication requirement") == "singleFactorAuthentication" &&
            Fact(success, "Authentication details") == "MFA requirement satisfied by claim in the token" &&
            Fact(success, "Authentication methods listed") == "Not listed in this record" && success.Interpretation.Contains("earlier authentication"),
            "MFA claim evidence is separate from authentication requirement and empty method lists");
        check(Fact(success, "Applied policies") == "Session policy: success" && Fact(success, "Policies not applied or disabled") == "1",
            "a satisfied authentication strength does not make a not-applied policy enforced");
        check(success.Account == "alex@example.com" && success.AccountLabel == "Sign-in account" &&
            success.Devices.Single() == "WS-01" && success.Ips.Single() == "192.0.2.10" &&
            Fact(success, "Device managed (reported)") == "No" && Fact(success, "Device compliant (reported)") == "No" &&
            success.Severity == "unknown" && !success.IsDetection,
            "Microsoft sign-in device and IP evidence is mapped without deriving severity from device flags");
        check(success.Timestamp == DateTimeOffset.Parse("2026-11-12T12:00:00Z") &&
            success.Raw.GetProperty("timewritten").GetString() == "2026-11-12T12:30:00Z" &&
            JsonDocument.Parse(success.Raw.GetProperty("message_raw").GetString()!).RootElement.GetProperty("status").GetProperty("failureReason").GetString() == "Other.",
            "native occurrence time drives the timeline while original JSON is preserved");

        var failure = Normalize(new { appDisplayName = "Portal", status = new { errorCode = 53003, failureReason = "Blocked by Conditional Access" } });
        check(failure.Title == "Sign-in unsuccessful: Portal" && Fact(failure, "Error code") == "53003" &&
            Fact(failure, "Failure reason") == "Blocked by Conditional Access" && !failure.IsDetection,
            "failed Microsoft sign-ins retain the failure code and reason without inventing a detection");
        var pending = Normalize(new { appDisplayName = "", appId = "", ipAddress = "", resourceId = "adfs",
            status = new { errorCode = 70016, failureReason = "OAuth 2.0 device flow error. Authorization is pending. Continue polling.",
                additionalDetails = "This is not an indication that anything went wrong." },
            authenticationDetails = new[] { new { authenticationMethod = "Mobile app notification", succeeded = false } } });
        check(pending.Title == "Sign-in authorization pending" && Fact(pending, "Sign-in result") == "Authorization pending" &&
            Fact(pending, "Error code") == "70016" && Fact(pending, "Failure reason") is null &&
            Fact(pending, "Status detail")!.Contains("Authorization is pending") && !pending.IsDetection,
            "70016 remains an intermediate authorization state even when an authentication step has not succeeded");
        check(Fact(pending, "Application") == "Not reported" && Fact(pending, "Application ID") is null &&
            Fact(pending, "Resource ID") == "adfs" && pending.Ips.Count == 0 &&
            pending.Summary.Contains("final outcome is not established") && pending.Raw.GetProperty("message_raw").GetString()!.Contains("70016"),
            "pending sign-in preserves source evidence without inventing an application, IP or successful completion");
        var badPassword = Normalize(new { appDisplayName = "Portal", status = new { errorCode = 50126, failureReason = "Invalid username or password" } });
        var wrongApplication = Normalize(new { status = new { errorCode = 700016, failureReason = "Application not found" } });
        check(badPassword.Title == "Sign-in unsuccessful: Portal" && Fact(badPassword, "Failure reason") == "Invalid username or password" &&
            wrongApplication.Title == "Sign-in unsuccessful", "pending-code handling does not hide bad passwords or the distinct 700016 application error");
        var missing = Normalize(new { appDisplayName = "Portal", conditionalAccessStatus = "success", deviceDetail = new { isManaged = (bool?)null } });
        check(missing.Title == "Sign-in result unknown: Portal" && Fact(missing, "Device managed (reported)") is null &&
            Fact(missing, "Sign-in result") == "Not reported", "policy success and missing device flags do not invent sign-in success or device state");

        var directory = Normalize(new
        {
            activityDisplayName = "Add member to group", activityDateTime = "2026-11-12T11:00:00Z", result = "success",
            initiatedBy = new { user = new { userPrincipalName = "admin@example.com", ipAddress = "198.51.100.2" } },
            targetResources = new[] { new { userPrincipalName = "target@example.com", type = "User",
                modifiedProperties = new[] { new { displayName = "GroupMembership", newValue = "not-promoted-to-facts" } } } }
        }, "azure_auditlogs_directoryaudits");
        check(directory.Account == "admin@example.com" && directory.Title.Contains("target@example.com") &&
            directory.AccountLabel == "Initiating user or application" && Fact(directory, "Changed properties") == "GroupMembership" &&
            !directory.Facts.Any(f => f.Value.Contains("not-promoted-to-facts")) && directory.Ips.Single() == "198.51.100.2",
            "directory audit distinguishes initiating actor from affected targets and exposes changed property names");
        var noActor = Normalize(new { activityDisplayName = "Update user", targetResources = Array.Empty<object>() }, "azure_auditlogs_directoryaudits");
        check(noActor.Account is null && noActor.Summary.Contains("Initiator not reported"), "directory audit never substitutes an outer matched account for a missing actor");
        var appActor = Normalize(new { activityDisplayName = "Update application", initiatedBy = new { app = new { displayName = "Provisioning service" } } }, "azure_auditlogs_directoryaudits");
        check(appActor.Account == "Provisioning service", "directory operations can be initiated by an application");

        var file = Normalize(new { Operation = "FileSyncUploadedFull", Workload = "OneDrive", UserId = "author@example.com",
            CreationTime = "2026-11-12T10:00:00Z", SourceFileName = "Budget.xlsx", ObjectId = "https://example.com/documents/Budget.xlsx",
            ResultStatus = "Succeeded", ClientIP = "192.0.2.20:443" }, "office365");
        check(file.Title == "File synced to cloud: Budget.xlsx" && file.Account == "author@example.com" &&
            file.Ips.Single() == "192.0.2.20" && Fact(file, "Resource") == "https://example.com/documents/Budget.xlsx" &&
            file.Timestamp == DateTimeOffset.Parse("2026-11-12T10:00:00Z"), "Microsoft 365 file audits identify operation, actor, file, resource, client IP and occurrence time");
        var mail = Normalize(new { Operation = "MailItemsAccessed", Workload = "Exchange", UserId = "delegate@example.com", MailboxOwnerUPN = "owner@example.com", ExternalAccess = false, LogonType = 2 }, "office365");
        check(mail.Account == "delegate@example.com" && Fact(mail, "Mailbox owner") == "owner@example.com" &&
            Fact(mail, "External access") == "No" && Fact(mail, "Logon type") == "2", "Exchange audits distinguish the actor from the mailbox owner and preserve false flags");
        var auditLogin = Normalize(new { Operation = "UserLoginFailed", ResultStatus = "Succeeded", ClientIP = "not-an-ip" }, "office365");
        check(auditLogin.Title == "User sign-in failure recorded" && auditLogin.Ips.Count == 0 && auditLogin.Account is null &&
            auditLogin.Interpretation.Contains("does not by itself establish a successful authentication"),
            "unified audit operation result is not treated as authentication success");

        var emailThreat = Normalize(new { Operation = "TIMailData", Workload = "ThreatIntelligence", UserId = "ThreatIntel",
            Verdict = "Phish", Subject = "Example subject", DeliveryAction = "Delivered", LatestDeliveryLocation = "Inbox",
            MessageTime = "2026-11-12T00:15:00Z", adlumin_date_time_processed = "2026-11-12T01:00:00+00:00",
            Recipients = new[] { "target@example.com" }, P2Sender = "sender@example.net", SenderIp = "198.51.100.3",
            ThreatsAndDetectionTech = new[] { "Phish: [Impersonation domain]" }, hostname = "Office 365 General Events" }, "office365");
        check(emailThreat.IsDetection && emailThreat.Title == "Email threat assessment: Phish" && emailThreat.Severity == "unknown" &&
            emailThreat.Summary.Contains("Delivery: Delivered") && Fact(emailThreat, "Latest recorded delivery location") == "Inbox" &&
            Fact(emailThreat, "Recipients") == "target@example.com" && emailThreat.AccountLabel == "Reporting service" &&
            emailThreat.Devices.Count == 0 && emailThreat.Ips.Single() == "198.51.100.3",
            "Defender mail verdicts, delivery, recipients and reporting service remain distinct and collector names are not devices");
        check(emailThreat.Facts.Single(f => f.Label == "Message time").Timestamp == DateTimeOffset.Parse("2026-11-12T00:15:00Z") &&
            emailThreat.Facts.Single(f => f.Label == "Processed by Adlumin").Timestamp == DateTimeOffset.Parse("2026-11-12T01:00:00Z") &&
            emailThreat.Facts.Single(f => f.Label == "Subject").Timestamp is null,
            "provider date facts carry explicit instants for local display without parsing arbitrary text");
        var unknownVerdict = Normalize(new { Operation = "TIMailData", Workload = "ThreatIntelligence" }, "office365");
        check(!unknownVerdict.IsDetection && unknownVerdict.Severity == "unknown", "missing email verdict never creates a threat detection");

        var malformed = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new Dictionary<string, object>
        { ["0365_data"] = true, ["message_raw"] = "not JSON", ["ubascore"] = "Informational" }), "detections", new());
        check(malformed.Provider == "Microsoft 365" && malformed.Severity == "informational" && malformed.IsDetection &&
            malformed.Summary != "not JSON", "observed numeric-prefix Office 365 marker works and malformed payload retains explicit detections");
        var oversized = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", message_raw = new string('x', 1024 * 1024 + 1) }), "endpoint_data", new());
        check(oversized.Provider == "Microsoft 365" && oversized.Facts.Count == 0, "oversized embedded payload is bounded and safely falls back");
        var unrelated = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { appDisplayName = "Unrelated", status = new { errorCode = 0 } }), "endpoint_data", new());
        check(unrelated.Provider is null, "generic records with status fields are not mistaken for Microsoft 365");

        var native = new { id = "microsoft-sign-in-id", userPrincipalName = "alex@example.com", createdDateTime = "2026-11-12T12:00:00Z", status = new { errorCode = 0 } };
        var viaAdlumin = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            id = "adlumin-ingestion-id", parser = "azure_auditlogs_signins", message_raw = JsonSerializer.Serialize(native)
        }), "endpoint_data", new());
        var viaGraph = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(native), "microsoft_graph", new());
        check(viaAdlumin.SignInId == native.id && viaGraph.SignInId == native.id && viaAdlumin.Account == viaGraph.Account &&
            Fact(viaAdlumin, "Microsoft sign-in ID") == native.id && viaAdlumin.Raw.GetProperty("id").GetString() == "adlumin-ingestion-id",
            "Graph and Adlumin expose the same native sign-in ID without confusing ingestion IDs or changing evidence");
        var flattened = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { id = "flattened-id", parser = "azure_auditlogs_signins", userPrincipalName = "alex@example.com", createdDateTime = native.createdDateTime, status = native.status }), "endpoint_data", new());
        var directoryIdentity = Normalize(new { id = "directory-id", activityDisplayName = "Update user" }, "azure_auditlogs_directoryaudits");
        check(flattened.SignInId == "flattened-id" && directoryIdentity.SignInId is null && unknownVerdict.SignInId is null && pending.SignInId is null,
            "only sign-in event identifiers participate in matching; missing IDs, mail and directory audit IDs remain separate");
        var ingestionOnly = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            id = "ingestion-only", parser = "azure_auditlogs_signins", message_raw = JsonSerializer.Serialize(new {
                userPrincipalName = "alex@example.com", createdDateTime = native.createdDateTime, status = native.status
            }) }), "endpoint_data", new());
        check(ingestionOnly.SignInId is null, "an Adlumin ingestion ID never substitutes for a missing native sign-in ID");
    }
}
