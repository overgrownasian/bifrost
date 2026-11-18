using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class AuthenticationDetailChecks
{
    public static void Run(Action<bool, string> check)
    {
        SecurityEvent Normalize(object payload, string source = "endpoint_data") => EventNormalizer.Normalize(
            source == "microsoft_graph" ? JsonSerializer.SerializeToElement(payload) : JsonSerializer.SerializeToElement(new {
                event_type = "office365_events", parser = "azure_auditlogs_signins", severity = "medium",
                message_raw = JsonSerializer.Serialize(payload)
            }), source, new());
        string? Fact(SecurityEvent item, string label) => item.Facts.SingleOrDefault(f => f.Label == label)?.Value;
        var blocked = new {
            appDisplayName = "Office 365", userPrincipalName = "alex@example.com", conditionalAccessStatus = "failure",
            status = new { errorCode = 53003, failureReason = "Blocked by Conditional Access" },
            authenticationDetails = new[] { new { authenticationMethod = "Password", authenticationMethodDetail = "Password Hash Sync",
                succeeded = false, authenticationStepResultDetail = "Incorrect password", authenticationStepRequirement = "Primary authentication",
                authenticationStepDateTime = "2026-11-16T12:00:00Z" } }
        };
        foreach (var source in new[] { "endpoint_data", "microsoft_graph" })
        {
            var item = Normalize(blocked, source);
            check(item.Summary.StartsWith("Authentication: Password: Failed — Incorrect password.") &&
                item.Summary.Contains("Blocked by Conditional Access") && Fact(item, "Sign-in result") == "Unsuccessful",
                source + " shows the password failure alongside the overall Conditional Access block");
            check(Fact(item, "Authentication step 1") == "Password (Password Hash Sync): Failed — Incorrect password; Primary authentication" &&
                item.Facts.Single(f => f.Label == "Step 1 time").Timestamp == DateTimeOffset.Parse("2026-11-16T12:00:00Z") &&
                !item.IsDetection && item.Severity == (source == "endpoint_data" ? "medium" : "unknown"),
                source + " retains step details and timestamp without changing source severity or creating a detection");
        }
        var passwordAccepted = Normalize(new {
            status = new { errorCode = 53003, failureReason = "Blocked by Conditional Access" },
            authenticationDetails = new[] { new { authenticationMethod = "Password", succeeded = true, authenticationStepResultDetail = "Correct password" } }
        });
        check(passwordAccepted.Summary.Contains("Password: Succeeded — Correct password") &&
            passwordAccepted.Title == "Sign-in unsuccessful" && Fact(passwordAccepted, "Sign-in result") == "Unsuccessful",
            "a successful password step does not override the blocked sign-in outcome");
        var token = Normalize(new {
            status = new { errorCode = 0 }, authenticationDetails = new[] { new {
                authenticationMethod = "Previously satisfied", succeeded = true, authenticationStepResultDetail = "MFA requirement satisfied by claim in the token" } }
        });
        check(token.Summary.Contains("Previously satisfied: Succeeded — MFA requirement satisfied by claim in the token") &&
            !token.Summary.Contains("Password") && token.Interpretation.Contains("earlier authentication"),
            "token-satisfied MFA is displayed without inventing a password or new MFA prompt");
        var retry = Normalize(new { status = new { errorCode = 0 }, authenticationDetails = new[] {
            new { authenticationMethod = "Password", succeeded = false, authenticationStepResultDetail = "Incorrect password" },
            new { authenticationMethod = "Password", succeeded = true, authenticationStepResultDetail = "Correct password" },
            new { authenticationMethod = "Authenticator App", succeeded = true, authenticationStepResultDetail = "MFA completed" }
        } });
        check(retry.Title == "Sign-in succeeded" && retry.Summary.Contains("Incorrect password") && retry.Summary.Contains("Correct password") &&
            retry.Summary.Contains("Authenticator App: Succeeded") && Fact(retry, "Authentication step 2")!.Contains("Correct password"),
            "a successful sign-in retains failed and successful authentication steps without collapsing retries");
        var lateFailure = Normalize(new { status = new { errorCode = 53003 }, authenticationDetails = new[] {
            new { authenticationMethod = "Previously satisfied", succeeded = true },
            new { authenticationMethod = "Previously satisfied", succeeded = true },
            new { authenticationMethod = "Previously satisfied", succeeded = true },
            new { authenticationMethod = "Password", succeeded = false }
        } });
        check(lateFailure.Summary.StartsWith("Authentication: Password: Failed;") && lateFailure.Summary.Contains("1 more authentication steps") &&
            Fact(lateFailure, "Authentication step 4") == "Password: Failed",
            "compact timeline prioritizes failed steps while inspector retains the original sequence");
        var unknown = Normalize(new { status = new { errorCode = 0 }, authenticationDetails = new object[] {
            null!, "malformed", new { authenticationMethod = "FIDO2", succeeded = "false" } } });
        check(unknown.Summary.StartsWith("Authentication: FIDO2: Result not reported.") && unknown.Facts.Count(f => f.Label.StartsWith("Authentication step ")) == 1,
            "malformed or missing step outcome is unknown rather than inferred from the overall sign-in");
        var methods = Normalize(new { status = new { errorCode = 0 }, authenticationDetails = "malformed", authenticationMethodsUsed = new object[] { "Password", "SMS", 16 } });
        check(Fact(methods, "Authentication") == "Password; SMS" && methods.Summary.StartsWith("Authentication: Password; SMS."),
            "method-list fallback is displayed without fabricated step results");
        var missing = Normalize(new { status = new { errorCode = 53003 }, authenticationMethodsUsed = Array.Empty<string>() });
        check(Fact(missing, "Authentication") == "Method not reported" && !missing.Summary.Contains("Password"),
            "a policy block without authentication evidence does not imply password validation");
        var audit = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new {
            event_type = "office365_events", Operation = "UserLoginFailed", RecordType = 15, UserId = "alex@example.com",
            ErrorNumber = "53003", LogonError = "InvalidUserNameOrPassword",
            ExtendedProperties = new[] { new { Name = "UserAuthenticationMethod", Value = "16" } }
        }), "endpoint_data", new());
        check(audit.Summary.Contains("Conditional Access prevented token issuance") && audit.Summary.Contains("Logon error: InvalidUserNameOrPassword") &&
            Fact(audit, "Authentication") == "Method not reported (reported code 16)" &&
            audit.Raw.GetProperty("LogonError").GetString() == "InvalidUserNameOrPassword",
            "audit preserves a distinct credential error and unmapped method code alongside the policy block");
    }
}
