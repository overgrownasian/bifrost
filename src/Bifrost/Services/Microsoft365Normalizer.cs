using System.Globalization;
using System.Net;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class Microsoft365Normalizer
{
    public static SecurityEvent Apply(SecurityEvent item, JsonElement record, string? bifrostApplicationId = null)
    {
        var parser = EventNormalizer.First(record, ["parser"]);
        if (item.Source != "microsoft_graph" && !string.Equals(EventNormalizer.First(record, ["event_type"]), "office365_events", StringComparison.OrdinalIgnoreCase) &&
            EventNormalizer.Field(record, "0365_data").ValueKind != JsonValueKind.True &&
            EventNormalizer.Field(record, "o365_data").ValueKind != JsonValueKind.True &&
            parser is not ("azure_auditlogs_signins" or "azure_auditlogs_directoryaudits" or "azure_auditlogs_directory_audits")) return item;

        using var complete = EventNormalizer.ReadEmbedded(record);
        using var recovered = complete is null && parser == "azure_auditlogs_signins" ? EventNormalizer.ReadCompleteProperties(record) : null;
        var embedded = complete ?? recovered;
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
        string? ConfiguredApplication(string? applicationId) => Guid.TryParse(applicationId, out var id) && id != Guid.Empty &&
            Guid.TryParse(bifrostApplicationId, out var configuredId) && id == configuredId ? "Bifrost" : null;
        string? Flag(string path) => Value(path).ValueKind switch
        { JsonValueKind.True => "Yes", JsonValueKind.False => "No", _ => null };
        var facts = new List<EvidenceFact>();
        void Fact(string label, string? value) { if (!string.IsNullOrWhiteSpace(value)) facts.Add(new(label, value)); }
        void DateFact(string label, string? value)
        {
            if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date))
                facts.Add(new(label, date.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture), date));
            else Fact(label, value);
        }
        void ExchangeClientFacts()
        {
            Fact("Client IP", Text("ClientIPAddress", "ClientIP")); Fact("Device ID", Text("DeviceId"));
            Fact("Application ID", Text("AppId")); Fact("Client application ID", Text("ClientAppId", "AppAccessContext.ClientAppId"));
            Fact("Session ID", Text("SessionId", "AppAccessContext.AADSessionId")); Fact("Authentication type", Text("AuthType"));
            Fact("Originating server", Text("OriginatingServer")?.Trim());
        }
        var isSignIn = item.Source == "microsoft_graph" || parser == "azure_auditlogs_signins" ||
            Text("appDisplayName") is not null && Value("status").ValueKind == JsonValueKind.Object;
        var auditOperation = Text("Operation", "action");
        var isAuditSignIn = !isSignIn && (auditOperation is "UserLoggedIn" or "UserLoginFailed" || Scalar(Value("RecordType")) == "15");
        var isDirectoryAudit = !isSignIn && Text("activityDisplayName") is not null;
        var isSafeLinksClick = !isSignIn && !isDirectoryAudit &&
            (Text("Operation") == "TIUrlClickData" || Scalar(Value("RecordType")) == "41");
        var title = "Microsoft 365: " + (Text("Operation", "activity", "action") ?? "Audit record");
        var summary = "Microsoft 365 audit evidence. Inspect the original record for fields not mapped here.";
        var interpretation = "Microsoft 365 evidence forwarded by Adlumin. A text match may identify an actor, a target or another account mentioned in the record.";
        var account = Text("userPrincipalName") ?? item.Account;
        var accountLabel = item.AccountLabel;
        // Adlumin's sign-in hostname can be an OS/browser description, not a device name.
        var device = Text("deviceDetail.displayName");
        if (account is not null && item.Account is not null && !account.Equals(item.Account, StringComparison.OrdinalIgnoreCase))
            Fact("Account label from Adlumin", item.Account);
        var isDetection = item.IsDetection;
        var ips = new List<string>(item.Ips);
        foreach (var path in new[] { "ipAddress", "ClientIP", "ClientIPAddress", "initiatedBy.user.ipAddress", "source_ip_address", "SenderIp" })
            if (Text(path) is { } address)
            {
                if (IPAddress.TryParse(address, out var ip)) ips.Add(ip.ToString());
                else if (IPEndPoint.TryParse(address, out var endpoint)) ips.Add(endpoint.Address.ToString());
            }
        var nativeTime = Text(isSignIn ? "createdDateTime" : isDirectoryAudit ? "activityDateTime" : "CreationTime");
        var timestamp = DateTimeOffset.TryParse(nativeTime, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var occurred) ? occurred : item.Timestamp;
        var severity = item.Severity;
        var reportedSeverity = Text("ubascore")?.ToLowerInvariant();
        if (severity == "unknown" && reportedSeverity is "critical" or "high" or "medium" or "low" or "informational") severity = reportedSeverity;

        if (isSignIn)
        {
            var codeValue = Value("status.errorCode");
            int? code = codeValue.ValueKind == JsonValueKind.Number && codeValue.TryGetInt32(out var number) && number >= 0 ? number : null;
            var pending = code is 70016;
            var expired = code is 70044;
            var outcome = code is 0 ? "Succeeded" : pending ? "Authorization pending" : expired ? "Session expired" : code.HasValue ? "Unsuccessful" : "Not reported";
            var app = Text("appDisplayName") ?? ConfiguredApplication(Text("appId"));
            title = (code is 0 ? "Sign-in succeeded" : pending ? "Sign-in authorization pending" : expired ? "Sign-in session expired" : code.HasValue ? "Sign-in unsuccessful" : "Sign-in result unknown") +
                (app is null ? "" : ": " + app);
            account = Text("userPrincipalName") ?? item.Account;
            accountLabel = "Sign-in account";
            interpretation = "Sign-in outcome comes from Microsoft's error code. MFA may be satisfied by a claim from an earlier authentication; this record does not necessarily show a new MFA prompt. Device flags and Conditional Access results are separate reported facts.";
            if (pending)
                interpretation = "Microsoft code 70016 means authorization was still pending at this event's time. This record does not establish a rejected password or the final sign-in outcome. Review related records for completion; timing alone does not identify the initiating application.";
            if (expired) interpretation += " Code 70044 reports an expired or invalid session due to Conditional Access sign-in frequency checks; it does not by itself indicate an incorrect password.";
            Fact("Service", "Microsoft Entra ID"); Fact("Sign-in result", outcome);
            Fact("Error code", code?.ToString(CultureInfo.InvariantCulture));
            if (code is > 0) Fact(pending ? "Status detail" : "Failure reason", Text("status.failureReason"));
            Fact("Application", app ?? "Not reported"); Fact("Application ID", Text("appId"));
            Fact("Resource", Text("resourceDisplayName")); Fact("Resource ID", Text("resourceId"));
            Fact("User display name", Text("userDisplayName"));
            Fact("Interactive sign-in", Flag("isInteractive")); Fact("Client", Text("clientAppUsed"));
            Fact("Browser", Text("deviceDetail.browser")); Fact("Operating system", Text("deviceDetail.operatingSystem"));
            Fact("User agent", Text("userAgent")); Fact("Session ID", Text("sessionId"));
            Fact("Device join type", Text("deviceDetail.trustType"));
            Fact("Device managed (reported)", Flag("deviceDetail.isManaged"));
            Fact("Device compliant (reported)", Flag("deviceDetail.isCompliant"));
            var location = string.Join(", ", new[] { Text("location.city"), Text("location.state"), Text("location.countryOrRegion") }.Where(v => v is not null));
            Fact("Reported location", location);
            Fact("Authentication requirement", Text("authenticationRequirement"));
            Fact("Authentication details", Text("status.additionalDetails"));
            Fact("Conditional Access", Text("conditionalAccessStatus"));
            var policies = Value("appliedConditionalAccessPolicies");
            if (policies.ValueKind == JsonValueKind.Array)
            {
                var entries = policies.EnumerateArray().ToArray();
                string? Result(JsonElement policy) => EventNormalizer.First(policy, ["result"]);
                string Describe(JsonElement policy) => (EventNormalizer.First(policy, ["displayName"]) ?? "Unnamed policy") + ": " + Result(policy);
                Fact("Applied policies", Join(entries.Where(p => Result(p) is "success" or "failure")
                    .OrderBy(p => Result(p) == "failure" ? 0 : 1).Select(Describe)));
                Fact("Report-only evaluations", Join(entries.Where(p => Result(p) is "reportOnlySuccess" or "reportOnlyFailure" or "reportOnlyInterrupted").Select(Describe)));
                var reportOnlyInactive = entries.Count(p => Result(p) == "reportOnlyNotApplied");
                if (reportOnlyInactive > 0) Fact("Report-only policies not applied", reportOnlyInactive.ToString(CultureInfo.InvariantCulture));
                var inactive = entries.Count(p => Result(p) is "notApplied" or "notEnabled");
                if (inactive > 0) Fact("Policies not applied or disabled", inactive.ToString(CultureInfo.InvariantCulture));
            }
            Fact("Sign-in risk", Text("riskLevelDuringSignIn")); Fact("Aggregate risk", Text("riskLevelAggregated"));
            Fact("Risk state", Text("riskState")); Fact("Risk detail", Text("riskDetail"));
            summary = string.Join(". ", new[] {
                code is > 0 ? "Error " + code + (Text("status.failureReason") is { } reason ? ": " + reason.TrimEnd('.') : "") : null,
                Text("clientAppUsed"), device,
                string.Join(" / ", new[] { Text("deviceDetail.operatingSystem"), Text("deviceDetail.browser") }.Where(v => v is not null)) is { Length: > 0 } client ? client : null,
                Text("conditionalAccessStatus") is { } ca ? "Conditional Access: " + ca : null,
                Text("status.additionalDetails") }.Where(v => v is not null));
            if (summary.Length == 0) summary = "Reported sign-in result: " + outcome + ".";
            if (pending)
                summary = "Microsoft reported authorization pending (70016). This is an intermediate state; the final outcome is not established by this record.";
        }
        else if (isAuditSignIn)
        {
            string? Property(string collection, params string[] names)
            {
                foreach (var root in new[] { record, embedded?.RootElement ?? default })
                {
                    foreach (var name in names)
                        // "Id" at the record root identifies the audit event, not the device.
                        if (name != "Id" && PropertyText(EventNormalizer.Field(root, name)) is { } direct) return direct;
                    var properties = EventNormalizer.Field(root, collection);
                    if (properties.ValueKind != JsonValueKind.Array) continue;
                    foreach (var property in properties.EnumerateArray())
                        if (names.Contains(EventNormalizer.First(property, ["Name"]), StringComparer.OrdinalIgnoreCase) &&
                            PropertyText(EventNormalizer.Field(property, "Value")) is { } value) return value;
                }
                return null;
            }
            string? DeviceFlag(string name) => Property("DeviceProperties", name) is { } value ?
                bool.TryParse(value, out var flag) ? flag ? "Yes" : "No" : value : null;
            var rawCode = Scalar(Value("ErrorNumber", "ErrorCode"));
            var code = NonnegativeInteger(Value("ErrorNumber", "ErrorCode"));
            var logonError = Text("LogonError");
            var hasError = !string.IsNullOrWhiteSpace(logonError) && logonError.Trim().ToLowerInvariant() is not ("none" or "0" or "success" or "succeeded" or "noerror");
            var pending = code == 70016;
            var blocked = code == 53003 || string.Equals(logonError, "BlockedByConditionalAccess", StringComparison.OrdinalIgnoreCase);
            var expired = code == 70044 || string.Equals(logonError, "SsoArtifactExpiredDueToConditionalAccess", StringComparison.OrdinalIgnoreCase);
            var failed = code > 0 || hasError || auditOperation == "UserLoginFailed";
            var succeeded = !failed && (code == 0 || auditOperation == "UserLoggedIn");
            var outcome = pending ? "Authorization pending" : blocked ? "Blocked by Conditional Access" : expired ? "Session expired" : failed ? "Unsuccessful" : succeeded ? "Succeeded" : "Not reported";
            var resourceId = Text("ObjectId", "destination_resource_Id");
            var resource = Text("ResourceDisplayName", "resourceDisplayName") ??
                (string.Equals(resourceId, "00000003-0000-0000-c000-000000000000", StringComparison.OrdinalIgnoreCase) ? "Microsoft Graph" : null);
            var application = Text("ApplicationDisplayName", "AppDisplayName", "ApplicationName", "appDisplayName") ??
                ConfiguredApplication(Text("ApplicationId", "AppId"));
            var os = Property("DeviceProperties", "OS", "OperatingSystem");
            var browser = Property("DeviceProperties", "BrowserType", "Browser");
            var userAgent = Property("ExtendedProperties", "UserAgent");
            var compliant = DeviceFlag("IsCompliant");
            device = Property("DeviceProperties", "DisplayName", "Display name");
            var actors = Value("Actor");
            var actorAccounts = actors.ValueKind == JsonValueKind.Array ? actors.EnumerateArray()
                .Where(actor => Scalar(EventNormalizer.Field(actor, "Type")) == "5")
                .Select(actor => EventNormalizer.First(actor, ["ID"]))
                .OfType<string>().Where(value => value.Contains('@')).Distinct(StringComparer.OrdinalIgnoreCase).ToArray() : [];
            account = Text("UserId") ?? (actorAccounts.Length == 1 ? actorAccounts[0] : null);
            accountLabel = "Sign-in account";
            title = (pending ? "Sign-in authorization pending" : blocked ? "Sign-in blocked by Conditional Access" : expired ? "Sign-in session expired" : failed ? "Sign-in unsuccessful" : succeeded ? "Sign-in succeeded" : "Sign-in result unknown") +
                (application is null ? "" : ": " + Preview(application, 120));
            var reason = pending ? "Authorization is still pending; the final outcome is not established." : blocked ? "Conditional Access prevented token issuance." : expired ? "Session expired or invalid due to Conditional Access sign-in frequency checks." : hasError ? logonError : null;
            summary = string.Join(". ", new[] {
                resource is null ? null : "Resource: " + Preview(resource, 120),
                account is null ? null : account + (Text("ClientIP", "ActorIpAddress", "source_ip_address") is { } ip ? " from " + ip : ""),
                string.Join(" / ", new[] { os, browser }.Where(value => !string.IsNullOrWhiteSpace(value))) is { Length: > 0 } client ? client : null,
                rawCode is null ? reason : "Error " + rawCode + (reason is null ? "" : ": " + reason.TrimEnd('.')),
                hasError && (blocked || expired || pending) ? "Logon error: " + logonError : null,
                compliant is null ? null : "Device compliant (reported): " + compliant
            }.Where(value => value is not null));
            if (summary.Length == 0) summary = "Microsoft Entra sign-in audit. Outcome: " + outcome + ".";
            Fact("Service", "Microsoft Entra ID / sign-in audit"); Fact("Sign-in result", outcome); Fact("Error code", rawCode);
            Fact(pending ? "Status detail" : "Failure reason", reason); Fact("Logon error (reported)", logonError);
            Fact("Conditional Access", blocked ? "Blocked; policy name not included in this audit record" : null);
            Fact("Application", application ?? "Name not reported"); Fact("Application ID", Text("ApplicationId", "AppId"));
            Fact("Resource", resource); Fact("Resource ID", resourceId);
            Fact("Operating system", os); Fact("Browser", browser); Fact("Device name", device);
            Fact("Device ID", Property("DeviceProperties", "DeviceId", "Id"));
            Fact("Device compliant (reported)", compliant); Fact("Device managed (reported)", DeviceFlag("IsManaged"));
            Fact("Device compliant and managed (reported)", DeviceFlag("IsCompliantAndManaged"));
            var trust = Property("DeviceProperties", "DeviceTrustType");
            Fact("Device join type (reported)", trust switch { "0" => "Microsoft Entra registered", "1" => "Microsoft Entra joined", "2" => "Hybrid Microsoft Entra joined", _ => trust });
            Fact("User agent", userAgent); Fact("Request type", Property("ExtendedProperties", "RequestType"));
            // This extended-property code has no documented mapping to the account-logon enums.
            Fact("Authentication method code (reported)", Property("ExtendedProperties", "UserAuthenticationMethod"));
            Fact("Session ID", Property("DeviceProperties", "SessionId"));
            Fact("Inter-system ID", Text("InterSystemsId")); Fact("Intra-system ID", Text("IntraSystemId"));
            Fact("Workload", Text("Workload")); Fact("Operation", auditOperation);
            Fact("Audit operation result (not sign-in outcome)", Text("ResultStatus"));
            Fact("Audit result detail (reported)", Property("ExtendedProperties", "ResultStatusDetail"));
            interpretation = "Microsoft Entra STS sign-in audit. ResultStatus describes the audit/HTTP operation and does not by itself establish a successful authentication. The sign-in outcome uses the operation, error code and LogonError. Device flags are reported state; they do not identify which policy caused a block or prove that MFA occurred.";
            if (blocked) interpretation += " Error 53003 / BlockedByConditionalAccess means token issuance was blocked.";
            if (pending) interpretation += " Code 70016 is an intermediate authorization state, not a final rejection.";
            if (expired) interpretation += " The session expired or became invalid under sign-in frequency checks; this does not by itself indicate an incorrect password.";
        }
        else if (isDirectoryAudit)
        {
            var actor = Text("initiatedBy.user.userPrincipalName", "initiatedBy.user.displayName", "initiatedBy.app.displayName");
            account = actor;
            accountLabel = "Initiating user or application";
            var targetNames = new List<string>();
            var changed = new List<string>();
            var targets = Value("targetResources");
            if (targets.ValueKind == JsonValueKind.Array)
                foreach (var target in targets.EnumerateArray())
                {
                    var name = EventNormalizer.First(target, ["userPrincipalName", "displayName", "id"]);
                    var type = EventNormalizer.First(target, ["type"]);
                    if (name is not null) targetNames.Add(name + (type is null ? "" : " (" + type + ")"));
                    var properties = EventNormalizer.Field(target, "modifiedProperties");
                    if (properties.ValueKind == JsonValueKind.Array)
                        foreach (var property in properties.EnumerateArray())
                            if (EventNormalizer.First(property, ["displayName"]) is { } propertyName) changed.Add(propertyName);
                }
            title = Text("activityDisplayName")! + (targetNames.Count == 0 ? "" : ": " + targetNames[0]);
            Fact("Service", "Microsoft Entra ID"); Fact("Category", Text("category"));
            Fact("Reported result", Text("result")); Fact("Result reason", Text("resultReason"));
            Fact("Initiating user or application", actor); Fact("Affected resources", Join(targetNames));
            Fact("Initiator display name", Text("initiatedBy.user.displayName", "initiatedBy.app.displayName"));
            Fact("Initiator IP (reported)", Text("initiatedBy.user.ipAddress"));
            Fact("Changed properties", Join(changed.Distinct(StringComparer.Ordinal)));
            Fact("Logged by service", Text("loggedByService"));
            summary = string.Join(". ", new[] { actor is null ? "Initiator not reported" : "Initiated by " + actor,
                Text("result") is { } result ? "Result: " + result : null }.Where(v => v is not null));
            interpretation = "Directory audit activity. The initiating user or application performed the operation; affected resources are its targets. A match to the investigated account does not make that account the actor. The reported initiator IP belongs to this audit activity; it does not by itself establish a device's location or sign-in origin.";
        }
        else if (isSafeLinksClick)
        {
            account = Text("UserId");
            accountLabel = "Clicking account";
            var url = Text("URL", "Url");
            var clickAction = Scalar(Value("URLClickAction", "UrlClickAction"));
            var action = clickAction?.ToLowerInvariant() switch {
                "2" or "blockpage" => "Blocked",
                "3" or "pendingdetonationpage" => "Scan pending",
                "4" or "blockpageoverride" => "Block overridden",
                "5" or "pendingdetonationpageoverride" => "Pending scan overridden",
                null => "Not reported",
                _ => "Unrecognized action: " + Preview(clickAction, 60)
            };
            var host = Uri.TryCreate(url, UriKind.Absolute, out var target) && target.Scheme is "http" or "https" ? target.Host : null;
            title = "Safe Links click: " + (clickAction is null ? "Action not reported" : action) + (string.IsNullOrEmpty(host) ? "" : " — " + Preview(host, 120));
            summary = string.Join(". ", new[] { account is null ? "Clicking account not reported" : "Clicked by " + Preview(account, 100),
                Text("AppName") is { } appName ? "Application: " + Preview(appName, 80) : null,
                url is null ? "URL not reported" : null }.Where(value => value is not null));
            Fact("Service", "Microsoft Defender for Office 365 / Safe Links");
            Fact("Clicked URL", url ?? "Not reported"); Fact("URL host", host);
            Fact("Safe Links action", action); Fact("Reported action value", clickAction);
            Fact("Application", Text("AppName")); Fact("Click source IP", Text("UserIp", "UserIP"));
            Fact("Source message or service ID", Text("SourceId"));
            Fact("Operation", Text("Operation")); Fact("Record type", Scalar(Value("RecordType")));
            DateFact("Time of click", Text("TimeOfClick"));
            if (DateTimeOffset.TryParse(Text("TimeOfClick"), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var clicked)) timestamp = clicked;
            interpretation = "Safe Links click audit. A blocked click does not establish that the destination opened; overrides are shown separately. Counts cover collected audit records, not every link click or unique URL. URLs are displayed as evidence only.";
        }
        else if (Text("Operation") is { } operation)
        {
            var workload = Text("Workload");
            var file = Text("SourceFileName");
            var resource = Text("ObjectId");
            title = OperationTitle(operation) + (file is null ? "" : ": " + file);
            account = Text("UserId");
            accountLabel = "Reported actor";
            Fact("Workload", workload); Fact("Operation", operation); Fact("Reported result", Text("ResultStatus"));
            Fact("File name", file); Fact("Resource", resource); Fact("Site", Text("SiteUrl"));
            Fact("Source folder", Text("SourceRelativeUrl"));
            Fact("Destination file", Text("DestinationFileName")); Fact("Destination folder", Text("DestinationRelativeUrl"));
            Fact("Mailbox owner", Text("MailboxOwnerUPN")); Fact("Logon type", Scalar(Value("LogonType")));
            Fact("External access", Flag("ExternalAccess")); Fact("Client information", Text("ClientInfoString", "UserAgent"));
            Fact("Target user or group", Text("TargetUserOrGroupName")); Fact("Sharing type", Text("SharingType"));
            summary = string.Join(". ", new[] { workload, account is null ? null : "Actor: " + account,
                Text("ResultStatus") is { } result ? "Reported result: " + result : null,
                file is null ? resource : null }.Where(v => v is not null));
            if (summary.Length == 0) summary = "Microsoft 365 audit operation: " + operation;
            interpretation = "Microsoft 365 audit operation. Reported result describes this operation; it does not by itself establish a successful authentication. The resource and mailbox owner may differ from the actor.";
            if (workload is "OneDrive" or "SharePoint")
            {
                var app = Text("ApplicationDisplayName", "AppAccessContext.ClientAppName");
                Fact("Application", app); Fact("Application ID", Text("ApplicationId", "AppAccessContext.ClientAppId"));
                Fact("Client application ID", Text("AppAccessContext.ClientAppId")); Fact("Authentication type", Text("AuthenticationType"));
                Fact("Managed device (reported)", Flag("IsManagedDevice")); Fact("Platform", Text("Platform"));
                Fact("Device label (reported)", Text("DeviceDisplayName")); Fact("Browser", Text("BrowserName")); Fact("Browser version", Text("BrowserVersion"));
                Fact("Item type", Text("ItemType")); Fact("File extension", Text("SourceFileExtension"));
                Fact("File size (bytes)", NonnegativeInteger(Value("FileSizeBytes"))?.ToString("N0", CultureInfo.InvariantCulture));
                Fact("Site ID", Text("Site")); Fact("Web ID", Text("WebId")); Fact("List ID", Text("ListId")); Fact("List item ID", Text("ListItemUniqueId"));
                Fact("Request method", Text("AppAccessContext.RequestMethod")); Fact("Client correlation ID", Text("AppAccessContext.CorrelationId"));
                if (operation is "FileAccessed" or "FileAccessedExtended" or "FilePreviewed")
                {
                    if (file is null && (resource ?? Text("ListItemUniqueId")) is { } document) title += ": " + document;
                    interpretation = "Microsoft reports file access, continued access or a preview. These records can include application activity or browser prefetch; they do not prove the person read the document. Repeated access may be grouped or suppressed by Microsoft. Inspect the operation, actor and application for context.";
                }
                summary = string.Join(". ", new[] { account is null ? null : "Actor: " + account, app, Text("Platform"),
                    Flag("IsManagedDevice") is { } managed ? "Managed device: " + managed : null,
                    Text("SourceRelativeUrl") is { } folder ? "Folder: " + Preview(folder, 100) : null,
                    Text("ResultStatus") is { } fileResult ? "Result: " + fileResult : null }.OfType<string>());
            }
            if (workload == "Exchange" && operation is "New-InboxRule" or "Set-InboxRule" or "Remove-InboxRule")
            {
                var parameterValue = Value("Parameters");
                var parameters = parameterValue.ValueKind == JsonValueKind.Array ? parameterValue.EnumerateArray().ToArray() : [];
                string? Parameter(string name) => Join(parameters.Where(p => EventNormalizer.First(p, ["Name"])?.Equals(name, StringComparison.OrdinalIgnoreCase) == true)
                    .Select(p => EventNormalizer.Field(p, "Value")).SelectMany(v => v.ValueKind == JsonValueKind.Array ? v.EnumerateArray().Select(PropertyText) : [PropertyText(v)]).OfType<string>());
                var ruleName = Parameter("Name") ?? Parameter("Identity");
                title = OperationTitle(operation) + (ruleName is null ? "" : ": " + Preview(ruleName, 160));
                Fact("Rule name", ruleName);
                foreach (var (key, label) in new[] { ("From", "Rule: from"), ("SentTo", "Rule: sent to"), ("SubjectContainsWords", "Rule: subject contains"),
                    ("BodyContainsWords", "Rule: body contains"), ("FromAddressContainsWords", "Rule: sender address contains"),
                    ("ForwardTo", "Rule: forward to"), ("ForwardAsAttachmentTo", "Rule: forward as attachment to"), ("RedirectTo", "Rule: redirect to"),
                    ("MoveToFolder", "Rule: move to folder"), ("CopyToFolder", "Rule: copy to folder"), ("DeleteMessage", "Rule: delete message"),
                    ("MarkAsRead", "Rule: mark as read"), ("StopProcessingRules", "Rule: stop processing other rules"), ("Enabled", "Rule: enabled") }) Fact(label, Parameter(key));
                ExchangeClientFacts();
                summary = string.Join(". ", new[] { account is null ? null : "Actor: " + account,
                    Parameter("From") is { } from ? "Matches sender: " + Preview(from, 100) : null,
                    Parameter("ForwardTo") is { } forward ? "Forward to: " + Preview(forward, 100) : null,
                    Parameter("RedirectTo") is { } redirect ? "Redirect to: " + Preview(redirect, 100) : null,
                    Parameter("MoveToFolder") is { } move ? "Move to: " + Preview(move, 100) : null,
                    Text("ResultStatus") is { } ruleResult ? "Result: " + ruleResult : null }.OfType<string>());
                interpretation = "An inbox-rule configuration operation. Conditions and actions describe the rule; this record does not establish that any messages were forwarded, moved or deleted.";
            }
            if (operation == "AlertTriggered")
            {
                title = "Microsoft 365 alert: " + (Text("Name") ?? "Alert triggered"); isDetection = true; accountLabel = "Reporting actor";
                Fact("Alert name", Text("Name")); Fact("Alert ID", Text("AlertId")); Fact("Alert severity", Text("Severity")); Fact("Alert status", Text("Status"));
                Fact("Alert source", Text("Source")); Fact("Alert category", Text("Category")); Fact("Policy ID", Text("PolicyId"));
                using var alertData = ReadAlertData(Text("Data"));
                var data = alertData?.RootElement ?? default;
                var alertOperation = EventNormalizer.First(data, ["op", "lon"]);
                Fact("Alert operation", alertOperation); Fact("Affected account (reported)", EventNormalizer.First(data, ["f3u", "ev"]));
                Fact("Alert description", EventNormalizer.First(data, ["ad"]));
                DateFact("Alert window start", EventNormalizer.First(data, ["ts"])); DateFact("Alert window end", EventNormalizer.First(data, ["te"]));
                var counters = new List<string>();
                if (alertOperation == "EmailSendingLimitExceeded")
                    foreach (var entry in (EventNormalizer.First(data, ["rs"]) ?? "").Split(';'))
                    {
                        var pair = entry.Split('=', 2); if (pair.Length != 2) continue;
                        var label = pair[0].Trim() switch { "InternalRecipientCountToday" => "Internal recipients today", "ExternalRecipientCountToday" => "External recipients today", _ => null };
                        if (label is not null && long.TryParse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture, out var count) && count >= 0)
                        { Fact(label + " (reported)", count.ToString(CultureInfo.InvariantCulture)); counters.Add(label + ": " + count.ToString(CultureInfo.InvariantCulture)); }
                    }
                summary = string.Join(". ", new[] { EventNormalizer.First(data, ["f3u", "ev"]) is { } affected ? "Affected: " + affected : null,
                    Text("Status") is { } alertStatus ? "Status: " + alertStatus : null }.OfType<string>().Concat(counters));
                if (summary.Length == 0) summary = "Microsoft 365 alert recorded";
                interpretation = "A Microsoft 365 alert. The reporting actor can be a service rather than the affected user. Recipient counters are reported totals, not individual send events or confirmed deliveries.";
            }
            if (workload == "Exchange" && operation == "MailItemsAccessed")
            {
                var properties = Value("OperationProperties");
                var accessTypes = (properties.ValueKind == JsonValueKind.Array ? properties.EnumerateArray().ToArray() : [])
                    .Where(property => EventNormalizer.First(property, ["Name"]) == "MailAccessType")
                    .Select(property => EventNormalizer.First(property, ["Value"])).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                var accessType = accessTypes.Length == 1 ? accessTypes[0] : null;
                var foldersValue = Value("Folders");
                var folders = (foldersValue.ValueKind == JsonValueKind.Array ? foldersValue.EnumerateArray().ToArray() : [])
                    .Where(folder => folder.ValueKind == JsonValueKind.Object).ToArray();
                var messages = folders.SelectMany(folder => {
                    var entries = EventNormalizer.Field(folder, "FolderItems");
                    return (entries.ValueKind == JsonValueKind.Array ? entries.EnumerateArray().ToArray() : [])
                        .Where(entry => entry.ValueKind == JsonValueKind.Object).Select(entry => (Folder: folder, Item: entry));
                }).ToArray();
                var paths = folders.Select(folder => EventNormalizer.First(folder, ["Path"])).OfType<string>().ToArray();
                var firstSubject = messages.Select(message => EventNormalizer.First(message.Item, ["Subject"])).FirstOrDefault(value => value is not null);
                var isSync = string.Equals(accessType, "Sync", StringComparison.OrdinalIgnoreCase);
                var isBind = string.Equals(accessType, "Bind", StringComparison.OrdinalIgnoreCase);
                title = isSync ? "Mail folder sync" : isBind ? "Mail access (Bind)" : "Mail access";
                if (isSync && paths.Length > 0)
                    title += ": " + Preview(paths[0], 120) + (folders.Length > 1 ? $" (+{folders.Length - 1} more folder {(folders.Length == 2 ? "entry" : "entries")})" : "");
                else if (!isSync && firstSubject is not null)
                    title += ": " + Preview(firstSubject, 140) + (messages.Length > 1 ? $" (+{messages.Length - 1} more {(messages.Length == 2 ? "entry" : "entries")})" : "");
                else if (messages.Length > 0) title += $": {messages.Length} message " + (messages.Length == 1 ? "entry" : "entries");
                accountLabel = "Accessing actor";
                var auditFacts = facts.ToArray();
                facts.Clear();
                Fact("Mail access type", accessType ?? (accessTypes.Length > 1 ? "Conflicting values: " + Join(accessTypes) : "Not reported"));
                var client = Text("ActorInfoString") ?? Text("ClientInfoString", "UserAgent");
                Fact("Mail client (reported)", client);
                Fact("Operation count (reported)", NonnegativeInteger(Value("OperationCount"))?.ToString(CultureInfo.InvariantCulture));
                Fact("Folder entries listed", foldersValue.ValueKind == JsonValueKind.Array ? folders.Length.ToString(CultureInfo.InvariantCulture) : "Not reported");
                Fact("Message entries listed", messages.Length > 0 ? messages.Length.ToString(CultureInfo.InvariantCulture) : "Individual messages not listed");
                foreach (var (folder, index) in folders.Take(12).Select((folder, index) => (folder, index + 1)))
                {
                    Fact($"Folder {index} path", EventNormalizer.First(folder, ["Path"]) ?? "Not reported");
                    Fact($"Folder {index} ID", EventNormalizer.First(folder, ["Id"]));
                }
                if (folders.Length > 12) Fact("Additional folders", $"{folders.Length - 12} more folder entries in raw record");
                foreach (var (message, index) in messages.Take(12).Select((message, index) => (message, index + 1)))
                {
                    var prefix = $"Message {index}: ";
                    Fact(prefix + "Subject", EventNormalizer.First(message.Item, ["Subject"]) ?? "Not reported");
                    Fact(prefix + "Folder", EventNormalizer.First(message.Folder, ["Path"]) ?? "Not reported");
                    Fact(prefix + "Folder ID", EventNormalizer.First(message.Folder, ["Id"]));
                    Fact(prefix + "Internet message ID", EventNormalizer.First(message.Item, ["InternetMessageId"]));
                    Fact(prefix + "Item ID", EventNormalizer.First(message.Item, ["Id"]));
                    Fact(prefix + "Immutable ID", EventNormalizer.First(message.Item, ["ImmutableId"]));
                    Fact(prefix + "Size (bytes)", NonnegativeInteger(EventNormalizer.Field(message.Item, "SizeInBytes"))?.ToString("N0", CultureInfo.InvariantCulture));
                    DateFact(prefix + "Reported time", EventNormalizer.First(message.Item, ["CreationTime"]));
                    Fact(prefix + "Client request ID", Scalar(EventNormalizer.Field(message.Item, "ClientRequestId")));
                }
                if (messages.Length > 12) Fact("Additional messages", $"{messages.Length - 12} more message entries in raw record");
                Fact("Logon role", Scalar(Value("LogonType")) switch {
                    "0" => "Owner", "1" => "Admin", "2" => "Delegated", "3" => "Transport",
                    "4" => "System service", "5" => "Best access", "6" => "Delegated admin", _ => null });
                Fact("Mailbox ID", Text("MailboxGuid"));
                ExchangeClientFacts();
                facts.AddRange(auditFacts);
                summary = string.Join(". ", new[] {
                    client is null ? null : Preview(client.TrimEnd(';'), 90),
                    paths.Length == 0 ? "Folder path not reported" : "Folder: " + Preview(paths[0], 80) + (paths.Length > 1 ? $" (+{paths.Length - 1} more)" : ""),
                    messages.Length == 0 ? "Individual messages not listed" : $"{messages.Length} message " + (messages.Length == 1 ? "entry listed" : "entries listed"),
                    Text("ResultStatus") is { } accessResult ? "Result: " + Preview(accessResult, 40) : "Result not reported"
                }.Where(value => value is not null));
                interpretation = (isSync ? "Sync records folder synchronization and can cover messages not individually listed here. It does not establish that a person read them." :
                    isBind ? "Bind records message access by a user or client, not proof of a human read. Operation counts and listed entries can differ." :
                    "Mail access type is not established. Access does not prove a human read; operation counts and listed entries are separate.") +
                    " Exchange's ExternalAccess flag is separate from network membership.";
            }
            if (workload == "Exchange" && operation is "Send" or "SendAs" or "SendOnBehalf")
            {
                var subject = Text("Item.Subject", "Subject");
                var resultValue = Value("ResultStatus");
                var sendResult = resultValue.ValueKind is JsonValueKind.True or JsonValueKind.False ? resultValue.ToString() : Scalar(resultValue);
                var successful = sendResult?.ToLowerInvariant() is "succeeded" or "success" or "true" or "0";
                var heading = successful ? OperationTitle(operation) : sendResult is null ? "Mail send recorded" : "Mail send attempt (" + Preview(sendResult, 40) + ")";
                title = heading + ": " + (subject is null ? "Subject not reported" : Preview(subject, 160));
                accountLabel = "Sending actor";
                // Put message facts first; preserve the existing audit context below them.
                var auditFacts = facts.ToArray();
                facts.Clear();
                Fact("Subject", subject ?? "Not reported");
                var recipientPreview = new List<string>();
                foreach (var (label, paths) in new (string, string[])[] {
                    ("To", ["Item.ToRecipients", "ToRecipients", "Item.To", "To", "toRecipients", "to"]),
                    ("CC", ["Item.CcRecipients", "CcRecipients", "Item.Cc", "Cc", "ccRecipients", "cc"]),
                    ("BCC", ["Item.BccRecipients", "BccRecipients", "Item.Bcc", "Bcc", "bccRecipients", "bcc"]),
                    ("Recipients", ["Item.Recipients", "Recipients", "recipientList"]) })
                {
                    var source = Value(paths);
                    var recipients = MailRecipients(source);
                    Fact(label, Join(recipients) ?? (source.ValueKind == JsonValueKind.Array && source.GetArrayLength() == 0 ? "No entries recorded" : "Not reported"));
                    if (recipients.Length > 0)
                        recipientPreview.Add(label + ": " + string.Join("; ", recipients.Take(2).Select(value => Preview(value, 85))) +
                            (recipients.Length > 2 ? $" (+{recipients.Length - 2} more)" : ""));
                }
                Fact("Recipient count (reported)", NonnegativeInteger(Value("Item.RecipientsCount", "RecipientsCount", "recipientCount"))?.ToString(CultureInfo.InvariantCulture));
                var size = NonnegativeInteger(Value("Item.SizeInBytes", "SizeInBytes"));
                Fact("Message size (bytes)", size?.ToString("N0", CultureInfo.InvariantCulture));
                Fact("Internet message ID", Text("Item.InternetMessageId", "InternetMessageId"));
                Fact("Message item ID", Text("Item.Id")); Fact("Immutable item ID", Text("Item.ImmutableId"));
                Fact("Folder at operation", Text("Item.ParentFolder.Path"));
                Fact("Save to Sent Items (requested)", Flag("SaveToSentItems"));
                Fact("Attachments (reported)", Text("Item.Attachments")); Fact("Sensitivity", Text("Item.Sensitivity"));
                Fact("Send as address", Text("SendAsUserSmtp")); Fact("On behalf of address", Text("SendOnBehalfOfUserSmtp"));
                ExchangeClientFacts();
                facts.AddRange(auditFacts);
                summary = string.Join(". ", new[] {
                    recipientPreview.Count > 0 ? string.Join(". ", recipientPreview) : "Recipients not reported",
                    Text("MailboxOwnerUPN") is { } mailbox ? "Mailbox: " + Preview(mailbox, 100) : null,
                    "Result: " + (sendResult is null ? "Not reported" : Preview(sendResult, 40)) }.Where(value => value is not null));
                interpretation = "Actor and sending mailbox may differ. An untyped Recipients list cannot distinguish To/CC/BCC; missing fields are unknown. Send success does not establish delivery or a read.";
            }
            if (operation == "TIMailData" && workload == "ThreatIntelligence")
            {
                var verdict = Text("Verdict");
                title = "Email threat assessment" + (verdict is null ? "" : ": " + verdict);
                accountLabel = "Reporting service";
                isDetection |= verdict?.ToLowerInvariant() is "phish" or "malware";
                Fact("Subject", Text("Subject")); Fact("Verdict", verdict);
                Fact("Envelope sender", Text("P1Sender")); Fact("From address", Text("P2Sender"));
                var recipients = Value("Recipients");
                if (recipients.ValueKind == JsonValueKind.Array)
                    Fact("Recipients", Join(recipients.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!)));
                Fact("Sender IP", Text("SenderIp")); Fact("Direction", Text("Directionality"));
                Fact("Delivery action", Text("DeliveryAction"));
                Fact("Original delivery location", Text("OriginalDeliveryLocation"));
                Fact("Latest recorded delivery location", Text("LatestDeliveryLocation"));
                Fact("Detection method", Text("DetectionMethod")); Fact("Detection type", Text("DetectionType"));
                var threats = Value("ThreatsAndDetectionTech");
                Fact("Threats and detection technology", threats.ValueKind == JsonValueKind.Array
                    ? Join(threats.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!)) : Scalar(threats));
                DateFact("Message time", Text("MessageTime")); Fact("Network message ID", Text("NetworkMessageId"));
                summary = string.Join(". ", new[] { Text("DeliveryAction") is { } delivery ? "Delivery: " + delivery : null,
                    Text("LatestDeliveryLocation") is { } location ? "Recorded location: " + location : null,
                    Text("Subject") }.Where(v => v is not null));
                if (summary.Length == 0) summary = "Microsoft Defender for Office 365 email assessment.";
                interpretation = "Microsoft Defender for Office 365 email assessment. Verdict and delivery action are separate facts; a threat verdict does not mean the message was blocked or opened. Delivery location reflects this record's time, and recipients are not the actors.";
            }
        }

        if (recovered is not null)
        {
            Fact("Source record completeness", "Incomplete embedded JSON; only fully received fields are shown.");
            summary = summary.TrimEnd('.', ' ') + ". Source record incomplete.";
            interpretation += " Adlumin supplied incomplete embedded JSON. Only complete top-level fields were recovered; the original record is unchanged and omitted fields remain unknown.";
        }
        // Adlumin's outer ID can belong to ingestion; use Microsoft's embedded sign-in ID when present.
        string? signInId = null;
        if (isSignIn)
        {
            var native = item.Source == "microsoft_graph" ? record : embedded?.RootElement ?? record;
            if (item.Source == "microsoft_graph" || EventNormalizer.Field(native, "createdDateTime").ValueKind == JsonValueKind.String &&
                EventNormalizer.Field(native, "userPrincipalName").ValueKind == JsonValueKind.String && EventNormalizer.Field(native, "status").ValueKind == JsonValueKind.Object)
                signInId = EventNormalizer.First(native, ["id"]);
        }
        // Keep the STS audit ID separate; only an exact native-ID/account match can join it to a sign-in.
        var auditRecord = embedded?.RootElement ?? record;
        var auditId = isAuditSignIn && (EventNormalizer.First(auditRecord, ["Operation"]) is "UserLoggedIn" or "UserLoginFailed") &&
            Guid.TryParse(EventNormalizer.First(auditRecord, ["Id"]), out var nativeAuditId) && nativeAuditId != Guid.Empty ? nativeAuditId.ToString("D") : null;
        Fact(isSignIn ? "Microsoft sign-in ID" : "Record ID", isSignIn ? signInId : Text("id", "Id")); Fact("Correlation ID", Text("correlationId", "CorrelationId"));
        if (DateTimeOffset.TryParse(Text("adlumin_date_time_processed", "adlumin_parsed_time"), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var collected))
            DateFact("Processed by Adlumin", collected.ToString("O", CultureInfo.InvariantCulture));
        var isAuthentication = !isSafeLinksClick && (isSignIn || isAuditSignIn);
        if (isAuthentication)
        {
            var methods = Value("authenticationMethodsUsed");
            var listedMethods = methods.ValueKind == JsonValueKind.Array ? Join(methods.EnumerateArray()
                .Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!)) : null;
            if (methods.ValueKind == JsonValueKind.Array) Fact("Authentication methods listed", listedMethods ?? "Not listed in this record");
            var details = Value("authenticationDetails");
            var steps = details.ValueKind == JsonValueKind.Array ? details.EnumerateArray()
                .Where(step => step.ValueKind == JsonValueKind.Object &&
                    (EventNormalizer.First(step, ["authenticationMethod", "authenticationStepResultDetail", "authenticationStepRequirement"]) is not null ||
                     EventNormalizer.Field(step, "succeeded").ValueKind is JsonValueKind.True or JsonValueKind.False)).ToArray() : [];
            for (var i = 0; i < Math.Min(steps.Length, 12); i++)
            {
                Fact("Authentication step " + (i + 1), AuthenticationStep(steps[i], true));
                DateFact("Step " + (i + 1) + " time", EventNormalizer.First(steps[i], ["authenticationStepDateTime"]));
            }
            if (steps.Length > 12) Fact("Additional authentication steps", (steps.Length - 12) + " in the raw record");
            // Keep failed steps visible even when the overall error describes a policy block.
            var authentication = steps.Length > 0 ? string.Join("; ", steps
                .OrderBy(step => EventNormalizer.Field(step, "succeeded").ValueKind == JsonValueKind.False ? 0 : 1)
                .Take(3).Select(step => AuthenticationStep(step))) + (steps.Length > 3 ? $"; {steps.Length - 3} more authentication steps" : "") :
                listedMethods ?? "Method not reported";
            if (steps.Length == 0 && listedMethods is null && facts.FirstOrDefault(f => f.Label == "Authentication method code (reported)") is { } methodCode)
                authentication += " (reported code " + methodCode.Value + ")";
            Fact("Authentication", authentication);
            summary = "Authentication: " + authentication + ". " + summary;
        }
        var sourceIp = isSignIn ? Text("ipAddress") ?? Text("source_ip_address") :
            isDirectoryAudit ? Text("initiatedBy.user.ipAddress") :
            isSafeLinksClick ? Text("UserIp", "UserIP") :
            Text("Operation") == "TIMailData" ? Text("SenderIp") : Text("ClientIP") ?? Text("ClientIPAddress") ?? Text("ActorIpAddress");
        var sourceIps = EventNormalizer.SourceAddress(sourceIp);
        var behavior = isSafeLinksClick ? "safe-links-clicked" : isSignIn || isDirectoryAudit ? null : BehaviorCategory(Text("Operation"), Text("Workload"), Value("ResultStatus"), Text("ItemType"));
        return item with { Provider = "Microsoft 365", SignInId = signInId, SignInAuditId = auditId, IsAuthentication = isAuthentication,
            BehaviorCategories = behavior is null ? [] : [behavior],
            BehaviorId = isSignIn ? signInId : behavior is null && !isAuthentication ? null : EventNormalizer.First(embedded?.RootElement ?? record, ["Id"]),
            SourceIps = sourceIps,
            Title = title, Summary = summary, Timestamp = timestamp, IsDetection = isDetection,
            Account = account, AccountLabel = accountLabel, Interpretation = interpretation, Facts = facts, Severity = severity,
            Devices = item.Devices.Concat(device is null ? [] : new[] { device }).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            Ips = ips.Concat(sourceIps).Distinct(StringComparer.OrdinalIgnoreCase).ToArray() };
    }

    private static string? BehaviorCategory(string? operation, string? workload, JsonElement result, string? itemType)
    {
        var status = result.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null ? null : result.ToString().ToLowerInvariant();
        if (!string.IsNullOrWhiteSpace(status) && status is not ("succeeded" or "success" or "true" or "0")) return null;
        return (workload, operation) switch
        {
            ("Exchange", "Send" or "SendAs" or "SendOnBehalf") => "email-sent",
            ("SharePoint" or "OneDrive", "SharingSet" or "SharingInvitationCreated" or "AnonymousLinkCreated" or "CompanyLinkCreated" or "SecureLinkCreated" or "AddedToSecureLink") => "sharing",
            ("SharePoint" or "OneDrive", "FileAccessed" or "FileAccessedExtended" or "FilePreviewed") when itemType?.ToLowerInvariant() is not ("folder" or "list" or "site") => "file-opened",
            ("SharePoint" or "OneDrive", "FileDeleted" or "FileRecycled" or "FileDeletedFirstStageRecycleBin" or "FileDeletedSecondStageRecycleBin") => "file-deleted",
            ("SharePoint" or "OneDrive", "FileDownloaded" or "FileSyncDownloadedFull") => "file-downloaded",
            ("SharePoint" or "OneDrive", "FileUploaded" or "FileSyncUploadedFull") => "file-uploaded",
            ("SharePoint" or "OneDrive", "FileModified" or "FileModifiedExtended") => "file-edited",
            _ => null
        };
    }

    private static string? Scalar(JsonElement value) => value.ValueKind switch
    { JsonValueKind.String => value.GetString(), JsonValueKind.Number => value.GetRawText(), _ => null };

    private static string AuthenticationStep(JsonElement step, bool includeDetails = false)
    {
        var method = EventNormalizer.First(step, ["authenticationMethod"]) ?? "Method not reported";
        if (includeDetails && EventNormalizer.First(step, ["authenticationMethodDetail"]) is { } detail) method += " (" + detail + ")";
        var result = EventNormalizer.Field(step, "succeeded").ValueKind switch
        { JsonValueKind.True => "Succeeded", JsonValueKind.False => "Failed", _ => "Result not reported" };
        var description = method + ": " + result;
        if (EventNormalizer.First(step, ["authenticationStepResultDetail"]) is { } reason) description += " — " + reason.TrimEnd('.');
        if (includeDetails && EventNormalizer.First(step, ["authenticationStepRequirement"]) is { } requirement) description += "; " + requirement;
        return description;
    }

    private static string? PropertyText(JsonElement value)
    {
        var text = value.ValueKind switch { JsonValueKind.True => "True", JsonValueKind.False => "False", _ => Scalar(value) };
        return string.IsNullOrWhiteSpace(text) ? null : text;
    }

    private static string[] MailRecipients(JsonElement value)
    {
        var entries = value.ValueKind == JsonValueKind.Array ? value.EnumerateArray().ToArray() : [value];
        return entries.Select(entry => {
            if (entry.ValueKind == JsonValueKind.String) return entry.GetString();
            var address = EventNormalizer.First(entry, ["Address", "address", "emailAddress.address", "EmailAddress.Address"]);
            var name = EventNormalizer.First(entry, ["Name", "name", "emailAddress.name", "EmailAddress.Name"]);
            return address is null ? name : name is null || name == address ? address : name + " <" + address + ">";
        }).Where(value => !string.IsNullOrWhiteSpace(value)).Select(value => value!).ToArray();
    }

    private static long? NonnegativeInteger(JsonElement value) =>
        long.TryParse(Scalar(value), NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number >= 0 ? number : null;

    private static string Preview(string value, int limit) => value.Length <= limit ? value : value[..limit] + "…";

    private static JsonDocument? ReadAlertData(string? value)
    {
        if (value is null || value.Length > 262144) return null;
        try { return JsonDocument.Parse(value); } catch (JsonException) { return null; }
    }

    private static string? Join(IEnumerable<string> values)
    {
        var list = values.Where(v => !string.IsNullOrWhiteSpace(v)).ToArray();
        if (list.Length == 0) return null;
        return string.Join("; ", list.Take(12)) + (list.Length > 12 ? $"; {list.Length - 12} more in raw record" : "");
    }

    private static string OperationTitle(string operation) => operation switch
    {
        "FileAccessed" => "File accessed", "FileAccessedExtended" => "File access continued", "FilePreviewed" => "File previewed", "FileDownloaded" => "File downloaded", "FileUploaded" => "File uploaded",
        "FileModified" => "File modified", "FileModifiedExtended" => "File modification continued", "FolderCreated" => "Folder created",
        "FileDeleted" => "File deleted", "FileRecycled" => "File recycled",
        "FileRenamed" => "File renamed", "FileMoved" => "File moved", "FileCopied" => "File copied",
        "FileSyncUploadedFull" => "File synced to cloud", "FileSyncDownloadedFull" => "File synced from cloud",
        "SharingSet" => "Sharing changed", "SharingInvitationCreated" => "Sharing invitation created",
        "AnonymousLinkCreated" => "Anonymous sharing link created", "MailItemsAccessed" => "Mail items accessed",
        "PageViewed" => "Page viewed", "PageViewedExtended" => "Page view continued",
        "UserLoggedIn" => "User sign-in recorded", "UserLoginFailed" => "User sign-in failure recorded",
        "New-InboxRule" => "Inbox rule created", "Set-InboxRule" => "Inbox rule updated", "Remove-InboxRule" => "Inbox rule removed",
        "Send" => "Mail sent", "SendAs" => "Mail sent as another user", "SendOnBehalf" => "Mail sent on behalf",
        _ => operation
    };
}
