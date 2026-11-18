using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class UserBehaviorChecks
{
    public static void Run(Action<bool, string> check)
    {
        SecurityEvent Microsoft(string operation, string workload, object? status = null, string? actor = "alex@example.com", string? itemType = null) =>
            EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", Operation = operation,
                Workload = workload, ResultStatus = status, UserId = actor, ItemType = itemType, MailboxOwnerUPN = "owner@example.com", Id = "native-id" }), "endpoint_data", new());
        check(new[] { "Send", "SendAs", "SendOnBehalf" }.All(op => Microsoft(op, "Exchange", "Succeeded").BehaviorCategories.Single() == "email-sent"),
            "behavior counts Exchange send operations, including delegated sends, by the reported actor");
        check(new[] { "MailItemsAccessed", "Create", "TIMailData" }.All(op => Microsoft(op, "Exchange").BehaviorCategories.Count == 0) &&
            Microsoft("Send", "ThreatIntelligence").BehaviorCategories.Count == 0,
            "mail access, item creation, incoming threats and unrelated workloads are never email sends");
        check(new object[] { "Failed", "False", false, "PartiallySucceeded", "unknown", 5 }.All(status => Microsoft("Send", "Exchange", status).BehaviorCategories.Count == 0) &&
            new object[] { "Succeeded", "Success", true, 0 }.All(status => Microsoft("Send", "Exchange", status).BehaviorCategories.Count == 1),
            "explicit failed, partial and unknown outcomes cannot inflate completed behavior counts");
        check(Microsoft("FileDownloaded", "SharePoint").BehaviorCategories.Single() == "file-downloaded",
            "a reported file operation without a result field remains recorded audit evidence");
        check(new[] { "SharePoint", "OneDrive" }.All(workload => new[] { "FileAccessed", "FileAccessedExtended", "FilePreviewed" }
            .All(operation => Microsoft(operation, workload).BehaviorCategories.Single() == "file-opened")),
            "file opens includes recorded Microsoft access, continued access and previews for both cloud file workloads");
        check(new[] { "PageViewed", "PagePrefetched", "PageViewedExtended", "FileDownloaded", "FileSyncDownloadedFull", "FileModified", "SharingSet" }
            .All(operation => !Microsoft(operation, "OneDrive").BehaviorCategories.Contains("file-opened")) &&
            Microsoft("FileAccessed", "Exchange").BehaviorCategories.Count == 0 &&
            Microsoft("FileAccessed", "OneDrive", "Failed").BehaviorCategories.Count == 0 &&
            new[] { "Folder", "List", "Site" }.All(type => Microsoft("FileAccessed", "SharePoint", itemType: type).BehaviorCategories.Count == 0),
            "file opens excludes unrelated operations, site pages, explicit failures and non-file items");
        check(Microsoft("FileAccessedExtended", "OneDrive").Title == "File access continued" &&
            Microsoft("FilePreviewed", "SharePoint").Interpretation!.Contains("do not prove"),
            "continued access is labeled separately and Microsoft preview evidence does not claim a person read the document");
        var untitledAccess = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", Operation = "FileAccessed",
            Workload = "OneDrive", UserId = "alex@example.com", ObjectId = "https://example.com/files/plan.docx" }), "endpoint_data", new());
        check(untitledAccess.Title.Contains("https://example.com/files/plan.docx") && FileEvidence.Read(untitledAccess).Single().File.Name == "plan.docx",
            "Microsoft access without SourceFileName retains its reported document location in the timeline and file pivot");
        check(new[] { "SharingSet", "SharingInvitationCreated", "AnonymousLinkCreated", "SecureLinkCreated", "CompanyLinkCreated", "AddedToSecureLink" }
            .All(op => Microsoft(op, "SharePoint").BehaviorCategories.Single() == "sharing") &&
            new[] { "SharingRevoked", "AnonymousLinkUsed", "SharingInvitationAccepted", "AnonymousLinkRemoved" }
            .All(op => Microsoft(op, "SharePoint").BehaviorCategories.Count == 0),
            "sharing counts grants, invitations and link creation rather than revocations or recipient use");
        check(Microsoft("FileRecycled", "OneDrive").BehaviorCategories.Single() == "file-deleted" &&
            Microsoft("FileSyncUploadedFull", "OneDrive").BehaviorCategories.Single() == "file-uploaded" &&
            Microsoft("FileSyncDownloadedFull", "OneDrive").BehaviorCategories.Single() == "file-downloaded" &&
            Microsoft("FileModifiedExtended", "OneDrive").BehaviorCategories.Single() == "file-edited" &&
            Microsoft("FolderDeleted", "OneDrive").BehaviorCategories.Count == 0,
            "file categories include recycle, sync and extended edits without relabeling folder deletion");
        var delegated = Microsoft("SendAs", "Exchange");
        check(delegated.Account == "alex@example.com" && delegated.Account != "owner@example.com" &&
            delegated.BehaviorId == "native-id" && !delegated.IsDetection,
            "behavior attribution preserves the delegate actor and stable native ID without changing severity or detection");
        var raw = JsonSerializer.SerializeToElement(new { event_type = "office365_events", id = "collector-id",
            message_raw = "{\"Id\":\"native-original\",\"Operation\":\"Send\",\"Workload\":\"Exchange\",\"UserId\":\"alex@example.com\"}" });
        var embedded = EventNormalizer.Normalize(raw, "endpoint_data", new());
        check(embedded.BehaviorId == "native-original" && embedded.BehaviorCategories.Single() == "email-sent" && embedded.Raw.GetRawText() == raw.GetRawText(),
            "behavior deduplication uses the native audit ID while retaining every original field");
        check(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", id = "collector-only", Operation = "Send", Workload = "Exchange" }),
            "endpoint_data", new()).BehaviorId is null, "an ingestion ID is not promoted to a native behavior ID");

        var nativeSignIn = JsonSerializer.SerializeToElement(new { parser = "azure_auditlogs_signins", id = "collector-id", message_raw = JsonSerializer.Serialize(new {
            id = "native-sign-in", userPrincipalName = "alex@example.com", createdDateTime = "2026-11-12T12:00:00Z", status = new { errorCode = 70016 } }) });
        var signIn = EventNormalizer.Normalize(nativeSignIn, "endpoint_data", new());
        check(signIn.IsAuthentication && signIn.SignInId == "native-sign-in" && signIn.BehaviorId == "native-sign-in" &&
            new[] { "UserLoggedIn", "UserLoginFailed" }.All(op => Microsoft(op, "AzureActiveDirectory", "Failed").BehaviorId == "native-id"),
            "authentication counting retains native sign-in and audit IDs for pending and unsuccessful records");
        check(EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", id = "collector-only", Operation = "UserLoginFailed", UserId = "alex@example.com" }),
            "endpoint_data", new()).BehaviorId is null,
            "authentication counting never substitutes an ingestion ID for a missing native audit ID");

        object Param(string name, object value) => value is bool flag ? new { name, boolValue = flag } : (object)new { name, value = value.ToString() };
        object DriveEvent(string name, params object[] parameters) => new { name, parameters };
        SecurityEvent Google(params object[] events) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "google_workspace",
            actor = new { email = "alex@example.com" }, id = new { applicationName = "drive", customerId = "customer", uniqueQualifier = "12345678901234567890", time = "2026-11-12T12:00:00Z" }, events }), "endpoint_data", new());
        var mixed = Google(DriveEvent("download"), DriveEvent("download"), DriveEvent("upload"), DriveEvent("edit"), DriveEvent("trash"));
        check(mixed.BehaviorCategories.Count == 4 && mixed.BehaviorCategories.Contains("file-deleted") && mixed.BehaviorId!.Contains("12345678901234567890"),
            "multi-event Google records count once per behavior category and retain precise native identity");
        check(Google(DriveEvent("download", Param("primary_event", false)), DriveEvent("delete", Param("doc_type", "folder"))).BehaviorCategories.Count == 0,
            "Google side effects and known folder operations do not become file actions");
        var viewed = Google(DriveEvent("view", Param("primary_event", true), Param("doc_type", "document"), Param("doc_title", "Project plan"), Param("doc_id", "plan-id")));
        check(viewed.BehaviorCategories.Single() == "file-opened" && viewed.Title == "Drive file viewed: Project plan" &&
            viewed.Account == "alex@example.com" && FileEvidence.Read(viewed).Single().File.DocumentId == "plan-id",
            "Google Docs views identify the actual document and actor for the file investigation action");
        var previewed = Google(DriveEvent("preview", Param("doc_title", "Budget.xlsx"), Param("doc_id", "budget-id")));
        check(previewed.BehaviorCategories.Single() == "file-opened" && previewed.Title == "Drive file previewed: Budget.xlsx" &&
            FileEvidence.Read(previewed).Single().Category == "access" && FileEvidence.Category("FileAccessedExtended") == "access",
            "Google previews and continued Microsoft access retain access categorization when investigating the file");
        check(Google(DriveEvent("view", Param("primary_event", false)), DriveEvent("preview", Param("doc_type", "folder")),
            DriveEvent("view", Param("doc_type", "shared_drive")), DriveEvent("view", Param("event_result", "failure")),
            DriveEvent("preview", Param("event_result", "unknown"))).BehaviorCategories.Count == 0 &&
            !Google(DriveEvent("download"), DriveEvent("edit")).BehaviorCategories.Contains("file-opened"),
            "Google file opens excludes side effects, folders, failed or unknown outcomes and download or edit inferences");
        check(Google(DriveEvent("view", Param("doc_id", "untitled-id"))).Title.Contains("untitled-id") &&
            Google(DriveEvent("view", Param("doc_title", "Plan")), DriveEvent("preview", Param("doc_title", "Budget"))).Summary.Contains("previewed: Budget"),
            "missing titles retain document IDs and multi-event summaries name the viewed documents");
        check(Google(DriveEvent("change_user_access", Param("old_value", "none"), Param("new_value", "can_view"))).BehaviorCategories.Single() == "sharing" &&
            Google(DriveEvent("change_user_access", Param("old_value", "can_edit"), Param("new_value", "none"))).BehaviorCategories.Count == 0 &&
            Google(DriveEvent("change_user_access", Param("new_value", "can_view"))).BehaviorCategories.Count == 0,
            "Google sharing requires an explicit new grant instead of guessing from a generic access-change event");
        check(Google(DriveEvent("change_document_visibility", Param("visibility_change", "external"))).BehaviorCategories.Single() == "sharing" &&
            Google(DriveEvent("change_document_visibility", Param("visibility_change", "internal"))).BehaviorCategories.Count == 0,
            "Google visibility counts expansion to external sharing rather than restriction");
        check(Google(Enumerable.Repeat(DriveEvent("unmapped_event"), 12).Append(DriveEvent("view")).ToArray()).BehaviorCategories.Single() == "file-opened",
            "behavior classification reads all native events even beyond the inspector's fact display limit");
        SecurityEvent Login(string name) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "google_workspace",
            actor = new { email = "alex@example.com" }, id = new { applicationName = "login", customerId = "customer", uniqueQualifier = "12345678901234567890", time = "2026-11-12T12:00:00Z" },
            events = new[] { new { name } } }), "endpoint_data", new());
        check(new[] { "login_success", "login_failure", "login_challenge", "login_verification" }.All(name => {
            var login = Login(name);
            return login.IsAuthentication && login.BehaviorId == "[\"customer\",\"login\",\"2026-11-12T12:00:00Z\",\"12345678901234567890\"]";
        }) && !Login("logout").IsAuthentication && Login("logout").BehaviorId is null,
            "Google authentication counts retain the complete native activity identity for every outcome and exclude logout");
    }
}
