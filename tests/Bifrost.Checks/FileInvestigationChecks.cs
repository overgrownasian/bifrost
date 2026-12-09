using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;

internal static class FileInvestigationChecks
{
    internal const string DocumentId = "11111111-2222-3333-4444-555555555555";
    internal static SecurityEvent Microsoft(string operation = "SharingSet", string? id = DocumentId, string name = "Plan.docx",
        string target = "reader@example.net", string result = "Succeeded") =>
        EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "office365_events", message_raw = JsonSerializer.Serialize(new {
            Workload = "SharePoint", Operation = operation, SourceFileName = name, ListItemUniqueId = id, SiteUrl = "https://example.sharepoint.com/sites/Research",
            ObjectId = "https://example.sharepoint.com/sites/Research/Shared Documents/" + name, UserId = "alex@example.com",
            TargetUserOrGroupName = target, Role = "Read", CreationTime = DateTimeOffset.UtcNow.AddMinutes(-10), ResultStatus = result
        }) }), "endpoint_data", new());
    internal static SecurityEvent Google(string id = "CaseSensitiveDocument", string name = "Plan.docx", string operation = "change_user_access", string permission = "can_view", string? type = null) =>
        EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "google_workspace", message_raw = JsonSerializer.Serialize(new {
            id = new { applicationName = "drive", time = DateTimeOffset.UtcNow.AddMinutes(-20) }, actor = new { email = "alex@example.com" },
            events = new[] { new { name = operation, parameters = new[] { new { name = "doc_id", value = id }, new { name = "doc_title", value = name },
                new { name = "owner", value = "owner@example.com" }, new { name = "target_user", value = "reader@example.net" },
                new { name = "new_value", value = permission }, new { name = "visibility", value = "private" }, new { name = "doc_type", value = type } } } }
        }) }), "endpoint_data", new());
    public static async Task Run(Action<bool, string> check)
    {
        var direct = FileEvidence.DirectTarget("CaseSensitiveDocument")!;
        var empty = new InvestigationResult(direct.SearchValue, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow, false, [], [], 0) { FileTarget = direct };
        var emptyFile = FileEvidence.Group(empty).Single();
        check(direct.Provider == "Google Drive" && direct.DocumentId == "CaseSensitiveDocument" && emptyFile.EventIds.Length == 0 &&
            emptyFile.FirstSeen is null && emptyFile.CreatedAt is null && emptyFile.Owners.Length == 0,
            "direct Google IDs create an investigable file without inventing audit events, owners or dates");
        check(FileEvidence.Group(empty with { Events = [Google()] }).Single().Key == emptyFile.Key &&
            FileEvidence.Group(JsonSerializer.Deserialize<InvestigationResult>(JsonSerializer.Serialize(empty))!).Single().Key == emptyFile.Key,
            "direct file identity survives navigation serialization and joins the exact matching audit file");
        check(new[] { "report.pdf", DocumentId, new string('a', 32), new string('f', 64), "../CaseSensitiveDocument", "CaseSensitiveDocument?x=y" }
            .All(value => FileEvidence.DirectTarget(value) is null), "filenames, GUIDs, hashes and malformed IDs remain audit searches rather than guessed provider identities");
        check(FileEvidence.DirectTarget("https://docs.google.com/document/d/AbC_0123-test/edit")?.DocumentId == "AbC_0123-test" &&
            FileEvidence.DirectTarget("https://docs.google.com.evil.test/document/d/CaseSensitiveDocument/edit") is null,
            "explicit Google file URLs preserve short case-sensitive IDs and reject spoofed providers");
        var microsoftTarget = FileEvidence.DirectTarget("https://example.sharepoint.com/sites/Research/Shared%20Documents/Plan.docx?web=1")!;
        var microsoftEmpty = empty with { FileTarget = microsoftTarget };
        var microsoftSeed = FileEvidence.Group(microsoftEmpty).Single();
        check(microsoftTarget.Provider == "Microsoft 365" && FileEvidence.FindSelected(
            FileEvidence.Group(microsoftEmpty with { Events = [Microsoft()] }), microsoftSeed)?.Identity.DocumentId == DocumentId,
            "a directly looked-up Microsoft path can gain an unambiguous native identity from audit history");
        check(FileEvidence.FindSelected(FileEvidence.Group(microsoftEmpty with { Events = [Microsoft(), Microsoft(id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")] }), microsoftSeed)?.EventIds.Length == 0,
            "ambiguous Microsoft path history never attaches a different file's events to the direct lookup");
        var verified = microsoftEmpty with { FileTarget = microsoftTarget with { DocumentId = DocumentId } };
        check(FileEvidence.Group(verified with { Events = [Microsoft(id: null)] }).Single().EventIds.Length == 1 &&
            FileEvidence.Group(verified with { Events = [Microsoft(id: null)] }).Single().Identity.DocumentId == DocumentId,
            "provider-verified IDs retain unambiguous path-only audit evidence without manufacturing a record");
        check(FileEvidence.Group(verified with { Events = [Microsoft(id: null), Microsoft(id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")] })
            .Single(file => file.Identity.DocumentId == DocumentId).EventIds.Length == 0,
            "a provider's current ID cannot absorb audit history for a different file at the same location");
        foreach (var link in new[] {
            "https://docs.google.com/document/d/CaseSensitiveDocument/edit?usp=sharing",
            "https://docs.google.com/spreadsheets/u/0/d/CaseSensitiveDocument/edit#gid=0",
            "https://docs.google.com/presentation/d/CaseSensitiveDocument/view",
            "https://drive.google.com/file/d/CaseSensitiveDocument/view?resourcekey=test",
            "https://drive.google.com/open?id=CaseSensitiveDocument" })
            check(FileEvidence.LinkSearchValue(link) == "CaseSensitiveDocument" &&
                FileEvidence.Matches(Google(), FileEvidence.LinkSearchValue(link)!),
                "Google email file links preserve the native ID and match Drive audit records regardless of editor URL");
        foreach (var link in new[] {
            "https://example.sharepoint.com/sites/Research/Shared%20Documents/Plan.docx?web=1",
            "https://example.sharepoint.com/:w:/r/sites/Research/Shared%20Documents/Plan.docx?d=extra&csf=1" })
            check(FileEvidence.LinkSearchValue(link) == "https://example.sharepoint.com/sites/Research/Shared%20Documents/Plan.docx" &&
                FileEvidence.Matches(Microsoft(), FileEvidence.LinkSearchValue(link)!),
                "SharePoint email file links remove viewing parameters and sharing prefixes to match audit paths");
        var documentLink = "https://example.sharepoint.com/:w:/r/sites/Research/_layouts/15/Doc.aspx?sourcedoc=%7B" + DocumentId + "%7D&file=Plan.docx";
        check(FileEvidence.LinkSearchValue(documentLink) == DocumentId && FileEvidence.Matches(Microsoft(), FileEvidence.LinkSearchValue(documentLink)!),
            "SharePoint document viewer links investigate the native ID rather than the viewer page or filename");
        check(new[] { "https://docs.google.com/", "https://docs.google.com/document/d/e/published-document/pub",
            "https://drive.google.com/drive/folders/folder-id", "https://drive.google.com/open?id=one-id&id=two-id",
            "https://docs.google.com/document/d/bad%2Fid/edit", "https://docs.google.com.evil.test/document/d/document-id/edit",
            "https://user@docs.google.com/document/d/document-id/edit", "http://docs.google.com/document/d/document-id/edit",
            "https://docs.google.com:444/document/d/document-id/edit", "https://example.sharepoint.com/sites/Research",
            "https://example.sharepoint.com/sites/Research/Forms/AllItems.aspx", "https://example.sharepoint.com/:f:/r/folder.name",
            "https://example.sharepoint.com/:w:/s/Research/opaque-token", "https://example.sharepoint.com/_layouts/15/Doc.aspx?sourcedoc=invalid",
            "https://example.sharepoint.com.evil.test/sites/Research/Plan.docx", "https://example.test/Plan.docx" }
            .All(link => FileEvidence.LinkSearchValue(link) is null),
            "file link pivots reject spoofed hosts, unsafe URLs, folders and links without a recoverable file identity");
        var shared = Microsoft();
        var file = FileEvidence.Group([shared]).Single();
        check(file.Identity.DocumentId == DocumentId && file.Identity.Provider == "Microsoft 365" && file.Observations.Single().AccessTarget == "reader@example.net" &&
            file.Observations.Single().AccessChange == "Granted" && file.CreatedAt is null, "file sharing maps the native ID, target and grant without inventing creation time");
        check(FileEvidence.Group([shared, Microsoft("FileRenamed", name: "New plan.docx")]).Count == 1 &&
            FileEvidence.Group([shared, Microsoft(id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")]).Count == 2,
            "renamed files stay together while different document IDs with the same name stay separate");
        var orphan = Microsoft("FileAccessed", null);
        check(FileEvidence.FindSelected(FileEvidence.Group([shared, orphan]), FileEvidence.Group([orphan]).Single())?.Identity.DocumentId == DocumentId,
            "path-only file selection follows its original evidence when broader history supplies a native ID");
        check(FileEvidence.Group([shared, orphan]).Single().EventIds.Length == 2 &&
            FileEvidence.Group([shared, orphan, Microsoft(id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")]).Count == 3,
            "exact locations bridge missing IDs only when the loaded evidence has one unambiguous document ID");
        check(FileEvidence.Read(Microsoft("SharingRevoked")).Single().AccessChange == "Removed" &&
            FileEvidence.Read(Microsoft("SharingInvitationCreated")).Single().AccessChange == "Invited" &&
            FileEvidence.Read(Microsoft(result: "Failed")).Single().Failed,
            "invitations, revocations and failed grants remain different observations");
        var google = Google();
        foreach (var (type, editor) in new[] { ("document", "document"), ("spreadsheet", "spreadsheets"), ("presentation", "presentation") })
            check(FileEvidence.DocumentUrl(FileEvidence.Read(Google(id: "AbC_0123-test", type: type)).Single().File) == "https://docs.google.com/" + editor + "/d/AbC_0123-test/edit",
                "Google " + type + " links reconstruct the correct editor from embedded audit fields and preserve ID case");
        check(FileEvidence.DocumentUrl(FileEvidence.Read(google).Single().File) == "https://drive.google.com/file/d/CaseSensitiveDocument/view" &&
            FileEvidence.DocumentUrl(FileEvidence.Read(Google(type: "pdf")).Single().File) == "https://drive.google.com/file/d/CaseSensitiveDocument/view",
            "other and unknown Google file types retain a Drive viewer link without guessing an editor");
        check(new[] { "", "../other", "a/b", "id?redirect=evil", "id#fragment", "bad id", new string('a', 257) }.All(id =>
            FileEvidence.DocumentUrl(FileEvidence.Read(Google(id: id, type: "document")).Single().File) is null),
            "missing and malformed document IDs remain evidence but never become guessed or injectable links");
        check(FileEvidence.DocumentUrl(FileEvidence.Read(shared).Single().File) == "https://example.sharepoint.com/sites/Research/Shared%20Documents/Plan.docx" &&
            FileEvidence.DocumentUrl(new("Microsoft 365", "Personal", Location: "https://onedrive.live.com/?id=123")) is not null,
            "Microsoft document links preserve complete SharePoint and OneDrive locations");
        check(new[] { "javascript:alert(1)", "http://example.sharepoint.com/doc", "https://example.sharepoint.com.evil.test/doc", "https://user@example.sharepoint.com/doc", "https://example.sharepoint.com:444/doc", "file:///C:/secret" }
            .All(url => FileEvidence.DocumentUrl(new("Microsoft 365", "Document", Location: url)) is null) &&
            FileEvidence.DocumentUrl(new("Endpoint", "File", Location: "https://example.sharepoint.com/doc")) is null &&
            FileEvidence.DocumentUrl(new("Google Drive", "File", Location: "https://docs.google.com.evil.test/doc")) is null,
            "document actions reject non-provider hosts, unsafe schemes, credentials, ports and endpoint paths");
        check(FileEvidence.Group([google, Google(name: "Renamed plan.docx"), Google("differentDocument")]).Count == 2 &&
            FileEvidence.Read(google).Single().Owner == "owner@example.com" && FileEvidence.Read(Google(permission: "none")).Single().AccessChange == "Removed",
            "Google file identity survives renames and preserves owner and permission removal evidence");
        check(InvestigationSearch.Matches(google, "CaseSensitiveDocument", InvestigationKind.File) &&
            !InvestigationSearch.Matches(google, "casesensitivedocument", InvestigationKind.File) &&
            InvestigationSearch.Matches(shared, "Plan.docx", InvestigationKind.File) && InvestigationSearch.Matches(shared, DocumentId, InvestigationKind.File),
            "standalone searches match complete filenames and IDs with case-sensitive Google document IDs");
        var narrative = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { Subject = "Plan.docx", description = DocumentId, UserId = "alex" }), "endpoint_data", new());
        check(!FileEvidence.Read(narrative).Any() && !InvestigationSearch.Matches(narrative, "Plan.docx", InvestigationKind.File),
            "email subjects and narrative mentions never create a file investigation target");
        var raw = shared.Raw.GetRawText(); FileEvidence.Group([shared]); FileEvidence.Read(shared);
        check(shared.Raw.GetRawText() == raw && FileEvidence.Group([shared, Google()]).Count == 2,
            "file grouping preserves original records and separates hosting providers");
        var multiNative = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(google.Raw.GetProperty("message_raw").GetString()!)!;
        using var second = JsonDocument.Parse(Google("anotherDocument").Raw.GetProperty("message_raw").GetString()!);
        multiNative["events"] = JsonSerializer.SerializeToElement(new[] { multiNative["events"][0], second.RootElement.GetProperty("events")[0] });
        var multi = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { event_type = "google_workspace", message_raw = JsonSerializer.Serialize(multiNative) }), "endpoint_data", new());
        check(FileEvidence.Read(multi).Count == 2 && FileEvidence.Group([multi]).All(group => group.EventIds.Single() == multi.Id),
            "multi-document Google records offer separate file choices while preserving the shared original");
        check(FileEvidence.Group([Google(operation: "create"), Google(operation: "view")]).Single().CreatedAt is not null &&
            FileEvidence.Group([Google(operation: "upload")]).Single().CreatedAt is null,
            "creation events establish creation evidence but uploads and first sightings do not");
        await ProviderChecks(check);
    }
    private static async Task ProviderChecks(Action<bool, string> check)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["MicrosoftGraph:TenantId"] = Guid.NewGuid().ToString(), ["MicrosoftGraph:ClientId"] = Guid.NewGuid().ToString(),
            ["MicrosoftGraph:ClientSecret"] = "fixture"
        }).Build();
        var handler = new ProviderHandler();
        var factory = new Clients(handler);
        var service = new FileAccessService(factory, new(config), config, new(false));
        var identity = FileEvidence.Read(Microsoft()).Single().File;
        var current = await service.LoadAsync(identity, default);
        check(current.Status == "available" && current.DocumentId == DocumentId && current.CreatedAt == DateTimeOffset.Parse("2025-01-01T00:00:00Z") &&
            current.Permissions.Any(p => p.Principal == "owner@example.com") && current.Permissions.Any(p => p.Type == "Sharing link"),
            "Microsoft file lookup resolves a document library and returns current metadata and permission principals");
        check(current.Permissions.Any(permission => permission.LinkScope == "organization" && permission.PreventsDownload && permission.ExpiresAt is null) &&
            FileSharing.Summarize(current).Audiences.Any(audience => audience.Audience == "Anyone in the organization with the link" && audience.Access == "Can view"),
            "Microsoft scope and download restrictions survive normalization and its no-expiry sentinel remains active");
        check(handler.Requests.All(uri => uri.Host is "login.microsoftonline.com" or "graph.microsoft.com") &&
            handler.Requests.All(uri => !uri.AbsolutePath.EndsWith("/content")), "file metadata lookup never downloads content or follows file URLs outside the provider API");
        handler.Requests.Clear(); handler.WrongId = true;
        var wrong = await service.LoadAsync(identity, default);
        check(wrong.Status == "unavailable" && handler.Requests.All(uri => !uri.AbsolutePath.EndsWith("/permissions")),
            "a reused Microsoft file path with a different document ID cannot supply permissions for the investigated file");
        handler.WrongId = false; handler.Forbidden = true;
        check((await service.LoadAsync(identity, default)).Message.Contains("Sites.Read.All"),
            "permission denial explains the required Graph grant without claiming the file is private");
        handler.Forbidden = false; handler.BadContinuation = true;
        check((await service.LoadAsync(identity, default)).Status == "unavailable" && handler.Requests.All(uri => uri.Host != "attacker.example"),
            "untrusted continuation URLs cannot receive the Graph access token");
        handler.BadContinuation = false;
        check((await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default)).Message.Contains("GOOGLE_DRIVE_SERVICE_ACCOUNT_PATH"),
            "Google files retain an explicit setup state when Drive credentials are absent");
        var path = Path.Combine(Path.GetTempPath(), "bifrost-file-auth-" + Guid.NewGuid().ToString("N") + ".json");
        using var rsa = RSA.Create(2048);
        try
        {
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(new { type = "service_account", client_email = "fixture@project.iam.gserviceaccount.com", private_key = rsa.ExportPkcs8PrivateKeyPem() }));
            config["GoogleDrive:ServiceAccountPath"] = path; config["GoogleDrive:DelegatedUser"] = "reviewer@example.com";
            var snapshot = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
            check(snapshot.Status == "available" && snapshot.Owners!.Contains("owner@example.com") && snapshot.Permissions.Count == 2 &&
                snapshot.CheckedAs == "owner@example.com" && handler.GoogleSubjects.SequenceEqual(["reviewer@example.com", "owner@example.com"]) &&
                handler.GooglePermissionSubjects.All(subject => subject == "owner@example.com") &&
                handler.GoogleClaims?.GetProperty("scope").GetString() == "https://www.googleapis.com/auth/drive.metadata.readonly",
                "Google lookup discovers and verifies the owner, uses their identity for every permission page and retains the read-only metadata scope");
            check(snapshot.Permissions.Any(permission => permission.Type == "domain" && permission.AllowFileDiscovery == true) &&
                handler.Requests.Where(uri => uri.AbsolutePath.EndsWith("/permissions") && uri.Host == "www.googleapis.com")
                    .All(uri => uri.Query.Contains("allowFileDiscovery") && uri.Query.Contains("includePermissionsForView=published")),
                "Google permission pagination requests discovery and published views and preserves explicit discovery values");
            handler.GooglePermissionPayload = "{\"permissions\":[{\"type\":\"anyone\",\"role\":\"publishedReader\",\"view\":\"published\",\"allowFileDiscovery\":false}]}";
            var published = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
            check(published.Permissions.Single().View == "published" && published.Permissions.Single().AllowFileDiscovery == false &&
                FileSharing.Summarize(published).Audiences.Single().Access == "Can view the published version",
                "Google published-view permissions survive normalization and cannot be mistaken for editing the source file");
            handler.GooglePermissionPayload = null;
            var directFile = FileEvidence.Group(new InvestigationResult("CaseSensitiveDocument", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow,
                false, [], [], 0) { FileTarget = FileEvidence.DirectTarget("CaseSensitiveDocument") }).Single();
            var directSnapshot = await service.LoadAsync(directFile, default);
            check(directSnapshot.Status == "available" && directSnapshot.Name == "Plan.docx" && directSnapshot.Permissions.Count == 2 && directFile.EventIds.Length == 0,
                "current Google metadata and permissions load by document ID with no audit evidence in the time window");
            await OwnerChecks(service, handler, config, check);
            foreach (var (code, description, expected) in new[] {
                ("unauthorized_client", "Client is unauthorized", "numeric client_id"),
                ("access_denied", "Scope denied", "requested scope was denied"),
                ("admin_policy_enforced", "Policy denied", "administrator policy"),
                ("invalid_grant", "Invalid email or User ID.", "user was not recognized"),
                ("invalid_grant", "Not a valid email", "user was not recognized"),
                ("invalid_grant", "Invalid JWT Signature.", "key signature"),
                ("invalid_grant", "Token must be a short-lived token and in a reasonable timeframe", "UTC date and time"),
                ("invalid_grant", "Unrecognized reason", "authentication assertion"),
                ("invalid_client", "Invalid client", "service-account identity"),
                ("deleted_client", "Deleted client", "client was deleted"),
                ("disabled_client", "Disabled client", "key is disabled"),
                ("invalid_scope", "Invalid OAuth scope", "rejected the requested scope"),
                ("org_internal", "Internal client", "restricted this client") })
            {
                handler.Requests.Clear();
                handler.GoogleErrorBody = JsonSerializer.Serialize(new { error = code, error_description = description + " DO_NOT_ECHO_PRIVATE_DATA", access_token = "DO_NOT_ECHO_PRIVATE_DATA" });
                var failed = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
                check(failed.Status == "unavailable" && failed.Message.Contains("(" + code + ")") && failed.Message.Contains(expected) &&
                    failed.Message.Contains("Delegated user: reviewer@example.com") && !failed.Message.Contains("DO_NOT_ECHO") &&
                    handler.Requests.Count == 1 && handler.Requests.Single().Host == "oauth2.googleapis.com",
                    "Google " + code + " maps to actionable guidance, identifies the delegated user and does not expose the response body or request file data");
            }
            foreach (var body in new[] { "<html>DO_NOT_ECHO_PRIVATE_DATA</html>",
                JsonSerializer.Serialize(new { error = "DO_NOT_ECHO_PRIVATE_DATA", error_description = "private response" }), new string('x', 8193) })
            {
                handler.GoogleErrorBody = body;
                var failed = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
                check(failed.Message.Contains("HTTP 400") && !failed.Message.Contains("DO_NOT_ECHO") && failed.Message.Length < 400,
                    "unknown, non-JSON and oversized Google authorization failures retain a safe HTTP-status fallback");
            }
            config["GoogleDrive:DelegatedUser"] = null;
            var undelegated = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
            check(undelegated.Message.Contains("No delegated user is configured") && !handler.GoogleClaims!.Value.TryGetProperty("sub", out _),
                "Google authorization failures distinguish service-account access from user delegation");
            config["GoogleDrive:DelegatedUser"] = "fixture@project.iam.gserviceaccount.com";
            handler.Requests.Clear();
            var badUser = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
            check(badUser.Message.Contains("primary email") && handler.Requests.Count == 0,
                "a service-account email cannot be mistaken for the delegated Workspace user");
            config["GoogleDrive:DelegatedUser"] = "reviewer@example.com";
            handler.GoogleErrorBody = null;
            foreach (var body in new[] {
                "{\"error\":{\"errors\":[{\"reason\":\"accessNotConfigured\"}],\"message\":\"DO_NOT_ECHO_PRIVATE_DATA\"}}",
                "{\"error\":{\"details\":[{\"reason\":\"SERVICE_DISABLED\",\"metadata\":{\"private\":\"DO_NOT_ECHO_PRIVATE_DATA\"}}]}}" })
            {
                handler.Requests.Clear(); handler.GoogleApiErrorBody = body;
                var disabled = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
                check(disabled.Status == "unavailable" && disabled.Message.Contains("Drive API is disabled") && disabled.Message.Contains("drive.googleapis.com") &&
                    !disabled.Message.Contains("DO_NOT_ECHO") && handler.Requests.Count == 2 && !handler.Requests.Any(uri => uri.AbsolutePath.EndsWith("/permissions")),
                    "disabled Drive API errors explain project API activation separately from delegation without leaking provider text or claiming a file-access failure");
            }
            foreach (var body in new[] { "{\"error\":{\"errors\":[{\"reason\":\"unknownReason\"}]}}", "<html>DO_NOT_ECHO_PRIVATE_DATA</html>", new string('x', 8193) })
            {
                handler.GoogleApiErrorBody = body;
                var denied = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
                check(denied.Message.Contains("Google denied the file lookup") && !denied.Message.Contains("DO_NOT_ECHO"),
                    "other Google API denials retain file-access guidance and malformed responses remain safe");
            }
            handler.GoogleApiErrorBody = null;
            handler.GooglePermissionErrorBody = "{\"error\":{\"errors\":[{\"reason\":\"insufficientFilePermissions\"}],\"message\":\"DO_NOT_ECHO_PRIVATE_DATA\"}}";
            var partial = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
            check(partial.Status == "partial" && partial.Name == "Plan.docx" && partial.CreatedAt == DateTimeOffset.Parse("2025-01-01T00:00:00Z") &&
                partial.Owners!.Contains("owner@example.com") && partial.Permissions.Count == 0 && partial.CheckedAs == "owner@example.com" &&
                partial.Message.Contains("File metadata was retrieved") && partial.Message.Contains("permission list could not be verified") &&
                partial.Message.Contains("insufficientFilePermissions") && !partial.Message.Contains("DO_NOT_ECHO"),
                "Google permission-list denial preserves verified metadata and lookup identity without implying no sharing permissions exist");
            handler.GooglePermissionErrorAfterFirstPage = true;
            var laterDenial = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
            check(laterDenial.Status == "partial" && laterDenial.Name == "Plan.docx" && laterDenial.Permissions.Count == 1 &&
                laterDenial.Message.Contains("permission list could not be verified"),
                "permission pagination denial retains metadata and already returned principals with explicit incomplete coverage");
            handler.GoogleApiErrorBody = handler.GooglePermissionErrorBody;
            var noMetadata = await service.LoadAsync(FileEvidence.Read(Google()).Single().File, default);
            check(noMetadata.Status == "unavailable" && noMetadata.Name is null && noMetadata.CheckedAs == "reviewer@example.com" &&
                noMetadata.Message.Contains("insufficientFilePermissions"),
                "Google metadata denial remains unavailable rather than claiming partial metadata success");
        }
        finally { File.Delete(path); }
        var before = handler.Requests.Count;
        check((await new FileAccessService(factory, new(config), config, new(true)).LoadAsync(identity, default)).Status == "unavailable" && handler.Requests.Count == before,
            "local demo mode cannot query live file permissions");
    }
    private static async Task OwnerChecks(FileAccessService service, ProviderHandler handler, IConfiguration config, Action<bool, string> check)
    {
        var file = FileEvidence.Group([Google()]).Single();
        void ResetRequests() { handler.Requests.Clear(); handler.GoogleSubjects.Clear(); handler.GooglePermissionSubjects.Clear(); }
        ResetRequests();
        handler.GoogleReviewerMetadataStatus = HttpStatusCode.NotFound;
        var privateFile = await service.LoadAsync(file, default);
        check(privateFile.Status == "available" && privateFile.CheckedAs == "owner@example.com" &&
            handler.GoogleSubjects.SequenceEqual(["reviewer@example.com", "owner@example.com"]) && handler.GooglePermissionSubjects.All(subject => subject == "owner@example.com"),
            "an inaccessible private file uses its server-held audit owner and verifies ownership before reading permissions");
        ResetRequests();
        handler.GoogleReviewerMetadataStatus = HttpStatusCode.Forbidden;
        check((await service.LoadAsync(file, default)).Status == "available" && handler.GoogleSubjects.Count == 2,
            "Google metadata access denials can retry with the recorded internal owner");
        handler.GoogleReviewerMetadataStatus = null;
        ResetRequests();
        var stale = await service.LoadAsync(file.Identity, default, "former@example.com");
        check(stale.CheckedAs == "owner@example.com" && !handler.GoogleSubjects.Contains("former@example.com"),
            "current Google metadata takes precedence over a historical owner recorded in audit evidence");

        config["GoogleDrive:OwnerDomains:0"] = "example.com";
        config["GoogleDrive:OwnerDomains:1"] = "secondary.example";
        handler.GoogleOwnerEmail = "owner@SECONDARY.example";
        ResetRequests();
        var secondary = await service.LoadAsync(file.Identity, default);
        check(secondary.Status == "available" && secondary.CheckedAs == handler.GoogleOwnerEmail && handler.GoogleSubjects.Last() == handler.GoogleOwnerEmail,
            "explicit secondary Workspace domains allow owner delegation with exact case-insensitive domain matching");
        config["GoogleDrive:OwnerDomains:0"] = null; config["GoogleDrive:OwnerDomains:1"] = null;
        foreach (var external in new[] { "owner@example.net", "owner@example.com.evil.test", "owner@sub.example.com", "Owner <owner@example.com>", "fixture@project.iam.gserviceaccount.com" })
        {
            handler.GoogleOwnerEmail = external;
            ResetRequests();
            var restricted = await service.LoadAsync(file.Identity, default, "owner@example.com");
            check(restricted.CheckedAs == "reviewer@example.com" && handler.GoogleSubjects.SequenceEqual(["reviewer@example.com"]) &&
                restricted.Message.Contains("outside the configured Workspace owner domains"),
                "unapproved, malformed and service-account owners never become delegated identities: " + external);
        }
        handler.GoogleOwnerEmail = null;
        ResetRequests();
        var noOwner = await service.LoadAsync(file.Identity, default, "owner@example.com");
        check(noOwner.CheckedAs == "reviewer@example.com" && handler.GoogleSubjects.Count == 1 && noOwner.Message.Contains("did not return one identifiable owner"),
            "missing live ownership does not trigger impersonation from an audit hint when metadata is accessible");
        handler.GoogleOwnerEmail = "owner@example.com";
        handler.GoogleDriveId = "shared-drive";
        ResetRequests();
        var sharedDrive = await service.LoadAsync(file, default);
        check(sharedDrive.CheckedAs == "reviewer@example.com" && handler.GoogleSubjects.Count == 1 && sharedDrive.Message.Contains("Shared-drive files have no individual owner"),
            "shared-drive files retain the configured identity and never guess an individual owner");
        handler.GoogleDriveId = null;
        ResetRequests();
        handler.GoogleOwnerMetadataWrongId = true;
        var wrongFile = await service.LoadAsync(file, default);
        check(wrongFile.Status == "partial" && wrongFile.Name == "Plan.docx" && wrongFile.CheckedAs == "owner@example.com" &&
            wrongFile.Message.Contains("different document ID") && handler.GooglePermissionSubjects.Count == 0,
            "owner delegation cannot attach permissions from a different file and retains already verified metadata");
        handler.GoogleOwnerMetadataWrongId = false;
        handler.GoogleOwnerEmail = "new-owner@example.com";
        handler.GoogleReviewerMetadataStatus = HttpStatusCode.NotFound;
        ResetRequests();
        var changedOwner = await service.LoadAsync(file, default);
        check(changedOwner.Status == "unavailable" && changedOwner.CheckedAs == "owner@example.com" &&
            changedOwner.Message.Contains("did not confirm") && handler.GooglePermissionSubjects.Count == 0 && !handler.GoogleSubjects.Contains("new-owner@example.com"),
            "stale audit ownership stops at verification without reading permissions or following another identity");
        handler.GoogleOwnerEmail = "owner@example.com";

        var observed = file.Observations[0];
        var ambiguous = file with { Observations = [observed, observed with { Owner = "different@example.com" }] };
        ResetRequests();
        check((await service.LoadAsync(ambiguous, default)).Status == "unavailable" && handler.GoogleSubjects.Count == 1,
            "conflicting latest audit owners cannot choose an impersonation identity");
        ResetRequests();
        check((await service.LoadAsync(file with { Observations = [observed with { Failed = true }] }, default)).Status == "unavailable" && handler.GoogleSubjects.Count == 1,
            "failed audit events cannot establish an owner for delegation");
        ResetRequests();
        var latestFile = file with { Observations = [observed with { Owner = "former@example.com", Timestamp = observed.Timestamp!.Value.AddHours(-1) }, observed] };
        check((await service.LoadAsync(latestFile, default)).Status == "available" && handler.GoogleSubjects.Last() == "owner@example.com",
            "private-file delegation selects the latest successful audit owner rather than the first historical owner");
        handler.GoogleReviewerMetadataStatus = null;

        handler.GoogleOwnerErrorBody = "{\"error\":\"unauthorized_client\",\"error_description\":\"DO_NOT_ECHO_PRIVATE_DATA\"}";
        ResetRequests();
        var denied = await service.LoadAsync(file, default);
        check(denied.Status == "partial" && denied.Name == "Plan.docx" && denied.CheckedAs == "owner@example.com" &&
            denied.Message.Contains("unauthorized_client") && !denied.Message.Contains("DO_NOT_ECHO") && handler.GooglePermissionSubjects.Count == 0,
            "owner token rejection preserves known metadata, shows the attempted owner and never falls back silently or exposes provider text");
        handler.GoogleOwnerErrorBody = null;
        handler.GoogleApiErrorBody = "{\"error\":{\"errors\":[{\"reason\":\"accessNotConfigured\"}]}}";
        ResetRequests();
        check((await service.LoadAsync(file, default)).Message.Contains("Drive API is disabled") && handler.GoogleSubjects.Count == 1,
            "disabled APIs do not trigger owner impersonation even when an audit owner is available");
        handler.GoogleApiErrorBody = null;
        config["GoogleDrive:DelegatedUser"] = "owner@example.com";
        ResetRequests();
        check((await service.LoadAsync(file, default)).Status == "available" && handler.GoogleSubjects.SequenceEqual(["owner@example.com"]),
            "an existing owner identity is reused without a redundant token exchange");
        config["GoogleDrive:DelegatedUser"] = "reviewer@example.com";
        ResetRequests();
    }
    private sealed class Clients(HttpMessageHandler handler) : IHttpClientFactory
    { public HttpClient CreateClient(string name) => new(handler, disposeHandler: false); }
    private sealed class ProviderHandler : HttpMessageHandler
    {
        public List<Uri> Requests = [];
        public bool WrongId, Forbidden, BadContinuation;
        public JsonElement? GoogleClaims;
        public List<string?> GoogleSubjects = [], GooglePermissionSubjects = [];
        public string? GoogleOwnerEmail = "owner@example.com", GoogleDriveId, GoogleOwnerErrorBody;
        public HttpStatusCode? GoogleReviewerMetadataStatus;
        public bool GoogleOwnerMetadataWrongId;
        public string? GoogleErrorBody;
        public string? GoogleApiErrorBody;
        public string? GooglePermissionErrorBody;
        public string? GooglePermissionPayload;
        public bool GooglePermissionErrorAfterFirstPage;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!; Requests.Add(uri); object body;
            if (Forbidden && uri.Host == "graph.microsoft.com") return new(HttpStatusCode.Forbidden);
            if (uri.Host == "oauth2.googleapis.com")
            {
                var fields = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken));
                using var claims = JsonDocument.Parse(WebEncoders.Base64UrlDecode(fields["assertion"].ToString().Split('.')[1])); GoogleClaims = claims.RootElement.Clone();
                var subject = claims.RootElement.TryGetProperty("sub", out var delegated) ? delegated.GetString() : null;
                GoogleSubjects.Add(subject);
                if (subject != "reviewer@example.com" && GoogleOwnerErrorBody is not null)
                    return new(HttpStatusCode.BadRequest) { Content = new StringContent(GoogleOwnerErrorBody) };
                if (GoogleErrorBody is not null) return new(HttpStatusCode.BadRequest) { Content = new StringContent(GoogleErrorBody) };
                body = new { access_token = "google-fixture-" + subject };
            }
            else if (uri.Host == "login.microsoftonline.com") body = new { access_token = "graph-fixture" };
            else if (uri.Host == "www.googleapis.com")
            {
                var subject = request.Headers.Authorization!.Parameter!["google-fixture-".Length..];
                if (uri.AbsolutePath.EndsWith("/permissions")) GooglePermissionSubjects.Add(subject);
                if (GoogleApiErrorBody is not null) return new(HttpStatusCode.Forbidden) { Content = new StringContent(GoogleApiErrorBody) };
                if (!uri.AbsolutePath.EndsWith("/permissions") && subject == "reviewer@example.com" && GoogleReviewerMetadataStatus is { } denied)
                    return new(denied) { Content = new StringContent("{}") };
                if (GooglePermissionErrorBody is not null && uri.AbsolutePath.EndsWith("/permissions") &&
                    (!GooglePermissionErrorAfterFirstPage || uri.Query.Contains("pageToken")))
                    return new(HttpStatusCode.Forbidden) { Content = new StringContent(GooglePermissionErrorBody) };
                if (GooglePermissionPayload is not null && uri.AbsolutePath.EndsWith("/permissions"))
                    return new(HttpStatusCode.OK) { Content = new StringContent(GooglePermissionPayload) };
                if (!uri.AbsolutePath.EndsWith("/permissions")) body = new {
                    id = GoogleOwnerMetadataWrongId && subject != "reviewer@example.com" ? "WrongDocument" : "CaseSensitiveDocument",
                    name = "Plan.docx", createdTime = "2025-01-01T00:00:00Z", driveId = GoogleDriveId,
                    owners = GoogleOwnerEmail is null ? [] : new[] { new { emailAddress = GoogleOwnerEmail } } };
                else if (!uri.Query.Contains("pageToken")) body = new { permissions = new[] { new { type = "user", emailAddress = "reader@example.net", role = "reader" } }, nextPageToken = "page-2" };
                else body = new { permissions = new[] { new { type = "domain", domain = "example.com", role = "reader", allowFileDiscovery = true } } };
            }
            else if (uri.AbsolutePath.EndsWith("/permissions")) body = new Dictionary<string, object> {
                ["value"] = new object[] { new { roles = new[] { "owner" }, grantedToV2 = new { user = new { email = "owner@example.com" } } },
                    new { roles = new[] { "read" }, link = new { scope = "organization", type = "view", preventsDownload = true }, expirationDateTime = "0001-01-01T00:00:00Z" } },
                ["@odata.nextLink"] = BadContinuation ? "https://attacker.example/permissions" : null!
            };
            else if (uri.AbsolutePath.EndsWith("/drives")) body = new { value = new[] { new { id = "drive-1", webUrl = "https://example.sharepoint.com/sites/Research/Shared Documents" } } };
            else if (uri.AbsolutePath.Contains("/root:")) body = new { id = "item-1", name = "Plan.docx", createdDateTime = "2025-01-01T00:00:00Z", sharepointIds = new { listItemUniqueId = WrongId ? Guid.NewGuid().ToString() : DocumentId } };
            else body = new { id = "site-1" };
            return new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(body)) };
        }
    }
    public static async Task Routes(HttpClient web, InvestigationCache cache, ClaimsPrincipal owner, string version, string cookie, string csrf, Action<bool, string> check)
    {
        var shared = Microsoft(); var otherFile = Microsoft(id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        var now = DateTimeOffset.UtcNow;
        var result = new InvestigationResult("alex", now.AddDays(-1), now, false, [shared, otherFile], [], 2) { NetworkPolicyVersion = version };
        var source = cache.Save(owner, new() { Kind = InvestigationKind.User, Account = "alex" }, result, rememberLatest: false)!;
        var key = FileEvidence.Group([shared]).Single().Key;
        async Task<HttpResponseMessage> Post(string sourceId, string eventId, string selected, bool token = true)
        {
            var fields = new Dictionary<string, string> { ["sourceInvestigation"] = sourceId, ["eventId"] = eventId, ["selectedFile"] = selected };
            if (token) fields["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf);
            using var request = new HttpRequestMessage(HttpMethod.Post, "/investigate/user?handler=File") { Content = new FormUrlEncodedContent(fields) };
            request.Headers.Add("Cookie", cookie); return await web.SendAsync(request);
        }
        var response = await Post(source.Id, shared.Id, key);
        var destination = new Uri(web.BaseAddress!, response.Headers.Location!);
        var parameters = QueryHelpers.ParseQuery(destination.Query);
        var saved = cache.Get(owner, parameters["investigation"], InvestigationKind.File)!;
        check(response.StatusCode == HttpStatusCode.Redirect && destination.AbsolutePath == "/investigate/file" && parameters["fileKey"] == key &&
            saved.Result.Events.Single().Id == shared.Id && saved.Result.Start == result.Start && saved.Result.End == result.End,
            "file pivot opens the exact selected file and original time window without mixing a same-named document");
        using var get = new HttpRequestMessage(HttpMethod.Get, response.Headers.Location); get.Headers.Add("Cookie", cookie);
        var html = await (await web.SendAsync(get)).Content.ReadAsStringAsync();
        check(html.Contains("id=\"file-title\"") && html.Contains("id=\"file-evidence-form\"") && html.Contains("data-autoload=\"true\"") &&
            html.Contains("Current provider permissions") && !html.Contains("id=\"relationship-graph\""), "file page renders its overview and asynchronously loads broader logs instead of the generic relationship chart");
        check(html.Contains("href=\"https://example.sharepoint.com/sites/Research/Shared%20Documents/Plan.docx\" target=\"_blank\" rel=\"noopener noreferrer\"") &&
            html.Contains("id=\"detail-document-links\"") && html.Contains("id=\"file-investigation-targets\"") && html.Contains("\"documentUrl\":\"https://example.sharepoint.com/"),
            "file overview and inspector expose safe document links even outside a user investigation");
        check((await Post(source.Id, shared.Id, key, false)).StatusCode == HttpStatusCode.BadRequest &&
            (await Post(source.Id, otherFile.Id, key)).StatusCode == HttpStatusCode.NotFound,
            "file pivots require antiforgery and a file belonging to the selected original event");
        var differentOwner = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "other-file-owner")], "test"));
        var other = cache.Save(differentOwner, source.Query, result, rememberLatest: false)!;
        check(new Uri(web.BaseAddress!, (await Post(other.Id, shared.Id, key)).Headers.Location!).AbsolutePath == "/investigate/user",
            "another investigator cannot pivot through someone else's cached file evidence");
        var manual = cache.Save(owner, new() { Kind = InvestigationKind.File, Account = "Plan.docx" }, result, rememberLatest: false)!;
        using var pickerRequest = new HttpRequestMessage(HttpMethod.Get, "/investigate/file?investigation=" + manual.Id); pickerRequest.Headers.Add("Cookie", cookie);
        var picker = await (await web.SendAsync(pickerRequest)).Content.ReadAsStringAsync();
        check(picker.Contains("id=\"file-results-title\"") && !picker.Contains("id=\"file-title\""), "standalone filename searches offer distinct file choices before opening evidence");
        var otherFiles = cache.Save(differentOwner, manual.Query, result, rememberLatest: false)!;
        cache.SaveFileAccess(owner, saved.Id, key, new("partial", "Google Drive", now,
            "File metadata was retrieved, but the permission list could not be verified.", [], Name: "Provider file name", Owners: ["owner@example.com"])
            { CheckedAs = "reviewer@example.com" });
        using var partialRequest = new HttpRequestMessage(HttpMethod.Get, response.Headers.Location); partialRequest.Headers.Add("Cookie", cookie);
        var partialHtml = await (await web.SendAsync(partialRequest)).Content.ReadAsStringAsync();
        check(partialHtml.Contains("permission list could not be verified") && partialHtml.Contains("Provider file name") &&
            !partialHtml.Contains("Checked as") && partialHtml.Contains("Sharing access is not fully verified"),
            "saved file pages retain provider metadata and coverage warnings without the delegated-account footer");
        cache.SaveFileAccess(owner, saved.Id, key, new("available", "Google Drive", now,
            "Permissions returned by Google Drive. Checked using the file owner's delegated identity. Group membership is not expanded. Visibility is limited to the account shown below.", [
            new("Anyone", "anyone", "reader", "Direct") { AllowFileDiscovery = false },
            new("example.com", "domain", "writer", "Direct") { AllowFileDiscovery = true },
            new("<script>bad()</script>", "user", "commenter", "Direct")
        ]) { CheckedAs = "owner@example.com" });
        using var summaryRequest = new HttpRequestMessage(HttpMethod.Get, response.Headers.Location); summaryRequest.Headers.Add("Cookie", cookie);
        var summaryHtml = await (await web.SendAsync(summaryRequest)).Content.ReadAsStringAsync();
        check(summaryHtml.Contains("<strong>Shared with:</strong>") && summaryHtml.Contains("Anyone with link (view); example.com (edit)") &&
            !summaryHtml.Contains("file-sharing-audiences") && !summaryHtml.Contains("Based on the permission check below") &&
            summaryHtml.Contains("Can view") && summaryHtml.Contains("Can edit") && summaryHtml.Contains("Can view and comment") &&
            !summaryHtml.Contains("<script>bad()</script>") && summaryHtml.Contains("&lt;script&gt;") &&
            !summaryHtml.Contains("Permissions returned by Google Drive") && !summaryHtml.Contains("Checked as"),
            "cached permission pages show one highlighted Shared with line without explanatory footers and encode provider principals");
        foreach (var endpoint in new[] { "/FileEvidence", "/FileAccess" })
        {
            async Task<HttpResponseMessage> FilePost(string investigation, string fileKey, bool token = true)
            {
                var fields = new Dictionary<string, string> { ["Investigation"] = investigation, ["FileKey"] = fileKey };
                if (token) fields["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf);
                using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = new FormUrlEncodedContent(fields) };
                request.Headers.Add("Cookie", cookie); return await web.SendAsync(request);
            }
            check((await FilePost(manual.Id, key, false)).StatusCode == HttpStatusCode.BadRequest &&
                (await FilePost(otherFiles.Id, key)).StatusCode == HttpStatusCode.NotFound &&
                (await FilePost(manual.Id, "unknown-file")).StatusCode == HttpStatusCode.NotFound,
                endpoint + " rejects missing antiforgery, another investigator's cache and unknown file identities");
        }
        var directResult = new InvestigationResult("CaseSensitiveDocument", now.AddDays(-1), now, false, [], [], 0)
            { FileTarget = FileEvidence.DirectTarget("CaseSensitiveDocument"), NetworkPolicyVersion = version };
        var direct = cache.Save(owner, new() { Kind = InvestigationKind.File, Account = directResult.Account }, directResult, "File provider lookup", rememberLatest: false)!;
        var directKey = FileEvidence.Group(directResult).Single().Key;
        cache.SaveFileAccess(owner, direct.Id, directKey, new("available", "Google Drive", now, "Current permissions", [],
            CreatedAt: now.AddYears(-1), Name: "File without recent logs", Owners: ["owner@example.com"]));
        using var directRequest = new HttpRequestMessage(HttpMethod.Get, "/investigate/file?investigation=" + direct.Id + "&fileKey=" + directKey);
        directRequest.Headers.Add("Cookie", cookie);
        var directResponse = await web.SendAsync(directRequest);
        var directHtml = await directResponse.Content.ReadAsStringAsync();
        check(directResponse.StatusCode == HttpStatusCode.OK && directHtml.Contains("File without recent logs") && directHtml.Contains("owner@example.com") &&
            directHtml.Contains("No loaded events in this time range") && directHtml.Contains("id=\"file-access-form\"") && !directHtml.Contains("id=\"file-results-title\""),
            "a provider-backed file page renders metadata, permission controls and an empty timeline with no matching audit records");
        using var historyRequest = new HttpRequestMessage(HttpMethod.Post, "/FileEvidence") { Content = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["Investigation"] = direct.Id, ["FileKey"] = directKey, ["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf) }) };
        historyRequest.Headers.Add("Cookie", cookie);
        var historyResponse = await web.SendAsync(historyRequest);
        var historyParameters = QueryHelpers.ParseQuery(new Uri(web.BaseAddress!, historyResponse.Headers.Location!).Query);
        var historySaved = cache.Get(owner, historyParameters["investigation"], InvestigationKind.File)!;
        check(historyResponse.StatusCode == HttpStatusCode.Redirect && historyParameters["fileKey"] == directKey && historySaved.Result.Events.Count == 0 &&
            historySaved.Result.FileTarget?.DocumentId == directResult.Account && cache.GetFileAccess(owner, historySaved.Id, directKey)?.Name == "File without recent logs",
            "an empty audit refresh preserves the direct file selection and provider snapshot in the new navigation cache entry");
        using var accessRequest = new HttpRequestMessage(HttpMethod.Post, "/FileAccess") { Content = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["Investigation"] = historySaved.Id, ["FileKey"] = directKey, ["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf) }) };
        accessRequest.Headers.Add("Cookie", cookie);
        var accessResponse = await web.SendAsync(accessRequest);
        check(accessResponse.StatusCode == HttpStatusCode.OK && (await accessResponse.Content.ReadAsStringAsync()).Contains("Google Drive is not configured"),
            "current-access refresh resolves a direct file without logs and reports provider setup rather than a missing investigation");
    }
}
