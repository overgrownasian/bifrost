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
        check(current.Status == "available" && current.CreatedAt == DateTimeOffset.Parse("2025-01-01T00:00:00Z") &&
            current.Permissions.Any(p => p.Principal == "owner@example.com") && current.Permissions.Any(p => p.Type == "Sharing link"),
            "Microsoft file lookup resolves a document library and returns current metadata and permission principals");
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
                handler.GoogleClaims?.GetProperty("sub").GetString() == "reviewer@example.com" &&
                handler.GoogleClaims?.GetProperty("scope").GetString() == "https://www.googleapis.com/auth/drive.metadata.readonly",
                "Google lookup uses the configured delegated account and read-only metadata scope and follows permission pagination");
        }
        finally { File.Delete(path); }
        var before = handler.Requests.Count;
        check((await new FileAccessService(factory, new(config), config, new(true)).LoadAsync(identity, default)).Status == "unavailable" && handler.Requests.Count == before,
            "local demo mode cannot query live file permissions");
    }
    private sealed class Clients(HttpMessageHandler handler) : IHttpClientFactory
    { public HttpClient CreateClient(string name) => new(handler, disposeHandler: false); }
    private sealed class ProviderHandler : HttpMessageHandler
    {
        public List<Uri> Requests = [];
        public bool WrongId, Forbidden, BadContinuation;
        public JsonElement? GoogleClaims;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!; Requests.Add(uri); object body;
            if (Forbidden && uri.Host == "graph.microsoft.com") return new(HttpStatusCode.Forbidden);
            if (uri.Host == "oauth2.googleapis.com")
            {
                var fields = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken));
                using var claims = JsonDocument.Parse(WebEncoders.Base64UrlDecode(fields["assertion"].ToString().Split('.')[1])); GoogleClaims = claims.RootElement.Clone();
                body = new { access_token = "google-fixture" };
            }
            else if (uri.Host == "login.microsoftonline.com") body = new { access_token = "graph-fixture" };
            else if (uri.Host == "www.googleapis.com")
            {
                if (!uri.AbsolutePath.EndsWith("/permissions")) body = new { id = "CaseSensitiveDocument", name = "Plan.docx", createdTime = "2025-01-01T00:00:00Z", owners = new[] { new { emailAddress = "owner@example.com" } } };
                else if (!uri.Query.Contains("pageToken")) body = new { permissions = new[] { new { type = "user", emailAddress = "reader@example.net", role = "reader" } }, nextPageToken = "page-2" };
                else body = new { permissions = new[] { new { type = "domain", domain = "example.com", role = "reader" } } };
            }
            else if (uri.AbsolutePath.EndsWith("/permissions")) body = new Dictionary<string, object> {
                ["value"] = new object[] { new { roles = new[] { "owner" }, grantedToV2 = new { user = new { email = "owner@example.com" } } }, new { roles = new[] { "read" }, link = new { scope = "organization", type = "view" } } },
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
    }
}
