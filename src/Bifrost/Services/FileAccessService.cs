using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed class FileAccessService(IHttpClientFactory clients, GraphConnection graph, IConfiguration config, AccessMode access)
{
    private const string Graph = "https://graph.microsoft.com/v1.0";
    private const string Google = "https://www.googleapis.com/drive/v3/files/";
    private static string Esc(string value) => Uri.EscapeDataString(value);
    private static string? Text(JsonElement root, params string[] keys) => EventNormalizer.First(root, keys);
    private static JsonElement[] Array(JsonElement root, string key) => EventNormalizer.Field(root, key) is { ValueKind: JsonValueKind.Array } array ? array.EnumerateArray().ToArray() : [];
    private static DateTimeOffset? Date(string? value) => DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
        DateTimeStyles.AssumeUniversal, out var date) ? date : null;
    private string GoogleAccessIdentity => string.IsNullOrWhiteSpace(config["GoogleDrive:DelegatedUser"])
        ? "Service account (no delegated user)" : config["GoogleDrive:DelegatedUser"]!;

    public Task<FileAccessSnapshot> LoadAsync(InvestigatedFile file, CancellationToken cancellationToken)
    {
        var observations = file.Observations.Where(item => !item.Failed && !string.IsNullOrWhiteSpace(item.Owner)).ToArray();
        var latest = observations.Select(item => item.Timestamp).DefaultIfEmpty().Max();
        var owners = observations.Where(item => item.Timestamp == latest).Select(item => item.Owner!).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        return LoadAsync(file.Identity, cancellationToken, owners.Length == 1 ? owners[0] : null);
    }

    public async Task<FileAccessSnapshot> LoadAsync(FileIdentity file, CancellationToken cancellationToken, string? reportedOwner = null)
    {
        var checkedAs = file.Provider == "Google Drive" ? GoogleAccessIdentity : null;
        FileAccessSnapshot Unavailable(string message) => new("unavailable", file.Provider, DateTimeOffset.UtcNow, message, [])
            { CheckedAs = checkedAs };
        if (access.LocalDemo) return Unavailable("Live permission checks require investigator authentication.");
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            return file.Provider switch {
                "Microsoft 365" => !graph.IsConfigured ? Unavailable("Microsoft Graph is not configured. Adlumin sharing evidence remains available.") :
                    await MicrosoftAsync(file, budget.Token),
                "Google Drive" => string.IsNullOrWhiteSpace(config["GoogleDrive:ServiceAccountPath"]) ?
                    Unavailable("Google Drive is not configured. Set GOOGLE_DRIVE_SERVICE_ACCOUNT_PATH and, for delegated access, GOOGLE_DRIVE_DELEGATED_USER. Authorize the drive.metadata.readonly scope.") :
                    await GoogleAsync(file, reportedOwner, identity => checkedAs = identity, budget.Token),
                _ => Unavailable("Current permission checks are supported for Microsoft 365 and Google Drive files.")
            };
        }
        catch (ProviderException error) { return Unavailable(error.Message); }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        { return Unavailable("The provider check timed out. Audit evidence is still available; retry the current-access check."); }
        catch (Exception error) when (error is HttpRequestException or JsonException or IOException or UnauthorizedAccessException or CryptographicException or ArgumentException or InvalidOperationException or FormatException)
        { return Unavailable("The provider response or credentials could not be read. Check the file data connection and retry."); }
    }

    private async Task<string> MicrosoftToken(CancellationToken ct)
    {
        using var client = clients.CreateClient("GraphIdentity");
        using var body = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["client_id"] = graph.ClientId!, ["client_secret"] = graph.ClientSecret!, ["grant_type"] = "client_credentials",
            ["scope"] = "https://graph.microsoft.com/.default"
        });
        using var response = await client.PostAsync($"https://login.microsoftonline.com/{Guid.Parse(graph.TenantId!):D}/oauth2/v2.0/token", body, ct);
        if (!response.IsSuccessStatusCode) throw new ProviderException("Microsoft could not authorize the file lookup. Check the Graph app credentials and admin consent.");
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return Token(document.RootElement);
    }
    private static string Token(JsonElement root)
    {
        var token = Text(root, "access_token");
        return token is { Length: > 0 and < 32768 } && !token.Any(char.IsControl) ? token : throw new JsonException();
    }
    private async Task<JsonElement> Get(string url, string token, bool microsoft, CancellationToken ct)
    {
        var expectedHost = microsoft ? "graph.microsoft.com" : "www.googleapis.com";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.Host != expectedHost ||
            !uri.IsDefaultPort || uri.UserInfo.Length > 0 || uri.Fragment.Length > 0) throw new ProviderException("The provider returned an invalid continuation URL.");
        using var client = clients.CreateClient("FileProviders");
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request, ct);
        if (!microsoft && response.StatusCode == HttpStatusCode.Forbidden && await GoogleApiError(response, ct) is { } googleError)
            throw new ProviderException(googleError, googleError.Contains("insufficientFilePermissions", StringComparison.Ordinal));
        if (!response.IsSuccessStatusCode) throw new ProviderException(response.StatusCode switch {
            HttpStatusCode.Forbidden => microsoft
                ? "Microsoft denied the file lookup. Grant the Graph app Sites.Read.All application permission with admin consent, or configure equivalent selected-site access."
                : "Google denied the file lookup. Check Drive API access, drive.metadata.readonly delegation, and whether the lookup account can access this file.",
            HttpStatusCode.NotFound => "The provider could not find this file at its recorded identity or location. It may have moved, been deleted, or be inaccessible to the configured account.",
            HttpStatusCode.TooManyRequests => "The provider is rate limiting file lookups. Retry later.",
            _ => "The provider could not complete the file lookup. Audit evidence remains available."
        }, !microsoft && response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return json.RootElement.Clone();
    }
    private static async Task<string?> GoogleApiError(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            var body = await response.Content.ReadAsStringAsync(ct);
            if (body.Length > 8192) return null;
            using var json = JsonDocument.Parse(body);
            var error = EventNormalizer.Field(json.RootElement, "error");
            var reasons = Array(error, "errors").Concat(Array(error, "details")).Select(item => Text(item, "reason")).ToArray();
            if (reasons.Any(reason => reason is "accessNotConfigured" or "SERVICE_DISABLED"))
                return "Google Drive API is disabled in the service account's Google Cloud project. Enable Google Drive API (drive.googleapis.com) under APIs & Services, allow the change to propagate, then check current access again. Domain-wide delegation alone does not enable the API.";
            return reasons.Contains("insufficientFilePermissions")
                ? "Google reports insufficient file permissions for the lookup account (insufficientFilePermissions). Verify the file owner and Workspace owner-domain configuration." : null;
        }
        catch (JsonException) { return null; }
    }
    private static string? Next(JsonElement root, string endpoint, HashSet<string> visited)
    {
        var next = Text(root, "@odata.nextLink");
        if (next is null) return null;
        if (next.Length > 8192 || !Uri.TryCreate(next, UriKind.Absolute, out var uri) ||
            uri.GetLeftPart(UriPartial.Path) != new Uri(endpoint).GetLeftPart(UriPartial.Path) || !visited.Add(next))
            throw new ProviderException("The provider returned an invalid or repeated continuation. Permission coverage is unknown.");
        return next;
    }
    private async Task<FileAccessSnapshot> MicrosoftAsync(FileIdentity file, CancellationToken ct)
    {
        if (FileEvidence.WebUrl(file.Location) is not { } locationText) throw new ProviderException("This log has no complete Microsoft file location for a current-permissions lookup.");
        var location = new Uri(locationText);
        if (!location.Host.EndsWith(".sharepoint.com", StringComparison.OrdinalIgnoreCase))
            throw new ProviderException("Current Microsoft file lookup requires a SharePoint or OneDrive for Business location.");
        var siteText = FileEvidence.WebUrl(file.SiteUrl);
        if (siteText is null)
        {
            var parts = location.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            siteText = location.GetLeftPart(UriPartial.Authority) + (parts.Length > 1 && parts[0] is "sites" or "teams" or "personal" ? "/" + parts[0] + "/" + parts[1] : "/");
        }
        var siteUri = new Uri(siteText);
        if (siteUri.Host != location.Host) throw new ProviderException("The recorded site and file location do not agree.");
        var token = await MicrosoftToken(ct);
        var site = await Get(Graph + "/sites/" + Esc(siteUri.Host) + ":" + EncodePath(siteUri.AbsolutePath) + "?$select=id,webUrl", token, true, ct);
        var siteId = Text(site, "id") ?? throw new JsonException();
        var endpoint = Graph + "/sites/" + Esc(siteId) + "/drives";
        string? next = endpoint + "?$select=id,webUrl";
        var drives = new List<JsonElement>();
        var visited = new HashSet<string> { next };
        for (var page = 0; next is not null && page < 5; page++)
        {
            var response = await Get(next, token, true, ct);
            drives.AddRange(Array(response, "value"));
            next = Next(response, endpoint, visited);
        }
        if (next is not null) throw new ProviderException("The site's drive list exceeded the lookup limit. Current permissions could not be verified.");
        var drive = drives.Where(d => Text(d, "webUrl") is { } url && IsUnder(location, url)).OrderByDescending(d => Text(d, "webUrl")!.Length).FirstOrDefault();
        var driveId = Text(drive, "id") ?? throw new ProviderException("No accessible document library matched the file's recorded location.");
        var driveUri = new Uri(Text(drive, "webUrl")!);
        var relative = Uri.UnescapeDataString(location.AbsolutePath)[Uri.UnescapeDataString(driveUri.AbsolutePath).TrimEnd('/').Length..];
        var item = await Get(Graph + "/drives/" + Esc(driveId) + "/root:" + EncodePath(relative) +
            "?$select=id,name,webUrl,createdDateTime,sharepointIds,file,folder", token, true, ct);
        if (file.DocumentId is not null && !string.Equals(Text(item, "sharepointIds.listItemUniqueId"), file.DocumentId, StringComparison.OrdinalIgnoreCase))
            throw new ProviderException("The item now at this location has a different or unverified document ID. Its permissions were not attached to this evidence.");
        if (EventNormalizer.Field(item, "folder").ValueKind == JsonValueKind.Object) throw new ProviderException("The recorded file location resolved to a folder.");
        endpoint = Graph + "/drives/" + Esc(driveId) + "/items/" + Esc(Text(item, "id") ?? throw new JsonException()) + "/permissions";
        next = endpoint; visited = [next];
        var permissions = new List<FilePermission>();
        for (var page = 0; next is not null && page < 10; page++)
        {
            var response = await Get(next, token, true, ct);
            foreach (var permission in Array(response, "value"))
            {
                var roles = string.Join(", ", Array(permission, "roles").Select(value => value.GetString()));
                var scope = EventNormalizer.Field(permission, "inheritedFrom").ValueKind == JsonValueKind.Object ? "Inherited" : "Direct";
                var expires = Date(Text(permission, "expirationDateTime"));
                if (expires == DateTimeOffset.MinValue) expires = null;
                var hasLink = EventNormalizer.Field(permission, "link").ValueKind == JsonValueKind.Object;
                var link = Text(permission, "link.scope");
                if (hasLink) permissions.Add(new(link == "anonymous" ? "Anyone with the link" : link == "organization" ? "People in the organization with the link" :
                    link == "existingAccess" ? "People who already have access" : link == "users" ? "Specific people link" : "Sharing link — audience not reported",
                    "Sharing link", Text(permission, "link.type") ?? roles, scope, expires)
                    { LinkScope = link, PreventsDownload = EventNormalizer.Field(permission, "link.preventsDownload").ValueKind == JsonValueKind.True });
                var identities = Array(permission, "grantedToIdentitiesV2").Concat(Array(permission, "grantedToIdentities")).ToList();
                foreach (var key in new[] { "grantedToV2", "grantedTo" })
                    if (EventNormalizer.Field(permission, key) is { ValueKind: JsonValueKind.Object } identity) identities.Add(identity);
                foreach (var identity in identities)
                {
                    foreach (var kind in new[] { "user", "group", "siteUser", "siteGroup", "application" })
                        if (EventNormalizer.Field(identity, kind) is { ValueKind: JsonValueKind.Object } principal)
                            permissions.Add(new(Text(principal, "email", "loginName", "displayName", "id") ?? "Unnamed principal", kind, roles, scope, expires));
                }
                if (identities.Count == 0 && !hasLink)
                    permissions.Add(new(Text(permission, "invitation.email") ?? "Principal not returned", "Permission", roles, scope, expires));
            }
            next = Next(response, endpoint, visited);
            if (permissions.Count >= 1000) break;
        }
        return new(next is null && permissions.Count < 1000 ? "available" : "partial", "Microsoft Graph", DateTimeOffset.UtcNow,
            (next is null && permissions.Count < 1000 ? "Sharing permissions returned by Microsoft." : "Permission results reached the limit; coverage is partial.") +
            " Group membership and conditional access are not expanded. Provider visibility limits may apply.",
            permissions.Distinct().Take(1000).ToArray(), Date(Text(item, "createdDateTime")), Text(item, "name"), Text(item, "webUrl"),
            permissions.Where(p => p.Role.Split(", ").Contains("owner")).Select(p => p.Principal).Distinct().ToArray());
    }
    private static string EncodePath(string path) => string.Join("/", Uri.UnescapeDataString(path).Split('/').Select(Esc));
    private static bool IsUnder(Uri location, string driveUrl) => FileEvidence.WebUrl(driveUrl) is { } safe && new Uri(safe) is var drive &&
        location.Host.Equals(drive.Host, StringComparison.OrdinalIgnoreCase) &&
        Uri.UnescapeDataString(location.AbsolutePath).StartsWith(Uri.UnescapeDataString(drive.AbsolutePath).TrimEnd('/') + "/", StringComparison.OrdinalIgnoreCase);

    private async Task<string> GoogleToken(CancellationToken ct, string? delegatedUser = null)
    {
        var path = config["GoogleDrive:ServiceAccountPath"]!;
        if (!System.IO.Path.IsPathFullyQualified(path) || new FileInfo(path).Length > 64 * 1024) throw new ProviderException("Google Drive credentials must be a bounded service-account JSON file at an absolute server path.");
        using var credential = JsonDocument.Parse(await File.ReadAllTextAsync(path, ct));
        var root = credential.RootElement;
        var email = Text(root, "client_email");
        if (Text(root, "type") != "service_account" || email is null || !Regex.IsMatch(email, @"^[a-zA-Z0-9_.-]+@[a-zA-Z0-9_.-]+\.gserviceaccount\.com$"))
            throw new ProviderException("The Google Drive credential is not a service-account key.");
        var claims = new Dictionary<string, object> {
            ["iss"] = email, ["scope"] = "https://www.googleapis.com/auth/drive.metadata.readonly",
            ["aud"] = "https://oauth2.googleapis.com/token", ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["exp"] = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds()
        };
        if ((delegatedUser ?? config["GoogleDrive:DelegatedUser"]) is { Length: > 0 } subject)
        {
            if (InvestigationSearch.ValidationError(subject, InvestigationKind.Email) is not null) throw new ProviderException("Configure a valid delegated Google Drive account.");
            if (subject.EndsWith(".gserviceaccount.com", StringComparison.OrdinalIgnoreCase))
                throw new ProviderException("GoogleDrive:DelegatedUser must be an existing Google Workspace user's primary email, not the service-account email from the key file.");
            claims["sub"] = subject;
        }
        string Encode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var input = Encode(JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", typ = "JWT" })) + "." + Encode(JsonSerializer.SerializeToUtf8Bytes(claims));
        using var rsa = RSA.Create(); rsa.ImportFromPem(Text(root, "private_key") ?? throw new JsonException());
        var assertion = input + "." + Encode(rsa.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        using var client = clients.CreateClient("FileProviders");
        using var body = new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer", ["assertion"] = assertion });
        using var response = await client.PostAsync("https://oauth2.googleapis.com/token", body, ct);
        if (!response.IsSuccessStatusCode)
        {
            var context = claims.TryGetValue("sub", out var delegated) ? " Delegated user: " + delegated + "." :
                " No delegated user is configured; Bifrost is authenticating as the service account.";
            throw new ProviderException(await GoogleAuthorizationError(response, ct) + context);
        }
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return Token(json.RootElement);
    }
    private static async Task<string> GoogleAuthorizationError(HttpResponseMessage response, CancellationToken ct)
    {
        var fallback = $"Google authorization failed (HTTP {(int)response.StatusCode}). Check the service account, delegated user, and approved drive.metadata.readonly scope.";
        try
        {
            var body = await response.Content.ReadAsStringAsync(ct);
            if (body.Length > 8192) return fallback;
            using var json = JsonDocument.Parse(body);
            var code = Text(json.RootElement, "error");
            var description = Text(json.RootElement, "error_description") ?? "";
            // Classify known errors without exposing provider text, which could echo credentials or assertions.
            var reason = code switch {
                "unauthorized_client" => "Verify that the numeric client_id from this service-account key is authorized for https://www.googleapis.com/auth/drive.metadata.readonly in the delegated user's Workspace domain. New delegation can take up to 24 hours to propagate.",
                "access_denied" => "The requested scope was denied. Check domain-wide delegation for https://www.googleapis.com/auth/drive.metadata.readonly and the Workspace service-access policy.",
                "admin_policy_enforced" => "A Workspace administrator policy blocked this authorization. Review API access controls for the service account and delegated user.",
                "invalid_grant" when description.Contains("Not a valid email", StringComparison.OrdinalIgnoreCase) || description.Contains("Invalid email or User ID", StringComparison.OrdinalIgnoreCase)
                    => "The delegated user was not recognized. Use an existing Google Workspace user's primary email in the domain that authorized delegation.",
                "invalid_grant" when description.Contains("Invalid JWT Signature", StringComparison.OrdinalIgnoreCase)
                    => "Google rejected the key signature. Verify the key belongs to this service account and has not been deleted, disabled, or expired.",
                "invalid_grant" when description.Contains("reasonable timeframe", StringComparison.OrdinalIgnoreCase) || description.Contains("short-lived token", StringComparison.OrdinalIgnoreCase)
                    => "Google rejected the token timestamps. Check and synchronize the Bifrost server's UTC date and time.",
                "invalid_grant" => "Google rejected the authentication assertion. Verify the delegated user's primary email, the active service-account key, and the Bifrost server's UTC clock.",
                "invalid_client" => "Google rejected the service-account identity or authentication assertion. Verify client_email and private_key belong to the same active service account.",
                "deleted_client" => "The Google authentication client was deleted. Configure an active service account and its key.",
                "disabled_client" => "The Google authentication client or key is disabled. Check the service account and key status in Google Cloud.",
                "invalid_scope" => "Google rejected the requested scope. Bifrost requests https://www.googleapis.com/auth/drive.metadata.readonly; verify that exact scope is authorized.",
                "org_internal" => "Google restricted this client to its organization. Verify the service account and delegated user belong to the intended organization.",
                _ => null
            };
            return reason is null ? fallback : $"Google authorization failed ({code}). {reason}";
        }
        catch (JsonException) { return fallback; }
    }
    private string? GoogleOwner(string? email)
    {
        if (email is null || InvestigationSearch.ValidationError(email, InvestigationKind.Email) is not null ||
            email.EndsWith(".gserviceaccount.com", StringComparison.OrdinalIgnoreCase)) return null;
        var domain = email[(email.LastIndexOf('@') + 1)..];
        var configured = (config.GetSection("GoogleDrive:OwnerDomains").Get<string[]>() ?? []).Where(value => !string.IsNullOrWhiteSpace(value)).ToArray();
        var domains = configured.Length > 0 ? configured : [GoogleAccessIdentity.Split('@').Last()];
        return domains.Any(allowed => Uri.CheckHostName(allowed) == UriHostNameType.Dns && domain.Equals(allowed, StringComparison.OrdinalIgnoreCase)) ? email : null;
    }

    private async Task<FileAccessSnapshot> GoogleAsync(FileIdentity file, string? reportedOwner, Action<string> checkingAs, CancellationToken ct)
    {
        if (file.DocumentId is null || !Regex.IsMatch(file.DocumentId, @"^[a-zA-Z0-9_-]{5,256}$")) throw new ProviderException("A Google document ID is required for current-permissions lookup.");
        var checkedAs = GoogleAccessIdentity;
        var token = await GoogleToken(ct);
        var endpoint = Google + Esc(file.DocumentId);
        var metadataUrl = endpoint + "?supportsAllDrives=true&fields=id,name,webViewLink,createdTime,owners(emailAddress,displayName),trashed,driveId";
        async Task<JsonElement> Metadata(string? expectedOwner = null)
        {
            var metadata = await Get(metadataUrl, token, false, ct);
            if (Text(metadata, "id") != file.DocumentId) throw new ProviderException("Google returned a different document ID.");
            var owners = Array(metadata, "owners").Select(owner => Text(owner, "emailAddress")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (expectedOwner is not null && (Text(metadata, "driveId") is not null ||
                owners.Length != 1 || !string.Equals(owners[0], expectedOwner, StringComparison.OrdinalIgnoreCase)))
                throw new ProviderException("Google did not confirm the selected account as this file's current owner. Its sharing permissions were not queried; refresh the file evidence and retry.");
            return metadata;
        }
        async Task UseOwner(string owner)
        {
            checkedAs = owner;
            checkingAs(owner);
            token = await GoogleToken(ct, owner);
        }
        JsonElement item;
        try { item = await Metadata(); }
        catch (ProviderException error) when (error.CanRetryAsOwner && GoogleOwner(reportedOwner) is { } owner &&
            !owner.Equals(checkedAs, StringComparison.OrdinalIgnoreCase))
        {
            // Audit owners are hints only: verify current ownership before reading permissions.
            await UseOwner(owner);
            item = await Metadata(owner);
        }
        var permissions = new List<FilePermission>();
        FileAccessSnapshot Snapshot(string status, string message) => new(status, "Google Drive", DateTimeOffset.UtcNow,
            message + (EventNormalizer.Field(item, "trashed").ValueKind == JsonValueKind.True ? " This file is currently in the trash." : ""),
            permissions.Distinct().Take(1000).ToArray(), Date(Text(item, "createdTime")), Text(item, "name"), Text(item, "webViewLink"),
            Array(item, "owners").Select(owner => Text(owner, "emailAddress", "displayName")).OfType<string>().ToArray())
            { CheckedAs = checkedAs };
        string? next = null;
        var limited = false;
        var visited = new HashSet<string>();
        var ownerEmails = Array(item, "owners").Select(owner => Text(owner, "emailAddress")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var currentOwner = Text(item, "driveId") is null && ownerEmails.Length == 1 ? GoogleOwner(ownerEmails[0]) : null;
        var identityNote = currentOwner is not null ? " Checked using the file owner's delegated identity." :
            Text(item, "driveId") is not null ? " Shared-drive files have no individual owner; checked using the configured account." :
            ownerEmails.Length == 1 ? " The owner is outside the configured Workspace owner domains or is not a valid Workspace user; checked using the configured account." :
            " Google did not return one identifiable owner; checked using the configured account.";
        try
        {
            if (currentOwner is not null && !currentOwner.Equals(checkedAs, StringComparison.OrdinalIgnoreCase))
            {
                await UseOwner(currentOwner);
                item = await Metadata(currentOwner);
            }
            for (var page = 0; page < 10; page++)
            {
                var response = await Get(endpoint + "/permissions?supportsAllDrives=true&pageSize=100&includePermissionsForView=published&fields=nextPageToken,permissions(id,type,emailAddress,domain,displayName,role,allowFileDiscovery,view,expirationTime,permissionDetails(inherited,inheritedFrom),deleted)" +
                    (next is null ? "" : "&pageToken=" + Esc(next)), token, false, ct);
                foreach (var permission in Array(response, "permissions"))
                {
                    if (EventNormalizer.Field(permission, "deleted").ValueKind == JsonValueKind.True) continue;
                    var type = Text(permission, "type") ?? "Unknown";
                    permissions.Add(new(type == "anyone" ? "Anyone" : Text(permission, "emailAddress", "domain", "displayName", "id") ?? "Unnamed principal",
                        type, Text(permission, "role") ?? "Not reported",
                        Array(permission, "permissionDetails").Any(detail => EventNormalizer.Field(detail, "inherited").ValueKind == JsonValueKind.True) ? "Inherited" : "Direct / inheritance not reported",
                        Date(Text(permission, "expirationTime"))) {
                            AllowFileDiscovery = EventNormalizer.Field(permission, "allowFileDiscovery") is { ValueKind: JsonValueKind.True or JsonValueKind.False } discovery ? discovery.GetBoolean() : null,
                            View = Text(permission, "view")
                        });
                }
                next = Text(response, "nextPageToken");
                if (permissions.Count >= 1000) { limited = next is not null || permissions.Count > 1000; break; }
                if (next is null) break;
                if (next.Length > 8192 || !visited.Add(next)) throw new ProviderException("Google returned an invalid or repeated permission page.");
            }
        }
        catch (ProviderException error)
        {
            return Snapshot("partial", "File metadata was retrieved, but the permission list could not be verified. " + error.Message);
        }
        return Snapshot(next is null && !limited ? "available" : "partial",
            (next is null && !limited ? "Permissions returned by Google Drive." : "Permission results reached the limit; coverage is partial.") +
            identityNote + " Group membership is not expanded. Visibility is limited to the lookup account.");
    }
    private sealed class ProviderException(string message, bool canRetryAsOwner = false) : Exception(message)
    { public bool CanRetryAsOwner { get; } = canRetryAsOwner; }
}
