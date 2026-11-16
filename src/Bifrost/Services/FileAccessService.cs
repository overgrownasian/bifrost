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

    public async Task<FileAccessSnapshot> LoadAsync(FileIdentity file, CancellationToken cancellationToken)
    {
        FileAccessSnapshot Unavailable(string message) => new("unavailable", file.Provider, DateTimeOffset.UtcNow, message, []);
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
                    await GoogleAsync(file, budget.Token),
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
        if (!response.IsSuccessStatusCode) throw new ProviderException(response.StatusCode switch {
            HttpStatusCode.Forbidden => microsoft
                ? "Microsoft denied the file lookup. Grant the Graph app Sites.Read.All application permission with admin consent, or configure equivalent selected-site access."
                : "Google denied the file lookup. Check Drive API access, drive.metadata.readonly delegation, and whether the configured account can access this file.",
            HttpStatusCode.NotFound => "The provider could not find this file at its recorded identity or location. It may have moved, been deleted, or be inaccessible to the configured account.",
            HttpStatusCode.TooManyRequests => "The provider is rate limiting file lookups. Retry later.",
            _ => "The provider could not complete the file lookup. Audit evidence remains available."
        });
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return json.RootElement.Clone();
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
                var link = Text(permission, "link.scope");
                if (link is not null) permissions.Add(new(link == "anonymous" ? "Anyone with the link" : link == "organization" ? "People in the organization with the link" : "Specific people link",
                    "Sharing link", Text(permission, "link.type") ?? roles, scope, expires));
                var identities = Array(permission, "grantedToIdentitiesV2").Concat(Array(permission, "grantedToIdentities")).ToList();
                foreach (var key in new[] { "grantedToV2", "grantedTo" })
                    if (EventNormalizer.Field(permission, key) is { ValueKind: JsonValueKind.Object } identity) identities.Add(identity);
                foreach (var identity in identities)
                {
                    foreach (var kind in new[] { "user", "group", "siteUser", "siteGroup", "application" })
                        if (EventNormalizer.Field(identity, kind) is { ValueKind: JsonValueKind.Object } principal)
                            permissions.Add(new(Text(principal, "email", "loginName", "displayName", "id") ?? "Unnamed principal", kind, roles, scope, expires));
                }
                if (identities.Count == 0 && link is null)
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

    private async Task<string> GoogleToken(CancellationToken ct)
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
        if (config["GoogleDrive:DelegatedUser"] is { Length: > 0 } subject)
        {
            if (InvestigationSearch.ValidationError(subject, InvestigationKind.Email) is not null) throw new ProviderException("Configure a valid delegated Google Drive account.");
            claims["sub"] = subject;
        }
        string Encode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var input = Encode(JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", typ = "JWT" })) + "." + Encode(JsonSerializer.SerializeToUtf8Bytes(claims));
        using var rsa = RSA.Create(); rsa.ImportFromPem(Text(root, "private_key") ?? throw new JsonException());
        var assertion = input + "." + Encode(rsa.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        using var client = clients.CreateClient("FileProviders");
        using var body = new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer", ["assertion"] = assertion });
        using var response = await client.PostAsync("https://oauth2.googleapis.com/token", body, ct);
        if (!response.IsSuccessStatusCode) throw new ProviderException("Google authorization failed. Check the service account, delegated user, and approved drive.metadata.readonly scope.");
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return Token(json.RootElement);
    }
    private async Task<FileAccessSnapshot> GoogleAsync(FileIdentity file, CancellationToken ct)
    {
        if (file.DocumentId is null || !Regex.IsMatch(file.DocumentId, @"^[a-zA-Z0-9_-]{5,256}$")) throw new ProviderException("A Google document ID is required for current-permissions lookup.");
        var token = await GoogleToken(ct);
        var endpoint = Google + Esc(file.DocumentId);
        var item = await Get(endpoint + "?supportsAllDrives=true&fields=id,name,webViewLink,createdTime,owners(emailAddress,displayName),trashed", token, false, ct);
        if (Text(item, "id") != file.DocumentId) throw new ProviderException("Google returned a different document ID.");
        var permissions = new List<FilePermission>();
        string? next = null;
        var limited = false;
        var visited = new HashSet<string>();
        for (var page = 0; page < 10; page++)
        {
            var response = await Get(endpoint + "/permissions?supportsAllDrives=true&pageSize=100&fields=nextPageToken,permissions(id,type,emailAddress,domain,displayName,role,expirationTime,permissionDetails(inherited,inheritedFrom),deleted)" +
                (next is null ? "" : "&pageToken=" + Esc(next)), token, false, ct);
            foreach (var permission in Array(response, "permissions"))
            {
                if (EventNormalizer.Field(permission, "deleted").ValueKind == JsonValueKind.True) continue;
                var type = Text(permission, "type") ?? "Unknown";
                permissions.Add(new(type == "anyone" ? "Anyone" : Text(permission, "emailAddress", "domain", "displayName", "id") ?? "Unnamed principal",
                    type, Text(permission, "role") ?? "Not reported",
                    Array(permission, "permissionDetails").Any(detail => EventNormalizer.Field(detail, "inherited").ValueKind == JsonValueKind.True) ? "Inherited" : "Direct / inheritance not reported",
                    Date(Text(permission, "expirationTime"))));
            }
            next = Text(response, "nextPageToken");
            if (permissions.Count >= 1000) { limited = next is not null || permissions.Count > 1000; break; }
            if (next is null) break;
            if (next.Length > 8192 || !visited.Add(next)) throw new ProviderException("Google returned an invalid or repeated permission page.");
        }
        return new(next is null && !limited ? "available" : "partial", "Google Drive", DateTimeOffset.UtcNow,
            (next is null && !limited ? "Permissions returned by Google Drive." : "Permission results reached the limit; coverage is partial.") +
            " Group membership is not expanded. Visibility is limited to the configured account." +
            (EventNormalizer.Field(item, "trashed").ValueKind == JsonValueKind.True ? " This file is currently in the trash." : ""),
            permissions.Distinct().Take(1000).ToArray(), Date(Text(item, "createdTime")), Text(item, "name"), Text(item, "webViewLink"),
            Array(item, "owners").Select(owner => Text(owner, "emailAddress", "displayName")).OfType<string>().ToArray());
    }
    private sealed class ProviderException(string message) : Exception(message);
}
