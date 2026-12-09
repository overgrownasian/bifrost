using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;
using Microsoft.AspNetCore.WebUtilities;

namespace Bifrost.Services;

public static class FileEvidence
{
    private static string? Text(JsonElement root, params string[] paths) => EventNormalizer.First(root, paths)?.Trim() is { Length: > 0 and <= 1024 } text &&
        !text.Any(char.IsControl) ? text : null;
    private static IEnumerable<JsonElement> Array(JsonElement value) => value.ValueKind == JsonValueKind.Array ? value.EnumerateArray() : [];
    private static DateTimeOffset? Date(string? value) => DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date) && date.Year > 1900 ? date : null;
    private static string? Id(string? value) => string.IsNullOrWhiteSpace(value) || value.Length > 256 ? null :
        Guid.TryParse(value, out var guid) ? guid == Guid.Empty ? null : guid.ToString("D") : value;
    public static string? WebUrl(string? value) => value is { Length: <= 1024 } && Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
        uri.Scheme == "https" && uri.UserInfo.Length == 0 && uri.IsDefaultPort && !value.Any(char.IsControl) ? uri.AbsoluteUri : null;
    public static string? DocumentUrl(FileIdentity file)
    {
        if (WebUrl(file.Location) is not { } location) return null;
        var host = new Uri(location).Host;
        return file.Provider switch {
            "Google Drive" when host is "docs.google.com" or "drive.google.com" => location,
            "Microsoft 365" when host.EndsWith(".sharepoint.com", StringComparison.OrdinalIgnoreCase) || host is "onedrive.live.com" => location,
            _ => null
        };
    }
    public static string? LinkSearchValue(string? value)
    {
        if (WebUrl(value) is not { } url) return null;
        var uri = new Uri(url);
        var query = QueryHelpers.ParseQuery(uri.Query);
        string? Parameter(string key) => query.TryGetValue(key, out var values) && values.Count == 1 ? values[0] : null;
        if (uri.Host is "docs.google.com" or "drive.google.com")
        {
            var pattern = uri.Host == "docs.google.com"
                ? @"^/(?:document|spreadsheets|presentation|drawings)/(?:u/\d+/)?d/([^/]+)(?:/|$)"
                : @"^/file/(?:u/\d+/)?d/([^/]+)(?:/|$)";
            var match = Regex.Match(uri.AbsolutePath, pattern);
            var id = match.Success ? Uri.UnescapeDataString(match.Groups[1].Value) :
                uri.Host == "drive.google.com" && uri.AbsolutePath is "/open" or "/uc" ? Parameter("id") : null;
            return id is { Length: >= 5 and <= 256 } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ? id : null;
        }
        if (!uri.Host.EndsWith(".sharepoint.com", StringComparison.OrdinalIgnoreCase)) return null;
        var path = Regex.Replace(uri.AbsolutePath, @"^/:[wxbpuv]:/r/", "/", RegexOptions.IgnoreCase);
        if (Regex.IsMatch(path, @"/_layouts/(?:15/)?(?:Doc|WopiFrame)\.aspx$", RegexOptions.IgnoreCase))
            return Guid.TryParse(Parameter("sourcedoc"), out var nativeId) && nativeId != Guid.Empty ? nativeId.ToString("D") : null;
        // Opaque sharing tokens and folder/site links do not establish a file ID or path.
        if (path.Contains("/:") || path.Contains("/_layouts/", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/Forms/", StringComparison.OrdinalIgnoreCase)) return null;
        var leaf = Uri.UnescapeDataString(path.Split('/')[^1]);
        if (!leaf.Contains('.') || leaf.EndsWith(".aspx", StringComparison.OrdinalIgnoreCase) || leaf.Any(c => char.IsControl(c) || c is '/' or '\\')) return null;
        return WebUrl(uri.GetLeftPart(UriPartial.Authority) + path);
    }
    private static string? GoogleDocumentUrl(string? id, string? type)
    {
        if (id is not { Length: > 0 and <= 256 } || !id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) return null;
        var editor = type switch { "document" => "document", "spreadsheet" => "spreadsheets", "presentation" => "presentation", _ => null };
        return editor is null ? "https://drive.google.com/file/d/" + id + "/view" : "https://docs.google.com/" + editor + "/d/" + id + "/edit";
    }
    public static FileIdentity? DirectTarget(string value)
    {
        value = value.Trim();
        if (WebUrl(value) is { } url && LinkSearchValue(url) is { } identity)
        {
            var uri = new Uri(url);
            if (uri.Host is "docs.google.com" or "drive.google.com")
                return new("Google Drive", "Google Drive document", identity, GoogleDocumentUrl(identity, null));
            if (WebUrl(identity) is { } location)
                return new("Microsoft 365", Leaf(location), Location: location);
        }
        // Bare SharePoint GUIDs need library context; hashes remain audit searches.
        return value.Length is >= 20 and <= 256 && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') &&
            !Guid.TryParse(value, out _) && !value.All(char.IsAsciiHexDigit)
            ? new("Google Drive", "Google Drive document", value, GoogleDocumentUrl(value, null)) : null;
    }
    private static string? Path(string? value) => WebUrl(value) is { } url ? new Uri(url).GetLeftPart(UriPartial.Path) : value?.Replace('\\', '/');
    private static string Leaf(string value) => Uri.UnescapeDataString((Path(value) ?? value).Split('/').Last());
    private static string Scope(FileIdentity file) => file.Provider == "Microsoft 365" && WebUrl(file.SiteUrl ?? file.Location) is { } url
        ? new Uri(url).Host : file.Device?.ToUpperInvariant() ?? "";
    private static string Normalize(FileIdentity file, string value) => file.Provider == "Google Drive" ? value : value.ToUpperInvariant();
    private static string? LocationKey(FileIdentity file) => file.Location is { } location ? file.Provider + "|" + Scope(file) + "|" + Normalize(file, Path(location)!) : null;
    private static string IdentityKey(FileObservation observation) => observation.File.DocumentId is { } id
        ? observation.File.Provider + "|id|" + (observation.File.Provider == "Endpoint" ? Scope(observation.File) + "|" : "") + id
        : LocationKey(observation.File) ?? (observation.File.Hash is { } hash ? observation.File.Provider + "|hash|" + Scope(observation.File) + "|" + hash.ToUpperInvariant() :
            observation.File.Provider + "|record|" + observation.EventId + "|" + observation.File.Name);

    public static IReadOnlyList<FileObservation> Read(SecurityEvent item)
    {
        var record = item.Raw.TryGetProperty("_source", out var inner) && inner.ValueKind == JsonValueKind.Object ? inner : item.Raw;
        using var embedded = EventNormalizer.ReadEmbedded(record);
        var roots = new[] { embedded?.RootElement ?? default, record };
        string? Get(params string[] paths) => roots.Select(root => Text(root, paths)).FirstOrDefault(value => value is not null);
        var result = new List<FileObservation>();
        var workload = Get("Workload");
        if (workload is "SharePoint" or "OneDrive")
        {
            var operation = Get("Operation", "action") ?? "File activity";
            var name = Get("SourceFileName", "DestinationFileName");
            var location = WebUrl(Get("ObjectId"));
            var site = WebUrl(Get("SiteUrl"));
            if (location is null && site is not null && name is not null)
            {
                var folder = Get("SourceRelativeUrl")?.Trim('/');
                location = WebUrl(site.TrimEnd('/') + "/" + (folder is null ? "" : folder + "/") + Uri.EscapeDataString(name));
            }
            var id = Id(Get("ListItemUniqueId"));
            if (Get("ItemType") is "Folder" or "List" or "Site" || name is null && location is null && id is null) return [];
            name ??= location is null ? "Document " + id : Leaf(location);
            var target = Get("TargetUserOrGroupName", "TargetUserOrGroupId", "UserSharedWith");
            var permission = Get("Role", "Permission", "SharingType");
            var change = operation switch {
                "SharingInvitationCreated" => "Invited",
                "SharingSet" or "SharingInvitationAccepted" or "AddedToSecureLink" => "Granted",
                "SharingRevoked" or "RemovedFromSecureLink" => "Removed",
                "AnonymousLinkCreated" or "CompanyLinkCreated" or "SecureLinkCreated" => "Link created",
                "AnonymousLinkRemoved" or "CompanyLinkRemoved" or "SecureLinkDeleted" => "Link removed",
                _ => null
            };
            var visibility = operation.StartsWith("AnonymousLink", StringComparison.Ordinal) ? "Anyone with the link" :
                operation.StartsWith("CompanyLink", StringComparison.Ordinal) ? "People in the organization" :
                operation.StartsWith("SecureLink", StringComparison.Ordinal) || operation is "AddedToSecureLink" or "RemovedFromSecureLink" ? "Specific people" : Get("SharingType");
            var failed = Get("ResultStatus") is { } status && !new[] { "Success", "Succeeded", "True", "0" }.Contains(status, StringComparer.OrdinalIgnoreCase);
            result.Add(new(new("Microsoft 365", name, id, location, site), item.Id, item.Timestamp, operation, Category(operation),
                Get("UserId") ?? item.Account, Get("Owner", "FileOwner"), target, permission, change, visibility,
                Date(Get("FileCreatedTime", "FileCreationTime")) ?? (operation == "FileCreated" ? item.Timestamp : null), failed));
            return result;
        }
        if (Get("id.applicationName") == "drive")
        {
            var events = roots.Select(root => EventNormalizer.Field(root, "events")).FirstOrDefault(value => value.ValueKind == JsonValueKind.Array);
            foreach (var entry in Array(events))
            {
                string? Param(string name)
                {
                    var parameter = Array(EventNormalizer.Field(entry, "parameters")).FirstOrDefault(p => Text(p, "name") == name);
                    var value = Text(parameter, "value") ?? string.Join(", ", Array(EventNormalizer.Field(parameter, "multiValue")).Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()));
                    return value.Length is > 0 and <= 1024 ? value : null;
                }
                if (Param("doc_type") is "folder" or "shared_drive") continue;
                var id = Param("doc_id") is { Length: > 0 and <= 256 } documentId ? documentId : null;
                var name = Param("doc_title");
                if (id is null && name is null) continue;
                var operation = Text(entry, "name") ?? "File activity";
                var permission = Param("new_value");
                var change = operation.StartsWith("change_user_access", StringComparison.Ordinal) ? permission == "none" ? "Removed" : "Changed" :
                    operation == "change_document_visibility" ? "Visibility changed" : null;
                result.Add(new(new("Google Drive", name ?? "Document " + id, id,
                    GoogleDocumentUrl(id, Param("doc_type"))),
                    item.Id, item.Timestamp, operation, Category(operation), Get("actor.email") ?? item.Account, Param("owner"),
                    Param("target_user"), permission, change, Param("visibility") ?? Param("visibility_change"),
                    operation == "create" ? item.Timestamp : null, Param("event_result") is "failure" or "failed"));
            }
            return result;
        }
        // Only structured file objects qualify; subjects, URLs in messages and narrative text do not.
        void Visit(JsonElement node, int depth = 0)
        {
            if (depth > 12 || result.Count >= 64) return;
            if (node.ValueKind == JsonValueKind.Object)
            {
                var name = Text(node, "fileName", "FileName", "file_name", "filename", "SourceFileName", "fileDetails.fileName");
                var path = Text(node, "filePath", "FilePath", "file_path", "path");
                var hash = Text(node, "sha256", "sha1", "md5", "fileHash", "fileDetails.sha256");
                var id = Id(Text(node, "file_id"));
                if (name is not null || hash is not null || id is not null || Text(node, "filePath", "FilePath", "file_path") is not null)
                    result.Add(new(new("Endpoint", name ?? (path is not null ? Leaf(path) : hash ?? "File " + id), id, path,
                        Device: item.Devices.Count == 1 ? item.Devices[0] : null, Hash: hash),
                        item.Id, item.Timestamp, item.Title, "other", item.Account));
                foreach (var property in node.EnumerateObject()) Visit(property.Value, depth + 1);
            }
            else foreach (var entry in Array(node)) Visit(entry, depth + 1);
        }
        foreach (var root in roots) Visit(root);
        return result.Distinct().ToArray();
    }

    public static string Category(string operation) => operation switch {
        "FileCreated" or "create" => "created",
        "FileAccessed" or "FileAccessedExtended" or "FilePreviewed" or "FileDownloaded" or "FileSyncDownloadedFull" or "view" or "preview" or "download" or "print" => "access",
        "FileModified" or "FileModifiedExtended" or "FileUploaded" or "FileSyncUploadedFull" or "FileRenamed" or "FileMoved" or "edit" or "upload" or "rename" or "move" => "changes",
        "FileDeleted" or "FileRecycled" or "delete" or "trash" => "deleted",
        _ when operation.Contains("Sharing", StringComparison.Ordinal) || operation.Contains("Link", StringComparison.Ordinal) ||
            operation.StartsWith("change_user_access", StringComparison.Ordinal) || operation == "change_document_visibility" => "sharing",
        _ => "other"
    };
    public static IReadOnlyList<InvestigatedFile> Group(IEnumerable<SecurityEvent> events)
    {
        var records = events.SelectMany(Read).ToArray();
        var idsByLocation = records.Where(item => item.File.DocumentId is not null && LocationKey(item.File) is not null)
            .GroupBy(item => LocationKey(item.File)!, StringComparer.Ordinal).ToDictionary(group => group.Key, group => group.Select(IdentityKey).Distinct().ToArray());
        string GroupKey(FileObservation item) => item.File.DocumentId is null && LocationKey(item.File) is { } location &&
            idsByLocation.TryGetValue(location, out var ids) && ids.Length == 1 ? ids[0] : IdentityKey(item);
        return records.GroupBy(GroupKey).Select(group => {
            var observations = group.OrderByDescending(item => item.Timestamp).ToArray();
            var identity = observations.FirstOrDefault(item => item.File.DocumentId is not null)?.File ?? observations[0].File;
            return new InvestigatedFile(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(group.Key))), identity, observations);
        }).OrderByDescending(file => file.LastSeen).ToArray();
    }
    public static IReadOnlyList<InvestigatedFile> Group(InvestigationResult result)
    {
        var groups = Group(result.Events);
        if (result.FileTarget is not { } target) return groups;
        var key = target.DocumentId is { } id ? target.Provider + "|id|" + id : LocationKey(target)!;
        var seed = new InvestigatedFile(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))), target, []);
        if (target.DocumentId is not null && LocationKey(target) is { } location)
        {
            var atLocation = groups.Where(file => LocationKey(file.Identity) == location).ToArray();
            if (atLocation.All(file => file.Identity.DocumentId is null || file.Key == seed.Key))
            {
                var related = groups.Where(file => file.Key == seed.Key || atLocation.Contains(file)).ToArray();
                if (related.Length > 0)
                {
                    var merged = seed with { Identity = target with { Name = related.FirstOrDefault(file => file.Key == seed.Key)?.Identity.Name ?? target.Name },
                        Observations = related.SelectMany(file => file.Observations).OrderByDescending(item => item.Timestamp).ToArray() };
                    return groups.Except(related).Append(merged).OrderByDescending(file => file.LastSeen).ToArray();
                }
            }
        }
        if (groups.Any(file => file.Key == seed.Key)) return groups;
        if (target.DocumentId is null && groups.Count(file => file.Identity.Provider == target.Provider &&
            LocationKey(file.Identity) == LocationKey(target)) == 1) return groups;
        return groups.Append(seed).ToArray();
    }
    public static bool Matches(SecurityEvent item, string term) => Read(item).Any(record => Matches(record.File, term));
    private static bool Matches(FileIdentity file, string term)
    {
        term = term.Trim();
        var comparison = file.Provider == "Google Drive" ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        return string.Equals(file.DocumentId, file.Provider == "Google Drive" ? term : Id(term), comparison) || string.Equals(file.Hash, term, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(Path(file.Location), Path(term), comparison) || string.Equals(file.Name, term, StringComparison.OrdinalIgnoreCase);
    }
    public static InvestigatedFile? FindSelected(IReadOnlyList<InvestigatedFile> groups, InvestigatedFile original)
    {
        var exact = groups.FirstOrDefault(file => file.Key == original.Key);
        if (exact is not null) return exact;
        if (original.Observations.Count == 0 && original.Identity.DocumentId is null && LocationKey(original.Identity) is { } location)
        {
            var located = groups.Where(file => LocationKey(file.Identity) == location).Take(2).ToArray();
            return located.Length == 1 ? located[0] : null;
        }
        // A path-only seed can acquire a native ID after more evidence arrives.
        // Follow the original observation, never a filename or an ambiguous path.
        var candidates = groups.Where(file => file.Observations.Any(original.Observations.Contains)).Take(2).ToArray();
        return candidates.Length == 1 ? candidates[0] : null;
    }
}
