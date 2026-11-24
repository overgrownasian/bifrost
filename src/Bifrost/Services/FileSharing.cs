using Bifrost.Models;

namespace Bifrost.Services;

public static class FileSharing
{
    public static string CompactSummary(FileAccessSnapshot snapshot)
    {
        var summary = Summarize(snapshot);
        var entries = snapshot.Permissions.Where(permission => (permission.ExpiresAt is null || permission.ExpiresAt > snapshot.CheckedAt) &&
            permission.Type is "anyone" or "domain" or "Sharing link").Select(permission => {
                var audience = permission.Type switch {
                    "anyone" => permission.AllowFileDiscovery switch { false => "Anyone with link", true => "Public", null => "Anyone" },
                    "domain" => permission.Principal + (permission.AllowFileDiscovery == false ? " via link" : ""),
                    _ => permission.LinkScope switch {
                        "anonymous" => "Anyone with link", "organization" => "Organization via link", "users" => "Specific people via link",
                        "existingAccess" => "Existing access", _ => "Unknown link audience"
                    }
                };
                var access = Access(permission);
                return permission.LinkScope == "existingAccess" ? audience : audience + " (" +
                    (access.StartsWith("Can ", StringComparison.Ordinal) ? access[4..] : access).ToLowerInvariant() + ")";
            }).Distinct().ToArray();
        if (entries.Length == 0) return summary.Heading;
        var prefix = snapshot.Status != "available" ? "Not fully verified; " :
            summary.Heading == "Sharing audience is not fully identified" ? "Some audiences unknown; " : "";
        return prefix + string.Join("; ", entries);
    }

    public static FileSharingSummary Summarize(FileAccessSnapshot snapshot)
    {
        var active = snapshot.Permissions.Where(permission => permission.ExpiresAt is null || permission.ExpiresAt > snapshot.CheckedAt).ToArray();
        var audiences = active.Where(permission => permission.Type is "anyone" or "domain" or "Sharing link")
            .Select(Describe).Distinct().ToArray();
        if (snapshot.Status != "available")
            return new("Sharing access is not fully verified", "The permissions below may be incomplete. They cannot establish that access is limited to specific people.", audiences);
        if (active.Length == 0)
            return new("Sharing access is not verified", "No unexpired permission entries were returned. This does not establish that the file is private.", audiences);
        if (active.Any(permission => permission.Type is "anyone" or "domain" ||
            permission.Type == "Sharing link" && permission.LinkScope is "anonymous" or "organization"))
            return new("Access extends beyond named people", "Based on the permission check below. Named people and groups may have additional access in the detailed list.", audiences);
        if (active.Any(permission => permission.Type is not ("user" or "group" or "siteUser" or "siteGroup" or "application" or "Permission" or "Sharing link") ||
            permission.Type == "Sharing link" && permission.LinkScope is not ("users" or "existingAccess")))
            return new("Sharing audience is not fully identified", "Some returned permissions have an unrecognized audience. Review the entries below before deciding who can access the file.", audiences);
        return new("Specific people and groups", "Only specific recipients or existing-access links were returned; no public or domain-wide permission was found. Group membership and other provider access rules are not expanded.", audiences);
    }

    public static FileSharingAudience Describe(FilePermission permission)
    {
        var audience = permission.Type switch {
            "anyone" => permission.AllowFileDiscovery == false ? "Anyone with the link" : "Anyone on the internet",
            "domain" => "Anyone in " + permission.Principal + (permission.AllowFileDiscovery == false ? " with the link" : ""),
            "Sharing link" => permission.LinkScope switch {
                "anonymous" => "Anyone with the link",
                "organization" => "Anyone in the organization with the link",
                "users" => "Specific people with the link",
                "existingAccess" => "People who already have access",
                _ => "Sharing link — audience not reported"
            },
            _ => permission.Principal
        };
        var detail = permission.Type is "anyone" or "domain" ? permission.AllowFileDiscovery switch {
            true => "Can be discovered through search; indexing is not guaranteed.",
            false => "Link access; search discovery is disabled for this permission.",
            null => "Search discovery and whether a link is required were not reported."
        } : permission.Type == "Sharing link" ? permission.LinkScope switch {
            "anonymous" => "No sign-in required; people outside the organization can use the link.",
            "organization" => "Requires sign-in to the file's Microsoft organization.",
            "users" => "Forwarding this link does not grant access to other people.",
            "existingAccess" => "This link grants no new access; existing permissions still apply.",
            _ => "The provider did not identify who can use this link."
        } : permission.Type is "group" or "siteGroup" ? "Applies to group members; membership is not expanded." : "";
        if (permission.View == "published" || permission.Role == "publishedReader")
            detail = "Applies to the published version, not editing the source file. " + detail;
        if (permission.PreventsDownload) detail += " Downloads are blocked through this link.";
        return new(audience, Access(permission), detail.Trim());
    }

    private static string Access(FilePermission permission)
    {
        if (permission.LinkScope == "existingAccess") return "Uses existing permissions";
        if (permission.View == "metadata") return "Can see metadata only";
        if (permission.View == "published" || permission.Role == "publishedReader") return "Can view the published version";
        var roles = permission.Role.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        return roles.Length == 0 ? "Access level not reported" : string.Join("; ", roles.Select(role => role switch {
            "reader" or "read" or "view" => "Can view",
            "commenter" => "Can view and comment",
            "writer" or "write" or "edit" => "Can edit",
            "owner" => "Owner — can edit and manage sharing",
            "organizer" => "Manager — can edit and manage access",
            "fileOrganizer" => "Content manager — can edit",
            "embed" => "Can view embedded content",
            _ => "Access level not interpreted (" + role + ")"
        }).Distinct());
    }
}
