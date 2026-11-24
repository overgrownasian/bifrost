using Bifrost.Models;
using Bifrost.Services;

internal static class FileSharingChecks
{
    public static void Run(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        var owner = new FilePermission("owner@example.com", "user", "owner", "Direct");
        var publicRead = new FilePermission("Anyone", "anyone", "reader", "Direct") { AllowFileDiscovery = false };
        var domainEdit = new FilePermission("example.com", "domain", "writer", "Direct") { AllowFileDiscovery = false };
        FileAccessSnapshot Snapshot(params FilePermission[] permissions) => new("available", "Google Drive", now, "Returned", permissions);
        var mixed = FileSharing.Summarize(Snapshot(owner, publicRead, domainEdit));
        check(mixed.Heading == "Access extends beyond named people" && mixed.Audiences.Count == 2 &&
            FileSharing.CompactSummary(Snapshot(owner, publicRead, domainEdit)) == "Anyone with link (view); example.com via link (edit)" &&
            mixed.Audiences.Any(item => item.Audience == "Anyone with the link" && item.Access == "Can view") &&
            mixed.Audiences.Any(item => item.Audience == "Anyone in example.com with the link" && item.Access == "Can edit"),
            "sharing summary preserves public viewing and domain editing as separate audiences rather than overstating public access");
        var discoverable = FileSharing.Describe(domainEdit with { AllowFileDiscovery = true });
        check(discoverable.Audience == "Anyone in example.com" && discoverable.Detail.Contains("discovered through search") &&
            !discoverable.Audience.Contains("with the link"), "discoverable domain sharing is distinguished from link-only access");
        var unknownDiscovery = FileSharing.Describe(publicRead with { AllowFileDiscovery = null });
        check(unknownDiscovery.Audience == "Anyone on the internet" && unknownDiscovery.Detail.Contains("not reported"),
            "missing discovery metadata remains unknown rather than defaulting to link-only or searchable sharing");
        var group = new FilePermission("team@example.com", "group", "commenter", "Inherited");
        var restricted = FileSharing.Summarize(Snapshot(owner, group));
        check(restricted.Heading == "Specific people and groups" && restricted.Note.Contains("membership") &&
            FileSharing.CompactSummary(Snapshot(owner, group)) == "Specific people and groups" &&
            FileSharing.Describe(group).Access == "Can view and comment", "specific recipients retain group-expansion limits and readable commenter roles");
        foreach (var status in new[] { "partial", "unavailable", "not-checked" })
        {
            var incomplete = FileSharing.Summarize(Snapshot(owner, publicRead) with { Status = status });
            check(incomplete.Heading == "Sharing access is not fully verified" && incomplete.Audiences.Count == 1 &&
                incomplete.Note.Contains("cannot establish") && FileSharing.CompactSummary(Snapshot(owner, publicRead) with { Status = status }).StartsWith("Not fully verified; "),
                "incomplete " + status + " results preserve known exposure without claiming restricted access");
        }
        check(FileSharing.Summarize(Snapshot()).Heading == "Sharing access is not verified" &&
            FileSharing.Summarize(Snapshot(publicRead with { ExpiresAt = now })).Heading == "Sharing access is not verified" &&
            FileSharing.Summarize(Snapshot(owner, publicRead with { ExpiresAt = now.AddSeconds(-1) })).Audiences.Count == 0 &&
            FileSharing.Summarize(Snapshot(owner, publicRead with { ExpiresAt = now.AddSeconds(1) })).Audiences.Count == 1,
            "empty and expired grants cannot imply private files or create active public access at the snapshot time");
        var published = FileSharing.Describe(publicRead with { Role = "publishedReader", View = "published" });
        check(published.Access == "Can view the published version" && published.Detail.Contains("not editing the source"),
            "published readers are not described as source-file editors or full-file readers");
        check(FileSharing.Describe(domainEdit with { View = "metadata" }).Access == "Can see metadata only",
            "metadata-only permission views do not imply document-content access");

        var link = new FilePermission("Sharing link", "Sharing link", "edit", "Direct") { LinkScope = "organization" };
        check(FileSharing.Describe(link).Audience == "Anyone in the organization with the link" &&
            FileSharing.Describe(link).Access == "Can edit" && FileSharing.Describe(link).Detail.Contains("Requires sign-in"),
            "Microsoft organization links require sign-in and retain their editing role");
        check(FileSharing.Describe(link with { LinkScope = "anonymous", Role = "view", PreventsDownload = true }) is var anonymous &&
            anonymous.Audience == "Anyone with the link" && anonymous.Access == "Can view" && anonymous.Detail.Contains("Downloads are blocked"),
            "anonymous Microsoft view links show external access and link-specific download restrictions");
        var existing = FileSharing.Describe(link with { LinkScope = "existingAccess" });
        check(existing.Access == "Uses existing permissions" && existing.Detail.Contains("no new access") &&
            FileSharing.Summarize(Snapshot(link with { LinkScope = "existingAccess" })).Heading == "Specific people and groups",
            "existing-access links never imply a new organization-wide grant even if the link role says edit");
        check(FileSharing.Describe(link with { LinkScope = "users" }).Audience == "Specific people with the link" &&
            FileSharing.Describe(link with { LinkScope = "users" }).Detail.Contains("does not grant access"),
            "specific-people links do not imply forwarding grants access to others");
        foreach (var scope in new string?[] { null, "unrecognized" })
            check(FileSharing.Summarize(Snapshot(owner, link with { LinkScope = scope })).Heading == "Sharing audience is not fully identified",
                "missing or unknown Microsoft link audiences cannot be labeled restricted");
        check(FileSharing.Describe(group with { Role = "future-role" }).Access.Contains("not interpreted") &&
            FileSharing.Summarize(Snapshot(owner with { Type = "future-type" })).Heading == "Sharing audience is not fully identified",
            "unrecognized provider roles and audience types remain explicit rather than guessed");
    }
}
