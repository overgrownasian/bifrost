namespace Bifrost.Models;

public enum InvestigationKind { User, Device, IP, Email, File, URL, Phishing }

public sealed record InvestigationType(InvestigationKind Kind, string Label, string InputLabel,
    string Placeholder, string Description, string SubjectLabel, string Sample)
{
    public string Slug => Kind.ToString().ToLowerInvariant();
    public static readonly InvestigationType[] All = [
        new(InvestigationKind.User, "User Investigation", "Username or email", "name@example.com",
            "Trace an account through its security activity.", "Investigated account", "alex.morgan@example.com"),
        new(InvestigationKind.Device, "Device Investigation", "Hostname", "WORKSTATION-01",
            "Find device activity, detections and related network evidence.", "Investigated device", "FIELD-LT-042"),
        new(InvestigationKind.IP, "IP Investigation", "IP address", "203.0.113.84",
            "Trace an IP address across source, destination and endpoint records.", "Investigated IP", "203.0.113.84"),
        new(InvestigationKind.URL, "URL Investigation", "URL contains", "example.com, /path or part of a link",
            "Find web requests and link clicks containing this text, across users.", "URL contains", "example.net"),
        new(InvestigationKind.Email, "Email Investigation", "Search value", "sender@example.com",
            "Find emails by sender address, display name, recipient or subject, then select a message to investigate.", "Investigated email", "sender@example.net"),
        new(InvestigationKind.File, "File Investigation", "Filename, document ID, path or hash", "report.pdf or document ID",
            "Find a file, then trace its sharing, access and activity across cloud and endpoint records.", "Investigated file", "report.pdf")
    ];
    public static InvestigationType For(InvestigationKind kind) => All.Single(type => type.Kind == kind);
}
