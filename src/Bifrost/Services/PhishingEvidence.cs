using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed record PhishingRecord(SecurityEvent Evidence, string Provider, string Category, string Signal,
    string Reason, string Verdict, string? Reporter, EmailRecord Email);

public static class PhishingEvidence
{
    public const string Reports = "User reports";
    public const string Detections = "Provider detections";
    public const string Other = "Other records";
    public static readonly string[] Categories = [Reports, Detections, Other];

    public static PhishingRecord? Read(SecurityEvent item)
    {
        var record = item.Raw.TryGetProperty("_source", out var inner) ? inner : item.Raw;
        using var embedded = EventNormalizer.ReadEmbedded(record);
        var roots = new[] { embedded?.RootElement ?? default, record };
        string? Text(params string[] paths) => roots.Select(root => EventNormalizer.First(root, paths)).FirstOrDefault(value => value is not null);
        IEnumerable<string> Values(params string[] paths) => roots.SelectMany(root => paths.SelectMany(path => Scalars(EventNormalizer.Field(root, path))));
        var integration = EmailMessages.AdluminIntegration(item);
        var defender = Text("parser") is "azure_windef_alerts" or "azure_windef_incidents";
        var microsoft = item.Source == "microsoft_graph_email" || integration == "office365_events" || defender;
        var google = integration == "google_workspace";
        if (!microsoft && !google) return null;
        var email = EmailMessages.Read(item);
        PhishingRecord Result(string category, string signal, string reason, string? verdict = null, string? reporter = null) =>
            new(item, microsoft ? "Microsoft" : "Google", category, signal, reason, verdict ?? "Not reported", reporter, email);

        if (microsoft)
        {
            var operation = Text("Operation", "ActionType");
            if (operation == "AttackSimUserSubmission") return null;
            var verdict = Text("RescanResult.RescanVerdict", "RescanVerdict", "Verdict", "ThreatTypes", "DeliveryMessageInfo.FinalFilterVerdict");
            if (operation is "UserSubmission" or "UserSubmissionTriage" or "CustomSubmission" or "AdminSubmissionSubmitted" or "AdminSubmissionTriage")
            {
                if (Text("SubmissionContentType") is { } content && !content.Equals("Mail", StringComparison.OrdinalIgnoreCase)) return null;
                var reason = Text("SubmissionReason", "ReportedReason", "ReportType") ?? roots.SelectMany(root =>
                    new[] { "SubmissionReason", "ReportedReason", "ReportType" }.SelectMany(name => NamedValues(EventNormalizer.Field(root, "ExtendedProperties"), name))).FirstOrDefault();
                // A provider verdict and numeric SubmissionType do not establish what the user reported.
                if (reason is not null && !IsPhish(reason)) return null;
                if (reason is null && (operation is "UserSubmission" or "CustomSubmission" || verdict is null || !IsPhish(verdict))) return null;
                var category = operation == "UserSubmission" ? Reports : Other;
                var signal = operation switch {
                    "UserSubmission" => "User report to Microsoft", "CustomSubmission" => "Report to organization mailbox",
                    "AdminSubmissionSubmitted" => "Administrator submission", _ => "Submission review" };
                return Result(category, signal, reason ?? "Report reason not recorded", verdict, Text("UserId", "SubmitterId"));
            }
            if (item.Source == "microsoft_graph_email" || operation is "TIMailData" or "TIMessage" or "Mailflow")
            {
                var threat = Values("ThreatTypes", "Verdict", "PhishConfidenceLevel", "DetectionType", "DeliveryMessageInfo.FinalFilterVerdict").FirstOrDefault(IsPhish);
                if (threat is null) return null;
                return Result(Detections, "Defender phishing verdict", threat, verdict);
            }
            if (defender)
            {
                var title = Text("title", "displayName") ?? "Defender alert";
                var threats = roots.SelectMany(root => NamedValues(root, "threats")).ToArray();
                if (!IsPhish(title) && !threats.Any(IsPhish)) return null;
                var reportAlert = title.Contains("reported", StringComparison.OrdinalIgnoreCase);
                return Result(reportAlert ? Other : Detections, reportAlert ? "Defender report alert" : "Defender phishing alert",
                    title, Text("determination", "classification", "status"));
            }
            return null;
        }

        // Alert Center types are distinct from arbitrary subject/body text in Google audit records.
        var alertType = Text("type", "alertType", "alert.type");
        if (alertType is "User reported phishing" or "Phishing reclassification" or "Phishing message detected post-delivery" or "Gmail potential employee spoofing")
        {
            var messages = roots.SelectMany(root => new[] { "data.messages", "messages" }.Select(path => EventNormalizer.Field(root, path)))
                .Where(value => value.ValueKind == JsonValueKind.Array).SelectMany(value => value.EnumerateArray()).ToArray();
            if (messages.Length > 0)
                email = email with {
                    Subject = string.Join("; ", messages.Select(message => EventNormalizer.First(message, ["subjectText"])).OfType<string>().Distinct()) is { Length: > 0 } subjects ? subjects : email.Subject,
                    Recipients = email.Recipients.Concat(messages.Select(message => EventNormalizer.First(message, ["recipient"])).OfType<string>()).Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
                };
            var report = alertType == "User reported phishing";
            return Result(report ? Reports : Detections, alertType, alertType,
                Text("data.systemActionType", "systemActionType"), Text("actor.email", "reporter", "reporterEmail"));
        }
        foreach (var root in roots)
        {
            var events = EventNormalizer.Field(root, "events");
            if (events.ValueKind != JsonValueKind.Array) continue;
            foreach (var entry in events.EnumerateArray())
            {
                var name = EventNormalizer.First(entry, ["name"]);
                if (name is "user_reported_phishing" or "report_phishing" or "phishing_reclassification")
                    return Result(name == "phishing_reclassification" ? Detections : Reports, name.Replace('_', ' '), "Phishing", reporter: Text("actor.email"));
                // Gmail delivery events encode their subtype and classification in nested named parameters.
                var types = NamedValues(entry, "mail_event_type").ToArray();
                var classifications = NamedValues(entry, "spam_classification").ToArray();
                // A reason cannot override an explicit not-spam classification.
                var classification = (classifications.Length > 0 ? classifications : NamedValues(entry, "classification_reason")).FirstOrDefault(IsPhish);
                if (classification is not null && types.Any(type => type is "2" or "3" or "4" or "5"))
                    return Result(types.Contains("3") ? Reports : Detections, types.Contains("3") ? "Gmail user report" : "Gmail phishing classification",
                        classification, classification, types.Contains("3") ? Text("actor.email") : null);
            }
        }
        return null;
    }

    private static bool IsPhish(string value) => !Regex.IsMatch(value, @"\b(no|not|non)[\s-]+phish", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant) &&
        Regex.IsMatch(value, @"\b(phish|phishing|highconfphish|highconfidencephish)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static IEnumerable<string> Scalars(JsonElement value)
    {
        if (value.ValueKind is JsonValueKind.String or JsonValueKind.Number) yield return value.ToString();
        if (value.ValueKind == JsonValueKind.Array)
            foreach (var child in value.EnumerateArray()) foreach (var scalar in Scalars(child)) yield return scalar;
    }
    internal static IEnumerable<string> NamedValues(JsonElement value, string name, int depth = 0)
    {
        if (depth > 16) yield break;
        if (value.ValueKind == JsonValueKind.Object)
        {
            if (EventNormalizer.First(value, ["name", "Name"]) is { } key && key.Equals(name, StringComparison.OrdinalIgnoreCase))
                foreach (var field in new[] { "value", "intValue", "multiValue", "Value" })
                    foreach (var scalar in Scalars(EventNormalizer.Field(value, field))) yield return scalar;
            foreach (var property in value.EnumerateObject())
            {
                if (property.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                    foreach (var scalar in Scalars(property.Value)) yield return scalar;
                foreach (var scalar in NamedValues(property.Value, name, depth + 1)) yield return scalar;
            }
        }
        if (value.ValueKind == JsonValueKind.Array)
            foreach (var child in value.EnumerateArray()) foreach (var scalar in NamedValues(child, name, depth + 1)) yield return scalar;
    }
}
