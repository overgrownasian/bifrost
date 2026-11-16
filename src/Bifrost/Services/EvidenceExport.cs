using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public static class EvidenceExport
{
    private static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true };
    public static string CsvCell(string? value)
    {
        value ??= "";
        // Spreadsheet programs can execute formulas even inside quoted CSV cells.
        if (value.TrimStart().StartsWith('=') || value.TrimStart().StartsWith('+') || value.TrimStart().StartsWith('-') || value.TrimStart().StartsWith('@') || value.StartsWith('\t') || value.StartsWith('\r') || value.StartsWith('\n')) value = "'" + value;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }
    public static byte[] Zip(LockerDetail detail)
    {
        using var output = new MemoryStream();
        using (var zip = new ZipArchive(output, ZipArchiveMode.Create, true))
        {
            var files = new List<object>();
            void Add(string name, string content)
            {
                var bytes = Encoding.UTF8.GetBytes(content);
                using var stream = zip.CreateEntry(name, CompressionLevel.Optimal).Open(); stream.Write(bytes);
                files.Add(new { path = name, sha256 = EvidenceLocker.Hash(content), bytes = bytes.Length });
            }
            Add("case.json", JsonSerializer.Serialize(new { detail.Case, records = detail.Evidence.Select(e => new { e.Id, e.Number, e.Note, e.Excluded, e.RawSha256, e.SnapshotSha256 }) }, Pretty));
            Add("audit.json", JsonSerializer.Serialize(detail.Audit, Pretty));
            var csv = new StringBuilder("Evidence,Recorded at (UTC),Source,Provider,Title,Account,Annotation,Excluded,Raw SHA-256\r\n");
            foreach (var item in detail.Evidence.OrderBy(e => e.Snapshot.Event.Timestamp is null).ThenBy(e => e.Snapshot.Event.Timestamp).ThenBy(e => e.Number))
            {
                var snapshot = item.Snapshot; var record = snapshot.Event;
                Add($"originals/evidence-{item.Number:D4}.json", snapshot.RawJson);
                Add($"snapshots/evidence-{item.Number:D4}.json", item.SnapshotJson);
                csv.AppendLine(string.Join(",", new[] { "E" + item.Number, record.Timestamp?.ToUniversalTime().ToString("O"), record.Source, record.Provider, record.Title, record.Account, item.Note, item.Excluded.ToString(), item.RawSha256 }.Select(CsvCell)));
            }
            Add("timeline.csv", csv.ToString());
            Add("README.txt", "Bifrost evidence export\nOriginals and snapshots include all retained evidence, including excluded records. The printable report omits excluded records.\nSHA-256 values cover exact UTF-8 file bytes. They detect changes to this export, not source authenticity or independent chain of custody.\nSnapshots preserve original source data, query/capture metadata and enrichment from the loaded result. Enrichment describes its lookup time, not event-time reputation.\nCase annotations and story references are in case.json; change history is in audit.json. CSV timestamps are UTC and formula-like text is prefixed with an apostrophe for safe spreadsheet viewing.\n");
            var manifest = zip.CreateEntry("manifest.json");
            using var writer = new StreamWriter(manifest.Open(), new UTF8Encoding(false));
            writer.Write(JsonSerializer.Serialize(new { formatVersion = 1, caseId = detail.Case.Id, caseVersion = detail.Case.Version, exportedAt = DateTimeOffset.UtcNow, files }, Pretty));
        }
        return output.ToArray();
    }
}
