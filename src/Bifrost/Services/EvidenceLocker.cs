using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.Data.Sqlite;

namespace Bifrost.Services;

public sealed class EvidenceLocker
{
    public const int MaxCaptureRecords = 100;
    public const int MaxRecords = 1000, MaxRecordBytes = 2 * 1024 * 1024, MaxCaseBytes = 64 * 1024 * 1024;
    private readonly string connectionString;
    private readonly TimeProvider clock;
    public EvidenceLocker(string directory, TimeProvider clock)
    {
        this.clock = clock;
        Directory.CreateDirectory(directory);
        connectionString = new SqliteConnectionStringBuilder { DataSource = Path.Combine(directory, "locker.db"), ForeignKeys = true, DefaultTimeout = 10, Pooling = false }.ToString();
        using var db = Open();
        using var tx = db.BeginTransaction();
        var version = Convert.ToInt32(Command(db, tx, "PRAGMA user_version").ExecuteScalar());
        if (version > 1) throw new InvalidOperationException("The evidence locker database requires a newer Bifrost release.");
        Command(db, tx, """
            CREATE TABLE IF NOT EXISTS Cases(
              Id TEXT PRIMARY KEY, OwnerId TEXT NOT NULL, OwnerName TEXT NOT NULL, Title TEXT NOT NULL, Summary TEXT NOT NULL,
              Shared INTEGER NOT NULL, Closed INTEGER NOT NULL, Version INTEGER NOT NULL, CreatedAt TEXT NOT NULL, UpdatedAt TEXT NOT NULL, Story TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS Evidence(
              Id TEXT PRIMARY KEY, CaseId TEXT NOT NULL REFERENCES Cases(Id), Number INTEGER NOT NULL,
              Snapshot TEXT NOT NULL, SnapshotSha256 TEXT NOT NULL, RawSha256 TEXT NOT NULL, IdentityHash TEXT NOT NULL,
              Note TEXT NOT NULL, Excluded INTEGER NOT NULL DEFAULT 0, UNIQUE(CaseId,Number), UNIQUE(CaseId,IdentityHash));
            CREATE TABLE IF NOT EXISTS Audit(
              Id INTEGER PRIMARY KEY AUTOINCREMENT, CaseId TEXT NOT NULL REFERENCES Cases(Id), At TEXT NOT NULL,
              ActorId TEXT NOT NULL, ActorName TEXT NOT NULL, Action TEXT NOT NULL, Details TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS AuditCase ON Audit(CaseId,Id);
            CREATE TRIGGER IF NOT EXISTS EvidenceImmutable BEFORE UPDATE OF Id,CaseId,Number,Snapshot,SnapshotSha256,RawSha256,IdentityHash ON Evidence
              BEGIN SELECT RAISE(ABORT,'Captured evidence is immutable'); END;
            CREATE TRIGGER IF NOT EXISTS EvidenceRetained BEFORE DELETE ON Evidence BEGIN SELECT RAISE(ABORT,'Captured evidence must be retained'); END;
            CREATE TRIGGER IF NOT EXISTS AuditImmutable BEFORE UPDATE ON Audit BEGIN SELECT RAISE(ABORT,'Audit history is immutable'); END;
            CREATE TRIGGER IF NOT EXISTS AuditRetained BEFORE DELETE ON Audit BEGIN SELECT RAISE(ABORT,'Audit history must be retained'); END;
            PRAGMA user_version=1;
            """).ExecuteNonQuery();
        tx.Commit();
    }
    private SqliteConnection Open() { var db = new SqliteConnection(connectionString); db.Open(); return db; }
    private static SqliteCommand Command(SqliteConnection db, SqliteTransaction? tx, string sql, params (string, object?)[] values)
    {
        var command = db.CreateCommand(); command.Transaction = tx; command.CommandText = sql;
        foreach (var (name, value) in values) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }
    private static string Stamp(DateTimeOffset value) => value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
    private static DateTimeOffset Time(string value) => DateTimeOffset.Parse(value, CultureInfo.InvariantCulture);
    public static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
    private static string Text(string? value, int max, bool required = false)
    {
        value = value?.Trim() ?? "";
        if (value.Length > max || required && value.Length == 0 || value.Contains('\0')) throw new LockerException(400, "Enter valid text within the displayed length limit.");
        return value;
    }
    private const string CaseSelect = "SELECT c.*, (SELECT COUNT(*) FROM Evidence e WHERE e.CaseId=c.Id) FROM Cases c";
    private static LockerCase ReadCase(SqliteDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
        r.GetBoolean(5), r.GetBoolean(6), r.GetInt64(7), Time(r.GetString(8)), Time(r.GetString(9)), JsonSerializer.Deserialize<StorySection[]>(r.GetString(10))!, r.GetInt32(11));
    private static LockerCase Require(SqliteConnection db, SqliteTransaction tx, Investigator actor, string id, bool edit = false, long? version = null, bool owner = false)
    {
        using var cmd = Command(db, tx, CaseSelect + " WHERE c.Id=$id AND (c.OwnerId=$owner OR c.Shared=1)", ("$id", id), ("$owner", actor.Id));
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) throw new LockerException(404, "Case not found or access is unavailable.");
        var item = ReadCase(reader);
        if (owner && item.OwnerId != actor.Id) throw new LockerException(403, "Only the case owner can change case settings.");
        if (edit && item.Closed) throw new LockerException(409, "This case is closed. Its owner must reopen it before making changes.");
        if (version is not null && version != item.Version) throw new LockerException(409, "This case changed in another window. Reload before saving your changes.");
        return item;
    }
    private void Audit(SqliteConnection db, SqliteTransaction tx, Investigator actor, string id, string action, object details)
        => Command(db, tx, "INSERT INTO Audit(CaseId,At,ActorId,ActorName,Action,Details) VALUES($case,$at,$actor,$name,$action,$details)",
            ("$case", id), ("$at", Stamp(clock.GetUtcNow())), ("$actor", actor.Id), ("$name", actor.Name), ("$action", action), ("$details", JsonSerializer.Serialize(details))).ExecuteNonQuery();
    private void Touch(SqliteConnection db, SqliteTransaction tx, string id)
        => Command(db, tx, "UPDATE Cases SET Version=Version+1,UpdatedAt=$at WHERE Id=$id", ("$id", id), ("$at", Stamp(clock.GetUtcNow()))).ExecuteNonQuery();
    public IReadOnlyList<LockerCase> List(Investigator actor)
    {
        using var db = Open(); using var cmd = Command(db, null, CaseSelect + " WHERE c.OwnerId=$owner OR c.Shared=1 ORDER BY c.Closed,c.UpdatedAt DESC", ("$owner", actor.Id));
        using var reader = cmd.ExecuteReader(); var results = new List<LockerCase>();
        while (reader.Read()) results.Add(ReadCase(reader)); return results;
    }
    public string Create(Investigator actor, string title, string summary)
    {
        title = Text(title, 160, true); summary = Text(summary, 8000);
        using var db = Open(); using var tx = db.BeginTransaction();
        var id = Guid.NewGuid().ToString("N"); var now = Stamp(clock.GetUtcNow());
        Command(db, tx, "INSERT INTO Cases VALUES($id,$owner,$name,$title,$summary,0,0,1,$now,$now,'[]')", ("$id", id), ("$owner", actor.Id), ("$name", actor.Name), ("$title", title), ("$summary", summary), ("$now", now)).ExecuteNonQuery();
        Audit(db, tx, actor, id, "Case created", new { title, summary }); tx.Commit(); return id;
    }
    public LockerDetail Get(Investigator actor, string id, string? export = null)
    {
        using var db = Open(); using var tx = db.BeginTransaction(deferred: export is null);
        var item = Require(db, tx, actor, id);
        if (export is not null) Audit(db, tx, actor, id, "Evidence exported", new { format = export, version = item.Version });
        var evidence = new List<LockerEvidence>();
        using (var cmd = Command(db, tx, "SELECT Id,Number,Snapshot,SnapshotSha256,RawSha256,Note,Excluded FROM Evidence WHERE CaseId=$id ORDER BY Number", ("$id", id)))
        using (var reader = cmd.ExecuteReader()) while (reader.Read()) evidence.Add(new(reader.GetString(0), reader.GetInt32(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetString(5), reader.GetBoolean(6)));
        if (evidence.Any(e => Hash(e.SnapshotJson) != e.SnapshotSha256 || Hash(e.Snapshot.RawJson) != e.RawSha256))
            throw new LockerException(409, "Saved evidence failed its integrity check. Contact the server administrator before using or exporting this case.");
        var audit = new List<LockerAudit>();
        using (var cmd = Command(db, tx, "SELECT Id,At,ActorName,Action,Details FROM Audit WHERE CaseId=$id ORDER BY Id", ("$id", id)))
        using (var reader = cmd.ExecuteReader()) while (reader.Read()) audit.Add(new(reader.GetInt64(0), Time(reader.GetString(1)), reader.GetString(2), reader.GetString(3), reader.GetString(4)));
        tx.Commit(); return new(item, evidence, audit);
    }
    public void Settings(Investigator actor, string id, long version, string title, string summary, bool shared, bool closed)
    {
        title = Text(title, 160, true); summary = Text(summary, 8000);
        using var db = Open(); using var tx = db.BeginTransaction(); var before = Require(db, tx, actor, id, version: version, owner: true);
        Command(db, tx, "UPDATE Cases SET Title=$title,Summary=$summary,Shared=$shared,Closed=$closed WHERE Id=$id", ("$id", id), ("$title", title), ("$summary", summary), ("$shared", shared), ("$closed", closed)).ExecuteNonQuery();
        Audit(db, tx, actor, id, "Case settings updated", new { before = new { before.Title, before.Summary, before.Shared, before.Closed }, after = new { title, summary, shared, closed } });
        Touch(db, tx, id); tx.Commit();
    }
    public int Capture(Investigator actor, string id, IReadOnlyList<(SavedInvestigation Capture, SecurityEvent Event)> records, string note)
    {
        note = Text(note, 8000);
        if (records.Count is < 1 or > MaxCaptureRecords) throw new LockerException(400, $"Choose between one and {MaxCaptureRecords} source records.");
        using var db = Open(); using var tx = db.BeginTransaction(); Require(db, tx, actor, id, edit: true);
        int added = 0;
        foreach (var (capture, item) in records)
        {
            var raw = item.Raw.GetRawText(); var identity = Hash(item.Source + "\n" + raw);
            if (Convert.ToInt32(Command(db, tx, "SELECT COUNT(*) FROM Evidence WHERE CaseId=$id AND IdentityHash=$hash", ("$id", id), ("$hash", identity)).ExecuteScalar()) > 0) continue;
            var query = new InvestigationQuery { Account = capture.Query.Account, Kind = capture.Query.Kind, Hours = capture.Query.Hours, Start = capture.Result.Start, End = capture.Result.End };
            var snapshot = new EvidenceSnapshot(1, item, raw, query, capture.Origin, capture.LoadedAt, clock.GetUtcNow(), actor.Name,
                JsonSerializer.SerializeToElement(new { capture.Result.NetworkPolicyVersion, capture.Result.IsLoading, capture.Result.SourceStatus, capture.Result.Warnings, capture.Result.EnrichmentWarnings, capture.Result.NetworkPolicyWarning,
                    IpDetails = capture.Result.IpDetails.Where(pair => item.Ips.Contains(pair.Key)).ToDictionary(),
                    IpReputations = capture.Result.IpReputations.Where(pair => item.Ips.Contains(pair.Key)).ToDictionary(), capture.Result.ReputationFeeds }));
            var json = JsonSerializer.Serialize(snapshot); var size = Encoding.UTF8.GetByteCount(json);
            var number = Convert.ToInt32(Command(db, tx, "SELECT COALESCE(MAX(Number),0)+1 FROM Evidence WHERE CaseId=$id", ("$id", id)).ExecuteScalar());
            var used = Convert.ToInt64(Command(db, tx, "SELECT COALESCE(SUM(length(CAST(Snapshot AS BLOB))),0) FROM Evidence WHERE CaseId=$id", ("$id", id)).ExecuteScalar());
            if (size > MaxRecordBytes || number > MaxRecords || used + size > MaxCaseBytes) throw new LockerException(400, "Case capacity reached (1,000 records / 64 MB), or a record exceeds 2 MB. No records from this save were added.");
            var evidenceId = Guid.NewGuid().ToString("N");
            Command(db, tx, "INSERT INTO Evidence VALUES($record,$case,$number,$snapshot,$snapshotHash,$rawHash,$identity,$note,0)",
                ("$record", evidenceId), ("$case", id), ("$number", number), ("$snapshot", json), ("$snapshotHash", Hash(json)), ("$rawHash", Hash(raw)), ("$identity", identity), ("$note", note)).ExecuteNonQuery();
            Audit(db, tx, actor, id, "Evidence saved", new { evidenceId, number, item.Source, item.Id, rawSha256 = Hash(raw), note }); added++;
        }
        if (added > 0) Touch(db, tx, id);
        tx.Commit(); return added;
    }
    public void Annotate(Investigator actor, string id, long version, string evidenceId, string note, bool excluded)
    {
        note = Text(note, 8000);
        using var db = Open(); using var tx = db.BeginTransaction(); var item = Require(db, tx, actor, id, edit: true, version: version);
        if (excluded && item.Story.Any(section => section.EvidenceIds.Contains(evidenceId))) throw new LockerException(400, "Remove this record's story references before excluding it from the report.");
        string previous; bool wasExcluded;
        using (var cmd = Command(db, tx, "SELECT Note,Excluded FROM Evidence WHERE CaseId=$case AND Id=$id", ("$case", id), ("$id", evidenceId)))
        using (var reader = cmd.ExecuteReader()) { if (!reader.Read()) throw new LockerException(404, "Evidence not found."); previous = reader.GetString(0); wasExcluded = reader.GetBoolean(1); }
        Command(db, tx, "UPDATE Evidence SET Note=$note,Excluded=$excluded WHERE CaseId=$case AND Id=$id", ("$note", note), ("$excluded", excluded), ("$case", id), ("$id", evidenceId)).ExecuteNonQuery();
        Audit(db, tx, actor, id, "Evidence annotation updated", new { evidenceId, before = new { note = previous, excluded = wasExcluded }, after = new { note, excluded } });
        Touch(db, tx, id); tx.Commit();
    }
    public void Story(Investigator actor, string id, long version, string sectionId, string title, string text, string[] evidenceIds, string action)
    {
        using var db = Open(); using var tx = db.BeginTransaction(); var item = Require(db, tx, actor, id, edit: true, version: version);
        var sections = item.Story.ToList(); var index = sections.FindIndex(s => s.Id == sectionId);
        if (action == "save")
        {
            title = Text(title, 160, true); text = Text(text, 8000, true);
            if (evidenceIds.Length > 100 || evidenceIds.Distinct().Count() != evidenceIds.Length) throw new LockerException(400, "Select up to 100 evidence references per story section.");
            foreach (var evidenceId in evidenceIds)
                if (Convert.ToInt32(Command(db, tx, "SELECT COUNT(*) FROM Evidence WHERE CaseId=$case AND Id=$id AND Excluded=0", ("$case", id), ("$id", evidenceId)).ExecuteScalar()) != 1)
                    throw new LockerException(400, "Story references must belong to this case and be included in its report.");
            if (sectionId.Length > 0 && index < 0) throw new LockerException(404, "Story section not found.");
            var section = new StorySection(index < 0 ? Guid.NewGuid().ToString("N") : sectionId, title, text, evidenceIds);
            if (index < 0) { if (sections.Count >= 100) throw new LockerException(400, "Use up to 100 story sections per case."); sections.Add(section); } else sections[index] = section;
        }
        else
        {
            if (index < 0) throw new LockerException(404, "Story section not found.");
            if (action == "remove") sections.RemoveAt(index);
            else if (action is "up" or "down")
            {
                var next = index + (action == "up" ? -1 : 1);
                if (next >= 0 && next < sections.Count) (sections[index], sections[next]) = (sections[next], sections[index]);
            }
            else throw new LockerException(400, "Unknown story action.");
        }
        Command(db, tx, "UPDATE Cases SET Story=$story WHERE Id=$id", ("$story", JsonSerializer.Serialize(sections)), ("$id", id)).ExecuteNonQuery();
        Audit(db, tx, actor, id, "Story updated", new { action, before = index >= 0 ? item.Story[index] : null,
            after = action == "save" ? sections[index >= 0 ? index : sections.Count - 1] : null, order = sections.Select(section => section.Id) }); Touch(db, tx, id); tx.Commit();
    }
}
