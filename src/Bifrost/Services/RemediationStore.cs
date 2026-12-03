using System.Text.Json;
using Bifrost.Models;
using Microsoft.Data.Sqlite;

namespace Bifrost.Services;

public sealed partial class RemediationStore
{
    private readonly string connectionString;
    public RemediationStore(string directory)
    {
        Directory.CreateDirectory(directory);
        connectionString = new SqliteConnectionStringBuilder { DataSource = Path.Combine(directory, "remediation.db"), Pooling = false, DefaultTimeout = 10 }.ToString();
        using var db = Open();
        using var command = Command(db, """
            CREATE TABLE IF NOT EXISTS Operations(Id TEXT PRIMARY KEY, Owner TEXT NOT NULL, Plan TEXT NOT NULL, Expires TEXT NOT NULL, Started INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS Audit(Sequence INTEGER PRIMARY KEY AUTOINCREMENT, Id TEXT NOT NULL, At TEXT NOT NULL, Actor TEXT NOT NULL, Account TEXT NOT NULL, Action TEXT NOT NULL, Reason TEXT NOT NULL, Stage TEXT NOT NULL, Details TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS AuditAccount ON Audit(Account,Sequence);
            CREATE TRIGGER IF NOT EXISTS AuditImmutable BEFORE UPDATE ON Audit BEGIN SELECT RAISE(ABORT,'Remediation audit is immutable'); END;
            CREATE TRIGGER IF NOT EXISTS AuditRetained BEFORE DELETE ON Audit BEGIN SELECT RAISE(ABORT,'Remediation audit must be retained'); END;
            """);
        command.ExecuteNonQuery();
        InitializeResourceResponses(db);
    }
    private SqliteConnection Open() { var db = new SqliteConnection(connectionString); db.Open(); return db; }
    private static SqliteCommand Command(SqliteConnection db, string sql, params (string, object)[] values)
    {
        var command = db.CreateCommand(); command.CommandText = sql;
        foreach (var (name, value) in values) command.Parameters.AddWithValue(name, value);
        return command;
    }
    public void Save(string owner, RemediationPlan plan)
    {
        using var db = Open();
        using var command = Command(db, "INSERT INTO Operations(Id,Owner,Plan,Expires) VALUES($id,$owner,$plan,$expires)",
            ("$id", plan.Id), ("$owner", owner), ("$plan", JsonSerializer.Serialize(plan)), ("$expires", plan.ExpiresAt.ToUniversalTime().ToString("O")));
        command.ExecuteNonQuery();
    }
    public RemediationPlan? Get(string owner, string id)
    {
        using var db = Open();
        using var command = Command(db, "SELECT Plan FROM Operations WHERE Id=$id AND Owner=$owner", ("$id", id), ("$owner", owner));
        return command.ExecuteScalar() is string json ? JsonSerializer.Deserialize<RemediationPlan>(json) : null;
    }
    public bool Begin(string owner, string actor, RemediationPlan plan, DateTimeOffset now)
    {
        using var db = Open();
        using var tx = db.BeginTransaction();
        using var command = Command(db, "UPDATE Operations SET Started=1 WHERE Id=$id AND Owner=$owner AND Started=0 AND Expires>$now",
            ("$id", plan.Id), ("$owner", owner), ("$now", now.ToUniversalTime().ToString("O")));
        command.Transaction = tx;
        if (command.ExecuteNonQuery() != 1) return false;
        using var audit = AuditCommand(db, actor, plan, now, "Started", JsonSerializer.Serialize(plan.Targets.Select(a => new { a.Provider, a.Id, a.Login, a.Enabled, a.Synced, a.AdVerification })));
        audit.Transaction = tx; audit.ExecuteNonQuery();
        foreach (var operation in plan.Operations ?? plan.Targets.Select(t => new RemediationOperation(t.Provider + ":" + plan.Action, plan.Action, t)).ToArray())
        {
            var result = new RemediationResult(operation.Target.Provider, "Queued", "Waiting to execute.", AccountId: operation.Target.Id,
                AccountLogin: operation.Target.Login, Action: operation.Action, Outcome: "Queued", PreviousEnabled: operation.Target.Enabled);
            using var queued = AuditCommand(db, actor, plan, now, "Queued", JsonSerializer.Serialize(result));
            queued.Transaction = tx; queued.ExecuteNonQuery();
        }
        tx.Commit();
        return true;
    }
    private static SqliteCommand AuditCommand(SqliteConnection db, string actor, RemediationPlan plan, DateTimeOffset now, string stage, string details) =>
        Command(db, "INSERT INTO Audit(Id,At,Actor,Account,Action,Reason,Stage,Details) VALUES($id,$at,$actor,$account,$action,$reason,$stage,$details)",
            ("$id", plan.Id), ("$at", now.ToUniversalTime().ToString("O")), ("$actor", actor), ("$account", plan.Account.ToLowerInvariant()),
            ("$action", plan.Action), ("$reason", plan.Reason), ("$stage", stage), ("$details", details));
    public void Record(string actor, RemediationPlan plan, DateTimeOffset now, RemediationResult result)
    {
        using var db = Open();
        using var command = AuditCommand(db, actor, plan, now, result.Status, JsonSerializer.Serialize(result));
        command.ExecuteNonQuery();
    }
    public RemediationAudit[] History(string account)
    {
        using var db = Open();
        using var command = Command(db, "SELECT Id,At,Actor,Action,Reason,Stage,Details FROM Audit WHERE Account=$account ORDER BY Sequence DESC LIMIT 30", ("$account", account.ToLowerInvariant()));
        using var reader = command.ExecuteReader(); var history = new List<RemediationAudit>();
        while (reader.Read()) history.Add(new(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetString(5), reader.GetString(6)));
        return history.ToArray();
    }
    public RemediationAudit[] AccountHistory(string account)
    {
        using var db = Open();
        using var command = Command(db, """
            WITH Recent AS (
                SELECT a.Id, MAX(a.Sequence) AS Latest FROM Audit a JOIN Operations o ON o.Id=a.Id
                WHERE lower(COALESCE(json_extract(o.Plan,'$.TargetAccount'),json_extract(o.Plan,'$.Account')))=$account
                    OR EXISTS (SELECT 1 FROM json_each(o.Plan,'$.Targets') t WHERE lower(json_extract(t.value,'$.Login'))=$account)
                GROUP BY a.Id ORDER BY Latest DESC LIMIT 100
            )
            SELECT a.Id,a.At,a.Actor,a.Action,a.Reason,a.Stage,a.Details,o.Plan
            FROM Audit a JOIN Recent r ON r.Id=a.Id JOIN Operations o ON o.Id=a.Id ORDER BY a.Sequence DESC
            """, ("$account", account.ToLowerInvariant()));
        using var reader = command.ExecuteReader(); var history = new List<RemediationAudit>();
        while (reader.Read())
        {
            var plan = JsonSerializer.Deserialize<RemediationPlan>(reader.GetString(7))!;
            history.Add(new(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetString(5), reader.GetString(6),
                plan.Investigation, plan.CaseReference, plan.TargetAccount ?? plan.Account));
        }
        return history.ToArray();
    }
    public RemediationProgress? Progress(string owner, string id)
    {
        var plan = Get(owner, id);
        if (plan is null) return null;
        using var db = Open();
        using var command = Command(db, "SELECT Stage,Details FROM Audit WHERE Id=$id ORDER BY Sequence", ("$id", id));
        using var reader = command.ExecuteReader();
        var started = false; var results = new Dictionary<string, RemediationResult>();
        while (reader.Read())
        {
            if (reader.GetString(0) == "Started") { started = true; continue; }
            var result = JsonSerializer.Deserialize<RemediationResult>(reader.GetString(1))!;
            results[result.Provider + ":" + (result.Action ?? plan.Action)] = result;
        }
        var operations = plan.Operations ?? plan.Targets.Select(t => new RemediationOperation(t.Provider + ":" + plan.Action, plan.Action, t)).ToArray();
        var rows = operations.Select(o => results.GetValueOrDefault(o.Key) ?? new(o.Target.Provider, "Queued", "Waiting to execute.", AccountId: o.Target.Id,
            AccountLogin: o.Target.Login, Action: o.Action, Outcome: "Queued", PreviousEnabled: o.Target.Enabled)).ToArray();
        return new(plan, rows, started, started && rows.All(r => r.Status is not ("Queued" or "Running")));
    }
    public DateTimeOffset? LastPasswordReset(string account, string provider, string id)
    {
        using var db = Open();
        using var command = Command(db, "SELECT Details FROM Audit WHERE Account=$account AND Action='ResetPassword' AND Stage IN ('Succeeded','Partial') ORDER BY Sequence DESC", ("$account", account.ToLowerInvariant()));
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            var result = JsonSerializer.Deserialize<RemediationResult>(reader.GetString(0));
            if (result?.Provider == provider && result.AccountId == id) return result.PasswordChangedAt;
        }
        return null;
    }
}
