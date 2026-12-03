using System.Text.Json;
using Bifrost.Models;
using Microsoft.Data.Sqlite;

namespace Bifrost.Services;

public sealed partial class RemediationStore
{
    private static void InitializeResourceResponses(SqliteConnection db)
    {
        using var command = Command(db, """
            CREATE TABLE IF NOT EXISTS ResourceResponses(Id TEXT PRIMARY KEY, Owner TEXT NOT NULL, Plan TEXT NOT NULL, Expires TEXT NOT NULL, Started INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS ResourceAudit(Sequence INTEGER PRIMARY KEY AUTOINCREMENT, Id TEXT NOT NULL, At TEXT NOT NULL, Actor TEXT NOT NULL, Resource TEXT NOT NULL, Result TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ResourceAuditResource ON ResourceAudit(Resource,Sequence);
            CREATE TABLE IF NOT EXISTS ManagedUrls(Domain TEXT PRIMARY KEY,Note TEXT NOT NULL,Version TEXT NOT NULL);
            CREATE TRIGGER IF NOT EXISTS ResourceAuditImmutable BEFORE UPDATE ON ResourceAudit BEGIN SELECT RAISE(ABORT,'Response audit is immutable'); END;
            CREATE TRIGGER IF NOT EXISTS ResourceAuditRetained BEFORE DELETE ON ResourceAudit BEGIN SELECT RAISE(ABORT,'Response audit must be retained'); END;
            """); command.ExecuteNonQuery();
    }
    public void SaveResponse(string owner, ResourceResponsePlan plan)
    {
        using var db = Open(); using var command = Command(db, "INSERT INTO ResourceResponses(Id,Owner,Plan,Expires) VALUES($id,$owner,$plan,$expires)",
            ("$id",plan.Id),("$owner",owner),("$plan",JsonSerializer.Serialize(plan)),("$expires",plan.ExpiresAt.ToUniversalTime().ToString("O"))); command.ExecuteNonQuery();
    }
    public ResourceResponsePlan? GetResponse(string owner,string id)
    {
        using var db=Open(); using var command=Command(db,"SELECT Plan FROM ResourceResponses WHERE Id=$id AND Owner=$owner",("$id",id),("$owner",owner));
        return command.ExecuteScalar() is string json ? JsonSerializer.Deserialize<ResourceResponsePlan>(json) : null;
    }
    public bool BeginResponse(string owner,string actor,ResourceResponsePlan plan,DateTimeOffset now)
    {
        using var db=Open(); using var tx=db.BeginTransaction(); using var command=Command(db,"UPDATE ResourceResponses SET Started=1 WHERE Id=$id AND Owner=$owner AND Started=0 AND Expires>$now",
            ("$id",plan.Id),("$owner",owner),("$now",now.ToUniversalTime().ToString("O"))); command.Transaction=tx;
        if(command.ExecuteNonQuery()!=1)return false;
        foreach(var operation in plan.Operations)
        {
            using var audit=ResourceAuditCommand(db,plan.Id,operation.Target.Key,actor,now,new(operation.Id,operation.Target.Provider,operation.Target.Name,operation.Action,"Queued","Waiting to execute."));
            audit.Transaction=tx; audit.ExecuteNonQuery();
        }
        tx.Commit(); return true;
    }
    private static SqliteCommand ResourceAuditCommand(SqliteConnection db,string id,string key,string actor,DateTimeOffset at,ResourceResponseResult result) => Command(db,
        "INSERT INTO ResourceAudit(Id,At,Actor,Resource,Result) VALUES($id,$at,$actor,$resource,$result)",("$id",id),("$at",at.ToUniversalTime().ToString("O")),("$actor",actor),("$resource",key),("$result",JsonSerializer.Serialize(result)));
    public void RecordResponse(string actor,ResourceResponsePlan plan,ResourceOperation operation,DateTimeOffset at,ResourceResponseResult result)
    { using var db=Open(); using var command=ResourceAuditCommand(db,plan.Id,operation.Target.Key,actor,at,result); command.ExecuteNonQuery(); }
    public ResourceResponseProgress? ResponseProgress(string owner,string id)
    {
        var plan=GetResponse(owner,id); if(plan is null)return null;
        using var db=Open(); using var command=Command(db,"SELECT Result FROM ResourceAudit WHERE Id=$id ORDER BY Sequence",("$id",id)); using var reader=command.ExecuteReader();
        var latest=new Dictionary<string,ResourceResponseResult>(); while(reader.Read()){var result=JsonSerializer.Deserialize<ResourceResponseResult>(reader.GetString(0))!; latest[result.Operation]=result;}
        var rows=plan.Operations.Select(o=>latest.GetValueOrDefault(o.Id)??new(o.Id,o.Target.Provider,o.Target.Name,o.Action,"Queued","Waiting to execute.")).ToArray();
        return new(plan,rows,latest.Count>0,latest.Count>0&&rows.All(r=>r.Outcome is not ("Queued" or "Running")));
    }
    public ResourceResponseAudit[] ResourceHistory(IEnumerable<string> keys)
    {
        var selected=keys.Distinct().Take(100).ToArray(); if(selected.Length==0)return [];
        using var db=Open(); using var command=db.CreateCommand();
        command.CommandText="SELECT a.Id,a.At,a.Actor,a.Result,o.Plan FROM ResourceAudit a JOIN ResourceResponses o ON o.Id=a.Id WHERE a.Resource IN ("+string.Join(',',selected.Select((_,i)=>"$key"+i))+") ORDER BY a.Sequence DESC LIMIT 500";
        for(var i=0;i<selected.Length;i++)command.Parameters.AddWithValue("$key"+i,selected[i]);
        using var reader=command.ExecuteReader();var rows=new List<ResourceResponseAudit>();
        while(reader.Read())
        {
            var plan=JsonSerializer.Deserialize<ResourceResponsePlan>(reader.GetString(4))!;
            rows.Add(new(reader.GetString(0),reader.GetString(1),reader.GetString(2),plan.Investigation,plan.Action,plan.Reason,plan.CaseReference,JsonSerializer.Deserialize<ResourceResponseResult>(reader.GetString(3))!));
        }
        return rows.ToArray();
    }
}
