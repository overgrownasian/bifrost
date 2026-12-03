using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;

namespace Bifrost.Services;

public sealed record SettingsDocument(string Json, long Revision);
public sealed record SettingsChange(string At,string Actor,string Section,string Keys);
public sealed class SecureSettings
{
    private readonly string connectionString;
    private readonly IDataProtectionProvider protection;
    private readonly object writeLock = new();
    public string DirectoryPath { get; }
    public long ActiveRevision { get; private set; }
    public bool Recovery { get; private set; }
    public SecureSettings(string directory,IDataProtectionProvider protection)
    {
        DirectoryPath=directory;this.protection=protection;Directory.CreateDirectory(directory);
        connectionString=new SqliteConnectionStringBuilder { DataSource=Path.Combine(directory,"settings.db"),Pooling=false,DefaultTimeout=10 }.ToString();
        using var db=Open();using var command=db.CreateCommand();command.CommandText="""
            CREATE TABLE IF NOT EXISTS Documents(Id TEXT PRIMARY KEY, Payload TEXT NOT NULL, Revision INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS Changes(Sequence INTEGER PRIMARY KEY AUTOINCREMENT, At TEXT NOT NULL, Actor TEXT NOT NULL, Section TEXT NOT NULL, Keys TEXT NOT NULL);
            CREATE TRIGGER IF NOT EXISTS ChangesImmutable BEFORE UPDATE ON Changes BEGIN SELECT RAISE(ABORT,'Settings history is immutable'); END;
            CREATE TRIGGER IF NOT EXISTS ChangesRetained BEFORE DELETE ON Changes BEGIN SELECT RAISE(ABORT,'Settings history is retained'); END;
            """;command.ExecuteNonQuery();
    }
    public static SecureSettings OpenForServer(string directory)
    {
        if(!OperatingSystem.IsWindows())throw new InvalidOperationException("Encrypted Settings requires Windows DPAPI on this deployment. Configure a supported protected key provider before running on another platform.");
        var provider=DataProtectionProvider.Create(new DirectoryInfo(Path.Combine(directory,"keys")),builder=>{
            builder.SetApplicationName("Bifrost.Settings");
            if(OperatingSystem.IsWindows())builder.ProtectKeysWithDpapi(protectToLocalMachine:true);
        });
        return new(directory,provider);
    }
    private SqliteConnection Open(){var db=new SqliteConnection(connectionString);db.Open();return db;}
    public SettingsDocument? Read(string id)
    {
        using var db=Open();using var command=db.CreateCommand();command.CommandText="SELECT Payload,Revision FROM Documents WHERE Id=$id";command.Parameters.AddWithValue("$id",id);
        using var reader=command.ExecuteReader();if(!reader.Read())return null;
        try{return new(protection.CreateProtector("settings-document-v1",id).Unprotect(reader.GetString(0)),reader.GetInt64(1));}
        catch(CryptographicException){throw new SettingsException("Settings could not be decrypted. Restore the matching database and protected keys on the original server; no legacy values were substituted.");}
    }
    internal long Write(string id,string json,long expected,string actor,string section,IEnumerable<string> keys)
    {
        if(json.Length>1048576)throw new SettingsException("The settings document is too large.");
        var ciphertext=protection.CreateProtector("settings-document-v1",id).Protect(json);
        lock(writeLock)
        {
            using var db=Open();using var tx=db.BeginTransaction();using var command=db.CreateCommand();command.Transaction=tx;
            command.CommandText=expected<0?"INSERT OR IGNORE INTO Documents(Id,Payload,Revision) VALUES($id,$payload,1)":"UPDATE Documents SET Payload=$payload,Revision=Revision+1 WHERE Id=$id AND Revision=$version";
            command.Parameters.AddWithValue("$id",id);command.Parameters.AddWithValue("$payload",ciphertext);if(expected>=0)command.Parameters.AddWithValue("$version",expected);
            if(command.ExecuteNonQuery()!=1)throw new SettingsException("Settings changed while you were editing. Reload this section and try again.");
            using var audit=db.CreateCommand();audit.Transaction=tx;audit.CommandText="INSERT INTO Changes(At,Actor,Section,Keys) VALUES($at,$actor,$section,$keys)";
            audit.Parameters.AddWithValue("$at",DateTimeOffset.UtcNow.ToString("O"));audit.Parameters.AddWithValue("$actor",actor);audit.Parameters.AddWithValue("$section",section);audit.Parameters.AddWithValue("$keys",string.Join(", ",keys));audit.ExecuteNonQuery();tx.Commit();return expected<0?1:expected+1;
        }
    }
    public SettingsChange[] History()
    {
        using var db=Open();using var command=db.CreateCommand();command.CommandText="SELECT At,Actor,Section,Keys FROM Changes ORDER BY Sequence DESC LIMIT 100";
        using var reader=command.ExecuteReader();var result=new List<SettingsChange>();while(reader.Read())result.Add(new(reader.GetString(0),reader.GetString(1),reader.GetString(2),reader.GetString(3)));return result.ToArray();
    }
    public static string Actor(ClaimsPrincipal user)=>(user.FindFirst("preferred_username")?.Value??user.FindFirst("email")?.Value??user.Identity?.Name??"Administrator")+" ["+(user.FindFirst("oid")?.Value??user.FindFirst("sub")?.Value??"unknown")+"]";
    public void RecordRestart(ClaimsPrincipal user, long revision)
    {
        lock(writeLock)
        {
            using var db=Open();using var tx=db.BeginTransaction();using var current=db.CreateCommand();current.Transaction=tx;
            current.CommandText="SELECT Revision FROM Documents WHERE Id='configuration'";
            if(current.ExecuteScalar() is not long saved || saved!=revision)throw new SettingsException("Settings changed since this page loaded. Reload before restarting.");
            using var audit=db.CreateCommand();audit.Transaction=tx;
            audit.CommandText="INSERT INTO Changes(At,Actor,Section,Keys) VALUES($at,$actor,'System',$keys)";
            audit.Parameters.AddWithValue("$at",DateTimeOffset.UtcNow.ToString("O"));audit.Parameters.AddWithValue("$actor",Actor(user));
            audit.Parameters.AddWithValue("$keys","Bifrost restart requested; saved configuration revision "+revision);
            audit.ExecuteNonQuery();tx.Commit();
        }
    }
    public (Dictionary<string,string> Values,long Revision) Configuration()
    {
        var document=Read("configuration")??throw new SettingsException("Settings have not been initialized.");
        try{return (JsonSerializer.Deserialize<Dictionary<string,string>>(document.Json)??throw new JsonException(),document.Revision);}
        catch(JsonException){throw new SettingsException("The saved settings are invalid. Restore the settings database from backup.");}
    }
    public void Initialize(ConfigurationManager config)
    {
        var document=Read("configuration");
        if(document is null)
        {
            var values=SettingsCatalog.Fields.ToDictionary(f=>f.Key,f=>f.List?string.Join('\n',config.GetSection(f.Key).Get<string[]>()??[]):
                f.Kind=="bool"?(config.GetValue<bool?>(f.Key)??f.Default=="true").ToString().ToLowerInvariant():config[f.Key]??f.Default);
            if(string.IsNullOrEmpty(values["Authentication:Provider"]))values["Authentication:Provider"]=config.GetValue<bool>("Authentication:EntraEnabled")?"Entra":"None";
            foreach(var section in new[]{"GoogleDrive","Remediation:Google"})
                if(string.IsNullOrWhiteSpace(values[section+":ServiceAccountJson"]) && config[section+":ServiceAccountPath"] is {Length:>0} path)
                {
                    if(!Path.IsPathFullyQualified(path)||new FileInfo(path).Length>65536)throw new SettingsException("A legacy Google credential path is invalid. Correct it before migrating settings.");
                    var credential=File.ReadAllText(path);GoogleServiceCredential.Validate(credential);values[section+":ServiceAccountJson"]=credential;
                }
            Write("configuration",JsonSerializer.Serialize(values),-1,"Server migration","migration",SettingsCatalog.Fields.Select(f=>f.Key));
        }
        var saved=Configuration();ActiveRevision=saved.Revision;Recovery=config.GetValue<bool>("BIFROST_SETTINGS_RECOVERY");
        var managed=SettingsCatalog.Fields.Where(f=>!(Recovery&&f.Section=="access")).ToArray();
        var merged=config.AsEnumerable().Where(k=>!managed.Any(f=>k.Key.Equals(f.Key,StringComparison.OrdinalIgnoreCase)||k.Key.StartsWith(f.Key+":",StringComparison.OrdinalIgnoreCase)))
            .ToDictionary(k=>k.Key,k=>k.Value,StringComparer.OrdinalIgnoreCase);
        foreach(var (key,value) in SettingsCatalog.Flatten(saved.Values).Where(k=>managed.Any(f=>k.Key==f.Key||k.Key.StartsWith(f.Key+":"))))merged[key]=value;
        // Paths are migration inputs only; credential removal must not resurrect a legacy file.
        merged["GoogleDrive:ServiceAccountPath"]="";merged["Remediation:Google:ServiceAccountPath"]="";
        config.Sources.Clear();config.AddInMemoryCollection(merged);
    }
    public void SaveSection(ClaimsPrincipal user,AccessMode access,IConfiguration active,string section,long version,Dictionary<string,string> fields)
    {
        if(!SettingsCatalog.Allowed(user,access,active))throw new SettingsException("Bifrost.Admin access is required.");
        var definitions=SettingsCatalog.Fields.Where(f=>f.Section==section).ToArray();if(definitions.Length==0 || fields.Keys.Any(k=>definitions.All(f=>f.Key!=k)))throw new SettingsException("Unknown settings section or field.");
        var saved=Configuration();if(saved.Revision!=version)throw new SettingsException("Settings changed while you were editing. Reload this section and try again.");
        var next=new Dictionary<string,string>(saved.Values);
        foreach(var field in definitions)if(fields.TryGetValue(field.Key,out var value))next[field.Key]=SettingsCatalog.Normalize(field,value);
        SettingsCatalog.Validate(next,active);
        if(access.Provider=="Google" && section=="access" && next["Authentication:Provider"]=="Google" &&
            !SettingsCatalog.Split(next["Administration:GoogleAdmins"]).Contains(user.FindFirst("email")?.Value,StringComparer.OrdinalIgnoreCase))
            throw new SettingsException("Keep your signed-in Google account in the administrator list while editing access.");
        var changed=fields.Keys.Where(k=>next[k]!=saved.Values.GetValueOrDefault(k)).ToArray();if(changed.Length==0)return;
        Write("configuration",JsonSerializer.Serialize(next),version,Actor(user),section,changed);
    }
}
