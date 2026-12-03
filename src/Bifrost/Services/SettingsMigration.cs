using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed class SettingsMigration(SecureSettings settings, string? environmentFile, string? serverFile)
{
    private sealed record Source(string Path,string Original,string Cleaned,int Count);
    private IEnumerable<string> Paths => new[] { environmentFile,serverFile }.OfType<string>().Where(File.Exists);
    private static string Canonical(IConfiguration config, SettingField field) => field.List ? string.Join('\n',SettingsCatalog.Split(string.Join('\n',config.GetSection(field.Key).Get<string[]>()??[]))) :
        field.Kind=="bool"&&bool.TryParse(config[field.Key],out var flag)?flag.ToString().ToLowerInvariant():config[field.Key]??"";
    private Source Inspect(string path,Dictionary<string,string> saved)
    {
        if(new FileInfo(path).Length>4*1024*1024)throw new SettingsException("A legacy configuration file is too large to migrate automatically.");
        var original=File.ReadAllText(path);var count=0;
        bool Matches(string key,IConfiguration source)
        {
            var field=SettingsCatalog.Fields.FirstOrDefault(f=>f.Key==key);
            if(field is not null)
            {
                var old=Canonical(source,field);var stored=saved.GetValueOrDefault(key,field.Default);
                if(field.List)stored=string.Join('\n',SettingsCatalog.Split(stored));
                if(old!=stored)throw new SettingsException("A legacy value differs from the saved database settings. Resolve the difference before removing legacy configuration: "+field.Label+".");
                return true;
            }
            if(key is "GoogleDrive:ServiceAccountPath" or "Remediation:Google:ServiceAccountPath")
            {
                var section=key[..key.LastIndexOf(':')];var location=source[key];
                if(string.IsNullOrWhiteSpace(location))return true;
                if(!Path.IsPathFullyQualified(location)||new FileInfo(location).Length>65536||File.ReadAllText(location)!=saved.GetValueOrDefault(section+":ServiceAccountJson"))
                    throw new SettingsException("A legacy Google key does not match the encrypted credential. Review it before cleanup.");
                return true;
            }
            return false;
        }
        if(path==environmentFile)
        {
            var config=new ConfigurationBuilder().AddInMemoryCollection(LocalEnvironment.Parse(original)).Build();
            var lines=original.Split('\n');var retained=new List<string>();
            foreach(var line in lines)
            {
                var equal=line.IndexOf('=');var key=equal>0?line[..equal].Trim():"";
                if(LocalEnvironment.ManagedKeys.TryGetValue(key,out var setting)&&Matches(setting,config)){count++;continue;}
                retained.Add(line.TrimEnd('\r'));
            }
            return new(path,original,string.Join(Environment.NewLine,retained),count);
        }
        using var stream=new MemoryStream(Encoding.UTF8.GetBytes(original));
        var sourceConfig=new ConfigurationBuilder().AddJsonStream(stream).Build();
        var document=JsonNode.Parse(original)?.AsObject()??throw new SettingsException("The legacy server configuration is not an object.");
        foreach(var key in SettingsCatalog.Fields.Select(f=>f.Key).Concat(["GoogleDrive:ServiceAccountPath","Remediation:Google:ServiceAccountPath"]))
        {
            var pieces=key.Split(':');JsonObject? parent=document;
            foreach(var segment in pieces[..^1])parent=parent?.FirstOrDefault(p=>p.Key.Equals(segment,StringComparison.OrdinalIgnoreCase)).Value as JsonObject;
            var property=parent?.FirstOrDefault(p=>p.Key.Equals(pieces[^1],StringComparison.OrdinalIgnoreCase)).Key;
            if(parent is not null&&property is not null&&Matches(key,sourceConfig)){parent.Remove(property);count++;}
        }
        return new(path,original,document.ToJsonString(new JsonSerializerOptions{WriteIndented=true}),count);
    }
    public int Remaining() => Paths.Sum(path=>Inspect(path,settings.Configuration().Values).Count);
    public int Clean(ClaimsPrincipal user,AccessMode access,IConfiguration config)
    {
        if(!SettingsCatalog.Allowed(user,access,config))throw new SettingsException("Bifrost.Admin access is required.");
        var saved=settings.Configuration();var sources=Paths.Select(path=>Inspect(path,saved.Values)).Where(s=>s.Count>0).ToArray();
        foreach(var source in sources)
        {
            if(File.ReadAllText(source.Path)!=source.Original)throw new SettingsException("Legacy configuration changed during cleanup. Review and retry.");
            var id="legacy-backup-"+Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(source.Path)));
            settings.Write(id,JsonSerializer.Serialize(new{source.Path,Contents=source.Original}),settings.Read(id)?.Revision??-1,SecureSettings.Actor(user),"migration",["Encrypted legacy backup"]);
            // Read the protected copy before replacing the source. No plaintext backup is written.
            using var backup=JsonDocument.Parse(settings.Read(id)!.Json);
            if(backup.RootElement.GetProperty("Contents").GetString()!=source.Original)throw new SettingsException("The encrypted backup could not be verified.");
            var temporary=source.Path+".settings-migration.tmp";
            try{File.WriteAllText(temporary,source.Cleaned);File.Move(temporary,source.Path,true);}
            finally{if(File.Exists(temporary))File.Delete(temporary);}
        }
        return sources.Sum(s=>s.Count);
    }
}
