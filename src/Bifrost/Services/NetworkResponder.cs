using System.Security.Claims;
using System.Text;
using Bifrost.Models;
using static Bifrost.Services.ResourceHttp;

namespace Bifrost.Services;

public sealed record ManagedUrlEntry(string Domain,string Note,string Version);
public sealed partial class RemediationStore
{
    public const string UrlFeedPath="/feeds/url-blocklist.txt";
    public ManagedUrlEntry[] UrlEntries()
    {
        using var db=Open();using var command=Command(db,"SELECT Domain,Note,Version FROM ManagedUrls ORDER BY Domain");using var reader=command.ExecuteReader();var rows=new List<ManagedUrlEntry>();
        while(reader.Read())rows.Add(new(reader.GetString(0),reader.GetString(1),reader.GetString(2)));return rows.ToArray();
    }
    public bool ChangeUrl(string domain,string note,bool add,string? version)
    {
        if(NetworkResponder.Domain("https://"+domain)!=domain)throw new RemediationException("Invalid blocklist hostname.");
        using var db=Open();using var tx=db.BeginTransaction();
        using var count=Command(db,"SELECT COUNT(*) FROM ManagedUrls");count.Transaction=tx;
        if(add&&Convert.ToInt32(count.ExecuteScalar())>=10000)throw new RemediationException("The URL blocklist reached its 10,000 hostname limit.");
        using var command=add?Command(db,"INSERT OR IGNORE INTO ManagedUrls(Domain,Note,Version) VALUES($domain,$note,$version)",("$domain",domain),("$note",note),("$version",Guid.NewGuid().ToString("N"))):
            Command(db,"DELETE FROM ManagedUrls WHERE Domain=$domain AND Version=$version",("$domain",domain),("$version",version??""));
        command.Transaction=tx;var changed=command.ExecuteNonQuery()==1;tx.Commit();return changed;
    }
    public static IResult UrlFeed(RemediationStore store,AccessMode access)
    {
        if(access.LocalDemo)return Results.NotFound();
        try{return Results.Text(string.Join('\n',store.UrlEntries().Select(e=>e.Domain))+"\n","text/plain",Encoding.UTF8);}
        catch(Exception error)when(error is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException){return Results.Text("URL blocklist unavailable.\n","text/plain",Encoding.UTF8,503);}
    }
}

public sealed class NetworkResponder(InvestigationKind kind,ManagedIpBlocklist ips,RemediationStore store,TimeProvider clock):IResourceResponder
{
    public InvestigationKind Kind=>kind;
    public static string? Domain(string url)
    {
        if(url.Length>8192||url.Any(char.IsControl)||url.Contains('*')||!Uri.TryCreate(url,UriKind.Absolute,out var uri)||uri.Scheme is not ("https" or "http")||uri.UserInfo.Length>0||uri.HostNameType!=UriHostNameType.Dns||!uri.Host.Contains('.'))return null;
        var host=uri.IdnHost.TrimEnd('.').ToLowerInvariant();return host.Length<=253&&host.Split('.').All(l=>l.Length is >0 and <=63&&l.All(c=>char.IsAsciiLetterOrDigit(c)||c=='-')&&!l.StartsWith('-')&&!l.EndsWith('-'))?host:null;
    }
    public Task<ResponseStatus> Load(SavedInvestigation saved,string? selection,ClaimsPrincipal user,CancellationToken ct)
    {
        var targets=new List<ResponseTarget>();var messages=new List<string>();
        if(kind==InvestigationKind.IP)
        {
            var ip=ManagedIpBlocklist.CanonicalIp(saved.Query.Account);var list=ips.Read();var found=list.Entries.SingleOrDefault(e=>e.Address==ip);
            targets.Add(new("Bifrost IP EDL",ip,ip,found is null?"Not listed":"Listed",new(){["Feed"]=ManagedIpBlocklist.FeedPath,["Version"]=list.Version},[],[found is null?"Block":"Unblock"],clock.GetUtcNow()));
        }
        else
        {
            var domains=saved.Result.Events.SelectMany(e=>e.UrlActivity?.Urls??[]).Select(Domain).OfType<string>().Distinct(StringComparer.Ordinal).Order().ToArray();
            var entries=store.UrlEntries();
            foreach(var domain in domains.Take(100))
            {
                var entry=entries.SingleOrDefault(e=>e.Domain==domain);
                targets.Add(new("Bifrost URL EDL",domain,domain,entry is null?"Not listed":"Listed",new(){["Feed"]=RemediationStore.UrlFeedPath,["Version"]=entry?.Version??"",["Scope"]="Entire exact hostname; paths and query strings are excluded."},[],[entry is null?"Block":"Unblock"],clock.GetUtcNow()));
            }
            if(domains.Length==0)messages.Add("No complete HTTP(S) destination is recorded in these results. A contains-search fragment is never added to the EDL.");
            if(domains.Length>100)messages.Add("Showing the first 100 observed hostnames. Narrow the URL search to view additional destinations.");
        }
        messages.Add("EDL changes take effect when your firewall or web filter successfully refreshes the feed. Bifrost verifies list membership, not enforcement.");
        return Task.FromResult(new ResponseStatus(targets.ToArray(),messages.ToArray()));
    }
    public Task<ResourceOperation[]> Prepare(ResponseTarget target,ResponseRequest request,ClaimsPrincipal user,CancellationToken ct)=>Task.FromResult<ResourceOperation[]>([
        new(Guid.NewGuid().ToString("N"),request.Action,target,new(){["Note"]=request.Reason},(request.Action=="Block"?"Publish ":"Remove ")+target.Id+" in "+target.Facts["Feed"]+". "+(kind==InvestigationKind.URL?"This applies to the whole hostname, not only the observed URL. ":"")+"The consuming firewall / filter must refresh before enforcement changes.")]);
    public Task<ResourceResponseResult> Execute(ResourceOperation operation,CancellationToken ct)
    {
        var add=operation.Action=="Block";if(operation.Action is not ("Block" or "Unblock"))throw new RemediationException("Unsupported network response.");
        var changed=false;
        try
        {
            if(kind==InvestigationKind.IP)
            {
                if(add)changed=ips.Add(operation.Target.Id,operation.Arguments["Note"])>0;
                else{ips.Remove(operation.Target.Id,operation.Target.Facts["Version"]);changed=true;}
            }
            else changed=store.ChangeUrl(operation.Target.Id,operation.Arguments["Note"],add,operation.Target.Facts["Version"]);
        }
        catch(Exception error)when(error is InvalidOperationException or FormatException){throw new RemediationException(error.Message);}
        if(!changed&&!add)throw new RemediationException("The entry changed since review. Refresh before removing it.");
        return Task.FromResult(Result(operation,changed?"VerifiedSuccessful":"Skipped",changed?"EDL membership updated. Enforcement depends on the consuming device's next successful feed refresh.":"This entry is already present; its private note was preserved."));
    }
}
