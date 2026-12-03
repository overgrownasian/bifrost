using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using static Bifrost.Services.ResourceHttp;
using static Bifrost.Services.RemediationHttp;

namespace Bifrost.Services;

public sealed class DeviceResponder(ResourceHttp http,IConfiguration config,TimeProvider clock):IResourceResponder
{
    public InvestigationKind Kind=>InvestigationKind.Device;
    private const string Defender="https://api.security.microsoft.com/api/";
    private bool Enabled(bool sentinel)=>config.GetValue<bool>(sentinel?"Remediation:SentinelOne:Enabled":"Remediation:Defender:Enabled");
    private string ConsoleUrl=>Uri.TryCreate(config["Remediation:SentinelOne:Url"],UriKind.Absolute,out var uri)&&uri.Scheme=="https"&&uri.IsDefaultPort&&uri.UserInfo.Length==0&&uri.AbsolutePath=="/"&&uri.Query.Length==0&&uri.Fragment.Length==0?
        uri.GetLeftPart(UriPartial.Authority)+"/web/api/v2.1/":throw new RemediationException("Configure the SentinelOne HTTPS console origin in Settings.");
    private string ApiToken=>config["Remediation:SentinelOne:ApiToken"] is {Length:>0} token&&!token.Any(char.IsControl)?token:throw new RemediationException("Configure a SentinelOne service-user API token in Settings.");
    public async Task<ResponseStatus> Load(SavedInvestigation saved,string? selection,ClaimsPrincipal user,CancellationToken ct)
    {
        var query=saved.Query.Account.Trim();var targets=new List<ResponseTarget>();var messages=new List<string>();
        foreach(var sentinel in new[]{true,false})
        {
            var provider=sentinel?"SentinelOne":"Microsoft Defender";
            if(!Enabled(sentinel)){messages.Add(provider+" device response is disabled in Settings.");continue;}
            try
            {
                var token=sentinel?ApiToken:await http.MicrosoftToken(ct,true);
                var url=sentinel?ConsoleUrl+"agents?limit=100&computerName__contains="+Esc(query):Defender+"machines?$top=100&$filter="+Esc("computerDnsName eq '"+query.Replace("'","''")+"'");
                var json=await http.Send(url,HttpMethod.Get,token,null,ct,sentinel:sentinel);
                var matched=Items(json,sentinel?"data":"value").Where(row=>string.Equals(Text(row,sentinel?"computerName":"computerDnsName"),query,StringComparison.OrdinalIgnoreCase)).ToArray();
                foreach(var row in matched)targets.Add(Target(row,sentinel));
                if(matched.Length==0)messages.Add(provider+": no exact endpoint name matched. Search its full provider hostname; approximate matches cannot be remediated.");
                if(EventNormalizer.First(json,["pagination.nextCursor","@odata.nextLink"]) is not null)messages.Add(provider+": results exceeded the lookup limit. Use the exact full hostname to narrow the search.");
            }
            catch(RemediationException error){messages.Add(provider+": "+error.Message);}
        }
        return new(targets.ToArray(),messages.ToArray());
    }
    private ResponseTarget Target(JsonElement item,bool sentinel)
    {
        var id=Text(item,"id")??throw new RemediationException("The provider returned no endpoint ID.");
        var name=Text(item,sentinel?"computerName":"computerDnsName")??throw new RemediationException("The provider returned no endpoint hostname.");
        var state=Text(item,sentinel?"networkStatus":"healthStatus")??"Unknown";
        var available=sentinel?Flag(item,"isDecommissioned")==false&&Flag(item,"isActive")==true:Text(item,"onboardingStatus")=="Onboarded"||Text(item,"onboardingStatus")=="onboarded";
        string[] actions=!available?[]:sentinel?state=="connected"?["Isolate"]:state=="disconnected"?["Reconnect"]:[]:["Isolate","Reconnect"];
        return new(sentinel?"SentinelOne":"Microsoft Defender",id,name,state,new(){["Endpoint ID"]=id,["OS"]=Text(item,sentinel?"osName":"osPlatform")??"Unknown",["Last seen"]=Text(item,sentinel?"lastActiveDate":"lastSeen")??"Unknown",["Site / group"]=Text(item,sentinel?"siteName":"rbacGroupName")??"Unknown",["Identity marker"]=Text(item,sentinel?"uuid":"aadDeviceId")??"",["Response eligibility"]=available?"Provider reports an eligible managed endpoint":"Endpoint is inactive, decommissioned or not onboarded"},[],actions,clock.GetUtcNow());
    }
    private async Task<ResponseTarget> Read(ResponseTarget target,string token,CancellationToken ct)
    {
        var sentinel=target.Provider=="SentinelOne";if(!Enabled(sentinel))throw new RemediationException("This device response provider is disabled.");
        var json=await http.Send(sentinel?ConsoleUrl+"agents?ids="+Esc(target.Id)+"&limit=2":Defender+"machines/"+Esc(target.Id),HttpMethod.Get,token,null,ct,sentinel:sentinel);
        var rows=sentinel?Items(json,"data"):[json];
        if(rows.Length!=1)throw new RemediationException("The exact endpoint could not be verified.");
        var current=Target(rows[0],sentinel);
        if(current.Id!=target.Id||current.Name!=target.Name||current.Facts["Identity marker"]!=target.Facts["Identity marker"])throw new RemediationException("The endpoint identity changed. Refresh and review again.");
        return current;
    }
    public Task<ResourceOperation[]> Prepare(ResponseTarget target,ResponseRequest request,ClaimsPrincipal user,CancellationToken ct)=>Task.FromResult<ResourceOperation[]>([
        new(Guid.NewGuid().ToString("N"),request.Action,target,new(){["Comment"]=request.Reason},request.Action=="Isolate"?"Isolate this exact endpoint ID. Network access and remote administration can be interrupted. A fully tunneled VPN may prevent recovery until the endpoint can reach its security service.":"Request network reconnection of this exact endpoint ID. Confirm the endpoint is ready to return to the network; other security controls can still restrict it.")]);
    public async Task<ResourceResponseResult> Execute(ResourceOperation operation,CancellationToken ct)
    {
        var sentinel=operation.Target.Provider=="SentinelOne";var token=sentinel?ApiToken:await http.MicrosoftToken(ct,true);var current=await Read(operation.Target,token,ct);
        if(!current.Actions.Contains(operation.Action)||current.State!=operation.Target.State)throw new RemediationException("The endpoint state or response eligibility changed. Refresh and review again.");
        var isolate=operation.Action=="Isolate";if(operation.Action is not ("Isolate" or "Reconnect"))throw new RemediationException("Unsupported endpoint response.");
        var response=await http.Send(sentinel?ConsoleUrl+"agents/actions/"+(isolate?"disconnect":"connect"):Defender+"machines/"+Esc(current.Id)+"/"+(isolate?"isolate":"unisolate"),HttpMethod.Post,token,
            sentinel?new{filter=new{ids=new[]{current.Id}}}:isolate?new{Comment=operation.Arguments["Comment"],IsolationType="Full"}:(object)new{Comment=operation.Arguments["Comment"]},ct,sentinel:sentinel);
        if(sentinel)
        {
            if(EventNormalizer.Field(response,"data.affected").ValueKind==JsonValueKind.Number&&EventNormalizer.Field(response,"data.affected").GetInt32()==0)return Result(operation,"Failed","SentinelOne reported zero affected endpoints.");
            try{var verified=await Read(current,token,ct);if(verified.State==(isolate?"disconnected":"connected"))return Result(operation,"VerifiedSuccessful","SentinelOne confirms the requested network state.");}
            catch(Exception error)when(InvestigationResponseService.Expected(error)){}
            return Result(operation,"RequestAccepted","SentinelOne accepted the request. Refresh status to verify the endpoint's reported network state.");
        }
        var actionId=Text(response,"id");
        if(actionId is null)return Result(operation,"VerificationPending","Defender accepted the request but returned no action ID. Verify it in the provider console before retrying.");
        try
        {
            var action=await http.Get(Defender+"machineactions/"+Esc(actionId),token,ct);
            if(Text(action,"machineId")==current.Id&&Text(action,"status")=="Succeeded")return Result(operation,"VerifiedSuccessful","Defender confirms completion of the device action.",actionId);
            if(Text(action,"status")=="Failed")return Result(operation,"Failed","Defender reports the device action failed. Review its console for details.",actionId);
        }
        catch(Exception error)when(InvestigationResponseService.Expected(error)){}
        return Result(operation,"RequestAccepted","Defender queued the device action. Completion is not yet verified; check its action ID in the provider console.",actionId);
    }
}
