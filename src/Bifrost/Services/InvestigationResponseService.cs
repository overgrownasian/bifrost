using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed class InvestigationResponseService(IEnumerable<IResourceResponder> responders,RemediationStore store,IConfiguration config,AccessMode access,TimeProvider clock)
{
    private void Demand(ClaimsPrincipal user)
    { if(!RemediationRules.Allowed(user,access,config)||InvestigationCache.Owner(user) is null)throw new RemediationException("An authorized Bifrost Remediator is required."); }
    private IResourceResponder Provider(InvestigationKind kind)=>responders.SingleOrDefault(p=>p.Kind==kind)??throw new RemediationException("Response is not supported for this investigation type.");
    private void Protect(ResponseTarget target)
    {
        if((config.GetSection("Remediation:ProtectedResources").Get<string[]>()??[]).Any(value=>value.Equals(target.Id,StringComparison.OrdinalIgnoreCase)||value.Equals(target.Key,StringComparison.OrdinalIgnoreCase)||value.Equals(target.Name,StringComparison.OrdinalIgnoreCase)))
            throw new RemediationException("This resource is protected by the deployment's response settings.");
    }
    public async Task<ResponseStatus> Load(ClaimsPrincipal user,SavedInvestigation saved,string? selection,CancellationToken ct)
    {
        Demand(user);if(saved.Result.IsDemo)throw new RemediationException("A live saved investigation is required.");
        var status=await Provider(saved.Query.Kind).Load(saved,selection,user,ct);
        return status with { Targets=status.Targets.Select(t=>{
            try{Protect(t);return t;}catch(RemediationException error){return t with {Actions=[],Facts=new(t.Facts){["Protection"]=error.Message}};}
        }).ToArray() };
    }
    public ResourceResponseAudit[] History(ClaimsPrincipal user,ResponseTarget[] targets){Demand(user);return store.ResourceHistory(targets.Select(t=>t.Key));}
    public async Task<ResourceResponsePlan> Prepare(ClaimsPrincipal user,SavedInvestigation saved,string? selection,ResponseRequest request,CancellationToken ct)
    {
        Demand(user);ResourceActions.Definition(request.Action);
        if(string.IsNullOrWhiteSpace(request.Reason)||request.Reason.Length>500||request.Reason.Any(char.IsControl)||request.CaseReference?.Length>200||request.CaseReference?.Any(char.IsControl)==true)
            throw new RemediationException("Enter a reason of up to 500 characters and an optional case reference of up to 200 characters.");
        if(request.Targets.Length is <1 or >25||request.Targets.Distinct().Count()!=request.Targets.Length)throw new RemediationException("Explicitly select between one and 25 verified targets.");
        var status=await Load(user,saved,selection,ct);var selected=status.Targets.Where(t=>request.Targets.Contains(t.Key)).ToArray();
        if(selected.Length!=request.Targets.Length||selected.Any(t=>!t.Actions.Contains(request.Action)))throw new RemediationException("The selected targets or their available actions changed. Refresh status and review again.");
        var operations=new List<ResourceOperation>();
        foreach(var target in selected){Protect(target);operations.AddRange(await Provider(saved.Query.Kind).Prepare(target,request,user,ct));}
        if(operations.Count is <1 or >100)throw new RemediationException("Select a response containing between one and 100 operations.");
        var plan=new ResourceResponsePlan(Guid.NewGuid().ToString("N"),saved.Id,saved.Query.Kind,request.Action,request.Reason.Trim(),request.CaseReference?.Trim(),
            "CONFIRM "+operations.Count,clock.GetUtcNow().AddMinutes(5),operations.ToArray());
        store.SaveResponse(InvestigationCache.Owner(user)!,plan);return plan;
    }
    public ResourceResponseProgress Progress(ClaimsPrincipal user,string id){Demand(user);return store.ResponseProgress(InvestigationCache.Owner(user)!,id)??throw new RemediationException("This response is unavailable or belongs to another investigator.");}
    public async Task<ResourceResponseResult[]> Execute(ClaimsPrincipal user,string id,string confirmation)
    {
        Demand(user);var owner=InvestigationCache.Owner(user)!;var plan=store.GetResponse(owner,id)??throw new RemediationException("This response is unavailable or belongs to another investigator.");
        if(plan.ExpiresAt<=clock.GetUtcNow()||confirmation!=plan.Confirmation)throw new RemediationException("The response expired or the confirmation does not match. Prepare it again.");
        foreach(var operation in plan.Operations){Protect(operation.Target);if(operation.Target.Facts.TryGetValue("Mailbox",out var mailbox))ResourceHttp.ProtectAccount(user,config,mailbox,operation.Target.Facts.GetValueOrDefault("Mailbox ID"));}
        var actor=SecureSettings.Actor(user);
        if(!store.BeginResponse(owner,actor,plan,clock.GetUtcNow()))throw new RemediationException("This response has already started or expired. Check its results before preparing another.");
        var results=new List<ResourceResponseResult>();
        foreach(var operation in plan.Operations)
        {
            var running=new ResourceResponseResult(operation.Id,operation.Target.Provider,operation.Target.Name,operation.Action,"Running","Operation started.");
            store.RecordResponse(actor,plan,operation,clock.GetUtcNow(),running);
            ResourceResponseResult result;
            try
            {
                Demand(user);Protect(operation.Target);
                using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(90));
                result=await Provider(plan.Kind).Execute(operation,timeout.Token);
            }
            catch(Exception error)when(Expected(error))
            {
                var definite=error is RemediationException {Uncertain:false};
                result=running with {Outcome=definite?"Failed":"VerificationPending",Message=error is RemediationException?error.Message:"Completion could not be confirmed. Check current provider state and history before retrying."};
            }
            store.RecordResponse(actor,plan,operation,clock.GetUtcNow(),result);results.Add(result);
        }
        return results.ToArray();
    }
    public static bool Expected(Exception error)=>error is RemediationException or HttpRequestException or OperationCanceledException or JsonException or IOException or UnauthorizedAccessException or CryptographicException;
}
