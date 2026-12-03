using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[Authorize(Policy="Remediate")]
[ResponseCache(NoStore=true,Location=ResponseCacheLocation.None)]
[RequestSizeLimit(16384)]
public sealed class InvestigationResponseModel(InvestigationCache cache,InvestigationResponseService service):PageModel
{
    [BindProperty] public string Investigation {get;set;}="";
    [BindProperty] public string? Selection {get;set;}
    [BindProperty] public string Action {get;set;}="";
    [BindProperty] public string[] Targets {get;set;}=[];
    [BindProperty] public string? Permission {get;set;}
    [BindProperty] public string? PermissionRole {get;set;}
    [BindProperty] public string? NewOwner {get;set;}
    [BindProperty] public string? Recipient {get;set;}
    [BindProperty] public string? LinkScope {get;set;}
    [BindProperty] public string? LinkDomain {get;set;}
    [BindProperty] public string Reason {get;set;}="";
    [BindProperty] public string? CaseReference {get;set;}
    [BindProperty] public string Operation {get;set;}="";
    [BindProperty] public string Confirmation {get;set;}="";
    private SavedInvestigation? Saved=>cache.GetForEvidence(User,Investigation) is {Result.IsDemo:false} saved&&saved.Query.Kind!=InvestigationKind.User?saved:null;
    public IActionResult OnGet()=>NotFound();
    public Task<IActionResult> OnGetProgressAsync(string operation)=>Respond(()=>Task.FromResult<object>(service.Progress(User,operation)));
    public async Task<IActionResult> OnPostStatusAsync(CancellationToken ct)
    {
        if(Saved is not {} saved)return NotFound();
        return await Respond(async()=>{var status=await service.Load(User,saved,Selection,ct);return new{status.Targets,status.Messages,actions=ResourceActions.All,actorEmail=FileResponder.ActorEmail(User),history=service.History(User,status.Targets)};});
    }
    public async Task<IActionResult> OnPostPrepareAsync(CancellationToken ct)
    {
        if(Saved is not {} saved)return NotFound();
        return await Respond(async()=>await service.Prepare(User,saved,Selection,new(Action,Targets,Permission,PermissionRole,NewOwner,Reason,CaseReference,Recipient,LinkScope,LinkDomain),ct));
    }
    public Task<IActionResult> OnPostExecuteAsync()=>Respond(async()=>{var results=await service.Execute(User,Operation,Confirmation);return new{results,history=service.History(User,service.Progress(User,Operation).Plan.Operations.Select(o=>o.Target).DistinctBy(t=>t.Key).ToArray())};});
    private async Task<IActionResult> Respond(Func<Task<object>> work)
    {
        try{return new JsonResult(await work());}
        catch(RemediationException error){return new JsonResult(new{error=error.Message}){StatusCode=400};}
        catch(Exception error)when(error is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException)
        {return new JsonResult(new{error="The response store is unavailable. Check provider state and the audit store before retrying."}){StatusCode=503};}
        catch(Exception error)when(InvestigationResponseService.Expected(error))
        {return new JsonResult(new{error="Provider status could not be confirmed. Refresh before preparing another response."}){StatusCode=502};}
    }
}
