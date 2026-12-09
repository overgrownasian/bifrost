using System.ComponentModel.DataAnnotations;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore=true,Location=ResponseCacheLocation.None)]
public sealed class EmailTraceModel(InvestigationCache cache,EmailTraceService trace,AccessMode access):PageModel
{
    [BindProperty,Required,StringLength(32,MinimumLength=32)] public string Investigation{get;set;}="";
    [BindProperty,Required,StringLength(64,MinimumLength=64)] public string Message{get;set;}="";
    [BindProperty,StringLength(36)] public string? TraceId{get;set;}
    [BindProperty,StringLength(254)] public string? Recipient{get;set;}
    [BindProperty] public bool Refresh{get;set;}
    public IActionResult OnGet()=>NotFound();
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if(access.LocalDemo)return StatusCode(403);
        if(!ModelState.IsValid)return BadRequest();
        if(cache.Get(User,Investigation,InvestigationKind.Email) is not {} saved||saved.Result.IsDemo)return NotFound();
        var message=EmailMessages.Group(saved.Result.Events).FirstOrDefault(item=>item.Key==Message);if(message is null)return NotFound();
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);budget.CancelAfter(TimeSpan.FromSeconds(120));
        try {
            if(TraceId is not null || Recipient is not null) {
                var row=cache.GetEmailTrace(User,Investigation,Message)?.Rows.FirstOrDefault(row=>row.Id==TraceId&&row.Recipient==Recipient);
                if(row is null)return NotFound();
                return new JsonResult(new{steps=await trace.DetailsAsync(message,row,budget.Token)});
            }
            var result=Refresh?null:cache.GetEmailTrace(User,Investigation,Message);
            if(result is null) {
                result=await trace.LoadAsync(message,saved.Result.Start,saved.Result.End,budget.Token);
                cache.SaveEmailTrace(User,Investigation,Message,result);
            }
            return new JsonResult(result);
        }
        catch(OperationCanceledException) when(!cancellationToken.IsCancellationRequested){return Error("Exchange trace timed out. Retry or narrow the time window.");}
        catch(RemediationException error){return Error(error.Message+" Verify ExchangeMessageTrace.Read.All admin consent and Microsoft's message-trace tenant provisioning if access was denied.");}
        catch(Exception error) when(InvestigationResponseService.Expected(error)){return Error("Could not reach Exchange message trace. Check the Graph connection and retry.");}
    }
    private JsonResult Error(string message)=>new(new{error=message}){StatusCode=400};
}
