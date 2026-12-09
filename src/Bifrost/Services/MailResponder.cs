using System.Security.Claims;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bifrost.Models;
using static Bifrost.Services.ResourceHttp;
using static Bifrost.Services.RemediationHttp;

namespace Bifrost.Services;

public sealed class MailResponder(ResourceHttp http,IConfiguration config,TimeProvider clock,InvestigationCache cache):IResourceResponder
{
    public InvestigationKind Kind=>InvestigationKind.Email;
    private const string Graph="https://graph.microsoft.com/v1.0/users/";
    private const string Gmail="https://gmail.googleapis.com/gmail/v1/users/";
    private bool Enabled(bool google)=>config.GetValue<bool>(google?"Remediation:Mail:GoogleEnabled":"Remediation:Mail:MicrosoftEnabled");
    public static bool ValidMessageId(string value)=>value.Length<=998&&Regex.IsMatch(value,@"^<?[A-Za-z0-9.!#$%&'*+/=?^_`{|}~@-]+>?$",RegexOptions.CultureInvariant)&&value.Contains('@');
    private Task<string> Token(bool google,string mailbox,CancellationToken ct)=>google?http.GoogleToken("Remediation:Google",mailbox,"https://www.googleapis.com/auth/gmail.modify",ct):http.MicrosoftToken(ct);
    private async Task<string> VerifyMailbox(bool google,string email,string token,CancellationToken ct)
    {
        if(google)return Text(await http.GoogleUser(email,ct),"id")??throw new RemediationException("Google did not return a mailbox identity.");
        var user=await http.Get(Graph+Esc(email)+"?$select=id,userPrincipalName,userType",token,ct);
        if(Text(user,"userType")!="Member"||!string.Equals(Text(user,"userPrincipalName"),email,StringComparison.OrdinalIgnoreCase)||!Guid.TryParse(Text(user,"id"),out _))throw new RemediationException("The mailbox was not verified as a primary Entra member account; aliases, guests and unclassified accounts are excluded.");
        return Text(user,"id")!;
    }
    public async Task<ResponseStatus> Load(SavedInvestigation saved,string? selection,ClaimsPrincipal user,CancellationToken ct)
    {
        var message=EmailMessages.Group(saved.Result.Events).SingleOrDefault(m=>m.Key==selection);
        if(message is null)return new([], ["Select an email to load response options for its mailbox copies."]);
        if(!Enabled(false)&&!Enabled(true))return new([], ["Enable Microsoft or Google email response in Settings → Response & remediation."]);
        if(message.InternetIds.Length!=1||!ValidMessageId(message.InternetIds[0]))return new([], ["This email needs one verified Internet Message-ID before mailbox copies can be changed. A subject or network message ID alone is insufficient."]);
        var id=message.InternetIds[0];var summary=cache.GetEmailSummary(user,saved.Id,message.Key);
        var recipients=message.Recipients.Concat(summary?.Recipients.Select(r=>r.Address)??[]).Where(RemediationRules.Email).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var targets=new List<ResponseTarget>();var messages=new List<string>();
        if(recipients.Length>25)messages.Add("Only the first 25 recorded recipients were checked. Narrow the email investigation to review additional recipients.");
        foreach(var mailbox in recipients.Take(25))foreach(var google in new[]{false,true})
        {
            if(!Enabled(google)||google&&!http.GoogleDomain(mailbox))continue;
            var provider=google?"Google Gmail":"Microsoft 365 mail";
            var stage="Account protection";
            try
            {
                ProtectAccount(user,config,mailbox);
                stage=google?"Google OAuth authorization (gmail.modify)":"Microsoft Graph authorization";
                var token=await Token(google,mailbox,ct);
                stage=google?"Admin SDK Directory API — recipient verification":"Microsoft Graph — mailbox verification";
                var mailboxId=await VerifyMailbox(google,mailbox,token,ct);ProtectAccount(user,config,mailbox,mailboxId);
                var endpoint=(google?Gmail+Esc(mailbox):Graph+Esc(mailboxId))+"/messages";
                stage=google?"Gmail API — exact-message search":"Microsoft Graph — exact-message search";
                var response=await http.Get(endpoint+(google?"?includeSpamTrash=true&maxResults=26&q="+Esc("rfc822msgid:"+id):"?$top=26&$select=id&$filter="+Esc("internetMessageId eq '"+id.Replace("'","''")+"'")),token,ct);
                var copies=Items(response,google?"messages":"value");
                if(copies.Length>25||Text(response,google?"nextPageToken":"@odata.nextLink") is not null)throw new RemediationException("Too many matching mailbox copies; narrow the evidence before responding.");
                foreach(var copy in copies)
                {
                    if(Text(copy,"id") is not {Length:>0} copyId)continue;
                    var target=new ResponseTarget(provider,copyId,mailbox+" — "+message.Subject,"Unknown",new(){["Mailbox"]=mailbox,["Mailbox ID"]=mailboxId,["Internet Message-ID"]=id},[],[],clock.GetUtcNow());
                    stage=google?"Gmail API — message verification":"Microsoft Graph — message verification";
                    targets.Add(await Read(target,token,ct));
                }
                if(copies.Length==0)messages.Add(provider+": no exact copy found in "+mailbox+".");
            }
            catch(RemediationException error){messages.Add(provider+" · "+mailbox+": "+stage+". "+error.Message);}
        }
        if(recipients.Length==0)messages.Add("No individual recipients are recorded for this message. Group membership is not expanded.");
        return new(targets.DistinctBy(t=>t.Key).ToArray(),messages.ToArray());
    }
    private static string Endpoint(ResponseTarget target)=> (target.Provider=="Google Gmail"?Gmail+Esc(target.Facts["Mailbox"]):Graph+Esc(target.Facts["Mailbox ID"]))+"/messages/"+Esc(target.Id);
    private async Task<ResponseTarget> Read(ResponseTarget target,string token,CancellationToken ct)
    {
        var google=target.Provider=="Google Gmail";if(!Enabled(google))throw new RemediationException("This email response provider is disabled.");
        var json=await http.Get(Endpoint(target)+(google?"?format=metadata&metadataHeaders=Message-ID&metadataHeaders=Subject":"?$select=id,internetMessageId,parentFolderId,subject,changeKey"),token,ct);
        var internet=google?Items(EventNormalizer.Field(json,"payload"),"headers").Where(h=>Text(h,"name")?.Equals("Message-ID",StringComparison.OrdinalIgnoreCase)==true).Select(h=>Text(h,"value")).SingleOrDefault():Text(json,"internetMessageId");
        if(Text(json,"id")!=target.Id||internet!=target.Facts["Internet Message-ID"])throw new RemediationException("The mailbox copy no longer matches the exact Internet Message-ID.");
        var labels=google?Items(json,"labelIds").Select(v=>v.GetString()!).ToArray():[];
        var facts=new Dictionary<string,string>(target.Facts){["Folder / labels"]=google?string.Join(", ",labels):Text(json,"parentFolderId")??"",["Version"]=Text(json,google?"historyId":"changeKey")??""};
        var actions=new List<string>{"TrashMail","JunkMail","InboxMail"};
        if(google){if(labels.Contains("TRASH"))actions.Remove("TrashMail");if(labels.Contains("SPAM"))actions.Remove("JunkMail");if(labels.Contains("INBOX"))actions.Remove("InboxMail");}
        return target with{Facts=facts,State=google?facts["Folder / labels"]:"Mailbox copy verified",Actions=actions.ToArray(),CheckedAt=clock.GetUtcNow()};
    }
    public Task<ResourceOperation[]> Prepare(ResponseTarget target,ResponseRequest request,ClaimsPrincipal user,CancellationToken ct)
    {
        ProtectAccount(user,config,target.Facts["Mailbox"],target.Facts["Mailbox ID"]);
        return Task.FromResult<ResourceOperation[]>([new(Guid.NewGuid().ToString("N"),request.Action,target,new(),ResourceActions.Title(request.Action)+" in "+target.Facts["Mailbox"]+" only. Other copies and provider retention / legal holds are unchanged.")]);
    }
    public async Task<ResourceResponseResult> Execute(ResourceOperation operation,CancellationToken ct)
    {
        var target=operation.Target;var google=target.Provider=="Google Gmail";var token=await Token(google,target.Facts["Mailbox"],ct);
        if(await VerifyMailbox(google,target.Facts["Mailbox"],token,ct)!=target.Facts["Mailbox ID"])throw new RemediationException("The mailbox identity changed. Refresh and review again.");
        var current=await Read(target,token,ct);
        if(!current.Actions.Contains(operation.Action)||current.Facts["Version"]!=target.Facts["Version"]||current.Facts["Folder / labels"]!=target.Facts["Folder / labels"])throw new RemediationException("The mailbox copy changed since review. Refresh and review again.");
        var desired=operation.Action switch{"TrashMail"=>google?"TRASH":"deleteditems","JunkMail"=>google?"SPAM":"junkemail","InboxMail"=>google?"INBOX":"inbox",_=>throw new RemediationException("Unsupported mail action.")};
        if(google)
        {
            if(operation.Action=="TrashMail")await http.Send(Endpoint(target)+"/trash",HttpMethod.Post,token,null,ct);
            else await http.Send(Endpoint(target)+"/modify",HttpMethod.Post,token,new{addLabelIds=new[]{desired},removeLabelIds=new[]{"INBOX","SPAM","TRASH"}.Where(l=>l!=desired).ToArray()},ct);
        }
        else
        {
            var folder=await http.Get(Graph+Esc(target.Facts["Mailbox ID"])+"/mailFolders/"+desired+"?$select=id",token,ct);
            desired=Text(folder,"id")??throw new RemediationException("The destination folder could not be verified.");
            if(current.Facts["Folder / labels"]==desired)return Result(operation,"Skipped","This copy is already in the requested folder.");
            var response=await http.Send(Endpoint(target)+"/move",HttpMethod.Post,token,new{destinationId=desired},ct);
            if(Text(response,"id") is not {Length:>0} moved)return Result(operation,"VerificationPending","Microsoft accepted the move but did not return the resulting copy ID.");
            target=target with{Id=moved};
        }
        try
        {
            var updated=await Read(target,token,ct);var verified=google?updated.Facts["Folder / labels"].Split(", ").Contains(desired):updated.Facts["Folder / labels"]==desired;
            return Result(operation,verified?"VerifiedSuccessful":"VerificationPending",verified?"The mailbox confirms the requested location.":"The provider accepted the request; the destination is not yet verified.");
        }
        catch(Exception e)when(InvestigationResponseService.Expected(e)){return Result(operation,"VerificationPending","The provider accepted the request, but the resulting mailbox state could not be verified.");}
    }
}
