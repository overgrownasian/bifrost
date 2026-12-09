using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

internal static class ResourceResponseChecks
{
    private sealed class Clock:TimeProvider{public DateTimeOffset Now=DateTimeOffset.UtcNow;public override DateTimeOffset GetUtcNow()=>Now;}
    private static ClaimsPrincipal User(bool role=true,string name="operator")=>new(new ClaimsIdentity(new[]{new Claim("oid",name),new Claim("tid","synthetic"),new Claim("preferred_username",name+"@example.org"),new Claim("roles","Bifrost.Investigator")}.Concat(role?[new Claim("roles",RemediationRules.Role)]:[]),"Test","preferred_username","roles"));
    private static IConfiguration Config()=>new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?>{["Remediation:Enabled"]="true",["AzureAd:TenantId"]="11111111-1111-1111-1111-111111111111",["AzureAd:ClientId"]="22222222-2222-2222-2222-222222222222",["AzureAd:ClientSecret"]="synthetic",["Remediation:Files:MicrosoftEnabled"]="true",["Remediation:Mail:MicrosoftEnabled"]="true",["Remediation:SentinelOne:Enabled"]="true",["Remediation:SentinelOne:Url"]="https://synthetic.sentinelone.net",["Remediation:SentinelOne:ApiToken"]="synthetic"}).Build();
    private static SavedInvestigation Saved(InvestigationKind kind,string account,Clock clock,SecurityEvent[]? events=null)=>new("synthetic",new(){Kind=kind,Account=account},new(account,clock.Now.AddHours(-1),clock.Now,false,events??[],[],0),clock.Now,clock.Now.AddMinutes(30));
    private static async Task<bool> Denied(Func<Task> action){try{await action();return false;}catch(RemediationException){return true;}}
    private sealed class Stub: IResourceResponder
    {
        public InvestigationKind Kind=>InvestigationKind.IP;
        public ResponseTarget[] Targets=[new("Test","ip1","192.0.2.1","Available",new(),[],["Block"],DateTimeOffset.UtcNow),new("Test","ip2","192.0.2.2","Available",new(),[],["Block"],DateTimeOffset.UtcNow)];
        public int Writes;public Task<ResponseStatus> Load(SavedInvestigation saved,string? selection,ClaimsPrincipal user,CancellationToken ct)=>Task.FromResult(new ResponseStatus(Targets,[]));
        public Task<ResourceOperation[]> Prepare(ResponseTarget target,ResponseRequest request,ClaimsPrincipal user,CancellationToken ct)=>Task.FromResult<ResourceOperation[]>([new(Guid.NewGuid().ToString("N"),request.Action,target,new(),"Synthetic change")]);
        public Task<ResourceResponseResult> Execute(ResourceOperation op,CancellationToken ct){Writes++;if(op.Target.Id=="ip2")throw new RemediationException("Synthetic timeout",true);return Task.FromResult(ResourceHttp.Result(op,"VerifiedSuccessful","Synthetic success"));}
    }
    private sealed class Http(params HttpResponseMessage[] replies):HttpMessageHandler,IHttpClientFactory
    {
        private readonly Queue<HttpResponseMessage> queue=new(replies);
        public readonly List<(string Method,string Url,string Body,string? Match,string? Prefer)> Calls=[];
        public HttpClient CreateClient(string name)=>new(this,false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {
            Calls.Add((request.Method.Method,request.RequestUri!.AbsoluteUri,request.Content is null?"":await request.Content.ReadAsStringAsync(ct),request.Headers.TryGetValues("If-Match",out var match)?match.Single():null,request.Headers.TryGetValues("Prefer",out var prefer)?prefer.Single():null));
            return queue.Count>0?queue.Dequeue():throw new Exception("Unexpected synthetic request: "+request.Method+" "+request.RequestUri?.AbsolutePath);
        }
    }
    private static HttpResponseMessage Json(string json,HttpStatusCode code=HttpStatusCode.OK)=>new(code){Content=new StringContent(json)};
    private const string Token="{\"access_token\":\"synthetic\"}";
    public static async Task Run(Action<bool,string> check)
    {
        var directory=Path.Combine(Path.GetTempPath(),"bifrost-resource-checks-"+Guid.NewGuid().ToString("N"));
        var config=Config();var clock=new Clock();var store=new RemediationStore(directory);var stub=new Stub();var service=new InvestigationResponseService([stub],store,config,new(false),clock);var user=User();var saved=Saved(InvestigationKind.IP,"192.0.2.1",clock);
        ResponseRequest Request(params string[] keys)=>new("Block",keys,null,null,null,"Synthetic incident","CASE-1");
        check(await Denied(()=>service.Load(User(false),saved,null,default)),"resource response rejects investigators without Remediator at service boundary");
        check(await Denied(()=>service.Prepare(user,saved with{Result=saved.Result with{IsDemo=true}},null,Request(stub.Targets[0].Key),default)),"resource response rejects demo evidence");
        check(await Denied(()=>service.Prepare(user,saved,null,Request("forged-resource"),default)),"response targets must exist in a fresh server-owned provider read");
        check(await Denied(()=>service.Prepare(user,saved,null,Request(stub.Targets[0].Key,stub.Targets[0].Key),default)),"duplicate submitted targets are rejected");
        check(await Denied(()=>service.Prepare(user,saved,null,Request(stub.Targets[0].Key) with{Reason=""},default)),"response reason is mandatory");
        config["Remediation:ProtectedResources:0"]="ip1";
        check((await service.Load(user,saved,null,default)).Targets[0].Actions.Length==0&&await Denied(()=>service.Prepare(user,saved,null,Request(stub.Targets[0].Key),default)),"protected resources are unavailable and cannot be prepared");config["Remediation:ProtectedResources:0"]="unused";
        var plan=await service.Prepare(user,saved,null,Request(stub.Targets.Select(t=>t.Key).ToArray()),default);
        check(await Denied(()=>service.Execute(User(name:"other"),plan.Id,plan.Confirmation))&&await Denied(()=>service.Execute(user,plan.Id,"wrong"))&&stub.Writes==0,"resource plans bind owner and exact typed confirmation before writes");
        var outcomes=await service.Execute(user,plan.Id,plan.Confirmation);
        check(outcomes.Select(r=>r.Outcome).SequenceEqual(["VerifiedSuccessful","VerificationPending"]),"partial batches keep success and report uncertainty without rollback");
        check(await Denied(()=>service.Execute(user,plan.Id,plan.Confirmation))&&stub.Writes==2,"response replay cannot execute a completed or uncertain batch twice");
        check(service.Progress(user,plan.Id) is{Started:true,Finished:true}&&new RemediationStore(directory).ResourceHistory(stub.Targets.Select(t=>t.Key)).Length==6,"queued running and terminal resource audits persist independently");
        var expired=await service.Prepare(user,saved,null,Request(stub.Targets[0].Key),default);clock.Now=clock.Now.AddMinutes(6);
        check(await Denied(()=>service.Execute(user,expired.Id,expired.Confirmation)),"resource plans expire after five minutes");
        var protectedPlan=await service.Prepare(user,saved,null,Request(stub.Targets[0].Key),default);config["Remediation:ProtectedResources:0"]="ip1";
        check(await Denied(()=>service.Execute(user,protectedPlan.Id,protectedPlan.Confirmation)),"new protection settings are checked before execution");config["Remediation:ProtectedResources:0"]="unused";
        var mailboxTarget=stub.Targets[0] with{Facts=new(){["Mailbox"]="operator@example.org"}};stub.Targets=[mailboxTarget];var selfPlan=await service.Prepare(user,saved,null,Request(mailboxTarget.Key),default);
        check(await Denied(()=>service.Execute(user,selfPlan.Id,selfPlan.Confirmation)),"mailbox self-remediation protection is enforced at execution");
        check(NetworkResponder.Domain("https://Example.org/path?secret=private")=="example.org"&&NetworkResponder.Domain("https://user:pass@example.org")==null&&NetworkResponder.Domain("*.example.org")==null&&NetworkResponder.Domain("https://127.0.0.1")==null,"URL EDL accepts observed DNS hostnames and never publishes URL credentials, query strings or search fragments");
        check(store.ChangeUrl("malicious.example","Private incident note",true,null)&&!store.ChangeUrl("malicious.example","different",true,null),"URL EDL insertion is idempotent and preserves the original private note");
        check(!store.ChangeUrl("malicious.example","",false,"wrong")&&store.UrlEntries().Length==1,"URL EDL removal rejects an outdated version");
        var entry=store.UrlEntries().Single();check(store.ChangeUrl(entry.Domain,"",false,entry.Version)&&store.UrlEntries().Length==0,"URL EDL removes only the reviewed entry version");
        var ips=new ManagedIpBlocklist(Path.Combine(directory,"ips"));var ipProvider=new NetworkResponder(InvestigationKind.IP,ips,store,clock);var status=await ipProvider.Load(saved,null,user,default);
        var ipOp=(await ipProvider.Prepare(status.Targets[0],Request(status.Targets[0].Key),user,default))[0];
        check((await ipProvider.Execute(ipOp,default)).Outcome=="VerifiedSuccessful"&&ips.Read().Addresses.SequenceEqual(["192.0.2.1"]),"IP response updates the existing reputation-backed managed EDL");
        check((await ipProvider.Execute(ipOp,default)).Outcome=="Skipped","repeated network add never overwrites an existing note");
        check(MailResponder.ValidMessageId("<mail-1@example.org>")&&!MailResponder.ValidMessageId("a@b OR in:inbox")&&!MailResponder.ValidMessageId("not-an-id"),"mail lookup rejects search-language injection and non-message identifiers");
        await Files(check,config,clock);await Mail(check,config,clock);await Devices(check,config,clock);await Google(check,config,clock);await Sharing(check,config,clock);
        using(var http=new Http(Json("{\"secret\":\"never show this\"}",HttpStatusCode.Forbidden)))
        {
            var transport=new ResourceHttp(http,new(config),config);
            check(await Denied(()=>transport.Get("https://evil.example/token","synthetic",default))&&http.Calls.Count==0,"response bearer tokens cannot be sent to untrusted provider hosts");
            try{await transport.Get("https://graph.microsoft.com/v1.0/users","synthetic",default);}catch(RemediationException error){check(!error.Message.Contains("never show"),"provider error bodies are not leaked into response messages");}
        }
    }
    private const string FileJson="{\"id\":\"file1\",\"name\":\"report.docx\",\"eTag\":\"v1\",\"file\":{}}";
    private const string Permissions="{\"value\":[{\"id\":\"p1\",\"roles\":[\"write\"],\"grantedToV2\":{\"user\":{\"email\":\"reader@example.org\"}}},{\"id\":\"owner\",\"roles\":[\"owner\"]},{\"id\":\"inherited\",\"roles\":[\"write\"],\"inheritedFrom\":{\"id\":\"parent\"}}]}";
    private static async Task Files(Action<bool,string> check,IConfiguration config,Clock clock)
    {
        ResponseTarget target=new("Microsoft 365","file1","report.docx","Available",new(){["Drive ID"]="drive1",["Version"]="v1"},[new("p1","reader@example.org","write",true,false,true,"user")],["RemovePermission","TrashFile"],clock.Now);
        ResourceOperation operation=new("op","RemovePermission",target,new(){["Permission"]="p1",["Previous role"]="write",["Principal"]="reader@example.org"},"Synthetic sharing change");
        using(var calls=new Http(Json(Token),Json(FileJson),Json(Permissions),Json("",HttpStatusCode.NoContent),Json(FileJson),Json("{\"value\":[]}")))
        {
            var provider=new FileResponder(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
            var result=await provider.Execute(operation,default);
            check(result.Outcome=="VerifiedSuccessful"&&calls.Calls.Count(c=>c.Method=="DELETE")==1&&calls.Calls.Any(c=>c.Url.EndsWith("/drives/drive1/items/file1/permissions/p1")),"file sharing removal uses exact stable drive/item/permission IDs and verifies removal");
        }
        using(var calls=new Http(Json(Token),Json(FileJson),Json(Permissions)))
        {
            var provider=new FileResponder(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
            check(await Denied(()=>provider.Execute(operation with{Arguments=new(){["Permission"]="inherited",["Previous role"]="write",["Principal"]="parent"}},default))&&calls.Calls.All(c=>c.Method!="DELETE"),"inherited permission changes are denied before mutation");
        }
        using(var calls=new Http(Json(Token),Json(FileJson.Replace("v1","v2")),Json(Permissions)))
        {
            var provider=new FileResponder(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
            check(await Denied(()=>provider.Execute(operation with{Action="TrashFile"},default))&&calls.Calls.All(c=>c.Method!="DELETE"),"changed file versions cannot be deleted under an old review");
        }
        using(var calls=new Http(Json(Token),Json(FileJson),Json(Permissions),Json("",HttpStatusCode.NoContent)))
        {
            var provider=new FileResponder(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
            check((await provider.Execute(operation with{Action="TrashFile"},default)).Outcome=="RequestAccepted"&&calls.Calls.Single(c=>c.Method=="DELETE").Match=="v1","Microsoft deletion uses If-Match and reports accepted recycling, not unverified permanent deletion");
        }
    }
    private static async Task Mail(Action<bool,string> check,IConfiguration config,Clock clock)
    {
        const string user="{\"id\":\"33333333-3333-3333-3333-333333333333\",\"userPrincipalName\":\"recipient@example.org\",\"userType\":\"Member\"}";
        const string copy="{\"id\":\"mail1\",\"internetMessageId\":\"<one@example.org>\",\"parentFolderId\":\"inbox-id\",\"changeKey\":\"v1\"}";
        ResponseTarget target=new("Microsoft 365 mail","mail1","Synthetic mail","Verified",new(){["Mailbox"]="recipient@example.org",["Mailbox ID"]="33333333-3333-3333-3333-333333333333",["Internet Message-ID"]="<one@example.org>",["Version"]="v1",["Folder / labels"]="inbox-id"},[],["TrashMail"],clock.Now);
        ResourceOperation op=new("mail-op","TrashMail",target,new(),"Synthetic move");
        using(var calls=new Http(Json(Token),Json(user),Json(copy),Json("{\"id\":\"trash-id\"}"),Json("{\"id\":\"mail1\"}"),Json(copy.Replace("inbox-id","trash-id"))))
        {
            using var cache=new InvestigationCache(clock);var provider=new MailResponder(new(calls,new(config),config),config,clock,cache);
            check((await provider.Execute(op,default)).Outcome=="VerifiedSuccessful"&&calls.Calls.Any(c=>c.Url.EndsWith("/messages/mail1/move")&&c.Body.Contains("trash-id"))&&calls.Calls.Where(c=>c.Url.StartsWith("https://graph.microsoft.com/")).All(c=>c.Prefer=="IdType=\"ImmutableId\""),"mail moves use exact copy IDs with immutable Graph IDs and verify destination folder");
        }
        using(var calls=new Http(Json(Token),Json(user),Json(copy.Replace("one@example.org","different@example.org"))))
        {
            using var cache=new InvestigationCache(clock);var provider=new MailResponder(new(calls,new(config),config),config,clock,cache);
            check(await Denied(()=>provider.Execute(op,default))&&!calls.Calls.Any(c=>c.Url.EndsWith("/move")),"mismatched Internet Message-ID blocks mailbox mutation");
        }
        using(var calls=new Http(Json(Token),Json(user.Replace("Member","Guest"))))
        {
            using var cache=new InvestigationCache(clock);var provider=new MailResponder(new(calls,new(config),config),config,clock,cache);
            check(await Denied(()=>provider.Execute(op,default)),"guest mailbox identities cannot be remediated");
        }
    }
    private static async Task Devices(Action<bool,string> check,IConfiguration config,Clock clock)
    {
        const string agent="{\"data\":[{\"id\":\"12345\",\"computerName\":\"WS-1\",\"uuid\":\"stable\",\"isActive\":true,\"isDecommissioned\":false,\"networkStatus\":\"connected\"}]}";
        using var calls=new Http(Json(agent),Json(agent),Json("{\"data\":{\"affected\":1}}"),Json(agent.Replace("connected","disconnected")));
        var provider=new DeviceResponder(new(calls,new(config),config),config,clock);var status=await provider.Load(Saved(InvestigationKind.Device,"WS-1",clock),null,User(),default);
        var op=(await provider.Prepare(status.Targets.Single(),new("Isolate",[status.Targets[0].Key],null,null,null,"Synthetic isolation",null),User(),default))[0];
        var result=await provider.Execute(op,default);var write=calls.Calls.Single(c=>c.Method=="POST");
        using var body=JsonDocument.Parse(write.Body);
        check(result.Outcome=="VerifiedSuccessful"&&body.RootElement.GetProperty("filter").GetProperty("ids").EnumerateArray().Single().GetString()=="12345"&&!write.Body.Contains("contains"),"SentinelOne mutations use one verified endpoint ID, never the discovery search filter");
    }
    private static async Task Google(Action<bool,string> check,IConfiguration config,Clock clock)
    {
        using var rsa=RSA.Create(2048);var key=JsonSerializer.Serialize(new{type="service_account",client_email="synthetic@synthetic.iam.gserviceaccount.com",private_key=rsa.ExportPkcs8PrivateKeyPem()});
        config["GoogleDrive:ServiceAccountJson"]=key;config["GoogleDrive:OwnerDomains:0"]="example.org";config["GoogleDrive:DelegatedUser"]="owner@example.org";
        config["Remediation:Google:ServiceAccountJson"]=key;config["Remediation:Google:Domains:0"]="example.org";config["Remediation:Google:DelegatedAdmin"]="admin@example.org";
        config["Remediation:Files:GoogleEnabled"]="true";config["Remediation:Mail:GoogleEnabled"]="true";
        foreach(var test in new[]{
            ("GoogleDrive","drive","unauthorized_client",HttpStatusCode.Unauthorized,"domain-wide delegation","Data connections"),
            ("Remediation:Google","gmail.modify","access_denied",HttpStatusCode.Forbidden,"domain-wide delegation","Response & remediation"),
            ("Remediation:Google","admin.directory.user.readonly","invalid_scope",HttpStatusCode.BadRequest,"exact scope","Response & remediation"),
            ("GoogleDrive","drive","invalid_grant",HttpStatusCode.BadRequest,"server clock","Data connections"),
            ("GoogleDrive","drive","invalid_client",HttpStatusCode.Unauthorized,"service-account client","Data connections"),
            ("GoogleDrive","drive","admin_policy_enforced",HttpStatusCode.BadRequest,"policy blocked","Data connections")})
        {
            using var calls=new Http(Json(JsonSerializer.Serialize(new{error=test.Item3,error_description="private assertion must never appear"}),test.Item4));
            var transport=new ResourceHttp(calls,new(config),config);string message="";
            try{await transport.GoogleToken(test.Item1,"owner@example.org","https://www.googleapis.com/auth/"+test.Item2,default);}catch(RemediationException error){message=error.Message;}
            check(message.Contains(test.Item5)&&message.Contains(test.Item6)&&message.Contains("https://www.googleapis.com/auth/"+test.Item2)&&!message.Contains("private assertion")&&calls.Calls.Count==1,"Google resource authorization identifies "+test.Item3+" for "+test.Item2+" without exposing provider text or retrying");
        }
        foreach(var body in new[]{"not-json private assertion",JsonSerializer.Serialize(new{error="unrecognized_private_code",error_description="private assertion"}),new string('x',8193)})
        {
            using var calls=new Http(Json(body,HttpStatusCode.Unauthorized));var transport=new ResourceHttp(calls,new(config),config);string message="";
            try{await transport.GoogleToken("GoogleDrive","owner@example.org","https://www.googleapis.com/auth/drive",default);}catch(RemediationException error){message=error.Message;}
            check(message.Contains("Requested scope: https://www.googleapis.com/auth/drive")&&!message.Contains("private")&&!message.Contains(new string('x',10)),"malformed, unknown or oversized Google authorization errors use sanitized status-only fallback");
        }
        const string metadata="{\"id\":\"doc123\",\"name\":\"Research\",\"version\":\"1\",\"trashed\":false,\"owners\":[{\"emailAddress\":\"owner@example.org\"}],\"capabilities\":{\"canShare\":true,\"canTrash\":true,\"canUntrash\":true}}";
        const string permissions="{\"permissions\":[{\"id\":\"p1\",\"type\":\"user\",\"emailAddress\":\"reader@example.org\",\"role\":\"writer\",\"permissionDetails\":[{\"inherited\":false}]},{\"id\":\"unknown\",\"type\":\"anyone\",\"role\":\"reader\"}]}";
        const string ownerUser="{\"id\":\"123\",\"primaryEmail\":\"owner@example.org\",\"customerId\":\"customer1\",\"suspended\":false}";
        var nextUser=ownerUser.Replace("owner@example.org","new@example.org").Replace("123","456");
        ResponseTarget target=new("Google Drive","doc123","Research","Available",new(){["Drive ID"]="",["Checked as"]="owner@example.org",["Owner"]="owner@example.org",["Version"]="1"},[],["TransferOwnership","TrashFile","RemovePermission"],clock.Now);
        ResourceOperation transfer=new("owner-op","TransferOwnership",target,new(){["New owner"]="new@example.org"},"Synthetic transfer");
        using(var calls=new Http(Json(Token),Json(metadata),Json(permissions),Json(Token),Json(ownerUser),Json(Token),Json(nextUser),Json("{\"id\":\"new-permission\"}"),Json(metadata.Replace("owner@example.org","new@example.org")),Json(permissions)))
        {
            var provider=new FileResponder(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
            check((await provider.Execute(transfer,default)).Outcome=="VerifiedSuccessful"&&calls.Calls.Any(c=>c.Url.Contains("transferOwnership=true")&&c.Body.Contains("new@example.org"))&&!calls.Calls.Any(c=>c.Url.Contains("sendNotificationEmail=false")),"Google ownership transfer verifies same-customer primary users, preserves mandatory notification, and verifies the new owner");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(permissions),Json(Token),Json(ownerUser),Json(Token),Json(nextUser.Replace("customer1","customer2"))))
        {
            var provider=new FileResponder(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
            check(await Denied(()=>provider.Execute(transfer,default))&&!calls.Calls.Any(c=>c.Url.Contains("transferOwnership")),"Google cross-organization ownership transfer is rejected even when allowed email domains match");
        }
        using(var calls=new Http(Json(Token),Json(metadata.Replace("\"trashed\":false","\"trashed\":false,\"driveId\":\"shared1\"")),Json(permissions)))
        {
            var provider=new FileResponder(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
            check(await Denied(()=>provider.Execute(transfer,default))&&!calls.Calls.Any(c=>c.Url.Contains("transferOwnership")),"Google shared-drive ownership is never transferred to an individual");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(permissions)))
        {
            var provider=new FileResponder(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
            check(await Denied(()=>provider.Execute(transfer with{Action="RemovePermission",Arguments=new(){["Permission"]="unknown",["Previous role"]="reader",["Principal"]="anyone"}},default))&&calls.Calls.All(c=>c.Method!="DELETE"),"Google permissions with unverified inheritance are not removable");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(permissions),Json("{}"),Json(metadata.Replace("\"trashed\":false","\"trashed\":true")),Json(permissions)))
        {
            var provider=new FileResponder(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
            check((await provider.Execute(transfer with{Action="TrashFile"},default)).Outcome=="VerifiedSuccessful"&&calls.Calls.Any(c=>c.Method=="PATCH"&&c.Body.Contains("\"trashed\":true"))&&calls.Calls.All(c=>c.Method!="DELETE"),"Google file deletion uses trash and verifies state without permanent deletion");
        }
        const string mail="{\"id\":\"gmail1\",\"historyId\":\"1\",\"labelIds\":[\"INBOX\"],\"payload\":{\"headers\":[{\"name\":\"Message-ID\",\"value\":\"<one@example.org>\"}]}}";
        using(var calls=new Http(Json(Token),Json(Token),Json(ownerUser),Json(mail),Json("{}"),Json(mail.Replace("INBOX","TRASH"))))
        {
            using var cache=new InvestigationCache(clock);var provider=new MailResponder(new(calls,new(config),config),config,clock,cache);
            var mailTarget=new ResponseTarget("Google Gmail","gmail1","Synthetic mail","INBOX",new(){["Mailbox"]="owner@example.org",["Mailbox ID"]="123",["Internet Message-ID"]="<one@example.org>",["Folder / labels"]="INBOX",["Version"]="1"},[],["TrashMail"],clock.Now);
            check((await provider.Execute(new("gmail-op","TrashMail",mailTarget,new(),"Synthetic mailbox cleanup"),default)).Outcome=="VerifiedSuccessful"&&calls.Calls.Any(c=>c.Method=="POST"&&c.Url.EndsWith("/messages/gmail1/trash")),"Gmail response verifies the primary mailbox, exact Message-ID and resulting trash label");
        }
        var evidence=new SecurityEvent("mail",clock.Now,"Mail","Mail","Informational","endpoint_data",false,"owner@example.org",[],[],
            JsonSerializer.SerializeToElement(new{InternetMessageId="<one@example.org>",RecipientAddress="owner@example.org",Subject="Synthetic mail"}));
        var saved=Saved(InvestigationKind.Email,"owner@example.org",clock,[evidence]);
        var selection=EmailMessages.Group(saved.Result.Events).Single().Key;
        config["Remediation:Mail:MicrosoftEnabled"]="false";
        foreach(var directoryDenied in new[]{true,false})
        {
            var replies=new List<HttpResponseMessage>{Json(Token),Json(Token)};
            if(!directoryDenied)replies.Add(Json(ownerUser));
            replies.Add(Json("{\"private\":\"DO_NOT_EXPOSE\"}",HttpStatusCode.Forbidden));
            using var calls=new Http(replies.ToArray());using var cache=new InvestigationCache(clock);
            var provider=new MailResponder(new(calls,new(config),config),config,clock,cache);
            var status=await provider.Load(saved,selection,User(),default);
            check(status.Targets.Length==0&&status.Messages.Single().Contains(directoryDenied?"Admin SDK Directory API — recipient verification":"Gmail API — exact-message search")&&
                !status.Messages[0].Contains("DO_NOT_EXPOSE")&&!calls.Calls.Any(c=>c.Url.EndsWith("/trash")),
                "mail response identifies the denied "+(directoryDenied?"Directory verification":"Gmail search")+" without leaking provider bodies or changing mail");
        }
        config["Remediation:Mail:MicrosoftEnabled"]="true";
    }
    private static async Task Sharing(Action<bool,string> check,IConfiguration config,Clock clock)
    {
        const string metadata="""{"id":"doc123","name":"Research","version":"1","trashed":false,"owners":[{"emailAddress":"owner@example.org"}],"capabilities":{"canShare":true}}""";
        const string empty="""{"permissions":[]}""";
        const string granted="""{"permissions":[{"id":"new","type":"user","emailAddress":"operator@example.org","role":"reader","permissionDetails":[{"inherited":false}]}]}""";
        const string links="""{"permissions":[{"id":"public","type":"anyone","role":"reader","allowFileDiscovery":false,"permissionDetails":[{"inherited":false}]}]}""";
        const string organization="""{"permissions":[{"id":"domain","type":"domain","domain":"example.org","role":"writer","allowFileDiscovery":false,"permissionDetails":[{"inherited":false}]}]}""";
        ResponseTarget google=new("Google Drive","doc123","Research","Available",new(){["Checked as"]="owner@example.org",["Owner"]="owner@example.org",["Version"]="1"},[],["GiveMeAccess","GrantAccess","SetLinkSharing"],clock.Now);
        var linked=google with{Permissions=[new("public","anyone","reader",true,true,true,"anyone","anyone",false)]};
        ResponseRequest Request(string action)=>new(action,[google.Key],null,"write",null,"Synthetic sharing test",null,Recipient:"attacker@example.net",LinkScope:"organization",LinkDomain:"example.org");
        FileResponder Provider(Http calls)=>new(new(calls,new(config),config,new(false)),new(calls,new(config),config),config,clock);
        using(var calls=new Http(Json(Token),Json(metadata),Json(empty),Json("{\"id\":\"new\"}"),Json(metadata),Json(granted)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(google,Request("GiveMeAccess"),User(),default)).Single();
            check(operation.Arguments["Recipient"]=="operator@example.org"&&operation.Arguments["Role"]=="read"&&calls.Calls.Count==0,"give-me-access binds server-authenticated email and view role, ignores posted recipient, and prepares without writes");
            var result=await provider.Execute(operation,default);var write=calls.Calls.Single(c=>c.Url.Contains("/permissions")&&c.Method=="POST");
            check(result.Outcome=="VerifiedSuccessful"&&write.Url.Contains("sendNotificationEmail=false")&&write.Body.Contains("operator@example.org")&&write.Body.Contains("reader"),"Google self-access creates an exact direct view grant without email and verifies resulting access");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(empty),Json("{\"id\":\"new\"}"),Json(metadata),Json(granted.Replace(",\"permissionDetails\":[{\"inherited\":false}]",""))))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(google,Request("GiveMeAccess"),User(),default)).Single();
            check((await provider.Execute(operation,default)).Outcome=="VerifiedSuccessful","Google grant verification accepts the exact created permission ID when the provider omits inheritance details");
        }
        using(var calls=new Http())
        {
            var provider=Provider(calls);
            check(await Denied(()=>provider.Prepare(google,Request("GiveMeAccess"),new(new ClaimsIdentity([new Claim("name","not-an-email")],"Test")),default)),"self access requires an authenticated account email instead of trusting client input");
            check(await Denied(()=>provider.Prepare(google,Request("GrantAccess") with{Recipient="one@example.org,two@example.org"},User(),default))&&await Denied(()=>provider.Prepare(google,Request("GrantAccess") with{Role="owner"},User(),default)),"new sharing grants reject multiple recipients and ownership roles");
            check(await Denied(()=>provider.Prepare(google with{Permissions=[new("existing","attacker@example.net","writer",true,false,true,"user")]},Request("GrantAccess"),User(),default)),"existing access must be reviewed through its permission row rather than overwritten by an add");
            check(await Denied(()=>provider.Prepare(linked,Request("SetLinkSharing") with{LinkDomain="outside.example"},User(),default))&&await Denied(()=>provider.Prepare(linked,Request("SetLinkSharing") with{LinkScope="forged"},User(),default)),"link sharing rejects unconfigured Google domains and unknown audiences");
            check(await Denied(()=>provider.Prepare(linked with{Permissions=[linked.Permissions[0] with{Direct=false,Editable=false}]},Request("SetLinkSharing"),User(),default)),"inherited link access blocks replacement instead of claiming the file will be restricted");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(granted)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(google,Request("GrantAccess"),User(),default)).Single();
            check(await Denied(()=>provider.Execute(operation,default))&&calls.Calls.All(c=>c.Method=="GET"||c.Url.Contains("/token")),"new permission added after review stops a grant before any mutation");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(links),Json("",HttpStatusCode.NoContent),Json("{\"id\":\"domain\"}"),Json(metadata),Json(organization)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(linked,Request("SetLinkSharing"),User(),default)).Single();
            var result=await provider.Execute(operation,default);var writes=calls.Calls.Where(c=>c.Url.Contains("/permissions")&&c.Method!="GET").ToArray();
            check(result.Outcome=="VerifiedSuccessful"&&writes.Select(c=>c.Method).SequenceEqual(["DELETE","POST"])&&writes[1].Body.Contains("\"allowFileDiscovery\":false")&&writes[1].Body.Contains("\"domain\":\"example.org\"")&&writes[1].Body.Contains("writer"),"Google link replacement revokes old audience before creating a nonsearchable organization edit grant and verifies it");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(links),Json("",HttpStatusCode.NoContent),Json(metadata),Json(empty)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(linked,Request("SetLinkSharing") with{LinkScope="restricted"},User(),default)).Single();
            check((await provider.Execute(operation,default)).Outcome=="VerifiedSuccessful"&&calls.Calls.Count(c=>c.Method=="DELETE")==1&&calls.Calls.All(c=>c.Method!="POST"||c.Url.Contains("/token")),"restricted sharing only removes direct link access and verifies no link grants remain");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(links),Json("{}",HttpStatusCode.Forbidden)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(linked,Request("SetLinkSharing"),User(),default)).Single();
            check(await Denied(()=>provider.Execute(operation,default))&&calls.Calls.All(c=>c.Method!="POST"||c.Url.Contains("/token")),"failed link revocation never proceeds to grant a replacement");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(links),Json("",HttpStatusCode.NoContent),Json("{}",HttpStatusCode.Forbidden)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(linked,Request("SetLinkSharing"),User(),default)).Single();bool uncertain=false;
            try{await provider.Execute(operation,default);}catch(RemediationException error){uncertain=error.Uncertain&&error.Message.Contains("Some link permissions were removed");}
            check(uncertain&&calls.Calls.Count(c=>c.Url.Contains("/permissions")&&c.Method=="POST")==1,"failure after a link removal is recorded as partial uncertainty without retry or rollback");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(links.Replace("\"allowFileDiscovery\":false","\"allowFileDiscovery\":true"))))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(linked,Request("SetLinkSharing"),User(),default)).Single();
            check(await Denied(()=>provider.Execute(operation,default))&&calls.Calls.All(c=>c.Method!="DELETE"),"link discovery or audience changes invalidate the reviewed permission snapshot");
        }
        using(var calls=new Http(Json(Token),Json(metadata),Json(links.Replace("\"type\":\"anyone\"","\"type\":\"anyone\",\"view\":\"published\""))))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(linked,Request("SetLinkSharing") with{LinkScope="restricted"},User(),default)).Single();
            check(await Denied(()=>provider.Execute(operation,default))&&calls.Calls.All(c=>c.Method!="DELETE")&&calls.Calls.Any(c=>c.Url.Contains("includePermissionsForView=published")),"published Google access is included in current permissions and blocks unsupported link replacement");
        }
        var described=new ResponsePermission("published","anyone","reader",true,true,false,"anyone","anyone",true,"published");
        check(described.Description.Access=="Can view the published version"&&described.Description.Detail.Contains("search")&&linked.SharingSummary=="Anyone with link (view)","combined response permissions reuse the current-permissions audience and access descriptions");
        using(var calls=new Http(Json(Token),Json(metadata.Replace("\"canShare\":true","\"canShare\":false")),Json(empty)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(google,Request("GrantAccess"),User(),default)).Single();
            check(await Denied(()=>provider.Execute(operation,default))&&calls.Calls.All(c=>!c.Url.Contains("/permissions")||c.Method=="GET"),"a revoked Google sharing capability blocks reviewed grants at execution");
        }
        var microsoft=google with{Provider="Microsoft 365",Id="file1",Facts=new(){["Drive ID"]="drive1",["Version"]="v1"}};
        const string graphGrant="""{"value":[{"id":"new","roles":["write"],"grantedToV2":{"user":{"email":"attacker@example.net"}}}]}""";
        using(var calls=new Http(Json(Token),Json(FileJson),Json("{\"value\":[]}"),Json(graphGrant),Json(FileJson),Json(graphGrant)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(microsoft,Request("GrantAccess"),User(),default)).Single();
            var result=await provider.Execute(operation,default);var write=calls.Calls.Single(c=>c.Url.EndsWith("/invite"));
            check(result.Outcome=="VerifiedSuccessful"&&write.Body.Contains("\"requireSignIn\":true")&&write.Body.Contains("\"sendInvitation\":false")&&write.Body.Contains("\"retainInheritedPermissions\":true"),"Microsoft direct access requires sign-in, retains existing grants, suppresses invitations and verifies the new role");
        }
        const string graphLink="""{"value":[{"id":"newlink","roles":["read"],"link":{"scope":"anonymous","type":"view"}}]}""";
        using(var calls=new Http(Json(Token),Json(FileJson),Json("{\"value\":[]}"),Json("{\"id\":\"newlink\"}"),Json(FileJson),Json(graphLink)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(microsoft,Request("SetLinkSharing") with{LinkScope="anyone",Role="read"},User(),default)).Single();
            var result=await provider.Execute(operation,default);var write=calls.Calls.Single(c=>c.Url.EndsWith("/createLink"));
            check(result.Outcome=="VerifiedSuccessful"&&write.Body.Contains("\"scope\":\"anonymous\"")&&write.Body.Contains("\"type\":\"view\"")&&write.Body.Contains("\"retainInheritedPermissions\":true"),"Microsoft sharing links use the explicit reviewed audience and preserve people and inherited grants");
        }
        using(var calls=new Http(Json(Token),Json(FileJson),Json("{\"value\":[]}"),Json("{\"value\":[{\"error\":{\"code\":\"accessDenied\"}}]}",HttpStatusCode.MultiStatus)))
        {
            var provider=Provider(calls);var operation=(await provider.Prepare(microsoft,Request("GrantAccess"),User(),default)).Single();
            check(await Denied(()=>provider.Execute(operation,default)),"Microsoft multi-status recipient errors cannot be reported as successful grants");
        }
    }
    public static async Task Routes(HttpClient web,IServiceProvider services,ClaimsPrincipal user,Func<string> cookie,string csrf,Action<bool,string> check)
    {
        var config=services.GetRequiredService<IConfiguration>();var cache=services.GetRequiredService<InvestigationCache>();var now=DateTimeOffset.UtcNow;
        var saved=cache.Save(user,new(){Kind=InvestigationKind.IP,Account="192.0.2.88"},new("192.0.2.88",now.AddHours(-1),now,false,[],[],0){NetworkPolicyVersion=services.GetRequiredService<AuthenticationNetworks>().Current.Version})!;
        async Task<HttpResponseMessage> Post(string handler,Dictionary<string,string>? fields=null,bool token=true)
        {
            fields??=new();fields.TryAdd("Investigation",saved.Id);if(token)fields["__RequestVerificationToken"]=WebUtility.HtmlDecode(csrf);
            using var request=new HttpRequestMessage(HttpMethod.Post,"/InvestigationResponse?handler="+handler){Content=new FormUrlEncodedContent(fields)};request.Headers.Add("Cookie",cookie());return await web.SendAsync(request);
        }
        async Task<string> Page(){using var request=new HttpRequestMessage(HttpMethod.Get,"/investigate/ip?investigation="+saved.Id);request.Headers.Add("Cookie",cookie());return await (await web.SendAsync(request)).Content.ReadAsStringAsync();}
        config["Remediation:Enabled"]="true";
        check((await web.PostAsync("/InvestigationResponse?handler=Execute",new FormUrlEncodedContent([]))).StatusCode==HttpStatusCode.Redirect&&(await Post("Status")).StatusCode==HttpStatusCode.Redirect,"resource routes reject anonymous callers and investigators without Remediator");
        var identity=(ClaimsIdentity)user.Identity!;var role=new Claim(identity.RoleClaimType,RemediationRules.Role);identity.AddClaim(role);
        try
        {
            var fileEvent=FileInvestigationChecks.Microsoft();var fileResult=new InvestigationResult("Plan.docx",now.AddHours(-1),now,false,[fileEvent],[],1){NetworkPolicyVersion=services.GetRequiredService<AuthenticationNetworks>().Current.Version};
            var fileSaved=cache.Save(user,new(){Kind=InvestigationKind.File,Account="Plan.docx"},fileResult)!;
            async Task<string> FilePage(){using var request=new HttpRequestMessage(HttpMethod.Get,"/investigate/file?investigation="+fileSaved.Id);request.Headers.Add("Cookie",cookie());return await (await web.SendAsync(request)).Content.ReadAsStringAsync();}
            var previousFileSetting=config["Remediation:Files:MicrosoftEnabled"];config["Remediation:Files:MicrosoftEnabled"]="true";
            try
            {
                var fileHtml=await FilePage();
                check(fileHtml.Contains("id=\"file-sharing-management\"")&&fileHtml.Contains("id=\"file-sharing-refresh\"")&&!fileHtml.Contains("id=\"file-access-form\"")&&fileHtml.Contains("id=\"resource-status-form\""),"file remediators get one combined current-permissions surface instead of a duplicate read-only lookup");
                config["Remediation:Files:MicrosoftEnabled"]="false";fileHtml=await FilePage();
                check(!fileHtml.Contains("id=\"file-sharing-management\"")&&fileHtml.Contains("id=\"file-access-form\""),"disabled file response preserves the read-only current permissions lookup");
                config["Remediation:Files:MicrosoftEnabled"]="true";identity.RemoveClaim(identity.FindFirst(c=>c.Type==identity.RoleClaimType&&c.Value==RemediationRules.Role)!);fileHtml=await FilePage();identity.AddClaim(role);
                check(!fileHtml.Contains("id=\"file-sharing-management\"")&&fileHtml.Contains("id=\"file-access-form\""),"investigators without Remediator keep read-only permissions and never receive sharing controls");
            }
            finally{config["Remediation:Files:MicrosoftEnabled"]=previousFileSetting;}
            var html=await Page();csrf=System.Text.RegularExpressions.Regex.Match(html,"name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
            check(html.Contains("data-dashboard-widget=\"resource-response\"")&&html.Contains("resource-confirm"),"resource panel renders inside a movable widget with a confirmation dialog");
            check((await Post("Prepare",new(){["Action"]="Block",["Reason"]="test"},false)).StatusCode==HttpStatusCode.BadRequest,"resource preparation requires antiforgery");
            using var status=await Post("Status");using var json=JsonDocument.Parse(await status.Content.ReadAsStringAsync());
            check(status.StatusCode==HttpStatusCode.OK&&status.Headers.CacheControl?.NoStore==true,"resource status accepts its independent form and prevents browser caching");
            var key=json.RootElement.GetProperty("targets")[0].GetProperty("key").GetString()!;
            check((await Post("Status",new(){["Investigation"]=Guid.NewGuid().ToString("N")})).StatusCode==HttpStatusCode.NotFound,"resource status cannot read a guessed or unowned investigation");
            using var prepared=await Post("Prepare",new(){["Action"]="Block",["Targets"]=key,["Reason"]="Synthetic route test"});using var plan=JsonDocument.Parse(await prepared.Content.ReadAsStringAsync());
            check(prepared.StatusCode==HttpStatusCode.OK,"resource HTTP preparation resolves only saved evidence targets");
            var args=new Dictionary<string,string>{["Operation"]=plan.RootElement.GetProperty("id").GetString()!,["Confirmation"]=plan.RootElement.GetProperty("confirmation").GetString()!};
            check((await Post("Execute",new(args),false)).StatusCode==HttpStatusCode.BadRequest,"resource execution requires antiforgery");
            using var executed=await Post("Execute",new(args));using var receipt=JsonDocument.Parse(await executed.Content.ReadAsStringAsync());
            check(executed.StatusCode==HttpStatusCode.OK&&receipt.RootElement.GetProperty("results")[0].GetProperty("outcome").GetString()=="VerifiedSuccessful"&&receipt.RootElement.GetProperty("history").GetArrayLength()>0,"confirmed resource HTTP response returns independently verified results and persisted history");
            check((await Post("Execute",new(args))).StatusCode==HttpStatusCode.BadRequest,"replayed resource HTTP confirmation cannot repeat the change");
            config["Remediation:Enabled"]="false";check(!(await Page()).Contains("id=\"resource-response\"")&&(await Post("Status")).StatusCode==HttpStatusCode.Redirect,"global disablement hides resource response and blocks existing remediator sessions");
        }
        finally{foreach(var assigned in identity.FindAll(identity.RoleClaimType).Where(c=>c.Value==RemediationRules.Role).ToArray())identity.RemoveClaim(assigned);config["Remediation:Enabled"]="false";}
        var store=services.GetRequiredService<RemediationStore>();store.ChangeUrl("blocked.example","private case note",true,null);
        var feed=await web.GetAsync(RemediationStore.UrlFeedPath);var feedText=await feed.Content.ReadAsStringAsync();
        check(feed.StatusCode==HttpStatusCode.OK&&feedText=="blocked.example\n"&&!feedText.Contains("private case"),"public URL EDL publishes hostnames only, without analyst notes");
    }
}
