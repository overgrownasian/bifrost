using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Configuration;

internal static class EmailDiagnosticChecks
{
    private sealed class Http(params object[] replies):HttpMessageHandler,IHttpClientFactory
    {
        private readonly Queue<object> queue=new(replies);public readonly List<(string Url,string Body)> Calls=[];
        public HttpClient CreateClient(string name)=>new(this,false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct){Calls.Add((request.RequestUri!.AbsoluteUri,request.Content is null?"":await request.Content.ReadAsStringAsync(ct)));return new(HttpStatusCode.OK){Content=new StringContent(JsonSerializer.Serialize(queue.Dequeue()))};}
    }
    private static IConfiguration Config()=>new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?>{["AzureAd:TenantId"]="11111111-1111-1111-1111-111111111111",["AzureAd:ClientId"]="22222222-2222-2222-2222-222222222222",["AzureAd:ClientSecret"]="synthetic",["MicrosoftGraph:MessageTraceEnabled"]="true"}).Build();
    private static SecurityEvent Event(object value)=>EventNormalizer.Normalize(JsonSerializer.SerializeToElement(value),"endpoint_data",new());
    private static EmailTraceService Service(Http http,IConfiguration config)=>new(new(http,new(config),config),new(config),config,TimeProvider.System);
    private static async Task<bool> Denied(Func<Task> action){try{await action();return false;}catch(RemediationException){return true;}}
    public static async Task Run(Action<bool,string> check)
    {
        var now=DateTimeOffset.UtcNow;var start=now.AddHours(-1);var id=Guid.NewGuid().ToString("D");
        var mail=Event(new{Subject="Trace",InternetMessageId="<trace@example.net>",SenderFromAddress="sender@example.net",RecipientEmailAddress="recipient@example.org",DeliveryAction="Delivered",DeliveryLocation="Inbox",Timestamp=now.AddMinutes(-5)});
        var record=EmailMessages.Read(mail);var message=EmailMessages.Group([mail]).Single();
        foreach(var field in new[]{EmailSearchField.SenderDomain,EmailSearchField.RecipientDomain,EmailSearchField.SenderOrRecipientDomain}) {
            check(InvestigationSearch.ValidationError("@EXAMPLE.ORG",InvestigationKind.Email,field) is null&&
                InvestigationSearch.ValidationError("https://example.org/",InvestigationKind.Email,field) is not null&&
                InvestigationSearch.ValidationError("*.example.org",InvestigationKind.Email,field) is not null&&
                InvestigationSearch.ValidationError("x@example.org",InvestigationKind.Email,field) is not null,
                field+" validates a domain rather than URLs, wildcards or email addresses");
            check(InvestigationSearch.ProviderQuery("@example.org",InvestigationKind.Email,field)=="example",field+" uses a non-empty plain domain search token for Adlumin");
        }
        check(EmailMessages.Matches(record,"@EXAMPLE.NET",EmailSearchField.SenderDomain)&&!EmailMessages.Matches(record,"example.org",EmailSearchField.SenderDomain)&&
            EmailMessages.Matches(record,"example.org",EmailSearchField.RecipientDomain)&&EmailMessages.Matches(record,"example.net",EmailSearchField.SenderOrRecipientDomain),"domain search distinguishes sender and recipient addresses case-insensitively");
        check(!EmailMessages.Matches(record with{Senders=["sender@notexample.net","sender@sub.example.net"]},"example.net",EmailSearchField.SenderDomain)&&
            !EmailMessages.Matches(record with{IsMailAccess=true},"example.net",EmailSearchField.SenderDomain),"exact domain search excludes lookalike/subdomains and mail access records");
        var config=Config();
        using var hunting=new Http(new{access_token="synthetic"},new{results=new[]{new{Timestamp=now.AddMinutes(-5),Subject="Trace",SenderFromAddress="sender@example.net",RecipientEmailAddress="recipient@example.org",InternetMessageId="<trace@example.net>"}}});
        var graph=new GraphEmailSummaryService(hunting,new(config),new(false));var found=await graph.SearchAsync("example.net",EmailSearchField.SenderDomain,start,now,default);
        using var query=JsonDocument.Parse(hunting.Calls[1].Body);
        check(found.Events.Count==1&&query.RootElement.GetProperty("Query").GetString()!.Contains("SenderFromAddress endswith \"@example.net\""),"Defender domain queries match address-domain boundaries and returned rows are rechecked locally");
        var summary=EmailSummaryBuilder.Build([mail,Event(new{Operation="TIUrlClickData",DeliveryAction="Delivered",URL="https://example.net",UserId="recipient@example.org"})]);
        check(summary.Flow.Length==1&&summary.Flow[0].Action=="Delivered"&&summary.Flow[0].Location=="Inbox", "mailflow observations retain delivery location without turning Safe Links clicks into delivery steps");
        object Row(string messageId="<trace@example.net>")=>new{id,recipientAddress="recipient@example.org",senderAddress="sender@example.net",messageId,receivedDateTime=now.AddMinutes(-5),status="delivered",size=1234,fromIP="192.0.2.1"};
        using var trace=new Http(new{access_token="synthetic"},new{value=new[]{Row(),Row("<other@example.net>")}});
        var result=await Service(trace,config).LoadAsync(message,start,now,default);
        check(result.Rows.Length==1&&result.Warnings.Length==1&&Uri.UnescapeDataString(trace.Calls[1].Url).Contains("messageId eq '<trace@example.net>'")&&result.Rows[0].Size==1234,"Exchange trace queries exact message/time bounds and excludes unrelated rows while retaining diagnostics");
        using var details=new Http(new{access_token="synthetic"},new{value=new[]{new{id,messageId="<trace@example.net>",dateTime=now.AddMinutes(-4),@event="Deliver",action="",description="Delivered",data="<root>inert</root>"}}});
        var steps=await Service(details,config).DetailsAsync(message,result.Rows[0],default);
        check(steps.Single().Event=="Deliver"&&steps[0].Data=="<root>inert</root>"&&Uri.UnescapeDataString(details.Calls[1].Url).Contains("getDetailsByRecipient(recipientAddress='recipient@example.org')"),"trace details are recipient-specific and retain provider diagnostic text");
        using var badDetail=new Http(new{access_token="synthetic"},new{value=new[]{new{messageId="<other@example.net>"}}});
        check(await Denied(()=>Service(badDetail,config).DetailsAsync(message,result.Rows[0],default)),"trace details from another Message-ID are rejected");
        using var invalid=new Http();
        check(await Denied(()=>Service(invalid,config).LoadAsync(message,now.AddDays(-91),now.AddDays(-90),default))&&
            await Denied(()=>Service(invalid,config).LoadAsync(message,now.AddDays(-11),now,default))&&
            await Denied(()=>Service(invalid,config).LoadAsync(message with{InternetIds=[]},start,now,default))&&invalid.Calls.Count==0,"trace range and message identity validation happens before any provider request");
        check(!EmailTraceService.TrustedPage("https://attacker.invalid/")&&!EmailTraceService.TrustedPage("https://graph.microsoft.com/v1.0/users")&&
            EmailTraceService.TrustedPage(EmailTraceService.Endpoint+"?$skiptoken=opaque"),"trace continuation is restricted to the exact Graph trace collection");
        using var partial=new Http(new{access_token="synthetic"},new Dictionary<string,object>{["value"]=new[]{Row()},["@odata.nextLink"]="https://attacker.invalid/"});
        var retained=await Service(partial,config).LoadAsync(message,start,now,default);
        check(retained.Rows.Length==1&&retained.Warnings.Length==1&&partial.Calls.Count==2,"a failed continuation preserves labeled partial trace records without sending credentials elsewhere");
        config["MicrosoftGraph:MessageTraceEnabled"]="false";
        check(await Denied(()=>Service(invalid,config).LoadAsync(message,start,now,default))&&invalid.Calls.Count==0,"disabled Exchange trace does not contact the provider");
    }
    public static async Task Routes(HttpClient web,InvestigationCache cache,ClaimsPrincipal owner,string cookie,string csrf,Action<bool,string> check)
    {
        var now=DateTimeOffset.UtcNow;var item=Event(new{Subject="Trace route",InternetMessageId="<route@example.net>",RecipientEmailAddress="recipient@example.org"});
        var message=EmailMessages.Group([item]).Single();var saved=cache.Save(owner,new(){Kind=InvestigationKind.Email},new("Trace",now.AddHours(-1),now,false,[item],[],1))!;
        var row=new EmailTraceRow(Guid.NewGuid().ToString("D"),"recipient@example.org","sender@example.net","delivered",now,null,null,null);
        cache.SaveEmailTrace(owner,saved.Id,message.Key,new([row],[],now));
        async Task<HttpResponseMessage> Post(string investigation,bool token=true,bool details=false) {
            var fields=new Dictionary<string,string>{["Investigation"]=investigation,["Message"]=message.Key};if(token)fields["__RequestVerificationToken"]=csrf;
            if(details){fields["TraceId"]=Guid.NewGuid().ToString("D");fields["Recipient"]="forged@example.org";}
            using var request=new HttpRequestMessage(HttpMethod.Post,"/EmailTrace"){Content=new FormUrlEncodedContent(fields)};request.Headers.Add("Cookie",cookie);return await web.SendAsync(request);
        }
        var cached=await Post(saved.Id);check(cached.StatusCode==HttpStatusCode.OK&&cached.Headers.CacheControl?.NoStore==true&&(await cached.Content.ReadAsStringAsync()).Contains(row.Id),"trace endpoint returns an owner-bound cached trace without another provider request");
        check((await Post(saved.Id,false)).StatusCode==HttpStatusCode.BadRequest&&(await Post(Guid.NewGuid().ToString("N"))).StatusCode==HttpStatusCode.NotFound&&
            (await Post(saved.Id,details:true)).StatusCode==HttpStatusCode.NotFound,"trace endpoint rejects missing CSRF, unknown investigations and forged recipient/detail targets");
        var other=new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid","other-trace-owner")],"test"));
        var otherSaved=cache.Save(other,saved.Query,saved.Result)!;cache.SaveEmailTrace(other,otherSaved.Id,message.Key,new([row],[],now));
        check((await Post(otherSaved.Id)).StatusCode==HttpStatusCode.NotFound,"message traces are not shared across investigator cache owners");
    }
}
