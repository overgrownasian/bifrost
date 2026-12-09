using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Configuration;

internal static class EmailHeaderChecks
{
    private sealed class Http(params object[] replies) : HttpMessageHandler, IHttpClientFactory
    {
        private readonly Queue<object> queue = new(replies);
        public readonly List<(HttpMethod Method, string Url)> Calls = [];
        public readonly List<string> Preferences = [];
        public HttpClient CreateClient(string name) => new(this, false);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls.Add((request.Method, request.RequestUri!.AbsoluteUri));
            Preferences.Add(request.Headers.TryGetValues("Prefer", out var values) ? string.Join(",", values) : "");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(queue.Dequeue())) });
        }
    }
    private static IConfiguration Config() => new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> {
        ["AzureAd:TenantId"]="11111111-1111-1111-1111-111111111111", ["AzureAd:ClientId"]="22222222-2222-2222-2222-222222222222", ["AzureAd:ClientSecret"]="synthetic"
    }).Build();
    private static EmailHeadersService Service(Http http, IConfiguration config) => new(new(http, new(config), config), new(config), config);
    private static JsonElement Json(object value) => JsonSerializer.SerializeToElement(value);
    private static object Pair(string name, string value) => new { name, value };
    private static SecurityEvent Event() => EventNormalizer.Normalize(Json(new { Operation="TIMailData", InternetMessageId="<one@example.net>", Subject="Synthetic headers", Recipients=new[]{"alex@example.org"}, RawHeaders="Received: from first\r\nReceived: from second\r\nSubject: <script>not HTML</script>\r\n\r\nPRIVATE BODY" }), "endpoint_data", new());
    private static async Task<bool> Denied(Func<Task> action) { try { await action(); return false; } catch (RemediationException) { return true; } }
    public static async Task Run(Action<bool,string> check)
    {
        var raw = "Received: one\r\nReceived: two\r\n\tfolded\r\nSubject: </textarea><script>literal</script>";
        check(EmailHeadersService.FromEvidence(Json(new { RawHeaders=raw+"\r\n\r\nPRIVATE BODY" })) == raw,
            "recorded headers preserve order/folding and stop before the MIME body");
        check(EmailHeadersService.FromEvidence(Json(new { headers=raw })) is null && EmailHeadersService.FromEvidence(Json(new { RawHeaders=new string('x', EmailHeadersService.MaximumCharacters+1) })) is null,
            "generic HTTP headers and oversized raw header fields are excluded");
        check(EmailHeadersService.FromPairs(Json(new[]{Pair("Received"," one\r\n\tfolded"),Pair("Received","two"),Pair("X-Empty","")})) == "Received:  one\r\n\tfolded\r\nReceived: two\r\nX-Empty: \r\n",
            "provider header pairs preserve duplicates, whitespace, folding and empty values");
        check(EmailHeadersService.FromPairs(Json(new[]{Pair("bad\r\nname","value")})) is null &&
            EmailHeadersService.FromPairs(Json(new[]{Pair("Subject",new string('x',EmailHeadersService.MaximumCharacters))})) is null,
            "malformed and oversized provider headers fail without truncating evidence");
        var evidence=Event(); var message=EmailMessages.Group([evidence]).Single(); var summary=EmailSummaryBuilder.Build([evidence,evidence]);
        check(summary.Headers.Length==1 && !summary.Headers[0].Text.Contains("PRIVATE BODY"), "summary keeps recorded mail headers without duplicate raw blocks or bodies");
        var config=Config();
        using var http=new Http(new {access_token="synthetic"}, new {value=new[]{new{id="copy-one",internetMessageId="<one@example.net>"}}},
            new{id="copy-one",internetMessageId="<one@example.net>",internetMessageHeaders=new[]{Pair("Received","one"),Pair("Received","two"),Pair("Subject","</textarea><script>literal</script>")}});
        var service=Service(http,config);
        check(await Denied(()=>service.LoadAsync(message,summary,"outsider@example.org","microsoft",default)) &&
            await Denied(()=>service.LoadAsync(message with{InternetIds=[]},summary,"alex@example.org","microsoft",default)) &&
            await Denied(()=>service.LoadAsync(message,summary,"alex@example.org","forged-provider",default)) && http.Calls.Count==0,
            "header lookup rejects unrecorded mailboxes, missing message IDs and forged providers before requesting tokens");
        var loaded=await service.LoadAsync(message,summary,"alex@example.org","microsoft",default);
        check(loaded.Single().Source.Contains("alex@example.org") && loaded[0].Text.Contains("<script>literal</script>") && http.Calls.Count==3 &&
            http.Calls.Skip(1).All(call=>call.Method==HttpMethod.Get && !call.Url.Contains("$value")) &&
            Uri.UnescapeDataString(http.Calls[1].Url).Contains("internetMessageId eq '<one@example.net>'") && http.Calls[2].Url.Contains("internetMessageHeaders"),
            "Microsoft lookup uses an exact message ID and metadata-only GETs, retaining literal header text and provenance");
        using var mismatched=new Http(new{access_token="synthetic"},new{value=new[]{new{id="copy"}}},new{id="copy",internetMessageId="<different@example.net>",internetMessageHeaders=new[]{Pair("Subject","wrong")}});
        check(await Denied(()=>Service(mismatched,config).LoadAsync(message,summary,"alex@example.org","microsoft",default)),"returned Microsoft headers cannot be attached to a different Message-ID");
        using var paged=new Http(new{access_token="synthetic"},Json(new Dictionary<string,object>{["value"]=Array.Empty<object>(),["@odata.nextLink"]="https://attacker.invalid/"}));
        check(await Denied(()=>Service(paged,config).LoadAsync(message,summary,"alex@example.org","microsoft",default))&&paged.Calls.Count==2,"bounded header lookup never follows provider pagination links");
        using var missing=new Http(new{access_token="synthetic"},new{value=Array.Empty<object>()});
        check(await Denied(()=>Service(missing,config).LoadAsync(message,summary,"alex@example.org","microsoft",default)),"absent mailbox copy is an unavailable result, not fabricated headers");
        config["MicrosoftGraph:Enabled"]="false";
        using var disabled=new Http();check(!Service(disabled,config).MicrosoftAvailable&&await Denied(()=>Service(disabled,config).LoadAsync(message,summary,"alex@example.org","microsoft",default))&&disabled.Calls.Count==0,"disabled Graph connection makes no header requests");
        using var rsa=RSA.Create(2048);
        config["Remediation:Google:ServiceAccountJson"]=JsonSerializer.Serialize(new{client_email="test@example.iam.gserviceaccount.com",private_key=rsa.ExportPkcs8PrivateKeyPem()});
        config["Remediation:Google:Domains:0"]="example.org";
        using var google=new Http(new{access_token="synthetic"},new{messages=new[]{new{id="gmail-copy"}}},new{id="gmail-copy",payload=new{headers=new[]{Pair("Message-ID","<one@example.net>"),Pair("Received","gmail")}}});
        check((await Service(google,config).LoadAsync(message,summary,"alex@example.org","google",default)).Single().Source.StartsWith("Google Gmail") && google.Calls[2].Url.Contains("format=metadata") && !google.Calls[2].Url.Contains("format=raw"),"Gmail lookup verifies Message-ID and requests headers without a message body");
        using var outside=new Http();check(await Denied(()=>Service(outside,config).LoadAsync(message with{Recipients=["alex@outside.org"]},null,"alex@outside.org","google",default))&&outside.Calls.Count==0,"Google header lookup respects configured Workspace domain boundaries");
        var previewFormats=EmailHeadersService.ReadPreview(Json(new{body=new{contentType="html",content="<style>hidden</style><p>Hello &amp; goodbye</p><script>evil()</script><img src='https://tracking.invalid/x'><a href='https://bad.invalid/'>Read this</a>"}}),false);
        var htmlBody=previewFormats.Text;
        check(previewFormats.Html?.Contains("<p>Hello &amp; goodbye</p>")==true,"provider HTML is available separately for the isolated renderer");
        check(htmlBody.Contains("Hello & goodbye")&&htmlBody.Contains("Read this")&&!htmlBody.Contains("evil()")&&!htmlBody.Contains("tracking.invalid")&&!htmlBody.Contains("<p>"),"HTML preview converts to inert readable text without scripts, image URLs or active links");
        string Enc(string value)=>Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(value)).TrimEnd('=').Replace('+','-').Replace('/','_');
        var gmailFormats=EmailHeadersService.ReadPreview(Json(new{payload=new{mimeType="multipart/mixed",headers=new[]{Pair("Subject","Preview")},parts=new object[]{
            new{mimeType="text/plain",body=new{data=Enc("Plain body")}},new{mimeType="text/html",body=new{data=Enc("<p>HTML alternative</p>")}},
            new{mimeType="text/plain",filename="private.txt",body=new{data=Enc("Attachment contents")}}
        }}}),true);
        var gmailBody=gmailFormats.Text;
        check(gmailFormats.Html=="<p>HTML alternative</p>","Gmail HTML alternative is retained without including attachment content");
        check(gmailBody.Contains("Subject: Preview")&&gmailBody.Contains("Plain body")&&!gmailBody.Contains("HTML alternative")&&!gmailBody.Contains("Attachment contents"),"Gmail preview prefers plain text and excludes attachment bodies");
        check(await Denied(()=>Task.FromResult(EmailHeadersService.ReadContent(Json(new{body=new{contentType="text",content=new string('x',1024*1024+1)}}),false))),"oversized message previews report a limit rather than truncating silently");
        config["MicrosoftGraph:Enabled"]="true";
        using var preview=new Http(new{access_token="synthetic"},new{value=new[]{new{id="preview"}}},new{id="preview",internetMessageId="<one@example.net>",body=new{contentType="text",content="Plain preview"}});
        var previewCopy=await Service(preview,config).LoadAsync(message,summary,"alex@example.org","microsoft",default,true);
        check(previewCopy.Single().Text.Contains("Plain preview")&&previewCopy[0].Html is null&&preview.Calls.Skip(1).All(call=>call.Method==HttpMethod.Get)&&preview.Calls.Last().Url.Contains(",body,")&&preview.Preferences.Last().Contains("outlook.body-content-type=\"html\""),"content retrieval asks for provider HTML while supporting a text-only mailbox copy");
    }

    public static async Task Routes(HttpClient web, InvestigationCache cache, ClaimsPrincipal owner, string networkVersion, string cookie, string csrf, Action<bool,string> check)
    {
        var evidence=Event();var message=EmailMessages.Group([evidence]).Single();var now=DateTimeOffset.UtcNow;
        var result=new InvestigationResult("Synthetic headers",now.AddHours(-1),now,false,[evidence],[],1){NetworkPolicyVersion=networkVersion};
        var saved=cache.Save(owner,new(){Kind=InvestigationKind.Email},result)!;
        async Task<HttpResponseMessage> Post(string investigation,string key,bool token=true,string? mailbox=null)
        {
            var fields=new Dictionary<string,string>{["Investigation"]=investigation,["Message"]=key};
            if(token)fields["__RequestVerificationToken"]=csrf;
            if(mailbox is not null){fields["Mailbox"]=mailbox;fields["Provider"]="microsoft";}
            using var request=new HttpRequestMessage(HttpMethod.Post,"/EmailHeaders"){Content=new FormUrlEncodedContent(fields)};
            request.Headers.Add("Cookie",cookie);return await web.SendAsync(request);
        }
        var response=await Post(saved.Id,message.Key);var body=await response.Content.ReadAsStringAsync();
        using var json=JsonDocument.Parse(body);
        check(response.StatusCode==HttpStatusCode.OK && response.Headers.CacheControl?.NoStore==true && json.RootElement.GetProperty("copies")[0].GetProperty("text").GetString()!.Contains("<script>") && !body.Contains("PRIVATE BODY"),"authenticated header endpoint returns only the selected message's text with no-store caching");
        check((await Post(saved.Id,message.Key,false)).StatusCode==HttpStatusCode.BadRequest &&
            (await Post(saved.Id,new string('A',64))).StatusCode==HttpStatusCode.NotFound,"headers endpoint enforces CSRF and rejects an unknown message key");
        var other=new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid","other-header-owner")],"test"));
        var otherSaved=cache.Save(other,new(){Kind=InvestigationKind.Email},result)!;
        check((await Post(otherSaved.Id,message.Key)).StatusCode==HttpStatusCode.NotFound &&
            (await Post(Guid.NewGuid().ToString("N"),message.Key)).StatusCode==HttpStatusCode.NotFound,"headers cannot be read from another investigator's cache or expired evidence");
        check((await Post(saved.Id,message.Key,mailbox:"forged@example.org")).StatusCode==HttpStatusCode.BadRequest,"headers endpoint rejects an arbitrary mailbox before provider access");
        using var page=new HttpRequestMessage(HttpMethod.Get,"/investigate/email?investigation="+saved.Id+"&message="+message.Key);page.Headers.Add("Cookie",cookie);
        var html=await(await web.SendAsync(page)).Content.ReadAsStringAsync();
        check(html.Contains("id=\"open-email-headers\"")&&html.Contains("id=\"email-headers-dialog\"")&&html.Contains("/js/email-headers.js")&&html.Contains("action=\"/EmailHeaders\""),"selected email renders the header link, accessible modal and protected lookup form");
        check(html.Contains("role=\"tablist\"")&&html.Contains("Parsed Headers")&&html.Contains("sandbox=\"allow-scripts\"")&&!html.Contains("analyze-email-headers")&&!html.Contains("allow-same-origin"),"header modal provides tabs and a sandboxed HTML frame without an external analyzer");
        using var shellRequest=new HttpRequestMessage(HttpMethod.Get,"/EmailPreview");shellRequest.Headers.Add("Cookie",cookie);
        var shell=await web.SendAsync(shellRequest);var policy=string.Join(";",shell.Headers.GetValues("Content-Security-Policy"));
        check(shell.StatusCode==HttpStatusCode.OK&&policy.Contains("default-src 'none'")&&policy.Contains("sandbox allow-scripts")&&policy.Contains("frame-ancestors 'self'")&&policy.Contains("img-src 'none'")&&policy.Contains("form-action 'none'")&&!policy.Contains("allow-same-origin"),"HTML renderer has its own isolated, no-network content policy");
    }
}
