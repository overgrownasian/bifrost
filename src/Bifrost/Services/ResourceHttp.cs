using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using static Bifrost.Services.RemediationHttp;

namespace Bifrost.Services;

// No redirects, automatic mutation retries, provider error bodies or credentials in the audit.
public sealed class ResourceHttp(IHttpClientFactory clients, GraphConnection graph, IConfiguration config)
{
    public static string Esc(string value) => Uri.EscapeDataString(value);
    public static JsonElement[] Items(JsonElement json,string name) => EventNormalizer.Field(json,name) is {ValueKind:JsonValueKind.Array} array ? array.EnumerateArray().ToArray() : [];
    public async Task<JsonElement> Send(string url,HttpMethod method,string? token,object? body,CancellationToken ct,string? etag=null,bool sentinel=false,string? prefer=null)
    {
        var uri=new Uri(url);
        var trusted=new[]{"graph.microsoft.com","login.microsoftonline.com","oauth2.googleapis.com","www.googleapis.com","admin.googleapis.com","gmail.googleapis.com","api.security.microsoft.com"}.Contains(uri.Host);
        if(sentinel)trusted=Uri.TryCreate(config["Remediation:SentinelOne:Url"],UriKind.Absolute,out var console)&&console.Scheme=="https"&&console.IsDefaultPort&&console.UserInfo.Length==0&&uri.GetLeftPart(UriPartial.Authority)==console.GetLeftPart(UriPartial.Authority)&&uri.AbsolutePath.StartsWith("/web/api/v2.1/",StringComparison.Ordinal);
        if(!trusted||uri.Scheme!="https"||!uri.IsDefaultPort||uri.UserInfo.Length>0||uri.Fragment.Length>0)throw new RemediationException("The response endpoint is invalid.");
        using var client=clients.CreateClient("Remediation");
        using var request=new HttpRequestMessage(method,uri);
        if(token is not null)request.Headers.Authorization=new AuthenticationHeaderValue(sentinel?"ApiToken":"Bearer",token);
        if(uri.Host=="graph.microsoft.com")request.Headers.Add("Prefer","IdType=\"ImmutableId\"");
        if(prefer is not null)request.Headers.Add("Prefer",prefer);
        if(etag is not null)request.Headers.TryAddWithoutValidation("If-Match",etag);
        if(body is HttpContent content)request.Content=content;else if(body is not null)request.Content=JsonContent.Create(body);
        using var response=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
        if(!response.IsSuccessStatusCode&&uri.Host=="oauth2.googleapis.com"&&uri.AbsolutePath=="/token"&&
            response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden &&
            await GoogleAuthorizationError(response,ct) is { } authorizationError)
            throw new RemediationException(authorizationError);
        if(!response.IsSuccessStatusCode)throw new RemediationException(response.StatusCode switch{
            HttpStatusCode.NotFound=>"The exact resource was not found or is no longer accessible.",
            HttpStatusCode.Forbidden=>"The provider denied access. Check the enabled API, application scopes and delegated resource permissions.",
            HttpStatusCode.Unauthorized=>"The provider rejected the connection credentials.",
            HttpStatusCode.PreconditionFailed=>"The resource changed after review. Refresh its status and prepare a new response.",
            HttpStatusCode.TooManyRequests=>"The provider rate limited this request. It was not retried.",
            HttpStatusCode.BadRequest=>"The provider rejected the request. Check resource eligibility, configured scopes and provider policies.",
            _=>"The provider could not confirm completion. Check current state before retrying."
        },(int)response.StatusCode>=500,response.StatusCode==HttpStatusCode.NotFound?"NotFound":"Error");
        await using var stream=await response.Content.ReadAsStreamAsync(ct);using var buffer=new MemoryStream();
        var bytes=new byte[8192];int count;while((count=await stream.ReadAsync(bytes,ct))>0){if(buffer.Length+count>4*1024*1024)throw new RemediationException("The provider response exceeded the safe lookup limit.",method!=HttpMethod.Get);buffer.Write(bytes,0,count);}
        if(buffer.Length==0)return default;using var json=JsonDocument.Parse(buffer.ToArray());return json.RootElement.Clone();
    }
    private static async Task<string?> GoogleAuthorizationError(HttpResponseMessage response,CancellationToken ct)
    {
        if(response.Content.Headers.ContentLength>8192)return null;
        await using var stream=await response.Content.ReadAsStreamAsync(ct);
        var buffer=new byte[8193];var length=await stream.ReadAtLeastAsync(buffer,buffer.Length,throwOnEndOfStream:false,cancellationToken:ct);
        if(length==buffer.Length)return null;
        try
        {
            using var error=JsonDocument.Parse(buffer.AsMemory(0,length));
            // Classify Google's OAuth error code; provider descriptions can contain credentials or assertions.
            return Text(error.RootElement,"error") switch {
                "unauthorized_client" or "access_denied"=>"Google domain-wide delegation has not authorized this service account for the requested scope. Authorize the key's numeric client ID in Google Admin; recent changes can take up to 24 hours to propagate.",
                "invalid_scope"=>"Google rejected the requested scope. Verify the exact scope in domain-wide delegation.",
                "invalid_grant"=>"Google rejected the service-account assertion. Verify the delegated user's primary email, the active service-account key and the server clock.",
                "invalid_client" or "deleted_client" or "disabled_client"=>"Google rejected the service-account client. Verify that the service account and its key are active and belong together.",
                "admin_policy_enforced"=>"Google Workspace policy blocked authorization. Review API access controls with your Workspace administrator.",
                _=>null
            };
        }
        catch(JsonException){return null;}
    }
    public Task<JsonElement> Get(string url,string token,CancellationToken ct,string? prefer=null)=>Send(url,HttpMethod.Get,token,null,ct,prefer:prefer);
    public async Task<string> MicrosoftToken(CancellationToken ct,bool defender=false)
    {
        if(!graph.IsConfigured)throw new RemediationException("Configure the Microsoft Graph application connection in Settings.");
        return Token(await Send($"https://login.microsoftonline.com/{Guid.Parse(graph.TenantId!):D}/oauth2/v2.0/token",HttpMethod.Post,null,
            new FormUrlEncodedContent(new Dictionary<string,string>{["client_id"]=graph.ClientId!,["client_secret"]=graph.ClientSecret!,["grant_type"]="client_credentials",["scope"]=defender?"https://api.security.microsoft.com/.default":"https://graph.microsoft.com/.default"}),ct));
    }
    public bool GoogleDomain(string email,string section="Remediation:Google")=>RemediationRules.Email(email)&&!email.EndsWith(".gserviceaccount.com",StringComparison.OrdinalIgnoreCase)&&
        (config.GetSection(section=="GoogleDrive"?"GoogleDrive:OwnerDomains":section+":Domains").Get<string[]>()??(section=="GoogleDrive"&&config["GoogleDrive:DelegatedUser"]?.Split('@') is {Length:2} parts?[parts[1]]:[])).Contains(email.Split('@')[1],StringComparer.OrdinalIgnoreCase);
    public async Task<string> GoogleToken(string section,string subject,string scope,CancellationToken ct)
    {
        if(!GoogleDomain(subject,section)||!GoogleServiceCredential.Configured(config,section))throw new RemediationException("Configure a Google service-account key, delegated primary user and allowed Workspace domains in Settings.");
        using var key=JsonDocument.Parse(await GoogleServiceCredential.Read(config,section,ct));
        string Encode(byte[] bytes)=>Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_');
        var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var input=Encode(JsonSerializer.SerializeToUtf8Bytes(new{alg="RS256",typ="JWT"}))+"."+Encode(JsonSerializer.SerializeToUtf8Bytes(new{iss=Text(key.RootElement,"client_email"),sub=subject,scope,aud="https://oauth2.googleapis.com/token",iat=now,exp=now+300}));
        using var rsa=RSA.Create();rsa.ImportFromPem(Text(key.RootElement,"private_key")??throw new RemediationException("The Google credential is incomplete."));
        var assertion=input+"."+Encode(rsa.SignData(Encoding.UTF8.GetBytes(input),HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1));
        try
        {
            return Token(await Send("https://oauth2.googleapis.com/token",HttpMethod.Post,null,new FormUrlEncodedContent(new Dictionary<string,string>{["grant_type"]="urn:ietf:params:oauth:grant-type:jwt-bearer",["assertion"]=assertion}),ct));
        }
        catch(RemediationException error)
        {
            var connection=section=="GoogleDrive"?"Data connections → Google Drive":"Response & remediation → Google Workspace";
            throw new RemediationException(error.Message+" Requested scope: "+scope+". Connection: Settings → "+connection+".",error.Uncertain,error.Category);
        }
    }
    public async Task<JsonElement> GoogleUser(string email,CancellationToken ct)
    {
        if(!GoogleDomain(email))throw new RemediationException("This account is outside the configured Workspace domains.");
        var token=await GoogleToken("Remediation:Google",config["Remediation:Google:DelegatedAdmin"]??"","https://www.googleapis.com/auth/admin.directory.user.readonly",ct);
        var user=await Get("https://admin.googleapis.com/admin/directory/v1/users/"+Esc(email)+"?fields=id,primaryEmail,customerId,suspended",token,ct);
        if(!string.Equals(Text(user,"primaryEmail"),email,StringComparison.OrdinalIgnoreCase)||Text(user,"customerId") is not {Length:>0}||Flag(user,"suspended")!=false)throw new RemediationException("Google did not verify an active primary Workspace account.");
        return user;
    }
    public static void ProtectAccount(ClaimsPrincipal actor,IConfiguration config,string email,string? id=null)
    {
        var self=actor.Claims.Where(c=>c.Type is "preferred_username" or "email" or "upn" or "oid" or ClaimTypes.Email or ClaimTypes.Upn or "http://schemas.microsoft.com/identity/claims/objectidentifier").Select(c=>c.Value);
        if(self.Concat(config.GetSection("Remediation:ProtectedAccounts").Get<string[]>()??[]).Any(value=>value.Equals(email,StringComparison.OrdinalIgnoreCase)||id is not null&&value.Equals(id,StringComparison.OrdinalIgnoreCase)))throw new RemediationException("This mailbox belongs to the current remediator or a protected account.");
    }
    public static ResourceResponseResult Result(ResourceOperation operation,string outcome,string message,string? providerOperation=null)=>new(operation.Id,operation.Target.Provider,operation.Target.Name,operation.Action,outcome,message,providerOperation);
}
