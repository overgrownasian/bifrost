using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

internal static class SettingsChecks
{
    private static ClaimsPrincipal User(bool admin=true)=>new(new ClaimsIdentity(new[]{new Claim("roles","Bifrost.Investigator"),new Claim("preferred_username","admin@example.org"),new Claim("oid","admin-id")}.Concat(admin?[new Claim("roles",SettingsCatalog.AdminRole)]:[]),"test","preferred_username","roles"));
    private static ConfigurationManager Config()
    {
        var c=new ConfigurationManager();c.AddInMemoryCollection(new Dictionary<string,string?>{
            ["Authentication:Provider"]="Entra",["AzureAd:Instance"]="https://login.microsoftonline.com/",
            ["AzureAd:TenantId"]="11111111-1111-1111-1111-111111111111",["AzureAd:ClientId"]="22222222-2222-2222-2222-222222222222",["AzureAd:ClientSecret"]="synthetic-settings-secret",
            ["Adlumin:Endpoints:0"]="detections",["Adlumin:MaxPagesPerEndpoint"]="10",["Adlumin:PaginationMode"]="Scroll",
            ["GoogleAuthentication:Investigators:0"]="first@example.org",["GoogleAuthentication:Investigators:1"]="second@example.org",
            ["GoogleAuthentication:AllowedDomains:0"]="example.org",["Organization:DefaultDomain"]="example.org"
        });return c;
    }
    private static bool Reject(Action action){try{action();return false;}catch(SettingsException){return true;}}
    public static async Task Run(Action<bool,string> check)
    {
        var folder=Path.Combine(Path.GetTempPath(),"bifrost-settings-check-"+Guid.NewGuid().ToString("N"));var protection=new EphemeralDataProtectionProvider();var store=new SecureSettings(folder,protection);var config=Config();store.Initialize(config);var admin=User();var mode=new AccessMode(false);
        check(store.Configuration().Values["AzureAd:ClientSecret"]=="synthetic-settings-secret"&&store.ActiveRevision==1,"legacy configuration imports into the encrypted store once");
        check(!Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(folder,"settings.db"))).Contains("synthetic-settings-secret"),"raw settings database does not contain plaintext credentials");
        check(new SecureSettings(folder,protection).Configuration().Values["AzureAd:ClientSecret"]=="synthetic-settings-secret","matching protection keys can reopen stored credentials");
        check(Reject(()=>new SecureSettings(folder,new EphemeralDataProtectionProvider()).Read("configuration")),"missing protection keys fail closed without falling back to legacy secrets");
        check(Reject(()=>store.SaveSection(User(false),mode,config,"organization",1,new(){["Organization:Name"]="Injected"}))&&Reject(()=>store.SaveSection(admin,new(true),config,"organization",1,new(){["Organization:Name"]="Injected"})),"investigators and local demo cannot change settings");
        check(Reject(()=>store.SaveSection(admin,mode,config,"organization",1,new(){["AzureAd:ClientSecret"]="Injected"})),"cross-section or unknown keys cannot be mass-assigned");
        check(Reject(()=>store.SaveSection(admin,mode,config,"organization",1,new(){["Organization:DefaultDomain"]="https://example.org"})),"invalid domain values are rejected before persistence");
        store.SaveSection(admin,mode,config,"organization",1,new(){["Organization:Name"]="Example district"});
        check(string.IsNullOrEmpty(config["Organization:Name"]) && store.Configuration().Values["Organization:Name"]=="Example district","saved connection configuration stays staged until restart");
        check(Reject(()=>store.SaveSection(admin,mode,config,"organization",1,new(){["Organization:Name"]="Stale"})),"stale settings forms cannot overwrite another administrator's changes");
        var revision=store.Configuration().Revision;
        store.SaveSection(admin,mode,config,"access",revision,new(){["GoogleAuthentication:Investigators"]="first@example.org"});
        var restarted=Config();restarted["Organization:Name"]="Legacy ignored";store.Initialize(restarted);
        check(restarted["Organization:Name"]=="Example district"&&restarted.GetSection("GoogleAuthentication:Investigators").Get<string[]>()!.SequenceEqual(new[]{"first@example.org"}),"restart uses database values and removes legacy array tails");
        revision=store.Configuration().Revision;store.SaveSection(admin,mode,restarted,"intelligence",revision,new(){["IpInfo:ApiKey"]="temporary-secret-to-clear"});
        revision=store.Configuration().Revision;store.SaveSection(admin,mode,restarted,"intelligence",revision,new(){["IpInfo:ApiKey"]=""});
        var afterClear=Config();afterClear["IpInfo:ApiKey"]="old-secret-must-not-return";store.Initialize(afterClear);
        check(afterClear["IpInfo:ApiKey"]=="","clearing a credential cannot resurrect a legacy environment secret");
        check(store.History().All(h=>!JsonSerializer.Serialize(h).Contains("synthetic-settings-secret")&&!JsonSerializer.Serialize(h).Contains("temporary-secret-to-clear")),"settings history records field names without credential values");
        revision=store.Configuration().Revision;check(Reject(()=>store.SaveSection(admin,mode,config,"connections",revision,new(){["MicrosoftGraph:ClientId"]="33333333-3333-3333-3333-333333333333"})),"incomplete Graph credential replacements cannot save");
        check(Reject(()=>GoogleServiceCredential.Validate("{\"private_key\":\"DO-NOT-ECHO\"}")),"malformed uploaded keys are rejected with a sanitized message");
        var recovery=Config();recovery["BIFROST_SETTINGS_RECOVERY"]="true";recovery["AzureAd:ClientSecret"]="recovery-value";store.Initialize(recovery);
        check(recovery["AzureAd:ClientSecret"]=="recovery-value"&&store.Configuration().Values["AzureAd:ClientSecret"]=="synthetic-settings-secret","operator-controlled sign-in recovery does not overwrite encrypted settings");
        var legacyNetworks=Path.Combine(folder,"legacy-networks.json");await File.WriteAllTextAsync(legacyNetworks,"[\"10.0.0.0/8\"]");
        var networks=new AuthenticationNetworks(store,legacyNetworks,[]);await networks.SaveAsync([new("10.0.0.0/8","Office",true)],networks.Current.Version,default,"Test admin");
        check(new AuthenticationNetworks(store,legacyNetworks,[]).Current.Networks.Single().Label=="Office"&&File.ReadAllText(legacyNetworks)=="[\"10.0.0.0/8\"]","network preferences migrate and save in the database without rewriting the old file");
        var feeds=new IpFeedSettings(store,Path.Combine(folder,"no-feeds.json"));await feeds.SetEnabledAsync("spamhaus-v4",false,default,"Test admin");
        check(!new IpFeedSettings(store,Path.Combine(folder,"no-feeds.json")).Enabled("spamhaus-v4"),"individual feed preferences survive reopening the encrypted database");
        var env=Path.Combine(folder,".env");await File.WriteAllTextAsync(env,"ENTRA_APP_SECRET=synthetic-settings-secret\nUNRELATED_SETTING=preserve\n");
        var migration=new SettingsMigration(store,env,null);
        check(migration.Remaining()==1&&Reject(()=>migration.Clean(User(false),mode,config)),"legacy cleanup requires administrator access");
        check(migration.Clean(admin,mode,config)==1&&File.ReadAllText(env).Contains("UNRELATED_SETTING=preserve")&&!File.ReadAllText(env).Contains("ENTRA_APP_SECRET"),"cleanup removes only verified migrated settings and preserves unrelated environment entries");
        check(!Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(folder,"settings.db"))).Contains("ENTRA_APP_SECRET=synthetic-settings-secret"),"legacy backups are encrypted rather than copied to plaintext backup files");
        await File.WriteAllTextAsync(env,"ENTRA_APP_SECRET=new-unimported-value\n");
        check(Reject(()=>migration.Clean(admin,mode,config))&&File.ReadAllText(env).Contains("new-unimported-value"),"cleanup cannot discard a legacy credential changed since migration");
        var serverFile=Path.Combine(folder,"iis.settings.json");
        await File.WriteAllTextAsync(serverFile,"""{"AzureAd":{"ClientSecret":"synthetic-settings-secret"},"Authentication":{"Provider":"Entra","AllowLocalDemo":false},"Storage":{"DataDirectory":"D:\\Bifrost\\data"},"BifrostInstaller":{"Version":1}}""");
        var serverMigration=new SettingsMigration(store,null,serverFile);
        check(serverMigration.Remaining()==2&&serverMigration.Clean(admin,mode,config)==2,"IIS cleanup removes verified managed settings from nested JSON");
        using(var cleaned=JsonDocument.Parse(File.ReadAllText(serverFile)))
            check(!cleaned.RootElement.GetProperty("AzureAd").TryGetProperty("ClientSecret",out _)&&
                !cleaned.RootElement.GetProperty("Authentication").GetProperty("AllowLocalDemo").GetBoolean()&&
                cleaned.RootElement.GetProperty("Storage").GetProperty("DataDirectory").GetString()==@"D:\Bifrost\data"&&
                cleaned.RootElement.GetProperty("BifrostInstaller").GetProperty("Version").GetInt32()==1,
                "IIS cleanup preserves storage, local-demo restrictions and installer metadata");
        var covered=SettingsCatalog.Fields.Select(f=>f.Key).Concat(["GoogleDrive:ServiceAccountPath","Remediation:Google:ServiceAccountPath"]).ToHashSet();
        check(LocalEnvironment.ManagedKeys.Values.All(covered.Contains),"every supported environment alias has a settings field or credential import path");
        if(OperatingSystem.IsWindows())
        {
            var protectedFolder=Path.Combine(folder,"windows-protected");var windows=SecureSettings.OpenForServer(protectedFolder);windows.Initialize(Config());
            check(SecureSettings.OpenForServer(protectedFolder).Configuration().Values["AzureAd:ClientSecret"]=="synthetic-settings-secret"&&
                Directory.GetFiles(Path.Combine(protectedFolder,"keys"),"*.xml").All(p=>File.ReadAllText(p).Contains("encryptedSecret")),
                "Windows startup persists a DPAPI-encrypted key ring and can decrypt settings after reopening");
        }
        Directory.Delete(folder,true);
    }
    public static async Task Routes(HttpClient web,IServiceProvider services,ClaimsPrincipal user,Func<string> cookie,Action<bool,string> check)
    {
        var identity=(ClaimsIdentity)user.Identity!;var adminClaims=identity.FindAll("roles").Where(c=>c.Value==SettingsCatalog.AdminRole).ToArray();foreach(var c in adminClaims)identity.RemoveClaim(c);
        async Task<HttpResponseMessage> Get(string path){using var req=new HttpRequestMessage(HttpMethod.Get,path);req.Headers.Add("Cookie",cookie());return await web.SendAsync(req);}
        check((await Get("/Settings")).StatusCode==HttpStatusCode.Redirect&&(await Get("/Connections")).StatusCode==HttpStatusCode.Redirect,"ordinary investigators cannot read Settings or legacy Connections");
        foreach(var handler in new[]{"Save","Networks","ToggleReputationSource","RefreshReputationSource","CleanMigration","SaveCustomSource","DeleteCustomSource","TestIboss"})
        {
            using var denied=new HttpRequestMessage(HttpMethod.Post,"/Settings?handler="+handler){Content=new FormUrlEncodedContent([])};
            denied.Headers.Add("Cookie",cookie());
            check((await web.SendAsync(denied)).StatusCode==HttpStatusCode.Redirect,"investigators cannot invoke administrator handler "+handler);
        }
        foreach(var c in adminClaims)identity.AddClaim(c);
        var response=await Get("/Settings?section=access");var html=await response.Content.ReadAsStringAsync();
        check(response.StatusCode==HttpStatusCode.OK&&response.Headers.CacheControl?.NoStore==true&&!html.Contains("test-placeholder")&&html.Contains("Stored securely"),"admin Settings renders credential presence without exposing secrets and disables browser caching");
        check(html.Contains("Find a setting")&&html.Contains("Response &amp; remediation")&&html.Contains("Bifrost.Admin"),"Settings supplies organized categories, search and role setup guidance");
        var csrf=System.Text.RegularExpressions.Regex.Match(html,"name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        var connectionHtml = await (await Get("/Settings?section=connections")).Content.ReadAsStringAsync();
        check(connectionHtml.Contains("Iboss:ApiKey") && connectionHtml.Contains("API token") && connectionHtml.Contains("API Username is not used") && connectionHtml.Contains("Test iboss connection") &&
            connectionHtml.Contains("Iboss:SubscriptionKey") && connectionHtml.Contains("Recategorization subscription key"), "admin data connections expose token and encrypted recategorization subscription key separately from the unused API Username");
        using (var testRequest = new HttpRequestMessage(HttpMethod.Post, "/Settings?handler=TestIboss") { Content = new FormUrlEncodedContent([]) })
        {
            testRequest.Headers.Add("Cookie", cookie());
            check((await web.SendAsync(testRequest)).StatusCode == HttpStatusCode.BadRequest, "iboss connection tests require antiforgery protection");
        }
        var store=services.GetRequiredService<SecureSettings>();var revision=store.Configuration().Revision;
        async Task<HttpResponseMessage> Post(bool token,string domain="example.org")
        {
            var values=new Dictionary<string,string>{["Section"]="organization",["SettingsVersion"]=revision.ToString(),["Values[Organization:Name]"]="Synthetic settings check",["Values[Organization:DefaultDomain]"]=domain};
            if(token)values["__RequestVerificationToken"]=WebUtility.HtmlDecode(csrf);
            using var req=new HttpRequestMessage(HttpMethod.Post,"/Settings?handler=Save"){Content=new FormUrlEncodedContent(values)};req.Headers.Add("Cookie",cookie());return await web.SendAsync(req);
        }
        check((await Post(false)).StatusCode==HttpStatusCode.BadRequest,"admin settings writes require antiforgery tokens");
        var bad=await Post(true,"https://invalid.example");check(bad.StatusCode==HttpStatusCode.OK&&store.Configuration().Revision==revision,"invalid settings do not change the encrypted database");
        check((await Post(true)).StatusCode==HttpStatusCode.Redirect&&store.Configuration().Values["Organization:Name"]=="Synthetic settings check","an authorized protected form saves validated settings");
    }
}
