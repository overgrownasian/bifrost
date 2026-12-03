using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

internal static class ServerRestartChecks
{
    // Route checks acknowledge a restart without taking down their shared test application.
    internal sealed class HeldClock : TimeProvider
    {
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) => new HeldTimer();
        private sealed class HeldTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;
            public void Dispose() { }
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
    internal sealed class Lifetime : IHostApplicationLifetime
    {
        public readonly TaskCompletionSource Stopped=new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Calls;
        public CancellationToken ApplicationStarted=>CancellationToken.None;
        public CancellationToken ApplicationStopping=>CancellationToken.None;
        public CancellationToken ApplicationStopped=>CancellationToken.None;
        public void StopApplication(){Calls++;Stopped.TrySetResult();}
    }
    private static ClaimsPrincipal User(bool admin=true)=>new(new ClaimsIdentity(new[]{new Claim("roles","Bifrost.Investigator"),new Claim("oid","synthetic-admin"),new Claim("preferred_username","admin@example.org")}.Concat(admin?[new Claim("roles",SettingsCatalog.AdminRole)]:[]),"test","preferred_username","roles"));
    private static bool Denied(Action action){try{action();return false;}catch(SettingsException){return true;}}
    public static async Task Run(Action<bool,string> check)
    {
        var folder=Path.Combine(Path.GetTempPath(),"bifrost-restart-"+Guid.NewGuid().ToString("N"));
        var config=new ConfigurationManager();config.AddInMemoryCollection(new Dictionary<string,string?>{["Authentication:Provider"]="Entra"});
        var settings=new SecureSettings(folder,new EphemeralDataProtectionProvider());settings.Initialize(config);var lifetime=new Lifetime();
        using var restart=new ServerRestart(lifetime,settings,new(false),config,TimeProvider.System);await restart.StartAsync(default);
        check(Denied(()=>restart.Request(User(false),restart.Instance,1,"RESTART"))&&!restart.Pending,"restart service rejects non-administrators before scheduling");
        check(Denied(()=>restart.Request(User(),"old-instance",1,"RESTART"))&&Denied(()=>restart.Request(User(),restart.Instance,1,"wrong")),"restart rejects stale application instances and missing exact confirmation");
        check(Denied(()=>restart.Request(User(),restart.Instance,0,"RESTART"))&&!restart.Pending,"restart refuses a configuration revision that changed after review");
        var previous=settings.History().Length;restart.Request(User(),restart.Instance,1,"RESTART");
        check(restart.Pending&&!restart.RestartApplication&&lifetime.Calls==0,"restart acknowledges and audits before delayed graceful shutdown");
        check(settings.History().Length==previous+1&&settings.History()[0].Section=="System"&&settings.Configuration().Revision==1,"restart audit records the administrator without modifying settings or their revision");
        check(Denied(()=>restart.Request(User(),restart.Instance,1,"RESTART")),"duplicate restart requests cannot schedule another shutdown");
        await lifetime.Stopped.Task.WaitAsync(TimeSpan.FromSeconds(8));
        check(restart.RestartApplication&&lifetime.Calls==1,"queued restart invokes graceful application shutdown exactly once");
        await restart.StopAsync(default);
        var stoppedLifetime=new Lifetime();using var stopped=new ServerRestart(stoppedLifetime,settings,new(false),config,TimeProvider.System);await stopped.StartAsync(default);
        stopped.Request(User(),stopped.Instance,1,"RESTART");await stopped.StopAsync(default);
        check(!stopped.RestartApplication&&stoppedLifetime.Calls==0,"external shutdown cancels a queued restart instead of restarting against the operator's stop");
        check(stopped.Instance!=restart.Instance,"each application initialization has a new restart health identifier");
    }
    public static async Task Routes(HttpClient web,IServiceProvider services,ClaimsPrincipal user,Func<string> cookie,Action<bool,string> check)
    {
        var restart=services.GetRequiredService<ServerRestart>();var settings=services.GetRequiredService<SecureSettings>();
        var identity=(ClaimsIdentity)user.Identity!;var admin=identity.FindAll(identity.RoleClaimType).Where(c=>c.Value==SettingsCatalog.AdminRole).ToArray();
        async Task<HttpResponseMessage> Post(string? csrf=null,string? instance=null,string confirmation="RESTART",long? revision=null)
        {
            var fields=new Dictionary<string,string>{["Instance"]=instance??restart.Instance,["SettingsVersion"]=(revision??settings.Configuration().Revision).ToString(),["Confirmation"]=confirmation};
            if(csrf is not null)fields["__RequestVerificationToken"]=WebUtility.HtmlDecode(csrf);
            using var req=new HttpRequestMessage(HttpMethod.Post,"/Settings?handler=Restart"){Content=new FormUrlEncodedContent(fields)};req.Headers.Add("Cookie",cookie());return await web.SendAsync(req);
        }
        check((await web.PostAsync("/Settings?handler=Restart",new FormUrlEncodedContent([]))).StatusCode==HttpStatusCode.Redirect,"anonymous callers cannot request an application restart");
        foreach(var claim in admin)identity.RemoveClaim(claim);
        check((await Post()).StatusCode==HttpStatusCode.Redirect&&!restart.Pending,"ordinary investigators cannot reach the restart handler");
        foreach(var claim in admin)identity.AddClaim(claim);
        using var pageRequest=new HttpRequestMessage(HttpMethod.Get,"/Settings?section=system");pageRequest.Headers.Add("Cookie",cookie());
        var html=await (await web.SendAsync(pageRequest)).Content.ReadAsStringAsync();
        check(html.Contains("server-restart-form")&&html.Contains("server-restart-confirmation")&&html.Contains("data-health-url=\"/healthz\""),"System settings renders the protected restart review and health-monitor URLs");
        var csrf=System.Text.RegularExpressions.Regex.Match(html,"name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        check((await Post()).StatusCode==HttpStatusCode.BadRequest&&!restart.Pending,"restart POST requires antiforgery even for administrators");
        check((await Post(csrf,confirmation:"no")).StatusCode==HttpStatusCode.Conflict&&(await Post(csrf,revision:-1)).StatusCode==HttpStatusCode.Conflict&&!restart.Pending,"restart endpoint validates confirmation and current settings revision");
        using var accepted=await Post(csrf);using var json=JsonDocument.Parse(await accepted.Content.ReadAsStringAsync());
        check(accepted.StatusCode==HttpStatusCode.Accepted&&accepted.Headers.CacheControl?.NoStore==true&&json.RootElement.GetProperty("instance").GetString()==restart.Instance,"authorized restart returns the original instance for reliable recovery detection");
        check((await Post(csrf)).StatusCode==HttpStatusCode.Conflict,"duplicate restart HTTP requests are rejected");
        using var health=JsonDocument.Parse(await web.GetStringAsync("/healthz"));
        check(health.RootElement.GetProperty("instance").GetString()==restart.Instance&&health.RootElement.GetProperty("restarting").GetBoolean(),"health exposes a pending restart without revealing configuration or credentials");
    }
}
