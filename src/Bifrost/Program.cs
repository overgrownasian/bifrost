using System.Net;
using System.Security.Claims;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Identity.Web;
using Microsoft.IdentityModel.JsonWebTokens;

var builder = WebApplication.CreateBuilder(args);
if (builder.Configuration["BIFROST_CONFIG_FILE"] is { Length: > 0 } configurationFile)
{
    if (!Path.IsPathFullyQualified(configurationFile))
        throw new InvalidOperationException("BIFROST_CONFIG_FILE must be an absolute path to the server configuration file.");
    builder.Configuration.AddJsonFile(configurationFile, optional: false, reloadOnChange: false)
        .AddEnvironmentVariables().AddCommandLine(args);
}
if (builder.Environment.IsDevelopment())
{
    var envPath = Path.GetFullPath(Path.Combine(builder.Environment.ContentRootPath, "../../.env"));
    if (File.Exists(envPath))
        builder.Configuration.AddInMemoryCollection(LocalEnvironment.Parse(File.ReadAllText(envPath)))
            .AddUserSecrets<Program>(optional: true)
            .AddEnvironmentVariables()
            .AddCommandLine(args);
}
var access = AccessMode.FromConfiguration(builder.Configuration, builder.Environment.IsDevelopment());
var storage = ServerStorage.FromConfiguration(builder.Configuration, builder.Environment);
builder.Services.AddSingleton(storage);
builder.Services.AddSingleton(new UserViewPreferences(Path.Combine(
    builder.Environment.IsDevelopment() && string.IsNullOrWhiteSpace(builder.Configuration["Storage:DataDirectory"])
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bifrost") : storage.Directory,
    "user-views"), access));
builder.Services.AddSingleton(new ManagedIpBlocklist(Path.Combine(
    builder.Environment.IsDevelopment() && string.IsNullOrWhiteSpace(builder.Configuration["Storage:DataDirectory"])
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bifrost") : storage.Directory,
    "blocklists")));
builder.Services.AddSingleton(services => new EvidenceLocker(Path.Combine(
    builder.Environment.IsDevelopment() && string.IsNullOrWhiteSpace(builder.Configuration["Storage:DataDirectory"])
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bifrost") : storage.Directory,
    "evidence-locker"), services.GetRequiredService<TimeProvider>()));
if (builder.Environment.IsProduction())
{
    var protection = builder.Services.AddDataProtection().SetApplicationName("Bifrost")
        .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(storage.Directory, "data-protection-keys")));
    if (OperatingSystem.IsWindows()) protection.ProtectKeysWithDpapi(protectToLocalMachine: true);
}
builder.Services.AddSingleton(access);
builder.Services.AddSingleton<GraphConnection>();
builder.Services.AddRazorPages(options => options.Conventions.AddPageRoute("/Index", "/investigate/{kind}"));
if (access.LocalDemo)
    builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
else
{
    var authentication = builder.Services.AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
        options.DefaultForbidScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    });
    if (access.Provider == "Entra") authentication.AddMicrosoftIdentityWebApp(builder.Configuration.GetSection("AzureAd"));
    else
    {
        var google = builder.Configuration.GetSection("GoogleAuthentication").Get<GoogleSignInSettings>()!;
        authentication.AddCookie().AddOpenIdConnect(options =>
        {
            options.Authority = "https://accounts.google.com";
            options.ClientId = google.ClientId;
            options.ClientSecret = google.ClientSecret;
            options.CallbackPath = "/signin-google";
            options.ResponseMode = "query";
            options.Scope.Clear();
            foreach (var scope in new[] { "openid", "email", "profile" }) options.Scope.Add(scope);
            options.Events.OnTokenValidated = context =>
            {
                if (context.Principal is null || !google.Allows(context.Principal)) context.Fail("Workspace investigator access is required.");
                else
                {
                    var identity = (ClaimsIdentity)context.Principal.Identity!;
                    foreach (var role in identity.FindAll("roles").ToArray()) identity.RemoveClaim(role);
                    identity.AddClaim(new Claim("roles", "Bifrost.Investigator"));
                }
                return Task.CompletedTask;
            };
        });
        builder.Services.Configure<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme, options =>
            options.Events.OnValidatePrincipal = context =>
            {
                if (context.Principal is null || !google.Allows(context.Principal)) context.RejectPrincipal();
                return Task.CompletedTask;
            });
    }
    builder.Services.Configure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, options =>
    {
        options.ResponseType = "code";
        options.UsePkce = true;
        options.SaveTokens = false;
        options.MapInboundClaims = false;
        // Microsoft.Identity.Web replaces the default OIDC handler; configure that instance too.
        if (options.TokenHandler is JsonWebTokenHandler handler) handler.MapInboundClaims = false;
        options.TokenValidationParameters.NameClaimType = "name";
        options.TokenValidationParameters.RoleClaimType = "roles";
        options.Events.OnRemoteFailure = context =>
        {
            context.HandleResponse();
            context.Response.Redirect("/Account?failure=true");
            return Task.CompletedTask;
        };
    });
    builder.Services.Configure<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme, options =>
    {
        options.Cookie.Name = access.Provider == "Google" ? "__Host-Bifrost-Google" : "__Host-Bifrost";
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.ExpireTimeSpan = TimeSpan.FromHours(1);
        options.SlidingExpiration = false;
        options.AccessDeniedPath = "/Account";
    });
}
builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = access.LocalDemo
        ? new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build()
        : new AuthorizationPolicyBuilder().RequireAuthenticatedUser().RequireRole("Bifrost.Investigator").Build();
});
builder.Services.AddOptions<AdluminOptions>().BindConfiguration("Adlumin")
    .Validate(o => o.IsValid(), "Adlumin settings are invalid. See README.").ValidateOnStart();
builder.Services.AddHttpClient<AdluminService>(client =>
{
    client.BaseAddress = new Uri("https://api.adlumin.com/v1/");
    client.Timeout = TimeSpan.FromSeconds(25);
    client.MaxResponseContentBufferSize = 16 * 1024 * 1024;
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false })
  .RemoveAllLoggers(); // URLs contain account identifiers and scroll tokens.
builder.Services.AddScoped<InvestigationService>();
builder.Services.AddScoped<FileInvestigationService>();
builder.Services.AddScoped<FileAccessService>();
builder.Services.AddHttpClient("FileProviders", client => {
    client.Timeout = TimeSpan.FromSeconds(25);
    client.MaxResponseContentBufferSize = 4 * 1024 * 1024;
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false }).RemoveAllLoggers();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<InvestigationCache>();
builder.Services.AddSingleton(serviceProvider => new AuthenticationNetworks(
    Path.Combine(storage.Directory, "authentication-networks.json"),
    builder.Configuration.GetSection("AuthenticationNetworks:ExpectedCidrs").Get<string[]>() ?? []));
builder.Services.AddOptions<IpInfoOptions>().BindConfiguration("IpInfo")
    .Validate(o => o.IsValid(), "IPinfo settings are invalid. See README.").ValidateOnStart();
builder.Services.AddHttpClient("IpInfo", client =>
{
    client.BaseAddress = new Uri("https://api.ipinfo.io/");
    client.Timeout = TimeSpan.FromSeconds(8);
    client.MaxResponseContentBufferSize = 1024 * 1024;
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false })
  .RemoveAllLoggers();
builder.Services.AddSingleton<IpInfoService>();
builder.Services.Configure<ApplePrivateRelayOptions>(builder.Configuration.GetSection("ApplePrivateRelay"));
builder.Services.AddHttpClient("ApplePrivateRelay", client =>
{
    client.Timeout = TimeSpan.FromSeconds(30);
    client.MaxResponseContentBufferSize = ApplePrivateRelayService.MaxBytes;
    client.DefaultRequestHeaders.UserAgent.ParseAdd("Bifrost/1.0");
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate }).RemoveAllLoggers();
builder.Services.AddSingleton(services => new ApplePrivateRelayService(services.GetRequiredService<IHttpClientFactory>(),
    services.GetRequiredService<Microsoft.Extensions.Options.IOptions<ApplePrivateRelayOptions>>(), Path.Combine(storage.Directory, "ip-context"), services.GetRequiredService<TimeProvider>()));
builder.Services.Configure<IpReputationOptions>(builder.Configuration.GetSection("IpReputation"));
builder.Services.AddHttpClient("ReputationFeeds", client =>
{
    client.Timeout = TimeSpan.FromSeconds(20);
    client.MaxResponseContentBufferSize = IpReputationService.MaxBytes;
    client.DefaultRequestHeaders.UserAgent.ParseAdd("Bifrost/1.0");
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate }).RemoveAllLoggers();
builder.Services.AddSingleton(services => new IpReputationService(services.GetRequiredService<IHttpClientFactory>(),
    services.GetRequiredService<Microsoft.Extensions.Options.IOptions<IpReputationOptions>>(), Path.Combine(storage.Directory, "reputation"), services.GetRequiredService<ManagedIpBlocklist>()));
builder.Services.AddHostedService<ReputationRefreshWorker>();
builder.Services.AddOptions<AbuseIpDbOptions>().BindConfiguration("AbuseIpDb")
    .Validate(options => options.IsValid(), "AbuseIPDB settings are invalid. See README.").ValidateOnStart();
builder.Services.AddHttpClient("AbuseIpDb", client =>
{
    client.BaseAddress = new Uri("https://api.abuseipdb.com/api/v2/");
    client.Timeout = TimeSpan.FromSeconds(12);
    client.MaxResponseContentBufferSize = 1024 * 1024;
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false }).RemoveAllLoggers();
builder.Services.AddSingleton<AbuseIpDbService>();
foreach (var name in new[] { "GraphIdentity", "GraphSignIns" })
    builder.Services.AddHttpClient(name, client =>
    {
        client.Timeout = TimeSpan.FromSeconds(name == "GraphIdentity" ? 15 : GraphSignInService.PageTimeoutSeconds);
        client.MaxResponseContentBufferSize = name == "GraphIdentity" ? 64 * 1024 : 4 * 1024 * 1024;
    }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false })
      .RemoveAllLoggers();
builder.Services.AddScoped<GraphSignInService>();
builder.Services.AddHttpClient("GraphSafeLinks", client =>
{
    client.Timeout = TimeSpan.FromSeconds(GraphSafeLinksService.QueryTimeoutSeconds);
    client.MaxResponseContentBufferSize = 8 * 1024 * 1024;
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false }).RemoveAllLoggers();
builder.Services.AddScoped<GraphSafeLinksService>();
builder.Services.AddScoped<AdluminEmailSummaryService>();
builder.Services.AddScoped<GraphEmailSummaryService>();

var app = builder.Build();
app.UseExceptionHandler("/Error");
if (!access.LocalDemo)
{
    app.UseHsts();
    app.UseHttpsRedirection();
}
app.Use(async (context, next) =>
{
    if (access.LocalDemo && (context.Connection.RemoteIpAddress is not { } ip || !IPAddress.IsLoopback(ip)))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return;
    }
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' " +
        (access.Provider == "Google" ? "https://accounts.google.com" : "https://login.microsoftonline.com");
    await next();
});
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/healthz", () => Results.Json(new {
    status = "healthy",
    version = System.Reflection.CustomAttributeExtensions.GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(Program).Assembly)?.InformationalVersion
})).AllowAnonymous();
app.MapRazorPages();
app.MapGet(ManagedIpBlocklist.FeedPath, ManagedIpBlocklist.Feed).AllowAnonymous();
app.Run();

public partial class Program;
