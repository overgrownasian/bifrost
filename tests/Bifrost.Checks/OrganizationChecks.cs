using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Pages;
using Bifrost.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

internal static class OrganizationChecks
{
    private static Dictionary<string, string?> Settings() => new() {
        ["Authentication:Provider"] = "Google", ["GoogleAuthentication:ClientId"] = "test.apps.googleusercontent.com",
        ["GoogleAuthentication:ClientSecret"] = "placeholder", ["GoogleAuthentication:AllowedDomains:0"] = "example.org",
        ["GoogleAuthentication:Investigators:0"] = "investigator@example.org", ["Adlumin:ApiKey"] = "placeholder" };
    private static IConfiguration Config(Dictionary<string, string?> settings) => new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
    private static ClaimsPrincipal Principal(string email = "investigator@example.org", string? domain = "example.org", bool verified = true) => new(new ClaimsIdentity(new[] {
        new Claim("sub", "stable-google-subject"), new Claim("email", email), new Claim("email_verified", verified ? "true" : "false"),
        new Claim("hd", domain ?? ""), new Claim("name", "Investigator"), new Claim("roles", "Bifrost.Investigator") }, "Google", "name", "roles"));

    public static async Task Run(Action<bool, string> check)
    {
        var config = Config(Settings());
        var access = AccessMode.FromConfiguration(config, false);
        check(!access.LocalDemo && access.Provider == "Google", "Google-only organizations can protect live Adlumin without Entra credentials");
        var google = config.GetSection("GoogleAuthentication").Get<GoogleSignInSettings>()!;
        check(google.Allows(Principal()) && google.Allows(Principal("INVESTIGATOR@example.org", "EXAMPLE.ORG")), "Google sign-in requires an explicitly allowed verified Workspace investigator");
        check(!google.Allows(Principal("other@example.org")) && !google.Allows(Principal(domain: null)) &&
            !google.Allows(Principal(domain: "example.org.attacker.test")) && !google.Allows(Principal(verified: false)),
            "Google authorization rejects unlisted users, missing or foreign hosted domains and unverified email even with a role claim");
        foreach (var key in new[] { "GoogleAuthentication:ClientSecret", "GoogleAuthentication:AllowedDomains:0", "GoogleAuthentication:Investigators:0" })
        {
            var invalid = Settings(); invalid.Remove(key);
            try { AccessMode.FromConfiguration(Config(invalid), false); throw new Exception("Incomplete Google sign-in accepted"); }
            catch (InvalidOperationException) { }
        }
        check(true, "incomplete Google credentials or access restrictions fail startup");
        var env = LocalEnvironment.Parse("BIFROST_AUTH_PROVIDER=Google\nGOOGLE_AUTH_CLIENT_ID=client\nGOOGLE_AUTH_CLIENT_SECRET=secret\nGOOGLE_AUTH_DOMAINS=example.org,example.edu\nGOOGLE_INVESTIGATORS=investigator@example.org\nGRAPH_ENABLED=false");
        check(env["GoogleAuthentication:AllowedDomains:1"] == "example.edu" && env["Authentication:Provider"] == "Google" && !env.ContainsKey("Authentication:EntraEnabled"),
            "environment settings independently configure Google sign-in, allowlists and Microsoft availability");
        var graphSettings = Settings(); graphSettings["MicrosoftGraph:TenantId"] = "11111111-1111-1111-1111-111111111111";
        graphSettings["MicrosoftGraph:ClientId"] = "22222222-2222-2222-2222-222222222222"; graphSettings["MicrosoftGraph:ClientSecret"] = "graph-placeholder";
        check(new GraphConnection(Config(graphSettings)).IsConfigured, "Google sign-in can coexist with an independent Microsoft data connection");
        graphSettings["MicrosoftGraph:Enabled"] = "false";
        var disabled = await new GraphSignInService(new NoRequests(), Config(graphSettings), access).SearchAsync(new() {
            Account = "user@example.org", Start = DateTimeOffset.UtcNow.AddHours(-1), End = DateTimeOffset.UtcNow }, default);
        check(disabled.Events.Count == 0 && disabled.Warnings.Single().Contains("disabled or not configured"), "disabled Microsoft connection returns an explicit status without issuing requests");
        graphSettings["MicrosoftGraph:Enabled"] = "true"; graphSettings.Remove("MicrosoftGraph:ClientSecret");
        graphSettings["AzureAd:ClientSecret"] = "must-not-mix";
        check(!new GraphConnection(Config(graphSettings)).IsConfigured, "partial explicit Microsoft settings never mix with another app's sign-in credentials");

        SecurityEvent Event(string provider, string account) => new("identity", null, "record", "record", "unknown", "endpoint_data", false, account, [], [], JsonSerializer.SerializeToElement(new { })) { Provider = provider };
        var identities = new[] { Event("Google Workspace", "alex@google.example"), Event("Microsoft 365", "alex@microsoft.example") };
        check(InvestigationIdentity.ObservedAccount("alex", identities, "Microsoft 365") == "alex@microsoft.example" &&
            InvestigationIdentity.ObservedAccount("alex", identities.Take(1), "Microsoft 365") == "" &&
            InvestigationIdentity.ObservedAccount("alex@google.example", identities, "Microsoft 365") == "",
            "Microsoft account hints use only Microsoft evidence and never invent a cross-provider identity link");
        check(InvestigationIdentity.ObservedAccount("alex", identities.Append(Event("Microsoft 365", "alex@another.example")), "Microsoft 365") == "",
            "ambiguous Microsoft identities require an explicit account instead of choosing the first match");
        var folder = Path.Combine(Path.GetTempPath(), "bifrost-org-" + Guid.NewGuid().ToString("N"));
        var networks = new AuthenticationNetworks(Path.Combine(folder, "networks.json"), []);
        check(networks.Current.Ranges.Count == 0 && networks.Current.Error!.Contains("No expected networks"),
            "new organizations start unconfigured rather than inheriting another organization's network ranges");
        var logout = (SignOutResult)new AccountModel(access).OnPostSignOut();
        check(logout.AuthenticationSchemes.SequenceEqual(new[] { CookieAuthenticationDefaults.AuthenticationScheme }),
            "Google sign-out clears the local session without requiring an unsupported provider logout endpoint");

        using var factory = new GoogleFactory();
        using var web = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, BaseAddress = new Uri("https://localhost") });
        var anonymous = await web.GetAsync("/");
        var redirect = anonymous.Headers.Location!;
        var query = QueryHelpers.ParseQuery(redirect.Query);
        check(anonymous.StatusCode == HttpStatusCode.Redirect && redirect.Host == "accounts.google.com" && query["response_type"] == "code" &&
            query["code_challenge_method"] == "S256" && query["scope"].ToString().Split(' ').ToHashSet().SetEquals(["openid", "email", "profile"]) &&
            query["redirect_uri"] == "https://localhost/signin-google", "Google-only deployment challenges the standard OIDC code/PKCE flow with sign-in scopes only");
        var cookies = factory.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get("Cookies");
        async Task<HttpResponseMessage> WithCookie(ClaimsPrincipal principal, string? name = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/");
            var ticket = new AuthenticationTicket(principal, new AuthenticationProperties { IssuedUtc = DateTimeOffset.UtcNow, ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(5) }, "Cookies");
            request.Headers.Add("Cookie", (name ?? cookies.Cookie.Name) + "=" + cookies.TicketDataFormat.Protect(ticket));
            return await web.SendAsync(request);
        }
        var allowed = await WithCookie(Principal());
        check(allowed.StatusCode == HttpStatusCode.OK && (await allowed.Content.ReadAsStringAsync()).Contains("Google Workspace authentication"),
            "authorized Google investigator cookie renders the workspace through the real middleware");
        check((await WithCookie(Principal("other@example.org"))).StatusCode == HttpStatusCode.Redirect &&
            (await WithCookie(Principal(), "__Host-Bifrost")).StatusCode == HttpStatusCode.Redirect,
            "Google sessions recheck the allowlist and cannot reuse an Entra cookie when the deployment changes providers");
    }

    private sealed class NoRequests : IHttpClientFactory
    { public HttpClient CreateClient(string name) => throw new Exception("Unexpected Microsoft request"); }
    private sealed class GoogleFactory : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseContentRoot(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../src/Bifrost"))).UseEnvironment("Testing");
            builder.UseSetting("Storage:DataDirectory", Path.Combine(Path.GetTempPath(), "bifrost-google-settings-" + Guid.NewGuid().ToString("N")));
            builder.UseSetting("ApplePrivateRelay:Enabled", "false");
            builder.UseSetting("IpReputation:Enabled", "false");
            foreach (var (key, value) in Settings().Where(pair => !pair.Key.StartsWith("Adlumin:"))) builder.UseSetting(key, value);
            builder.ConfigureServices(services => services.PostConfigure<OpenIdConnectOptions>("OpenIdConnect", options => {
                options.Configuration = new OpenIdConnectConfiguration { Issuer = "https://accounts.google.com", AuthorizationEndpoint = "https://accounts.google.com/o/oauth2/v2/auth", TokenEndpoint = "https://oauth2.googleapis.com/token" };
                options.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(options.Configuration);
            }));
        }
    }
}
