using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

internal static class CheckRunner
{
    private static int passed;
    private static void Check(bool condition, string name)
    {
        if (!condition) throw new Exception("FAILED: " + name);
        Console.WriteLine("PASS " + name);
        passed++;
    }
    private static void Throws(Action action, string name)
    {
        try { action(); }
        catch (InvalidOperationException) { Check(true, name); return; }
        throw new Exception("FAILED: " + name);
    }
    private static IConfiguration Config(Dictionary<string, string?> values) => new ConfigurationBuilder().AddInMemoryCollection(values).Build();
    private static readonly DateTimeOffset End = DateTimeOffset.Parse("2026-11-12T12:00:00Z");
    private static readonly string Record = """{"id":"1","event_time":"2026-11-12T11:00:00Z","account_used":"alex@example.com","detection_type":"Sign-in","severity":"High","source_host":"WS-01","source_address":"192.0.2.1","extra":{"keep":true}}""";
    private static string Page(string record, string metadata = "") => """{"data":[""" + record + "]" + metadata + "}";
    private static HttpResponseMessage Json(string body, HttpStatusCode code = HttpStatusCode.OK) => new(code) { Content = new StringContent(body) };
    private static async Task<(InvestigationResult Result, StubHandler Handler)> Search(string mode, params HttpResponseMessage[] responses)
        => await SearchWindow(mode, "alex@example.com", End.AddDays(-1), responses);
    private static async Task<(InvestigationResult Result, StubHandler Handler)> SearchWindow(string mode, string account, DateTimeOffset start, params HttpResponseMessage[] responses)
    {
        var handler = new StubHandler(responses);
        using var client = new HttpClient(handler) { BaseAddress = new Uri("https://api.adlumin.com/v1/") };
        var options = new AdluminOptions { ApiKey = "test-key", TenantId = "test-tenant", PaginationMode = mode, Endpoints = ["detections"], MaxPagesPerEndpoint = 3 };
        return (await new AdluminService(client, Options.Create(options)).SearchAsync(account, start, End, default), handler);
    }
    public static async Task Main()
    {
        var local = LocalEnvironment.Parse("""
            # These are synthetic test values.
            ENTRA_APP_ID=22222222-2222-2222-2222-222222222222
            ENTRA_TENANT_ID=11111111-1111-1111-1111-111111111111
            ENTRA_APP_SECRET="literal=with#symbols"
            ENTRA_APP_SECRETID=unused-id
            ADLUMIN_API_KEY='literal$without-expansion'
            ADLUMIN_TENANT_ID=separate-adlumin-tenant
            ADLUMIN_PAGINATION_MODE=Page
            """);
        Check(local["AzureAd:ClientSecret"] == "literal=with#symbols" && local["Adlumin:ApiKey"] == "literal$without-expansion",
            ".env uses literal values and handles quoted secrets");
        Check(local["Authentication:EntraEnabled"] == "true" && local["Adlumin:TenantId"] == "separate-adlumin-tenant" &&
            local.Count == 7, ".env maps provider credentials separately and ignores secret IDs");
        Check(LocalEnvironment.Parse("# empty").Count == 0, "empty .env does not enable authentication");
        var driveDomains = LocalEnvironment.Parse("GOOGLE_DRIVE_OWNER_DOMAINS=example.org, school.example\nGOOGLE_DRIVE_DELEGATED_USER=reports@example.org");
        Check(driveDomains["GoogleDrive:OwnerDomains:0"] == "example.org" && driveDomains["GoogleDrive:OwnerDomains:1"] == "school.example" &&
            driveDomains["GoogleDrive:DelegatedUser"] == "reports@example.org", "Drive owner domains bind separately from investigator sign-in domains");
        Check(LocalEnvironment.Parse("IPInfo_API=literal-key")["IpInfo:ApiKey"] == "literal-key" &&
            LocalEnvironment.Parse("IPINFO_API_KEY=canonical-key")["IpInfo:ApiKey"] == "canonical-key",
            "IPinfo supports the existing .env key name and the documented alias");
        Throws(() => AccessMode.FromConfiguration(Config(new() { ["Authentication:AllowLocalDemo"] = "true", ["IpInfo:ApiKey"] = "test" }), true),
            "IPinfo credentials require Entra and cannot enable anonymous live enrichment");
        try { LocalEnvironment.Parse("ENTRA_APP_SECRET=secret-one\nENTRA_APP_SECRET=secret-two"); throw new Exception("Expected duplicate rejection."); }
        catch (InvalidOperationException exception)
        {
            Check(!exception.ToString().Contains("secret-one") && !exception.ToString().Contains("secret-two"),
                ".env format errors never disclose secret values");
        }
        var overridden = new ConfigurationBuilder().AddInMemoryCollection(local)
            .AddInMemoryCollection(new Dictionary<string, string?> { ["AzureAd:ClientSecret"] = "override" }).Build();
        Check(overridden["AzureAd:ClientSecret"] == "override", "higher-priority configuration can override .env");
        var demoConfig = new Dictionary<string, string?> { ["Authentication:AllowLocalDemo"] = "true" };
        Check(AccessMode.FromConfiguration(Config(demoConfig), true).LocalDemo, "development-only demo permitted");
        Throws(() => AccessMode.FromConfiguration(Config(demoConfig), false), "production refuses missing Entra");
        demoConfig["Adlumin:ApiKey"] = "not-a-real-key";
        Throws(() => AccessMode.FromConfiguration(Config(demoConfig), true), "credentials cannot enter anonymous demo");
        var invalid = new InvestigationQuery { Account = "a OR *" };
        Check(!Validator.TryValidateObject(invalid, new ValidationContext(invalid), [], true), "query operators rejected at input boundary");

        var item = EventNormalizer.Normalize(JsonDocument.Parse(Record).RootElement, "detections", new());
        Check(item.Timestamp == End.AddHours(-1) && item.IsDetection && item.Severity == "high" && item.Devices.Single() == "WS-01", "documented fields normalize");
        Check(item.Raw.GetProperty("extra").GetProperty("keep").GetBoolean(), "raw evidence preserved");
        var addressHosts = EventNormalizer.Normalize(JsonDocument.Parse("""{"source_host":"2.27.161.96","destination_host":"[2001:db8::1]:443","source_hostname":"WS-01","destination_hostname":"12345","source_address":"2.27.161.96"}""").RootElement, "detections", new());
        Check(addressHosts.Devices.SequenceEqual(new[] { "WS-01", "12345" }) && addressHosts.Ips.SequenceEqual(new[] { "2.27.161.96", "2001:db8::1" }) &&
            addressHosts.Raw.GetProperty("source_host").GetString() == "2.27.161.96", "IP-valued host fields stay IP evidence without creating device nodes or changing raw records");
        var firewallAddressHost = EventNormalizer.Normalize(JsonDocument.Parse("""{"source_host":"::ffff:192.0.2.1","destination_host":"SERVER-01"}""").RootElement, "firewall", new());
        Check(firewallAddressHost.Devices.SequenceEqual(new[] { "SERVER-01" }) && firewallAddressHost.Ips.Contains("192.0.2.1"),
            "provider-enriched IP-valued host fields also use the common device cleanup");
        var unknown = EventNormalizer.Normalize(JsonDocument.Parse("""{"odd_time":"yesterday","risk":99}""").RootElement, "firewall", new());
        Check(unknown.Timestamp is null && unknown.Severity == "unknown" && unknown.Account is null && unknown.Ips.Count == 0, "unmapped data stays unknown");
        var mapping = new FieldMapping { Account = ["identity.user"], Timestamp = ["@timestamp"] };
        var mapped = EventNormalizer.Normalize(JsonDocument.Parse("""{"identity":{"user":"alex"},"@timestamp":"2026-11-12T10:00:00Z"}""").RootElement, "endpoint_data", mapping);
        Check(mapped.Account == "alex" && mapped.Timestamp is not null, "verified nested mappings supported");
        var audit = EventNormalizer.Normalize(JsonDocument.Parse("""{"timewritten":"2026-11-12T10:00:00Z","activity":"Account sign-in","summary":"Observed activity","username_email":"alex@example.com","severity":6,"severity_name":"Informational"}""").RootElement, "endpoint_data", new());
        Check(audit.Account == "alex@example.com" && audit.Title == "Account sign-in" && audit.Summary == "Observed activity" && audit.Severity == "informational",
            "observed endpoint audit fields map without converting numeric risk scores");
        SentinelOneChecks.Run(Check);
        Microsoft365Checks.Run(Check);
        AuthenticationDetailChecks.Run(Check);
        await SignInRecoveryChecks.Run(Check);
        MailSendChecks.Run(Check);
        MailAccessChecks.Run(Check);
        SafeLinksChecks.Run(Check);
        GoogleWorkspaceChecks.Run(Check);
        FirewallChecks.Run(Check);
        await IbossChecks.Run(Check);
        await IbossApiChecks.Run(Check);
        await UrlInvestigationChecks.Run(Check);
        SilverfortChecks.Run(Check);
        CommonLogChecks.Run(Check);
        MicrosoftSecurityChecks.Run(Check);
        EmailNavigationChecks.Run(Check);
        await FileInvestigationChecks.Run(Check);
        FileSharingChecks.Run(Check);
        await UserEvidenceChecks.Run(Check);
        UserBehaviorChecks.Run(Check);
        await InvestigationTypeChecks.Run(Check);
        await EmailMessageChecks.Run(Check);
        EmailDeliveryChecks.Run(Check);
        await EmailSourceChecks.Run(Check);
        await PhishingChecks.Run(Check);
        await ViewPreferenceChecks.Run(Check);
        await EmailSummaryChecks.Run(Check);
        await EmailHeaderChecks.Run(Check);
        await EmailDiagnosticChecks.Run(Check);
        await AuthenticationNetworkChecks.Run(Check);
        await NamedNetworkChecks.Run(Check);
        await OrganizationChecks.Run(Check);
        await RemediationChecks.Run(Check);
        await ResourceResponseChecks.Run(Check);
        await GraphSignInChecks.Run(Check);
        await TimeRangeChecks.Run(Check);
        await GraphSafeLinksChecks.Run(Check);
        await IpInfoChecks.Run(Check);
        ManagedIpBlocklistChecks.Run(Check);
        await IpReputationChecks.Run(Check);
        await IpFeedControlChecks.Run(Check);
        await CustomIpSourceChecks.Run(Check);
        await SettingsChecks.Run(Check);
        await ServerRestartChecks.Run(Check);
        InvestigationCacheChecks.Run(Check);
        InvestigationProgressChecks.Run(Check);
        await AdditionalFeedChecks.Run(Check);
        await NetworkFeedChecks.Run(Check);
        await PrivateRelayChecks.Run(Check);
        ServerStorageChecks.Run(Check);
        EvidenceLockerChecks.Run(Check);
        Check(DemoData.Search("nobody@example.com", End.AddDays(-1), End).Events.Count == 0 &&
              DemoData.Search("alex.morgan", End.AddHours(-1), End).Events.Count == 6, "demo search and time range are real filters");

        var page = await Search("Page", Json(Page(Record, ""","total_count":2,"page":1""")), Json(Page(Record.Replace("\"1\"", "\"2\""), ""","total_count":2,"page":2""")));
        var localLoginHandler = new StubHandler([Json(Page("""{"event_type":"office365_events","Operation":"UserLoggedIn","ErrorNumber":"0","ApplicationId":"22222222-2222-2222-2222-222222222222","ObjectId":"00000003-0000-0000-c000-000000000000","UserId":"alex@example.com"}""", ",\"total_records\":1"))]);
        using var localLoginClient = new HttpClient(localLoginHandler) { BaseAddress = new Uri("https://api.adlumin.com/v1/") };
        var localLoginResult = await new AdluminService(localLoginClient, Options.Create(new AdluminOptions { ApiKey = "test-key", TenantId = "test-tenant", Endpoints = ["endpoint_data"] }),
            Config(new() { ["AzureAd:ClientId"] = "22222222-2222-2222-2222-222222222222" })).SearchAsync("alex@example.com", End.AddDays(-1), End, default);
        Check(localLoginResult.Events.Single().Title == "Sign-in succeeded: Bifrost" && localLoginResult.Events.Single().Summary.Contains("Resource: Microsoft Graph"),
            "Adlumin investigations pass this deployment's application ID to sign-in enrichment");
        Check(page.Result.Events.Count == 2 && page.Result.Warnings.Count == 0 && page.Handler.Urls[1].Contains("page=2"), "numbered pagination follows total count");
        Check(page.Handler.Keys.All(k => k == "test-key") && page.Handler.Urls.All(u =>
            Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri("https://api.adlumin.com" + u).Query)["search"] == "alex@example.com" &&
            u.Contains("tenant_id=test-tenant")), "API authentication and tenant-scoped search parameters");
        var scroll = await Search("Scroll", Json(Page(Record, ",\"scroll_id\":\"same-token\"")), Json(Page(Record.Replace("\"1\"", "\"2\""), ",\"scroll_id\":\"same-token\"")), Json("""{"data":[]}"""));
        Check(scroll.Result.Events.Count == 2 && scroll.Handler.Urls.Count == 3 && scroll.Handler.Urls[1].Contains("scroll_id=same-token"), "scroll paging continues until empty, even with stable cursor");
        Check(Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri("https://api.adlumin.com" + scroll.Handler.Urls[0]).Query)["query"] == "alex" &&
            !scroll.Handler.Urls[1].Contains("query="), "legacy searches prefilter by username and continue with the scoped cursor");
        var exact = await Search("Scroll", Json(Page(Record.Replace("alex@example.com", "alex@another.example"))));
        Check(exact.Result.Events.Count == 0, "username prefilter still requires the full requested email in returned evidence");
        var domain = await SearchWindow("Scroll", "EXAMPLE\\alex", End.AddDays(-1), Json("""{"data":[]}"""));
        Check(Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri("https://api.adlumin.com" + domain.Handler.Urls[0]).Query)["query"] == "alex",
            "domain-qualified usernames use the account portion for the provider text query");
        var windows = await SearchWindow("Scroll", "alex@example.com", End.AddDays(-3),
            Json(Page(Record, ",\"total_records\":1,\"scroll_id\":\"finished\"")),
            Json(Page(Record, ",\"total_records\":1")), Json("""{"failed":"No records found"}"""));
        var ranges = windows.Handler.Urls.Select(url => Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri("https://api.adlumin.com" + url).Query)).ToArray();
        Check(windows.Result.Events.Count == 1 && windows.Result.Warnings.Count == 0 && ranges.Length == 3 &&
            ranges.All(query => DateTimeOffset.Parse(query["end"]!) - DateTimeOffset.Parse(query["start"]!) == TimeSpan.FromDays(1)) &&
            ranges[0]["start"] == ranges[1]["end"] && ranges[1]["start"] == ranges[2]["end"] &&
            DateTimeOffset.Parse(ranges[2]["start"]!) == End.AddDays(-3),
            "multi-day searches cover adjacent daily windows and deduplicate boundary events");
        var windowCap = await SearchWindow("Scroll", "alex@example.com", End.AddDays(-4),
            Json("""{"data":[]}"""), Json("""{"data":[]}"""), Json("""{"data":[]}"""));
        Check(windowCap.Handler.Urls.Count == 3 && windowCap.Result.Warnings.Single().Contains("page limit"),
            "daily windows share the bounded request budget and report unsearched time");
        var repeated = await Search("Scroll", Json(Page(Record, ",\"scroll_id\":\"again\"")), Json(Page(Record, ",\"scroll_id\":\"again\"")));
        Check(repeated.Result.Events.Count == 1 && repeated.Result.Warnings.Any(w => w.Contains("repeated")), "repeated pages terminate with completeness warning");
        var partial = await Search("Scroll", Json(Page(Record, ",\"scroll_id\":\"next\"")), Json("""{"message":"private secret"}""", HttpStatusCode.Unauthorized));
        Check(!partial.Result.IsDemo && partial.Result.Events.Count == 1 && partial.Result.Warnings.Single().Contains("continuation request (HTTP 401)") && !partial.Result.Warnings.Single().Contains("private"), "live failures retain evidence and identify continuation failures without leaking provider errors");
        var forbidden = await Search("Scroll", Json("""{"message":"private secret"}""", HttpStatusCode.Forbidden));
        Check(forbidden.Result.Warnings.Single().Contains("initial request") && forbidden.Result.Warnings.Single().Contains("HTTP 403") &&
            !forbidden.Result.Warnings.Single().Contains("private"), "initial credential denial remains distinct from continuation denial");
        var shape = await Search("Page", Json("""{"unexpected":42}"""));
        Check(shape.Result.Warnings.Count == 1 && shape.Result.Events.Count == 0, "unknown envelopes are explicit errors");
        var noRecords = await Search("Scroll", Json("""{"failed":"No records found"}"""));
        Check(noRecords.Result.Events.Count == 0 && noRecords.Result.Warnings.Count == 0 && !noRecords.Result.IsDemo,
            "observed Adlumin empty-result envelope stays an empty live result");
        var providerFailure = await Search("Scroll", Json("""{"failed":"Private error text"}"""));
        Check(providerFailure.Result.Warnings.Count == 1 && !providerFailure.Result.Warnings.Single().Contains("Private"),
            "other HTTP 200 failure envelopes remain errors without leaking provider text");
        var legacyTotal = await Search("Scroll", Json("""{"records_returned":1,"total_records":2,"records":[""" + Record + "]}"));
        Check(legacyTotal.Result.Events.Count == 1 && legacyTotal.Result.Warnings.Single().Contains("continuation"),
            "observed total_records metadata detects a missing continuation token");
        var mismatch = await Search("Scroll", Json(Page(Record, ""","page":1,"total_count":1""")));
        Check(mismatch.Result.Warnings.Single().Contains("PaginationMode"), "contract mismatch is reported");
        var tooLong = await Search("Scroll", Json(Page(Record, ",\"scroll_id\":\"" + new string('x', 8200) + "\"")));
        Check(tooLong.Handler.Urls.Count == 1 && tooLong.Result.Warnings.Single().Contains("query length"), "oversize continuation rejected before transmission");
        var rate = Json("{}", HttpStatusCode.TooManyRequests);
        rate.Headers.RetryAfter = new(TimeSpan.FromSeconds(1));
        var retried = await Search("Page", rate, Json(Page(Record, ""","total_count":1""")));
        Check(retried.Handler.Urls.Count == 2 && retried.Result.Events.Count == 1, "bounded retry for rate limiting");
        var rateAgain = await Search("Page", Json("{}", HttpStatusCode.TooManyRequests), Json("{}", HttpStatusCode.TooManyRequests), Json(Page(Record, ""","total_count":1""")));
        Check(rateAgain.Handler.Urls.Count == 3 && rateAgain.Result.Events.Count == 1 && rateAgain.Result.Warnings.Count == 0,
            "brief provider throttling recovers with bounded increasing backoff");
        var throttled = await Search("Page", Enumerable.Range(0, 4).Select(_ =>
        {
            var response = Json("{}", HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new(TimeSpan.FromSeconds(1));
            return response;
        }).ToArray());
        Check(throttled.Handler.Urls.Count == 4 && throttled.Result.Warnings.Single().Contains("rate limit"),
            "persistent throttling stops after three retries");
        var capped = await Search("Scroll", Json(Page(Record, ",\"scroll_id\":\"next\"")),
            Json(Page(Record.Replace("\"1\"", "\"2\""), ",\"scroll_id\":\"next\"")),
            Json(Page(Record.Replace("\"1\"", "\"3\""), ",\"scroll_id\":\"next\"")));
        Check(capped.Result.Events.Count == 3 && capped.Result.Warnings.Single().Contains("page limit"), "page cap reports incomplete results");
        var largeRecord = Record.Replace("\"keep\":true", "\"keep\":true,\"large\":\"" + new string('x', (int)AdluminService.MaxEvidenceBytes + 1) + "\"");
        var bounded = await Search("Page", Json(Page(largeRecord)));
        Check(bounded.Result.Events.Count == 0 && bounded.Result.Warnings.Single().Contains("size limit reached (32 MiB)") &&
            bounded.Result.Warnings.Single().Contains("Retained 0 records (0.0 MiB)"), "matched evidence memory budget is explicit and excludes the rejected record from retained size");
        var denseRecord = Record.Replace("\"keep\":true", "\"keep\":true,\"large\":\"" + new string('x', 9 * 1024 * 1024) + "\"");
        var expanded = await Search("Scroll", Json(Page(denseRecord, ",\"scroll_id\":\"second\"")),
            Json(Page(denseRecord.Replace("\"id\":\"1\"", "\"id\":\"2\""))));
        Check(expanded.Result.Events.Count == 2 && expanded.Result.Warnings.Count == 0 && expanded.Result.Events.All(e => e.Raw.GetProperty("extra").GetProperty("large").GetString()!.Length == 9 * 1024 * 1024),
            "investigations above the former 16 MiB limit retain complete original evidence within the new budget");
        var capHandler = new StubHandler([Json(Page(string.Join(',', Enumerable.Range(0, 5001).Select(i => Record.Replace("\"id\":\"1\"", "\"id\":\"" + i + "\"")))))]);
        using var capClient = new HttpClient(capHandler) { BaseAddress = new Uri("https://api.adlumin.com/v1/") };
        var recordCap = await new AdluminService(capClient, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", PaginationMode = "Page", Endpoints = ["endpoint_data", "firewall"] }))
            .SearchAsync("alex@example.com", End.AddDays(-1), End, default);
        Check(recordCap.Events.Count == 5000 && recordCap.Warnings.Any(w => w.Contains("record limit reached (5,000 records)")) &&
            recordCap.Warnings.Any(w => w.Contains("Sources not queried") && w.Contains("firewall")) && capHandler.Urls.Count == 1,
            "record and byte caps remain distinct and unqueried later sources are explicit");
        using var timeoutClient = new HttpClient(new TimeoutHandler()) { BaseAddress = new Uri("https://api.adlumin.com/v1/") };
        var timeoutResult = await new AdluminService(timeoutClient, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["detections"] }))
            .SearchAsync("alex@example.com", End.AddDays(-1), End, default);
        Check(!timeoutResult.IsDemo && timeoutResult.Warnings.Single().Contains("timed out"), "timeouts produce explicit live-data warnings");

        using var factory = new EntraFactory();
        using var web = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false, BaseAddress = new Uri("https://localhost") });
        var health = await web.GetAsync("/healthz");
        using (var status = JsonDocument.Parse(await health.Content.ReadAsStringAsync()))
            Check(health.StatusCode == HttpStatusCode.OK && status.RootElement.GetProperty("status").GetString() == "healthy" &&
                status.RootElement.EnumerateObject().Select(p=>p.Name).Order().SequenceEqual(new[]{"instance","restarting","status","version"}) &&
                !status.RootElement.GetProperty("restarting").GetBoolean(), "deployment health probe is anonymous and exposes only status, application version and restart state");
        var challenge = await web.GetAsync("/");
        Check(challenge.StatusCode == HttpStatusCode.Redirect && challenge.Headers.Location!.Host == "login.microsoftonline.com" &&
            challenge.Headers.Location.Query.Contains("response_type=code") && challenge.Headers.Location.Query.Contains("code_challenge="), "anonymous page challenges Entra with authorization code and PKCE");
        Check(challenge.Headers.CacheControl?.NoStore == true && challenge.Headers.Contains("Content-Security-Policy"), "sensitive responses are uncached and CSP protected");
        var graphChallenge = await web.PostAsync("/SignIns", new FormUrlEncodedContent([]));
        Check((await web.PostAsync("/IpReputation", new FormUrlEncodedContent([]))).StatusCode == HttpStatusCode.Redirect,
            "AbuseIPDB lookup requires investigator authentication");
        Check(graphChallenge.StatusCode == HttpStatusCode.Redirect && graphChallenge.Headers.Location!.Host == "login.microsoftonline.com",
            "Graph handler requires Entra authentication");
        Check((await web.PostAsync("/SafeLinks", new FormUrlEncodedContent([]))).StatusCode == HttpStatusCode.Redirect,
            "Safe Links history requires investigator authentication");
        Check((await web.PostAsync("/Connections", new FormUrlEncodedContent([]))).StatusCode == HttpStatusCode.Redirect,
            "network settings require Entra authentication");
        var csrf = await web.PostAsync("/Account?handler=SignOut", new FormUrlEncodedContent([]));
        Check(csrf.StatusCode == HttpStatusCode.BadRequest, "sign-out requires antiforgery token");
        using var scope = factory.Services.CreateScope();
        var authorization = scope.ServiceProvider.GetRequiredService<IAuthorizationService>();
        var policy = (await scope.ServiceProvider.GetRequiredService<IAuthorizationPolicyProvider>().GetFallbackPolicyAsync())!;
        var signedIn = new ClaimsPrincipal(new ClaimsIdentity([new Claim("name", "Investigator")], "test", "name", "roles"));
        Check(!(await authorization.AuthorizeAsync(signedIn, null, policy)).Succeeded, "authenticated users without investigator role denied");
        var cookie = scope.ServiceProvider.GetRequiredService<IOptionsMonitor<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>>().Get("Cookies");
        string CookieValue() => cookie.Cookie.Name + "=" + cookie.TicketDataFormat.Protect(
            new Microsoft.AspNetCore.Authentication.AuthenticationTicket(signedIn, new Microsoft.AspNetCore.Authentication.AuthenticationProperties(), "Cookies"));
        using var deniedRequest = new HttpRequestMessage(HttpMethod.Get, "/");
        deniedRequest.Headers.Add("Cookie", CookieValue());
        var denied = await web.SendAsync(deniedRequest);
        Check(denied.StatusCode == HttpStatusCode.Redirect && denied.Headers.Location!.AbsolutePath == "/Account",
            "real cookie without role reaches access-denied page");
        using var graphDeniedRequest = new HttpRequestMessage(HttpMethod.Post, "/SignIns") { Content = new FormUrlEncodedContent([]) };
        graphDeniedRequest.Headers.Add("Cookie", CookieValue());
        var graphDenied = await web.SendAsync(graphDeniedRequest);
        Check(graphDenied.StatusCode == HttpStatusCode.Redirect && graphDenied.Headers.Location!.AbsolutePath == "/Account",
            "Graph handler rejects a signed-in user without the investigator role");
        using var clicksDenied = new HttpRequestMessage(HttpMethod.Post, "/SafeLinks") { Content = new FormUrlEncodedContent([]) };
        clicksDenied.Headers.Add("Cookie", CookieValue());
        Check((await web.SendAsync(clicksDenied)).Headers.Location!.AbsolutePath == "/Account",
            "Safe Links history rejects authenticated users without the investigator role");
        using var settingsDeniedRequest = new HttpRequestMessage(HttpMethod.Post, "/Settings?handler=Networks") { Content = new FormUrlEncodedContent([]) };
        settingsDeniedRequest.Headers.Add("Cookie", CookieValue());
        var settingsDenied = await web.SendAsync(settingsDeniedRequest);
        Check(settingsDenied.StatusCode == HttpStatusCode.Redirect && settingsDenied.Headers.Location!.AbsolutePath == "/Account",
            "network settings cannot be changed without the investigator role");
        var oidc = scope.ServiceProvider.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get("OpenIdConnect");
        var testKey = new SymmetricSecurityKey(System.Security.Cryptography.RandomNumberGenerator.GetBytes(64));
        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = oidc.Configuration!.Issuer, Audience = oidc.ClientId,
            Claims = new Dictionary<string, object> { ["name"] = "Investigator", ["roles"] = new[] { "Bifrost.Investigator" } },
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(testKey, SecurityAlgorithms.HmacSha256)
        });
        var validation = oidc.TokenValidationParameters.Clone();
        validation.IssuerValidator = null;
        validation.ValidIssuer = oidc.Configuration.Issuer;
        validation.ValidAudience = oidc.ClientId;
        validation.IssuerSigningKey = testKey;
        var validated = await oidc.TokenHandler.ValidateTokenAsync(token, validation);
        Check(validated.IsValid && new ClaimsPrincipal(validated.ClaimsIdentity).IsInRole("Bifrost.Investigator"),
            "configured token handler preserves signed Entra role claims for authorization");
        signedIn = new ClaimsPrincipal(validated.ClaimsIdentity);
        Check((await authorization.AuthorizeAsync(signedIn, null, policy)).Succeeded, "investigator role permitted");
        Check(!(await authorization.AuthorizeAsync(signedIn, null, "Admin")).Succeeded, "investigator role alone cannot administer settings");
        ((ClaimsIdentity)signedIn.Identity!).AddClaim(new Claim("roles", SettingsCatalog.AdminRole));
        using var allowedRequest = new HttpRequestMessage(HttpMethod.Get, "/");
        allowedRequest.Headers.Add("Cookie", CookieValue());
        var allowed = await web.SendAsync(allowedRequest);
        Check(allowed.StatusCode == HttpStatusCode.OK && (await allowed.Content.ReadAsStringAsync()).Contains("Investigation timeline"),
            "authorized cookie renders the complete Razor investigation");
        using var graphCsrf = new HttpRequestMessage(HttpMethod.Post, "/SignIns") { Content = new FormUrlEncodedContent([]) };
        using var reputationCsrf = new HttpRequestMessage(HttpMethod.Post, "/IpReputation") { Content = new FormUrlEncodedContent([]) };
        reputationCsrf.Headers.Add("Cookie", CookieValue());
        Check((await web.SendAsync(reputationCsrf)).StatusCode == HttpStatusCode.BadRequest, "authorized reputation lookup still requires antiforgery protection");
        using var feedCsrf = new HttpRequestMessage(HttpMethod.Post, "/Settings?handler=RefreshReputation") { Content = new FormUrlEncodedContent([]) };
        feedCsrf.Headers.Add("Cookie", CookieValue());
        Check((await web.SendAsync(feedCsrf)).StatusCode == HttpStatusCode.BadRequest, "reputation list refresh requires antiforgery protection");
        graphCsrf.Headers.Add("Cookie", CookieValue());
        Check((await web.SendAsync(graphCsrf)).StatusCode == HttpStatusCode.BadRequest, "authorized Graph queries still require an antiforgery token");
        using var clicksCsrf = new HttpRequestMessage(HttpMethod.Post, "/SafeLinks") { Content = new FormUrlEncodedContent([]) };
        clicksCsrf.Headers.Add("Cookie", CookieValue());
        Check((await web.SendAsync(clicksCsrf)).StatusCode == HttpStatusCode.BadRequest, "Safe Links history requires antiforgery protection");
        var pageHtml = await allowed.Content.ReadAsStringAsync();
        Check(pageHtml.Contains("id=\"behavior-actions\"") && !pageHtml.Contains("id=\"activity-chart\""),
            "User Investigation replaces the activity chart with behavior summary controls");
        var csrfValue = System.Text.RegularExpressions.Regex.Match(pageHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        var csrfCookie = string.Join("; ", allowed.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]));
        await SharedDocumentPhishingChecks.Routes(web, CookieValue(), Check);
        await EvidenceLockerChecks.Routes(web, scope.ServiceProvider, cookie, Check);
        await ManagedIpBlocklistChecks.Routes(web, scope.ServiceProvider, cookie, Check);
        using var invalidReputation = new HttpRequestMessage(HttpMethod.Post, "/IpReputation") { Content = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrfValue), ["Ip"] = "https://evil.example/" }) };
        invalidReputation.Headers.Add("Cookie", CookieValue() + "; " + csrfCookie);
        Check((await web.SendAsync(invalidReputation)).StatusCode == HttpStatusCode.BadRequest, "reputation endpoint rejects URLs instead of issuing outbound requests");
        foreach (var type in InvestigationType.All)
        {
            using var typeRequest = new HttpRequestMessage(HttpMethod.Get, "/investigate/" + type.Slug);
            typeRequest.Headers.Add("Cookie", CookieValue());
            var typeResponse = await web.SendAsync(typeRequest);
            var typeHtml = await typeResponse.Content.ReadAsStringAsync();
            Check(typeResponse.StatusCode == HttpStatusCode.OK && typeHtml.Contains("<h1>" + type.Label + "</h1>") &&
                typeHtml.Contains("aria-current=\"page\"") && typeHtml.Contains("name=\"Query.Kind\"") &&
                (type.Kind == InvestigationKind.User || !typeHtml.Contains("id=\"graph-signins\"")), type.Label + " route renders the correct workbench and search type");
            if (type.Kind == InvestigationKind.Device)
                Check(typeHtml.Contains("id=\"user-nodes\"") && typeHtml.Contains("id=\"ip-nodes\"") &&
                    !typeHtml.Contains("id=\"device-nodes\"") && typeHtml.Contains("<strong>Investigated device</strong>"),
                    "device relationships place users and IPs around the investigated device");
        }
        async Task<HttpResponseMessage> TypePost(string slug, string kind, string term, string hours = "24", string start = "", string end = "", string emailField = "SenderOrRecipient")
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/investigate/" + slug) { Content = new FormUrlEncodedContent(new Dictionary<string, string> {
                ["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrfValue), ["Query.Kind"] = kind, ["Query.Account"] = term, ["Query.Hours"] = hours,
                ["Query.Start"] = start, ["Query.End"] = end, ["Query.EmailField"] = emailField
            }) };
            request.Headers.Add("Cookie", CookieValue() + "; " + csrfCookie);
            return await web.SendAsync(request);
        }
        var filePost = await TypePost("file", "File", "Monthly report.pdf");
        var emailSubjectHtml = await (await TypePost("email", "Email", "sample invoice review", emailField: "Subject")).Content.ReadAsStringAsync();
        Check(emailSubjectHtml.Contains("Sample invoice review") && emailSubjectHtml.Contains("id=\"email-results-title\"") &&
            !emailSubjectHtml.Contains("id=\"investigation-data\""), "subject search POST displays matching messages before an individual timeline");
        var senderNameHtml = await (await TypePost("email", "Email", "CASEY SENDER", emailField: "SenderDisplayName")).Content.ReadAsStringAsync();
        Check(senderNameHtml.Contains("Sample invoice review") && senderNameHtml.Contains("Display names: Casey Sender") &&
            senderNameHtml.Contains("value=\"SenderDisplayName\" selected=\"selected\""),
            "sender display-name POST matches the full name ignoring case, preserves its mode and lists the matching messages");
        Check(filePost.StatusCode == HttpStatusCode.OK && !(await filePost.Content.ReadAsStringAsync()).Contains("without spaces or query operators"), "file search form preserves its type and accepts filenames with spaces");
        var urlHtml = await (await TypePost("url", "URL", "ample.net/doc")).Content.ReadAsStringAsync();
        using var urlResult = JsonDocument.Parse(System.Text.RegularExpressions.Regex.Match(urlHtml, "<script type=\"application/json\" id=\"investigation-data\">(.*?)</script>").Groups[1].Value);
        Check(urlHtml.Contains("id=\"url-users\"") && urlHtml.Contains("id=\"url-filters\"") && urlHtml.Contains("id=\"user-nodes\"") &&
            urlResult.RootElement.GetProperty("events").GetArrayLength() == 4 && urlResult.RootElement.GetProperty("events").EnumerateArray().All(item =>
                item.GetProperty("urlActivity").GetProperty("urls").EnumerateArray().All(url => url.GetString()!.Contains("ample.net/doc"))),
            "URL form POST finds partial host/path text and renders user relationships, web activity controls and original evidence");
        Check((await (await TypePost("ip", "IP", "127.1")).Content.ReadAsStringAsync()).Contains("Enter one valid IPv4 or IPv6"), "IP form displays typed validation instead of querying ambiguous addresses");
        Check((await (await TypePost("device", "User", "alex")).Content.ReadAsStringAsync()).Contains("The search type changed"), "posted investigation type cannot silently override the selected route");
        var customEnd = DateTimeOffset.UtcNow.AddDays(-2); var customStart = customEnd.AddHours(-2);
        var deviceHtml = await (await TypePost("device", "Device", "FIELD-LT-042", "0", customStart.ToString("O"), customEnd.ToString("O"))).Content.ReadAsStringAsync();
        var userForm = System.Text.RegularExpressions.Regex.Match(deviceHtml, "<form[^>]*id=\"user-investigation-form\"[^>]*>.*?</form>", System.Text.RegularExpressions.RegexOptions.Singleline).Value;
        string UserField(string name) => WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(userForm, "name=\"" + name + "\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        Check(userForm.Contains("action=\"/investigate/user\"") && UserField("Query.Kind") == "User" && UserField("Query.Hours") == "0" &&
            UserField("__RequestVerificationToken").Length > 0 && DateTimeOffset.Parse(UserField("Query.Start")) == customStart &&
            DateTimeOffset.Parse(UserField("Query.End")) == customEnd,
            "device relationships offer an antiforgery-protected user investigation preserving exact time bounds");
        using var deviceResult = JsonDocument.Parse(System.Text.RegularExpressions.Regex.Match(deviceHtml, "<script type=\"application/json\" id=\"investigation-data\">(.*?)</script>").Groups[1].Value);
        var relatedAccount = deviceResult.RootElement.GetProperty("events").EnumerateArray().First(item => !string.IsNullOrWhiteSpace(item.GetProperty("account").GetString())).GetProperty("account").GetString()!;
        var userPivotHtml = await (await TypePost("user", UserField("Query.Kind"), relatedAccount, UserField("Query.Hours"), UserField("Query.Start"), UserField("Query.End"))).Content.ReadAsStringAsync();
        using var userPivot = JsonDocument.Parse(System.Text.RegularExpressions.Regex.Match(userPivotHtml, "<script type=\"application/json\" id=\"investigation-data\">(.*?)</script>").Groups[1].Value);
        Check(userPivotHtml.Contains("<h1>User Investigation</h1>") && userPivot.RootElement.GetProperty("account").GetString() == relatedAccount &&
            userPivot.RootElement.GetProperty("start").GetDateTimeOffset() == customStart && userPivot.RootElement.GetProperty("end").GetDateTimeOffset() == customEnd &&
            !userPivotHtml.Contains("id=\"user-investigation-form\""), "device user pivot opens the selected account in the exact original time window");
        var customHtml = await (await TypePost("user", "User", "alex.morgan@example.com", "0", customStart.ToString("O"), customEnd.ToString("O"))).Content.ReadAsStringAsync();
        var customJson = System.Text.RegularExpressions.Regex.Match(customHtml, "<script type=\"application/json\" id=\"investigation-data\">(.*?)</script>").Groups[1].Value;
        var urlForm = System.Text.RegularExpressions.Regex.Match(customHtml, "<form[^>]*id=\"url-investigation-form\"[^>]*>.*?</form>", System.Text.RegularExpressions.RegexOptions.Singleline).Value;
        string UrlField(string name) => WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(urlForm, "name=\"" + name + "\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        using var urlTargets = JsonDocument.Parse(System.Text.RegularExpressions.Regex.Match(customHtml, "<script type=\"application/json\" id=\"url-investigation-targets\">(.*?)</script>").Groups[1].Value);
        Check(urlForm.Contains("action=\"/investigate/url\"") && UrlField("Query.Kind") == "URL" && UrlField("Query.Hours") == "0" &&
            UrlField("__RequestVerificationToken").Length > 0 && DateTimeOffset.Parse(UrlField("Query.Start")) == customStart &&
            DateTimeOffset.Parse(UrlField("Query.End")) == customEnd && urlTargets.RootElement.EnumerateObject().Count() == 3,
            "user inspector exposes only its iboss destinations and an antiforgery-protected URL search preserving exact bounds");
        var urlPivotHtml = await (await TypePost("url", UrlField("Query.Kind"), urlTargets.RootElement.EnumerateObject().First().Value.GetString()!,
            UrlField("Query.Hours"), UrlField("Query.Start"), UrlField("Query.End"))).Content.ReadAsStringAsync();
        using var urlPivot = JsonDocument.Parse(System.Text.RegularExpressions.Regex.Match(urlPivotHtml, "<script type=\"application/json\" id=\"investigation-data\">(.*?)</script>").Groups[1].Value);
        Check(urlPivot.RootElement.GetProperty("start").GetDateTimeOffset() == customStart && urlPivot.RootElement.GetProperty("end").GetDateTimeOffset() == customEnd &&
            urlPivot.RootElement.GetProperty("events").EnumerateArray().Select(item => item.GetProperty("account").GetString()).Distinct().Count() == 2 &&
            !urlPivotHtml.Contains("id=\"investigate-selected-url\""), "iboss URL pivot searches across users in the original time window without recursively offering itself");
        using var customResult = JsonDocument.Parse(customJson);
        Check(customResult.RootElement.GetProperty("start").GetDateTimeOffset() == customStart && customResult.RootElement.GetProperty("end").GetDateTimeOffset() == customEnd &&
            customHtml.Contains("datetime-local") && customHtml.Contains("id=\"investigation-start-utc\""), "Razor POST preserves exact custom bounds in results and re-renders the date/time fields");
        var ipForm = System.Text.RegularExpressions.Regex.Match(customHtml, "<form[^>]*id=\"ip-investigation-form\"[^>]*>.*?</form>", System.Text.RegularExpressions.RegexOptions.Singleline).Value;
        string IpField(string name) => WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(ipForm, "name=\"" + name + "\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        Check(ipForm.Contains("action=\"/investigate/ip\"") && ipForm.Contains("method=\"post\"") && IpField("__RequestVerificationToken").Length > 0 &&
            IpField("Query.Kind") == "IP" && IpField("Query.Hours") == "0" && DateTimeOffset.Parse(IpField("Query.Start")) == customStart && DateTimeOffset.Parse(IpField("Query.End")) == customEnd,
            "inspector IP confirmation posts to the IP workbench with antiforgery protection and the original evidence window");
        var emailForm = System.Text.RegularExpressions.Regex.Match(customHtml, "<form[^>]*id=\"email-investigation-form\"[^>]*>.*?</form>", System.Text.RegularExpressions.RegexOptions.Singleline).Value;
        string EmailField(string name) => WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(emailForm, "name=\"" + name + "\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        Check(emailForm.Contains("action=\"/investigate/email\"") && emailForm.Contains("method=\"post\"") && EmailField("__RequestVerificationToken").Length > 0 &&
            EmailField("Query.Kind") == "Email" && EmailField("Query.Hours") == "0" && DateTimeOffset.Parse(EmailField("Query.Start")) == customStart &&
            DateTimeOffset.Parse(EmailField("Query.End")) == customEnd && customHtml.Contains("id=\"investigate-selected-email\""),
            "inspector email action posts to Email Investigation with antiforgery protection and the exact evidence window");
        var emailPivotHtml = await (await TypePost("email", EmailField("Query.Kind"), "Invoice review", EmailField("Query.Hours"),
            EmailField("Query.Start"), EmailField("Query.End"), "Subject")).Content.ReadAsStringAsync();
        var addressForm = System.Text.RegularExpressions.Regex.Match(customHtml, "<form[^>]*id=\"email-address-form\"[^>]*>.*?</form>", System.Text.RegularExpressions.RegexOptions.Singleline).Value;
        string AddressField(string name) => WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(addressForm, "name=\"" + name + "\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        Check(addressForm.Contains("action=\"/investigate/email\"") && addressForm.Contains("method=\"post\"") && AddressField("__RequestVerificationToken").Length > 0 &&
            AddressField("Query.Kind") == "Email" && AddressField("Query.EmailField") == "SenderOrRecipient" && AddressField("Query.Hours") == "0" &&
            DateTimeOffset.Parse(AddressField("Query.Start")) == customStart && DateTimeOffset.Parse(AddressField("Query.End")) == customEnd &&
            emailPivotHtml.Contains("id=\"email-address-dialog\""), "shared email-address confirmation is available on results and posts sender-or-recipient searches with antiforgery and exact evidence bounds");
        Check(emailPivotHtml.Contains("<h1>Email Investigation</h1>") && emailPivotHtml.Contains("id=\"email-results-title\"") &&
            emailPivotHtml.Contains("value=\"Subject\" selected=\"selected\"") && emailPivotHtml.Contains("Invoice review") && !emailPivotHtml.Contains("id=\"investigate-selected-email\""),
            "inspector email search opens the subject results list without recursively offering the user-only action");
        var ipPivotHtml = await (await TypePost("ip", IpField("Query.Kind"), "203.0.113.84", IpField("Query.Hours"), IpField("Query.Start"), IpField("Query.End"))).Content.ReadAsStringAsync();
        using var ipPivotResult = JsonDocument.Parse(System.Text.RegularExpressions.Regex.Match(ipPivotHtml, "<script type=\"application/json\" id=\"investigation-data\">(.*?)</script>").Groups[1].Value);
        Check(ipPivotHtml.Contains("<h1>IP Investigation</h1>") && ipPivotResult.RootElement.GetProperty("account").GetString() == "203.0.113.84" &&
            ipPivotResult.RootElement.GetProperty("start").GetDateTimeOffset() == customStart && ipPivotResult.RootElement.GetProperty("end").GetDateTimeOffset() == customEnd,
            "confirming an inspector IP opens its results with the exact original time window");
        var invalidWindowHtml = await (await TypePost("user", "User", "alex.morgan@example.com", "0", customEnd.ToString("O"), customStart.ToString("O"))).Content.ReadAsStringAsync();
        Check(invalidWindowHtml.Contains("must be after") && !invalidWindowHtml.Contains("id=\"investigation-data\""), "invalid custom dates render a validation error without running an investigation");
        async Task<HttpResponseMessage> GraphPost(string account, string? networkVersion = null, string path = "/SignIns")
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path) {
                Content = new FormUrlEncodedContent(new Dictionary<string, string> {
                    ["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrfValue), ["Query.Account"] = account,
                    ["Query.Start"] = DateTimeOffset.UtcNow.AddHours(-1).ToString("O"), ["Query.End"] = DateTimeOffset.UtcNow.ToString("O"),
                    ["NetworkPolicyVersion"] = networkVersion ?? factory.Services.GetRequiredService<AuthenticationNetworks>().Current.Version
                })
            };
            request.Headers.Add("Cookie", CookieValue() + "; " + csrfCookie);
            return await web.SendAsync(request);
        }
        var graphInvalid = await GraphPost("alex");
        Check(graphInvalid.StatusCode == HttpStatusCode.BadRequest, "Graph endpoint rejects a bare username with valid authorization and antiforgery");
        Check((await GraphPost("alex", path: "/SafeLinks")).StatusCode == HttpStatusCode.BadRequest, "Safe Links handler validates exact UPN");
        Check((await GraphPost("alex@example.com", "stale", "/SafeLinks")).StatusCode == HttpStatusCode.Conflict, "Safe Links rejects stale network ranges before querying");
        var clicksAllowed = await GraphPost("alex@example.com", path: "/SafeLinks");
        var clicksJson = await clicksAllowed.Content.ReadAsStringAsync();
        using var clicksResult = JsonDocument.Parse(clicksJson);
        Check(clicksAllowed.StatusCode == HttpStatusCode.OK && clicksAllowed.Headers.CacheControl?.NoStore == true &&
            clicksResult.RootElement.GetProperty("events")[0].GetProperty("source").GetString() == "microsoft_graph_defender" &&
            !clicksJson.Contains("test-token") && !clicksJson.Contains("test-placeholder"), "authorized Safe Links route returns uncached click evidence without credentials");
        var graphAllowed = await GraphPost("alex@example.com");
        var graphJson = await graphAllowed.Content.ReadAsStringAsync();
        using var graphResult = JsonDocument.Parse(graphJson);
        Check(graphAllowed.StatusCode == HttpStatusCode.OK && graphResult.RootElement.GetProperty("events").GetArrayLength() == 1 &&
            graphResult.RootElement.GetProperty("events")[0].GetProperty("source").GetString() == "microsoft_graph" &&
            graphAllowed.Headers.CacheControl?.NoStore == true && !graphJson.Contains("test-token") && !graphJson.Contains("test-placeholder"),
            "authorized Graph POST returns normalized uncached evidence without credentials");
        using var settingsCsrf = new HttpRequestMessage(HttpMethod.Post, "/Settings?handler=Networks") { Content = new FormUrlEncodedContent([]) };
        settingsCsrf.Headers.Add("Cookie", CookieValue());
        Check((await web.SendAsync(settingsCsrf)).StatusCode == HttpStatusCode.BadRequest, "network settings saves require antiforgery protection");
        var configuredNetworks = factory.Services.GetRequiredService<AuthenticationNetworks>();
        var previousVersion = configuredNetworks.Current.Version;
        async Task<HttpResponseMessage> SettingsPost(string ranges, string label = "Internal Address", string? classification = "true")
        {
            var fields = new Dictionary<string, string> { ["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrfValue), ["Version"] = previousVersion };
            foreach (var (cidr, i) in ranges.Split('\n').Select((cidr, i) => (cidr, i)))
            {
                fields[$"NetworkRanges[{i}].Cidr"] = cidr;
                fields[$"NetworkRanges[{i}].Label"] = label;
                if (classification is not null) fields[$"NetworkRanges[{i}].IsInternal"] = classification;
            }
            using var request = new HttpRequestMessage(HttpMethod.Post, "/Settings?handler=Networks") { Content = new FormUrlEncodedContent(fields) };
            request.Headers.Add("Cookie", CookieValue() + "; " + csrfCookie);
            return await web.SendAsync(request);
        }
        var invalidSettings = await SettingsPost("invalid");
        Check(invalidSettings.StatusCode == HttpStatusCode.OK && (await invalidSettings.Content.ReadAsStringAsync()).Contains("Invalid CIDR range") &&
            configuredNetworks.Current.Version == previousVersion, "invalid settings are displayed without changing the active list");
        Check((await SettingsPost("8.8.8.0/24", "")).StatusCode == HttpStatusCode.OK &&
            (await SettingsPost("8.8.8.0/24", "Missing ownership", null)).StatusCode == HttpStatusCode.OK && configuredNetworks.Current.Version == previousVersion,
            "network editor requires names and an explicit internal or external classification");
        var validSettings = await SettingsPost(string.Join('\n', AuthenticationNetworkChecks.Ranges.Append("198.51.100.0/24")), "<DMZ> & office");
        Check(validSettings.StatusCode == HttpStatusCode.Redirect && configuredNetworks.Current.Ranges.Contains("198.51.100.0/24") &&
            configuredNetworks.Current.Networks.All(n => n.Label == "<DMZ> & office" && n.IsInternal) &&
            File.Exists(Path.Combine(factory.NetworkSettingsFolder, "networks.json")), "authorized Connections save persists validated ranges, names and classification");
        using var settingsGet = new HttpRequestMessage(HttpMethod.Get, "/Settings?section=networks");
        settingsGet.Headers.Add("Cookie", CookieValue());
        var settingsHtml = await (await web.SendAsync(settingsGet)).Content.ReadAsStringAsync();
        Check(settingsHtml.Contains("Find a setting") && settingsHtml.Contains("Named networks"), "Settings offers searchable category navigation around the network editor");
        Check(settingsHtml.Contains("&lt;DMZ&gt; &amp; office") && !settingsHtml.Contains("value=\"<DMZ>"), "saved custom network names render as encoded form values");
        Check((await GraphPost("alex@example.com", previousVersion)).StatusCode == HttpStatusCode.Conflict,
            "Graph refuses to mix new network settings with an investigation using the previous list");
        ((ClaimsIdentity)signedIn.Identity!).AddClaim(new Claim("oid", "cache-owner"));
        var savedQuery = new InvestigationQuery { Account = "saved-evidence@example.com", Hours = 0, Start = customStart, End = customEnd };
        var savedResult = new InvestigationResult(savedQuery.Account, customStart, customEnd, false,
            [new("saved-event", customStart, "Saved evidence sentinel", "No new provider query", "low", "test", false, savedQuery.Account, [], [], JsonSerializer.SerializeToElement(new { saved = true }))], ["Incomplete evidence sentinel"], 1) {
                NetworkPolicyVersion = configuredNetworks.Current.Version };
        var resultCache = factory.Services.GetRequiredService<InvestigationCache>();
        var savedInvestigation = resultCache.Save(signedIn, savedQuery, savedResult)!;
        async Task<HttpResponseMessage> SavedGet(string path)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, path);
            request.Headers.Add("Cookie", CookieValue() + "; " + csrfCookie);
            return await web.SendAsync(request);
        }
        var savedResponse = await SavedGet("/investigate/user?investigation=" + savedInvestigation.Id);
        await EmailMessageChecks.Routes(resultCache, signedIn, configuredNetworks.Current.Version, SavedGet, Check);
        var savedHtml = await savedResponse.Content.ReadAsStringAsync();
        await InvestigationProgressChecks.Routes(web, resultCache, signedIn, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, savedInvestigation, Check);
        await IpFeedControlChecks.Routes(web, factory.Services, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, Check);
        await SettingsChecks.Routes(web, factory.Services, signedIn, () => CookieValue() + "; " + csrfCookie, Check);
        await ServerRestartChecks.Routes(web, factory.Services, signedIn, () => CookieValue() + "; " + csrfCookie, Check);
        await CustomIpSourceChecks.Routes(web, factory.Services, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, Check);
        await ResourceResponseChecks.Routes(web,factory.Services,signedIn,()=>CookieValue()+"; "+csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value,Check);
        await RemediationChecks.Routes(web, factory.Services, signedIn, () => CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, savedInvestigation, Check);
        await EmailNavigationChecks.Routes(web, resultCache, signedIn, configuredNetworks.Current.Version, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, Check);
        await FileInvestigationChecks.Routes(web, resultCache, signedIn, configuredNetworks.Current.Version, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, Check);
        await EmailSummaryChecks.Routes(web, resultCache, signedIn, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, Check);
        await EmailHeaderChecks.Routes(web, resultCache, signedIn, configuredNetworks.Current.Version, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, Check);
        await EmailDiagnosticChecks.Routes(web, resultCache, signedIn, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, Check);
        await PhishingChecks.Routes(web, resultCache, signedIn, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, Check);
        Check(savedResponse.StatusCode == HttpStatusCode.OK && savedHtml.Contains("Saved evidence sentinel") && savedHtml.Contains("Incomplete evidence sentinel") &&
            savedHtml.Contains("Refresh evidence") && savedResponse.Headers.CacheControl?.NoStore == true, "authorized cache GET restores exact evidence and warnings without executing a new demo/provider search");
        await ViewPreferenceChecks.Routes(web, CookieValue() + "; " + csrfCookie,
            System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value, Check);
        Check(savedHtml.Contains("<details id=\"user-sign-in-logs\" class=\"panel user-sign-in-logs\" data-dashboard-widget=\"sign-in-logs\">") &&
            savedHtml.IndexOf("id=\"user-sign-in-logs\"", StringComparison.Ordinal) > savedHtml.IndexOf("id=\"behavior-actions\"", StringComparison.Ordinal) &&
            savedHtml.IndexOf("id=\"user-sign-in-logs\"", StringComparison.Ordinal) < savedHtml.IndexOf("class=\"evidence-workbench\"", StringComparison.Ordinal),
            "user sign-in table starts collapsed below both visualization columns and above the investigation timeline");
        var returnToUser = await SavedGet("/investigate/user");
        Check(returnToUser.StatusCode == HttpStatusCode.Redirect && returnToUser.Headers.Location!.ToString().Contains(savedInvestigation.Id), "sidebar navigation reopens the investigator's latest result for that type");
        var savedCsrf = System.Text.RegularExpressions.Regex.Match(savedHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        using var refreshRequest = new HttpRequestMessage(HttpMethod.Post, "/investigate/user") { Content = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["__RequestVerificationToken"] = WebUtility.HtmlDecode(savedCsrf), ["Query.Kind"] = "User", ["Query.Account"] = savedQuery.Account,
            ["Query.Hours"] = "0", ["Query.Start"] = customStart.ToString("O"), ["Query.End"] = customEnd.ToString("O") }) };
        refreshRequest.Headers.Add("Cookie", CookieValue() + "; " + csrfCookie);
        var refreshResponse = await web.SendAsync(refreshRequest);
        Check(refreshResponse.StatusCode == HttpStatusCode.Redirect && refreshResponse.Headers.Location!.ToString().Contains("investigation=") &&
            !refreshResponse.Headers.Location.ToString().Contains(savedInvestigation.Id), "explicit refresh performs a fresh search and redirects to a new saved-result GET");
        Check(!(await (await SavedGet("/investigate/ip?investigation=" + savedInvestigation.Id)).Content.ReadAsStringAsync()).Contains("Saved evidence sentinel"), "a saved user investigation cannot be restored under another search type");
        ((ClaimsIdentity)signedIn.Identity!).RemoveClaim(signedIn.FindFirst("oid")!);
        ((ClaimsIdentity)signedIn.Identity!).AddClaim(new Claim("oid", "other-investigator"));
        Check(!(await (await SavedGet("/investigate/user?investigation=" + savedInvestigation.Id)).Content.ReadAsStringAsync()).Contains("Saved evidence sentinel"), "another authorized investigator cannot read a guessed saved-result URL");
        var staleInvestigation = resultCache.Save(signedIn, savedQuery, savedResult with { NetworkPolicyVersion = "old-policy" })!;
        var staleHtml = await (await SavedGet("/investigate/user?investigation=" + staleInvestigation.Id)).Content.ReadAsStringAsync();
        Check(staleHtml.Contains("Network ranges changed") && !staleHtml.Contains("Saved evidence sentinel"), "cached evidence requires a fresh search after network classification settings change");
        Directory.Delete(factory.NetworkSettingsFolder, recursive: true);
        Check(factory.Services.GetRequiredService<IOptions<AdluminOptions>>().Value.IsValid(), "real configuration binds without duplicate endpoint defaults");
        Console.WriteLine($"{passed} checks passed.");
    }

    private sealed class StubHandler(params HttpResponseMessage[] responses) : HttpMessageHandler
    {
        private readonly Queue<HttpResponseMessage> queue = new(responses);
        public List<string> Urls { get; } = [];
        public List<string> Keys { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Urls.Add(request.RequestUri!.PathAndQuery);
            Keys.Add(request.Headers.GetValues("x-api-key").Single());
            if (queue.Count == 0) throw new Exception("Unexpected extra request.");
            return Task.FromResult(queue.Dequeue());
        }
    }

    private sealed class EntraFactory : WebApplicationFactory<Program>
    {
        public string NetworkSettingsFolder { get; } = Path.Combine(Path.GetTempPath(), "bifrost-network-route-check-" + Guid.NewGuid().ToString("N"));
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseContentRoot(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../src/Bifrost")));
            builder.UseEnvironment("Testing");
            builder.UseSetting("Storage:DataDirectory", NetworkSettingsFolder);
            builder.UseSetting("IpReputation:Enabled", "false");
            builder.UseSetting("ApplePrivateRelay:Enabled", "false");
            builder.UseSetting("Authentication:EntraEnabled", "true");
            builder.UseSetting("AzureAd:TenantId", "11111111-1111-1111-1111-111111111111");
            builder.UseSetting("AzureAd:ClientId", "22222222-2222-2222-2222-222222222222");
            builder.UseSetting("AzureAd:ClientSecret", "test-placeholder");
            builder.ConfigureServices(services =>
            {
                services.AddSingleton(new AuthenticationNetworks(Path.Combine(NetworkSettingsFolder, "networks.json"), AuthenticationNetworkChecks.Ranges));
                services.AddSingleton(new IpFeedSettings(Path.Combine(NetworkSettingsFolder, "ip-feed-settings.json")));
                services.AddSingleton(new EvidenceLocker(Path.Combine(NetworkSettingsFolder, "locker"), TimeProvider.System));
                services.AddSingleton(new ManagedIpBlocklist(Path.Combine(NetworkSettingsFolder, "blocklists")));
                services.AddSingleton(new UserViewPreferences(Path.Combine(NetworkSettingsFolder, "user-views"), new(false)));
                services.AddSingleton(new RemediationStore(Path.Combine(NetworkSettingsFolder, "remediation")));
                services.AddSingleton<ServerRestart>(provider=>new(new ServerRestartChecks.Lifetime(),provider.GetRequiredService<SecureSettings>(),provider.GetRequiredService<AccessMode>(),provider.GetRequiredService<IConfiguration>(),new ServerRestartChecks.HeldClock()));
                Microsoft.Extensions.DependencyInjection.Extensions.ServiceCollectionDescriptorExtensions.RemoveAll<IRemediationDirectory>(services);
                services.AddSingleton<IRemediationDirectory>(new RemediationChecks.DirectoryStub("Entra", new("Entra", "33333333-3333-3333-3333-333333333333", "saved-evidence@example.com", "Synthetic user", true, DateTimeOffset.UtcNow)));
                services.AddHttpClient("GraphIdentity").ConfigurePrimaryHttpMessageHandler(() => new GraphRouteHandler());
                services.AddHttpClient("GraphSignIns").ConfigurePrimaryHttpMessageHandler(() => new GraphRouteHandler());
                services.AddHttpClient("GraphSafeLinks").ConfigurePrimaryHttpMessageHandler(() => new GraphRouteHandler());
            });
            builder.ConfigureServices(services => services.PostConfigure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, options =>
            {
                // Fixed metadata keeps this protocol check offline; no real tenant or credentials are used.
                options.Configuration = new OpenIdConnectConfiguration
                {
                    Issuer = "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0",
                    AuthorizationEndpoint = "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/authorize",
                    TokenEndpoint = "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/token"
                };
                options.ConfigurationManager = new Microsoft.IdentityModel.Protocols.StaticConfigurationManager<OpenIdConnectConfiguration>(options.Configuration);
            }));
        }
    }

    private sealed class TimeoutHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new TaskCanceledException("Simulated timeout");
    }

    private sealed class GraphRouteHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Json(request.RequestUri!.Host == "login.microsoftonline.com" ? "{\"access_token\":\"test-token\"}" :
                request.RequestUri.AbsolutePath.EndsWith("runHuntingQuery") ? JsonSerializer.Serialize(new { results = new[] { new {
                    Timestamp = DateTimeOffset.UtcNow.AddMinutes(-10), AccountUpn = "alex@example.com", ActionType = "ClickAllowed", Url = "https://example.test/" } } }) :
                JsonSerializer.Serialize(new { value = new[] { new { id = "route-test", userPrincipalName = "alex@example.com",
                    createdDateTime = DateTimeOffset.UtcNow.AddMinutes(-10), appDisplayName = "Bifrost", status = new { errorCode = 0 } } } })));
    }
}
