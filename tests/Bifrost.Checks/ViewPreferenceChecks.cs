using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class ViewPreferenceChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        var folder = Path.Combine(Path.GetTempPath(), "bifrost-view-check-" + Guid.NewGuid().ToString("N"));
        ClaimsPrincipal User(string id, string tenant = "tenant", string issuer = "issuer") => new(new ClaimsIdentity(
            new[] { new Claim("oid", id), new Claim("tid", tenant), new Claim("iss", issuer) }, "test"));
        var store = new UserViewPreferences(folder, new(false));
        var user = User("one");
        const string scope = "/Index:User";
        var value = new ViewPreferences([new("inspector", 12, 500), new("timeline", 7, null)], new() { ["widget:user-behavior"] = true, ["widget:sign-in-logs"] = false });
        check((await store.ReadAsync(user, scope)).Widgets.Length == 0, "a new investigator starts with the default view");
        await store.SaveAsync(user, scope, value);
        var reopened = await new UserViewPreferences(folder, new(false)).ReadAsync(user, scope);
        check(reopened.Widgets.SequenceEqual(value.Widgets) && reopened.Collapsed["widget:user-behavior"] && !reopened.Collapsed["widget:sign-in-logs"],
            "panel order, width, height and expanded/collapsed defaults survive a server restart");
        foreach (var other in new[] { User("two"), User("one", "other-tenant"), User("one", issuer: "other-issuer") })
            check((await store.ReadAsync(other, scope)).Widgets.Length == 0, "saved views are isolated by authenticated subject, tenant and issuer");
        check((await store.ReadAsync(user, "/Index:Email")).Widgets.Length == 0, "email and user investigation layouts do not overwrite each other");
        var denied = false;
        try { await store.SaveAsync(new ClaimsPrincipal(), scope, value); } catch (UnauthorizedAccessException) { denied = true; }
        check(denied, "live view preferences cannot be written without an authenticated identity");
        foreach (var invalid in new[] {
            value with { Widgets = [new("unknown", 7, null)] }, value with { Widgets = [new("timeline", 13, 500)] },
            value with { Widgets = [new("timeline", 7, -10)] }, value with { Widgets = [new("timeline", 7, 1601)] },
            value with { Widgets = [new("timeline", 7, null), new("timeline", 5, null)] },
            value with { Collapsed = new() { ["<script>"] = true } }
        }) check(!UserViewPreferences.Valid(invalid), "invalid widget dimensions, duplicate IDs and unsafe collapse keys are rejected");
        check(!UserViewPreferences.ValidScope("../../other") && !UserViewPreferences.ValidScope("/Index:Unknown") &&
            !UserViewPreferences.ValidScope("/Index?account=person@example.com"), "view scopes cannot include traversal, account data or arbitrary investigation types");
        await store.SaveAsync(user, "/Index:Email", value);
        await store.SaveAsync(user, scope, ViewPreferences.Default);
        check((await store.ReadAsync(user, scope)).Collapsed.Count == 0 && (await store.ReadAsync(user, "/Index:Email")).Widgets.Length == 2,
            "reset clears only the current user's current view");
        check(Directory.GetFiles(folder, "*.tmp", SearchOption.AllDirectories).Length == 0 &&
            Directory.GetFiles(folder, "*.json", SearchOption.AllDirectories).All(path => !path.Contains("one")),
            "atomic preference saves leave no temporary files and do not use raw identity in filenames");
        Directory.Delete(folder, recursive: true);
    }

    public static async Task Routes(HttpClient web, string cookie, string csrf, Action<bool, string> check)
    {
        const string url = "/ViewPreferences?scope=%2FIndex%3AUser";
        check((await web.GetAsync(url)).StatusCode == HttpStatusCode.Redirect, "view preferences require investigator authentication");
        async Task<HttpResponseMessage> Send(HttpMethod method, object? value = null, bool token = true)
        {
            using var request = new HttpRequestMessage(method, url);
            request.Headers.Add("Cookie", cookie);
            if (token) request.Headers.Add("RequestVerificationToken", WebUtility.HtmlDecode(csrf));
            if (value is not null) request.Content = JsonContent.Create(value);
            return await web.SendAsync(request);
        }
        var value = new ViewPreferences([new("timeline", 12, 440)], new() { ["widget:sign-in-logs"] = false });
        check((await Send(HttpMethod.Post, value, false)).StatusCode == HttpStatusCode.BadRequest, "view preference writes enforce antiforgery");
        check((await Send(HttpMethod.Post, value)).StatusCode == HttpStatusCode.OK, "an investigator can save their own view through the protected JSON endpoint");
        using var response = await Send(HttpMethod.Get);
        var loaded = await response.Content.ReadFromJsonAsync<ViewPreferences>();
        check(response.Headers.CacheControl?.NoStore == true && loaded?.Widgets.Single().Height == 440 && loaded.Collapsed["widget:sign-in-logs"] == false,
            "preference responses are private and restore persisted layout and disclosure state");
        check((await Send(HttpMethod.Post, value with { Widgets = [new("timeline", 100, 440)] })).StatusCode == HttpStatusCode.BadRequest,
            "invalid JSON preference values cannot replace the saved view");
        check((await Send(HttpMethod.Post, ViewPreferences.Default)).StatusCode == HttpStatusCode.OK, "reset uses the same protected save endpoint");
    }
}
