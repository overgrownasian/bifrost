using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.RegularExpressions;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

internal static class ManagedIpBlocklistChecks
{
    public static void Run(Action<bool, string> check)
    {
        var folder = Path.Combine(Path.GetTempPath(), "bifrost-blocklist-check-" + Guid.NewGuid().ToString("N"));
        var list = new ManagedIpBlocklist(folder);
        check(list.Read().Text == "", "new managed blocklist starts empty without invented placeholder IPs");
        var count = list.Add(" 203.0.113.42 \r\n::ffff:203.0.113.42\n2001:0db8:0:0::1\n2001:db8::1\n10.1.2.3\n", "Private incident note");
        var snapshot = list.Read();
        check(count == 3 && snapshot.Addresses.SequenceEqual(new[] { "10.1.2.3", "2001:db8::1", "203.0.113.42" }), "blocklist deduplicates mapped IPv4 and equivalent IPv6 while accepting private addresses explicitly selected by the investigator");
        var file = Path.Combine(folder, "managed-ip-blocklist.json");
        var bytes = File.ReadAllBytes(file);
        check(Encoding.UTF8.GetString(bytes).Contains("Private incident note") && !snapshot.Text.Contains("Private") &&
            !bytes.Take(3).SequenceEqual(new byte[] { 239, 187, 191 }) && snapshot.Text == "10.1.2.3\n2001:db8::1\n203.0.113.42\n",
            "private notes persist separately from the IP-only UTF-8 export");
        check(new ManagedIpBlocklist(folder).Read().Version == snapshot.Version && list.Add("203.0.113.42") == 0, "managed list survives service restarts and duplicate additions are idempotent");
        list.Add("203.0.113.42", "Replacement");
        check(list.Read().Entries.Single(e => e.Address == "203.0.113.42").Note == "Private incident note", "duplicate additions preserve existing private notes");
        list.UpdateNote("203.0.113.42", "Updated private note\n<script>inert</script>", snapshot.Version);
        check(list.Read().Text == snapshot.Text && list.Read().Version != snapshot.Version &&
            new ManagedIpBlocklist(folder).Read().Entries.Single(e => e.Address == "203.0.113.42").Note.Contains("<script>"),
            "note edits persist while leaving the public IP text unchanged");
        try { list.UpdateNote("203.0.113.42", "lost edit", snapshot.Version); throw new Exception("Stale edit accepted"); }
        catch (InvalidOperationException) { check(!list.Read().Entries.Any(e => e.Note == "lost edit"), "stale note edits cannot overwrite another investigator's change"); }
        snapshot = list.Read();
        try { list.Add("198.51.100.99", new string('x', ManagedIpBlocklist.MaxNoteLength + 1)); throw new Exception("Oversized note accepted"); }
        catch (FormatException) { check(list.Read().Version == snapshot.Version, "invalid note prevents publishing its address"); }
        foreach (var invalid in new[] { "127.1", "012.0.0.1", "4294967295", "1.2.3.4/24", "1.2.3.4:443", "https://example.com", "[2001:db8::1]", "fe80::1%3", "1.2.3.4-1.2.3.8", "1.2.3.4 # note", "<script>" })
        {
            try { list.Add("198.51.100.1\n" + invalid); throw new Exception("Invalid input accepted"); }
            catch (FormatException) { check(list.Read().Version == snapshot.Version, "invalid blocklist entry rejects the complete batch: " + invalid); }
        }
        Parallel.For(1, 21, i => list.Add("198.51.100." + i));
        check(list.Read().Addresses.Count == 23, "concurrent additions preserve all existing and new addresses");
        try { list.Remove("203.0.113.42", snapshot.Version); throw new Exception("Stale removal accepted"); }
        catch (InvalidOperationException) { check(list.Read().Addresses.Contains("203.0.113.42"), "stale removal cannot discard another investigator's change"); }
        list.Remove("203.0.113.42", list.Read().Version);
        check(!new ManagedIpBlocklist(folder).Read().Addresses.Contains("203.0.113.42"), "removal updates durable addresses and notes");
        using (var held = new FileStream(Path.Combine(folder, "write.lock"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            try { new ManagedIpBlocklist(folder).Add("198.51.100.99"); throw new Exception("Lock ignored"); }
            catch (IOException) { check(!list.Read().Addresses.Contains("198.51.100.99"), "a second worker cannot overwrite a locked blocklist"); }
        }
        var prior = File.ReadAllText(file);
        File.WriteAllText(file, "not-json");
        check(ManagedIpBlocklist.Feed(list, new(false)) is Microsoft.AspNetCore.Http.IStatusCodeHttpResult { StatusCode: 503 }, "invalid stored data returns a failed feed response instead of an empty successful blocklist");
        try { list.Add("198.51.100.99"); throw new Exception("Corrupt list replaced"); }
        catch (FormatException) { check(File.ReadAllText(file) == "not-json", "unreadable saved entries are not silently discarded by an update"); }
        File.WriteAllText(file, prior);
        var last = new ManagedIpBlocklist(Path.Combine(folder, "last")); last.Add("203.0.113.1"); last.Remove("203.0.113.1", last.Read().Version);
        check(last.Read().Text == "" && new ManagedIpBlocklist(Path.Combine(folder, "last")).Read().Entries.Count == 0, "removing the final IP persists an empty list with no placeholder address");
        var demoPage = new Bifrost.Pages.BlocklistModel(last, new(true)) { Entries = "203.0.113.42" };
        check(demoPage.OnPostAdd() is Microsoft.AspNetCore.Mvc.StatusCodeResult { StatusCode: 403 } &&
            demoPage.OnPostRemove() is Microsoft.AspNetCore.Mvc.StatusCodeResult { StatusCode: 403 } &&
            demoPage.OnPostNote() is Microsoft.AspNetCore.Mvc.StatusCodeResult { StatusCode: 403 } &&
            ManagedIpBlocklist.Feed(last, new(true)) is Microsoft.AspNetCore.Http.IStatusCodeHttpResult { StatusCode: 404 }, "local demo cannot modify or publish the real managed blocklist");
        Reputation(folder, list, check);
        var bounded = new ManagedIpBlocklist(Path.Combine(folder, "size-limit"));
        bounded.Add("203.0.113.1", "Keep this entry");
        var boundedVersion = bounded.Read().Version;
        try
        {
            bounded.Add(string.Join('\n', Enumerable.Range(0, 3000).Select(i => $"10.0.{i / 256}.{i % 256}")), new string('\u2603', 1000));
            throw new Exception("Oversized storage accepted");
        }
        catch (FormatException error)
        {
            check(error.Message.Contains("storage limit") && bounded.Read().Version == boundedVersion,
                "large encoded notes cannot replace the saved list with a file that exceeds its readable size limit");
        }
    }

    private sealed class NoRequests : IHttpClientFactory
    { public HttpClient CreateClient(string name) => throw new Exception("Managed checks must not request external services"); }

    private static void Reputation(string folder, ManagedIpBlocklist list, Action<bool, string> check)
    {
        list.Add("8.8.8.8\n2001:4860:4860::8888\n10.1.2.3", "Secret case note");
        var service = new IpReputationService(new NoRequests(), Options.Create(new IpReputationOptions { Enabled = false }), folder, list);
        var policy = new AuthenticationNetworks(Path.Combine(folder, "networks.json"), ["8.8.8.0/24"]).Current;
        var original = new InvestigationResult("subject", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow, false, [], [], 0);
        foreach (var ip in new[] { "8.8.8.8", "::ffff:8.8.8.8", "2001:4860:4860:0:0:0:0:8888", "10.1.2.3" })
        {
            var result = service.Enrich(original, policy, ip);
            check(result.IpReputations[ip].Matches.Single().Source == "Bifrost IP blocklist" && result.IpReputations[ip].Status == "listed" &&
                result.ReputationFeeds.Single().Entries == list.Read().Addresses.Count && !System.Text.Json.JsonSerializer.Serialize(result).Contains("Secret case note"),
                "managed source matches canonical public, internal, private and IPv6 addresses without exposing notes: " + ip);
        }
        var privateResult = service.Enrich(original, policy, "10.1.2.3").IpReputations["10.1.2.3"];
        check(!privateResult.CanCheckAbuseIpDb && !privateResult.PublicFeedsApplicable, "private addresses only use the local managed check");
        list.Remove("8.8.8.8", list.Read().Version);
        check(service.Enrich(original, policy, "8.8.8.8").IpReputations["8.8.8.8"].Status == "not-listed", "managed removal takes effect on the next enrichment without restarting or downloading");
        var file = Path.Combine(folder, "managed-ip-blocklist.json");
        var saved = File.ReadAllText(file);
        File.WriteAllText(file, "invalid");
        var unavailable = service.Enrich(original, policy, "8.8.8.8");
        check(unavailable.ReputationFeeds.Single().Status == "Unavailable" && unavailable.IpReputations["8.8.8.8"].Status == "unknown", "unreadable managed list cannot be marked clear");
        File.WriteAllText(file, saved);
    }

    public static async Task Routes(HttpClient web, IServiceProvider services, CookieAuthenticationOptions cookie, Action<bool, string> check)
    {
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim("name", "Blocklist test"), new Claim("roles", "Bifrost.Investigator"), new Claim("tid", "test-tenant"), new Claim("oid", "blocklist-editor")], "test", "name", "roles"));
        string Ticket(ClaimsPrincipal principal) => cookie.Cookie.Name + "=" + cookie.TicketDataFormat.Protect(new AuthenticationTicket(principal, new AuthenticationProperties(), "Cookies"));
        async Task<HttpResponseMessage> Send(string url, Dictionary<string, string>? values = null, string csrfCookie = "", ClaimsPrincipal? actor = null)
        {
            using var request = new HttpRequestMessage(values is null ? HttpMethod.Get : HttpMethod.Post, url);
            if (values is not null) request.Content = new FormUrlEncodedContent(values);
            request.Headers.Add("Cookie", Ticket(actor ?? user) + (csrfCookie.Length > 0 ? "; " + csrfCookie : ""));
            return await web.SendAsync(request);
        }
        var list = services.GetRequiredService<ManagedIpBlocklist>();
        check((await web.GetAsync("/Blocklist")).StatusCode == HttpStatusCode.Redirect, "blocklist management requires sign-in");
        var unprivileged = new ClaimsPrincipal(new ClaimsIdentity([new Claim("name", "No role")], "test", "name", "roles"));
        var denied = await Send("/Blocklist", actor: unprivileged);
        check(denied.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Forbidden, "signed-in users without investigator role cannot manage the blocklist");
        var page = await Send("/Blocklist"); var html = await page.Content.ReadAsStringAsync();
        check(page.StatusCode == HttpStatusCode.OK && html.Contains("Add IP addresses") && html.Contains(ManagedIpBlocklist.FeedPath), "blocklist page renders manual entry and public EDL source URL");
        var token = WebUtility.HtmlDecode(Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value);
        var csrfCookie = string.Join("; ", page.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]));
        check((await Send("/Blocklist?handler=Add", new() { ["Entries"] = "203.0.113.42" })).StatusCode == HttpStatusCode.BadRequest && list.Read().Addresses.Count == 0, "blocklist additions require antiforgery even for investigators");
        async Task<HttpResponseMessage> Post(string handler, Dictionary<string, string> values) { values["__RequestVerificationToken"] = token; return await Send("/Blocklist?handler=" + handler, values, csrfCookie); }
        check((await web.GetAsync("/Blocklist?handler=Add&Entries=203.0.113.42")).StatusCode == HttpStatusCode.Redirect && list.Read().Addresses.Count == 0, "GET links cannot mutate the blocklist");
        await Post("Add", new() { ["Entries"] = "203.0.113.42\n2001:db8::42", ["Note"] = "Private case <script>alert(1)</script>", ["ReturnUrl"] = "https://example.org/escape" });
        var feed = await web.GetAsync(ManagedIpBlocklist.FeedPath);
        check(feed.StatusCode == HttpStatusCode.OK && feed.Headers.Location is null && feed.Content.Headers.ContentType?.MediaType == "text/plain" && feed.Headers.CacheControl?.NoStore == true &&
            await feed.Content.ReadAsStringAsync() == "2001:db8::42\n203.0.113.42\n", "anonymous EDL fetch returns exact uncached text without password or Entra redirect");
        var notedPage = await (await Send("/Blocklist")).Content.ReadAsStringAsync();
        check(notedPage.Contains("Private case &lt;script&gt;") && !notedPage.Contains("<script>alert(1)</script>"), "notes display as escaped private text inside authenticated management");
        var noteVersion = list.Read().Version;
        check((await Send("/Blocklist?handler=Note", new() { ["Address"] = "203.0.113.42", ["Note"] = "CSRF", ["Version"] = noteVersion })).StatusCode == HttpStatusCode.BadRequest &&
            list.Read().Version == noteVersion, "editing private notes requires antiforgery");
        await Post("Note", new() { ["Address"] = "203.0.113.42", ["Note"] = "Edited private note", ["Version"] = noteVersion });
        check(list.Read().Entries.Single(e => e.Address == "203.0.113.42").Note == "Edited private note" &&
            await (await web.GetAsync(ManagedIpBlocklist.FeedPath)).Content.ReadAsStringAsync() == "2001:db8::42\n203.0.113.42\n",
            "authenticated note edits do not change or leak into the public feed");
        check((await web.PostAsync(ManagedIpBlocklist.FeedPath, new StringContent("1.1.1.1"))).StatusCode != HttpStatusCode.OK && list.Read().Addresses.Count == 2, "public EDL endpoint is read-only");
        var redirect = await Post("Add", new() { ["Entries"] = "203.0.113.42", ["ReturnUrl"] = "//example.org/escape" });
        check(redirect.Headers.Location?.OriginalString == "/Blocklist", "blocklist actions reject external return URLs");
        var invalid = await Post("Add", new() { ["Entries"] = "198.51.100.99\n<script>" });
        check(invalid.StatusCode == HttpStatusCode.OK && !(await invalid.Content.ReadAsStringAsync()).Contains("<script>") && list.Read().Addresses.Count == 2, "invalid batch redisplays escaped input without publishing partial changes");
        var policy = services.GetRequiredService<AuthenticationNetworks>().Current;
        var capture = services.GetRequiredService<InvestigationCache>().Save(user, new() { Kind = InvestigationKind.IP, Account = "198.51.100.42" },
            new("198.51.100.42", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow, false, [], [], 0) { NetworkPolicyVersion = policy.Version })!;
        var returnUrl = "/investigate/ip?investigation=" + capture.Id;
        var investigation = await Send(returnUrl);
        check((await investigation.Content.ReadAsStringAsync()).Contains("Confirm add to blocklist"), "IP investigation offers an explicit blocklist confirmation even with no matching logs");
        var added = await Post("Add", new() { ["Entries"] = "198.51.100.42", ["ReturnUrl"] = returnUrl });
        var cachedHtml = await (await Send(returnUrl)).Content.ReadAsStringAsync();
        check(added.Headers.Location?.OriginalString == returnUrl && cachedHtml.Contains("On your IP blocklist") &&
            cachedHtml.Contains("Bifrost IP blocklist") && cachedHtml.Contains("bifrost-managed"),
            "adding from an IP investigation returns to the same cached evidence with updated reputation matches");
        var version = list.Read().Version;
        list.Add("198.51.100.43");
        await Post("Remove", new() { ["Address"] = "203.0.113.42", ["Version"] = version });
        check(list.Read().Addresses.Contains("203.0.113.42"), "stale remove form leaves published entries intact");
        await Post("Remove", new() { ["Address"] = "203.0.113.42", ["Version"] = list.Read().Version });
        check(!(await (await web.GetAsync(ManagedIpBlocklist.FeedPath)).Content.ReadAsStringAsync()).Contains("203.0.113.42"), "EDL reflects an authenticated removal on the next fetch");
        var download = await Send("/Blocklist?handler=Download");
        check(download.Content.Headers.ContentDisposition?.FileNameStar == "ip-blocklist.txt" && await download.Content.ReadAsStringAsync() == list.Read().Text, "download contains the same plain text as the live EDL");
    }
}
