using System.Net;
using System.Text.RegularExpressions;

internal static class SharedDocumentPhishingChecks
{
    public static async Task Routes(HttpClient web, string cookie, Action<bool, string> check)
    {
        const string path = "/investigate/shared-document-phishing";
        check((await web.GetAsync(path)).StatusCode == HttpStatusCode.Redirect,
            "shared-document workflow requires investigator authentication");
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", cookie);
        var response = await web.SendAsync(request);
        var html = await response.Content.ReadAsStringAsync();
        check(response.StatusCode == HttpStatusCode.OK && html.Contains("id=\"phishing-workflow\"") &&
            Regex.Matches(html, "data-step=").Count == 6 && html.Contains("target=\"_blank\"") &&
            html.Contains("data-action=\"/investigate/file\"") && html.Contains("data-action=\"/investigate/url\"") &&
            html.Contains("data-action=\"/investigate/email\"") && html.Contains("data-action=\"/investigate/user\""),
            "phishing workflow route takes precedence over generic investigation routes and renders all six search actions");
        check(html.Contains("value=\"SenderDisplayName\"") && html.Contains("Sender display name contains"),
            "shared-document phishing supports starting from the reported sender display name");
        check(response.Headers.CacheControl?.NoStore == true && html.Contains("name=\"__RequestVerificationToken\"") &&
            html.Contains("name=\"Query.Start\"") && html.Contains("name=\"Query.End\"") &&
            html.Contains("/js/shared-document-phishing.js") && html.Contains("/EvidenceLocker"),
            "workflow reuses protected search forms, fixed UTC time fields and durable evidence navigation");
        var csrf = WebUtility.HtmlDecode(Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value);
        var cookies = cookie + "; " + string.Join("; ", response.Headers.GetValues("Set-Cookie").Select(value => value.Split(';')[0]));
        var end = DateTimeOffset.UtcNow.AddDays(-1);
        foreach (var (kind, value) in new[] { ("Email", "user@example.org"), ("File", "AbC_123-document"), ("URL", "example.net"), ("User", "user@example.org") })
        {
            using var post = new HttpRequestMessage(HttpMethod.Post, "/investigate/" + kind.ToLowerInvariant()) {
                Content = new FormUrlEncodedContent(new Dictionary<string, string> {
                    ["__RequestVerificationToken"] = csrf, ["Query.Kind"] = kind, ["Query.Account"] = value,
                    ["Query.EmailField"] = "Recipient", ["Query.Hours"] = "0",
                    ["Query.Start"] = end.AddHours(-2).ToString("O"), ["Query.End"] = end.ToString("O")
                })
            };
            post.Headers.Add("Cookie", cookies);
            var result = await web.SendAsync(post);
            var resultHtml = WebUtility.HtmlDecode(await result.Content.ReadAsStringAsync());
            check(result.StatusCode == HttpStatusCode.OK && resultHtml.Contains("value=\"" + value + "\"") &&
                resultHtml.Contains(end.ToString("O")) && resultHtml.Contains(end.AddHours(-2).ToString("O")),
                "workflow antiforgery token and fixed range reach the " + kind + " workbench");
        }
    }
}
