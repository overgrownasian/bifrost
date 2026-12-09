using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Options;

internal static class IbossChecks
{
    private const string Header = "<14>Nov 15 20:13:03 gateway.ibosscloud.com CEF:0|iboss|Threat Console|10.4.2.210|Allowed|||";
    internal const string Extension = "logTime=2026-11-15 time=17:25:12 urlLogId=40212 src=10.101.65.157 dst=104.18.39.21 suser=exampleuser iboss=connector.ibosscloud.com computerName=CLIENT-01 act=Allowed s-act=Allowed requestMethod=CONNECT request=https://ws.example.test responseCode=200 requestContext=- referrerUrl=- cs2=Technology;AI Services cs2Label=CategoryNames requestClientApplication=Mozilla/5.0 (Windows NT 10.0; Win64; x64) Browser/157.0 scheme=https dhost=ws.example.test spt=31192 dpt=443 uriPath=/ uriQuery=- cs4=Filter Bypass cs4Label=GroupName useTime=131291 out=11537 in=2703 totalByteUsage=14240 deviceDirection=2 cs1=- cs1Label=MDE cs3=- cs3Label=SHA256Sum fname=- flexString1=- flexString1Label=DlpRuleName publicIp=205.127.85.203 privateIp=10.101.65.157 cn3=0 cn3Label=Audit cn1=0 cn1Label=Malware cn2=0 cn2Label=CncFlag location=us-west flexString2=WEB_LOG flexString2Label=LogType authStepUp=false deviceCustomDate1=2026-11-15 17:25:12 deviceCustomDate1Label=LogTime";
    internal static JsonElement Sample(string extension = Extension) => JsonSerializer.SerializeToElement(new {
        message_raw = Header + extension, cef_device_vendor = "iboss", cef_extesion = extension, activity = "unk",
        timewritten = "2026-11-15T20:13:03Z", username = (string?)null, source_username = (string?)null,
        source_host = "gateway.ibosscloud.com", destination_host = "ws.example.test"
    });
    public static async Task Run(Action<bool, string> check)
    {
        SecurityEvent Normalize(string extension = Extension) => EventNormalizer.Normalize(Sample(extension), "endpoint_data", new());
        string? Fact(SecurityEvent e, string name) => e.Facts.FirstOrDefault(f => f.Label == name)?.Value;
        var item = Normalize();
        check(item.Provider == "iboss" && item.Account == "exampleuser" && InvestigationSearch.Matches(item, "EXAMPLEUSER", InvestigationKind.User),
            "iboss CEF on the general endpoint feed exposes suser as an exact searchable account");
        check(item.Title == "Web request allowed: ws.example.test" && Fact(item, "Web action") == "Allowed" && Fact(item, "Server action") == "Allowed" &&
            Fact(item, "Categories") == "Technology;AI Services" && Fact(item, "Policy group") == "Filter Bypass",
            "iboss hyphenated server action does not pollute act and custom labels retain category and policy context");
        check(item.SourceIps.SequenceEqual(new[] { "205.127.85.203", "10.101.65.157" }) && item.Ips.Contains("104.18.39.21") &&
            item.Devices.SequenceEqual(new[] { "CLIENT-01" }), "iboss client public/private addresses and device stay distinct from destination and proxy hosts");
        check(!item.IsAuthentication && !item.IsDetection && item.Severity == "informational" && item.Interpretation == "" &&
            Fact(item, "Bytes sent") == "11537" && Fact(item, "Bytes received") == "2703" && Fact(item, "Request duration (ms)") == "131291",
            "allowed web tunnels remain activity with traffic counters and no invented sign-in or interactive browsing claim");
        check(item.Timestamp == DateTimeOffset.Parse("2026-11-15T20:13:03Z") &&
            item.Facts.Single(f => f.Label == "iboss request time").Timestamp == DateTimeOffset.Parse("2026-11-15T17:25:12Z") &&
            Fact(item, "Malware flag") == "No" && Fact(item, "DLP rule") is null,
            "iboss UTC request time is distinct from the Adlumin timeline time and placeholder values stay absent");
        var networks = new AuthenticationNetworks(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "networks.json"), ["205.127.0.0/16"]);
        var result = new InvestigationResult("exampleuser", item.Timestamp!.Value.AddHours(-1), item.Timestamp.Value.AddHours(1), false, [item], [], 1);
        check(networks.Assess(result).Events[0].OutsideSourceIps.Count == 0 &&
            networks.Assess(result with { Events = [Normalize(Extension.Replace("publicIp=205.127.85.203", "publicIp=8.8.8.8"))] }).Events[0].OutsideSourceIps.Contains("8.8.8.8"),
            "outside-network filtering uses the iboss client's egress IP and never the public website destination");
        var other = Normalize(Extension.Replace("suser=exampleuser", "suser=someoneelse").Replace("request=https://ws.example.test", "request=https://ws.example.test/exampleuser").Replace("computerName=CLIENT-01", "computerName=exampleuser-PC"));
        check(!InvestigationSearch.Matches(other, "exampleuser", InvestigationKind.User) &&
            !InvestigationSearch.Matches(item, "exampleuser@example.com", InvestigationKind.User) &&
            !InvestigationSearch.Matches(Normalize(Extension.Replace("suser=exampleuser", "suser=exampleuser2")), "exampleuser", InvestigationKind.User),
            "iboss URLs/device names, username substrings and unspecified account domains cannot misattribute web activity");
        var qualified = Normalize(Extension.Replace("suser=exampleuser", @"suser=EXAMPLE\\exampleuser") + " subjectId=exampleuser@example.com");
        check(qualified.Account == @"EXAMPLE\exampleuser" && InvestigationSearch.Matches(qualified, "exampleuser", InvestigationKind.User) &&
            InvestigationSearch.Matches(qualified, "exampleuser@example.com", InvestigationKind.User), "escaped domain accounts and explicit iboss subject IDs remain searchable");
        var escaped = Normalize(Extension.Replace("request=https://ws.example.test", @"request=https://ws.example.test/?a\=1&b\=2"));
        check(Fact(escaped, "URL") == "https://ws.example.test/?a=1&b=2" && Fact(escaped, "User agent")!.Contains("Windows NT 10.0; Win64; x64"),
            "CEF escaping and spaces in browser headers preserve request metadata");
        var google = Normalize(Extension.Replace("request=https://ws.example.test", @"request=https://www.google.com/search?q\=district+calendar&client\=chrome").Replace("dhost=ws.example.test", "dhost=www.google.com").Replace("act=Allowed", "act=Blocked"));
        check(Fact(google, "Google search query") == "district calendar" && google.Summary.StartsWith("Google search: “district calendar”.") && google.Title == "Web request blocked: www.google.com",
            "iboss CEF search terms appear in timeline and inspector while preserving the blocked outcome");
        var directGoogle = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { username = "alex", url = "https://www.google.com/search?q=direct+query", action = "Allowed" }), "iboss_api", new());
        check(Fact(directGoogle, "Google search query") == "direct query" && directGoogle.Summary.StartsWith("Google search: “direct query”."), "direct iboss API records receive the same Google search enrichment");
        var blocked = Normalize(Extension.Replace("act=Allowed", "act=Blocked"));
        check(new[] { item, blocked, Normalize(Extension.Replace("act=Allowed", "act=Connect Request")) }.All(e => e.BehaviorCategories.SequenceEqual(new[] { "web-browsing" })),
            "iboss allowed, blocked and connection-request records all participate in Web Browsing");
        check(Normalize(Extension.Replace("flexString2=WEB_LOG", "flexString2=AUDIT")).BehaviorCategories.Count == 0 &&
            Normalize("suser=exampleuser flexString2=REGISTRATION flexString2Label=LogType").BehaviorCategories.Count == 0,
            "iboss administrative audits and registration-only records do not count as web browsing");
        check(Normalize(Extension.Replace("act=Allowed", "act=Connect Request")).Title == "Proxy connection requested: ws.example.test",
            "iboss Connect Request is presented as a request without implying an allowed or completed connection");
        var threat = Normalize(Extension.Replace("cn1=0", "cn1=1").Replace("cs1=-", "cs1=Test signature"));
        check(threat.BehaviorCategories.Contains("web-browsing"), "web threat detections retain their web-browsing category");
        check(blocked.Title.StartsWith("Web request blocked") && !blocked.IsDetection && threat.IsDetection && !threat.IsAuthentication &&
            Fact(threat, "Malware signature") == "Test signature", "policy blocks remain activity while explicit malware flags mark provider detections");
        var custom = Normalize(Extension.Replace("cs2Label=CategoryNames", "cs2Label=Other").Replace("cn1Label=Malware", "cn1Label=Other").Replace("cn1=0", "cn1=1"));
        check(Fact(custom, "Categories") is null && Fact(custom, "Malware flag") is null && !custom.IsDetection,
            "iboss custom slots with unrelated labels cannot invent category or threat meaning");
        foreach (var malformed in new[] { Extension + " suser=someoneelse", Extension + " msg=" + new string('x', 1024 * 1024) })
        {
            var invalid = Normalize(malformed);
            check(invalid.Account is null && !InvestigationSearch.Matches(invalid, "exampleuser", InvestigationKind.User) && Fact(invalid, "CEF enrichment") is not null,
                "ambiguous or oversized CEF falls back without extracting a user from narrative text");
        }
        var extensionOnly = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { cef_device_vendor = "iboss", cef_extesion = Extension }), "endpoint_data", new());
        var json = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { message_raw = JsonSerializer.Serialize(new {
            iboss = "gateway.ibosscloud.com", urlLogId = 1, username = "exampleuser", computerName = "CLIENT-02", sourceIpAddress = "10.1.2.3",
            publicIp = "8.8.8.8", ipAddress = "1.1.1.1", url = "https://example.test", action = "Allowed", sAction = "Allowed", requestMethod = "GET",
            categoryName = "Technology", filteringGroupName = "Policy", logType = "WEB_LOG", malware = 0, cncFlag = 0, logTime = "2026-11-15", time = "17:25:12"
        }) }), "endpoint_data", new());
        check(extensionOnly.Account == "exampleuser" && extensionOnly.Timestamp == DateTimeOffset.Parse("2026-11-15T17:25:12Z") &&
            json.Provider == "iboss" && json.Account == "exampleuser" && Fact(json, "Categories") == "Technology", "parsed CEF extensions and documented iboss JSON fields use the same enrichment");
        var unrelated = EventNormalizer.Normalize(JsonSerializer.SerializeToElement(new { message_raw = Header.Replace("|iboss|", "|Other|") + Extension }), "endpoint_data", new());
        check(unrelated.Provider is null && item.Raw.GetRawText() == Sample().GetRawText(), "iboss enrichment leaves other vendors and original evidence unchanged");
        var rows = new[] { Sample(), Sample(Extension.Replace("suser=exampleuser", "suser=someoneelse") + " description=exampleuser") };
        using var client = new HttpClient(new Stub(JsonSerializer.Serialize(new { data = rows, total_records = 2 }))) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var service = new AdluminService(client, Options.Create(new AdluminOptions { ApiKey = "fixture", TenantId = "fixture", Endpoints = ["endpoint_data"] }));
        var searched = await service.SearchAsync("exampleuser", DateTimeOffset.Parse("2026-11-15T17:00:00Z"), DateTimeOffset.Parse("2026-11-15T21:00:00Z"), default);
        check(searched.RecordsScanned == 2 && searched.Events.Count == 1 && searched.Events[0].Provider == "iboss", "Adlumin user searches retain iboss user evidence and reject narrative-only matches end to end");
    }
    private sealed class Stub(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
    }
}
