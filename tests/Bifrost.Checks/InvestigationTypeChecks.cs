using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.Extensions.Options;
using Microsoft.AspNetCore.WebUtilities;

internal static class InvestigationTypeChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        SecurityEvent Event(object raw) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(raw), "endpoint_data", new());
        bool Valid(string term, InvestigationKind kind) {
            var query = new InvestigationQuery { Account = term, Kind = kind };
            return Validator.TryValidateObject(query, new(query), [], true);
        }
        check(InvestigationType.All.Length == 6 && InvestigationType.All.Select(t => t.Slug).Distinct().Count() == 6,
            "six investigation types have distinct navigation destinations");
        check(Valid("WS-01.school.example", InvestigationKind.Device) && !Valid("WS-01 OR *", InvestigationKind.Device), "device searches validate a literal hostname");
        check(Valid("205.127.85.203", InvestigationKind.IP) && Valid("2001:db8::1", InvestigationKind.IP) &&
            !Valid("205.127.0.0/16", InvestigationKind.IP) && !Valid("127.1", InvestigationKind.IP) && !Valid("010.1.2.3", InvestigationKind.IP) &&
            !Valid("10.0.0.1:443", InvestigationKind.IP), "IP search accepts individual IPv4/IPv6 addresses and rejects ambiguous forms or ranges");
        check(Valid("sender+tag@example.com", InvestigationKind.Email) && !Valid("sender", InvestigationKind.Email) && !Valid("\"a OR b\"@example.com", InvestigationKind.Email),
            "email searches require a literal sender or recipient address");
        check(Valid(@"C:\Reports\Monthly report.pdf", InvestigationKind.File) && !Valid("*.pdf", InvestigationKind.File) && !Valid("report\n.pdf", InvestigationKind.File) && !Valid("anything", (InvestigationKind)55),
            "file searches allow spaces and paths while rejecting wildcards, controls and unknown modes");
        var host = Event(new { source_host = "WS-01.school.example", information = "unrelated WS-02" });
        check(InvestigationSearch.Matches(host, "ws-01", InvestigationKind.Device) && !InvestigationSearch.Matches(host, "WS-02", InvestigationKind.Device) &&
            !InvestigationSearch.Matches(Event(new { source_host = "WS-010" }), "WS-01", InvestigationKind.Device), "device names match reported hosts and FQDN short names, not arbitrary descriptions or prefixes");
        var ips = Event(new { source_address = "192.0.2.10", nested = new { destination = "[2001:db8::1]:443" } });
        check(!InvestigationSearch.Matches(ips, "192.0.2.1", InvestigationKind.IP) && InvestigationSearch.Matches(ips, "2001:0db8:0:0::1", InvestigationKind.IP) &&
            InvestigationSearch.Matches(Event(new { source_address = "::ffff:192.0.2.1" }), "192.0.2.1", InvestigationKind.IP) &&
            !InvestigationSearch.Matches(Event(new { code = "12" }), "0.0.0.12", InvestigationKind.IP), "IP matching is exact across equivalent address forms and never treats an error code as an IP");
        var mail = Event(new { P1Sender = "Sender <sender@example.net>", Recipients = new[] { "target@example.com" }, username = "actor@example.com" });
        check(InvestigationSearch.Matches(mail, "sender@example.net", InvestigationKind.Email) && InvestigationSearch.Matches(mail, "target@example.com", InvestigationKind.Email) &&
            !InvestigationSearch.Matches(mail, "actor@example.com", InvestigationKind.Email) && !InvestigationSearch.Matches(mail, "get@example.com", InvestigationKind.Email),
            "email investigation matches participants without conflating actors or address substrings");
        foreach (var accessType in new[] { "Bind", "Sync" })
        {
            var accessPayload = new { event_type = "office365_events", Operation = "MailItemsAccessed", Workload = "Exchange",
                UserId = "target@example.com", MailboxOwnerUPN = "target@example.com", ClientIPAddress = "192.0.2.10",
                OperationProperties = new[] { new { Name = "MailAccessType", Value = accessType } } };
            var payload = JsonSerializer.Serialize(accessPayload);
            foreach (var access in new[] { Event(accessPayload), Event(new { message_raw = payload }), Event(new { _source = new { content = payload } }) })
                check(!InvestigationSearch.Matches(access, "target@example.com", InvestigationKind.Email) &&
                    InvestigationSearch.Matches(access, "target@example.com", InvestigationKind.User) && InvestigationSearch.Matches(access, "192.0.2.10", InvestigationKind.IP),
                    accessType + " mail access is excluded from email searches across flat and embedded records while user/IP evidence stays available");
        }
        check(!InvestigationSearch.Matches(Event(new { action = "mailitemsaccessed", MailboxOwnerUPN = "target@example.com" }), "target@example.com", InvestigationKind.Email) &&
            InvestigationSearch.Matches(Event(new { Operation = "Send", Recipients = new[] { "target@example.com" }, Subject = "MailItemsAccessed report" }), "target@example.com", InvestigationKind.Email),
            "mail-access exclusion recognizes the operation field without excluding email subjects that merely mention its name");
        var file = Event(new { filePath = @"C:\Reports\Monthly report.pdf", sha256 = new string('a', 64), description = "not-evidence.pdf" });
        check(InvestigationSearch.Matches(file, "Monthly report.pdf", InvestigationKind.File) && InvestigationSearch.Matches(file, new string('a', 64), InvestigationKind.File) &&
            !InvestigationSearch.Matches(file, "report.pdf", InvestigationKind.File) && !InvestigationSearch.Matches(file, "not-evidence.pdf", InvestigationKind.File),
            "file names, paths and hashes match reported file fields without substring or description matches");
        var embedded = Event(new { message_raw = JsonSerializer.Serialize(new { computerName = "WS-04", filePath = @"C:\report.pdf", Recipients = new[] { "target@example.com" } }) });
        check(InvestigationSearch.Matches(embedded, "WS-04", InvestigationKind.Device) && InvestigationSearch.Matches(embedded, "report.pdf", InvestigationKind.File) &&
            InvestigationSearch.Matches(embedded, "target@example.com", InvestigationKind.Email), "typed searches inspect bounded embedded provider JSON");
        var drive = Event(new { kind = "admin#reports#activity", id = new { applicationName = "drive" }, events = new[] { new { name = "download", parameters = new[] { new { name = "doc_title", value = "report.pdf" }, new { name = "doc_id", value = "file-123" } } } } });
        check(InvestigationSearch.Matches(drive, "report.pdf", InvestigationKind.File) && InvestigationSearch.Matches(drive, "file-123", InvestigationKind.File),
            "Google Drive normalized file titles and IDs remain searchable");
        var end = DateTimeOffset.UtcNow;
        foreach (var type in InvestigationType.All)
            check(DemoData.Search(type.Sample, end.AddDays(-1), end, type.Kind).Events.Count > 0 && DemoData.Search("no-such-evidence", end.AddDays(-1), end, type.Kind).Events.Count == 0,
                type.Label + " demo is backed by matching sample evidence");
        check(InvestigationSearch.ProviderQuery(@"C:\Reports\Annual report.pdf", InvestigationKind.File) == "Annual" &&
            InvestigationSearch.ProviderQuery("2001:db8::1", InvestigationKind.IP) is null, "provider prefilters use safe tokens and do not discard equivalent IPv6 representations");
        var handler = new QueryHandler();
        using var client = new HttpClient(handler) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var service = new AdluminService(client, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", PaginationMode = "Scroll", Endpoints = ["endpoint_data"] }));
        var result = await service.SearchAsync("Monthly report.pdf", end.AddHours(-1), end, default, InvestigationKind.File);
        check(result.Events.Count == 1 && QueryHelpers.ParseQuery(handler.Url!.Query)["query"] == "Monthly", "live-service file search sends a safe prefilter and verifies the complete filename locally");
        var mailResponse = JsonSerializer.Serialize(new { data = new[] { "MailItemsAccessed", "Send", "TIMailData" }.Select(operation => new {
            event_type = "office365_events", Operation = operation, MailboxOwnerUPN = "target@example.com", Recipients = new[] { "target@example.com" }, timewritten = end.AddMinutes(-10).ToString("O") }), total_records = 3 });
        using var mailClient = new HttpClient(new QueryHandler(mailResponse)) { BaseAddress = new("https://api.adlumin.com/v1/") };
        var mailResult = await new AdluminService(mailClient, Options.Create(new AdluminOptions { ApiKey = "test", TenantId = "test", Endpoints = ["endpoint_data"] }))
            .SearchAsync("target@example.com", end.AddHours(-1), end, default, InvestigationKind.Email);
        check(mailResult.Events.Count == 2 && mailResult.RecordsScanned == 3 && mailResult.Warnings.Count == 0 &&
            mailResult.Events.All(e => e.Raw.GetProperty("Operation").GetString() != "MailItemsAccessed"),
            "email results exclude mail access before counts, enrichment and caching while retaining send and mail-assessment records");
    }
    private sealed class QueryHandler(string body = """{"data":[{"filePath":"C:\\Reports\\Monthly report.pdf"},{"fileName":"Monthly other.pdf"}],"total_records":2}""") : HttpMessageHandler
    {
        public Uri? Url;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Url = request.RequestUri;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }
}
