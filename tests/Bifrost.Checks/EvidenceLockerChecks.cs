using System.IO.Compression;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;

internal static class EvidenceLockerChecks
{
    private static ClaimsPrincipal User(string id, string tenant = "tenant-a", string provider = "test") => new(new ClaimsIdentity([
        new Claim("oid", id), new Claim("tid", tenant), new Claim("iss", "issuer"), new Claim("name", id), new Claim("roles", "Bifrost.Investigator")], provider, "name", "roles"));
    private static SecurityEvent Event(string id = "record-1") => new(id, DateTimeOffset.Parse("2026-11-12T12:00:00Z"), "=Unsafe spreadsheet title <script>alert(1)</script>", "Observed sign-in", "high", "endpoint_data", false,
        "alex@example.com", ["8.8.8.8"], ["DEVICE"], JsonDocument.Parse("{\n  \"id\": \"" + id + "\", \"original\": \"unchanged\"\n}").RootElement.Clone());
    private static InvestigationResult Result(SecurityEvent record) => new("alex@example.com", record.Timestamp!.Value.AddHours(-1), record.Timestamp.Value.AddHours(1), false, [record], ["Partial source coverage"], 1) {
        NetworkPolicyVersion = "networks-at-capture", IpDetails = new Dictionary<string, IpInformation> { ["8.8.8.8"] = new("8.8.8.8", "available", Network: "Original network") }
    };
    private static SavedInvestigation Capture(SecurityEvent record) => new("capture", new InvestigationQuery { Account = "alex@example.com" }, Result(record), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(30));
    public static void Run(Action<bool, string> check)
    {
        var folder = Path.Combine(Path.GetTempPath(), "bifrost-locker-check-" + Guid.NewGuid().ToString("N"));
        var store = new EvidenceLocker(folder, TimeProvider.System); var owner = Investigator.From(User("owner")); var other = Investigator.From(User("other"));
        void Reject(Action action, int status, string name) { try { action(); check(false, name); } catch (LockerException error) { check(error.Status == status, name); } }
        Reject(() => Investigator.From(new ClaimsPrincipal()), 403, "locker requires authenticated investigator and stable subject");
        check(owner.Id != Investigator.From(User("owner", "other-tenant")).Id && owner.Id != Investigator.From(User("owner", provider: "Google")).Id, "locker identity isolates tenant and sign-in provider");
        var id = store.Create(owner, "Case <script>alert(1)</script>", "Question");
        check(store.List(other).Count == 0 && !store.Get(owner, id).Case.Shared, "new cases are private and absent from another investigator's list");
        Reject(() => store.Get(other, id), 404, "private case evidence cannot be read by another investigator");
        var record = Event(); var capture = Capture(record);
        capture = capture with { Result = capture.Result with { IsLoading = true, SourceStatus = [new("iboss API", "Loading", 1)] } };
        check(store.Capture(owner, id, [(capture, record)], "Initial note") == 1 && store.Capture(owner, id, [(capture, record)], "Replacement attempt") == 0, "exact original is deduplicated without overwriting its note or capture");
        var detail = store.Get(owner, id); var evidence = detail.Evidence.Single();
        check(evidence.Snapshot.Context.GetProperty("IsLoading").GetBoolean() && evidence.Snapshot.Context.GetProperty("SourceStatus")[0].GetProperty("State").GetString() == "Loading",
            "case evidence records that its investigation was still loading at capture time");
        check(evidence.Snapshot.RawJson == record.Raw.GetRawText() && evidence.RawSha256 == EvidenceLocker.Hash(record.Raw.GetRawText()) && evidence.Note == "Initial note" &&
            evidence.Snapshot.Query.Start == capture.Result.Start && evidence.Snapshot.Context.GetProperty("Warnings")[0].GetString() == "Partial source coverage", "capture preserves original bytes, source window, annotations and incomplete coverage");
        var reopened = new EvidenceLocker(folder, TimeProvider.System);
        check(reopened.Get(owner, id).Evidence.Single().SnapshotJson == evidence.SnapshotJson, "evidence survives a new database/service instance");
        Reject(() => store.Settings(other, id, detail.Case.Version, "Changed", "", true, false), 404, "another investigator cannot alter private case settings");
        store.Settings(owner, id, detail.Case.Version, detail.Case.Title, "Shared context", true, false);
        check(store.List(other).Count == 1 && store.Get(other, id).Evidence.Count == 1, "explicit sharing grants investigator access to the case");
        Reject(() => store.Settings(other, id, store.Get(other, id).Case.Version, "Other", "", false, false), 403, "shared collaborators cannot take ownership or change sharing");
        Reject(() => store.Annotate(other, id, detail.Case.Version, evidence.Id, "stale overwrite", false), 409, "stale case version prevents a lost annotation update");
        store.Annotate(other, id, store.Get(other, id).Case.Version, evidence.Id, "Reviewed by collaborator", false);
        check(store.Get(owner, id).Evidence.Single().SnapshotJson == evidence.SnapshotJson, "annotation updates cannot change captured evidence");
        store.Story(owner, id, store.Get(owner, id).Case.Version, "", "First finding", "Supported narrative", [evidence.Id], "save");
        Reject(() => store.Story(owner, id, store.Get(owner, id).Case.Version, "", "Other", "Invalid reference", ["not-in-case"], "save"), 400, "story cannot reference evidence outside its case");
        Reject(() => store.Annotate(owner, id, store.Get(owner, id).Case.Version, evidence.Id, "", true), 400, "evidence used in the story cannot silently disappear from its report");
        store.Story(owner, id, store.Get(owner, id).Case.Version, "", "Second finding", "Later reasoning", [], "save");
        var second = store.Get(owner, id).Case.Story.Last().Id;
        store.Story(owner, id, store.Get(owner, id).Case.Version, second, "", "", [], "up");
        check(store.Get(owner, id).Case.Story.First().Id == second && store.Get(owner, id).Evidence.Single().Snapshot.Event.Timestamp == record.Timestamp, "story order changes independently of original event time");
        var huge = Event("huge") with { Summary = new string('x', EvidenceLocker.MaxRecordBytes) };
        Reject(() => store.Capture(owner, id, [(Capture(Event("atomic")), Event("atomic")), (Capture(huge), huge)], ""), 400, "oversize capture rejects the entire batch");
        check(store.Get(owner, id).Evidence.Count == 1, "failed capture leaves no partial records");
        store.Settings(owner, id, store.Get(owner, id).Case.Version, "Closed", "", true, true);
        Reject(() => store.Capture(owner, id, [(capture, record)], ""), 409, "closed cases reject new evidence");
        store.Settings(owner, id, store.Get(owner, id).Case.Version, "Reopened", "", false, false);
        Reject(() => store.Get(other, id, "ZIP"), 404, "revoking sharing also revokes export access");
        detail = store.Get(owner, id, "ZIP");
        using (var zip = new ZipArchive(new MemoryStream(EvidenceExport.Zip(detail))))
        {
            string Read(string name) { using var reader = new StreamReader(zip.GetEntry(name)!.Open()); return reader.ReadToEnd(); }
            using var manifest = JsonDocument.Parse(Read("manifest.json"));
            check(manifest.RootElement.GetProperty("files").EnumerateArray().All(file => EvidenceLocker.Hash(Read(file.GetProperty("path").GetString()!)) == file.GetProperty("sha256").GetString()), "every exported file matches its SHA-256 manifest entry");
            check(Read("originals/evidence-0001.json") == record.Raw.GetRawText() && Read("timeline.csv").Contains("'=Unsafe spreadsheet") && Read("audit.json").Contains("Evidence exported"), "ZIP retains exact originals, safe CSV text and export history");
        }
        check(new[] { "=1+1", "+cmd", "-1+1", "@SUM(A1)", "  =1", "\tdata", "\rdata" }.All(text => EvidenceExport.CsvCell(text).StartsWith("\"'")), "CSV export neutralizes formula prefixes including whitespace");
        using var db = new SqliteConnection("Data Source=" + Path.Combine(folder, "locker.db")); db.Open();
        using var command = db.CreateCommand();
        foreach (var sql in new[] { "UPDATE Evidence SET Snapshot='{}'", "DELETE FROM Evidence", "UPDATE Audit SET Details='changed'", "DELETE FROM Audit" })
        { command.CommandText = sql; try { command.ExecuteNonQuery(); check(false, "immutable database protection"); } catch (SqliteException) { check(true, "database blocks original/audit rewrite or deletion"); } }
        command.CommandText = "DROP TRIGGER EvidenceImmutable; UPDATE Evidence SET Snapshot=replace(Snapshot,'unchanged','tampered')"; command.ExecuteNonQuery();
        Reject(() => store.Get(owner, id), 409, "integrity check catches evidence changed outside the application");
    }
    public static async Task Routes(HttpClient web, IServiceProvider services, CookieAuthenticationOptions cookie, Action<bool, string> check)
    {
        var user = User("route-owner"); var stranger = User("route-stranger");
        string Cookie(ClaimsPrincipal principal) => cookie.Cookie.Name + "=" + cookie.TicketDataFormat.Protect(new AuthenticationTicket(principal, new AuthenticationProperties(), "Cookies"));
        async Task<HttpResponseMessage> Send(string url, ClaimsPrincipal principal, Dictionary<string, string>? values = null, string csrfCookie = "")
        {
            using var request = new HttpRequestMessage(values is null ? HttpMethod.Get : HttpMethod.Post, url);
            if (values is not null) request.Content = new FormUrlEncodedContent(values);
            request.Headers.Add("Cookie", Cookie(principal) + (csrfCookie.Length > 0 ? "; " + csrfCookie : "")); return await web.SendAsync(request);
        }
        check((await web.GetAsync("/EvidenceLocker")).StatusCode == HttpStatusCode.Redirect, "locker pages require sign-in");
        var landing = await Send("/EvidenceLocker", user); var html = await landing.Content.ReadAsStringAsync();
        check(landing.StatusCode == HttpStatusCode.OK && html.Contains("Create a case"), "locker index renders with investigator authentication");
        var token = WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value);
        var csrfCookie = string.Join("; ", landing.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]));
        check((await Send("/EvidenceLocker?handler=Create", user, new() { ["Title"] = "Rejected" })).StatusCode == HttpStatusCode.BadRequest, "case creation requires antiforgery protection");
        async Task<HttpResponseMessage> Post(string url, Dictionary<string, string> values) { values["__RequestVerificationToken"] = token; return await Send(url, user, values, csrfCookie); }
        var created = await Post("/EvidenceLocker?handler=Create", new() { ["Title"] = "Route <script>unsafe</script>", ["Summary"] = "" });
        using var createdJson = JsonDocument.Parse(await created.Content.ReadAsStringAsync());
        check(created.StatusCode == HttpStatusCode.OK, "create endpoint accepts an empty optional case summary"); var id = createdJson.RootElement.GetProperty("id").GetString()!;
        var cache = services.GetRequiredService<InvestigationCache>(); var record = Event(); var capture = cache.Save(user, new() { Account = "alex@example.com" }, Result(record))!;
        var forged = cache.Save(stranger, new(), Result(record))!;
        Dictionary<string, string> Save(string captureId, string recordId) => new() { ["CaseId"] = id, ["Records"] = JsonSerializer.Serialize(new[] { new { captureId, eventId = recordId } }), ["Note"] = "", ["RawJson"] = "forged-client-payload" };
        check((await Post("/EvidenceLocker?handler=Save", Save(forged.Id, record.Id))).StatusCode == HttpStatusCode.Conflict, "capture endpoint cannot read another investigator's cached results");
        check((await Post("/EvidenceLocker?handler=Save", Save(capture.Id, "forged-event"))).StatusCode == HttpStatusCode.NotFound, "capture endpoint rejects a forged event ID");
        var saved = await Post("/EvidenceLocker?handler=Save", Save(capture.Id, record.Id));
        check(saved.StatusCode == HttpStatusCode.OK, "save endpoint accepts a real server-held record and an empty optional annotation");
        var store = services.GetRequiredService<EvidenceLocker>(); var detail = store.Get(Investigator.From(user), id);
        check(detail.Evidence.Single().Snapshot.RawJson == cache.GetForEvidence(user, capture.Id)!.Result.Events.Single().Raw.GetRawText(), "browser-supplied raw payload cannot replace authoritative captured evidence");
        foreach (var url in new[] { "/EvidenceLocker/" + id, "/EvidenceLocker/" + id + "?handler=Export", "/EvidenceLocker/" + id + "?handler=Raw&evidenceId=" + detail.Evidence[0].Id, "/EvidenceLocker/" + id + "/Report" })
            check((await Send(url, stranger)).StatusCode == HttpStatusCode.NotFound, "private case route enforces owner access: " + url.Split('?')[0]);
        var page = await Send("/EvidenceLocker/" + id, user); html = await page.Content.ReadAsStringAsync();
        check(page.StatusCode == HttpStatusCode.OK && !html.Contains("<script>unsafe</script>") && html.Contains("Evidence timeline"), "case workspace renders and HTML-encodes untrusted titles");
        check(html.Contains(">E1</span>") && !html.Contains("E@evidence.Number"), "case renders usable evidence reference numbers");
        var report = await Send("/EvidenceLocker/" + id + "/Report", user); html = await report.Content.ReadAsStringAsync();
        check(report.StatusCode == HttpStatusCode.OK && html.Contains("Investigator narrative") && !html.Contains("<script>alert(1)</script>"), "printable report renders safely with evidence and narrative sections");
        check(html.Contains("<h3>E1 ") && !html.Contains("E@evidence.Number"), "report evidence numbers match the workspace references");
        var exported = await Send("/EvidenceLocker/" + id + "?handler=Export", user);
        check(exported.StatusCode == HttpStatusCode.OK && exported.Content.Headers.ContentType?.MediaType == "application/zip" && exported.Headers.CacheControl?.NoStore == true, "authenticated ZIP download is uncached");
        var graph = cache.Save(user, new(), Result(Event("graph")), "Microsoft Graph sign-ins", false)!;
        check(cache.Latest(user, InvestigationKind.User)!.Id == capture.Id && cache.GetForEvidence(user, graph.Id)!.Origin == "Microsoft Graph sign-ins", "Graph captures are saveable without replacing the last Adlumin investigation");
        var bulkCreated = await Post("/EvidenceLocker?handler=Create", new() { ["Title"] = "Bulk timeline evidence", ["Summary"] = "" });
        using var bulkCreatedJson = JsonDocument.Parse(await bulkCreated.Content.ReadAsStringAsync());
        var bulkId = bulkCreatedJson.RootElement.GetProperty("id").GetString()!;
        var originals = Enumerable.Range(0, EvidenceLocker.MaxCaptureRecords + 1).Select(index => Event("bulk-" + index)).ToArray();
        var bulkCapture = cache.Save(user, new() { Account = "alex@example.com" }, Result(originals[0]) with { Events = originals })!;
        Dictionary<string, string> Batch(IEnumerable<string> ids) => new() { ["CaseId"] = bulkId, ["Records"] = JsonSerializer.Serialize(ids.Select(eventId => new { captureId = bulkCapture.Id, eventId })), ["Note"] = "Selected together" };
        check((await Post("/EvidenceLocker?handler=Save", Batch([originals[0].Id, "unavailable-original"]))).StatusCode == HttpStatusCode.NotFound &&
            store.Get(Investigator.From(user), bulkId).Evidence.Count == 0, "a missing original rejects the whole multi-selection before saving any records");
        check((await Post("/EvidenceLocker?handler=Save", Batch(originals.Select(item => item.Id)))).StatusCode == HttpStatusCode.BadRequest &&
            store.Get(Investigator.From(user), bulkId).Evidence.Count == 0, "bulk route enforces its source-record limit without a partial save");
        var batch = Batch(originals.Take(EvidenceLocker.MaxCaptureRecords).Select(item => item.Id));
        var bulkSaved = await Post("/EvidenceLocker?handler=Save", batch);
        using var bulkSavedJson = JsonDocument.Parse(await bulkSaved.Content.ReadAsStringAsync());
        var bulkDetail = store.Get(Investigator.From(user), bulkId);
        var authoritative = cache.GetForEvidence(user, bulkCapture.Id)!.Result.Events.ToDictionary(item => item.Id, item => item.Raw.GetRawText());
        check(bulkSaved.StatusCode == HttpStatusCode.OK && bulkSavedJson.RootElement.GetProperty("added").GetInt32() == EvidenceLocker.MaxCaptureRecords &&
            bulkDetail.Evidence.Count == EvidenceLocker.MaxCaptureRecords && bulkDetail.Evidence.All(evidence => evidence.Note == "Selected together" &&
                evidence.Snapshot.RawJson == authoritative[evidence.Snapshot.Event.Id]),
            "a full timeline page saves atomically with every original and the batch note in the case");
        var bulkPage = await (await Send("/EvidenceLocker/" + bulkId, user)).Content.ReadAsStringAsync();
        check(bulkPage.Contains("Evidence timeline") && bulkPage.Contains(">E100</span>"), "every record from the batch appears in the case evidence timeline");
        var again = await Post("/EvidenceLocker?handler=Save", batch);
        using var againJson = JsonDocument.Parse(await again.Content.ReadAsStringAsync());
        check(againJson.RootElement.GetProperty("added").GetInt32() == 0 && store.Get(Investigator.From(user), bulkId).Evidence.Count == EvidenceLocker.MaxCaptureRecords,
            "repeating a bulk save keeps each original once in the case");
    }
}
