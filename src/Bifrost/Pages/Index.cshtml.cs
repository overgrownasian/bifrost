using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class IndexModel(InvestigationService investigations, GraphConnection graph, InvestigationCache cache,
    AuthenticationNetworks networks, IpReputationService reputation, ApplePrivateRelayService privateRelay, ManagedIpBlocklist blocklist, AccessMode access, IbossConnection iboss, InvestigationRunner runner, FileAccessService fileAccess) : PageModel
{
    [TempData] public string? BlocklistMessage { get; set; }
    public bool CanBlockIp => !access.LocalDemo && Result is { IsDemo: false } && Type.Kind == InvestigationKind.IP;
    public bool? IpOnBlocklist
    {
        get
        {
            if (!CanBlockIp) return null;
            try { return blocklist.Read().Addresses.Contains(ManagedIpBlocklist.CanonicalIp(Result!.Account)); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or FormatException) { return null; }
        }
    }
    [BindProperty] public InvestigationQuery Query { get; set; } = new();
    [BindProperty] public bool Refresh { get; set; }
    [BindProperty(SupportsGet = true)] public string Kind { get; set; } = "user";
    [BindProperty(SupportsGet = true)] public string? Investigation { get; set; }
    [BindProperty(SupportsGet = true)] public string? Message { get; set; }
    [BindProperty(SupportsGet = true)] public int EmailPage { get; set; } = 1;
    [BindProperty(SupportsGet = true)] public string? FileKey { get; set; }
    [BindProperty(SupportsGet = true)] public int FilePage { get; set; } = 1;
    public IReadOnlyList<InvestigatedFile> Files { get; private set; } = [];
    public InvestigatedFile? SelectedFile { get; private set; }
    public FileAccessSnapshot? FileAccess { get; private set; }
    public int FilePages => Math.Max(1, (Files.Count + 49) / 50);
    public string FileTargetsJson => JsonSerializer.Serialize(FileEvidence.Group(Result!.Events)
        .Where(file => InvestigationSearch.ValidationError(file.Identity.SearchValue, InvestigationKind.File) is null)
        .SelectMany(file => file.EventIds.Select(id => new { Id = id, file.Key, file.Identity.Name, file.Identity.Provider, file.Identity.Location,
            DocumentUrl = FileEvidence.DocumentUrl(file.Identity) }))
        .GroupBy(item => item.Id).ToDictionary(group => group.Key, group => group.ToArray()), new JsonSerializerOptions(JsonSerializerDefaults.Web));
    public string FileCategoriesJson => JsonSerializer.Serialize(SelectedFile!.Observations.GroupBy(item => item.EventId)
        .ToDictionary(group => group.Key, group => group.Select(item => item.Category).Distinct().ToArray()));
    public IReadOnlyList<EmailMessage> Messages { get; private set; } = [];
    public EmailMessage? SelectedMessage { get; private set; }
    public EmailSummary? MessageSummary { get; private set; }
    public bool CanLoadEmailSummary => !access.LocalDemo && Saved is not null && Result?.IsDemo == false && SelectedMessage?.HasMessageId == true;
    public int EmailPages => Math.Max(1, (Messages.Count + 49) / 50);
    public SavedInvestigation? Saved { get; private set; }
    public string? CacheNotice { get; private set; }
    public InvestigationType Type { get; private set; } = InvestigationType.All[0];
    public InvestigationResult? Result { get; private set; }
    public bool IsDemo => investigations.IsDemo;
    public bool GraphConfigured => graph.IsConfigured;
    public bool IbossConfigured => iboss.Configured && Type.Kind is InvestigationKind.User or InvestigationKind.URL;
    public bool CanRecategorize => !access.LocalDemo && iboss.Configured && Saved is not null && Result?.IsDemo == false;
    public string RecategorizationTargetsJson => JsonSerializer.Serialize(Result!.Events.Select(item => new { item.Id, Urls = IbossRecategorization.Targets(item, Type.Kind) })
        .Where(item => item.Urls.Length > 0).ToDictionary(item => item.Id, item => item.Urls));
    public string GraphAccount
    {
        get
        {
            if (Result is null || Type.Kind != InvestigationKind.User) return "";
            return InvestigationIdentity.ObservedAccount(Result.Account, Result.Events, "Microsoft 365", "Microsoft Entra (Graph)");
        }
    }
    public string ResultJson => JsonSerializer.Serialize(Result, new JsonSerializerOptions(JsonSerializerDefaults.Web));
    public string UrlTargetsJson => JsonSerializer.Serialize(Result!.Events.Where(item => item.Provider == "iboss")
        .Select(item => new { item.Id, Url = UrlEvidence.Read(item)?.Urls.FirstOrDefault() })
        .Where(item => item.Url is not null && InvestigationSearch.ValidationError(item.Url, InvestigationKind.URL) is null)
        .ToDictionary(item => item.Id, item => item.Url));
    public string EmailTargetsJson => JsonSerializer.Serialize(Result!.Events.Select(item => new { item.Id, Targets = EmailMessages.SearchTargets(item),
        Direct = Saved is not null && EmailMessages.AdluminIntegration(item) is not null && EmailMessages.DirectTarget(item) is not null })
        .Where(item => item.Targets.Count > 0 || item.Direct).ToDictionary(item => item.Id, item => new { item.Targets, item.Direct }), new JsonSerializerOptions(JsonSerializerDefaults.Web));
    private bool PrepareEmailView()
    {
        if (Type.Kind == InvestigationKind.File && Result is not null)
        {
            Files = FileEvidence.Group(Result);
            FilePage = Math.Clamp(FilePage, 1, FilePages);
            if (FileKey is null && Files.Count == 1) FileKey = Files[0].Key;
            if (FileKey is null) return true;
            SelectedFile = Files.FirstOrDefault(file => file.Key == FileKey);
            if (SelectedFile is null) return false;
            Result = Result with { Events = Result.Events.Where(item => SelectedFile.EventIds.Contains(item.Id)).ToArray() };
            FileAccess = Saved is null ? FileAccess : cache.GetFileAccess(User, Saved.Id, SelectedFile.Key);
            return true;
        }
        if (Type.Kind != InvestigationKind.Email || Result is null) return true;
        Messages = EmailMessages.Group(Result.Events);
        EmailPage = Math.Clamp(EmailPage, 1, EmailPages);
        if (Message is null) return true;
        SelectedMessage = Messages.FirstOrDefault(message => message.Key == Message);
        if (SelectedMessage is null) return false;
        var eventIds = SelectedMessage.EventIds.ToHashSet(StringComparer.Ordinal);
        Result = Result with { Events = Result.Events.Where(item => eventIds.Contains(item.Id)).ToArray() };
        MessageSummary = Saved is null ? null : cache.GetEmailSummary(User, Saved.Id, SelectedMessage.Key);
        MessageSummary ??= EmailSummaryBuilder.Build(Result.Events);
        return true;
    }
    private bool SelectType()
    {
        var type = InvestigationType.All.FirstOrDefault(type => type.Slug.Equals(Kind, StringComparison.OrdinalIgnoreCase));
        if (type is null) return false;
        Type = type;
        return true;
    }
    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        if (!SelectType()) return NotFound();
        Query.Kind = Type.Kind;
        if (Investigation is not null)
        {
            Saved = cache.Get(User, Investigation, Type.Kind);
            if (Saved is null)
            {
                Query.Account = "";
                CacheNotice = "This saved investigation expired or is unavailable. Run a new search.";
                return Page();
            }
            Query = Saved.Query;
            if (Saved.Origin == "Message from user investigation")
                CacheNotice = "Opened from the loaded user investigation. Refresh evidence to fetch additional matching logs.";
            if (Saved.Result.NetworkPolicyVersion != networks.Current.Version)
            {
                Saved = null;
                CacheNotice = "Network ranges changed. Run this investigation again to apply the updated settings.";
                return Page();
            }
            var investigatedIp = Type.Kind == InvestigationKind.IP ? Query.Account : null;
            Result = privateRelay.Enrich(reputation.Enrich(Saved.Result, networks.Current, investigatedIp), investigatedIp) with { EvidenceCaptureId = Saved.Id };
            return PrepareEmailView() ? Page() : NotFound();
        }
        if (cache.Latest(User, Type.Kind) is { } latest)
            return RedirectToPage("/Index", new { kind = Type.Slug, investigation = latest.Id });
        if (IsDemo) { Query.Account = Type.Sample; Result = await investigations.SearchAsync(Query, cancellationToken); }
        else Query.Account = "";
        return PrepareEmailView() ? Page() : NotFound();
    }
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!SelectType()) return NotFound();
        if (Query.Kind != Type.Kind) ModelState.AddModelError("Query.Kind", "The search type changed. Open the investigation from the navigation and try again.");
        if (!ModelState.IsValid) return Page();
        if (Type.Kind == InvestigationKind.File && !IsDemo && !access.LocalDemo && FileEvidence.DirectTarget(Query.Account) is { } target)
        {
            FileAccess = await fileAccess.LoadAsync(target, cancellationToken);
            if (FileAccess.Status is "available" or "partial")
                target = target with { Name = FileAccess.Name ?? target.Name, DocumentId = FileAccess.DocumentId ?? target.DocumentId,
                    Location = FileEvidence.DocumentUrl(target with { Location = FileAccess.Location }) ?? target.Location };
            var (start, end) = Query.Window(DateTimeOffset.UtcNow);
            Result = networks.Assess(new(Query.Account.Trim(), start, end, false, [], [], 0) { FileTarget = target });
            FileKey = FileEvidence.Group(Result).Single().Key;
            Saved = cache.Save(User, Query, Result, "File provider lookup");
            if (Saved is not null)
            {
                cache.SaveFileAccess(User, Saved.Id, FileKey, FileAccess);
                return RedirectToPage("/Index", new { kind = "file", investigation = Saved.Id, fileKey = FileKey });
            }
            CacheNotice = "Current file information is shown below, but navigation caching is unavailable. Run the search again to load audit history.";
            return PrepareEmailView() ? Page() : NotFound();
        }
        if (!IsDemo && !access.LocalDemo && Type.Kind is InvestigationKind.User or InvestigationKind.URL)
        {
            Saved = runner.Start(User, Query, Refresh);
            if (Saved is not null) return RedirectToPage("/Index", new { kind = Type.Slug, investigation = Saved.Id });
        }
        Result = await investigations.SearchAsync(Query, cancellationToken);
        Saved = cache.Save(User, Query, Result, string.Join(" / ", Result.SearchSources) + (Query.Kind == InvestigationKind.Email ? " email investigation" : " investigation"));
        if (Saved is not null) return RedirectToPage("/Index", new { kind = Type.Slug, investigation = Saved.Id, message = Message, emailPage = Type.Kind == InvestigationKind.Email ? EmailPage : (int?)null });
        if (!Result.IsDemo) CacheNotice = "Results are available below, but could not be saved for navigation. The investigation may exceed the cache size limit or the cache may be full.";
        return PrepareEmailView() ? Page() : NotFound();
    }

    public IActionResult OnGetProgress(int revision = -1)
    {
        if (!SelectType() || Type.Kind is not (InvestigationKind.User or InvestigationKind.URL)) return NotFound();
        Saved = cache.Get(User, Investigation, Type.Kind);
        if (Saved is null) return NotFound();
        if (Saved.Result.NetworkPolicyVersion != networks.Current.Version) return StatusCode(409);
        if (Saved.Revision == revision) return new JsonResult(new { revision, loading = Saved.Result.IsLoading });
        Result = Saved.Result with { EvidenceCaptureId = Saved.Id };
        return new JsonResult(new { revision = Saved.Revision, loading = Result.IsLoading, result = Result,
            recategorizationTargets = JsonSerializer.Deserialize<JsonElement>(RecategorizationTargetsJson), urlTargets = JsonSerializer.Deserialize<JsonElement>(UrlTargetsJson),
            emailTargets = JsonSerializer.Deserialize<JsonElement>(EmailTargetsJson), fileTargets = JsonSerializer.Deserialize<JsonElement>(FileTargetsJson) });
    }

    public IActionResult OnPostFile(string? sourceInvestigation, string? eventId, string? selectedFile)
    {
        if (!Kind.Equals("user", StringComparison.OrdinalIgnoreCase)) return NotFound();
        var source = cache.Get(User, sourceInvestigation, InvestigationKind.User);
        if (source is null || source.Result.NetworkPolicyVersion != networks.Current.Version)
            return RedirectToPage("/Index", new { kind = "user", investigation = sourceInvestigation });
        var file = FileEvidence.Group(source.Result.Events).FirstOrDefault(file => file.Key == selectedFile && file.EventIds.Contains(eventId));
        if (file is null || InvestigationSearch.ValidationError(file.Identity.SearchValue, InvestigationKind.File) is not null) return NotFound();
        Query = new() { Kind = InvestigationKind.File, Account = file.Identity.SearchValue, Hours = 0, Start = source.Result.Start, End = source.Result.End };
        Kind = "file"; SelectType(); FileKey = file.Key;
        Result = source.Result with { Account = Query.Account, Events = source.Result.Events.Where(item => file.EventIds.Contains(item.Id)).ToArray(), EvidenceCaptureId = null };
        Saved = cache.Save(User, Query, Result, "File from user investigation");
        if (Saved is not null) return RedirectToPage("/Index", new { kind = "file", investigation = Saved.Id, fileKey = FileKey });
        CacheNotice = "The file is shown from loaded evidence, but navigation caching is unavailable. Run a file search to retrieve additional logs.";
        ModelState.Clear();
        return PrepareEmailView() ? Page() : NotFound();
    }

    public IActionResult OnPostEmail(string? sourceInvestigation, string? eventId)
    {
        if (!Kind.Equals("user", StringComparison.OrdinalIgnoreCase)) return NotFound();
        var source = cache.Get(User, sourceInvestigation, InvestigationKind.User);
        if (source is null || source.Result.NetworkPolicyVersion != networks.Current.Version)
            return RedirectToPage("/Index", new { kind = "user", investigation = sourceInvestigation });
        var item = source.Result.Events.FirstOrDefault(item => item.Id == eventId);
        if (item is null || EmailMessages.AdluminIntegration(item) is null || EmailMessages.DirectTarget(item) is not { } target) return NotFound();
        var field = Enum.Parse<EmailSearchField>(target.Field);
        var messages = EmailMessages.Group(source.Result.Events.Where(item => EmailMessages.AdluminIntegration(item) is not null)).Where(message => field == EmailSearchField.NetworkMessageId
            ? message.NetworkIds.Contains(target.Value, StringComparer.OrdinalIgnoreCase)
            : message.InternetIds.Contains(target.Value, StringComparer.Ordinal)).ToArray();
        if (messages.Length == 0) return NotFound();
        var ids = messages.SelectMany(message => message.EventIds).ToHashSet(StringComparer.Ordinal);
        Query = new() { Kind = InvestigationKind.Email, Account = target.Value, EmailField = field, Hours = 0, Start = source.Result.Start, End = source.Result.End };
        Kind = "email"; SelectType();
        Result = source.Result with { Account = target.Value, Events = source.Result.Events.Where(item => ids.Contains(item.Id)).ToArray(), EvidenceCaptureId = null,
            SearchSources = ["Adlumin: Microsoft 365 / Google Workspace"] };
        if (messages.Length > 1)
            Result = Result with { Warnings = Result.Warnings.Append("This internet message ID appears in multiple message groups. Select the intended email; they have not been combined.").ToArray() };
        Message = messages.Length == 1 ? messages[0].Key : null;
        Saved = cache.Save(User, Query, Result, "Message from user investigation");
        if (Saved is not null) return RedirectToPage("/Index", new { kind = "email", investigation = Saved.Id, message = Message });
        CacheNotice = "The selected email is shown below, but could not be saved for navigation. Refresh evidence to retry.";
        ModelState.Clear();
        return PrepareEmailView() ? Page() : NotFound();
    }
}
