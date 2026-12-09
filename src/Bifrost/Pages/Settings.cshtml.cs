using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[Authorize(Policy = "Admin")]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[RequestSizeLimit(262144)]
public sealed class SettingsModel(AuthenticationNetworks networks, AccessMode access, IpReputationService reputation, ApplePrivateRelayService privateRelay, SecureSettings settings, IConfiguration configuration, SettingsMigration migration, CustomIpSources customSources, ServerRestart restart, IbossService iboss) : PageModel
{
    [BindProperty(SupportsGet = true)] public string? Section { get; set; }
    [BindProperty] public long SettingsVersion { get; set; }
    public SettingsSection CurrentSection => SettingsCatalog.Sections.First(s => s.Id == Section);
    public Dictionary<string, string> DisplayValues { get; private set; } = [];
    public HashSet<string> ConfiguredSecrets { get; private set; } = [];
    public bool RestartRequired => SettingsVersion != settings.ActiveRevision;
    public bool Recovery => settings.Recovery;
    public string ServerInstance => restart.Instance;
    public bool RestartPending => restart.Pending;
    public string SettingsDirectory => settings.DirectoryPath;
    public SettingsChange[] Changes => settings.History();
    public int LegacyEntries { get; private set; }
    public string? MigrationError { get; private set; }
    public IActionResult OnGet()
    {
        Section ??= "organization";
        if (!SettingsCatalog.Sections.Any(s => s.Id == Section)) return NotFound();
        LoadConfiguration(); LoadNetworks();
        if(Section=="system")try{LegacyEntries=migration.Remaining();}catch(Exception e)when(e is SettingsException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException or FormatException)
        {MigrationError=e is SettingsException?e.Message:"Legacy configuration could not be inspected. Review server file permissions and format.";}
        return Page();
    }
    public IActionResult OnPostCleanMigration()
    {
        if(!CanEdit)return StatusCode(403);
        try{var count=migration.Clean(User,access,configuration);StatusMessage=$"Removed {count} migrated entries from legacy configuration. An encrypted backup was verified first.";}
        catch(Exception e)when(e is SettingsException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException or FormatException or Microsoft.Data.Sqlite.SqliteException)
        {StatusMessage=e is SettingsException?e.Message:"Legacy cleanup could not finish. Review the server file permissions. Encrypted settings remain available.";}
        return RedirectToPage("/Settings",new{section="system"});
    }
    public IActionResult OnPostRestart()
    {
        if(!CanEdit)return StatusCode(403);
        if(!long.TryParse(Request.Form["SettingsVersion"],out var revision))return BadRequest();
        try
        {
            restart.Request(User,Request.Form["Instance"],revision,Request.Form["Confirmation"]);
            return new JsonResult(new{instance=restart.Instance,message="Bifrost is restarting."}){StatusCode=StatusCodes.Status202Accepted};
        }
        catch(SettingsException error){return new JsonResult(new{error=error.Message}){StatusCode=StatusCodes.Status409Conflict};}
        catch(Exception error)when(error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        {return new JsonResult(new{error="The restart could not be audited. Check the settings database and server permissions; no restart was requested."}){StatusCode=503};}
    }
    public async Task<IActionResult> OnPostTestIbossAsync(CancellationToken cancellationToken)
    {
        if (!CanEdit) return StatusCode(403);
        if (settings.Configuration().Revision != settings.ActiveRevision)
        {
            StatusMessage = "Restart Bifrost to apply saved settings before testing the iboss connection.";
            return RedirectToPage("/Settings", new { section = "connections" });
        }
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(45));
        try { StatusMessage = await iboss.TestAsync(budget.Token); }
        catch (IbossException error) { StatusMessage = error.Message; }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { StatusMessage = "The iboss connection test timed out. Check connectivity to the configured cloud and reporting hosts."; }
        catch (Exception error) when (error is HttpRequestException or System.Text.Json.JsonException or IOException or FormatException)
        { StatusMessage = "The iboss connection test failed. Check the key, hostnames and reporting access in Settings."; }
        return RedirectToPage("/Settings", new { section = "connections" });
    }
    private void LoadConfiguration()
    {
        var saved = settings.Configuration(); SettingsVersion = saved.Revision;
        DisplayValues = SettingsCatalog.Fields.Where(f => !f.Secret).ToDictionary(f => f.Key, f => saved.Values.GetValueOrDefault(f.Key, f.Default));
        ConfiguredSecrets = SettingsCatalog.Fields.Where(f => f.Secret && !string.IsNullOrEmpty(saved.Values.GetValueOrDefault(f.Key))).Select(f => f.Key).ToHashSet();
    }
    private IActionResult RenderNetworks() { Section = "networks"; LoadConfiguration(); return Page(); }
    public async Task<IActionResult> OnPostSaveAsync()
    {
        if (!CanEdit) return StatusCode(403);
        if (!SettingsCatalog.Fields.Any(f => f.Section == Section)) return BadRequest();
        var values = new Dictionary<string, string>();
        try
        {
            if (Section == "access" && Request.Form["AcknowledgeAccess"] != "true") throw new SettingsException("Confirm that sign-in changes can affect access after a restart.");
            foreach (var field in SettingsCatalog.Fields.Where(f => f.Section == Section))
            {
                if (!field.Secret) { values[field.Key] = Request.Form["Values[" + field.Key + "]"].ToString(); continue; }
                var action = Request.Form["SecretAction[" + field.Key + "]"].ToString();
                if (action == "keep") continue;
                if (action == "clear") { values[field.Key] = ""; continue; }
                if (action != "replace") throw new SettingsException("Choose Keep, Replace or Remove for each credential.");
                if (field.Kind == "credential")
                {
                    var upload = Request.Form.Files.GetFile("Credential[" + field.Key + "]");
                    if (upload is null || upload.Length is < 1 or > 65536) throw new SettingsException("Choose a service-account JSON file, up to 64 KB.");
                    using var reader = new StreamReader(upload.OpenReadStream()); values[field.Key] = await reader.ReadToEndAsync();
                }
                else values[field.Key] = Request.Form["Values[" + field.Key + "]"].ToString();
                if (string.IsNullOrWhiteSpace(values[field.Key])) throw new SettingsException("Enter the new credential, or choose Keep or Remove.");
            }
            settings.SaveSection(User, access, configuration, Section!, SettingsVersion, values);
            StatusMessage = "Settings saved securely. Restart Bifrost to apply connection and access changes.";
            return RedirectToPage("/Settings", new { section = Section });
        }
        catch (SettingsException error) { ModelState.Clear(); ModelState.AddModelError("", error.Message); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        { ModelState.Clear(); ModelState.AddModelError("", "Settings could not be saved. Check the database and server folder permissions; the active configuration is unchanged."); }
        finally { values.Clear(); }
        LoadConfiguration(); return Page();
    }
    [BindProperty] public List<NetworkRangeInput> NetworkRanges { get; set; } = [];
    [BindProperty] public string Version { get; set; } = "";
    [TempData] public string? StatusMessage { get; set; }
    public string? NetworkError => networks.Current.Error;
    public bool CanEdit => SettingsCatalog.Allowed(User, access, configuration);
    public IReadOnlyList<ReputationFeed> ReputationFeeds => reputation.Feeds;
    public PrivateRelayFeed PrivateRelayFeed => privateRelay.Feed;
    [TempData] public string? ReputationStatus { get; set; }
    [BindProperty] public string? SourceId { get; set; }
    [BindProperty] public bool? SourceEnabled { get; set; }
    public bool CanTogglePrivateRelay => privateRelay.CanToggle;
    public string? FeedSettingsError => reputation.SettingsError ?? privateRelay.SettingsError;
    public CustomIpSourceState CustomSources => customSources.Current;
    [TempData] public string? CustomSourceError { get; set; }

    public IActionResult OnPostSaveCustomSource()
    {
        if (!CanEdit) return StatusCode(403);
        try
        {
            var form = Request.Form;
            if (!long.TryParse(form["CustomVersion"], out var version) || !int.TryParse(form["RefreshEvery"], out var every) ||
                !int.TryParse(form["RefreshUnit"], out var unit) || unit is not (1 or 60 or 1440) || every < 1 || every > 10080)
                throw new SettingsException("Enter a valid refresh interval and reload Settings if this form is outdated.");
            var name = form["CustomName"].ToString();
            if (reputation.Feeds.Any(f => !f.IsCustom && f.Name.Equals(name.Trim(), StringComparison.OrdinalIgnoreCase)) || name.Trim().Equals("Apple iCloud Private Relay", StringComparison.OrdinalIgnoreCase))
                throw new SettingsException("Choose a name different from the built-in sources.");
            var source = customSources.Save(form["CustomId"], name, form["CustomUrl"].ToString(), every * unit, version, SecureSettings.Actor(User));
            ReputationStatus = source.Name + " saved. Its schedule is active now; use Refresh for an immediate check. Re-run an investigation to update its matches.";
        }
        catch (SettingsException error) { CustomSourceError = error.Message; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        { CustomSourceError = "The custom source could not be saved. Check the settings database and server data folder permissions."; }
        return RedirectToPage("/Settings", new { section = "intelligence" });
    }
    public IActionResult OnPostDeleteCustomSource()
    {
        if (!CanEdit) return StatusCode(403);
        if (Request.Form["ConfirmRemoval"] != "true" || !long.TryParse(Request.Form["CustomVersion"], out var version)) return BadRequest();
        try
        {
            customSources.Delete(Request.Form["CustomId"].ToString(), version, SecureSettings.Actor(User));
            ReputationStatus = "Custom source removed from checks and scheduled refreshes. Evidence already saved to a case is unchanged.";
        }
        catch (SettingsException error) { CustomSourceError = error.Message; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        { CustomSourceError = "The custom source could not be removed. Check the settings database and server data folder permissions."; }
        return RedirectToPage("/Settings", new { section = "intelligence" });
    }

    public async Task<IActionResult> OnPostToggleReputationSourceAsync(CancellationToken cancellationToken)
    {
        if (!CanEdit) return StatusCode(403);
        if (SourceEnabled is null || string.IsNullOrWhiteSpace(SourceId)) return BadRequest();
        try
        {
            if (SourceId == ApplePrivateRelayService.SourceId) await privateRelay.SetEnabledAsync(SourceEnabled.Value, cancellationToken, SecureSettings.Actor(User));
            else await reputation.SetEnabledAsync(SourceId, SourceEnabled.Value, cancellationToken, SecureSettings.Actor(User));
            ReputationStatus = SourceEnabled.Value ? "Source enabled. Its saved copy is available now; use Refresh to request an update." :
                SourceId == "bifrost-managed" ? "Bifrost list checks disabled. The public EDL and its entries are unchanged." :
                "Source disabled. It is excluded from checks and new refreshes. Reload an investigation to update its displayed matches.";
        }
        catch (ArgumentException) { return BadRequest(); }
        catch (Exception error) when (error is InvalidOperationException or SettingsException) { ReputationStatus = error.Message; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        { ReputationStatus = "IP source settings could not be saved. Check the server data directory permissions. The active settings are unchanged."; }
        return RedirectToPage("/Settings", new { section = "intelligence" });
    }

    public async Task<IActionResult> OnPostRefreshReputationSourceAsync(CancellationToken cancellationToken)
    {
        if (!CanEdit) return StatusCode(403);
        if (string.IsNullOrWhiteSpace(SourceId)) return BadRequest();
        try { ReputationStatus = SourceId == ApplePrivateRelayService.SourceId ? await privateRelay.RefreshSourceAsync(cancellationToken) : await reputation.RefreshSourceAsync(SourceId, cancellationToken); }
        catch (ArgumentException) { return BadRequest(); }
        return RedirectToPage("/Settings", new { section = "intelligence" });
    }

    public async Task<IActionResult> OnPostRefreshReputationAsync(CancellationToken cancellationToken)
    {
        if (!CanEdit) return StatusCode(403);
        await Task.WhenAll(reputation.RefreshAsync(true, cancellationToken), privateRelay.RefreshAsync(true, cancellationToken));
        ReputationStatus = "Enabled IP feeds checked for refresh. Recently checked or busy sources were reused (five minutes; 15 minutes for TweetFeed). Reload an investigation to apply the latest lists.";
        return RedirectToPage("/Settings", new { section = "intelligence" });
    }

    public void LoadNetworks()
    {
        var policy = networks.Current;
        NetworkRanges = policy.Networks.Select(entry => new NetworkRangeInput { Cidr = entry.Cidr, Label = entry.Label, IsInternal = entry.IsInternal }).ToList();
        if (NetworkRanges.Count == 0) NetworkRanges.Add(new() { IsInternal = true });
        Version = policy.Version;
    }

    public async Task<IActionResult> OnPostNetworksAsync(CancellationToken cancellationToken)
    {
        if (!CanEdit) return StatusCode(403);
        if (!ModelState.IsValid) return RenderNetworks();
        try { await networks.SaveAsync(NetworkRanges.Select(entry => new NamedNetwork(entry.Cidr, entry.Label, entry.IsInternal!.Value)), Version, cancellationToken, SecureSettings.Actor(User)); }
        catch (FormatException error) { ModelState.AddModelError(nameof(NetworkRanges), error.Message); return RenderNetworks(); }
        catch (Exception error) when (error is InvalidOperationException or SettingsException) { ModelState.AddModelError("", error.Message); return RenderNetworks(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        { ModelState.AddModelError("", "The list could not be saved. Check the settings database and server data folder permissions. The active network list is unchanged."); return RenderNetworks(); }
        StatusMessage = "Network ranges saved. Run a new investigation to use the updated names and classifications.";
        return RedirectToPage("/Settings", new { section = "networks" });
    }
}
