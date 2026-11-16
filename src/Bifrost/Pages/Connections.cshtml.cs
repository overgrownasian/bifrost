using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

public sealed class ConnectionsModel(AuthenticationNetworks networks, AccessMode access, IpReputationService reputation, ApplePrivateRelayService privateRelay) : PageModel
{
    [BindProperty] public List<NetworkRangeInput> NetworkRanges { get; set; } = [];
    [BindProperty] public string Version { get; set; } = "";
    [TempData] public string? StatusMessage { get; set; }
    public string? NetworkError => networks.Current.Error;
    public bool CanEdit => !access.LocalDemo;
    public IReadOnlyList<ReputationFeed> ReputationFeeds => reputation.Feeds;
    public PrivateRelayFeed PrivateRelayFeed => privateRelay.Feed;
    [TempData] public string? ReputationStatus { get; set; }

    public async Task<IActionResult> OnPostRefreshReputationAsync(CancellationToken cancellationToken)
    {
        if (!CanEdit) return StatusCode(403);
        await Task.WhenAll(reputation.RefreshAsync(true, cancellationToken), privateRelay.RefreshAsync(true, cancellationToken));
        ReputationStatus = "IP feed refresh finished. Recently checked sources were reused (five minutes; 15 minutes for TweetFeed). Reopen an investigation to apply the latest lists.";
        return RedirectToPage("/Connections", null, null, "ip-reputation-sources");
    }

    public void OnGet()
    {
        var policy = networks.Current;
        NetworkRanges = policy.Networks.Select(entry => new NetworkRangeInput { Cidr = entry.Cidr, Label = entry.Label, IsInternal = entry.IsInternal }).ToList();
        if (NetworkRanges.Count == 0) NetworkRanges.Add(new() { IsInternal = true });
        Version = policy.Version;
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!CanEdit) return StatusCode(403);
        if (!ModelState.IsValid) return Page();
        try { await networks.SaveAsync(NetworkRanges.Select(entry => new NamedNetwork(entry.Cidr, entry.Label, entry.IsInternal!.Value)), Version, cancellationToken); }
        catch (FormatException error) { ModelState.AddModelError(nameof(NetworkRanges), error.Message); return Page(); }
        catch (InvalidOperationException error) { ModelState.AddModelError("", error.Message); return Page(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { ModelState.AddModelError("", "The list could not be saved. Check the server's App_Data folder permissions. The active network list is unchanged."); return Page(); }
        StatusMessage = "Network ranges saved. Run a new investigation to use the updated names and classifications.";
        return RedirectToPage();
    }
}
