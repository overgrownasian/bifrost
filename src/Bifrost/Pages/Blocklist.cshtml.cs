using System.ComponentModel.DataAnnotations;
using System.Text;
using Bifrost.Models;
using Bifrost.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bifrost.Pages;

[RequestSizeLimit(65536)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class BlocklistModel(ManagedIpBlocklist blocklist, AccessMode access) : PageModel
{
    [BindProperty, StringLength(ManagedIpBlocklist.MaxInputLength)] public string? Entries { get; set; }
    [BindProperty, StringLength(64)] public string? Address { get; set; }
    [BindProperty, StringLength(ManagedIpBlocklist.MaxNoteLength)] public string? Note { get; set; }
    [BindProperty, StringLength(64)] public string? Version { get; set; }
    [BindProperty, StringLength(2048)] public string? ReturnUrl { get; set; }
    [BindProperty(SupportsGet = true), StringLength(64)] public string? Search { get; set; }
    [BindProperty(SupportsGet = true)] public int ListPage { get; set; } = 1;
    [TempData] public string? BlocklistMessage { get; set; }
    public ManagedIpList? List { get; private set; }
    public string? Error { get; private set; }
    public bool CanEdit => !access.LocalDemo;
    public string FeedUrl => $"{Request.Scheme}://{Request.Host}{Request.PathBase}{ManagedIpBlocklist.FeedPath}";
    public IReadOnlyList<ManagedIpEntry> Matches => List?.Entries.Where(entry => string.IsNullOrWhiteSpace(Search) || entry.Address.Contains(Search.Trim(), StringComparison.OrdinalIgnoreCase)).ToArray() ?? [];
    public int PageCount => Math.Max(1, (Matches.Count + 49) / 50);
    public IEnumerable<ManagedIpEntry> VisibleEntries => Matches.Skip((ListPage - 1) * 50).Take(50);
    public string? BackUrl => Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null;

    private void Load()
    {
        if (!CanEdit) return;
        try { List = blocklist.Read(); ListPage = Math.Clamp(ListPage, 1, PageCount); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or FormatException)
        { Error = "The blocklist could not be loaded. Check its server storage and permissions."; Response.StatusCode = 503; }
    }

    public void OnGet() => Load();

    private IActionResult Failed(Exception error)
    {
        ModelState.AddModelError("", error is FormatException or InvalidOperationException ? error.Message : "The blocklist could not be saved. Check storage permissions or retry if another update is in progress.");
        Load();
        return Page();
    }

    public IActionResult OnPostAdd()
    {
        if (!CanEdit) return StatusCode(403);
        if (!ModelState.IsValid) { Load(); return Page(); }
        try
        {
            var count = blocklist.Add(Entries, Note);
            BlocklistMessage = count == 0 ? "Already on the IP blocklist." : $"Added {count} IP address{(count == 1 ? "" : "es")} to the blocklist. The firewall applies changes on its next successful EDL refresh.";
            if (BackUrl is { } back) return LocalRedirect(back);
            return RedirectToPage();
        }
        catch (Exception error) when (error is FormatException or InvalidOperationException or IOException or UnauthorizedAccessException) { return Failed(error); }
    }

    public IActionResult OnPostRemove()
    {
        if (!CanEdit) return StatusCode(403);
        if (!ModelState.IsValid) { Load(); return Page(); }
        try
        {
            blocklist.Remove(Address, Version);
            BlocklistMessage = "Address removed from the published blocklist. Check the firewall after its next EDL refresh.";
            return RedirectToPage(new { Search, ListPage });
        }
        catch (Exception error) when (error is FormatException or InvalidOperationException or IOException or UnauthorizedAccessException) { return Failed(error); }
    }

    public IActionResult OnGetDownload()
    {
        if (!CanEdit) return StatusCode(403);
        Load();
        return List is null ? StatusCode(503) : File(Encoding.UTF8.GetBytes(List.Text), "text/plain; charset=utf-8", "ip-blocklist.txt");
    }

    public IActionResult OnPostNote()
    {
        if (!CanEdit) return StatusCode(403);
        if (!ModelState.IsValid) { Load(); return Page(); }
        try
        {
            blocklist.UpdateNote(Address, Note, Version);
            BlocklistMessage = "Private note saved. Notes are never included in the public feed or text download.";
            return RedirectToPage(new { Search, ListPage });
        }
        catch (Exception error) when (error is FormatException or InvalidOperationException or IOException or UnauthorizedAccessException) { return Failed(error); }
    }
}
