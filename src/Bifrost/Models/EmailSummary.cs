namespace Bifrost.Models;

public sealed record EmailRecipientSummary(string Address, string[] Delivery);
public sealed record EmailClickSummary(string? Account, string? Url, string Action, DateTimeOffset? Timestamp, string Source);
public sealed record EmailLinkSummary(string Url, string Source, string? Location);
public sealed record EmailMailboxCopy(string Source, string Text, string? Html = null);
public sealed record EmailAuthenticationSummary(string Protocol, string[] Results)
{
    public string Label => Results.Length == 0 ? "Not reported" : string.Join(" / ", Results);
    public string Tone => Results.Length == 0 ? "unknown" : Results.All(value => value == "Pass") ? "pass" : "review";
}
public sealed record EmailSummary(EmailRecipientSummary[] Recipients, EmailClickSummary[] Clicks,
    EmailAuthenticationSummary[] Authentication, string[] Warnings, DateTimeOffset? LoadedAt = null)
{
    public string[] Senders { get; init; } = [];
    public string[] SenderDisplayNames { get; init; } = [];
    public EmailLinkSummary[] Links { get; init; } = [];
    public EmailMailboxCopy[] Headers { get; init; } = [];
    public EmailFlowEvent[] Flow { get; init; } = [];
    public int ClickingAccounts => Clicks.Select(click => click.Account?.Trim()).OfType<string>().Where(account => account.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Count();
}
