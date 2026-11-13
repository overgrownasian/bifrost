using System.Net.Mail;
using System.Security.Claims;

namespace Bifrost.Models;

public sealed class GoogleSignInSettings
{
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
    public string[] AllowedDomains { get; set; } = [];
    public string[] Investigators { get; set; } = [];
    public bool IsValid() => !string.IsNullOrWhiteSpace(ClientId) && !string.IsNullOrWhiteSpace(ClientSecret) &&
        AllowedDomains.Length is > 0 and <= 128 && AllowedDomains.All(domain => domain.Contains('.') && Uri.CheckHostName(domain) == UriHostNameType.Dns) &&
        Investigators.Length is > 0 and <= 512 && Investigators.All(email => MailAddress.TryCreate(email, out var address) && address.Address == email);

    public bool Allows(ClaimsPrincipal principal) =>
        !string.IsNullOrWhiteSpace(principal.FindFirst("sub")?.Value) &&
        string.Equals(principal.FindFirst("email_verified")?.Value, "true", StringComparison.OrdinalIgnoreCase) &&
        AllowedDomains.Contains(principal.FindFirst("hd")?.Value, StringComparer.OrdinalIgnoreCase) &&
        Investigators.Contains(principal.FindFirst("email")?.Value, StringComparer.OrdinalIgnoreCase);
}
