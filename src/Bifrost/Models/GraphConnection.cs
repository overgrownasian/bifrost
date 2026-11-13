namespace Bifrost.Models;

public sealed class GraphConnection(IConfiguration config)
{
    // An explicit data connection never borrows missing fields from the sign-in app.
    private string Section => new[] { "TenantId", "ClientId", "ClientSecret" }.Any(key => !string.IsNullOrWhiteSpace(config["MicrosoftGraph:" + key])) ? "MicrosoftGraph" : "AzureAd";
    public string? TenantId => config[Section + ":TenantId"];
    public string? ClientId => config[Section + ":ClientId"];
    public string? ClientSecret => config[Section + ":ClientSecret"];
    public bool Enabled => config.GetValue("MicrosoftGraph:Enabled", true);
    public bool IsConfigured => Enabled && Guid.TryParse(TenantId, out _) && Guid.TryParse(ClientId, out _) && !string.IsNullOrWhiteSpace(ClientSecret);
}
