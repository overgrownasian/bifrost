namespace Bifrost.Models;

public sealed record AccessMode(bool LocalDemo, string Provider = "Entra")
{
    public string ProviderLabel => Provider == "Google" ? "Google Workspace" : "Microsoft Entra";
    public static AccessMode FromConfiguration(IConfiguration config, bool development)
    {
        var entra = config.GetValue<bool>("Authentication:EntraEnabled");
        var provider = config["Authentication:Provider"];
        if (string.IsNullOrWhiteSpace(provider)) provider = entra ? "Entra" : "None";
        var preview = development && config.GetValue<bool>("Authentication:AllowLocalDemo");
        var anyCredentials = new[] { "Adlumin:ApiKey", "Adlumin:TenantId", "AzureAd:TenantId", "AzureAd:ClientId", "AzureAd:ClientSecret", "IpInfo:ApiKey", "AbuseIpDb:ApiKey",
            "MicrosoftGraph:TenantId", "MicrosoftGraph:ClientId", "MicrosoftGraph:ClientSecret", "GoogleAuthentication:ClientId", "GoogleAuthentication:ClientSecret",
            "GoogleDrive:ServiceAccountJson", "GoogleDrive:ServiceAccountPath", "Remediation:Google:ServiceAccountJson", "Remediation:Google:ServiceAccountPath", "Remediation:SentinelOne:ApiToken" }
            .Any(key => !string.IsNullOrWhiteSpace(config[key]));
        if (provider == "None" && preview && !anyCredentials) return new(true);
        if (provider == "Google")
        {
            if (!(config.GetSection("GoogleAuthentication").Get<GoogleSignInSettings>() ?? new()).IsValid())
                throw new InvalidOperationException("Configure GoogleAuthentication client credentials, allowed Workspace domains and explicit investigator emails. See README.");
            return new(false, "Google");
        }
        if (provider != "Entra" || !Guid.TryParse(config["AzureAd:TenantId"], out _) ||
            !Guid.TryParse(config["AzureAd:ClientId"], out _) || string.IsNullOrWhiteSpace(config["AzureAd:ClientSecret"]))
            throw new InvalidOperationException("Configure Authentication:Provider as Entra or Google with its required settings before using credentials or hosting BIFROST. Local demo requires Development, AllowLocalDemo=true and no credentials. See README.");
        if (config["AzureAd:Instance"] != "https://login.microsoftonline.com/")
            throw new InvalidOperationException("AzureAd:Instance must be https://login.microsoftonline.com/.");
        return new(false);
    }
}
