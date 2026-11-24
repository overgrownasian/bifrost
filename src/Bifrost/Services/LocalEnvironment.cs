using System.Text;

namespace Bifrost.Services;

public static class LocalEnvironment
{
    private static readonly Dictionary<string, string> Keys = new()
    {
        ["BIFROST_AUTH_PROVIDER"] = "Authentication:Provider",
        ["BIFROST_ORGANIZATION"] = "Organization:Name",
        ["GOOGLE_AUTH_CLIENT_ID"] = "GoogleAuthentication:ClientId",
        ["GOOGLE_AUTH_CLIENT_SECRET"] = "GoogleAuthentication:ClientSecret",
        ["GOOGLE_DRIVE_SERVICE_ACCOUNT_PATH"] = "GoogleDrive:ServiceAccountPath",
        ["GOOGLE_DRIVE_DELEGATED_USER"] = "GoogleDrive:DelegatedUser",
        ["GRAPH_ENABLED"] = "MicrosoftGraph:Enabled",
        ["GRAPH_TENANT_ID"] = "MicrosoftGraph:TenantId",
        ["GRAPH_APP_ID"] = "MicrosoftGraph:ClientId",
        ["GRAPH_APP_SECRET"] = "MicrosoftGraph:ClientSecret",
        ["ENTRA_APP_ID"] = "AzureAd:ClientId",
        ["ENTRA_TENANT_ID"] = "AzureAd:TenantId",
        ["ENTRA_APP_SECRET"] = "AzureAd:ClientSecret",
        ["ADLUMIN_API_KEY"] = "Adlumin:ApiKey",
        ["ADLUMIN_TENANT_ID"] = "Adlumin:TenantId",
        ["ADLUMIN_PAGINATION_MODE"] = "Adlumin:PaginationMode",
        ["IPInfo_API"] = "IpInfo:ApiKey",
        ["IPINFO_API_KEY"] = "IpInfo:ApiKey",
        ["ABUSEIPDB_API"] = "AbuseIpDb:ApiKey",
        ["ABUSEIPDB_API_KEY"] = "AbuseIpDb:ApiKey",
    };

    public static Dictionary<string, string?> Parse(string text)
    {
        IConfigurationRoot source;
        try
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(text));
            source = new ConfigurationBuilder().AddIniStream(stream).Build();
        }
        catch (FormatException)
        {
            // The INI parser includes input lines in errors, which could expose credentials.
            throw new InvalidOperationException("Invalid .env format. Use one NAME=value entry per line, with no duplicates or multiline values.");
        }
        var values = new Dictionary<string, string?>();
        foreach (var (key, setting) in Keys)
        {
            if (source[key] is not { } value) continue;
            if (value.Length >= 2 && value[0] == '\'' && value[^1] == '\'')
                value = value[1..^1];
            values[setting] = value;
        }
        if (values.Any(entry => entry.Key.StartsWith("AzureAd:") && !string.IsNullOrWhiteSpace(entry.Value)))
            values["Authentication:EntraEnabled"] = "true";
        foreach (var (key, section) in new[] { ("GOOGLE_AUTH_DOMAINS", "GoogleAuthentication:AllowedDomains"), ("GOOGLE_INVESTIGATORS", "GoogleAuthentication:Investigators"),
            ("GOOGLE_DRIVE_OWNER_DOMAINS", "GoogleDrive:OwnerDomains") })
            if (source[key] is { } list)
                foreach (var (entry, index) in list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select((entry, index) => (entry, index)))
                    values[section + ":" + index] = entry;
        return values;
    }
}
