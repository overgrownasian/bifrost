using System.Text;

namespace Bifrost.Services;

public static class LocalEnvironment
{
    private static readonly (string Key, string Section)[] Lists = [
        ("GOOGLE_AUTH_DOMAINS", "GoogleAuthentication:AllowedDomains"), ("GOOGLE_INVESTIGATORS", "GoogleAuthentication:Investigators"),
        ("GOOGLE_DRIVE_OWNER_DOMAINS", "GoogleDrive:OwnerDomains"), ("REMEDIATION_GOOGLE_DOMAINS", "Remediation:Google:Domains"),
        ("REMEDIATION_GOOGLE_REMEDIATORS", "Remediation:GoogleRemediators"), ("REMEDIATION_PROTECTED_ACCOUNTS", "Remediation:ProtectedAccounts"),
        ("BIFROST_GOOGLE_ADMINS", "Administration:GoogleAdmins")
    ];
    public static IReadOnlyDictionary<string, string> ManagedKeys => Keys.Concat(Lists.Select(x => new KeyValuePair<string, string>(x.Key, x.Section)))
        .ToDictionary(x => x.Key, x => x.Value, StringComparer.OrdinalIgnoreCase);
    private static readonly Dictionary<string, string> Keys = new()
    {
        ["BIFROST_AUTH_PROVIDER"] = "Authentication:Provider",
        ["BIFROST_ORGANIZATION"] = "Organization:Name",
        ["DEFAULT_DOMAIN"] = "Organization:DefaultDomain",
        ["GOOGLE_AUTH_CLIENT_ID"] = "GoogleAuthentication:ClientId",
        ["GOOGLE_AUTH_CLIENT_SECRET"] = "GoogleAuthentication:ClientSecret",
        ["GOOGLE_DRIVE_SERVICE_ACCOUNT_PATH"] = "GoogleDrive:ServiceAccountPath",
        ["GOOGLE_DRIVE_DELEGATED_USER"] = "GoogleDrive:DelegatedUser",
        ["GRAPH_ENABLED"] = "MicrosoftGraph:Enabled",
        ["GRAPH_TENANT_ID"] = "MicrosoftGraph:TenantId",
        ["GRAPH_APP_ID"] = "MicrosoftGraph:ClientId",
        ["GRAPH_APP_SECRET"] = "MicrosoftGraph:ClientSecret",
        ["REMEDIATION_ENABLED"] = "Remediation:Enabled",
        ["REMEDIATION_ENTRA_ENABLED"] = "Remediation:EntraEnabled",
        ["REMEDIATION_AD_ENABLED"] = "Remediation:ActiveDirectory:Enabled",
        ["REMEDIATION_AD_SERVER"] = "Remediation:ActiveDirectory:Server",
        ["REMEDIATION_AD_SEARCH_BASE"] = "Remediation:ActiveDirectory:SearchBase",
        ["REMEDIATION_GOOGLE_ENABLED"] = "Remediation:Google:Enabled",
        ["REMEDIATION_GOOGLE_KEY_PATH"] = "Remediation:Google:ServiceAccountPath",
        ["REMEDIATION_GOOGLE_ADMIN"] = "Remediation:Google:DelegatedAdmin",
        ["ENTRA_APP_ID"] = "AzureAd:ClientId",
        ["ENTRA_TENANT_ID"] = "AzureAd:TenantId",
        ["ENTRA_APP_SECRET"] = "AzureAd:ClientSecret",
        ["ADLUMIN_API_KEY"] = "Adlumin:ApiKey",
        ["ADLUMIN_TENANT_ID"] = "Adlumin:TenantId",
        ["ADLUMIN_PAGINATION_MODE"] = "Adlumin:PaginationMode",
        ["IBOSS_ENABLED"] = "Iboss:Enabled",
        ["IBOSS_DOMAIN"] = "Iboss:CloudHost",
        ["IBOSS_API_KEY"] = "Iboss:ApiKey",
        ["IBOSS_SUBSCRIPTION_KEY"] = "Iboss:SubscriptionKey",
        ["IBOSS_ACCOUNT_ID"] = "Iboss:AccountId",
        ["IBOSS_REPORTER_HOST"] = "Iboss:ReporterHost",
        ["IBOSS_MAX_PAGES"] = "Iboss:MaxPages",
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
        foreach (var (key, section) in Lists)
            if (source[key] is { } list)
                foreach (var (entry, index) in list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select((entry, index) => (entry, index)))
                    values[section + ":" + index] = entry;
        return values;
    }
}
