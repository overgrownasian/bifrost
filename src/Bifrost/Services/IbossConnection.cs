using System.Globalization;

namespace Bifrost.Services;

public sealed class IbossConnection(IConfiguration config)
{
    public bool Enabled => config.GetValue<bool>("Iboss:Enabled");
    public string CloudHost => config["Iboss:CloudHost"]?.Trim().ToLowerInvariant() is { Length: > 0 } host ? host : "api.ibosscloud.com";
    // Keep the saved setting key so previously stored credentials survive the label correction.
    public string ApiToken => config["Iboss:ApiKey"] ?? "";
    public string SubscriptionKey => config["Iboss:SubscriptionKey"]?.Trim() ?? "";
    public string? AccountId => string.IsNullOrWhiteSpace(config["Iboss:AccountId"]) ? null : config["Iboss:AccountId"]!.Trim();
    public string? ReporterHost => string.IsNullOrWhiteSpace(config["Iboss:ReporterHost"]) ? null : config["Iboss:ReporterHost"]!.Trim().ToLowerInvariant();
    public int MaxPages => int.TryParse(config["Iboss:MaxPages"], out var pages) ? pages : 50;
    public bool Configured => Enabled && Error is null;
    public string? Error => !ValidHost(CloudHost) ? "Enter the iboss cloud API hostname in Settings." :
        string.IsNullOrWhiteSpace(ApiToken) ? "Add the iboss API token in Settings → Data connections." :
        ApiToken.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c > 126) ? "Paste only the iboss API Token value, without a Bearer prefix or whitespace." :
        AccountId is not null && !ValidAccountId(AccountId) ? "The iboss account ID must be a positive number." :
        ReporterHost is not null && !ValidHost(ReporterHost) ? "Enter a valid iboss reporter hostname, without a URL or port." :
        MaxPages is < 1 or > 200 ? "The iboss page limit must be between 1 and 200." : null;
    public static bool ValidHost(string value) => value.Length <= 253 && value.Contains('.') && !value.EndsWith('.') &&
        !value.Any(char.IsWhiteSpace) && Uri.CheckHostName(value) == UriHostNameType.Dns && value.Split('.').All(part => part.Length is > 0 and <= 63 && part[0] != '-' && part[^1] != '-');
    public static bool ValidAccountId(string value) => long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var id) && id > 0;
    public bool TrustedReporter(string host)
    {
        if (!ValidHost(host)) return false;
        if (ReporterHost is not null) return host.Equals(ReporterHost, StringComparison.OrdinalIgnoreCase);
        return TrustedCloudNode(host);
    }
    public bool TrustedCloudNode(string host)
    {
        if (!ValidHost(host)) return false;
        var domain = CloudHost.StartsWith("api.", StringComparison.OrdinalIgnoreCase) ? CloudHost[4..] : CloudHost;
        return host.Equals(domain, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);
    }
}

public sealed class IbossException(string message) : Exception(message);
