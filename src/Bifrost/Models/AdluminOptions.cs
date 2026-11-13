namespace Bifrost.Models;

public sealed class AdluminOptions
{
    public string ApiKey { get; set; } = "";
    public string TenantId { get; set; } = "";
    public string PaginationMode { get; set; } = "Scroll";
    public string[] Endpoints { get; set; } = [];
    public int MaxPagesPerEndpoint { get; set; } = 10;
    public bool HasCredentials => !string.IsNullOrWhiteSpace(ApiKey) && !string.IsNullOrWhiteSpace(TenantId);
    public FieldMapping Fields { get; set; } = new();
    public static readonly string[] SupportedEndpoints = ["detections", "endpoint_data", "complete_endpoint_data", "network_data", "device_data", "firewall"];
    public bool IsValid() =>
        (string.IsNullOrWhiteSpace(ApiKey) == string.IsNullOrWhiteSpace(TenantId)) &&
        !ApiKey.Any(char.IsControl) && TenantId.Length <= 256 && !TenantId.Any(char.IsControl) &&
        PaginationMode is "Scroll" or "Page" && MaxPagesPerEndpoint is >= 1 and <= 20 &&
        Endpoints.Length is >= 1 and <= 6 && Endpoints.Distinct().Count() == Endpoints.Length &&
        Endpoints.All(SupportedEndpoints.Contains);
}
// Defaults include documented fields and fields verified in this tenant's live event responses.
public sealed class FieldMapping
{
    public string[] Timestamp { get; set; } = ["event_time", "timewritten"];
    public string[] Title { get; set; } = ["detection_type", "activity", "event_type", "action"];
    public string[] Summary { get; set; } = ["information", "summary", "message_raw", "firewall_data"];
    public string[] Account { get; set; } = ["account_used", "username_email", "username"];
    public string[] Severity { get; set; } = ["severity", "severity_name"];
    public string[] Ips { get; set; } = ["source_address", "destination_address"];
    public string[] Devices { get; set; } = ["source_host", "destination_host", "source_hostname", "destination_hostname"];
}
