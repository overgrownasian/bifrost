using System.Security.Cryptography;
using System.Text.Json;

namespace Bifrost.Services;

public static class GoogleServiceCredential
{
    public static bool Configured(IConfiguration config, string section) => !string.IsNullOrWhiteSpace(config[section+":ServiceAccountJson"]) || !string.IsNullOrWhiteSpace(config[section+":ServiceAccountPath"]);
    public static async Task<string> Read(IConfiguration config, string section, CancellationToken ct)
    {
        if(config[section+":ServiceAccountJson"] is { Length: >0 } stored) return stored;
        var path=config[section+":ServiceAccountPath"];
        if(!Path.IsPathFullyQualified(path??"") || new FileInfo(path!).Length>65536)throw new IOException("Configure a bounded Google service-account credential.");
        return await File.ReadAllTextAsync(path!,ct);
    }
    public static void Validate(string value)
    {
        try
        {
            using var json=JsonDocument.Parse(value);var root=json.RootElement;
            if(root.GetProperty("type").GetString()!="service_account" || root.GetProperty("client_email").GetString() is not { } email ||
                !email.EndsWith(".gserviceaccount.com",StringComparison.OrdinalIgnoreCase) || !Bifrost.Models.RemediationRules.Email(email))throw new FormatException();
            using var rsa=RSA.Create();rsa.ImportFromPem(root.GetProperty("private_key").GetString());
            if(rsa.KeySize<2048)throw new FormatException();
        }
        catch(Exception e) when(e is JsonException or FormatException or KeyNotFoundException or InvalidOperationException or ArgumentException or CryptographicException)
        { throw new SettingsException("Upload a valid Google service-account JSON key with an RSA private key. The credential was not saved."); }
    }
}
