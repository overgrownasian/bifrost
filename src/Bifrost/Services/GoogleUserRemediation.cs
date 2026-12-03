using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using static Bifrost.Services.RemediationHttp;

namespace Bifrost.Services;

public sealed class GoogleUserRemediation(RemediationHttp http, IConfiguration config) : IRemediationDirectory
{
    public string Provider => "Google Workspace";
    private const string Users = "https://admin.googleapis.com/admin/directory/v1/users/";
    private bool AllowedDomain(string email) => RemediationRules.Email(email) &&
        (config.GetSection("Remediation:Google:Domains").Get<string[]>() ?? []).Contains(email.Split('@')[1], StringComparer.OrdinalIgnoreCase);
    private async Task<string> AccessToken(CancellationToken ct)
    {
        var admin = config["Remediation:Google:DelegatedAdmin"];
        if (!config.GetValue<bool>("Remediation:Google:Enabled") || !GoogleServiceCredential.Configured(config, "Remediation:Google") || !AllowedDomain(admin ?? ""))
            throw new RemediationException("Google remediation needs its service-account key, delegated administrator and allowed Workspace domains.");
        using var key = JsonDocument.Parse(await GoogleServiceCredential.Read(config, "Remediation:Google", ct));
        if (Text(key.RootElement, "type") != "service_account") throw new RemediationException("A Google service-account key is required.");
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string Encode(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var input = Encode(JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", typ = "JWT" })) + "." +
            Encode(JsonSerializer.SerializeToUtf8Bytes(new { iss = Text(key.RootElement, "client_email"), sub = admin,
                aud = "https://oauth2.googleapis.com/token", iat = now, exp = now + 300,
                scope = "https://www.googleapis.com/auth/admin.directory.user https://www.googleapis.com/auth/admin.directory.user.security" }));
        using var rsa = RSA.Create();
        rsa.ImportFromPem(Text(key.RootElement, "private_key") ?? throw new RemediationException("The Google key is missing."));
        var assertion = input + "." + Encode(rsa.SignData(Encoding.UTF8.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        return Token(await http.Send("https://oauth2.googleapis.com/token", HttpMethod.Post, null,
            new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer", ["assertion"] = assertion }), ct));
    }
    private async Task<RemediationAccount> Read(string key, string token, CancellationToken ct)
    {
        var json = await http.Send(Users + Uri.EscapeDataString(key) + "?projection=basic&fields=id,primaryEmail,name/fullName,suspended", HttpMethod.Get, token, null, ct);
        var id = Text(json, "id"); var email = Text(json, "primaryEmail");
        if (id is not { Length: > 0 and <= 128 } || !id.All(char.IsAsciiDigit) || !AllowedDomain(email ?? ""))
            throw new RemediationException("Google did not return a user in the configured Workspace domains.");
        return new(Provider, id, email!, json.TryGetProperty("name", out var name) ? Text(name, "fullName") ?? "" : "", Flag(json, "suspended") is { } suspended ? !suspended : null, null);
    }
    public async Task<RemediationDirectoryStatus> Lookup(string account, CancellationToken ct)
    {
        if (!config.GetValue<bool>("Remediation:Google:Enabled")) return new(Provider, null, "Google remediation is not enabled.", State: "NotConfigured");
        if (!AllowedDomain(account)) return new(Provider, null, "No Google account lookup: the address is outside the configured Workspace domains.", State: "Unavailable");
        var found = await Read(account, await AccessToken(ct), ct);
        if (!found.Login.Equals(account, StringComparison.OrdinalIgnoreCase)) throw new RemediationException("This Google address is an alias. Use its verified primary address for remediation.");
        return new(Provider, found, "Disable suspends this Google account; re-enable removes the suspension. Session sign-out is also supported.");
    }
    public async Task<RemediationResult> Execute(RemediationAccount account, string action, string? password, CancellationToken ct)
    {
        if (action is not ("Disable" or "Enable" or "RevokeSessions")) throw new RemediationException("Google supports suspension, re-enablement and session revocation. Password resets are managed in Entra / AD.");
        var token = await AccessToken(ct);
        if (!RemediationRules.SameIdentity(account, await Read(account.Id, token, ct))) throw new RemediationException("The Google identity changed. Refresh and confirm again.");
        if (action == "RevokeSessions")
        {
            await http.Send(Users + Uri.EscapeDataString(account.Id) + "/signOut", HttpMethod.Post, token, null, ct);
            return new(Provider, "Succeeded", "Google accepted sign-out from web and device sessions and reset sign-in cookies. Third-party OAuth grants are unchanged.");
        }
        // users.update supports partial fields: change only suspension, using the confirmed immutable ID.
        await http.Send(Users + Uri.EscapeDataString(account.Id), HttpMethod.Put, token, new { suspended = action == "Disable" }, ct);
        try
        {
            var verified = await Read(account.Id, token, ct);
            if (!RemediationRules.SameIdentity(account, verified) || verified.Enabled != (action == "Enable"))
                return new(Provider, "Unknown", "Google accepted the change, but the current account status has not confirmed it yet. Check Google before retrying.");
        }
        catch (Exception error) when (error is RemediationException or HttpRequestException or OperationCanceledException or JsonException)
        { return new(Provider, "Unknown", "Google accepted the action, but verification failed. Check Google before retrying."); }
        return new(Provider, "Succeeded", action == "Disable" ? "Google account suspension verified." : "Google account re-enablement verified.");
    }
}
