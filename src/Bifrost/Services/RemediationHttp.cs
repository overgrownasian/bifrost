using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Bifrost.Services;

public sealed class RemediationException(string message, bool uncertain = false, string category = "Error") : Exception(message)
{ public bool Uncertain { get; } = uncertain; public string Category { get; } = category; }

// These clients never retry mutations or log request bodies, passwords, tokens or provider error text.
public sealed class RemediationHttp(IHttpClientFactory clients)
{
    public async Task<JsonElement> Send(string url, HttpMethod method, string? token, object? body, CancellationToken ct)
    {
        using var client = clients.CreateClient("Remediation");
        using var request = new HttpRequestMessage(method, url);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is HttpContent content) request.Content = content;
        else if (body is not null) request.Content = JsonContent.Create(body);
        using var response = await client.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            if (request.RequestUri!.Host == "oauth2.googleapis.com" && request.RequestUri.AbsolutePath == "/token" &&
                response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            {
                try
                {
                    using var error = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
                    var message = Text(error.RootElement, "error") switch {
                        "unauthorized_client" or "access_denied" => "Google domain-wide delegation has not authorized this service account or the requested scopes. In Google Admin, authorize the key's numeric client ID for admin.directory.user and admin.directory.user.security in the delegated administrator's Workspace organization.",
                        "invalid_grant" => "Google rejected the service-account assertion. Verify the delegated administrator's primary email, the active service-account key and the server clock.",
                        "invalid_client" or "deleted_client" or "disabled_client" => "Google rejected the service-account client. Verify that the service account and its key are active and belong together.",
                        "invalid_scope" => "Google rejected the requested scopes. Verify admin.directory.user and admin.directory.user.security in domain-wide delegation.",
                        "admin_policy_enforced" => "Google Workspace policy blocked the requested scopes. Review API access controls with your Workspace administrator.",
                        _ => null
                    };
                    if (message is not null) throw new RemediationException(message);
                }
                catch (JsonException) { /* Fall back to the status-only error; provider text is never displayed. */ }
            }
            throw new RemediationException(response.StatusCode switch {
            HttpStatusCode.NotFound => "Account not found in this directory.",
            HttpStatusCode.Forbidden => "The directory denied this request. Check the application's permissions and delegated administrative rights.",
            HttpStatusCode.Unauthorized => "The directory rejected the credentials. Check the connection settings.",
            HttpStatusCode.TooManyRequests => "The directory is rate limiting requests. This request was not automatically retried.",
            HttpStatusCode.BadRequest => "The directory rejected this request. Check the account's source of authority and password policy.",
            _ => "The directory could not confirm completion. Verify its current state before trying again."
            }, (int)response.StatusCode >= 500, response.StatusCode == HttpStatusCode.NotFound ? "NotFound" : "Error");
        }
        var bytes = await response.Content.ReadAsByteArrayAsync(ct);
        if (bytes.Length == 0) return default;
        using var json = JsonDocument.Parse(bytes);
        return json.RootElement.Clone();
    }
    public static string? Text(JsonElement json, string name) => json.ValueKind == JsonValueKind.Object &&
        json.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.String ? field.GetString() : null;
    public static bool? Flag(JsonElement json, string name) => json.ValueKind == JsonValueKind.Object &&
        json.TryGetProperty(name, out var field) && field.ValueKind is JsonValueKind.True or JsonValueKind.False ? field.GetBoolean() : null;
    public static string Token(JsonElement json) => Text(json, "access_token") is { Length: > 0 and <= 32768 } token && !token.Any(char.IsControl)
        ? token : throw new RemediationException("The provider did not return a valid access token.");
}
