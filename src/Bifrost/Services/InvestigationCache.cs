using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.Extensions.Caching.Memory;

namespace Bifrost.Services;

public sealed record SavedInvestigation(string Id, InvestigationQuery Query, InvestigationResult Result,
    DateTimeOffset LoadedAt, DateTimeOffset ExpiresAt);

public sealed class InvestigationCache(TimeProvider clock) : IDisposable
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);
    private const int MaxEntryBytes = 64 * 1024 * 1024;
    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = 128 * 1024 * 1024 });

    private static string? Owner(ClaimsPrincipal user)
    {
        if (user.Identity?.IsAuthenticated != true) return null;
        var subject = user.FindFirst("oid")?.Value ?? user.FindFirst("sub")?.Value ?? user.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrWhiteSpace(subject)) return null;
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new[] {
            user.Identity.AuthenticationType, user.FindFirst("iss")?.Value, user.FindFirst("tid")?.Value, subject }))));
    }

    public SavedInvestigation? Save(ClaimsPrincipal user, InvestigationQuery query, InvestigationResult result)
    {
        if (Owner(user) is not { } owner) return null;
        var now = clock.GetUtcNow();
        var saved = new SavedInvestigation(Guid.NewGuid().ToString("N"), query, result, now, now + Lifetime);
        // Store bytes so evidence size is bounded and callers cannot mutate a saved result.
        var bytes = JsonSerializer.SerializeToUtf8Bytes(saved);
        if (bytes.Length > MaxEntryBytes) return null;
        var key = owner + "/" + saved.Id;
        cache.Set(key, bytes, new MemoryCacheEntryOptions { Size = bytes.Length + 256L, AbsoluteExpirationRelativeToNow = Lifetime });
        if (!cache.TryGetValue<byte[]>(key, out _)) return null;
        cache.Set(owner + "/latest/" + query.Kind, saved.Id, new MemoryCacheEntryOptions { Size = 256, AbsoluteExpirationRelativeToNow = Lifetime });
        return saved;
    }

    public SavedInvestigation? Get(ClaimsPrincipal user, string? id, InvestigationKind kind)
    {
        if (Owner(user) is not { } owner || !Guid.TryParseExact(id, "N", out _) || !cache.TryGetValue<byte[]>(owner + "/" + id, out var bytes)) return null;
        var saved = JsonSerializer.Deserialize<SavedInvestigation>(bytes!);
        if (saved is null || saved.Query.Kind != kind) return null;
        if (saved.ExpiresAt <= clock.GetUtcNow()) { cache.Remove(owner + "/" + id); return null; }
        return saved;
    }

    public SavedInvestigation? Latest(ClaimsPrincipal user, InvestigationKind kind) => Owner(user) is { } owner &&
        cache.TryGetValue<string>(owner + "/latest/" + kind, out var id) ? Get(user, id, kind) : null;

    public void Dispose() => cache.Dispose();
}
