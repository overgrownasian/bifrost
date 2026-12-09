using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;
using Microsoft.Extensions.Caching.Memory;

namespace Bifrost.Services;

public sealed record SavedInvestigation(string Id, InvestigationQuery Query, InvestigationResult Result,
    DateTimeOffset LoadedAt, DateTimeOffset ExpiresAt)
{
    public string Origin { get; init; } = "Adlumin investigation";
    public int Revision { get; init; }
}

public sealed class InvestigationCache(TimeProvider clock) : IDisposable
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);
    private const int MaxEntryBytes = 64 * 1024 * 1024;
    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = 128 * 1024 * 1024 });

    internal static string? Owner(ClaimsPrincipal user)
    {
        if (user.Identity?.IsAuthenticated != true) return null;
        var subject = user.FindFirst("oid")?.Value ?? user.FindFirst("sub")?.Value ?? user.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrWhiteSpace(subject)) return null;
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new[] {
            user.Identity.AuthenticationType, user.FindFirst("iss")?.Value, user.FindFirst("tid")?.Value, subject }))));
    }

    public SavedInvestigation? Save(ClaimsPrincipal user, InvestigationQuery query, InvestigationResult result, string origin = "Adlumin investigation", bool rememberLatest = true)
    {
        if (Owner(user) is not { } owner) return null;
        var now = clock.GetUtcNow();
        var saved = new SavedInvestigation(Guid.NewGuid().ToString("N"), query, result, now, now + Lifetime) { Origin = origin };
        // Store bytes so evidence size is bounded and callers cannot mutate a saved result.
        var bytes = JsonSerializer.SerializeToUtf8Bytes(saved);
        if (bytes.Length > MaxEntryBytes) return null;
        var key = owner + "/" + saved.Id;
        cache.Set(key, bytes, new MemoryCacheEntryOptions { Size = bytes.Length + 256L, AbsoluteExpirationRelativeToNow = Lifetime });
        if (!cache.TryGetValue<byte[]>(key, out _)) return null;
        if (rememberLatest) cache.Set(owner + "/latest/" + query.Kind, saved.Id, new MemoryCacheEntryOptions { Size = 256, AbsoluteExpirationRelativeToNow = Lifetime });
        return saved;
    }

    public SavedInvestigation? Get(ClaimsPrincipal user, string? id, InvestigationKind kind)
        => GetForEvidence(user, id) is { } saved && saved.Query.Kind == kind ? saved : null;

    public SavedInvestigation? GetForEvidence(ClaimsPrincipal user, string? id)
    {
        if (Owner(user) is not { } owner || !Guid.TryParseExact(id, "N", out _) || !cache.TryGetValue<byte[]>(owner + "/" + id, out var bytes)) return null;
        var saved = JsonSerializer.Deserialize<SavedInvestigation>(bytes!);
        if (saved is null) return null;
        if (saved.ExpiresAt <= clock.GetUtcNow()) { cache.Remove(owner + "/" + id); return null; }
        return saved;
    }

    public SavedInvestigation? Latest(ClaimsPrincipal user, InvestigationKind kind) => Owner(user) is { } owner &&
        cache.TryGetValue<string>(owner + "/latest/" + kind, out var id) ? Get(user, id, kind) : null;
    public void RememberLatest(ClaimsPrincipal user, SavedInvestigation saved) => cache.Set(Owner(user) + "/latest/" + saved.Query.Kind,
        saved.Id, new MemoryCacheEntryOptions { Size = 256, AbsoluteExpiration = saved.ExpiresAt });

    // Reuse only searches explicitly registered by the search runner, never a pivot's subset of evidence.
    private static string QueryKey(InvestigationQuery query, string configuration) => Convert.ToHexString(SHA256.HashData(
        JsonSerializer.SerializeToUtf8Bytes(new { query.Kind, Account = query.Account.Trim(), query.EmailField, query.Hours,
            Start = query.Hours == 0 ? query.Start?.ToUniversalTime() : null, End = query.Hours == 0 ? query.End?.ToUniversalTime() : null, configuration })));
    public SavedInvestigation? Recent(ClaimsPrincipal user, InvestigationQuery query, string configuration)
    {
        if (Owner(user) is not { } owner || !cache.TryGetValue<string>(owner + "/query/" + QueryKey(query, configuration), out var id)) return null;
        var saved = Get(user, id, query.Kind);
        return saved is not null && clock.GetUtcNow() - saved.LoadedAt < TimeSpan.FromMinutes(5) ? saved : null;
    }
    public void RememberSearch(ClaimsPrincipal user, SavedInvestigation saved, string configuration) => cache.Set(
        Owner(user) + "/query/" + QueryKey(saved.Query, configuration), saved.Id,
        new MemoryCacheEntryOptions { Size = 512, AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5) });
    public SavedInvestigation? Update(ClaimsPrincipal user, string id, InvestigationResult result)
    {
        if (GetForEvidence(user, id) is not { } saved) return null;
        saved = saved with { Result = result, Revision = saved.Revision + 1 };
        var bytes = JsonSerializer.SerializeToUtf8Bytes(saved);
        if (bytes.Length > MaxEntryBytes) return null;
        var key = Owner(user) + "/" + id;
        cache.Set(key, bytes, new MemoryCacheEntryOptions { Size = bytes.Length + 256L, AbsoluteExpiration = saved.ExpiresAt });
        return cache.TryGetValue<byte[]>(key, out _) ? saved : null;
    }

    public EmailSummary? GetEmailSummary(ClaimsPrincipal user, string id, string message)
        => Get(user, id, InvestigationKind.Email) is not null &&
            cache.TryGetValue<byte[]>(Owner(user) + "/" + id + "/email/" + message, out var bytes)
            ? JsonSerializer.Deserialize<EmailSummary>(bytes!) : null;

    public void SaveEmailSummary(ClaimsPrincipal user, string id, string message, EmailSummary summary)
    {
        if (Get(user, id, InvestigationKind.Email) is not { } saved) return;
        var bytes = JsonSerializer.SerializeToUtf8Bytes(summary);
        if (bytes.Length > 2 * 1024 * 1024) return;
        cache.Set(Owner(user) + "/" + id + "/email/" + message, bytes,
            new MemoryCacheEntryOptions { Size = bytes.Length + 256L, AbsoluteExpiration = saved.ExpiresAt });
    }

    public void Dispose() => cache.Dispose();

    public EmailTraceResult? GetEmailTrace(ClaimsPrincipal user, string id, string message) => Get(user,id,InvestigationKind.Email) is not null &&
        cache.TryGetValue<byte[]>(Owner(user)+"/"+id+"/trace/"+message,out var bytes) ? JsonSerializer.Deserialize<EmailTraceResult>(bytes!) : null;
    public void SaveEmailTrace(ClaimsPrincipal user,string id,string message,EmailTraceResult trace)
    {
        if(Get(user,id,InvestigationKind.Email) is not {} saved)return;
        var bytes=JsonSerializer.SerializeToUtf8Bytes(trace);if(bytes.Length>2*1024*1024)return;
        cache.Set(Owner(user)+"/"+id+"/trace/"+message,bytes,new MemoryCacheEntryOptions{Size=bytes.Length+256L,AbsoluteExpiration=saved.ExpiresAt});
    }

    public FileAccessSnapshot? GetFileAccess(ClaimsPrincipal user, string id, string file)
        => Get(user, id, InvestigationKind.File) is not null &&
            cache.TryGetValue<byte[]>(Owner(user) + "/" + id + "/file/" + file, out var bytes)
            ? JsonSerializer.Deserialize<FileAccessSnapshot>(bytes!) : null;

    public void SaveFileAccess(ClaimsPrincipal user, string id, string file, FileAccessSnapshot snapshot)
    {
        if (Get(user, id, InvestigationKind.File) is not { } saved) return;
        var bytes = JsonSerializer.SerializeToUtf8Bytes(snapshot);
        if (bytes.Length > 2 * 1024 * 1024) return;
        cache.Set(Owner(user) + "/" + id + "/file/" + file, bytes,
            new MemoryCacheEntryOptions { Size = bytes.Length + 256L, AbsoluteExpiration = saved.ExpiresAt });
    }
}
