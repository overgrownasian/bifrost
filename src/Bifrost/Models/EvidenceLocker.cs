using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Bifrost.Models;

public sealed record Investigator(string Id, string Name)
{
    public static Investigator From(ClaimsPrincipal user)
    {
        var subject = user.FindFirst("oid")?.Value ?? user.FindFirst("sub")?.Value ?? user.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (user.Identity?.IsAuthenticated != true || !user.IsInRole("Bifrost.Investigator") || string.IsNullOrWhiteSpace(subject))
            throw new LockerException(403, "Sign in as an investigator to use the evidence locker.");
        var identity = JsonSerializer.Serialize(new[] { user.Identity.AuthenticationType, user.FindFirst("iss")?.Value, user.FindFirst("tid")?.Value, subject });
        var name = user.FindFirst("name")?.Value ?? user.Identity.Name ?? user.FindFirst("preferred_username")?.Value ?? "Investigator";
        return new(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity))), name[..Math.Min(name.Length, 200)]);
    }
}
public sealed class LockerException(int status, string message) : Exception(message) { public int Status { get; } = status; }
public sealed record EvidenceReference(string CaptureId, string EventId);
public sealed record EvidenceSnapshot(int FormatVersion, SecurityEvent Event, string RawJson, InvestigationQuery Query,
    string Origin, DateTimeOffset LoadedAt, DateTimeOffset CapturedAt, string CapturedBy, JsonElement Context);
public sealed record StorySection(string Id, string Title, string Text, string[] EvidenceIds);
public sealed record LockerCase(string Id, string OwnerId, string OwnerName, string Title, string Summary, bool Shared,
    bool Closed, long Version, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, StorySection[] Story, int EvidenceCount);
public sealed record LockerEvidence(string Id, int Number, string SnapshotJson, string SnapshotSha256, string RawSha256, string Note, bool Excluded)
{
    public EvidenceSnapshot Snapshot => JsonSerializer.Deserialize<EvidenceSnapshot>(SnapshotJson)!;
}
public sealed record LockerAudit(long Id, DateTimeOffset At, string Actor, string Action, string Details);
public sealed record LockerDetail(LockerCase Case, IReadOnlyList<LockerEvidence> Evidence, IReadOnlyList<LockerAudit> Audit);
