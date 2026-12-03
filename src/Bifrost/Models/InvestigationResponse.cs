using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Bifrost.Services;

namespace Bifrost.Models;

public sealed record ResponsePermission(string Id, string Principal, string Role, bool Direct, bool Link, bool Editable,
    string? Kind = null, string? Scope = null, bool? Discoverable = null, string? View = null, bool PreventsDownload = false, DateTimeOffset? ExpiresAt = null)
{
    public FilePermission FileAccess => new(Principal,Kind=="link"?"Sharing link":Kind??"Permission",Role,Direct?"Direct":"Inherited / unverified",ExpiresAt)
    { AllowFileDiscovery=Discoverable,LinkScope=Scope=="anyone"?"anonymous":Scope,View=View,PreventsDownload=PreventsDownload };
    public FileSharingAudience Description => FileSharing.Describe(FileAccess);
}
public sealed record ResponseTarget(string Provider, string Id, string Name, string State, Dictionary<string,string> Facts,
    ResponsePermission[] Permissions, string[] Actions, DateTimeOffset CheckedAt)
{
    public string Key => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Provider + "\n" + Id + "\n" + Facts.GetValueOrDefault("Mailbox")+"\n"+Facts.GetValueOrDefault("Drive ID"))));
    public string? SharingSummary => Provider is "Google Drive" or "Microsoft 365" ? FileSharing.CompactSummary(new("available",Provider,CheckedAt,"",Permissions.Select(p=>p.FileAccess).ToArray())) : null;
}
public sealed record ResponseStatus(ResponseTarget[] Targets, string[] Messages);
public sealed record ResponseRequest(string Action, string[] Targets, string? Permission, string? Role, string? NewOwner, string Reason, string? CaseReference,
    string? Recipient = null, string? LinkScope = null, string? LinkDomain = null);
public sealed record ResourceOperation(string Id, string Action, ResponseTarget Target, Dictionary<string,string> Arguments, string Impact);
public sealed record ResourceResponsePlan(string Id, string Investigation, InvestigationKind Kind, string Action, string Reason,
    string? CaseReference, string Confirmation, DateTimeOffset ExpiresAt, ResourceOperation[] Operations);
public sealed record ResourceResponseResult(string Operation, string Provider, string Target, string Action, string Outcome, string Message,
    string? ProviderOperation = null);
public sealed record ResourceResponseAudit(string Id, string At, string Actor, string Investigation, string Action, string Reason, string? CaseReference, ResourceResponseResult Result);
public sealed record ResourceResponseProgress(ResourceResponsePlan Plan, ResourceResponseResult[] Results, bool Started, bool Finished);
public sealed record ResourceAction(string Code, string Title, string Description, bool Destructive = false, bool Permission = false, bool Role = false, bool Owner = false,
    bool Recipient = false, bool LinkSharing = false);

public static class ResourceActions
{
    public static readonly ResourceAction[] All = [
        new("GiveMeAccess", "Give me access", "Grant your signed-in account view access to this file."),
        new("GrantAccess", "Add person", "Grant a person view or edit access.", Role:true, Recipient:true),
        new("SetLinkSharing", "Change link sharing", "Choose restricted, organization or anyone-with-the-link access.", LinkSharing:true, Role:true),
        new("RemovePermission", "Remove access", "Remove a selected direct permission.", true, Permission:true),
        new("ChangePermission", "Change sharing permission", "Set a selected direct permission to view or edit.", Permission:true, Role:true),
        new("RevokeLinks", "Revoke sharing links", "Remove the verified direct sharing links on this file.", true),
        new("TransferOwnership", "Transfer / take ownership", "Transfer an eligible Google My Drive file to a verified internal user.", true, Owner:true),
        new("TrashFile", "Delete file", "Move the verified file to its provider's trash or recycle bin.", true),
        new("RestoreFile", "Restore from trash", "Restore the selected Google Drive file from trash."),
        new("TrashMail", "Move email to trash", "Move selected mailbox copies to Trash or Deleted Items.", true),
        new("JunkMail", "Move email to junk", "Move selected mailbox copies to Spam or Junk Email.", true),
        new("InboxMail", "Move email to inbox", "Move selected mailbox copies to Inbox; this does not restore their original folders."),
        new("Isolate", "Isolate device", "Disconnect the selected endpoint through its security agent.", true),
        new("Reconnect", "Restore device connectivity", "Request reconnection of the explicitly selected isolated endpoint."),
        new("Block", "Add to blocklist", "Add the selected address or destination to Bifrost's published EDL.", true),
        new("Unblock", "Remove from blocklist", "Remove this entry from Bifrost's EDL; other blocking rules may still apply.")
    ];
    public static ResourceAction Definition(string code) => All.FirstOrDefault(a => a.Code == code) ?? throw new RemediationException("Choose a supported response action.");
    public static string Title(string code) => All.FirstOrDefault(a => a.Code == code)?.Title ?? code;
}

public interface IResourceResponder
{
    InvestigationKind Kind { get; }
    Task<ResponseStatus> Load(SavedInvestigation saved, string? selection, ClaimsPrincipal user, CancellationToken ct);
    Task<ResourceOperation[]> Prepare(ResponseTarget target, ResponseRequest request, ClaimsPrincipal user, CancellationToken ct);
    Task<ResourceResponseResult> Execute(ResourceOperation operation, CancellationToken ct);
}
