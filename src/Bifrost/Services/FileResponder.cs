using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;
using static Bifrost.Services.ResourceHttp;
using static Bifrost.Services.RemediationHttp;

namespace Bifrost.Services;

public sealed class FileResponder(FileAccessService files,ResourceHttp http,IConfiguration config,TimeProvider clock):IResourceResponder
{
    public InvestigationKind Kind=>InvestigationKind.File;
    public static string? ActorEmail(ClaimsPrincipal user)=>new[]{"preferred_username",ClaimTypes.Upn,"upn",ClaimTypes.Email,"email"}
        .Select(type=>user.FindFirst(type)?.Value).FirstOrDefault(value=>RemediationRules.Email(value??""));
    private static string PermissionState(ResponseTarget target)=>JsonSerializer.Serialize(target.Permissions.OrderBy(p=>p.Id,StringComparer.Ordinal));
    private static string ProviderRole(bool google,string role)=>google?(role=="read"?"reader":"writer"):role;
    private bool Enabled(string provider)=>config.GetValue<bool>(provider=="Google Drive"?"Remediation:Files:GoogleEnabled":"Remediation:Files:MicrosoftEnabled");
    private static string Endpoint(ResponseTarget target)=>target.Provider=="Google Drive"?"https://www.googleapis.com/drive/v3/files/"+Esc(target.Id):
        "https://graph.microsoft.com/v1.0/drives/"+Esc(target.Facts["Drive ID"])+"/items/"+Esc(target.Id);
    private Task<string> Token(ResponseTarget target,CancellationToken ct)=>target.Provider=="Google Drive"?
        http.GoogleToken("GoogleDrive",target.Facts["Checked as"],"https://www.googleapis.com/auth/drive",ct):http.MicrosoftToken(ct);
    public async Task<ResponseStatus> Load(SavedInvestigation saved,string? selection,ClaimsPrincipal user,CancellationToken ct)
    {
        var selected=FileEvidence.Group(saved.Result.Events).SingleOrDefault(f=>f.Key==selection);
        if(selected is null)return new([], ["Select a file to load its response options."]);
        if(selected.Identity.Provider is not ("Microsoft 365" or "Google Drive"))return new([], ["This file has no supported Microsoft 365 or Google Drive resource identity. Use its endpoint provider for local files."]);
        if(!Enabled(selected.Identity.Provider))return new([], ["Enable this file provider under Settings → Response & remediation to load response options."]);
        var snapshot=await files.LoadAsync(selected,ct);
        if(snapshot.ItemId is null||snapshot.Status!="available")return new([], [snapshot.Message]);
        var facts=new Dictionary<string,string>{["Drive ID"]=snapshot.DriveId??"",["Checked as"]=snapshot.CheckedAs??"",["Recorded location"]=selected.Identity.Location??""};
        if(snapshot.CreatedAt is {} created)facts["Created"]=created.ToString("O");
        var target=new ResponseTarget(selected.Identity.Provider=="Microsoft 365"?"Microsoft 365": "Google Drive",snapshot.ItemId,snapshot.Name??selected.Identity.Name,"Unknown",facts,[],[],clock.GetUtcNow());
        var current=await Read(target,await Token(target,ct),ct);
        if(ActorEmail(user) is not {} email||current.Permissions.Any(p=>p.Principal.Equals(email,StringComparison.OrdinalIgnoreCase)))
            current=current with{Actions=current.Actions.Where(a=>a!="GiveMeAccess").ToArray()};
        return new([current], []);
    }
    private async Task<ResponseTarget> Read(ResponseTarget target,string token,CancellationToken ct)
    {
        if(!Enabled(target.Provider))throw new RemediationException("This file response provider is disabled.");
        var google=target.Provider=="Google Drive";var endpoint=Endpoint(target);
        var item=await http.Get(endpoint+(google?"?supportsAllDrives=true&fields=id,name,webViewLink,owners(emailAddress),driveId,trashed,version,capabilities(canShare,canTrash,canUntrash),mimeType": "?$select=id,name,eTag,webUrl,file,folder,deleted"),token,ct);
        if(Text(item,"id")!=target.Id||EventNormalizer.Field(item,"folder").ValueKind==JsonValueKind.Object||Text(item,"mimeType")=="application/vnd.google-apps.folder")throw new RemediationException("The provider did not verify the exact file. Folders are excluded.");
        const string googlePermissions="/permissions?supportsAllDrives=true&pageSize=100&includePermissionsForView=published&fields=nextPageToken,permissions(id,type,emailAddress,domain,displayName,role,allowFileDiscovery,view,expirationTime,permissionDetails(inherited),deleted)";
        var permissions=new List<ResponsePermission>();string? next=endpoint+(google?googlePermissions:"/permissions");
        var seen=new HashSet<string>();
        for(var page=0;next is not null&&page<10;page++)
        {
            if(!seen.Add(next))throw new RemediationException("Permission pagination repeated. Refresh the file before responding.");
            var response=await http.Get(next,token,ct);
            foreach(var permission in Items(response,google?"permissions":"value"))
            {
                if(Flag(permission,"deleted")==true||Text(permission,"id") is not {Length:>0} id)continue;
                var role=google?Text(permission,"role")??"unknown":string.Join(",",Items(permission,"roles").Select(v=>v.GetString()));
                var inheritance=Items(permission,"permissionDetails");
                var direct=google?inheritance.Length>0&&inheritance.All(p=>Flag(p,"inherited")==false):EventNormalizer.Field(permission,"inheritedFrom").ValueKind!=JsonValueKind.Object;
                var link=google?Text(permission,"type") is "anyone" or "domain":EventNormalizer.Field(permission,"link").ValueKind==JsonValueKind.Object;
                var kind=google?Text(permission,"type"):link?"link":EventNormalizer.Field(permission,"grantedToV2.group").ValueKind==JsonValueKind.Object?"group":"user";
                var principal=google?EventNormalizer.First(permission,["emailAddress","domain","displayName","type"]):
                    EventNormalizer.First(permission,["grantedToV2.user.email","grantedToV2.siteUser.email","invitation.email","grantedToV2.user.displayName","grantedToV2.group.displayName","link.scope"]);
                var view=google?Text(permission,"view"):null;
                var editable=direct&&view is not ("published" or "metadata")&&(google?role is "reader" or "writer" or "commenter":role is "read" or "write");
                permissions.Add(new(id,principal??"Permission "+id,role,direct,link,editable,kind,
                    google?(kind=="anyone"?"anyone":kind=="domain"?"organization":null):Text(EventNormalizer.Field(permission,"link"),"scope") switch{"anonymous"=>"anyone",var scope=>scope},
                    google?Flag(permission,"allowFileDiscovery"):null,view,!google&&Flag(EventNormalizer.Field(permission,"link"),"preventsDownload")==true,
                    DateTimeOffset.TryParse(Text(permission,google?"expirationTime":"expirationDateTime"),out var expiry)&&expiry.Year>1?expiry:null));
            }
            var continuation=Text(response,google?"nextPageToken":"@odata.nextLink");next=null;
            if(continuation is not null)
            {
                if(google)next=endpoint+googlePermissions+"&pageToken="+Esc(continuation);
                else if(Uri.TryCreate(continuation,UriKind.Absolute,out var uri)&&uri.GetLeftPart(UriPartial.Path)==endpoint+"/permissions")next=continuation;
                else throw new RemediationException("The provider returned an invalid permission continuation.");
            }
        }
        if(next is not null)throw new RemediationException("The permission list is incomplete; response is unavailable.");
        var owners=Items(item,"owners").Select(p=>Text(p,"emailAddress")).OfType<string>().ToArray();
        var facts=new Dictionary<string,string>(target.Facts){["Current location"]=Text(item,google?"webViewLink":"webUrl")??"",["Version"]=Text(item,google?"version":"eTag")??"",["Owner"]=string.Join(", ",owners),["Shared drive"]=Text(item,"driveId")??""};
        if(google)facts["Sharing domain"]=(owners.FirstOrDefault()??facts.GetValueOrDefault("Checked as")??"").Split('@').Last();
        if(google&&target.Facts.GetValueOrDefault("Owner") is {Length:>0} previous&&facts["Owner"]!=previous)throw new RemediationException("The file owner changed. Refresh and review again.");
        var actions=new List<string>();var trashed=Flag(item,"trashed")==true;
        var share=!trashed&&(!google||Flag(EventNormalizer.Field(item,"capabilities"),"canShare")==true);
        if(share)actions.AddRange(["GrantAccess","GiveMeAccess"]);
        if(share&&permissions.Where(p=>p.Link).All(p=>p.Editable))actions.Add("SetLinkSharing");
        if(share&&permissions.Any(p=>p.Editable))actions.AddRange(["RemovePermission","ChangePermission"]);
        if(share&&permissions.Any(p=>p.Editable&&p.Link))actions.Add("RevokeLinks");
        if(!google&&facts["Version"].Length>0||google&&!trashed&&Flag(EventNormalizer.Field(item,"capabilities"),"canTrash")==true)actions.Add("TrashFile");
        if(google&&trashed&&Flag(EventNormalizer.Field(item,"capabilities"),"canUntrash")==true)actions.Add("RestoreFile");
        if(google&&share&&!trashed&&Text(item,"driveId") is null&&owners.Length==1&&owners[0].Equals(facts["Checked as"],StringComparison.OrdinalIgnoreCase)&&http.GoogleDomain(owners[0],"GoogleDrive"))actions.Add("TransferOwnership");
        return target with{Name=Text(item,"name")??target.Name,Facts=facts,Permissions=permissions.ToArray(),Actions=actions.ToArray(),State=trashed?"In trash":"Available",CheckedAt=clock.GetUtcNow()};
    }
    public async Task<ResourceOperation[]> Prepare(ResponseTarget target,ResponseRequest request,ClaimsPrincipal user,CancellationToken ct)
    {
        var args=new Dictionary<string,string>();var impact=ResourceActions.Definition(request.Action).Description;
        if(request.Action is "GrantAccess" or "GiveMeAccess")
        {
            var recipient=(request.Action=="GiveMeAccess"?ActorEmail(user):request.Recipient)?.Trim()??"";
            var role=request.Action=="GiveMeAccess"?"read":request.Role;
            if(!RemediationRules.Email(recipient)||role is not ("read" or "write"))throw new RemediationException("Enter one email address and choose view or edit access.");
            if(target.Permissions.Any(p=>p.Principal.Equals(recipient,StringComparison.OrdinalIgnoreCase)))throw new RemediationException("This person already has a listed permission. Review that permission instead of adding another.");
            args["Recipient"]=recipient;args["Role"]=role;args["Permission state"]=PermissionState(target);
            impact=$"Grant {(role=="read"?"view":"edit")} access to {recipient}. No sharing email will be sent. Existing access remains; remove this direct grant when it is no longer needed.";
        }
        if(request.Action=="SetLinkSharing")
        {
            if(request.LinkScope is not ("restricted" or "organization" or "anyone")||request.Role is not ("read" or "write"))throw new RemediationException("Choose a link audience and view or edit access.");
            if(target.Permissions.Any(p=>p.Link&&!p.Editable))throw new RemediationException("Some link access is inherited or cannot be verified. Change it at its source before replacing this file's link sharing.");
            var domain=request.LinkDomain?.Trim().ToLowerInvariant()??"";
            if(target.Provider=="Google Drive"&&request.LinkScope=="organization"&&!http.GoogleDomain("sharing@"+domain,"GoogleDrive"))throw new RemediationException("Choose a domain configured for this Workspace organization.");
            args["Scope"]=request.LinkScope;args["Domain"]=domain;args["Role"]=request.Role;args["Permission state"]=PermissionState(target);
            var audience=request.LinkScope=="anyone"?"Anyone with the link, including people outside your organization":request.LinkScope=="organization"?"People in "+(target.Provider=="Google Drive"?domain:"the Microsoft organization")+" with the link":"Restricted to existing people and group permissions";
            impact=$"Replace {target.Permissions.Count(p=>p.Link)} current link permission(s). New access: {audience}{(request.LinkScope=="restricted"?"":" — "+(request.Role=="read"?"view":"edit"))}. Direct people and group permissions remain. Existing Microsoft sharing URLs may stop working. If replacement fails after removal, link access stays removed; refresh before retrying.";
        }
        if(request.Action is "ChangePermission" or "RemovePermission")
        {
            var permission=target.Permissions.SingleOrDefault(p=>p.Id==request.Permission&&p.Editable)??throw new RemediationException("Select an editable direct permission. Owner and inherited permissions are excluded.");
            if(request.Action=="ChangePermission"&&(request.Role is not ("read" or "write")||permission.Link&&target.Provider!="Google Drive"))throw new RemediationException("Choose view or edit on a direct user or group permission. Revoke Microsoft sharing links separately.");
            args["Permission"]=permission.Id;args["Previous role"]=permission.Role;args["Principal"]=permission.Principal;args["Role"]=request.Role??"";
            impact=$"{ResourceActions.Title(request.Action)} for {permission.Principal} ({permission.Role}){(request.Action=="ChangePermission"?" → "+(request.Role=="read"?"view":"edit"):"")}. Other grants and group memberships may still provide access.";
        }
        if(request.Action=="RevokeLinks")return target.Permissions.Where(p=>p.Editable&&p.Link).Select(p=>new ResourceOperation(Guid.NewGuid().ToString("N"),"RemovePermission",target,new(){["Permission"]=p.Id,["Previous role"]=p.Role,["Principal"]=p.Principal},"Revoke sharing access: "+p.Principal+". Other grants may remain.")).ToArray();
        if(request.Action=="TransferOwnership")
        {
            var owner=request.NewOwner?.Trim()??"";await VerifyOwner(target,owner,ct);args["New owner"]=owner;
            impact=$"Transfer ownership to {owner}. Google sends an ownership notification and retains the previous owner as an editor. This does not remove other sharing grants.";
        }
        if(request.Action=="TrashFile")impact="Move this exact file to the provider's trash / recycle bin. Provider retention and legal holds still apply; existing evidence is retained in Bifrost.";
        return [new(Guid.NewGuid().ToString("N"),request.Action,target,args,impact)];
    }
    private async Task VerifyOwner(ResponseTarget target,string owner,CancellationToken ct)
    {
        if(target.Provider!="Google Drive"||!target.Actions.Contains("TransferOwnership")||!http.GoogleDomain(owner,"GoogleDrive")||owner.Equals(target.Facts["Owner"],StringComparison.OrdinalIgnoreCase))throw new RemediationException("Choose a different primary user within the configured Workspace owner domains.");
        var old=await http.GoogleUser(target.Facts["Owner"],ct);var next=await http.GoogleUser(owner,ct);
        if(Text(old,"customerId")!=Text(next,"customerId"))throw new RemediationException("Ownership can only transfer within the same verified Workspace organization.");
    }
    public async Task<ResourceResponseResult> Execute(ResourceOperation operation,CancellationToken ct)
    {
        var token=await Token(operation.Target,ct);var current=await Read(operation.Target,token,ct);var action=operation.Action;var google=current.Provider=="Google Drive";var endpoint=Endpoint(current);
        if(!current.Actions.Contains(action))throw new RemediationException("This action is no longer available. Refresh status and review again.");
        var args=operation.Arguments;string? grantedPermissionId=null;
        if(action is "GrantAccess" or "GiveMeAccess" or "SetLinkSharing")
        {
            if(PermissionState(current)!=args["Permission state"])throw new RemediationException("File sharing changed since review. No change was submitted. Refresh and review again.");
            if(action=="SetLinkSharing")await SetLinks(current,args,token,ct);
            else
            {
                if(!RemediationRules.Email(args["Recipient"])||args["Role"] is not ("read" or "write"))throw new RemediationException("The reviewed recipient or access level is invalid.");
                var response=await http.Send(endpoint+(google?"/permissions?supportsAllDrives=true&sendNotificationEmail=false":"/invite"),HttpMethod.Post,token,
                    google?new{type="user",role=ProviderRole(true,args["Role"]),emailAddress=args["Recipient"]}:
                    (object)new{recipients=new[]{new{email=args["Recipient"]}},roles=new[]{args["Role"]},requireSignIn=true,sendInvitation=false,retainInheritedPermissions=true},ct);
                grantedPermissionId=google?Text(response,"id"):null;
                if(!google&&Items(response,"value").Any(p=>EventNormalizer.Field(p,"error").ValueKind==JsonValueKind.Object))
                    throw new RemediationException("Microsoft did not confirm the sharing grant. Refresh current permissions before retrying.",true);
            }
        }
        else if(action is "RemovePermission" or "ChangePermission")
        {
            var permission=current.Permissions.SingleOrDefault(p=>p.Id==args["Permission"]&&p.Editable);
            if(permission is null||permission.Role!=args["Previous role"]||permission.Principal!=args["Principal"])throw new RemediationException("This permission changed since review. No change was submitted.");
            var reviewed=operation.Target.Permissions.SingleOrDefault(p=>p.Id==permission.Id);
            if(reviewed is not null&&reviewed!=permission)throw new RemediationException("The permission audience or inheritance changed since review. No change was submitted.");
            await http.Send(endpoint+"/permissions/"+Esc(permission.Id)+(google?"?supportsAllDrives=true":""),action=="RemovePermission"?HttpMethod.Delete:HttpMethod.Patch,token,
                action=="RemovePermission"?null:google?new{role=ProviderRole(true,args["Role"])}:(object)new{roles=new[]{args["Role"]}},ct);
        }
        else if(action=="TransferOwnership")
        {
            await VerifyOwner(current,args["New owner"],ct);
            var existing=current.Permissions.FirstOrDefault(p=>p.Principal.Equals(args["New owner"],StringComparison.OrdinalIgnoreCase)&&p.Direct);
            await http.Send(endpoint+"/permissions"+(existing is null?"":"/"+Esc(existing.Id))+"?transferOwnership=true&supportsAllDrives=true",existing is null?HttpMethod.Post:HttpMethod.Patch,token,
                existing is null?new{type="user",role="owner",emailAddress=args["New owner"]}:(object)new{role="owner"},ct);
        }
        else
        {
            if(current.Facts["Version"]!=operation.Target.Facts["Version"])throw new RemediationException("The file changed since review. Refresh and review its current version.");
            await http.Send(endpoint+(google?"?supportsAllDrives=true":""),google?HttpMethod.Patch:HttpMethod.Delete,token,google?new{trashed=action=="TrashFile"}:null,ct,google?null:current.Facts["Version"]);
            if(!google)return Result(operation,"RequestAccepted","Microsoft accepted recycle-bin deletion. Confirm restoration or retention in the site recycle bin.");
        }
        try
        {
            // An ownership transfer can remove the caller's ability to inspect: accepted is distinct from verified.
            var updated=await Read(current with{Facts=new(current.Facts){["Owner"]=""}},token,ct);
            var verified=action switch{
                "GiveMeAccess" or "GrantAccess"=>updated.Permissions.Any(p=>!p.Link&&(p.Direct||p.Id==grantedPermissionId)&&p.Principal.Equals(args["Recipient"],StringComparison.OrdinalIgnoreCase)&&p.Role==ProviderRole(google,args["Role"])),
                "SetLinkSharing"=>LinksMatch(updated,args),
                "RemovePermission"=>updated.Permissions.All(p=>p.Id!=args["Permission"]),
                "ChangePermission"=>updated.Permissions.Any(p=>p.Id==args["Permission"]&&p.Role==(google?(args["Role"]=="read"?"reader":"writer"):args["Role"])),
                "TransferOwnership"=>updated.Facts["Owner"].Equals(args["New owner"],StringComparison.OrdinalIgnoreCase),
                "TrashFile"=>updated.State=="In trash","RestoreFile"=>updated.State=="Available",_=>false};
            return Result(operation,verified?"VerifiedSuccessful":"VerificationPending",verified?"The provider's current file state confirms the change.":"The provider accepted the request; current state has not confirmed the requested change.");
        }
        catch(Exception e)when(InvestigationResponseService.Expected(e)){return Result(operation,"VerificationPending","The provider accepted the request, but its resulting state could not be verified. Refresh before retrying.");}
    }
    private async Task SetLinks(ResponseTarget target,Dictionary<string,string> args,string token,CancellationToken ct)
    {
        var google=target.Provider=="Google Drive";var endpoint=Endpoint(target);
        if(args["Scope"] is not ("restricted" or "organization" or "anyone")||args["Role"] is not ("read" or "write")||
            google&&args["Scope"]=="organization"&&!http.GoogleDomain("sharing@"+args["Domain"],"GoogleDrive"))throw new RemediationException("The reviewed link audience is no longer valid.");
        var changed=false;
        try
        {
            // Stop on the first failure; never widen access after an incomplete revocation.
            foreach(var permission in target.Permissions.Where(p=>p.Link))
            {
                await http.Send(endpoint+"/permissions/"+Esc(permission.Id)+(google?"?supportsAllDrives=true":""),HttpMethod.Delete,token,null,ct);
                changed=true;
            }
            if(args["Scope"]=="restricted")return;
            object body=google?args["Scope"]=="anyone"?
                new{type="anyone",role=ProviderRole(true,args["Role"]),allowFileDiscovery=false}:
                new{type="domain",domain=args["Domain"],role=ProviderRole(true,args["Role"]),allowFileDiscovery=false}:
                new{scope=args["Scope"]=="anyone"?"anonymous":"organization",type=args["Role"]=="read"?"view":"edit",retainInheritedPermissions=true};
            await http.Send(endpoint+(google?"/permissions?supportsAllDrives=true":"/createLink"),HttpMethod.Post,token,body,ct);
        }
        catch(Exception error)when(changed&&InvestigationResponseService.Expected(error))
        {throw new RemediationException("Some link permissions were removed, but replacement could not be confirmed. Refresh file sharing before retrying; no automatic rollback was attempted.",true);}
    }
    private static bool LinksMatch(ResponseTarget target,Dictionary<string,string> args)
    {
        var links=target.Permissions.Where(p=>p.Link).ToArray();
        if(args["Scope"]=="restricted")return links.Length==0;
        return links.Length>0&&links.All(p=>p.Direct&&p.Scope==args["Scope"]&&p.Role==ProviderRole(target.Provider=="Google Drive",args["Role"])&&
            (target.Provider!="Google Drive"||p.Discoverable==false&&(args["Scope"]!="organization"||p.Principal.Equals(args["Domain"],StringComparison.OrdinalIgnoreCase))));
    }
}
