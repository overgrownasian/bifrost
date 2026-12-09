using System.Security.Claims;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed record SettingField(string Key, string Section, string Group, string Label, string Kind = "text", string Default = "", string Help = "", string[]? Choices = null)
{
    public bool Secret => Kind is "secret" or "credential";
    public bool List => Kind is "domains" or "emails" or "list";
    public string Id => "setting-" + Key.Replace(':', '-');
}
public sealed record SettingsSection(string Id, string Title, string Description, string Glyph);
public static class SettingsCatalog
{
    public const string AdminRole = "Bifrost.Admin";
    public static bool Allowed(ClaimsPrincipal user, AccessMode access, IConfiguration config) => !access.LocalDemo && user.Identity?.IsAuthenticated == true &&
        user.IsInRole("Bifrost.Investigator") && (access.Provider == "Entra" ? user.IsInRole(AdminRole) :
        (config.GetSection("Administration:GoogleAdmins").Get<string[]>() ?? []).Contains(user.FindFirst("email")?.Value, StringComparer.OrdinalIgnoreCase));
    public static readonly SettingsSection[] Sections = [
        new("organization", "Organization", "Deployment identity and account defaults", "◇"),
        new("access", "Sign-in & access", "Authentication and administrator access", "⊞"),
        new("connections", "Data connections", "Adlumin, iboss, Microsoft Graph and Google Drive", "⇄"),
        new("response", "Response & remediation", "Identity, file, email, device and network response", "⛨"),
        new("networks", "Named networks", "CIDR ranges, names and classifications", "◎"),
        new("intelligence", "IP intelligence", "Enrichment credentials and reputation feeds", "⌕"),
        new("system", "System", "Storage, migration, restart status and change history", "⚙")
    ];
    public static readonly SettingField[] Fields = [
        new("Organization:Name", "organization", "Organization", "Organization name", Help: "Shown in the Bifrost sidebar."),
        new("Organization:DefaultDomain", "organization", "Organization", "Default account domain", "domain", Help: "Qualifies short remediation usernames; for example, example.org."),
        new("Authentication:Provider", "access", "Investigator sign-in", "Sign-in provider", "select", "Entra", "Changing sign-in settings requires a restart and can affect access.", ["Entra", "Google"]),
        new("AzureAd:TenantId", "access", "Microsoft Entra", "Entra tenant ID", "guid"),
        new("AzureAd:ClientId", "access", "Microsoft Entra", "Entra application ID", "guid"),
        new("AzureAd:ClientSecret", "access", "Microsoft Entra", "Entra client secret", "secret", Help: "Use the secret value, not its ID."),
        new("GoogleAuthentication:ClientId", "access", "Google Workspace sign-in", "Google OAuth client ID"),
        new("GoogleAuthentication:ClientSecret", "access", "Google Workspace sign-in", "Google OAuth client secret", "secret"),
        new("GoogleAuthentication:AllowedDomains", "access", "Google Workspace sign-in", "Allowed Workspace domains", "domains"),
        new("GoogleAuthentication:Investigators", "access", "Google Workspace sign-in", "Google investigators", "emails", Help: "One verified Workspace email per line. Each account must be explicitly allowed."),
        new("Administration:GoogleAdmins", "access", "Google Workspace sign-in", "Google administrators", "emails", Help: "For Google sign-in only; administrators must also be investigators. Entra uses Bifrost.Admin."),
        new("Adlumin:ApiKey", "connections", "Adlumin", "Adlumin API key", "secret"),
        new("Adlumin:TenantId", "connections", "Adlumin", "Adlumin tenant ID", Help: "Separate from the Entra tenant ID."),
        new("Adlumin:PaginationMode", "connections", "Adlumin", "Pagination mode", "select", "Scroll", Choices: ["Scroll", "Page"]),
        new("Adlumin:MaxPagesPerEndpoint", "connections", "Adlumin", "Maximum pages per endpoint", "pages", "10"),
        new("Iboss:Enabled", "connections", "iboss", "Enable iboss log lookups", "bool", "false", "Adds direct iboss web logs to User and URL Investigations alongside Adlumin. Read-only; uses the investigation's time range."),
        new("Iboss:CloudHost", "connections", "iboss", "Cloud API hostname", "iboss-host", "api.ibosscloud.com", "Hostname only. The reporting node is discovered from this account."),
        new("Iboss:ApiKey", "connections", "iboss", "API token", "secret", Help: "Paste the API Token from iboss, without an authentication prefix. Bifrost uses Bearer for log lookups and Token for legacy recategorization. API Username is not used for these requests. Stored encrypted."),
        new("Iboss:SubscriptionKey", "connections", "iboss", "Recategorization subscription key", "secret", Help: "The subscriptionKey used by iboss's legacy categorizeUrl API. Required for recategorization only; log lookups do not need it. Stored encrypted."),
        new("Iboss:AccountId", "connections", "iboss", "Account ID (optional)", "iboss-account", Help: "Leave empty when the token exposes exactly one account. This is a numeric account ID, not the API Username."),
        new("Iboss:ReporterHost", "connections", "iboss", "Reporter hostname override (optional)", "iboss-host", Help: "Use only to select a reporter or verify a discovered host outside the cloud domain. The API token is sent to this HTTPS host."),
        new("Iboss:MaxPages", "connections", "iboss", "Maximum log pages", "iboss-pages", "50", "500 filtered rows per page; 90-second lookup budget. Pages are shared across smaller time windows, newest first, including empty requests. iboss filters by user or URL text before returning records. Limit notices identify incomplete results."),
        new("MicrosoftGraph:Enabled", "connections", "Microsoft Graph", "Enable Microsoft Graph", "bool", "true"),
        new("MicrosoftGraph:TenantId", "connections", "Microsoft Graph", "Graph tenant ID", "guid"),
        new("MicrosoftGraph:ClientId", "connections", "Microsoft Graph", "Graph application ID", "guid"),
        new("MicrosoftGraph:ClientSecret", "connections", "Microsoft Graph", "Graph client secret", "secret", Help: "Leave all three Graph credentials empty to reuse the Entra sign-in application."),
        new("MicrosoftGraph:MessageTraceEnabled", "connections", "Exchange Online message trace", "Enable Exchange Online message trace", "bool", "false", "Uses the Graph credentials above. Grant ExchangeMessageTrace.Read.All application permission with admin consent and provision Microsoft's service principal 8bd644d1-64a1-4d4b-ae52-2e0cbf64e373. Read-only traces load on request for the selected email."),
        new("GoogleDrive:ServiceAccountJson", "connections", "Google Drive", "Google Drive service-account key", "credential", Help: "Upload a service-account JSON key. Its private key is encrypted in the database."),
        new("GoogleDrive:DelegatedUser", "connections", "Google Drive", "Google Drive delegated user", "email"),
        new("GoogleDrive:OwnerDomains", "connections", "Google Drive", "Google Drive owner domains", "domains", Help: "Defaults to the delegated user's domain when empty."),
        new("Remediation:Enabled", "response", "Response access", "Enable remediation", "bool", "false"),
        new("Remediation:ProtectedResources", "response", "Response access", "Protected resources", "list", Help: "One exact provider resource ID, hostname, IP, file name or resource key per line. Protected resources cannot be changed through the response panel."),
        new("Remediation:Files:MicrosoftEnabled", "response", "File response", "Enable Microsoft file response", "bool", "false", "Uses the Graph connection; requires Files.ReadWrite.All application permission or equivalent scoped access."),
        new("Remediation:Files:GoogleEnabled", "response", "File response", "Enable Google Drive response", "bool", "false", "Uses the Google Drive key and owner domains. Delegate the drive scope. Ownership transfer also uses the Google remediation administrator for Directory verification."),
        new("Remediation:Mail:MicrosoftEnabled", "response", "Email response", "Enable Microsoft mailbox response", "bool", "false", "Requires Mail.ReadWrite and User.Read.All application permissions. Limit mailbox access with Exchange application RBAC."),
        new("Remediation:Mail:GoogleEnabled", "response", "Email response", "Enable Gmail response", "bool", "false", "Uses the Google remediation key, administrator and domains. Delegate gmail.modify and admin.directory.user.readonly; enable Gmail and Admin SDK APIs."),
        new("Remediation:SentinelOne:Enabled", "response", "Device response · SentinelOne", "Enable SentinelOne device response", "bool", "false"),
        new("Remediation:SentinelOne:Url", "response", "Device response · SentinelOne", "SentinelOne console URL", "https-origin", Help: "HTTPS console origin only, for example https://your-console.sentinelone.net."),
        new("Remediation:SentinelOne:ApiToken", "response", "Device response · SentinelOne", "SentinelOne service-user API token", "secret", Help: "Needs endpoint read and network disconnect / connect rights in the intended sites."),
        new("Remediation:Defender:Enabled", "response", "Device response · Microsoft Defender", "Enable Defender device response", "bool", "false", "Uses the Graph application's credentials with WindowsDefenderATP Machine.Read.All and Machine.Isolate application permissions; these are separate from Microsoft Graph scopes."),
        new("Remediation:ProtectedAccounts", "response", "Response access", "Protected accounts", "list", Help: "One exact primary email or immutable provider ID per line. Self-remediation remains blocked."),
        new("Remediation:GoogleRemediators", "response", "Response access", "Google remediators", "emails", Help: "For Google-authenticated deployments. Entra uses Bifrost.Remediator."),
        new("Remediation:EntraEnabled", "response", "Microsoft Entra", "Enable Entra remediation", "bool", "true"),
        new("Remediation:ActiveDirectory:Enabled", "response", "Active Directory", "Enable AD remediation", "bool", "true"),
        new("Remediation:ActiveDirectory:Server", "response", "Active Directory", "Domain controller", "domain", Help: "DNS name of the domain controller reachable by the server."),
        new("Remediation:ActiveDirectory:SearchBase", "response", "Active Directory", "AD search base", Help: "For example, OU=Staff,DC=example,DC=org. The worker uses its Windows identity, preferably a delegated gMSA."),
        new("Remediation:Google:Enabled", "response", "Google Workspace", "Enable Google remediation", "bool", "false"),
        new("Remediation:Google:ServiceAccountJson", "response", "Google Workspace", "Google remediation service-account key", "credential"),
        new("Remediation:Google:DelegatedAdmin", "response", "Google Workspace", "Delegated Google administrator", "email"),
        new("Remediation:Google:Domains", "response", "Google Workspace", "Remediation Workspace domains", "domains"),
        new("IpInfo:ApiKey", "intelligence", "IP enrichment", "IPinfo Lite API key", "secret"),
        new("AbuseIpDb:ApiKey", "intelligence", "IP enrichment", "AbuseIPDB API key", "secret", Help: "Used on request only. Responses are cached for 12 hours."),
        new("IpReputation:Enabled", "intelligence", "Feed availability", "Enable external reputation lists", "bool", "true"),
        new("ApplePrivateRelay:Enabled", "intelligence", "Feed availability", "Enable Apple Private Relay identification", "bool", "true")
    ];
    public static string[] Split(string? value) => (value ?? "").Split(['\r','\n',','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    public static Dictionary<string,string?> Flatten(Dictionary<string,string> values) => Fields.SelectMany(f => f.List ?
        Split(values.GetValueOrDefault(f.Key)).Select((v,i) => new KeyValuePair<string,string?>(f.Key+":"+i,v)) :
        [new KeyValuePair<string,string?>(f.Key,values.GetValueOrDefault(f.Key,f.Default))]).ToDictionary();
    public static string Normalize(SettingField field, string value)
    {
        if (value.Length > (field.Kind == "credential" ? 65536 : field.List ? 32768 : 4096)) throw new SettingsException(field.Label + " is too long.");
        if (field.Kind == "credential") { if (value.Length>0) GoogleServiceCredential.Validate(value); return value; }
        value = value.Trim();
        if (value.Any(c => char.IsControl(c) && !(field.List && c is '\r' or '\n'))) throw new SettingsException(field.Label + " contains invalid control characters.");
        if (field.List) { var items=Split(value); if(items.Length>512 || items.Any(i=>i.Length>254)) throw new SettingsException(field.Label+" has too many or oversized entries."); value=string.Join('\n',items); }
        var invalid = field.Kind switch {
            "bool" => value is not ("true" or "false"), "select" => field.Choices?.Contains(value)!=true,
            "guid" => value.Length>0 && !Guid.TryParse(value,out _), "pages" => !int.TryParse(value,out var pages) || pages is <1 or >20,
            "iboss-pages" => !int.TryParse(value,out var ibossPages) || ibossPages is <1 or >200,
            "iboss-host" => value.Length>0 && !IbossConnection.ValidHost(value),
            "iboss-account" => value.Length>0 && !IbossConnection.ValidAccountId(value),
            "https-origin" => value.Length>0 && (!Uri.TryCreate(value,UriKind.Absolute,out var origin)||origin.Scheme!="https"||!origin.IsDefaultPort||origin.UserInfo.Length>0||origin.AbsolutePath!="/"||origin.Query.Length>0||origin.Fragment.Length>0),
            "domain" => value.Length>0 && !Domain(value), "email" => value.Length>0 && !RemediationRules.Email(value),
            "domains" => Split(value).Any(d=>!Domain(d)), "emails" => Split(value).Any(e=>!RemediationRules.Email(e)), _ => false
        };
        if(invalid)throw new SettingsException("Enter a valid value for "+field.Label+".");
        return value;
    }
    private static bool Domain(string value) => value.Contains('.') && Uri.CheckHostName(value)==UriHostNameType.Dns;
    public static void Validate(Dictionary<string,string> values, IConfiguration baseline)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(baseline.AsEnumerable().Where(k=>!Fields.Any(f=>k.Key==f.Key || k.Key.StartsWith(f.Key+":",StringComparison.OrdinalIgnoreCase))))
            .AddInMemoryCollection(Flatten(values)).Build();
        try { AccessMode.FromConfiguration(config,false); } catch(InvalidOperationException) { throw new SettingsException("The selected sign-in provider needs valid tenant/client credentials and, for Google, allowed domains and investigators."); }
        if (!(config.GetSection("Adlumin").Get<AdluminOptions>() ?? new()).IsValid())throw new SettingsException("Adlumin needs both its API key and tenant ID, or neither, and a page limit between 1 and 20.");
        var iboss = new IbossConnection(config); if (iboss.Enabled && iboss.Error is { } ibossError) throw new SettingsException(ibossError);
        var graphKeys=new[]{"MicrosoftGraph:TenantId","MicrosoftGraph:ClientId","MicrosoftGraph:ClientSecret"};
        if(graphKeys.Any(k=>!string.IsNullOrEmpty(config[k])) && graphKeys.Any(k=>string.IsNullOrEmpty(config[k])))throw new SettingsException("Complete all three Graph credentials, or clear all three to reuse Entra.");
        var investigators=config.GetSection("GoogleAuthentication:Investigators").Get<string[]>()??[];
        if(config["Authentication:Provider"]=="Google" && !(config.GetSection("Administration:GoogleAdmins").Get<string[]>()??[]).Any())
            throw new SettingsException("Configure at least one Google administrator before using Google sign-in.");
        if((config.GetSection("Administration:GoogleAdmins").Get<string[]>()??[]).Any(a=>!investigators.Contains(a,StringComparer.OrdinalIgnoreCase)))throw new SettingsException("Every Google administrator must also be an allowed investigator.");
    }
}
public sealed class SettingsException(string message) : Exception(message);
