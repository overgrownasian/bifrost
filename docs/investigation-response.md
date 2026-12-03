# Investigation response setup

The Response & Remediation panel extends Identity Response to File, Email, Device, IP and URL investigations. It can be moved, resized and collapsed. Global remediation disablement hides it. Bifrost.Remediator is required to load current targets or submit a response; Bifrost.Admin manages configuration.

Open **Settings → Response & remediation**. Remote file, email and device switches default to off. Configure only the services the organization uses, save, and restart the application when Settings indicates a restart is required. Existing data-connection credentials are reused as described below; SentinelOne has its own encrypted service-user token. No additional client libraries are required.

## Available operations

| Investigation | Operations | Target and scope |
| --- | --- | --- |
| File | Give me view access, add a person, remove access, change view/edit, replace link sharing, revoke direct links, trash/recycle, Google trash restore, eligible Google ownership transfer | Select one file. Current provider IDs and sharing state are re-read. Folders, owner grants, inherited or unverified Google permission inheritance are excluded from permission editing. |
| Email | Move copies to trash, junk or inbox | Select one email with one Internet Message-ID, then explicitly select its verified recipient mailbox copies. No subject-based removal or tenant-wide purge. |
| Device | Isolate, reconnect | Current SentinelOne or Defender inventory; select the exact endpoint ID. Approximate name matches cannot be changed. |
| IP | Add/remove managed IP EDL entry | Exact investigated IP; uses the existing list and reputation checks. |
| URL | Add/remove hostname in URL EDL | Select a complete HTTP(S) destination observed in the results. The entire exact hostname is listed, with no URL paths, query strings, credentials or wildcard expansion. |
| Shared-document phishing | Follow the existing file, email, URL and user pivots | Response is performed in the resulting resource investigation after selecting the exact target. |

## Microsoft

- **File response:** Graph `Files.ReadWrite.All` application permission with admin consent, or equivalent selected-site access that supports the same operations. Existing path resolution also requires access to site/library metadata (normally `Sites.Read.All`). The existing Microsoft Graph connection supplies tenant, client and secret. Configure scoped access where possible and test it on a nonproduction library. Delete goes to the provider recycle bin. Microsoft Graph does not offer general SharePoint/OneDrive file ownership transfer; this action is not shown.
- **Email response:** Graph `Mail.ReadWrite` and `User.Read.All` application permissions. Scope mailbox access with Exchange application RBAC. Exact primary member accounts are required; guest, alias and blank-userType mailbox accounts are excluded by this first version. Current remediator and protected accounts are blocked. These are mailbox moves, not Defender quarantine or Purview purge; holds and retention still apply.
- **Defender device response:** the application needs WindowsDefenderATP `Machine.Read.All` and `Machine.Isolate` **application** permissions with admin consent. These are a separate API from Microsoft Graph. The configured Graph application's credentials obtain a token for `https://api.security.microsoft.com/.default`. Use the provider's full hostname. A successful submission may remain queued; retain its action ID and verify it in Defender before retrying.

## Google Workspace

- **Drive response:** use the key, delegated user and owner domains under **Data connections → Google Drive**. Enable Drive API and authorize `https://www.googleapis.com/auth/drive` in domain-wide delegation for that key's numeric client ID. The current-permissions lookup still uses `drive.metadata.readonly`, so retain that existing scope. Bifrost uses the verified current owner when allowed, or the configured delegated user for shared-drive content. Provider capabilities determine availability.
- **Ownership:** only eligible, individually owned My Drive files can transfer. Shared drives retain organization ownership. Enter the new owner's primary email (your own for take ownership). The Google remediation key/admin/domains must also be configured with `https://www.googleapis.com/auth/admin.directory.user.readonly`, because both users must be active primary accounts with the same Directory `customerId`. Google sends the required ownership notice and leaves the previous owner as an editor. Other sharing grants remain.
- **Gmail response:** enable Gmail API and Admin SDK. Use the key, delegated administrator and domains under **Response & remediation → Google Workspace**. Authorize `https://www.googleapis.com/auth/gmail.modify` and `https://www.googleapis.com/auth/admin.directory.user.readonly`. The key impersonates each verified recipient to read exact message metadata and change its location. Account disable/session actions have their separate existing scopes and switch; mail/file response does not require turning those identity actions on.
- Google scopes are authorized against the service-account key's client ID, not Bifrost's investigator sign-in OAuth client. The delegated administrator needs Directory read access. Protected/current-remediator mailboxes are excluded.

## SentinelOne

Enter the console HTTPS origin (no API path) and a service-user API token under **Device response · SentinelOne**. Give it endpoint viewing and network disconnect/connect rights in the intended accounts/sites. Discovery reads `/web/api/v2.1/agents`; execution uses `/agents/actions/disconnect` or `/agents/actions/connect` with exactly one reviewed `filter.ids` value. Inactive and decommissioned endpoints are excluded. A current network status of `connected` offers isolation; `disconnected` offers reconnection. The token is encrypted with the other Settings credentials.

## Network feeds

- Existing public IP EDL: `/feeds/blocklist.txt`.
- New public URL EDL: `/feeds/url-blocklist.txt`. Configure it as a **URL** list in the consuming product. Each line contains one exact hostname. Verify the consumer's hostname/subdomain matching rules in its policy.
- URL entries and private notes live in `remediation/remediation.db`; IP entries remain in the existing managed blocklist store. Back up both with the rest of persistent storage. The public feeds exclude analyst notes and case references.
- A verified Bifrost list update does not establish firewall/web-filter enforcement. The consumer must successfully fetch the feed. There is no direct iboss API write in this version.
- Existing IP blocklist management retains its established authorization; the new investigation response operations require Remediator and add response audit history.

## Review, results and limitations

File sharing is viewed and managed in **Current provider permissions**. Authorized remediators with file response enabled get sharing controls beside current permissions, a shared refresh control, and results in that same section; the list refreshes after a response. Other investigators retain the read-only provider lookup. Ownership, deletion, and the audit history remain in **Response & Remediation**.

**Give me access** derives the recipient from the authenticated remediator's claims on the server and grants view access. **Add person** takes one email and a view/edit role. Existing listed grants must be changed through their permission row. These operations suppress optional sharing invitations; provider audit records still apply. After a verified grant, **Open file** opens the provider's document in a new tab. Access is not temporary: remove the grant when the investigation no longer needs it.

**Change link sharing** offers restricted (remove direct link grants), organization with the link, or anyone with the link, with view/edit access. Google organization links require a domain configured in Google Drive owner domains. New Google links are not searchable. Current link grants are removed before a replacement is created; Microsoft sharing URLs may change. People/group grants remain. Inherited or unverified link grants block full replacement so Bifrost cannot falsely report a restricted file. A failure stops the sequence, records uncertainty when earlier removals succeeded, and never recreates broader access automatically. The review shows the recipient, new role/audience, and replacement impact. Provider sharing policies can still reject grants. Microsoft app-only sharing cannot invite a new external guest.

The added sharing controls use the existing full Google `drive` scope or Microsoft `Files.ReadWrite.All` application permission; no additional scope is introduced. See [Google permission creation](https://developers.google.com/workspace/drive/api/reference/rest/v3/permissions/create), [Graph direct invitations](https://learn.microsoft.com/en-us/graph/api/driveitem-invite), and [Graph sharing links](https://learn.microsoft.com/en-us/graph/api/driveitem-createlink).

Every response requires explicit targets, a reason, an optional case reference, and typed confirmation of a server-generated five-minute review. Current state is checked again before each operation. Plans belong to the preparing remediator and can start once. Changes to reviewed permission principals/roles, file versions, mailbox identities/message IDs or endpoint identities are rejected.

Each operation records queued, running and terminal results in the existing immutable SQLite audit tables. Accepted, verification pending and verified successful remain distinct. A batch can partially succeed; Bifrost does not roll back containment or automatically retry an uncertain mutation. Refresh status and inspect the provider before preparing a retry. A server interruption can leave running rows: consult the provider, since there is no durable background executor or automatic reconciliation worker.

Email discovery checks up to 25 recorded recipients, including recipients from a loaded email summary, and up to 25 exact copies in each mailbox. It does not expand distribution lists, discover unrecorded BCC recipients or promise eradication. URL response shows up to 100 observed hostnames. A response selects at most 25 targets and 100 operations. Narrow the investigation when these limits are reached.

External provider APIs cannot make the read/review/write sequence fully atomic. Microsoft recycle deletion includes `If-Match`; other operations re-read relevant state immediately before submission and verify afterward where access permits. Review current provider state after uncertain results.

References: [Graph file deletion](https://learn.microsoft.com/en-us/graph/api/driveitem-delete), [Graph permission removal](https://learn.microsoft.com/en-us/graph/api/permission-delete), [Graph mailbox moves](https://learn.microsoft.com/en-us/graph/api/message-move), [Exchange application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac), [Google ownership](https://developers.google.com/workspace/drive/api/guides/transfer-file), [Google permission inheritance](https://developers.google.com/workspace/drive/api/reference/rest/v3/permissions), [Gmail trash](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/trash), [Defender isolation](https://learn.microsoft.com/en-us/defender-endpoint/api/isolate-machine), [SentinelOne official API workflows](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/skills/mgmt-console-api/references/WORKFLOWS.md).
