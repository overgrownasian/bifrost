# File investigation

## Plan

1. Recognize files from structured Microsoft 365, Google Drive and endpoint evidence.
   Prefer native document IDs; retain paths, names and the unchanged original logs.
2. Add an Investigate file action to the user event inspector. Open the selected
   file immediately from the investigator's cached evidence; retrieve broader
   Adlumin history asynchronously using the original time window.
3. Support standalone filename, document ID, full path and hash searches. Display
   a file picker when multiple identities match. Never join files only by name.
4. Present hosting/location, owners, creation evidence, sharing changes and people
   observed accessing the file above the existing timeline and original-record inspector.
5. Offer a separate, read-only current-permissions lookup through Microsoft Graph
   or Google Drive. Keep audit observations and provider snapshots distinct.
6. Verify identity collisions, renamed files, multi-file records, owner isolation,
   failure/partial-result handling and the complete browser handoff.

## Visual design

Reuse the workspace's deep navy #081522, panel navy #102436, ice #e4f1f8,
cyan #65d9f1 actions, muted #9bb0c1 and amber #f4bd69 sharing indicators.
Bahnschrift headings and Segoe UI body text remain local. Everything is left aligned.

    File name                         Hosting service
    Full location / document ID
    Owner             Created / first observed
    Sharing and access evidence      Current provider permissions
    [All] [Sharing] [Access] [Changes] [Deleted]
    Investigation timeline           Event inspector

Review: the document and its access history are the focus. Replace the generic
connected-device diagram and activity chart on this page, preserve the compact
toolbar, and avoid a large header or extra dashboard tiles. Details and long
permission histories collapse; controls wrap on narrow screens.

## Evidence boundaries

Standalone Google Drive document IDs and Google document URLs now open a direct
provider lookup before loading audit history. Complete SharePoint/OneDrive for
Business file paths also use the existing Microsoft provider connection. The
file remains available for current metadata, permissions and authorized response
when the selected time window returns zero audit records. Provider metadata is
kept separate from events; it does not create a synthetic log or first-seen date.
Audit refresh and cached navigation preserve the selected file and its snapshot.

Bare opaque IDs of 20–256 letters, digits, hyphens or underscores are treated as
Google IDs, except GUIDs and hexadecimal hashes. A Google document URL resolves
ambiguous IDs explicitly. Bare Microsoft document GUIDs still search logs; direct
Microsoft lookup needs the complete file path to identify its site and library.
Provider credentials must already have access to the file. With no audit owner
available, Google uses the configured delegated account to discover its owner;
inaccessible files return the provider's access error rather than an empty log result.

The event inspector and file overview provide **Open document** links from
structured file evidence. Google `doc_id` and `doc_type` reconstruct a Docs,
Sheets or Slides editor URL; other types use the Drive viewer. Microsoft links
use the recorded or reconstructed SharePoint/OneDrive location. No provider
lookup or document fetch is needed to create a link. Every destination is visible,
opens in a separate tab with `noopener noreferrer`, and requires the viewer's
existing access. Missing or malformed identifiers cannot produce a link. Only
HTTPS Google Drive/Docs, SharePoint and OneDrive hosts qualify; arbitrary URLs
and local endpoint paths remain evidence text. Original logs stay unchanged.

Google documents use the documented
[document ID URL format](https://developers.google.com/workspace/docs/api/concepts/document).

Adlumin search uses bounded time windows and existing pagination/size limits.
It does not establish that every historical log was collected. Creation time is
reported only from explicit creation metadata/events or a provider response;
first observed is separate. Sharing invitations, failed operations, grants,
revocations, link scopes and actual accesses remain separate observations.
Provider permissions show returned principals and groups, not expanded group
membership or a guarantee of effective access under every conditional policy.

## Data connections

For the complete Google Cloud, Workspace, and IIS configuration steps, see
[Google Drive setup](google-drive-setup.md).

- Microsoft: the existing Graph connection, with Sites.Read.All application
  permission and admin consent for site/library resolution and permission reads.
  Selected-site grants can be provisioned instead by the organization. The app
  resolves a recorded SharePoint/OneDrive URL within its document library, then
  checks the returned native document ID before reading permissions. If a file
  moved and its old path no longer resolves, current access stays unverified.
- Google: enable the Drive API and configure `GoogleDrive:ServiceAccountPath`
  (an absolute JSON key path outside the repository/deployment) and optionally
  `GoogleDrive:DelegatedUser`. Local development `.env` aliases are
  `GOOGLE_DRIVE_SERVICE_ACCOUNT_PATH` and `GOOGLE_DRIVE_DELEGATED_USER`.
  `GoogleDrive:OwnerDomains` (local `GOOGLE_DRIVE_OWNER_DOMAINS`, comma-separated)
  allows delegation to file owners in the organization's primary and secondary
  Workspace domains; it defaults to the configured delegated user's domain.
  For domain-wide delegation, authorize
  https://www.googleapis.com/auth/drive.metadata.readonly for the service account's
  client ID. Bifrost uses Google's current owner for the permission lookup. When
  initial metadata is inaccessible, it can try the latest unambiguous successful
  audit owner, verifying current ownership and file ID before reading permissions.
  External owners and shared drives retain the configured account's access.
  The lookup identity is retained internally. Google sign-in credentials alone do not
  provide this data access.
- Provider checks are user initiated, limited to 60 seconds and 1,000 returned
  permission rows. Snapshots stay in the investigator-owned navigation cache and
  display the check time. No file contents are retrieved or sharing changed.

The highlighted **Shared with:** line summarizes the current permission entries:
anyone with the link, a specific Google domain, everyone in the Microsoft
organization with the link, or specific recipients. Each audience keeps its own
view, comment, edit, or management role. A public viewing grant never promotes
an organization editing grant to public editing. Google `allowFileDiscovery`
distinguishes searchable sharing from link-only sharing; missing values remain
unknown. Published-version permissions are requested and labeled separately
from source-file access. Microsoft existing-access links grant no new access.

The detailed list retains provider roles and adds readable descriptions, group
membership limits, link download restrictions, and expiry. Permissions expired
at the check time are excluded from the summary. Partial, denied, empty, and
unrecognized-audience results cannot establish that a file is private. Even a
complete result summarizes the returned permission entries, not expanded group
membership or every provider policy affecting effective access.

Email reported and clicked links offer **Investigate file** alongside **Investigate
URL** when the link contains a Google document ID, a SharePoint document GUID, or
a direct SharePoint file path. Both searches preserve the email investigation's
time range. File searches use the document identity to find Adlumin audit evidence;
they do not open the linked document. Folder/site links, published Google links,
and opaque sharing tokens without a recoverable file identity retain URL
investigation only.

References: [Microsoft file permissions](https://learn.microsoft.com/en-us/graph/api/driveitem-list-permissions),
[Microsoft site resolution](https://learn.microsoft.com/en-us/graph/api/site-getbypath),
[Google permissions](https://developers.google.com/workspace/drive/api/reference/rest/v3/permissions/list),
[Google permission fields](https://developers.google.com/workspace/drive/api/reference/rest/v3/permissions),
[Microsoft sharing links](https://learn.microsoft.com/en-us/graph/api/resources/sharinglink),
[Google service accounts](https://developers.google.com/identity/protocols/oauth2/service-account).
