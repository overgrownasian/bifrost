# Google Drive connection setup

Bifrost already supports service-account authentication for **Check current access**
in a file investigation. It reads file metadata and permissions. Adlumin supplies
the activity history; this connection does not download document contents or
change sharing. Google investigator sign-in is a separate connection.

## 1. Create the Google credentials

1. In Google Cloud, select or create the organization's project for Bifrost.
2. Open **APIs & Services > Library**, find **Google Drive API**, and enable it.
3. Open **IAM & Admin > Service Accounts > Create service account**. Name it
   `bifrost-drive-reader`. The connector does not need a project Owner or Editor role.
4. Open the account's **Keys** tab, choose **Add key > Create new key > JSON**,
   and download the key. Keep it out of the repository, release packages, and chat.
5. Open the service account's advanced settings and copy the numeric **Client ID**
   under **Domain-wide delegation**. This is different from the service-account email.

Sources: [enable APIs](https://developers.google.com/workspace/guides/enable-apis),
[create credentials](https://developers.google.com/workspace/guides/create-credentials).

## 2. Authorize delegated read access

A Google Workspace super administrator opens **Security > Access and data control >
API controls > Manage Domain Wide Delegation > Add new**. Enter the numeric client
ID and this single OAuth scope, then authorize:

```text
https://www.googleapis.com/auth/drive.metadata.readonly
```

If your organization requires another administrator's approval, complete that
approval. Google says changes can take up to 24 hours, though usually less.

Choose an existing Workspace user's primary email as the initial lookup account.
Bifrost first asks Google for the file's current owner, then delegates the
permission lookup to that owner when their email domain is allowed. The initial
account does not need access to every file: if Google denies the metadata lookup,
Bifrost can try the latest unambiguous owner from successful Adlumin file records.
It verifies the exact document ID and current ownership before reading permissions.
Stale or conflicting audit ownership cannot establish current sharing permissions.

`GoogleDrive:OwnerDomains` lists the organization's Workspace domains eligible for
owner delegation. If omitted, it defaults to the initial delegated user's domain.
Include secondary Workspace domains explicitly. This is independent of investigator
sign-in domains and does not grant authority in another organization's Workspace.
Externally owned files and shared-drive files without an individual owner retain
the configured account's access. Bifrost does not change sharing to gain access.

Sources: [domain-wide delegation](https://knowledge.workspace.google.com/admin/apps/control-api-access-with-domain-wide-delegation),
[Drive metadata scope](https://developers.google.com/workspace/drive/api/guides/api-specific-auth).

## 3. Configure the Bifrost server

For the IIS installer defaults, place the JSON key at:

```text
C:\Bifrost\config\google-drive-service-account.json
```

Use your actual installation directory. The key must stay outside the served
release folders. Restrict its filesystem access to the service identity and
authorized administrators. The Bifrost IIS application-pool identity needs read
access; the installer normally gives it read access to the protected `config`
directory. Check the copied file's permissions as well.

Add this section to the **existing** `C:\Bifrost\config\iis.settings.json`, keeping
the existing settings and valid JSON commas:

```json
"GoogleDrive": {
  "ServiceAccountPath": "C:\\Bifrost\\config\\google-drive-service-account.json",
  "DelegatedUser": "investigator@yourdomain.org",
  "OwnerDomains": ["yourdomain.org", "secondary-domain.org"]
}
```

For a custom installation, edit the file referenced by `BIFROST_CONFIG_FILE`.
Recycle Bifrost's application pool after saving. No new package build is required
for this configuration change.

For local development only, the repository's existing `.env` supports:

```dotenv
GOOGLE_DRIVE_SERVICE_ACCOUNT_PATH=C:\BifrostSecrets\google-drive-service-account.json
GOOGLE_DRIVE_DELEGATED_USER=investigator@yourdomain.org
GOOGLE_DRIVE_OWNER_DOMAINS=yourdomain.org,secondary-domain.org
```

For actual process environment variables, use ASP.NET configuration names:
`GoogleDrive__ServiceAccountPath`, `GoogleDrive__DelegatedUser`, and indexed
`GoogleDrive__OwnerDomains__0`, `GoogleDrive__OwnerDomains__1`, etc. The uppercase
`.env` aliases are not mapped as production process variables. Use only your actual
Workspace domains; omit the example secondary domain if you do not have one.

## 4. Verify with a known file

Open a live file investigation containing a Google Drive audit record with a
document ID. Select the file, then click **Check current access** under **Current
provider permissions**. A successful result shows metadata, permission rows,
and the check time. The delegated identity is retained internally in the cached
snapshot; it is not shown as a footer. Lookup failures and incomplete results
remain visible. Demo investigations do not perform live provider lookups.

The sharing summary states which audiences can view, comment, or edit. It
distinguishes anyone with the link from searchable public access, names each
domain-wide audience, and preserves separate roles for public and domain access.
Published-version grants are labeled separately. Missing or incomplete
permissions never mean that the document is private.

- **Not configured:** verify the configuration file and recycle the app pool.
- **Cannot authorize:** check the JSON key, numeric client ID, approved scope,
  delegated user's primary email, and delegation propagation.
- **`unauthorized_client` / `access_denied`:** compare the key file's numeric
  `client_id` with the Workspace domain-wide delegation entry and confirm it
  includes exactly `https://www.googleapis.com/auth/drive.metadata.readonly`.
  Authorizing another Drive scope does not replace this exact requested scope.
- **`invalid_grant`:** Bifrost distinguishes an unrecognized delegated user,
  rejected key signature, and rejected token timestamps when Google identifies
  the cause. Check the user's primary email, active key, or server UTC clock as
  directed. A service-account email cannot be used as the delegated user.
- **`admin_policy_enforced`:** have the Workspace administrator review API access
  controls for this client and user.
- **Google Drive API is disabled (`SERVICE_DISABLED` / `accessNotConfigured`):**
  enable **Google Drive API** (`drive.googleapis.com`) in the Google Cloud project
  that owns the service account. Successful token authorization and Workspace
  domain-wide delegation do not enable the API. Allow the activation to propagate
  and retry; this change does not require restarting Bifrost.
- **Denied or not found:** confirm the Drive API is enabled, the file owner's
  primary-email domain is in `OwnerDomains`, and the owner exists in the Workspace
  that authorized delegation. Without accessible metadata or an unambiguous audit
  owner, Bifrost cannot choose an owner. Deleted or inaccessible external documents
  can still have historical activity in Adlumin.
- **Metadata retrieved, permission list denied (`insufficientFilePermissions`):**
  the lookup account can read the file's metadata but cannot list its sharing
  permissions. Bifrost retains the metadata and
  marks permission coverage as partial. A missing permission list does not mean
  the file has no sharing permissions. Check the reported owner and owner-domain
  configuration; Google must authorize the selected owner for the existing
  `drive.metadata.readonly` scope. No additional scope is required for owner selection.
- **Selected owner not confirmed:** the latest audit owner may be stale, or
  ownership changed during the lookup. Refresh file evidence and retry. Bifrost
  does not read permissions under an unverified historical owner.

Authorization failures happen before Drive metadata or permission reads. Bifrost
shows recognized OAuth error codes, mapped guidance, and the attempted delegated
user (or states that none is configured). It does not display Google's raw error
body, keys, tokens, or authentication assertions. The “Checked” timestamp records
an attempted lookup; it does not indicate a successful connection.

Reference: [Google token error codes](https://developers.google.com/identity/protocols/oauth2/service-account#error-codes).

This setup does not grant Bifrost access to document bodies, embedded links in
those bodies, Gmail, or Google audit APIs.
