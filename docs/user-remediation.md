# Identity response and remediation

The User Investigation page has a movable, resizable **Identity Response & Remediation** panel when remediation is enabled. For remediators, it automatically reads the investigation's assumed identity. Its summary shows the actual linked accounts and aggregate state; the three provider cards show enabled/disabled or suspended state, readable password dates and age, verification time, and available identity details. A provider error or unknown state cannot produce a fully disabled summary. Unconfigured and confirmed not-found providers are excluded from the aggregate; mixed enabled/disabled accounts produce an incomplete-containment warning.

Set `DEFAULT_DOMAIN=example.org` (lowercase `default_domain` also works in `.env`) or `Organization:DefaultDomain` in the IIS server JSON to prefill `alex` as `alex@example.org`. Full email addresses and `DOMAIN\username` entries are preserved. The Adlumin evidence search keeps its original text so username-only logs remain included. Click the email address or **Change user** to reveal the account editor; Enter loads it, and Escape cancels. Every preparation resolves that value again and pins the directory IDs; execution cannot substitute another username. Corrections apply to the current remediation panel, not the investigation's evidence. History matches the actual target login across investigations and retains the originating investigation.

Only read-only status lookup runs automatically. Mutations require explicit selection, a reason, review and typed account confirmation. Remediation is disabled until configured. It is unavailable for demo evidence and requires both Investigator and Remediator access. Directory lookups and actions use the present time, not the investigation's historical window. Status older than five minutes is marked stale and action buttons require a refresh.

## Response workflow

- **Contain compromised account:** select AD disable, Entra block sign-in, Google suspension, and supported Entra/Google session revocations. Available operations start selected; review or remove them before continuing. Each operation has its own outcome, including two separate operations on the same cloud provider.
- **Reset password:** choose one supported password authority. Synchronized Entra passwords remain AD-only. The confirmation states the force-change requirement and synchronization limits. Temporary password handling and directory password-policy enforcement are unchanged.
- **Revoke sessions:** select supported Entra and Google requests without changing account enablement.
- **Restore account access:** only verified disabled/suspended accounts are eligible. No accounts start selected. Synced Entra restoration requires its AD source to be verified enabled, or explicitly included and successfully restored first. AD is read again before the Entra write. Unselected accounts remain untouched.
- **Advanced administrative actions:** review an individual provider operation using the same protections and audit trail.

The dialog includes the selected identity, operations, impact, required reason and optional case/reference. The initial reference is the saved investigation ID; it is a text reference, not an automatic Evidence Locker case association. The server prepares a five-minute, owner-bound confirmation. A second explicit confirmation submits the pinned operations once. Passwords are cleared when submitted or cancelled.

Progress lists queued/running operations, independent results and pre-confirmation enabled states. A successful disable/restore must be verified by the provider connector before it receives **Verified successful**. Session/password API acceptance is **Request accepted**, and an accepted AD reset for synced Entra is **Pending synchronization**. Uncertain writes or verification reads are **Verification pending**, never silently successful. A failed operation offers **Review retry** for just that operation, with a fresh lookup, reason and confirmation; uncertain operations must be checked before any manual retry. Successful containment is never rolled back because another operation fails.

The audit timeline groups the latest 100 responses for the target account, with analyst, reason, reference, investigation, provider operations and outcomes. Filters cover investigation, parent or individual action, provider, local date range and operation result. Technical details include IDs and recorded prior states. Older audit rows remain readable, but fields not recorded by earlier versions cannot be reconstructed. Matching is by the recorded target/login; renamed accounts and unrelated aliases are not automatically joined.

## What each action does

| Action | Entra | On-premises AD | Google Workspace |
|---|---|---|---|
| Reset password | Direct reset for cloud-only member accounts | Resets the password and requires change at next logon | No password change |
| Disable / re-enable | Updates and checks accountEnabled | Updates and checks Enabled on the configured DC | Sets suspended to true / false and verifies the new state |
| Revoke sessions | Revoke sign-in sessions API | No Kerberos-ticket revocation | Sign out of web and device sessions |
| Password last changed | lastPasswordChangeDateTime | PasswordLastSet / pwdLastSet | Not provided by this feature |

For synced users, the password is reset **only in AD**. Bifrost does not independently set a second cloud password, trigger synchronization or claim synchronization completed. Verify password hash sync / your existing authentication arrangement and force-change-at-logon behavior with a test user. Bifrost verifies the AD SID against Entra's onPremisesSecurityIdentifier before a combined operation. Re-enabling synced Entra is blocked without a resolved AD source, and is skipped if AD re-enablement fails. Disable attempts can still affect Entra when AD is unavailable; the confirmation states the missing coverage and synchronization risk.

Entra revocation invalidates refresh tokens and sign-in cookies, and enforcement can be delayed. Existing access tokens may survive until expiration or reevaluation. Guest-user sessions cannot be revoked in the resource tenant; this feature excludes guests. See [Microsoft revokeSignInSessions](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0).

Google sign-out resets web/device sign-in sessions. It does not delete third-party OAuth grants; those are a separate operation, intentionally outside these controls. See [Google users.signOut](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/signOut).

Disable account includes suspending a verified Google account; Re-enable account removes that suspension. This works for Google-only users as well as users with Entra/AD accounts. The confirmation identifies each affected provider. Google writes contain only `suspended`, target the confirmed immutable ID, and read the account again to verify the result. An unconfirmed result is reported as Unknown without automatically retrying. See [Google users.update](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/update).

Password dates describe a last password change or initial creation, not necessarily an administrator reset. When AD's pwdLastSet is zero, a password change is required and the previous date is not available there. For resets made through Bifrost, the date read immediately after the reset is preserved in the audit and displayed separately as **Last reset recorded by Bifrost**. See [Microsoft user properties](https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0).

## Permissions and identity

In the Entra application used to sign investigators into Bifrost, create a Users/Groups app role with value **Bifrost.Remediator**. Assign it only to responders who should change accounts, alongside their existing **Bifrost.Investigator** role. Sign out and back in after assignment. Existing cookies can retain role assignments until they expire; turn off Remediation:Enabled for an immediate deployment-wide stop.

For Google-authenticated Bifrost deployments, list responders in `Remediation:GoogleRemediators` as well as `GoogleAuthentication:Investigators`. The normal verified Workspace-domain sign-in checks still apply.

The Microsoft data connection (`MicrosoftGraph`, or the existing Entra app when no separate connection is configured) needs these **application** permissions with admin consent:

- `User.Read.All`: resolve current account details and password-change date.
- `User.EnableDisableAccount.All`: enable or disable accounts.
- `User-PasswordProfile.ReadWrite.All`: reset cloud-only passwords.
- `User.RevokeSessions.All`: revoke sessions.

If account lookup reports missing `userType`, check that **Application** permission `User.Read.All` has admin consent on the app configured for Graph. Narrow password/session/account-state permissions alone may return some identifiers and status fields without an account type. Remediation uses app-only client credentials, independently of the investigator's browser session. Self-remediation protection is separate and does not hide the signed-in operator's account details.

### Legacy Entra accounts verified through AD

When Graph explicitly returns a null/blank `userType`, Bifrost can verify organizational ownership through AD instead. All of these checks must pass:

- Graph reports `onPremisesSyncEnabled=true` and a populated domain-user `onPremisesSecurityIdentifier`.
- The enabled AD connector resolves exactly one unprotected user inside its configured SearchBase.
- The AD UPN matches the Entra UPN and AD's `objectSid` exactly matches the synchronized SID.
- The AD object has a valid GUID. The confirmation pins that GUID, UPN, SID, DC and SearchBase alongside the Entra object ID.

The UI and action confirmation show **Verified through on-premises AD - legacy account type unspecified**. This is ownership verification, not a change to Entra's classification. Bifrost does not populate `userType` or infer it from the email domain/account age. Explicit Guests, unsupported/non-string types, a missing Graph `userType` property, cloud-only users and failed AD verification remain read-only in Entra. AD outage, multiple results, protected AD accounts and mismatched identities cannot unlock the fallback. See [Microsoft's synchronized user properties](https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0).

Every Entra mutation reads Graph and AD again, and rejects a changed object, UPN, SID, synchronization state or verification scope. No previous verification flag is trusted on its own. The Started audit retains the AD verification identity/scope. AD mutations also recheck their confirmed GUID, UPN and SID. Synced passwords are still reset only in AD. Existing Remediator-role, protected-account and self-remediation restrictions apply to legacy accounts too.

For password resets and enabling/disabling, Microsoft additionally requires an appropriate Entra administrative role assigned to the calling service principal. Use User Administrator for ordinary non-administrative target accounts; do not grant a higher role just to bypass protections on privileged accounts. Directory Reader alone is insufficient. See [Microsoft update user permissions](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0).

Use a dedicated application for these Microsoft data permissions where practical. Bifrost never sends credentials or application tokens to the browser. Configure break-glass and other exclusions in `ProtectedAccounts` using exact UPNs or directory IDs. The current responder cannot act on their own matched account. AD accounts marked adminCount=1 are excluded; OU-scoped delegation is still essential.

## AD through the app-pool gMSA

AD support defaults to enabled within the opt-in remediation feature. Set `Remediation:ActiveDirectory:Enabled=false` for organizations without AD.

1. Domain-join the IIS host and install the RSAT Active Directory PowerShell module. Ensure it can use AD Web Services on the configured DC (normally TCP 9389) and the domain's normal DNS/Kerberos services.
2. Have a domain administrator create a dedicated gMSA, authorize this IIS host to retrieve its managed password, and install/test the account on that host with `Install-ADServiceAccount` and `Test-ADServiceAccount`.
3. Delegate rights only on the intended user OU: read user identity/status/PasswordLastSet, reset password, write pwdLastSet (change at next logon), and write userAccountControl (enable/disable). Keep privileged/service accounts outside that delegation. Do not make the gMSA a domain administrator.
4. Set the Bifrost application pool identity to `DOMAIN\bifrost-gmsa$`, SpecificUser, with an empty password. Allow the service identity the logon rights required by IIS and your local security policy.
5. Give the gMSA Read/Execute to application releases and the external server configuration, and Modify to Bifrost's data directory. Google key files, if used, need read access. Keep deployment scripts/configuration unwritable by the worker.
6. Configure the DC's DNS name and a permitted SearchBase DN. The connector searches only that subtree and requires exactly one match. `DOMAIN\user` searches validate the supplied domain against the configured DC; matching is never a filename or substring search.

New installations can select an existing gMSA in the installer. For existing installer-managed deployments, add `"GmsaAccount": "DOMAIN\\gMSA_Bifrost$"` to the existing `BifrostInstaller` object in the protected server JSON **before rerunning the updated installer**. The installer applies the gMSA identity without a password, grants it the required local directory ACLs and preserves the selection on later installer runs. Provision/test the gMSA first. Ordinary Deploy-Iis updates leave the pool identity alone. If GmsaAccount is absent, the installer uses the normal ApplicationPoolIdentity.

### Delegate the user OU

Run [Grant-BifrostAdPermissions.ps1](../deploy/Grant-BifrostAdPermissions.ps1) in Windows PowerShell 5.1 on a domain-connected machine with the RSAT ActiveDirectory module. Use an operator account authorized to read the gMSA/OU and modify that OU's DACL; the gMSA itself does not need those delegation privileges. The installer offers this as an optional step after deployment, or an AD administrator can run it separately:

```powershell
# Preview; prompts for the gMSA (default gMSA_Bifrost$), user OU and optional DC.
.\Grant-BifrostAdPermissions.ps1 -WhatIf

# Apply after reviewing the confirmation prompt.
.\Grant-BifrostAdPermissions.ps1 -GmsaAccount 'gMSA_Bifrost$' `
    -OrganizationalUnit 'OU=Staff,DC=graniteschools,DC=org'
```

The helper resolves the gMSA SID and OU GUID on one DC and adds four Allow entries for descendant User objects, including users in nested OUs: ReadProperty, Reset Password, WriteProperty on pwdLastSet, and WriteProperty on userAccountControl. It rejects domain roots, non-OU containers and non-gMSA accounts; preserves existing grants/denials, owner and inheritance settings; and skips already-present grants on reruns. Only the DACL is written. See Microsoft's [access-rule semantics](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryaccessrule?view=netframework-4.8.1) and [Reset Password extended right](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password).

It verifies the saved OU entries, not effective access to every descendant. Existing denials, protected accounts and blocked inheritance can still prevent remediation. The userAccountControl write right applies to the attribute, not just its enable/disable bit; keep privileged and service accounts outside the delegated OUs. Test using a dedicated non-production user. Repeat the helper for additional OUs if needed, and keep Bifrost's configured SearchBase consistent with the intended scope.

The helper prints the resolved `BifrostInstaller:GmsaAccount`, `Remediation:ActiveDirectory:Server` and `SearchBase` settings to merge into the protected server JSON. It does not overwrite that file, create/install the gMSA, change local logon rights or enable remediation. IIS uses Log on as a batch job with its default LogonBatch setting. The installer can continue if the optional delegation step is skipped or fails; ordinary Deploy-Iis updates never delegate AD permissions.

The connector is `Remediation/ActiveDirectory.ps1` in the published application. It runs without profiles, under the worker identity; no alternate AD credential is stored. Respect your PowerShell signing policy and sign this script if AllSigned is enforced. Temporary passwords go through stdin, never arguments, environment variables or temporary files. The worker uses a bounded timeout and does not automatically retry writes. See [Set-ADAccountPassword](https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-adaccountpassword?view=windowsserver2025-ps).

### Testing on a workstation without a gMSA

A gMSA is recommended for unattended IIS hosting; it is not required by the connector. During local development, AD commands use the Windows identity that starts `dotnet`. The Bifrost browser sign-in is a separate identity: it controls Investigator/Remediator access and self-remediation protection, not the credentials sent to the DC.

1. Use a domain-connected Windows workstation with connectivity to the configured DC. Install the AD module once from an elevated PowerShell window if it is missing:

   ```powershell
   Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
   ```

2. Configure `REMEDIATION_ENABLED=true`, `REMEDIATION_AD_ENABLED=true`, `REMEDIATION_AD_SERVER=<dc DNS name>` and `REMEDIATION_AD_SEARCH_BASE=<permitted OU DN>` in the development `.env`. Restrict initial tests to an intended test OU. Keep the existing Entra/application settings.
3. Launch the development server under a normal domain operator with the required AD rights. If your Windows account already has those delegated rights, the usual launch works. Otherwise, use **Run as different user** for a terminal under a delegated test operator, then run `dotnet run --project src/Bifrost --launch-profile https` from a checkout that operator can read. The operator also needs access to that checkout's protected development configuration and its own local application data. Do not put domain passwords in `.env`. Local administrator membership alone does not grant AD permissions.
4. Sign into Bifrost with an authorized Remediator and inspect the automatically loaded account cards. Use the refresh glyph if needed. Reading status does not modify the account. Verify the displayed identities and legacy AD-verification details before preparing an action.
5. Use a dedicated non-production target user for write tests. To target your own usual account, sign into Bifrost as a **different** authorized Remediator; the self-remediation guard is intentionally not bypassed. Avoid targeting the Windows identity running the server, since disabling it or changing its credentials can disrupt further AD access. Accounts marked `adminCount=1` remain excluded even when a different operator is signed in.

Review the confirmation's target providers: containment can also affect Entra and Google. To isolate an AD write test, choose the individual Active Directory operation under **Advanced administrative actions**, or explicitly select only the AD operation in a playbook. Testing Entra legacy verification requires Entra remediation enabled; first test that through read-only account status.

The gMSA delegation helper remains limited to gMSAs; a directory administrator can delegate the same scoped rights to a test operator through AD administration tools. A simulated test pass does not verify that operator's effective production permissions. See Microsoft's [RSAT installation](https://learn.microsoft.com/en-us/windows-server/administration/install-remote-server-administration-tools) and [Get-ADUser credential behavior](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduser?view=windowsserver2025-ps).

## Google account and session setup

Enable the Admin SDK Directory API. Configure a service account with domain-wide delegation. In Google Admin → Security → Access and data control → API controls → Manage domain-wide delegation, have a super administrator authorize the service account's numeric client ID with these exact scopes:

```text
https://www.googleapis.com/auth/admin.directory.user
https://www.googleapis.com/auth/admin.directory.user.security
```

The user-write scope replaces `admin.directory.user.readonly` when upgrading from session-only remediation. The delegated administrator needs **Users → Read**, **Users → Update → Suspend users**, and **Security → User Security Management** for the intended users/OUs. See [Google administrator privileges](https://knowledge.workspace.google.com/admin/users/administrator-privilege-definitions). Keep any scopes required by other integrations if they share this service account.

Use a separate key/connection from read-only Drive metadata where possible. Store the key outside the application, repository and OneDrive with read access only for the worker and administrators. Configure permitted Workspace domains explicitly. Bifrost requires a matching primary email and pins Google's immutable user ID before execution; it does not assume that an alias or shared local username identifies the same account.

## Server configuration

Merge this into the existing protected server JSON; keep existing connection and installer settings. Values below are examples, not credentials:

```json
"Remediation": {
  "Enabled": false,
  "EntraEnabled": true,
  "ProtectedAccounts": ["breakglass@example.org"],
  "GoogleRemediators": [],
  "ActiveDirectory": {
    "Enabled": true,
    "Server": "dc01.example.org",
    "SearchBase": "OU=Staff,DC=example,DC=org"
  },
  "Google": {
    "Enabled": false,
    "ServiceAccountPath": "D:\\Bifrost\\config\\google-remediation-key.json",
    "DelegatedAdmin": "security-admin@example.org",
    "Domains": ["example.org"]
  }
}
```

Development aliases are listed in `.env.example` (`REMEDIATION_*`). Do not put a gMSA password in either configuration. Restart Bifrost after configuration changes; the UI shows disabled/unconfigured providers explicitly. Enable the feature after granting permissions and verifying a dedicated test account.

## Confirmation and audit

- A preview resolves exact account identifiers and states every affected/missing provider. The server stores it for five minutes and binds it to the authenticated responder.
- Confirmation requires the chosen remediation account name and a reason. Passwords are submitted only in the final HTTPS POST, cleared from the form, and never included in plans, history or logs.
- Every mutation endpoint requires the Remediator policy and antiforgery validation. Providers re-read the pinned identity before writes. Confirmation tokens are consumed atomically before execution; retries and double-clicks cannot replay an operation.
- `Storage:DataDirectory/remediation/remediation.db` holds the operation and append-only application audit (actor, reason, directory IDs, timestamps and provider results). Development defaults to `%LOCALAPPDATA%\Bifrost\remediation`, outside OneDrive. Include it in protected backups.
- Results are independent. Queued, running and final stages are durably audited per operation. A successful AD change is not rolled back if a cloud provider fails. An unknown/partial result or a queued/running audit without a final result requires checking the real directory before retrying. Each operation has its own bounded execution time. Closing the browser does not cancel in-flight audit recording; an IIS recycle or process stop can leave an indeterminate response. Execution is not a durable background job and does not automatically resume. Reloading shows the most recent recorded results and flags unfinished execution as unconfirmed; it does not replay it.
- The application-level audit prevents edits/deletions through Bifrost; administrators with direct database/filesystem access remain trusted. Directory-native audit logs provide independent corroboration.

Validation uses simulated providers and AD cmdlets. Before production use, test reset, force-change, disable/enable, sign-out, directory synchronization and gMSA permissions with an approved non-production account. No real user should be used for automated verification.

## Redesign configuration and limits

The redesign adds no packages or provider permissions beyond the existing remediation permissions above. Available actions depend on which connectors are enabled, their successful identity verification, configured protections, and their granted permissions. Existing delegated gMSA rights, Graph application consent/administrative roles, and Google domain-wide delegation still apply.

Google password dates and password resets, AD ticket revocation, application-owned sessions, authentication-method removal and OAuth-grant removal are not implemented. Bifrost does not poll AD-to-Entra password synchronization, prove all sessions have ended, or automatically undo containment. Password authority labels describe connector/source authority; Google SSO relationships are not inferred. A provider timestamp reports the current verification, not the identity's historical state during the investigation.

Tests: `dotnet run --project tests/Bifrost.Checks`, `node tests/user-remediation.checks.cjs`, and `powershell.exe -NoProfile -File tests/remediation-ad.checks.ps1`. For real-DOM interaction and responsive checks, run `node tests/user-remediation.browser-server.cjs` and open its printed local URL. The browser fixture blocks real API requests and uses synthetic accounts for confirmation, progress, partial failure, retry review, password handling and correction checks.
