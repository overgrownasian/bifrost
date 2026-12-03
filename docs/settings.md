# Administrator settings

Settings replaces Connections. Assign the Entra app role **Bifrost.Admin** (Users/Groups, enabled) alongside **Bifrost.Investigator**. Sign out and back in after assignment. Admin access does not imply the separate Remediator role. Investigators and remediators without Admin cannot read Settings or call any settings, network-edit or feed-control handler. The old `/Connections` route is also protected and redirects administrators to Settings.

For Google-authenticated deployments, configure `BIFROST_GOOGLE_ADMINS` on first bootstrap, or `Administration:GoogleAdmins` in server configuration. Each listed account must also be an allowed Google investigator. Google administrator edits cannot remove the signed-in administrator from the list. Use server-side recovery if an existing Google deployment migrated before its first administrator was configured.

## Navigation

- **Organization:** sidebar name and default domain for short account names.
- **Sign-in & access:** Entra or Google authentication, OAuth credentials, allowed domains, investigators and Google administrators.
- **Data connections:** Adlumin, optional Microsoft Graph credentials, and Google Drive service-account upload and delegation.
- **Response & remediation:** enablement, protected accounts/resources, AD scope/DC, Google delegation, file/email provider switches, endpoint connectors and responder access. See [resource response setup](investigation-response.md).
- **Named networks:** existing CIDR names and Internal/External classifications.
- **IP intelligence:** IPinfo and AbuseIPDB credentials, global feed availability, individual feed switches and refresh actions, including Apple Private Relay.
- **System:** configuration revision, restart status, encrypted storage location, migration cleanup, recovery instructions and the last 100 configuration changes.

Search matches setting labels, provider names and help text across categories. A result opens the correct category and highlights its field. Secrets show only whether a value exists. Choose **Replace** to enter a new value or upload a Google key; **Remove** explicitly clears it. There is no reveal or secret-export endpoint.

## Storage and encryption

`settings/settings.db` under the permanent server data directory stores configuration, named networks and feed preferences. In development, when no custom data directory is configured, Settings uses `%LOCALAPPDATA%\Bifrost\settings`, outside the checkout and OneDrive. Existing network/feed JSON files are imported once and then superseded by the database.

All document payloads are encrypted using ASP.NET Core Data Protection, with a separate protection purpose for each document ID. The key ring lives in `settings/keys`, outside the database, and is protected with **Windows DPAPI, local-machine scope**. Missing or mismatched keys fail closed; the app does not quietly fall back to old credentials. This implementation targets the Windows development/IIS deployment and requires a protected-key implementation before use on a non-Windows host.

Protect the database and key folder with Windows ACLs. The IIS worker/gMSA needs Modify in the data directory; unrelated users and application pools must not have access. The existing installer applies these restrictions. Do not grant the worker write access to its releases or bootstrap configuration just to enable migration cleanup. Encryption protects copied database contents; a compromised running worker or trusted server administrator can access secrets the app needs to use. HTTPS, restricted roles and server security remain necessary.

The change journal stores administrator identity, time, section and changed **field names**, never field values. Configuration and audit writes share a SQLite transaction. Revision checks reject stale edit forms. Every HTTP write requires Admin authorization and antiforgery validation. Validation and uploaded-key errors are sanitized, and secrets are never rendered back after a validation failure.

Microsoft references: [Data Protection configuration](https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview?view=aspnetcore-10.0) and [key encryption at rest](https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/implementation/key-encryption-at-rest?view=aspnetcore-10.0).

## Migration

On the first startup, Bifrost imports supported environment/server settings into the database. All aliases supported by `.env.example` have Settings controls. Google key paths are migration inputs: the key contents are validated and encrypted in the database; subsequent credential removal cannot reactivate the old path. Original key files are not deleted because another application may use them.

After import, database settings take precedence over `.env`, server JSON, environment variables and command-line values for managed fields. Empty values and shortened lists remain empty/shortened instead of inheriting old values. Editing a legacy file does not update a migrated deployment.

After verifying login and connections, use **System → Remove migrated legacy values** where the process has file access. Cleanup verifies that legacy values match the database, writes and verifies an **encrypted** backup, then removes only those managed values. It preserves unrelated environment entries, server storage paths, IIS installer metadata, host restrictions and other bootstrap configuration. A changed legacy credential stops cleanup rather than discarding an unimported value. No plaintext backup is created.

For a normal IIS installation the worker has only read access to the bootstrap JSON, so a server administrator must remove the migrated application values after verification. Keep that read-only ACL. The installer recognizes an existing Settings database and no longer requires credentials to be reintroduced into the JSON on updates. Its health check still validates application startup. Ordinary deployment updates preserve the data directory.

Cleanup cannot erase old OneDrive versions, filesystem snapshots, source-control history, exported files or previous backups. Rotate credentials if those copies were exposed; manage their retention through the relevant system.

## Applying changes

Core connection/authentication settings are staged and take effect on an **application restart**. Use **Settings → System → Restart Bifrost**, or follow the link in the restart-required banner. Review the impact and type `RESTART` to confirm. The UI waits for a healthy, new application instance before reloading Settings. Using a consistent startup snapshot avoids cached clients mixing old and new credentials.

Restart requires administrator access and antiforgery validation. Bifrost checks the application instance and configuration revision, records the requesting administrator in change history, then gracefully stops the application. A duplicate request is rejected. If the response is lost, the browser checks health without automatically submitting another restart.

Finish active remediation and save work before restarting: active requests may be interrupted and cached investigations are cleared. Saved settings, cases, blocklists and downloaded feeds remain on disk. In standalone development hosting, Bifrost rebuilds its application host and services in the existing process. This applies saved Settings; installing changed application binaries or changing inherited process environment variables still requires stopping and relaunching the process.

Under IIS, the ASP.NET Core Module manages recovery after Bifrost stops. In-process hosting recycles the worker; out-of-process hosting launches a new application process on a subsequent request, including the browser's health polling. Keep Bifrost in its own application pool as configured by the installer. The control does not reboot Windows, run `iisreset`, change IIS configuration, or require additional app-pool permissions. See Microsoft's [ASP.NET Core Module documentation](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/aspnet-core-module?view=aspnetcore-10.0) and [in-process lifecycle implementation](https://github.com/dotnet/aspnetcore/blob/v10.0.0/src/Servers/IIS/AspNetCoreModuleV2/InProcessRequestHandler/inprocessapplication.cpp).

If startup fails after a configuration change, the UI reports that restart could not be confirmed. Use server logs and the sign-in recovery procedure below; it never reports success merely because the old instance still responds.

Named-network edits and per-feed switches take effect immediately in the running services. Re-run investigations to apply their new classifications. Per-source refresh retains existing rate limits, cooldowns and last-good-copy behavior.

## Custom IP EDL sources

In **IP intelligence → Add custom EDL source**, enter a unique name, an HTTP/HTTPS URL and a refresh interval (minutes, hours or days; minimum five minutes, maximum seven days). Up to 32 custom sources are supported. Public and internal feed servers are allowed, including private addresses and internal DNS names. The server downloads the list; investigated IPs are never sent to the feed server. Configuration applies immediately without a Bifrost restart.

Each source has On/Off, Refresh, Edit and Remove controls. Off excludes it from matching and both scheduled and manual refreshes. The page shows its last successful download, indicator count, errors and next due check. The background worker checks due sources every minute while Bifrost is running; downloads already in progress may delay a check. Intervals run from the most recent attempt. After downtime, overdue sources are checked on startup. For IIS, keep the application running if feeds must refresh without investigator traffic.

Lists use one IPv4/IPv6 address, canonical CIDR subnet or inclusive `start-end` address range per line. Blank lines, full-line `#` comments and comments after an indicator separated by whitespace are accepted. Duplicate indicators are collapsed. `/0` subnets, non-IP rows, HTML responses and malformed ranges are rejected. A successful empty/comment-only list clears that source's prior indicators. Downloads are limited to 5 MB and 250,000 indicators. See Palo Alto's [IP EDL format](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-an-external-dynamic-list-in-policy/formatting-guidelines-for-an-external-dynamic-list/ip-address-list).

Custom lists participate in existing public-IP reputation checks, including your named public networks, timeline list names, amber match highlighting, connected evidence and the inspector. Private/special-use investigated IPs keep the existing managed-list-only behavior. These are investigation watchlists, not a background alerting service or automatic firewall-rule updates. Evidence already saved in a case is preserved.

Failed, oversized or invalid downloads retain the last valid copy. Changing a URL clears its old active copy until the replacement downloads successfully. Names, URLs (including query tokens), schedules and enablement are stored encrypted in the Settings database; change history contains source IDs, not URLs. Investigation output includes only the source name and host, never its URL path/query. Downloaded list contents retain the existing server data-folder ACL protections.

Downloads use direct HTTP(S) connections without system proxy, Windows credentials or cookies. Embedded username/password URLs are rejected; a provider's query-token URL is supported. HTTPS requires a certificate trusted by the Bifrost server. Up to three HTTP(S) redirects are supported; HTTPS-to-HTTP downgrades, loopback, link-local and cloud metadata destinations are rejected, including after DNS resolution. Internal RFC1918, shared-address (100.64.0.0/10) and IPv6 ULA servers are supported. The IIS installer already sets AlwaysRunning, preload and no idle timeout. No new library is required.

The following remain bootstrap/host configuration because they are required before database access or are owned by IIS: `Storage:DataDirectory`, `BIFROST_CONFIG_FILE`, `BIFROST_SETTINGS_RECOVERY`, application environment, listening URLs, TLS certificates, IIS bindings/app-pool identity, host restrictions, logging and advanced settings not previously exposed in `.env`. This is an application Settings page, not an IIS or operating-system control panel.

## Backup and sign-in recovery

Back up the permanent data directory, including both `settings.db` and `settings/keys`. Keep older encryption keys; deleting them can make saved settings unrecoverable. DPAPI local-machine protection is bound to the Windows machine. Copying database/key files alone to a different server is not a portable secret export. Plan a machine recovery or reconfigure credentials on the new host.

For a sign-in configuration mistake on the same server:

1. Stop or recycle the app after configuring known-good sign-in values in the external server JSON (development: `.env`). For Google, include the allowed domain, investigator and administrator lists.
2. Set `BIFROST_SETTINGS_RECOVERY=true` as a process/IIS environment variable. This is an operator-controlled bootstrap switch, never a web setting. It overrides database values only for the sign-in/access category.
3. Restart, authenticate normally as an administrator, and correct the saved **Sign-in & access** settings. Recovery does not bypass authentication or manufacture an administrator role.
4. Remove recovery mode and restart. Verify login, then remove the temporary legacy values after reconciling them with the database.

If encryption keys are lost, sign-in recovery cannot decrypt the database. Restore a matching protected backup on the original machine, or rebuild the deployment with newly supplied credentials; there is no insecure automatic fallback.

## Validation

`SettingsChecks` covers encrypted storage/reopen, DPAPI-protected persisted keys, wrong-key failure, authorization, CSRF, stale updates, validation, array replacement, cleared-secret behavior, secret-free rendering/audits, recovery and safe legacy cleanup. Existing network/feed, identity remediation, installation and investigation checks remain in the suite. UI verification covers category navigation, search, credential controls and responsive layout. No provider account mutation is required to verify Settings.
