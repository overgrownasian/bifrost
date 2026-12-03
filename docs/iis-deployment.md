# GitHub and IIS deployment

Bifrost runs on a development workstation now. CI produces an IIS-ready,
framework-dependent .NET 10 package. Production deployment is disabled until
`IIS_DEPLOY_ENABLED=true` is configured in GitHub. No IIS server credentials or
application API secrets are needed by CI.

## Interactive installation

Use `deploy/Install-Bifrost.ps1` for a new Entra-authenticated deployment on
Windows Server 2019 or later. The publish bundle includes the installer and its
supporting scripts; the server does not need the source checkout or .NET SDK.

1. Create the production DNS record and install its trusted HTTPS certificate,
   including the private key, in **Local Computer → Personal**. The hostname
   must resolve back to this server for the health check.
2. Download and extract the intended CI artifact. Keep `bifrost.zip`,
   `manifest.json`, and the supplied scripts together. An older artifact can use
   the current `Install-Bifrost.ps1`, `Grant-BifrostAdPermissions.ps1`,
   `Deploy-Iis.ps1`, and `Test-Package.ps1` from
   `deploy/`. Review and unblock/sign the scripts according to your policy.
3. Open **64-bit Windows PowerShell 5.1 as administrator**, change to that
   directory, and run:

   ```powershell
   .\Install-Bifrost.ps1
   ```

The wizard asks for the site hostname, certificate, installation directory,
organization, Entra app credentials and Adlumin credentials. IPinfo and AbuseIPDB
keys are optional. It shows the planned changes before asking you to type
`INSTALL`. Credentials are masked and written only to the restricted server
configuration, outside releases. On first startup, managed values are imported into the encrypted Settings database. Create/assign **Bifrost.Admin** alongside Investigator to administer the page. Later edits belong in Settings; see [migration, backups and recovery](settings.md). The installer does not import the development `.env`.

New installations can optionally use an installed/tested gMSA for the application
pool. After deployment, an optional AD delegation step prompts for the user OU
and previews the permissions before applying them. It requires the RSAT AD module
and an operator with rights to delegate that OU; local Administrator alone is
insufficient. An AD administrator can instead run the included
`Grant-BifrostAdPermissions.ps1` separately, with `-WhatIf` for a preview.
See [AD remediation setup](user-remediation.md#delegate-the-user-ou) for existing
installations and the server settings to merge afterward. Ordinary updates do
not change AD permissions.

If prerequisites are missing, the first pass enables IIS and installs/repairs the
Microsoft .NET 10 Hosting Bundle after verifying its checksum and publisher.
Restart Windows and rerun when instructed. The script does not automatically
reboot or restart other IIS sites. Once ready, it creates the dedicated site and
pool, HTTPS binding, persistent directories and permissions, then deploys and
checks the package version over HTTPS. A failed deployment restores the previous
application path without rolling back permanent data.

The wizard prints the production Entra redirect URLs. Register them and assign
the `Bifrost.Investigator` role before testing sign-in. Provider permissions and
consent still need to be configured in Entra. The startup health check does not
validate those permissions or the API credentials.

Reruns reuse an installation created by this wizard without replacing its
configuration or evidence. Update changed credentials in the protected JSON.
Use the manual steps below for an existing unmanaged site or Google investigator
login. The installer does not migrate development evidence, schedule backups or
register a GitHub runner. The bundle's `INSTALL.txt` contains the server checklist.

## Directory layout

Use a dedicated IIS site and application pool on one Windows server:

```text
D:\Bifrost\releases\<deployment-id>-<commit>\   Published application, read-only to IIS
D:\Bifrost\config\iis.settings.json          Server configuration and credentials
D:\Bifrost\data\                           Permanent settings, feeds and evidence locker
D:\Bifrost\backups\                        Consistent backups, with an off-server copy
```

These are examples; paths are configurable. Keep the live data on a local disk,
outside the repository, release directories, OneDrive and other sync folders.
Production requires an absolute `Storage:DataDirectory` separate from its
application directory. Development feed/network settings continue using
`src/Bifrost/App_Data` unless an external data directory is configured; the locker
instead defaults to `%LOCALAPPDATA%\Bifrost\evidence-locker\locker.db` to stay
outside OneDrive and the checkout.

`authentication-networks.json`, `reputation/`, and `ip-context/` use that data
directory. ASP.NET Core sign-in keys persist under `data-protection-keys/`, with
Windows DPAPI machine protection. The evidence locker uses
`evidence-locker/locker.db` under the permanent data directory. Release deployment never
copies, deletes or restores that directory.

## GitHub CI

`.github/workflows/ci.yml` runs on pull requests and pushes to `main`:

1. Restore the SDK pinned in `global.json` and build Release.
2. Run the backend, JavaScript, deployment and installer script checks.
3. Publish an IIS application with a commit-specific application version.
4. Check the package for credentials, local configuration, databases and unsafe
   archive paths, then upload `bifrost-iis-<commit>` for 30 days.

The artifact contains `bifrost.zip`, a SHA-256 manifest, the interactive installer,
deployment/validation scripts, example settings and `INSTALL.txt`. No live credentials
are needed for tests. The publish directory excludes development configuration
and `App_Data`. `.env`, local production settings, certificates, databases and
screenshots/logs under `artifacts/` are excluded from Git.

Actions are pinned to commit SHAs. Dependabot checks NuGet and Action updates
weekly. Require the `check-and-package` status check for `main` if the repository's
GitHub plan supports the required branch/ruleset protections.

## Manual IIS provisioning

1. Install IIS, the ASP.NET Core **.NET 10 Hosting Bundle**, and current Windows
   updates. Restart IIS after installing or repairing the Hosting Bundle. Node
   and the .NET SDK are not needed by the application on the IIS server.
2. Create a dedicated 64-bit application pool named `Bifrost`, with **No Managed
   Code**. Create its site initially pointing at a separate empty bootstrap
   directory. Use the site root, not an IIS virtual-directory subapplication.
3. Configure an HTTPS binding with a trusted certificate and the production DNS
   name. Set the app pool to **AlwaysRunning** and enable site preload/Application
   Initialization if feed refreshes should continue without interactive traffic.
4. Copy `deploy/iis.settings.example.json` to the protected configuration
   directory as `iis.settings.json`. Set the production hostname in `AllowedHosts`,
   the permanent `Storage:DataDirectory`, organization name and credentials.
   Prefer separate Entra registrations and credentials for development and
   production. Optional Graph configuration can use the existing documented
   MicrosoftGraph section; otherwise it uses the Entra app settings.
5. In IIS Configuration Editor, set these environment variables on the dedicated
   application pool, then recycle it:

   ```text
   ASPNETCORE_ENVIRONMENT=Production
   BIFROST_CONFIG_FILE=D:\Bifrost\config\iis.settings.json
   ```

   On first startup, the external JSON overrides packaged defaults; environment
   variables and command-line settings override that JSON. Managed settings are
   then imported into the encrypted database, which takes precedence on later
   starts. Use Settings for subsequent changes. `.env` is loaded only in Development.
   Never put credentials in the published `web.config` or a GitHub artifact.
6. Give `IIS AppPool\Bifrost` Read/Execute on releases, Read on the configuration
   file, and Modify on the data directory. Restrict configuration, data and backups
   to that identity, administrators and the backup service as appropriate. Use
   server volume encryption for stored evidence and backups.
7. In the production Entra application, register
   `https://<hostname>/signin-oidc` and the required logout callback, assign the
   `Bifrost.Investigator` role and assign `Bifrost.Admin` to settings administrators,
   and grant only the data API permissions needed by
   enabled connections. Existing local development redirect URIs stay in the
   development registration. Google investigator login remains supported through
   the documented GoogleAuthentication settings and `/signin-google` callback.
8. If migrating development network settings, stop the development app and copy
   the chosen `App_Data` content to the new permanent directory. Do not copy the
   development `.env` into a release or publish live investigation results. If
   migrating locker cases, also copy the stopped development app's separate
   `%LOCALAPPDATA%\Bifrost\evidence-locker` directory into the permanent data
   directory. Keep the identity configuration stable so case owners retain access.

Microsoft's [IIS hosting guide](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/iis/?view=aspnetcore-10.0)
covers the Hosting Bundle and application-pool setup.

## Connect deployment later

The workflow uses a dedicated **self-hosted Windows x64 runner on the IIS host**
with the label `bifrost-iis`. Register it only for this trusted private repository.
Its deployment identity needs permission to install releases and manage the
dedicated IIS site/pool. It must have PowerShell 5.1, Git and HTTPS access to GitHub
and to the site's health URL. Use a current supported GitHub Actions runner.

CI and pull-request code run only on GitHub-hosted runners. Only an explicit
`Deploy IIS` dispatch from `main` reaches the deployment runner. Restrict repository
write access accordingly; a self-hosted deployment runner executes trusted
repository code with deployment privileges.

Create a GitHub environment named `production`. Configure the following variables
on the repository (or on the environment for the four IIS-specific values):

| Variable | Example |
| --- | --- |
| `IIS_DEPLOY_ENABLED` | `true` — repository-level; leave unset until ready |
| `IIS_SITE_NAME` | `Bifrost` |
| `IIS_RELEASES_DIRECTORY` | `D:\Bifrost\releases` |
| `IIS_DATA_DIRECTORY` | `D:\Bifrost\data` |
| `IIS_HEALTH_URL` | `https://bifrost.example.org/healthz` |

Restrict the environment to `main` and enable required reviewers if supported by
your plan. GitHub's availability of private-repository environments and required
reviewers varies by plan; verify it before enabling deployment. See
[environment support](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).
Manual dispatch is always required by this workflow; there is no push-to-production
trigger.

Choose **Actions → Deploy IIS → Run workflow**, on `main`, and enter the numeric
run ID of a successful **CI push build from main**. PR artifacts and manual CI
builds are rejected. The workflow downloads that exact artifact, verifies its
identity/checksum and installs it into a new release directory. It stops the
dedicated pool, switches the site path, starts the pool, and verifies `/healthz`
reports the expected commit. Failed checks restore the previous application path.
Existing releases remain available; there is no automatic deletion or cleanup.

The anonymous health endpoint exposes only status and application version. It
verifies application startup, not Entra consent, Adlumin access or external API
availability. Test investigator sign-in and a real investigation after the first
IIS deployment. Certificate errors fail the probe; validation is not disabled.

## Backups, rollback and the evidence locker

Before database schema changes, take a consistent backup and verify restoration.
Back up the SQLite locker using SQLite's backup API or stop the application and
copy the entire `evidence-locker` directory. Do not directly copy a live database.
Keep an off-server backup and a retention policy. Backups are not scheduled by
Bifrost; see the [locker recovery instructions](evidence-locker.md#storage-and-backups).

Application rollback does **not** roll back evidence or database schema. Future
locker schema migrations must be backward-compatible with the retained release or have
an explicit migration/recovery plan. Never automatically restore old evidence
data when a health check fails, since that could discard newly saved records.

DPAPI-protected sign-in keys are tied to the Windows server. Moving hosts may
require users to sign in again; this must not make evidence records unreadable.
For an IIS farm or multiple application servers, revisit SQLite and local key
storage before deployment; the current design targets one server per organization.

Production IIS startup, real app-pool permissions, Entra callbacks and runner
connectivity must be verified on the destination server when it is provisioned.
Local deployment checks use simulated IIS commands and real temporary packages.
